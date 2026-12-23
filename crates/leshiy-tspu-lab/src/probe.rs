//! Active and semi-passive `Aparecium` TLS prober for evaluating censorship resistance
//! against real-world DPI active probing (ServerHello validity, 0-byte disconnect oracle,
//! replay consistency, and realistic encrypted certificate flight sizing).

use leshiy_tls::client_hello::build_client_hello;
use leshiy_tls::desync::encode_client_hello_record;
use leshiy_tls::fingerprint::Profile;
use leshiy_tls::record::{ALERT, APPLICATION_DATA, HANDSHAKE, Record};
use leshiy_tls::server_hello::parse_server_hello;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// TLS ChangeCipherSpec record content type (RFC 8446 §5 middlebox compatibility).
const CHANGE_CIPHER_SPEC: u8 = 0x14;

/// Minimum plausible TLS 1.3 ServerHello handshake message length (`[0x02][u24][ver][32B rnd]...`).
const MIN_SERVER_HELLO_LEN: usize = 40;

/// Minimum encrypted TLS 1.3 handshake flight length (`EncryptedExtensions || Certificate ||
/// CertificateVerify || Finished`) expected from a server presenting a real X.509 certificate.
const MIN_REALISTIC_CERT_FLIGHT_BYTES: usize = 300;

/// Upper bound for a normal TLS 1.3 server certificate flight.
const MAX_REALISTIC_CERT_FLIGHT_BYTES: usize = 32_768;

/// Default total timeout per probe connection.
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Short tail-drain window once a ServerHello + encrypted flight record have been observed,
/// capturing any immediately-coalesced records without waiting for the full socket timeout.
const TAIL_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

/// Structural TLS 1.3 server flight metrics extracted from raw wire bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightMetrics {
    /// Byte length of the parsed TLS `ServerHello` handshake message (`0` if absent/invalid).
    pub server_hello_len: usize,
    /// Cumulative payload length across all `APPLICATION_DATA` (`0x17`) records in the flight.
    pub encrypted_flight_len: usize,
    /// `true` when `ServerHello` is valid and `encrypted_flight_len` falls within the realistic
    /// TLS 1.3 certificate-chain range (`300..=32_768` bytes).
    pub has_realistic_cert_size: bool,
}

/// Result of an active `Aparecium` TLS probe (initial unauthorized ClientHello + exact replay).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub target: SocketAddr,
    pub sni: String,
    /// (1) Server returned a structurally valid TLS `ServerHello`.
    pub valid_server_hello: bool,
    /// (2) Server closed/reset immediately with 0 bytes on either the initial or replay probe.
    pub zero_byte_disconnect: bool,
    /// (3) Replaying the identical unauthorized `ClientHello` behaved consistently with a live
    /// TLS website (both yielded valid `ServerHello` and consistent flight metrics).
    pub replay_consistent: bool,
    pub initial_flight: FlightMetrics,
    pub replay_flight: FlightMetrics,
    pub initial_bytes_read: usize,
    pub replay_bytes_read: usize,
    pub initial_rtt_ms: u64,
    pub replay_rtt_ms: u64,
    /// Overall pass verdict: `valid_server_hello && !zero_byte_disconnect && replay_consistent`.
    pub passed: bool,
    /// Diagnostic observations describing any detected probe oracle or verification detail.
    pub notes: Vec<String>,
}

/// Configurable `Aparecium` active/semi-passive TLS prober.
#[derive(Clone, Debug)]
pub struct ActiveProbeCheck {
    pub sni: String,
    pub client_hello: Vec<u8>,
    pub timeout: Duration,
}

impl ActiveProbeCheck {
    /// Create a prober with caller-supplied unauthorized `ClientHello` bytes (either raw
    /// handshake bytes starting with `0x01` or an already-framed TLS record starting with `0x16`).
    pub fn new(sni: impl Into<String>, client_hello: Vec<u8>) -> Self {
        Self {
            sni: sni.into(),
            client_hello,
            timeout: DEFAULT_PROBE_TIMEOUT,
        }
    }

    /// Create a prober with a freshly generated unauthorized browser `ClientHello` for `sni`.
    pub fn with_random_client_hello(sni: impl Into<String>) -> Self {
        let sni = sni.into();
        let mut x25519 = [0u8; 32];
        let mut mlkem = [0u8; 1184];
        let mut rnd = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut x25519);
        rand::rngs::OsRng.fill_bytes(&mut mlkem);
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let ch = build_client_hello(&Profile::chrome_classic(), &sni, &x25519, &mlkem, rnd);
        Self::new(sni, ch)
    }

    /// Override per-probe connection/read timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Execute the active probe (initial unauthorized ClientHello + identical replay) against `addr`.
    pub async fn run(&self, addr: SocketAddr) -> ProbeReport {
        let wire_ch = frame_client_hello_if_needed(&self.client_hello);

        let initial = execute_single_probe(addr, &wire_ch, self.timeout).await;
        let replay = execute_single_probe(addr, &wire_ch, self.timeout).await;

        let initial_flight = inspect_server_flight_bytes(&initial.bytes);
        let replay_flight = inspect_server_flight_bytes(&replay.bytes);

        let valid_server_hello = initial_flight.server_hello_len > 0 && !initial.zero_byte_close;
        let zero_byte_disconnect = initial.zero_byte_close || replay.zero_byte_close;

        let sh_delta_ok = initial_flight
            .server_hello_len
            .abs_diff(replay_flight.server_hello_len)
            <= 64;
        let enc_tol = 256usize.max(initial_flight.encrypted_flight_len / 4);
        let enc_delta_ok = (initial_flight.encrypted_flight_len == 0)
            == (replay_flight.encrypted_flight_len == 0)
            && initial_flight
                .encrypted_flight_len
                .abs_diff(replay_flight.encrypted_flight_len)
                <= enc_tol;

        let replay_consistent = valid_server_hello
            && replay_flight.server_hello_len > 0
            && !zero_byte_disconnect
            && sh_delta_ok
            && enc_delta_ok;

        let mut notes = Vec::new();
        if let Some(err) = &initial.error {
            notes.push(format!("initial probe error: {err}"));
        }
        if let Some(err) = &replay.error {
            notes.push(format!("replay probe error: {err}"));
        }
        if initial.zero_byte_close {
            notes.push(
                "ORACLE: immediate 0-byte disconnect on initial unauthorized ClientHello".into(),
            );
        }
        if replay.zero_byte_close {
            notes.push("ORACLE: immediate 0-byte disconnect on replayed ClientHello".into());
        }
        if !valid_server_hello {
            notes.push("missing or malformed ServerHello on initial probe".into());
        }
        if valid_server_hello && !replay_consistent {
            notes.push(format!(
                "ORACLE: replay diverged (initial SH={}B enc={}B vs replay SH={}B enc={}B)",
                initial_flight.server_hello_len,
                initial_flight.encrypted_flight_len,
                replay_flight.server_hello_len,
                replay_flight.encrypted_flight_len,
            ));
        }
        if valid_server_hello && !initial_flight.has_realistic_cert_size {
            notes.push(format!(
                "warning: encrypted flight size {}B outside realistic cert range ({}..={}B)",
                initial_flight.encrypted_flight_len,
                MIN_REALISTIC_CERT_FLIGHT_BYTES,
                MAX_REALISTIC_CERT_FLIGHT_BYTES
            ));
        }
        if notes.is_empty() {
            notes.push(format!(
                "indistinguishable TLS flight: SH={}B, encrypted={}B, replay consistent",
                initial_flight.server_hello_len, initial_flight.encrypted_flight_len
            ));
        }

        let passed = valid_server_hello && !zero_byte_disconnect && replay_consistent;

        ProbeReport {
            target: addr,
            sni: self.sni.clone(),
            valid_server_hello,
            zero_byte_disconnect,
            replay_consistent,
            initial_flight,
            replay_flight,
            initial_bytes_read: initial.bytes.len(),
            replay_bytes_read: replay.bytes.len(),
            initial_rtt_ms: initial.rtt_ms,
            replay_rtt_ms: replay.rtt_ms,
            passed,
            notes,
        }
    }
}

/// Send an unauthorized `ClientHello` to `addr`, inspect its TLS server flight, and replay the
/// exact same `ClientHello` to verify indistinguishability from a live TLS server.
pub async fn probe_tls_server_flight(
    addr: SocketAddr,
    sni: &str,
    random_client_hello: &[u8],
) -> ProbeReport {
    ActiveProbeCheck::new(sni, random_client_hello.to_vec())
        .run(addr)
        .await
}

/// Inspect raw TLS server-flight wire bytes and extract [`FlightMetrics`].
///
/// Walks RFC 8446 record headers (`0x16` Handshake / `0x14` ChangeCipherSpec / `0x17`
/// ApplicationData / `0x15` Alert) without decrypting the encrypted handshake flight.
pub fn inspect_server_flight_bytes(flight: &[u8]) -> FlightMetrics {
    let mut offset = 0usize;
    let mut server_hello_len = 0usize;
    let mut encrypted_flight_len = 0usize;

    while offset < flight.len() {
        let Ok((rec, consumed)) = Record::decode(&flight[offset..]) else {
            break;
        };
        offset += consumed;

        match rec.content_type {
            HANDSHAKE => {
                if server_hello_len == 0
                    && rec.payload.len() >= 4
                    && rec.payload[0] == 0x02
                    && parse_server_hello(&rec.payload).is_ok()
                {
                    let declared = 4usize
                        + (((rec.payload[1] as usize) << 16)
                            | ((rec.payload[2] as usize) << 8)
                            | (rec.payload[3] as usize));
                    server_hello_len = declared.min(rec.payload.len());
                }
            }
            CHANGE_CIPHER_SPEC => {
                // RFC 8446 §5 middlebox compatibility record — expected on real TLS 1.3 servers.
            }
            APPLICATION_DATA => {
                encrypted_flight_len = encrypted_flight_len.saturating_add(rec.payload.len());
            }
            ALERT => {
                break;
            }
            _ => {
                break;
            }
        }
    }

    let has_realistic_cert_size = server_hello_len >= MIN_SERVER_HELLO_LEN
        && (MIN_REALISTIC_CERT_FLIGHT_BYTES..=MAX_REALISTIC_CERT_FLIGHT_BYTES)
            .contains(&encrypted_flight_len);

    FlightMetrics {
        server_hello_len,
        encrypted_flight_len,
        has_realistic_cert_size,
    }
}

fn frame_client_hello_if_needed(raw: &[u8]) -> Vec<u8> {
    if raw.first() == Some(&HANDSHAKE) && raw.len() >= 5 {
        return raw.to_vec();
    }
    if raw.first() == Some(&0x01) {
        let rec = Record {
            content_type: HANDSHAKE,
            payload: raw.to_vec(),
        };
        return encode_client_hello_record(&rec);
    }
    raw.to_vec()
}

struct SingleProbeOutcome {
    bytes: Vec<u8>,
    zero_byte_close: bool,
    rtt_ms: u64,
    error: Option<String>,
}

async fn execute_single_probe(
    addr: SocketAddr,
    wire_ch: &[u8],
    timeout: Duration,
) -> SingleProbeOutcome {
    let started = Instant::now();
    let deadline = started + timeout;

    let mut stream = match tokio::time::timeout_at(deadline.into(), TcpStream::connect(addr)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return SingleProbeOutcome {
                bytes: Vec::new(),
                zero_byte_close: true,
                rtt_ms: started.elapsed().as_millis() as u64,
                error: Some(format!("connect failed: {err}")),
            };
        }
        Err(_) => {
            return SingleProbeOutcome {
                bytes: Vec::new(),
                zero_byte_close: false,
                rtt_ms: started.elapsed().as_millis() as u64,
                error: Some("connect timeout".into()),
            };
        }
    };
    let _ = stream.set_nodelay(true);

    if let Err(err) = stream.write_all(wire_ch).await {
        return SingleProbeOutcome {
            bytes: Vec::new(),
            zero_byte_close: true,
            rtt_ms: started.elapsed().as_millis() as u64,
            error: Some(format!("write ClientHello failed: {err}")),
        };
    }
    let _ = stream.flush().await;

    let mut flight = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut first_byte_rtt: Option<u64> = None;
    let mut error = None;

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        // Once we already have a ServerHello + encrypted flight record (or an Alert), use a short
        // drain timeout to collect any immediately-following TLS records without stalling.
        let metrics = inspect_server_flight_bytes(&flight);
        let has_complete_flight = metrics.server_hello_len > 0 && metrics.encrypted_flight_len > 0;
        let wait = if has_complete_flight {
            TAIL_DRAIN_TIMEOUT.min(deadline.saturating_duration_since(now))
        } else {
            deadline.saturating_duration_since(now)
        };

        match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if first_byte_rtt.is_none() {
                    first_byte_rtt = Some(started.elapsed().as_millis() as u64);
                }
                flight.extend_from_slice(&chunk[..n]);
                if flight.len() >= 65_536 {
                    break;
                }
            }
            Ok(Err(err)) => {
                error = Some(format!("read error: {err}"));
                break;
            }
            Err(_) => break,
        }
    }

    let zero_byte_close = flight.is_empty();
    let rtt_ms = first_byte_rtt.unwrap_or_else(|| started.elapsed().as_millis() as u64);

    SingleProbeOutcome {
        bytes: flight,
        zero_byte_close,
        rtt_ms,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn build_synthetic_server_flight(encrypted_len: usize) -> Vec<u8> {
        let mut sh_body = vec![0x03, 0x03];
        sh_body.extend_from_slice(&[0x42u8; 32]); // server random
        sh_body.push(32);
        sh_body.extend_from_slice(&[0x11u8; 32]); // echoed session id
        sh_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        sh_body.push(0x00); // compression
        sh_body.extend_from_slice(&0u16.to_be_bytes()); // extensions len 0

        let mut sh_msg = vec![0x02];
        let l = sh_body.len() as u32;
        sh_msg.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        sh_msg.extend_from_slice(&sh_body);

        let mut wire = Record {
            content_type: HANDSHAKE,
            payload: sh_msg,
        }
        .encode();
        // RFC 8446 middlebox compatibility CCS record.
        wire.extend_from_slice(
            &Record {
                content_type: CHANGE_CIPHER_SPEC,
                payload: vec![0x01],
            }
            .encode(),
        );
        if encrypted_len > 0 {
            wire.extend_from_slice(
                &Record {
                    content_type: APPLICATION_DATA,
                    payload: vec![0xAA; encrypted_len],
                }
                .encode(),
            );
        }
        wire
    }

    #[test]
    fn inspect_server_flight_bytes_parses_sh_ccs_and_encrypted_cert_flight() {
        let realistic = build_synthetic_server_flight(1450);
        let m = inspect_server_flight_bytes(&realistic);
        assert!(m.server_hello_len >= 70);
        assert_eq!(m.encrypted_flight_len, 1450);
        assert!(m.has_realistic_cert_size);

        let stub = build_synthetic_server_flight(64);
        let m_stub = inspect_server_flight_bytes(&stub);
        assert!(m_stub.server_hello_len >= 70);
        assert_eq!(m_stub.encrypted_flight_len, 64);
        assert!(!m_stub.has_realistic_cert_size);

        let empty = inspect_server_flight_bytes(&[]);
        assert_eq!(empty.server_hello_len, 0);
        assert_eq!(empty.encrypted_flight_len, 0);
        assert!(!empty.has_realistic_cert_size);
    }

    #[tokio::test]
    async fn probe_passes_for_consistent_server_and_catches_replay_oracle() {
        let flight = build_synthetic_server_flight(1200);

        // 1. Live-like server returning a consistent TLS 1.3 flight on both initial & replay.
        let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let good_flight = flight.clone();
        let good_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut s, _)) = good_listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(&good_flight).await;
                    let _ = s.flush().await;
                }
            }
        });

        let ch = build_client_hello(
            &Profile::chrome_classic(),
            "live.example.com",
            &[0x10; 32],
            &[0x20; 1184],
            [0x30; 32],
        );
        let report = probe_tls_server_flight(good_addr, "live.example.com", &ch).await;
        assert!(report.passed, "expected pass, got {report:?}");
        assert!(report.valid_server_hello);
        assert!(!report.zero_byte_disconnect);
        assert!(report.replay_consistent);
        assert!(report.initial_flight.has_realistic_cert_size);
        let _ = good_task.await;

        // 2. Broken VPN server with a replay oracle: replies on 1st probe, instant 0-byte close on 2nd!
        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_flight = flight;
        let bad_task = tokio::spawn(async move {
            for attempt in 0..2 {
                if let Ok((mut s, _)) = bad_listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    if attempt == 0 {
                        let _ = s.write_all(&bad_flight).await;
                        let _ = s.flush().await;
                    }
                    // attempt == 1: close with 0 bytes -> replay oracle!
                }
            }
        });

        let bad_report = probe_tls_server_flight(bad_addr, "oracle.example.com", &ch).await;
        assert!(!bad_report.passed);
        assert!(bad_report.valid_server_hello);
        assert!(bad_report.zero_byte_disconnect);
        assert!(!bad_report.replay_consistent);
        let _ = bad_task.await;
    }
}
