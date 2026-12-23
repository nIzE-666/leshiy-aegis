#![forbid(unsafe_code)]
//! `leshiy speedtest`: end-to-end tunnel benchmark measuring handshake latency, RTT/jitter,
//! upload & download goodput (Mbps), and protocol framing overhead (Stage 13.2).
//!
//! Supports both live internet speedtests (via `speed.cloudflare.com:80` over the tunnel)
//! and deterministic local-loopback testing (`--target <echo_host:port>`).

use crate::cli::SpeedtestTransport;
use anyhow::{Context, Result, anyhow};
use leshiy_client::profile::redact_uri;
use leshiy_client::{RealTransport, Transport as _, Tunnel};
use leshiy_reality::config::RealityUri;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEFAULT_PUBLIC_HOST: &str = "speed.cloudflare.com";
const DEFAULT_PUBLIC_TARGET: &str = "speed.cloudflare.com:80";
const CHUNK_SIZE: usize = 16 * 1024;
const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);

pub struct SpeedtestOpts<'a> {
    pub uri: &'a str,
    pub bytes: usize,
    pub transport: SpeedtestTransport,
    pub target: Option<&'a str>,
    pub rtt_probes: usize,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedtestReport {
    pub target_uri_redacted: String,
    pub transport: String,
    pub payload_bytes: usize,
    pub handshake_ms: f64,
    pub rtt_min_ms: f64,
    pub rtt_avg_ms: f64,
    pub rtt_max_ms: f64,
    pub jitter_ms: f64,
    pub upload_mbps: f64,
    pub download_mbps: f64,
    pub upload_duration_ms: f64,
    pub download_duration_ms: f64,
    pub estimated_wire_bytes: u64,
    pub overhead_percent: f64,
}

/// Compute `(min, avg, max, jitter)` in milliseconds from RTT samples.
/// Jitter is the RFC 3550-style mean absolute difference between consecutive samples.
pub(crate) fn summarize_rtt(samples_ms: &[f64]) -> (f64, f64, f64, f64) {
    if samples_ms.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let min = samples_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max = samples_ms.iter().copied().fold(0.0_f64, f64::max);
    let avg = samples_ms.iter().sum::<f64>() / samples_ms.len() as f64;
    let jitter = if samples_ms.len() > 1 {
        let sum: f64 = samples_ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        sum / (samples_ms.len() - 1) as f64
    } else {
        0.0
    };
    (min, avg, max, jitter)
}

/// Convert payload bytes and elapsed duration into goodput in megabits per second (SI Mbps).
pub(crate) fn compute_mbps(bytes: usize, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64().max(1e-6);
    (bytes as f64 * 8.0) / (secs * 1_000_000.0)
}

/// Estimate total wire bytes (including mux + TLS/QUIC + IP/transport framing) and
/// protocol overhead percentage for transferring `payload_bytes` in one direction.
pub(crate) fn estimate_protocol_overhead(
    payload_bytes: usize,
    transport: SpeedtestTransport,
) -> (u64, f64) {
    if payload_bytes == 0 {
        return (0, 0.0);
    }
    const MUX_FRAME_HEADER_BYTES: u64 = 9; // 4B length prefix + 4B stream_id + 1B frame type
    let payload = payload_bytes as u64;
    let (chunk_cap, per_chunk_overhead, session_overhead) = match transport {
        SpeedtestTransport::Tcp => (
            leshiy_core::frame::MAX_FRAME_PAYLOAD as u64,
            // 9B mux framing + 22B TLS 1.3 record/AEAD + ~54B TCP/IP framing per segment
            MUX_FRAME_HEADER_BYTES + 22 + 54,
            512u64,
        ),
        SpeedtestTransport::MicroPool => (
            // Micro-pool caps chunks at 2 KiB and rotates carriers every ~14 KiB
            2048u64,
            MUX_FRAME_HEADER_BYTES + 22 + 54,
            (payload / 14_336 + 1).saturating_mul(600),
        ),
        SpeedtestTransport::Quic | SpeedtestTransport::Auto => (
            // AEGIS safe MTU (1340) minus UDP/IP/QUIC short-header/AEAD/H3 DATA frame
            1200u64,
            // ~28B IP/UDP + ~25B QUIC short header + AEAD tag + H3 frame header
            64u64, 1200u64,
        ),
    };
    let chunks = payload.div_ceil(chunk_cap);
    let wire = payload
        .saturating_add(chunks.saturating_mul(per_chunk_overhead))
        .saturating_add(session_overhead);
    let overhead_pct = ((wire - payload) as f64 / payload as f64) * 100.0;
    (wire, overhead_pct)
}

/// Benchmark an established [`Tunnel`] against a raw TCP echo server (`echo_target`).
///
/// Used both by `leshiy speedtest --target <host:port>` and by the local-loopback test harness.
pub async fn benchmark_over_echo(
    tunnel: &dyn Tunnel,
    echo_target: &str,
    bytes: usize,
    rtt_probes: usize,
    handshake_ms: f64,
    transport: SpeedtestTransport,
    uri_redacted: &str,
) -> Result<SpeedtestReport> {
    anyhow::ensure!(bytes > 0, "--bytes must be greater than 0");
    let probes = rtt_probes.max(1);

    // 1. RTT & jitter via 32-byte echo pings over one tunneled stream.
    let mut rtt_samples = Vec::with_capacity(probes);
    {
        let stream = tunnel
            .open(echo_target)
            .await
            .map_err(|e| anyhow!("open RTT stream to {echo_target}: {e}"))?;
        for i in 0..probes {
            let mut pkt = [0u8; 32];
            pkt[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let t0 = Instant::now();
            tokio::time::timeout(STREAM_IO_TIMEOUT, stream.send(pkt.to_vec().into()))
                .await
                .context("RTT ping send timed out")?
                .map_err(|e| anyhow!("RTT ping send: {e}"))?;
            let mut got = 0usize;
            while got < pkt.len() {
                let chunk = tokio::time::timeout(STREAM_IO_TIMEOUT, stream.recv())
                    .await
                    .context("RTT ping recv timed out")?
                    .map_err(|e| anyhow!("RTT ping recv: {e}"))?;
                if chunk.is_empty() {
                    anyhow::bail!("unexpected EOF during RTT probe");
                }
                got += chunk.len();
            }
            rtt_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let _ = stream.close().await;
    }

    // 2. Concurrent upload + download goodput through the echo target.
    //    `ProxyStream` is Send + Sync and explicitly supports one concurrent sender and
    //    one concurrent receiver.
    let stream = Arc::new(
        tunnel
            .open(echo_target)
            .await
            .map_err(|e| anyhow!("open throughput stream to {echo_target}: {e}"))?,
    );
    let send_stream = Arc::clone(&stream);
    let recv_stream = Arc::clone(&stream);

    let sender = tokio::spawn(async move {
        let payload = vec![0x5au8; CHUNK_SIZE];
        let t0 = Instant::now();
        let mut remaining = bytes;
        while remaining > 0 {
            let n = remaining.min(CHUNK_SIZE);
            send_stream
                .send(payload[..n].to_vec().into())
                .await
                .map_err(|e| anyhow!("upload send: {e}"))?;
            remaining -= n;
        }
        Ok::<Duration, anyhow::Error>(t0.elapsed())
    });

    let receiver = tokio::spawn(async move {
        let mut received = 0usize;
        let mut first_byte: Option<Instant> = None;
        while received < bytes {
            let chunk = recv_stream
                .recv()
                .await
                .map_err(|e| anyhow!("download recv: {e}"))?;
            if chunk.is_empty() {
                anyhow::bail!("unexpected EOF during download ({received}/{bytes} bytes)");
            }
            if first_byte.is_none() {
                first_byte = Some(Instant::now());
            }
            received += chunk.len();
        }
        let elapsed = first_byte.map(|t| t.elapsed()).unwrap_or(Duration::ZERO);
        Ok::<Duration, anyhow::Error>(elapsed)
    });

    let (up_res, down_res) =
        tokio::time::timeout(STREAM_IO_TIMEOUT, async { tokio::join!(sender, receiver) })
            .await
            .context("throughput benchmark timed out")?;
    let _ = stream.close().await;

    let up_elapsed = up_res.context("upload task panicked")??;
    let down_elapsed = down_res.context("download task panicked")??;

    let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
    let (estimated_wire_bytes, overhead_percent) = estimate_protocol_overhead(bytes, transport);

    Ok(SpeedtestReport {
        target_uri_redacted: uri_redacted.to_string(),
        transport: transport.as_flag().to_string(),
        payload_bytes: bytes,
        handshake_ms,
        rtt_min_ms,
        rtt_avg_ms,
        rtt_max_ms,
        jitter_ms,
        upload_mbps: compute_mbps(bytes, up_elapsed),
        download_mbps: compute_mbps(bytes, down_elapsed),
        upload_duration_ms: up_elapsed.as_secs_f64() * 1000.0,
        download_duration_ms: down_elapsed.as_secs_f64() * 1000.0,
        estimated_wire_bytes,
        overhead_percent,
    })
}

async fn read_http_response_body_len(
    stream: &dyn leshiy_client::ProxyStream,
    expected_min_body: usize,
) -> Result<usize> {
    let mut header_buf = Vec::new();
    let mut header_end: Option<usize> = None;
    let mut body_bytes = 0usize;

    while header_end.is_none() {
        let chunk = tokio::time::timeout(STREAM_IO_TIMEOUT, stream.recv())
            .await
            .context("HTTP header recv timed out")?
            .map_err(|e| anyhow!("HTTP header recv: {e}"))?;
        if chunk.is_empty() {
            break;
        }
        header_buf.extend_from_slice(&chunk);
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
            body_bytes = header_buf.len() - (pos + 4);
        }
        if header_buf.len() > 64 * 1024 {
            anyhow::bail!("HTTP response header exceeded 64 KiB");
        }
    }

    while body_bytes < expected_min_body {
        let chunk = match tokio::time::timeout(STREAM_IO_TIMEOUT, stream.recv()).await {
            Ok(Ok(c)) if !c.is_empty() => c,
            _ => break,
        };
        body_bytes += chunk.len();
    }
    Ok(body_bytes)
}

/// Benchmark an established [`Tunnel`] against the public `speed.cloudflare.com:80` endpoint.
async fn benchmark_over_http(
    tunnel: &dyn Tunnel,
    bytes: usize,
    rtt_probes: usize,
    handshake_ms: f64,
    transport: SpeedtestTransport,
    uri_redacted: &str,
) -> Result<SpeedtestReport> {
    anyhow::ensure!(bytes > 0, "--bytes must be greater than 0");
    let probes = rtt_probes.max(1);

    // 1. RTT probes via 1-byte GET requests.
    let mut rtt_samples = Vec::with_capacity(probes);
    for _ in 0..probes {
        let t0 = Instant::now();
        let stream = tunnel
            .open(DEFAULT_PUBLIC_TARGET)
            .await
            .map_err(|e| anyhow!("open HTTP RTT stream: {e}"))?;
        let req = format!(
            "GET /__down?bytes=1 HTTP/1.1\r\nHost: {DEFAULT_PUBLIC_HOST}\r\nConnection: close\r\n\r\n"
        );
        stream
            .send(req.into_bytes().into())
            .await
            .map_err(|e| anyhow!("send RTT probe: {e}"))?;
        let _ = read_http_response_body_len(stream.as_ref(), 1).await?;
        let _ = stream.close().await;
        rtt_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // 2. Download goodput via GET /__down?bytes=<bytes>.
    let down_elapsed = {
        let stream = tunnel
            .open(DEFAULT_PUBLIC_TARGET)
            .await
            .map_err(|e| anyhow!("open download stream: {e}"))?;
        let req = format!(
            "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: {DEFAULT_PUBLIC_HOST}\r\nConnection: close\r\n\r\n"
        );
        let t0 = Instant::now();
        stream
            .send(req.into_bytes().into())
            .await
            .map_err(|e| anyhow!("send download request: {e}"))?;
        let got = read_http_response_body_len(stream.as_ref(), bytes).await?;
        let elapsed = t0.elapsed();
        let _ = stream.close().await;
        anyhow::ensure!(
            got > 0,
            "download benchmark received 0 bytes from {DEFAULT_PUBLIC_TARGET}"
        );
        elapsed
    };

    // 3. Upload goodput via POST /__up with Content-Length: <bytes>.
    let up_elapsed = {
        let stream = tunnel
            .open(DEFAULT_PUBLIC_TARGET)
            .await
            .map_err(|e| anyhow!("open upload stream: {e}"))?;
        let header = format!(
            "POST /__up HTTP/1.1\r\nHost: {DEFAULT_PUBLIC_HOST}\r\nContent-Length: {bytes}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
        );
        let payload = vec![0x42u8; CHUNK_SIZE];
        let t0 = Instant::now();
        stream
            .send(header.into_bytes().into())
            .await
            .map_err(|e| anyhow!("send upload header: {e}"))?;
        let mut remaining = bytes;
        while remaining > 0 {
            let n = remaining.min(CHUNK_SIZE);
            stream
                .send(payload[..n].to_vec().into())
                .await
                .map_err(|e| anyhow!("send upload chunk: {e}"))?;
            remaining -= n;
        }
        let _ = read_http_response_body_len(stream.as_ref(), 0).await;
        let elapsed = t0.elapsed();
        let _ = stream.close().await;
        elapsed
    };

    let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
    let (estimated_wire_bytes, overhead_percent) = estimate_protocol_overhead(bytes, transport);

    Ok(SpeedtestReport {
        target_uri_redacted: uri_redacted.to_string(),
        transport: transport.as_flag().to_string(),
        payload_bytes: bytes,
        handshake_ms,
        rtt_min_ms,
        rtt_avg_ms,
        rtt_max_ms,
        jitter_ms,
        upload_mbps: compute_mbps(bytes, up_elapsed),
        download_mbps: compute_mbps(bytes, down_elapsed),
        upload_duration_ms: up_elapsed.as_secs_f64() * 1000.0,
        download_duration_ms: down_elapsed.as_secs_f64() * 1000.0,
        estimated_wire_bytes,
        overhead_percent,
    })
}

/// Dial the URI and execute the benchmark, returning structured [`SpeedtestReport`].
pub async fn run_benchmark(opts: &SpeedtestOpts<'_>) -> Result<SpeedtestReport> {
    anyhow::ensure!(opts.bytes > 0, "--bytes must be greater than 0");
    let parsed = RealityUri::parse(opts.uri.trim()).map_err(|e| anyhow!("bad uri: {e}"))?;
    if opts.transport == SpeedtestTransport::Quic {
        let q = parsed
            .quic
            .as_ref()
            .ok_or_else(|| anyhow!("--transport quic but the URI has no quic= endpoint"))?;
        if q.cert_sha256.is_none() {
            anyhow::bail!("QUIC endpoint has no qcert= pin; refusing unpinned QUIC speedtest");
        }
    }
    let uri_redacted = redact_uri(opts.uri);
    let t0 = Instant::now();
    let tunnel = RealTransport
        .dial(opts.uri.trim(), opts.transport.to_pref())
        .await
        .map_err(|e| anyhow!("dial ({}): {e}", opts.transport.as_flag()))?;
    let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;

    match opts.target {
        Some(echo_target) => {
            benchmark_over_echo(
                tunnel.as_ref(),
                echo_target,
                opts.bytes,
                opts.rtt_probes,
                handshake_ms,
                opts.transport,
                &uri_redacted,
            )
            .await
        }
        None => {
            benchmark_over_http(
                tunnel.as_ref(),
                opts.bytes,
                opts.rtt_probes,
                handshake_ms,
                opts.transport,
                &uri_redacted,
            )
            .await
        }
    }
}

/// Render [`SpeedtestReport`] as a clean human-readable table.
pub fn render_table(report: &SpeedtestReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Leshiy-AEGIS Speedtest");
    let _ = writeln!(out, "  profile:    {}", report.target_uri_redacted);
    let _ = writeln!(out, "  transport:  {}", report.transport);
    let _ = writeln!(
        out,
        "  payload:    {} bytes / direction",
        report.payload_bytes
    );
    let _ = writeln!(out, "  handshake:  {:.2} ms", report.handshake_ms);
    let _ = writeln!(
        out,
        "  rtt:        min {:.2} ms / avg {:.2} ms / max {:.2} ms (jitter {:.2} ms)",
        report.rtt_min_ms, report.rtt_avg_ms, report.rtt_max_ms, report.jitter_ms
    );
    let _ = writeln!(
        out,
        "  upload:     {:.2} Mbps ({:.2} ms)",
        report.upload_mbps, report.upload_duration_ms
    );
    let _ = writeln!(
        out,
        "  download:   {:.2} Mbps ({:.2} ms)",
        report.download_mbps, report.download_duration_ms
    );
    let _ = writeln!(
        out,
        "  overhead:   {:.2}% (est. {} wire bytes)",
        report.overhead_percent, report.estimated_wire_bytes
    );
    out
}

/// Execute `leshiy speedtest`.
pub async fn run(opts: SpeedtestOpts<'_>) -> Result<()> {
    let report = run_benchmark(&opts).await?;
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_table(&report));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_reality::config::{AegisProfile, ServerAuthConfig, format_aegis_uri};
    use leshiy_reality::egress::{DirectEgress, Egress};
    use leshiy_reality::handshake::ServerCert;
    use leshiy_reality::server::run_reality_server_with_sessions;
    use leshiy_reality::session_registry::SessionRegistry;
    use leshiy_reality::user::{InMemoryUserStore, UserStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer},
    };
    use x25519_dalek::{PublicKey, StaticSecret};
    use zeroize::Zeroizing;

    /// Reusable local-loopback speedtest harness: spawns a self-signed TLS 1.3 dest,
    /// a real REALITY server with loopback egress, and a TCP echo target.
    struct LocalLoopbackHarness {
        uri: String,
        echo_addr: String,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Drop for LocalLoopbackHarness {
        fn drop(&mut self) {
            for t in &self.tasks {
                t.abort();
            }
        }
    }

    impl LocalLoopbackHarness {
        async fn spawn() -> Self {
            let mut tasks = Vec::new();

            // 1. Self-signed TLS 1.3 dest server for REALITY camouflage.
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let cert_der = CertificateDer::from(cert.cert.der().to_vec());
            let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
            let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
            let dest_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest_addr = dest_l.local_addr().unwrap().to_string();
            tasks.push(tokio::spawn(async move {
                while let Ok((sock, _)) = dest_l.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = acc.accept(sock).await;
                    });
                }
            }));

            // 2. TCP echo target for loopback throughput & RTT benchmarking.
            let echo_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_addr = echo_l.local_addr().unwrap().to_string();
            tasks.push(tokio::spawn(async move {
                while let Ok((mut s, _)) = echo_l.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 32 * 1024];
                        loop {
                            let n = s.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }));

            // 3. Real REALITY server on loopback.
            let secret = [0x37u8; 32];
            let sk = StaticSecret::from(secret);
            let pk = PublicKey::from(&sk).to_bytes();
            let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

            let srv_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_l.local_addr().unwrap().to_string();
            let auth = Arc::new(ServerAuthConfig {
                static_secret: Zeroizing::new(secret),
                server_names: std::iter::once("localhost".to_string()).collect(),
                short_ids: std::iter::once(short_id).collect(),
                max_time_diff: Duration::from_secs(120),
                dest: dest_addr,
                dest_by_sni: Default::default(),
                mtproxy: None,
            });
            let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::from_short_ids([short_id]));
            let egress: Arc<dyn Egress> = Arc::new(DirectEgress::allowing_private());
            let srv_cert = Arc::new(ServerCert::generate());
            let sessions = Arc::new(SessionRegistry::new());
            tasks.push(tokio::spawn(async move {
                let _ = run_reality_server_with_sessions(
                    srv_l, auth, store, egress, srv_cert, sessions,
                )
                .await;
            }));

            let profile = AegisProfile::new(srv_addr, pk, short_id, "localhost");
            let uri = format_aegis_uri(&profile);
            Self {
                uri,
                echo_addr,
                tasks,
            }
        }
    }

    #[test]
    fn rtt_summary_and_overhead_calculations_are_accurate() {
        let (min, avg, max, jitter) = summarize_rtt(&[10.0, 14.0, 12.0, 16.0]);
        assert!((min - 10.0).abs() < 1e-6);
        assert!((avg - 13.0).abs() < 1e-6);
        assert!((max - 16.0).abs() < 1e-6);
        // diffs = |14-10|=4, |12-14|=2, |16-12|=4 -> avg = 10/3
        assert!((jitter - (10.0 / 3.0)).abs() < 1e-6);

        let (wire_tcp, ov_tcp) = estimate_protocol_overhead(1_048_576, SpeedtestTransport::Tcp);
        assert!(wire_tcp > 1_048_576);
        assert!(ov_tcp > 0.0 && ov_tcp < 15.0, "tcp overhead={ov_tcp}");

        let (wire_mp, ov_mp) = estimate_protocol_overhead(1_048_576, SpeedtestTransport::MicroPool);
        assert!(wire_mp > wire_tcp);
        assert!(ov_mp > ov_tcp, "micropool overhead should exceed plain tcp");
    }

    #[tokio::test]
    async fn local_loopback_speedtest_measures_tcp_and_micropool_end_to_end() {
        let harness = LocalLoopbackHarness::spawn().await;

        for transport in [SpeedtestTransport::Tcp, SpeedtestTransport::MicroPool] {
            let report = run_benchmark(&SpeedtestOpts {
                uri: &harness.uri,
                bytes: 65_536,
                transport,
                target: Some(&harness.echo_addr),
                rtt_probes: 3,
                json: false,
            })
            .await
            .unwrap_or_else(|e| panic!("loopback speedtest ({transport:?}) failed: {e}"));

            assert_eq!(report.payload_bytes, 65_536);
            assert_eq!(report.transport, transport.as_flag());
            assert!(report.handshake_ms > 0.0);
            assert!(report.rtt_min_ms >= 0.0);
            assert!(report.rtt_avg_ms >= report.rtt_min_ms);
            assert!(report.rtt_max_ms >= report.rtt_avg_ms);
            assert!(report.jitter_ms >= 0.0);
            assert!(report.upload_mbps > 0.0);
            assert!(report.download_mbps > 0.0);
            assert!(report.overhead_percent > 0.0);
            assert!(report.target_uri_redacted.contains("<redacted>"));
            assert!(!report.target_uri_redacted.contains("1122334455667788"));

            let table = render_table(&report);
            assert!(table.contains("Leshiy-AEGIS Speedtest"));
            assert!(table.contains("Mbps"));
            assert!(!table.contains("1122334455667788"));

            let json = serde_json::to_string_pretty(&report).unwrap();
            assert!(json.contains("\"upload_mbps\""));
            assert!(json.contains("\"download_mbps\""));
            assert!(!json.contains("1122334455667788"));
        }
    }
}
