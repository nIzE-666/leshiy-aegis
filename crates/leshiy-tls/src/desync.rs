//! Rootless userspace DPI desync for TLS 1.3 ClientHello (no root, no WinDivert).
//!
//! Works identically on Linux, Windows, macOS, Android, and iOS using standard
//! userspace socket writes:
//!
//! - [`DesyncMode::TlsRecordSplit`]: fragments the ClientHello handshake message
//!   across 2–3 RFC 8446 TLS `HANDSHAKE` records (legacy record version `0x0301`),
//!   cutting at byte 5 and right through the middle of the SNI hostname so no
//!   single TLS record contains the full domain string.
//! - [`DesyncMode::TcpWriteSplit`]: sends a single TLS record, split across two
//!   separate `write_all` + `flush` calls separated by 10 ms right in the middle
//!   of the SNI hostname (pairs with `TCP_NODELAY` on the underlying `TcpStream`).
//! - [`DesyncMode::Combined`]: combines TLS record fragmentation with per-record
//!   `flush()` and an 8–15 ms randomized inter-fragment delay (FOCI 2025 ECH/SNI
//!   desync technique).

use crate::error::{Result, TlsError};
use crate::record::{HANDSHAKE, MAX_RECORD_PAYLOAD, Record};
use rand::RngCore;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Rootless userspace ClientHello DPI desync strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DesyncMode {
    /// Send the ClientHello in a single TLS record and a single write (no desync).
    #[default]
    Off,
    /// Fragment the ClientHello into 2–3 valid TLS `HANDSHAKE` records cutting
    /// right through the middle of the SNI hostname.
    TlsRecordSplit,
    /// Send a single TLS record split across two `write_all` + `flush` calls
    /// with a 10 ms pause right in the middle of the SNI hostname.
    TcpWriteSplit,
    /// Combine TLS record splitting with per-record `flush()` and an 8–15 ms
    /// jittered delay between fragments (FOCI 2025).
    Combined,
}

impl DesyncMode {
    /// Canonical lowercase configuration name for this mode.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::TlsRecordSplit => "tls_record_split",
            Self::TcpWriteSplit => "tcp_write_split",
            Self::Combined => "combined",
        }
    }
}

impl fmt::Display for DesyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DesyncMode {
    type Err = TlsError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "tls_record_split" | "tls-record-split" | "record" => Ok(Self::TlsRecordSplit),
            "tcp_write_split" | "tcp-write-split" | "tcp" => Ok(Self::TcpWriteSplit),
            "combined" | "both" => Ok(Self::Combined),
            other => Err(TlsError::Malformed {
                what: "desync_mode",
                detail: format!("unknown desync mode '{other}'"),
            }),
        }
    }
}

/// Locate the exact byte offset of the `sni` hostname inside a TLS ClientHello
/// handshake message (`[0x01][u24 len][body]`).
///
/// Parses the ClientHello structure up to extension `0x0000` (`server_name`,
/// RFC 6066 §3) rather than doing a blind substring scan, avoiding false matches
/// against random/key_share bytes. Returns `None` if `sni` is empty, the input is
/// malformed/truncated, or `sni` is not present in the `server_name` extension.
pub fn find_sni_offset(ch_payload: &[u8], sni: &str) -> Option<usize> {
    if sni.is_empty() || ch_payload.len() < 4 + 2 + 32 + 1 {
        return None;
    }
    // Handshake type must be ClientHello (0x01).
    if ch_payload[0] != 0x01 {
        return None;
    }

    // [msg_type 1][u24 len 3][legacy_version 2][random 32] = 38 bytes
    let mut pos: usize = 38;

    // legacy_session_id
    let sid_len = *ch_payload.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    // cipher_suites
    let cs_len = u16::from_be_bytes([*ch_payload.get(pos)?, *ch_payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;

    // compression_methods
    let comp_len = *ch_payload.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    // extensions length
    let ext_total = u16::from_be_bytes([*ch_payload.get(pos)?, *ch_payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > ch_payload.len() {
        return None;
    }

    let needle = sni.as_bytes();
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([ch_payload[pos], ch_payload[pos + 1]]);
        let elen = u16::from_be_bytes([ch_payload[pos + 2], ch_payload[pos + 3]]) as usize;
        let ebody_start = pos + 4;
        let ebody_end = ebody_start.checked_add(elen)?;
        if ebody_end > ext_end {
            return None;
        }

        if etype == 0x0000 {
            // server_name: [list_len u16] { [name_type u8][name_len u16][host bytes] }*
            if elen < 2 {
                return None;
            }
            let list_len =
                u16::from_be_bytes([ch_payload[ebody_start], ch_payload[ebody_start + 1]]) as usize;
            let list_end = (ebody_start + 2).checked_add(list_len)?;
            if list_end > ebody_end {
                return None;
            }
            let mut spos = ebody_start + 2;
            while spos + 3 <= list_end {
                let name_type = ch_payload[spos];
                let name_len =
                    u16::from_be_bytes([ch_payload[spos + 1], ch_payload[spos + 2]]) as usize;
                let name_start = spos + 3;
                let name_end = name_start.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0x00
                    && ch_payload[name_start..name_end].eq_ignore_ascii_case(needle)
                {
                    return Some(name_start);
                }
                spos = name_end;
            }
        }

        pos = ebody_end;
    }

    None
}

/// Encode a TLS ClientHello record using `legacy_record_version = 0x0301`
/// (RFC 8446 §5.1 compatibility version, matching Chrome/Firefox initial records).
pub fn encode_client_hello_record(rec: &Record) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + rec.payload.len());
    out.push(rec.content_type);
    out.extend_from_slice(&[0x03, 0x01]);
    let len = u16::try_from(rec.payload.len()).expect("record payload exceeds u16");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&rec.payload);
    out
}

/// Fragment a TLS Handshake ClientHello payload into 2–3 valid RFC 8446 TLS
/// `HANDSHAKE` records, slicing at byte 5 and directly through the middle of
/// the SNI hostname.
///
/// Guarantees:
/// - Concatenating all returned record payloads reproduces `ch_payload` exactly.
/// - Every returned record has `content_type == HANDSHAKE` and
///   `1 <= payload.len() <= MAX_RECORD_PAYLOAD`.
/// - When `sni` (length >= 2) is present in `ch_payload`, the SNI bytes are
///   split across two separate records so no single record carries the complete
///   SNI string.
pub fn split_client_hello_records(ch_payload: &[u8], sni: &str) -> Vec<Record> {
    if ch_payload.is_empty() {
        return Vec::new();
    }

    let mut cuts: Vec<usize> = Vec::with_capacity(2);
    if let Some(sni_off) = find_sni_offset(ch_payload, sni) {
        let sni_cut = if sni.len() >= 2 {
            sni_off + sni.len() / 2
        } else {
            sni_off
        };
        if 5 < sni_cut && sni_cut < ch_payload.len() {
            cuts.push(5);
            cuts.push(sni_cut);
        } else if sni_cut > 0 && sni_cut < ch_payload.len() {
            cuts.push(sni_cut);
        }
    } else if ch_payload.len() > 10 {
        cuts.push(5);
        cuts.push(ch_payload.len() / 2);
    } else if ch_payload.len() > 1 {
        cuts.push(ch_payload.len() / 2);
    }

    let mut records = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0usize;
    for cut in cuts.into_iter().chain(std::iter::once(ch_payload.len())) {
        if cut <= start {
            continue;
        }
        // Guarantee every chunk satisfies 1 <= len <= MAX_RECORD_PAYLOAD.
        for chunk in ch_payload[start..cut].chunks(MAX_RECORD_PAYLOAD) {
            records.push(Record {
                content_type: HANDSHAKE,
                payload: chunk.to_vec(),
            });
        }
        start = cut;
    }

    records
}

/// Write a TLS ClientHello handshake payload to `writer` using the selected
/// rootless userspace [`DesyncMode`].
///
/// All ClientHello records are framed with `content_type = HANDSHAKE` (`0x16`)
/// and RFC 8446 §5.1 `legacy_record_version = 0x0301`.
pub async fn write_client_hello_desync<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ch_payload: &[u8],
    sni: &str,
    mode: DesyncMode,
) -> Result<()> {
    match mode {
        DesyncMode::Off => {
            if ch_payload.len() > MAX_RECORD_PAYLOAD {
                return Err(TlsError::Malformed {
                    what: "clienthello",
                    detail: format!(
                        "payload {} exceeds single-record max {MAX_RECORD_PAYLOAD}",
                        ch_payload.len()
                    ),
                });
            }
            let rec = Record {
                content_type: HANDSHAKE,
                payload: ch_payload.to_vec(),
            };
            writer.write_all(&encode_client_hello_record(&rec)).await?;
            writer.flush().await?;
            Ok(())
        }
        DesyncMode::TlsRecordSplit => {
            let records = split_client_hello_records(ch_payload, sni);
            let mut wire = Vec::with_capacity(ch_payload.len() + records.len() * 5);
            for rec in &records {
                wire.extend_from_slice(&encode_client_hello_record(rec));
            }
            writer.write_all(&wire).await?;
            writer.flush().await?;
            Ok(())
        }
        DesyncMode::TcpWriteSplit => {
            if ch_payload.len() > MAX_RECORD_PAYLOAD {
                return Err(TlsError::Malformed {
                    what: "clienthello",
                    detail: format!(
                        "payload {} exceeds single-record max {MAX_RECORD_PAYLOAD}",
                        ch_payload.len()
                    ),
                });
            }
            let rec = Record {
                content_type: HANDSHAKE,
                payload: ch_payload.to_vec(),
            };
            let wire = encode_client_hello_record(&rec);
            let split_at = match find_sni_offset(ch_payload, sni) {
                Some(sni_off) if sni.len() >= 2 => 5 + sni_off + sni.len() / 2,
                Some(sni_off) if sni_off > 0 => 5 + sni_off,
                _ => (wire.len() / 2).max(1),
            };
            if split_at < wire.len() {
                writer.write_all(&wire[..split_at]).await?;
                writer.flush().await?;
                tokio::time::sleep(Duration::from_millis(10)).await;
                writer.write_all(&wire[split_at..]).await?;
                writer.flush().await?;
            } else {
                writer.write_all(&wire).await?;
                writer.flush().await?;
            }
            Ok(())
        }
        DesyncMode::Combined => {
            let records = split_client_hello_records(ch_payload, sni);
            // Pre-generate 8..=15 ms delays before awaiting so the future stays Send.
            let num_delays = records.len().saturating_sub(1);
            let mut rand_bytes = vec![0u8; num_delays];
            if !rand_bytes.is_empty() {
                rand::rngs::OsRng.fill_bytes(&mut rand_bytes);
            }
            for (idx, rec) in records.iter().enumerate() {
                let wire = encode_client_hello_record(rec);
                writer.write_all(&wire).await?;
                writer.flush().await?;
                if idx < num_delays {
                    let delay_ms = 8 + u64::from(rand_bytes[idx] % 8); // 8..=15 ms
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_hello::build_client_hello;
    use crate::fingerprint::Profile;
    use crate::record::read_client_hello_message;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Instant;

    /// Recording `AsyncWrite` that captures every write chunk + flush boundary.
    #[derive(Default)]
    struct RecordingWriter {
        chunks: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl RecordingWriter {
        fn all_bytes(&self) -> Vec<u8> {
            self.chunks.concat()
        }
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.chunks.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// Count TLS records in a raw wire buffer and verify every record has
    /// `content_type == HANDSHAKE` and `legacy_record_version == 0x0301`.
    fn unpack_wire_records(wire: &[u8]) -> Vec<Vec<u8>> {
        let mut pos = 0;
        let mut payloads = Vec::new();
        while pos < wire.len() {
            assert!(pos + 5 <= wire.len(), "truncated record header");
            assert_eq!(wire[pos], HANDSHAKE);
            assert_eq!(&wire[pos + 1..pos + 3], &[0x03, 0x01]);
            let len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            assert!(pos + 5 + len <= wire.len(), "truncated record payload");
            payloads.push(wire[pos + 5..pos + 5 + len].to_vec());
            pos += 5 + len;
        }
        payloads
    }

    #[test]
    fn desync_mode_roundtrip_parse() {
        assert_eq!(DesyncMode::default(), DesyncMode::Off);
        for (input, expected) in [
            ("off", DesyncMode::Off),
            ("tls_record_split", DesyncMode::TlsRecordSplit),
            ("tls-record-split", DesyncMode::TlsRecordSplit),
            ("tcp_write_split", DesyncMode::TcpWriteSplit),
            ("tcp-write-split", DesyncMode::TcpWriteSplit),
            ("combined", DesyncMode::Combined),
        ] {
            assert_eq!(input.parse::<DesyncMode>().unwrap(), expected);
        }
        assert!("bogus".parse::<DesyncMode>().is_err());
    }

    #[test]
    fn find_sni_offset_exact_across_all_profiles() {
        let sni = "www.gosuslugi.ru";
        let ks = [0x11u8; 32];
        let ek = [0x22u8; 1184];
        let rnd = [0x33u8; 32];

        for profile in [
            Profile::yandex(),
            Profile::chrome_pq(),
            Profile::firefox_pq(),
            Profile::chrome_classic(),
            Profile::firefox_classic(),
        ] {
            let ch = build_client_hello(&profile, sni, &ks, &ek, rnd);
            let off = find_sni_offset(&ch, sni)
                .unwrap_or_else(|| panic!("SNI not found for profile {}", profile.name));
            assert_eq!(&ch[off..off + sni.len()], sni.as_bytes());
            assert_eq!(find_sni_offset(&ch, "wrong.example.com"), None);
            assert_eq!(find_sni_offset(&ch, ""), None);
        }

        // Truncated / non-ClientHello inputs return None safely without panicking.
        assert_eq!(find_sni_offset(&[], sni), None);
        assert_eq!(find_sni_offset(&[0x02, 0x00, 0x00, 0x00], sni), None);
    }

    #[test]
    fn split_client_hello_records_cuts_sni_and_reassembles_identically() {
        let sni = "api.example.org";
        let ch = build_client_hello(
            &Profile::yandex(),
            sni,
            &[0x44; 32],
            &[0x55; 1184],
            [0x66; 32],
        );

        let records = split_client_hello_records(&ch, sni);
        assert!(
            records.len() >= 2 && records.len() <= 3,
            "expected 2-3 records, got {}",
            records.len()
        );
        assert_eq!(
            records[0].payload.len(),
            5,
            "first fragment cuts at 5 bytes"
        );

        for (i, rec) in records.iter().enumerate() {
            assert_eq!(rec.content_type, HANDSHAKE);
            assert!(!rec.payload.is_empty());
            assert!(rec.payload.len() <= MAX_RECORD_PAYLOAD);
            assert!(
                !contains_subslice(&rec.payload, sni.as_bytes()),
                "record {i} must NOT contain the complete SNI '{sni}'"
            );
        }

        let reassembled: Vec<u8> = records.iter().flat_map(|r| r.payload.clone()).collect();
        assert_eq!(reassembled, ch);
    }

    #[tokio::test]
    async fn split_client_hello_roundtrips_through_read_client_hello_message() {
        let sni = "cdn.yandex.net";
        let ch = build_client_hello(
            &Profile::firefox_pq(),
            sni,
            &[0x77; 32],
            &[0x88; 1184],
            [0x99; 32],
        );

        let mut writer = RecordingWriter::default();
        write_client_hello_desync(&mut writer, &ch, sni, DesyncMode::TlsRecordSplit)
            .await
            .unwrap();
        let wire = writer.all_bytes();

        let mut cursor = std::io::Cursor::new(wire.clone());
        let (reassembled, raw_wire) = read_client_hello_message(&mut cursor).await.unwrap();
        assert_eq!(reassembled, ch);
        assert_eq!(raw_wire, wire);

        // Verify raw_wire carries >1 TLS records and NO single record contains the full SNI.
        let rec_payloads = unpack_wire_records(&raw_wire);
        assert!(
            rec_payloads.len() > 1,
            "raw_wire must contain >1 TLS record, got {}",
            rec_payloads.len()
        );
        for (idx, payload) in rec_payloads.iter().enumerate() {
            assert!(
                !contains_subslice(payload, sni.as_bytes()),
                "wire record {idx} leaked complete SNI"
            );
        }
    }

    #[tokio::test]
    async fn write_client_hello_desync_all_modes() {
        let sni = "desync.example.com";
        let ch = build_client_hello(
            &Profile::chrome_classic(),
            sni,
            &[0x12; 32],
            &[0x34; 1184],
            [0x56; 32],
        );

        // 1. Off: 1 record, 1 write, round-trips cleanly.
        let mut w_off = RecordingWriter::default();
        write_client_hello_desync(&mut w_off, &ch, sni, DesyncMode::Off)
            .await
            .unwrap();
        let off_wire = w_off.all_bytes();
        assert_eq!(unpack_wire_records(&off_wire).len(), 1);
        let (got, raw) = read_client_hello_message(&mut std::io::Cursor::new(off_wire.clone()))
            .await
            .unwrap();
        assert_eq!(got, ch);
        assert_eq!(raw, off_wire);

        // 2. TcpWriteSplit: 1 TLS record on the wire, split across 2 TCP writes + flushes
        //    right through the SNI with ~10 ms pause.
        let mut w_tcp = RecordingWriter::default();
        let t0 = Instant::now();
        write_client_hello_desync(&mut w_tcp, &ch, sni, DesyncMode::TcpWriteSplit)
            .await
            .unwrap();
        assert!(
            t0.elapsed() >= Duration::from_millis(8),
            "TcpWriteSplit should pause ~10 ms, elapsed {:?}",
            t0.elapsed()
        );
        assert_eq!(w_tcp.chunks.len(), 2);
        assert_eq!(w_tcp.flushes, 2);
        for (i, chunk) in w_tcp.chunks.iter().enumerate() {
            assert!(
                !contains_subslice(chunk, sni.as_bytes()),
                "TcpWriteSplit write chunk {i} leaked complete SNI"
            );
        }
        let tcp_wire = w_tcp.all_bytes();
        assert_eq!(unpack_wire_records(&tcp_wire).len(), 1);
        let (got, raw) = read_client_hello_message(&mut std::io::Cursor::new(tcp_wire.clone()))
            .await
            .unwrap();
        assert_eq!(got, ch);
        assert_eq!(raw, tcp_wire);

        // 3. Combined: >1 TLS records, each flushed separately with 8-15 ms delay between them,
        //    neither any record nor any TCP write contains the full SNI.
        let mut w_comb = RecordingWriter::default();
        let t1 = Instant::now();
        write_client_hello_desync(&mut w_comb, &ch, sni, DesyncMode::Combined)
            .await
            .unwrap();
        let comb_wire = w_comb.all_bytes();
        let comb_records = unpack_wire_records(&comb_wire);
        assert!(comb_records.len() > 1);
        assert_eq!(w_comb.chunks.len(), comb_records.len());
        assert_eq!(w_comb.flushes, comb_records.len());
        let min_expected_ms = 8 * (comb_records.len() as u64 - 1);
        assert!(
            t1.elapsed() >= Duration::from_millis(min_expected_ms.saturating_sub(2)),
            "Combined elapsed {:?} shorter than expected >= {} ms",
            t1.elapsed(),
            min_expected_ms
        );
        for (i, chunk) in w_comb.chunks.iter().enumerate() {
            assert!(
                !contains_subslice(chunk, sni.as_bytes()),
                "Combined write chunk {i} leaked complete SNI"
            );
        }
        let (got, raw) = read_client_hello_message(&mut std::io::Cursor::new(comb_wire.clone()))
            .await
            .unwrap();
        assert_eq!(got, ch);
        assert_eq!(raw, comb_wire);
    }

    #[test]
    fn split_respects_max_record_payload_on_oversized_synthetic_input() {
        let big = vec![0xabu8; MAX_RECORD_PAYLOAD * 2 + 17];
        let records = split_client_hello_records(&big, "missing.example");
        assert!(records.len() >= 3);
        for rec in &records {
            assert!(!rec.payload.is_empty());
            assert!(rec.payload.len() <= MAX_RECORD_PAYLOAD);
        }
        let joined: Vec<u8> = records.into_iter().flat_map(|r| r.payload).collect();
        assert_eq!(joined, big);
    }

    #[test]
    fn write_client_hello_desync_future_is_send() {
        fn assert_send<F: std::future::Future + Send>(_: F) {}
        let mut sink = tokio::io::sink();
        let fut = write_client_hello_desync(&mut sink, &[], "example.com", DesyncMode::Combined);
        assert_send(fut);
    }
}
