//! TLS record layer: [content_type | legacy_version 0x0303 | u16 len | payload].
//! Sans-I/O codec + async read/write helpers. No crypto.
use crate::error::{Result, TlsError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const HANDSHAKE: u8 = 0x16;
pub const ALERT: u8 = 0x15;
pub const APPLICATION_DATA: u8 = 0x17;
const HEADER_LEN: usize = 5;
/// TLS record plaintext hard cap (RFC 8446 §5.1): 2^14.
pub const MAX_RECORD_PAYLOAD: usize = 16384;
/// AEAD/content-type/padding expansion allowed on the wire (RFC 8446 §5.2):
/// a TLSCiphertext may exceed the plaintext cap by at most 256 bytes.
const MAX_RECORD_SLACK: usize = 256;
/// Largest on-wire record length we will accept. Anything larger is malformed —
/// a genuine TLS peer never emits it, and accepting it both diverges from real
/// TLS behavior (DPI distinguisher) and invites memory amplification.
pub const MAX_RECORD_ON_WIRE: usize = MAX_RECORD_PAYLOAD + MAX_RECORD_SLACK;
/// Hard cap on a reassembled ClientHello handshake message (16 KiB) to prevent
/// memory amplification / DoS from forged handshake length headers.
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
/// Hard cap on the number of consecutive TLS records accepted for a single
/// fragmented ClientHello (prevents tiny-fragment amplification DoS).
const MAX_CLIENT_HELLO_RECORDS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub content_type: u8,
    pub payload: Vec<u8>,
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.push(self.content_type);
        out.extend_from_slice(&[0x03, 0x03]); // legacy_record_version
        let len = u16::try_from(self.payload.len()).expect("payload exceeds u16");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode one record from the front of `buf`; returns (record, bytes_consumed).
    pub fn decode(buf: &[u8]) -> Result<(Record, usize)> {
        if buf.len() < HEADER_LEN {
            return Err(TlsError::Truncated {
                need: HEADER_LEN,
                have: buf.len(),
            });
        }
        let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if len > MAX_RECORD_ON_WIRE {
            return Err(TlsError::Malformed {
                what: "record",
                detail: format!("payload {len} exceeds max {MAX_RECORD_ON_WIRE}"),
            });
        }
        let total = HEADER_LEN + len;
        if buf.len() < total {
            return Err(TlsError::Truncated {
                need: total,
                have: buf.len(),
            });
        }
        Ok((
            Record {
                content_type: buf[0],
                payload: buf[HEADER_LEN..total].to_vec(),
            },
            total,
        ))
    }
}

pub async fn write_record<W: AsyncWrite + Unpin>(w: &mut W, r: &Record) -> Result<()> {
    w.write_all(&r.encode()).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_record<R: AsyncRead + Unpin>(r: &mut R) -> Result<Record> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_RECORD_ON_WIRE {
        return Err(TlsError::Malformed {
            what: "record",
            detail: format!("payload {len} exceeds max {MAX_RECORD_ON_WIRE}"),
        });
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Record {
        content_type: hdr[0],
        payload,
    })
}

/// Read one or more consecutive TLS `HANDSHAKE` records until a complete
/// ClientHello handshake message (`msg_type = 0x01`, `4 + u24_length` bytes)
/// is reassembled.
///
/// Returns `(reassembled_handshake_payload, raw_wire_records_bytes)`:
/// - `reassembled_handshake_payload`: the reassembled ClientHello handshake
///   message (`[0x01][u24 len][body]`) ready for parsing/auth/transcript.
/// - `raw_wire_records_bytes`: the exact verbatim TLS record bytes read from
///   the wire (preserving record boundaries and `legacy_record_version` such as
///   `0x0301` or `0x0303`), so a REALITY server can forward unauthenticated or
///   prober traffic byte-for-byte to `dest`.
///
/// For non-ClientHello first records (e.g. an active prober sending `0x17`
/// application data or a non-`0x01` handshake record), this returns after the
/// first record with `raw_wire_records_bytes` intact (and an empty handshake
/// payload if `content_type != HANDSHAKE`) so the server can transparently
/// relay the traffic to `dest`.
///
/// Enforces DoS bounds: total ClientHello size `<= MAX_CLIENT_HELLO_BYTES`
/// (16 KiB), at most 64 records, no zero-length handshake fragments (RFC 8446
/// §5.1), no interleaved non-`HANDSHAKE` continuation records, and no trailing
/// bytes beyond `4 + length`.
pub async fn read_client_hello_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // 1. Read the first TLS record verbatim (preserving raw 5-byte header).
    let mut hdr = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    let ct = hdr[0];
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_RECORD_ON_WIRE {
        return Err(TlsError::Malformed {
            what: "record",
            detail: format!("payload {len} exceeds max {MAX_RECORD_ON_WIRE}"),
        });
    }
    if ct == HANDSHAKE && len > MAX_CLIENT_HELLO_BYTES {
        return Err(TlsError::Malformed {
            what: "clienthello",
            detail: format!("first record payload {len} exceeds max {MAX_CLIENT_HELLO_BYTES}"),
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;

    let mut raw_wire = Vec::with_capacity(HEADER_LEN + len);
    raw_wire.extend_from_slice(&hdr);
    raw_wire.extend_from_slice(&payload);

    // Non-HANDSHAKE first record: return empty handshake payload + exact wire
    // bytes so a REALITY server can relay garbage/prober records to dest.
    if ct != HANDSHAKE {
        return Ok((Vec::new(), raw_wire));
    }
    if payload.is_empty() {
        return Err(TlsError::Malformed {
            what: "record",
            detail: "empty handshake fragment".into(),
        });
    }
    // Non-ClientHello HANDSHAKE first record: return immediately without waiting.
    if payload[0] != 0x01 {
        return Ok((payload, raw_wire));
    }

    let mut reassembled = payload;
    let mut records_read: usize = 1;
    let mut total_needed: Option<usize> = None;

    loop {
        if total_needed.is_none() && reassembled.len() >= 4 {
            let msg_len = ((reassembled[1] as usize) << 16)
                | ((reassembled[2] as usize) << 8)
                | (reassembled[3] as usize);
            let need = 4usize.saturating_add(msg_len);
            if need > MAX_CLIENT_HELLO_BYTES {
                return Err(TlsError::Malformed {
                    what: "clienthello",
                    detail: format!(
                        "declared ClientHello length {need} exceeds max {MAX_CLIENT_HELLO_BYTES}"
                    ),
                });
            }
            total_needed = Some(need);
        }

        if let Some(need) = total_needed {
            if reassembled.len() == need {
                return Ok((reassembled, raw_wire));
            }
            if reassembled.len() > need {
                return Err(TlsError::Malformed {
                    what: "clienthello",
                    detail: format!(
                        "handshake payload ({} bytes) overruns declared ClientHello length ({need} bytes)",
                        reassembled.len()
                    ),
                });
            }
        }

        if records_read >= MAX_CLIENT_HELLO_RECORDS {
            return Err(TlsError::Malformed {
                what: "clienthello",
                detail: format!(
                    "fragmented across more than {MAX_CLIENT_HELLO_RECORDS} TLS records"
                ),
            });
        }

        // Read next continuation HANDSHAKE record.
        reader.read_exact(&mut hdr).await?;
        let next_ct = hdr[0];
        if next_ct != HANDSHAKE {
            return Err(TlsError::UnexpectedContentType(next_ct));
        }
        let next_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if next_len == 0 {
            return Err(TlsError::Malformed {
                what: "record",
                detail: "empty handshake fragment".into(),
            });
        }
        if next_len > MAX_RECORD_ON_WIRE {
            return Err(TlsError::Malformed {
                what: "record",
                detail: format!("payload {next_len} exceeds max {MAX_RECORD_ON_WIRE}"),
            });
        }
        let new_total = reassembled.len().saturating_add(next_len);
        if new_total > MAX_CLIENT_HELLO_BYTES {
            return Err(TlsError::Malformed {
                what: "clienthello",
                detail: format!(
                    "reassembled ClientHello ({new_total} bytes) exceeds max {MAX_CLIENT_HELLO_BYTES}"
                ),
            });
        }
        if let Some(need) = total_needed
            && new_total > need
        {
            return Err(TlsError::Malformed {
                what: "clienthello",
                detail: format!(
                    "continuation fragment ({new_total} bytes) overruns declared ClientHello length ({need} bytes)"
                ),
            });
        }

        let mut chunk = vec![0u8; next_len];
        reader.read_exact(&mut chunk).await?;
        raw_wire.extend_from_slice(&hdr);
        raw_wire.extend_from_slice(&chunk);
        reassembled.extend_from_slice(&chunk);
        records_read += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_record() {
        let r = Record {
            content_type: HANDSHAKE,
            payload: vec![1, 2, 3, 4],
        };
        let bytes = r.encode();
        // wire: [type][0x03 0x03][00 04][payload]
        assert_eq!(&bytes[..3], &[HANDSHAKE, 0x03, 0x03]);
        assert_eq!(&bytes[3..5], &[0x00, 0x04]);
        let (got, consumed) = Record::decode(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(got.content_type, HANDSHAKE);
        assert_eq!(got.payload, vec![1, 2, 3, 4]);
    }

    #[test]
    fn decode_truncated_is_err() {
        assert!(Record::decode(&[HANDSHAKE, 0x03, 0x03, 0x00]).is_err());
    }

    #[test]
    fn decode_oversized_is_err() {
        // A record claiming more than 2^14 + 256 payload bytes is malformed
        // (a genuine TLS peer never emits one) — reject before allocating.
        let len = (MAX_RECORD_PAYLOAD + 256 + 1) as u16;
        let mut buf = vec![HANDSHAKE, 0x03, 0x03];
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend(std::iter::repeat_n(0u8, len as usize));
        assert!(matches!(
            Record::decode(&buf),
            Err(TlsError::Malformed { .. })
        ));
    }

    #[tokio::test]
    async fn read_record_oversized_is_err() {
        let len = (MAX_RECORD_PAYLOAD + 256 + 1) as u16;
        let mut buf = vec![HANDSHAKE, 0x03, 0x03];
        buf.extend_from_slice(&len.to_be_bytes());
        // No need to provide the payload — the length is rejected first.
        let mut cur = std::io::Cursor::new(buf);
        assert!(matches!(
            read_record(&mut cur).await,
            Err(TlsError::Malformed { .. })
        ));
    }

    fn encode_record_with_version(ct: u8, ver: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(ct);
        out.extend_from_slice(&ver);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn read_client_hello_message_single_record_preserves_wire_version() {
        let ch = crate::client_hello::build_client_hello(
            &crate::fingerprint::Profile::yandex(),
            "www.example.com",
            &[0x11; 32],
            &[0x22; 1184],
            [0x33; 32],
        );
        let wire = encode_record_with_version(HANDSHAKE, [0x03, 0x01], &ch);
        let mut cur = std::io::Cursor::new(wire.clone());
        let (reassembled, raw) = read_client_hello_message(&mut cur).await.unwrap();
        assert_eq!(reassembled, ch);
        assert_eq!(raw, wire);
        assert_eq!(&raw[1..3], &[0x03, 0x01]);
    }

    #[tokio::test]
    async fn read_client_hello_message_reassembles_header_split_across_records() {
        // Split even the 4-byte handshake header across multiple 2-byte records.
        let mut ch = vec![0x01, 0x00, 0x00, 0x06];
        ch.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_record_with_version(
            HANDSHAKE,
            [0x03, 0x01],
            &ch[0..2],
        ));
        wire.extend_from_slice(&encode_record_with_version(
            HANDSHAKE,
            [0x03, 0x01],
            &ch[2..4],
        ));
        wire.extend_from_slice(&encode_record_with_version(
            HANDSHAKE,
            [0x03, 0x01],
            &ch[4..7],
        ));
        wire.extend_from_slice(&encode_record_with_version(
            HANDSHAKE,
            [0x03, 0x01],
            &ch[7..10],
        ));

        let mut cur = std::io::Cursor::new(wire.clone());
        let (reassembled, raw) = read_client_hello_message(&mut cur).await.unwrap();
        assert_eq!(reassembled, ch);
        assert_eq!(raw, wire);
    }

    #[tokio::test]
    async fn read_client_hello_message_non_handshake_first_record_preserves_raw_wire() {
        let garbage = Record {
            content_type: APPLICATION_DATA,
            payload: b"not-a-clienthello".to_vec(),
        };
        let wire = garbage.encode();
        let mut cur = std::io::Cursor::new(wire.clone());
        let (payload, raw) = read_client_hello_message(&mut cur).await.unwrap();
        assert!(payload.is_empty());
        assert_eq!(raw, wire);
    }

    #[tokio::test]
    async fn read_client_hello_message_rejects_oversized_declared_length() {
        // Claim a 20 KiB ClientHello (> MAX_CLIENT_HELLO_BYTES) inside a 5-byte first record.
        let claimed: u32 = 20 * 1024;
        let first_payload = vec![
            0x01,
            (claimed >> 16) as u8,
            (claimed >> 8) as u8,
            claimed as u8,
            0x03,
        ];
        let wire = encode_record_with_version(HANDSHAKE, [0x03, 0x01], &first_payload);
        let mut cur = std::io::Cursor::new(wire);
        assert!(matches!(
            read_client_hello_message(&mut cur).await,
            Err(TlsError::Malformed {
                what: "clienthello",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn read_client_hello_message_rejects_non_handshake_continuation_and_empty_fragment() {
        // Non-HANDSHAKE continuation record mid-ClientHello.
        let mut wire =
            encode_record_with_version(HANDSHAKE, [0x03, 0x01], &[0x01, 0x00, 0x00, 0x04, 0xaa]);
        wire.extend_from_slice(&encode_record_with_version(
            ALERT,
            [0x03, 0x01],
            &[0x02, 0x28],
        ));
        let mut cur = std::io::Cursor::new(wire);
        assert!(matches!(
            read_client_hello_message(&mut cur).await,
            Err(TlsError::UnexpectedContentType(ALERT))
        ));

        // Empty continuation handshake fragment.
        let mut wire2 =
            encode_record_with_version(HANDSHAKE, [0x03, 0x01], &[0x01, 0x00, 0x00, 0x04, 0xaa]);
        wire2.extend_from_slice(&encode_record_with_version(HANDSHAKE, [0x03, 0x01], &[]));
        let mut cur2 = std::io::Cursor::new(wire2);
        assert!(matches!(
            read_client_hello_message(&mut cur2).await,
            Err(TlsError::Malformed { what: "record", .. })
        ));
    }

    #[tokio::test]
    async fn read_client_hello_message_rejects_excessive_fragment_count() {
        // 70 tiny 1-byte records for a 66-byte ClientHello body (> MAX_CLIENT_HELLO_RECORDS = 64).
        let mut ch = vec![0x01, 0x00, 0x00, 66];
        ch.extend(std::iter::repeat_n(0x42u8, 66));
        let mut wire = Vec::new();
        for b in &ch {
            wire.extend_from_slice(&encode_record_with_version(HANDSHAKE, [0x03, 0x01], &[*b]));
        }
        let mut cur = std::io::Cursor::new(wire);
        assert!(matches!(
            read_client_hello_message(&mut cur).await,
            Err(TlsError::Malformed {
                what: "clienthello",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn read_client_hello_message_rejects_trailing_overrun_bytes() {
        // Declares 4 bytes of body (total 8 bytes), but continuation delivers 5 bytes (total 9).
        let mut wire =
            encode_record_with_version(HANDSHAKE, [0x03, 0x01], &[0x01, 0x00, 0x00, 0x04]);
        wire.extend_from_slice(&encode_record_with_version(
            HANDSHAKE,
            [0x03, 0x01],
            &[1, 2, 3, 4, 5],
        ));
        let mut cur = std::io::Cursor::new(wire);
        assert!(matches!(
            read_client_hello_message(&mut cur).await,
            Err(TlsError::Malformed {
                what: "clienthello",
                ..
            })
        ));
    }

    use proptest::prelude::*;
    proptest! {
        #[test]
        fn prop_record_roundtrip(ct in any::<u8>(), payload in proptest::collection::vec(any::<u8>(), 0..2000)) {
            let r = Record { content_type: ct, payload: payload.clone() };
            let (got, n) = Record::decode(&r.encode()).unwrap();
            prop_assert_eq!(n, payload.len() + 5);
            prop_assert_eq!(got.content_type, ct);
            prop_assert_eq!(got.payload, payload);
        }
    }
}
