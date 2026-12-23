//! Carry leshiy frame/mux over the REALITY TLS 1.3 application-data records.
use crate::error::{RealityError, Result as RealityResult};
use crate::handshake::{
    ClientHandshakeOut, ServerCert, TlsSession, client_handshake, server_handshake,
};
use leshiy_core::frame::Frame;
use leshiy_core::transport::{FrameRead, FrameWrite};
use leshiy_core::{Error, Result};
use leshiy_tls::record::{MAX_RECORD_PAYLOAD, read_record};
use leshiy_tls::tls13::mlkem::MlKemDecapKey;
use leshiy_tls::tls13::record::{open_record_parts, seal_record};
use leshiy_tls::tls13::suite::CipherSuite;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

const HANDSHAKE: u8 = 0x16;
const APPLICATION_DATA: u8 = 0x17;
/// RFC 8446 §4.6.1 post-handshake `NewSessionTicket` handshake message type.
const NEW_SESSION_TICKET: u8 = 0x04;
/// Upper bound on consecutive post-handshake `NewSessionTicket` records skipped in a
/// single `recv()` call (prevents an infinite-NST spin DoS from a hostile peer).
const MAX_CONSECUTIVE_NST: usize = 16;
/// Default number of post-handshake `NewSessionTicket` records emitted by the REALITY
/// server immediately after handshake completion (mimicking OpenSSL/Nginx).
pub const DEFAULT_POST_HANDSHAKE_TICKETS: usize = 2;

/// Max `frame.encode()` that seals into one RFC 8446-compliant TLS record: the
/// TLSInnerPlaintext (frame bytes + 1-byte inner content-type) must not exceed 2^14.
/// The mux already chunks to [`leshiy_core::frame::MAX_FRAME_PAYLOAD`] so this never
/// trips in practice; it's a defense-in-depth guard that turns an oversized frame into
/// a clean error rather than an unreadable (record-cap-rejected) record on the wire.
const MAX_TLS_FRAME_ENCODE: usize = MAX_RECORD_PAYLOAD - 1;

/// Build one realistic RFC 8446 §4.6.1 `NewSessionTicket` handshake message.
///
/// Wire layout:
///   `msg_type (0x04)` | `u24 body_len` | `ticket_lifetime (u32)` | `ticket_age_add (u32)`
///   | `ticket_nonce<8>` | `ticket<192..=228>` | `extensions (0x0000)`
///
/// Sealed into a TLS 1.3 record (5B header + 1B inner type + 16B AEAD tag), each
/// ticket lands cleanly in ~239–275 bytes on the wire (mimicking OpenSSL/Nginx).
fn build_new_session_ticket() -> Vec<u8> {
    use rand::{Rng, RngCore};

    let mut rng = rand::rngs::OsRng;
    let ticket_lifetime: u32 = 7200; // 2 hours (standard OpenSSL/Nginx session ticket TTL)
    let ticket_age_add: u32 = rng.next_u32();
    let mut nonce = [0u8; 8];
    rng.fill_bytes(&mut nonce);

    let ticket_len: usize = rng.gen_range(192..=228);
    let mut ticket = vec![0u8; ticket_len];
    rng.fill_bytes(&mut ticket);

    // body = lifetime(4) + age_add(4) + nonce_len(1) + nonce(8) + ticket_len(2) + ticket + ext_len(2)
    let body_len = 4 + 4 + 1 + nonce.len() + 2 + ticket.len() + 2;
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(NEW_SESSION_TICKET);
    msg.extend_from_slice(&[
        ((body_len >> 16) & 0xff) as u8,
        ((body_len >> 8) & 0xff) as u8,
        (body_len & 0xff) as u8,
    ]);
    msg.extend_from_slice(&ticket_lifetime.to_be_bytes());
    msg.extend_from_slice(&ticket_age_add.to_be_bytes());
    msg.push(nonce.len() as u8);
    msg.extend_from_slice(&nonce);
    msg.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ticket);
    msg.extend_from_slice(&[0x00, 0x00]); // empty extensions
    msg
}

pub struct TlsFrameReader<R> {
    pub(crate) inner: R,
    pub(crate) suite: CipherSuite,
    pub(crate) key: Zeroizing<Vec<u8>>,
    pub(crate) iv: [u8; 12],
    pub(crate) seq: u64,
    pub(crate) wire_bytes_read: u64,
}
pub struct TlsFrameWriter<W> {
    pub(crate) inner: W,
    pub(crate) suite: CipherSuite,
    pub(crate) key: Zeroizing<Vec<u8>>,
    pub(crate) iv: [u8; 12],
    pub(crate) seq: u64,
    pub(crate) wire_bytes_written: u64,
}

impl<R> TlsFrameReader<R> {
    /// Total TLS record bytes read from the wire by this reader (including headers and
    /// any skipped post-handshake `NewSessionTicket` records).
    pub fn wire_bytes_read(&self) -> u64 {
        self.wire_bytes_read
    }
}

impl<W> TlsFrameWriter<W> {
    /// Total TLS record bytes written to the wire by this writer (including headers and
    /// any post-handshake `NewSessionTicket` records).
    pub fn wire_bytes_written(&self) -> u64 {
        self.wire_bytes_written
    }
}

impl<R: AsyncRead + Unpin + Send> TlsFrameReader<R> {
    async fn recv(&mut self) -> Result<Frame> {
        let mut skipped_nst: usize = 0;
        loop {
            // read one TLS record (outer header + ciphertext) off the wire
            let rec = read_record(&mut self.inner)
                .await
                .map_err(|_| Error::Closed)?;
            self.wire_bytes_read = self
                .wire_bytes_read
                .saturating_add((5 + rec.payload.len()) as u64);
            // Reconstruct the 5-byte header (AAD) from the parsed parts and decrypt the
            // body in place — avoids re-encoding the whole record just to open it.
            let len = rec.payload.len() as u16;
            let header = [rec.content_type, 0x03, 0x03, (len >> 8) as u8, len as u8];
            let (inner_type, pt) = open_record_parts(
                self.suite,
                &self.key,
                &self.iv,
                self.seq,
                &header,
                &rec.payload,
            )
            .map_err(|_| Error::Protocol("tls record open".into()))?;
            // Never let the record sequence wrap: a reused (key, nonce) pair would
            // catastrophically break AEAD. Close the connection at exhaustion. (L2)
            self.seq = self
                .seq
                .checked_add(1)
                .ok_or_else(|| Error::Protocol("tls record sequence exhausted".into()))?;
            // RFC 8446 §4.6.1 (Anti-Aparecium): transparently consume post-handshake
            // `NewSessionTicket` records while keeping AEAD sequence numbers in sync.
            if inner_type == HANDSHAKE && pt.first() == Some(&NEW_SESSION_TICKET) {
                skipped_nst += 1;
                if skipped_nst > MAX_CONSECUTIVE_NST {
                    return Err(Error::Protocol(
                        "too many consecutive NewSessionTicket records".into(),
                    ));
                }
                continue;
            }
            if inner_type != APPLICATION_DATA {
                return Err(Error::Protocol("unexpected inner content type".into()));
            }
            // Zero-copy: the decrypted plaintext Vec becomes Bytes and the frame payload
            // is a refcounted slice of it (no extra copy of the payload).
            return Frame::decode_from_bytes(bytes::Bytes::from(pt));
        }
    }
}

impl<R: AsyncRead + Unpin + Send> FrameRead for TlsFrameReader<R> {
    fn read_frame(&mut self) -> impl core::future::Future<Output = Result<Frame>> + Send {
        self.recv()
    }
}

impl<W: AsyncWrite + Unpin + Send> TlsFrameWriter<W> {
    /// Emit `count` realistic encrypted TLS 1.3 post-handshake `NewSessionTicket`
    /// records (RFC 8446 §4.6.1, ~239–275 wire bytes each) using the current application
    /// write key and advancing `self.seq` for each record.
    pub async fn send_new_session_ticket(&mut self, count: usize) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        for _ in 0..count {
            let nst = build_new_session_ticket();
            let rec = seal_record(self.suite, &self.key, &self.iv, self.seq, HANDSHAKE, &nst)
                .map_err(|_| Error::Protocol("tls nst seal".into()))?;
            self.seq = self
                .seq
                .checked_add(1)
                .ok_or_else(|| Error::Protocol("tls record sequence exhausted".into()))?;
            self.wire_bytes_written = self.wire_bytes_written.saturating_add(rec.len() as u64);
            self.inner.write_all(&rec).await.map_err(Error::Io)?;
        }
        self.inner.flush().await.map_err(Error::Io)?;
        Ok(())
    }

    async fn send(&mut self, frame: &Frame) -> Result<()> {
        let bytes = frame.encode();
        if bytes.len() > MAX_TLS_FRAME_ENCODE {
            return Err(Error::FrameTooLarge(bytes.len()));
        }
        let rec = seal_record(
            self.suite,
            &self.key,
            &self.iv,
            self.seq,
            APPLICATION_DATA,
            &bytes,
        )
        .map_err(|_| Error::Protocol("tls record seal".into()))?;
        // See the reader: never let the sequence wrap (nonce reuse). (L2)
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("tls record sequence exhausted".into()))?;
        self.wire_bytes_written = self.wire_bytes_written.saturating_add(rec.len() as u64);
        self.inner.write_all(&rec).await.map_err(Error::Io)?;
        self.inner.flush().await.map_err(Error::Io)?;
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin + Send> FrameWrite for TlsFrameWriter<W> {
    fn write_frame(
        &mut self,
        frame: &Frame,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        self.send(frame)
    }
}

/// Split a session's app keys into role-correct (reader, writer) over the given halves.
/// server: send=server_key, recv=client_key.  client: send=client_key, recv=server_key.
pub fn into_transport<R, W>(
    session: &TlsSession,
    role: leshiy_core::mux::Role,
    reader_half: R,
    writer_half: W,
) -> (TlsFrameReader<R>, TlsFrameWriter<W>) {
    let (send_key, send_iv, recv_key, recv_iv) = match role {
        leshiy_core::mux::Role::Server => (
            session.server_key.clone(),
            session.server_iv,
            session.client_key.clone(),
            session.client_iv,
        ),
        leshiy_core::mux::Role::Client => (
            session.client_key.clone(),
            session.client_iv,
            session.server_key.clone(),
            session.server_iv,
        ),
    };
    (
        TlsFrameReader {
            inner: reader_half,
            suite: session.suite,
            key: recv_key,
            iv: recv_iv,
            seq: 0,
            wire_bytes_read: 0,
        },
        TlsFrameWriter {
            inner: writer_half,
            suite: session.suite,
            key: send_key,
            iv: send_iv,
            seq: 0,
            wire_bytes_written: 0,
        },
    )
}

/// Per-record bound on the post-ClientHello handshake reads. After a valid authed ClientHello a
/// peer that stalls before sending its Finished (or a slow/hostile `dest` on the client side) must
/// be dropped, not held indefinitely — bounded only by the connection limiter otherwise.
const HANDSHAKE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Read one TLS record, bounded by [`HANDSHAKE_READ_TIMEOUT`]. A timeout maps to the same
/// `Malformed` path as a read error, so the caller treats a stalled peer like a broken one.
async fn read_record_deadlined<R>(
    reader: &mut R,
    what: &str,
) -> RealityResult<leshiy_tls::record::Record>
where
    R: AsyncRead + Unpin + Send,
{
    match tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, read_record(reader)).await {
        Ok(Ok(rec)) => Ok(rec),
        Ok(Err(_)) => Err(RealityError::Malformed(format!("reading {what}"))),
        Err(_) => Err(RealityError::Malformed(format!("{what} timed out"))),
    }
}

/// Drive the server handshake: send the flight, read the client Finished record,
/// return the session + the split halves ready for the app-data tunnel.
///
/// The caller has already read the ClientHello off the wire (to identify the connection)
/// and passes the split halves + the raw ClientHello bytes.
pub async fn establish_server<R, W>(
    mut reader: R,
    mut writer: W,
    client_hello: &[u8],
    dest_server_hello: &[u8],
    auth_key: &[u8; 32],
    cert: &ServerCert,
) -> RealityResult<(TlsSession, R, W)>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (sh_state, flight) = server_handshake(client_hello, dest_server_hello, auth_key, cert)?;
    writer.write_all(&flight).await.map_err(RealityError::Io)?;
    writer.flush().await.map_err(RealityError::Io)?;
    // read one record = the client's (encrypted) Finished (deadline-bounded: a client that stalls
    // after a valid ClientHello must not pin the accept task forever).
    let fin = read_record_deadlined(&mut reader, "client Finished").await?;
    let session = sh_state.finish(&fin.encode())?;
    Ok((session, reader, writer))
}

/// Drive the client handshake over split halves. The caller has ALREADY sent the
/// ClientHello on `writer`. Reads the server flight, runs client_handshake, sends the
/// client Finished, returns session+halves.
///
/// `mlkem_dk` is the ML-KEM-768 decapsulation key generated alongside the ClientHello;
/// it is used when the server selects group 0x11ec (X25519MLKEM768).
pub async fn establish_client<R, W>(
    mut reader: R,
    mut writer: W,
    client_hello: &[u8],
    ephemeral_priv: &[u8; 32],
    auth_key: &[u8; 32],
    mlkem_dk: &MlKemDecapKey,
) -> RealityResult<(TlsSession, R, W)>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    // read the server flight: plaintext SH record + one encrypted record. Read two records
    // and concatenate their raw bytes (client_handshake parses SH then the encrypted record).
    let sh_rec = read_record_deadlined(&mut reader, "SH record").await?;
    let enc_rec = read_record_deadlined(&mut reader, "encrypted flight record").await?;
    let mut flight = sh_rec.encode();
    flight.extend_from_slice(&enc_rec.encode());
    let out: ClientHandshakeOut =
        client_handshake(client_hello, &flight, ephemeral_priv, auth_key, mlkem_dk)?;
    writer
        .write_all(&out.client_finished_record)
        .await
        .map_err(RealityError::Io)?;
    writer.flush().await.map_err(RealityError::Io)?;
    Ok((out.session, reader, writer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_core::frame::{Frame, FrameType};
    use leshiy_core::transport::{FrameRead, FrameWrite};
    use leshiy_tls::tls13::suite::CipherSuite;

    #[tokio::test]
    async fn tls_transport_frame_roundtrip() {
        // shared app keys (as if from a TlsSession); writer=server side, reader=client side
        let suite = CipherSuite::Aes128GcmSha256;
        let s_key = vec![1u8; 16];
        let s_iv = [2u8; 12];
        let (a, b) = tokio::io::duplex(8192);
        let (ar, aw) = tokio::io::split(a);
        let (br, _bw) = tokio::io::split(b);
        // server writes with server key/seq; client reads with server key/seq
        let mut writer = TlsFrameWriter {
            inner: aw,
            suite,
            key: Zeroizing::new(s_key.clone()),
            iv: s_iv,
            seq: 0,
            wire_bytes_written: 0,
        };
        let mut reader = TlsFrameReader {
            inner: br,
            suite,
            key: Zeroizing::new(s_key.clone()),
            iv: s_iv,
            seq: 0,
            wire_bytes_read: 0,
        };
        let _ = (ar,); // silence unused

        for i in 0..3u8 {
            writer
                .write_frame(&Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: bytes::Bytes::from(vec![i; 10]),
                })
                .await
                .unwrap();
        }
        for i in 0..3u8 {
            let f = reader.read_frame().await.unwrap();
            assert_eq!(f.payload, vec![i; 10]); // seq advances correctly across frames
        }
    }

    #[tokio::test]
    async fn writer_errors_on_sequence_exhaustion() {
        // At seq == u64::MAX the next increment would wrap to 0 and reuse a
        // nonce. The writer must error instead of wrapping. (L2)
        let suite = CipherSuite::Aes128GcmSha256;
        let (a, _b) = tokio::io::duplex(8192);
        let (_ar, aw) = tokio::io::split(a);
        let mut writer = TlsFrameWriter {
            inner: aw,
            suite,
            key: Zeroizing::new(vec![1u8; 16]),
            iv: [2u8; 12],
            seq: u64::MAX,
            wire_bytes_written: 0,
        };
        let res = writer
            .write_frame(&Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: bytes::Bytes::from(vec![0u8; 4]),
            })
            .await;
        assert!(res.is_err(), "sequence exhaustion must error, not wrap");
    }

    #[tokio::test]
    async fn wrong_key_fails_to_read() {
        let suite = CipherSuite::Aes128GcmSha256;
        let (a, b) = tokio::io::duplex(8192);
        let (_ar, aw) = tokio::io::split(a);
        let (br, _bw) = tokio::io::split(b);
        let mut writer = TlsFrameWriter {
            inner: aw,
            suite,
            key: Zeroizing::new(vec![1u8; 16]),
            iv: [2u8; 12],
            seq: 0,
            wire_bytes_written: 0,
        };
        let mut reader = TlsFrameReader {
            inner: br,
            suite,
            key: Zeroizing::new(vec![9u8; 16]),
            iv: [2u8; 12],
            seq: 0,
            wire_bytes_read: 0,
        };
        writer
            .write_frame(&Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: bytes::Bytes::from(vec![5u8; 4]),
            })
            .await
            .unwrap();
        assert!(reader.read_frame().await.is_err());
    }

    #[tokio::test]
    async fn nst_records_are_transparently_skipped_and_seq_stays_in_sync() {
        let suite = CipherSuite::Aes128GcmSha256;
        let s_key = vec![3u8; 16];
        let s_iv = [4u8; 12];
        let (a, b) = tokio::io::duplex(16384);
        let (_ar, aw) = tokio::io::split(a);
        let (br, _bw) = tokio::io::split(b);

        let mut writer = TlsFrameWriter {
            inner: aw,
            suite,
            key: Zeroizing::new(s_key.clone()),
            iv: s_iv,
            seq: 0,
            wire_bytes_written: 0,
        };
        let mut reader = TlsFrameReader {
            inner: br,
            suite,
            key: Zeroizing::new(s_key),
            iv: s_iv,
            seq: 0,
            wire_bytes_read: 0,
        };

        writer.send_new_session_ticket(2).await.unwrap();
        assert_eq!(writer.seq, 2);
        assert!(
            (440..=560).contains(&writer.wire_bytes_written()),
            "expected two NST records ~220-280B each, got {} total",
            writer.wire_bytes_written()
        );

        writer
            .write_frame(&Frame {
                stream_id: 7,
                ftype: FrameType::Data as u8,
                payload: bytes::Bytes::from_static(b"after-nst"),
            })
            .await
            .unwrap();

        let got = reader.read_frame().await.unwrap();
        assert_eq!(got.stream_id, 7);
        assert_eq!(got.payload.as_ref(), b"after-nst");
        assert_eq!(reader.seq, 3);
        assert_eq!(reader.wire_bytes_read(), writer.wire_bytes_written());
    }

    #[test]
    fn nst_message_structure_and_size_are_realistic() {
        for _ in 0..8 {
            let nst = build_new_session_ticket();
            assert_eq!(nst[0], NEW_SESSION_TICKET);
            let declared = ((nst[1] as usize) << 16) | ((nst[2] as usize) << 8) | (nst[3] as usize);
            assert_eq!(declared + 4, nst.len());
            let wire_len = nst.len() + 1 + 16 + 5;
            assert!(
                (220..=280).contains(&wire_len),
                "expected wire NST record 220..=280B, got {wire_len}"
            );
        }
    }
}
