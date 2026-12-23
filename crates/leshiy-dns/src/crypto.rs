//! Session-level ChaCha20-Poly1305 AEAD encryption and sliding-window replay
//! protection for `leshiy-dns` tunnel packets.
//!
//! Wire layout (minimum 29 bytes overhead):
//! ```text
//! +----------------+------------+----------+----------+------------------------+
//! | session_id (4) |  seq (4)   | flags(1) |  ack (4) | ciphertext + tag (16)  |
//! +----------------+------------+----------+----------+------------------------+
//! |<--------------- 13-byte AAD -------------------->|
//! ```

use crate::error::{DnsError, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

/// Compact binary header length in bytes: `session_id (4) | seq (4) | flags (1) | ack (4)`.
pub const PACKET_HEADER_LEN: usize = 13;

/// Poly1305 authentication tag length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Total minimum wire overhead per encrypted DNS tunnel packet (`13 + 16 = 29` bytes).
pub const PACKET_OVERHEAD: usize = PACKET_HEADER_LEN + AEAD_TAG_LEN;

/// Tunnel packet carries a reliable data segment inside the encrypted payload.
pub const FLAG_DATA: u8 = 0x01;
/// Client poll / keepalive packet requesting queued downlink data.
pub const FLAG_POLL: u8 = 0x02;
/// Header `ack` carries a valid cumulative segment acknowledgment.
pub const FLAG_ACK: u8 = 0x04;
/// Graceful session teardown signal.
pub const FLAG_CLOSE: u8 = 0x08;
/// Hint that the sender has more queued segments immediately ready (suppresses poll backoff).
pub const FLAG_MORE: u8 = 0x10;
/// Session initialization / probe marker.
pub const FLAG_INIT: u8 = 0x20;

const HKDF_SALT_PREFIX: &[u8] = b"leshiy-dns-aead-v1\0";
const HKDF_INFO_C2S: &[u8] = b"leshiy-dns-c2s-chacha20poly1305";
const HKDF_INFO_S2C: &[u8] = b"leshiy-dns-s2c-chacha20poly1305";
const DIR_BYTE_C2S: u8 = 0x01;
const DIR_BYTE_S2C: u8 = 0x02;

/// Endpoint role used for directional key and nonce separation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoRole {
    Client,
    Server,
}

/// Compact 13-byte authenticated header prefixed to every tunnel packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketHeader {
    pub session_id: u32,
    /// Low 32 bits of the strictly monotonic per-packet `u64` AEAD nonce counter.
    pub seq: u32,
    pub flags: u8,
    /// Cumulative reliable segment sequence number acknowledged by the sender.
    pub ack: u32,
}

impl PacketHeader {
    pub fn encode(&self) -> [u8; PACKET_HEADER_LEN] {
        let mut out = [0u8; PACKET_HEADER_LEN];
        out[0..4].copy_from_slice(&self.session_id.to_be_bytes());
        out[4..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8] = self.flags;
        out[9..13].copy_from_slice(&self.ack.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < PACKET_HEADER_LEN {
            return Err(DnsError::InvalidPacket(format!(
                "packet header too short: {} bytes",
                buf.len()
            )));
        }
        Ok(Self {
            session_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            seq: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            flags: buf[8],
            ack: u32::from_be_bytes([buf[9], buf[10], buf[11], buf[12]]),
        })
    }

    /// Peek `session_id` from an unverified wire packet for server-side session demuxing.
    pub fn peek_session_id(buf: &[u8]) -> Result<u32> {
        if buf.len() < PACKET_OVERHEAD {
            return Err(DnsError::InvalidPacket(format!(
                "packet shorter than minimum overhead ({} < {PACKET_OVERHEAD})",
                buf.len()
            )));
        }
        Ok(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]))
    }
}

/// 1024-packet sliding-window replay filter with 32-bit -> 64-bit sequence reconstruction.
///
/// Always call [`check`](Self::check) before AEAD decryption and [`record`](Self::record)
/// **only after** Poly1305 verification succeeds so forged packets cannot advance the window.
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: [u64; Self::WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    const WORDS: usize = 16;
    /// Number of tracked sequence numbers in the sliding bitmap (`1024`).
    pub const WINDOW_SIZE: u64 = (Self::WORDS as u64) * 64;

    pub fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; Self::WORDS],
        }
    }

    /// Highest authenticated packet counter seen so far.
    pub fn highest(&self) -> Option<u64> {
        self.initialized.then_some(self.highest)
    }

    /// Reconstruct the full 64-bit packet counter from its low 32 wire bits relative
    /// to the current highest authenticated counter.
    pub fn reconstruct_seq(&self, seq32: u32) -> u64 {
        if !self.initialized {
            return u64::from(seq32);
        }
        let h = self.highest;
        let base = h & !0xFFFF_FFFF_u64;
        let s = u64::from(seq32);

        let mut best = base | s;
        let mut best_dist = best.abs_diff(h);

        if let Some(next_base) = base.checked_add(1u64 << 32) {
            let cand = next_base | s;
            let dist = cand.abs_diff(h);
            if dist < best_dist {
                best = cand;
                best_dist = dist;
            }
        }
        if base >= (1u64 << 32) {
            let prev_base = base - (1u64 << 32);
            let cand = prev_base | s;
            let dist = cand.abs_diff(h);
            if dist < best_dist {
                best = cand;
            }
        }
        best
    }

    /// Read-only check: returns `true` if `seq` has not been seen and is within the window.
    pub fn check(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.highest {
            return true;
        }
        let diff = self.highest - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    /// Record an authenticated `seq` in the sliding window.
    /// Returns `false` (without mutating) if `seq` is a replay or too old.
    pub fn record(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = [0u64; Self::WORDS];
            self.bitmap[0] = 1;
            return true;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= Self::WINDOW_SIZE {
                self.bitmap = [0u64; Self::WORDS];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                for i in (0..Self::WORDS).rev() {
                    if i < word_shift {
                        self.bitmap[i] = 0;
                    } else if bit_shift == 0 {
                        self.bitmap[i] = self.bitmap[i - word_shift];
                    } else {
                        let lo = self.bitmap[i - word_shift] << bit_shift;
                        let hi = if i > word_shift {
                            self.bitmap[i - word_shift - 1] >> (64 - bit_shift)
                        } else {
                            0
                        };
                        self.bitmap[i] = lo | hi;
                    }
                }
            }
            self.bitmap[0] |= 1;
            self.highest = seq;
            true
        } else {
            let diff = self.highest - seq;
            if diff >= Self::WINDOW_SIZE {
                return false;
            }
            let word = (diff / 64) as usize;
            let bit = diff % 64;
            let mask = 1u64 << bit;
            if (self.bitmap[word] & mask) != 0 {
                return false;
            }
            self.bitmap[word] |= mask;
            true
        }
    }
}

/// Per-session bidirectional ChaCha20-Poly1305 AEAD cipher state with HKDF-SHA256
/// key derivation, monotonic `u64` nonces, and sliding-window replay defense.
pub struct DnsSessionCrypto {
    session_id: u32,
    role: CryptoRole,
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_nonce: u64,
    rx_replay: ReplayWindow,
}

impl DnsSessionCrypto {
    /// Derive directional ChaCha20-Poly1305 session keys from `(psk, session_id)` via HKDF-SHA256.
    pub fn new(psk: &[u8], session_id: u32, role: CryptoRole) -> Result<Self> {
        if psk.is_empty() {
            return Err(DnsError::KeyDerivation);
        }
        let mut salt = Vec::with_capacity(HKDF_SALT_PREFIX.len() + 4);
        salt.extend_from_slice(HKDF_SALT_PREFIX);
        salt.extend_from_slice(&session_id.to_be_bytes());

        let hk = Hkdf::<Sha256>::new(Some(&salt), psk);
        let mut c2s_key = Zeroizing::new([0u8; 32]);
        let mut s2c_key = Zeroizing::new([0u8; 32]);
        hk.expand(HKDF_INFO_C2S, &mut c2s_key[..])
            .map_err(|_| DnsError::KeyDerivation)?;
        hk.expand(HKDF_INFO_S2C, &mut s2c_key[..])
            .map_err(|_| DnsError::KeyDerivation)?;

        let (tx_key, rx_key) = match role {
            CryptoRole::Client => (&c2s_key, &s2c_key),
            CryptoRole::Server => (&s2c_key, &c2s_key),
        };

        let tx_cipher = ChaCha20Poly1305::new(tx_key.as_slice().into());
        let rx_cipher = ChaCha20Poly1305::new(rx_key.as_slice().into());

        Ok(Self {
            session_id,
            role,
            tx_cipher,
            rx_cipher,
            tx_nonce: 1,
            rx_replay: ReplayWindow::new(),
        })
    }

    /// Derive session keys from an X25519 ECDH shared secret optionally bound to a `psk`.
    pub fn from_x25519(
        local_secret: &X25519StaticSecret,
        peer_public: &X25519PublicKey,
        psk: Option<&[u8]>,
        session_id: u32,
        role: CryptoRole,
    ) -> Result<Self> {
        let shared = local_secret.diffie_hellman(peer_public);
        let mut ikm = Zeroizing::new(Vec::with_capacity(32 + psk.map_or(0, <[u8]>::len)));
        ikm.extend_from_slice(shared.as_bytes());
        if let Some(extra) = psk {
            ikm.extend_from_slice(extra);
        }
        Self::new(&ikm, session_id, role)
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn role(&self) -> CryptoRole {
        self.role
    }

    pub fn next_tx_nonce(&self) -> u64 {
        self.tx_nonce
    }

    pub fn highest_rx_nonce(&self) -> Option<u64> {
        self.rx_replay.highest()
    }

    /// Encrypt `plaintext` with a fresh unique `u64` counter nonce, binding the 13-byte
    /// header (`session_id | seq | flags | ack`) as AAD.
    pub fn seal(&mut self, flags: u8, ack: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce_val = self.tx_nonce;
        self.tx_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or(DnsError::NonceExhausted)?;

        let header = PacketHeader {
            session_id: self.session_id,
            seq: nonce_val as u32,
            flags,
            ack,
        };
        let header_bytes = header.encode();
        let dir_byte = match self.role {
            CryptoRole::Client => DIR_BYTE_C2S,
            CryptoRole::Server => DIR_BYTE_S2C,
        };
        let nonce = make_nonce(dir_byte, nonce_val);

        let ciphertext = self
            .tx_cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &header_bytes,
                },
            )
            .map_err(|_| DnsError::CryptoAuthFailed)?;

        let mut out = Vec::with_capacity(PACKET_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Authenticate, replay-check, and decrypt an incoming DNS tunnel packet.
    ///
    /// On authentication failure the replay window is NOT modified.
    pub fn open(&mut self, packet: &[u8]) -> Result<(PacketHeader, Vec<u8>)> {
        if packet.len() < PACKET_OVERHEAD {
            return Err(DnsError::InvalidPacket(format!(
                "packet too short: {} < {PACKET_OVERHEAD}",
                packet.len()
            )));
        }

        let header = PacketHeader::decode(&packet[..PACKET_HEADER_LEN])?;
        if header.session_id != self.session_id {
            return Err(DnsError::SessionMismatch {
                expected: self.session_id,
                got: header.session_id,
            });
        }

        let full_seq = self.rx_replay.reconstruct_seq(header.seq);
        if !self.rx_replay.check(full_seq) {
            return Err(DnsError::ReplayDetected(full_seq));
        }

        let dir_byte = match self.role {
            CryptoRole::Client => DIR_BYTE_S2C,
            CryptoRole::Server => DIR_BYTE_C2S,
        };
        let nonce = make_nonce(dir_byte, full_seq);

        let plaintext = self
            .rx_cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &packet[PACKET_HEADER_LEN..],
                    aad: &packet[..PACKET_HEADER_LEN],
                },
            )
            .map_err(|_| DnsError::CryptoAuthFailed)?;

        // Commit to replay window only after Poly1305 verification succeeded.
        if !self.rx_replay.record(full_seq) {
            return Err(DnsError::ReplayDetected(full_seq));
        }

        Ok((header, plaintext))
    }
}

fn make_nonce(dir_byte: u8, counter: u64) -> Nonce {
    let mut raw = [0u8; 12];
    raw[0] = dir_byte;
    raw[4..12].copy_from_slice(&counter.to_be_bytes());
    *Nonce::from_slice(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn seal_open_bidirectional_and_reject_reflection() {
        let psk = b"super-secret-tier4-whitelist-key";
        let sid = 0xDEADBEEF;
        let mut client = DnsSessionCrypto::new(psk, sid, CryptoRole::Client).unwrap();
        let mut server = DnsSessionCrypto::new(psk, sid, CryptoRole::Server).unwrap();

        let c2s = client
            .seal(FLAG_DATA | FLAG_ACK, 42, b"ping-from-client")
            .unwrap();
        assert_eq!(c2s.len(), PACKET_OVERHEAD + b"ping-from-client".len());

        // Client cannot decrypt its own reflected packet (directional key separation).
        assert!(matches!(client.open(&c2s), Err(DnsError::CryptoAuthFailed)));

        let (hdr, pt) = server.open(&c2s).unwrap();
        assert_eq!(hdr.session_id, sid);
        assert_eq!(hdr.seq, 1);
        assert_eq!(hdr.flags, FLAG_DATA | FLAG_ACK);
        assert_eq!(hdr.ack, 42);
        assert_eq!(pt, b"ping-from-client");

        // Exact replay must be rejected.
        assert!(matches!(
            server.open(&c2s),
            Err(DnsError::ReplayDetected(1))
        ));

        // Server reply back to client.
        let s2c = server
            .seal(FLAG_DATA | FLAG_MORE, 1, b"pong-from-server")
            .unwrap();
        let (shdr, spt) = client.open(&s2c).unwrap();
        assert_eq!(shdr.flags, FLAG_DATA | FLAG_MORE);
        assert_eq!(shdr.ack, 1);
        assert_eq!(spt, b"pong-from-server");
    }

    #[test]
    fn header_tampering_fails_aead_and_does_not_poison_replay_window() {
        let psk = b"integrity-test-psk";
        let sid = 0x12345678;
        let mut client = DnsSessionCrypto::new(psk, sid, CryptoRole::Client).unwrap();
        let mut server = DnsSessionCrypto::new(psk, sid, CryptoRole::Server).unwrap();

        let valid = client.seal(FLAG_DATA, 7, b"important").unwrap();
        let mut forged = valid.clone();
        // Tamper with `seq` to huge number and flip `ack` bit.
        forged[4..8].copy_from_slice(&0x00FF_FFFF_u32.to_be_bytes());
        forged[12] ^= 0x01;
        assert!(matches!(
            server.open(&forged),
            Err(DnsError::CryptoAuthFailed)
        ));
        assert_eq!(server.highest_rx_nonce(), None);

        // Original valid packet MUST still be accepted cleanly.
        let (hdr, pt) = server.open(&valid).unwrap();
        assert_eq!(hdr.ack, 7);
        assert_eq!(pt, b"important");
    }

    #[test]
    fn replay_window_handles_out_of_order_and_large_jumps() {
        let mut win = ReplayWindow::new();
        assert!(win.record(5));
        assert!(!win.record(5));
        assert!(win.record(3));
        assert!(win.record(0));
        assert!(!win.record(3));
        assert!(win.record(70)); // shift across word boundary (65 bits)
        assert!(!win.record(5));
        assert!(!win.record(0));
        assert!(win.record(69));
        assert!(win.record(6));
        assert!(!win.record(6));

        // Jump past full 1024-bit window
        assert!(win.record(2000));
        assert!(!win.check(2000 - ReplayWindow::WINDOW_SIZE));
        assert!(win.check(2000 - ReplayWindow::WINDOW_SIZE + 1));
        assert!(win.record(2000 - ReplayWindow::WINDOW_SIZE + 1));
        assert!(!win.record(2000 - ReplayWindow::WINDOW_SIZE + 1));
    }

    #[test]
    fn replay_window_reconstructs_32bit_epoch_wraparound() {
        let mut win = ReplayWindow::new();
        let near_wrap = 0xFFFF_FFFE_u64;
        assert!(win.record(near_wrap));
        assert_eq!(win.reconstruct_seq(0xFFFF_FFFF), 0xFFFF_FFFF);
        assert!(win.record(0xFFFF_FFFF));
        assert_eq!(win.reconstruct_seq(0), 0x1_0000_0000);
        assert!(win.record(0x1_0000_0000));
        assert_eq!(win.reconstruct_seq(0xFFFF_FFFD), 0xFFFF_FFFD);
        assert!(win.record(0xFFFF_FFFD));
    }

    #[test]
    fn x25519_key_derivation_roundtrip() {
        let c_sec = X25519StaticSecret::random_from_rng(OsRng);
        let s_sec = X25519StaticSecret::random_from_rng(OsRng);
        let c_pub = X25519PublicKey::from(&c_sec);
        let s_pub = X25519PublicKey::from(&s_sec);

        let mut c =
            DnsSessionCrypto::from_x25519(&c_sec, &s_pub, Some(b"psk"), 99, CryptoRole::Client)
                .unwrap();
        let mut s =
            DnsSessionCrypto::from_x25519(&s_sec, &c_pub, Some(b"psk"), 99, CryptoRole::Server)
                .unwrap();

        let pkt = c.seal(FLAG_INIT, 0, b"ecdh-bound").unwrap();
        let (_, pt) = s.open(&pkt).unwrap();
        assert_eq!(pt, b"ecdh-bound");
    }
}
