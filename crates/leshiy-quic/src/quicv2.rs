//! RFC 9369 QUIC version 2 (`0x6b3343cf`) support on top of `quinn 0.11` and `rustls 0.23`.
//!
//! `quinn-proto 0.11` ships `EndpointConfig::supported_versions` and `ClientConfig::version`,
//! while `rustls 0.23` already implements RFC 9369 key derivation (`rustls::quic::Version::V2`:
//! initial salt `0x0dede3def700a6db819381be6e269dcbf9bd2ed9`, labels `"quicv2 key"`, `"quicv2 iv"`,
//! `"quicv2 hp"`, `"quicv2 ku"`). However, `quinn-proto 0.11`'s built-in `QuicClientConfig` /
//! `QuicServerConfig` reject `0x6b3343cf` in `interpret_version`, and `quinn-proto`'s packet
//! codec uses QUICv1 long-header packet type bits (`Initial=0, 0-RTT=1, Handshake=2, Retry=3`)
//! rather than RFC 9369's rotated bits (`Initial=1, 0-RTT=2, Handshake=3, Retry=0`).
//!
//! This module bridges both gaps with zero `unsafe` code so wire traffic is 100% RFC 9369
//! compliant:
//! - [`QuicV2ClientConfig`] and [`QuicV2ServerConfig`] implement `quinn_proto::crypto` for both
//!   [`QUIC_VERSION_V2`] (`rustls::quic::Version::V2`) and [`QUIC_VERSION_V1`]
//!   (`rustls::quic::Version::V1`).
//! - [`V2PacketKey`] rotates outgoing QUICv2 long-header packet type bits (`+1 mod 4`) immediately
//!   before AEAD encryption so both wire bytes and the AEAD AAD match RFC 9369 §3.2, and restores
//!   the wire bits in the AAD on decryption.
//! - [`QuicV2UdpSocket`] translates inbound QUICv2 long-header type bits (`-1 mod 4`) across
//!   coalesced QUIC packets and GRO strides so `quinn-proto` dispatches Initial/0-RTT/Handshake/Retry
//!   packets accurately while leaving QUICv1, Version Negotiation, and 1-RTT short headers untouched.

use aes_gcm::{AeadInPlace, Aes128Gcm, KeyInit, Nonce, Tag};
use bytes::BytesMut;
use quinn::AsyncUdpSocket;
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{
        self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
        UnsupportedVersion,
    },
    transport_parameters::TransportParameters,
};
use rustls::{
    pki_types::{CertificateDer, ServerName},
    quic::{
        Connection as RustlsQuicConnection, HeaderProtectionKey, KeyChange,
        PacketKey as RustlsPacketKey, Secrets, Suite, Version,
    },
};
use std::{
    any::Any,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// QUIC version 1 (RFC 9000).
pub const QUIC_VERSION_V1: u32 = 0x0000_0001;

/// QUIC version 2 (RFC 9369) — rotates initial salt, HKDF labels, and long-header packet types,
/// defeating DPI/TSPU parsers that hardcode QUICv1 Initial decryption.
pub const QUIC_VERSION_V2: u32 = 0x6b33_43cf;

/// Supported QUIC versions advertised by `leshiy-quic` endpoints, in preference order.
pub const SUPPORTED_QUIC_VERSIONS: &[u32] = &[QUIC_VERSION_V2, QUIC_VERSION_V1];

const LONG_HEADER_FORM: u8 = 0x80;
const LONG_TYPE_MASK: u8 = 0x30;

// RFC 9001 §5.8 (QUICv1) Retry Integrity AEAD key and nonce.
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

// RFC 9369 §3.3.3 (QUICv2) Retry Integrity AEAD key and nonce.
const RETRY_INTEGRITY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
const RETRY_INTEGRITY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

// Draft-29..32 Retry Integrity AEAD key and nonce.
const RETRY_INTEGRITY_KEY_DRAFT: [u8; 16] = [
    0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c, 0xb9, 0x6b, 0xe1,
];
const RETRY_INTEGRITY_NONCE_DRAFT: [u8; 12] = [
    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
];

#[inline]
fn interpret_version(version: u32) -> Result<Version, UnsupportedVersion> {
    match version {
        QUIC_VERSION_V2 => Ok(Version::V2),
        QUIC_VERSION_V1 | 0xff00_0021..=0xff00_0022 => Ok(Version::V1),
        0xff00_001d..=0xff00_0020 => Ok(Version::V1Draft),
        _ => Err(UnsupportedVersion),
    }
}

#[inline]
fn to_rustls_side(side: Side) -> rustls::Side {
    match side {
        Side::Client => rustls::Side::Client,
        Side::Server => rustls::Side::Server,
    }
}

/// Rotate QUICv1 long-header packet type bits to RFC 9369 QUICv2 (`(ty + 1) mod 4`).
#[inline]
pub(crate) fn v1_to_v2_first_byte(first: u8) -> u8 {
    let ty = (first & LONG_TYPE_MASK) >> 4;
    let v2_ty = (ty + 1) & 0x03;
    (first & !LONG_TYPE_MASK) | (v2_ty << 4)
}

/// Rotate RFC 9369 QUICv2 long-header packet type bits to QUICv1 (`(ty + 3) mod 4`).
#[inline]
pub(crate) fn v2_to_v1_first_byte(first: u8) -> u8 {
    let ty = (first & LONG_TYPE_MASK) >> 4;
    let v1_ty = (ty + 3) & 0x03;
    (first & !LONG_TYPE_MASK) | (v1_ty << 4)
}

#[inline]
fn is_quicv2_long_header(buf: &[u8]) -> bool {
    buf.len() >= 5 && (buf[0] & LONG_HEADER_FORM) != 0 && buf[1..5] == QUIC_VERSION_V2.to_be_bytes()
}

/// Decode a QUIC variable-length integer (RFC 9000 §16), returning `(value, bytes_consumed)`.
fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Translate inbound RFC 9369 QUICv2 long-header packet type bits in-place so `quinn-proto`
/// recognizes Initial, 0-RTT, Handshake, and Retry packets. Walks coalesced packets within a
/// single UDP datagram and leaves QUICv1, Version Negotiation, and short headers untouched.
pub(crate) fn translate_quicv2_datagram_inbound(dgram: &mut [u8]) {
    let mut offset = 0usize;
    while offset < dgram.len() {
        let pkt = &mut dgram[offset..];
        // Short header (1-RTT) is always the trailing packet in a coalesced datagram (RFC 9000 §12.2).
        if pkt.is_empty() || (pkt[0] & LONG_HEADER_FORM) == 0 {
            break;
        }
        // Minimum Long Header: first(1) + version(4) + dcid_len(1) + scid_len(1) = 7 bytes.
        if pkt.len() < 7 {
            break;
        }
        let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
        if version != QUIC_VERSION_V2 {
            // QUICv1, Version Negotiation (0x0000_0000), or unknown version: do not modify.
            break;
        }

        let v2_type = (pkt[0] & LONG_TYPE_MASK) >> 4;
        pkt[0] = v2_to_v1_first_byte(pkt[0]);

        // Walk the invariant Long Header fields to locate any coalesced following packet.
        let mut pos = 5usize;
        let dcid_len = pkt[pos] as usize;
        pos = match pos.checked_add(1 + dcid_len) {
            Some(p) if p < pkt.len() => p,
            _ => break,
        };
        let scid_len = pkt[pos] as usize;
        pos = match pos.checked_add(1 + scid_len) {
            Some(p) if p <= pkt.len() => p,
            _ => break,
        };

        // RFC 9369 §3.2: v2_type 0 = Retry (cannot be coalesced with following packets).
        if v2_type == 0 {
            break;
        }
        // RFC 9369 §3.2: v2_type 1 = Initial (carries varint-prefixed token before payload length).
        if v2_type == 1 {
            let Some((token_len, consumed)) = decode_quic_varint(&pkt[pos..]) else {
                break;
            };
            let Ok(token_len) = usize::try_from(token_len) else {
                break;
            };
            pos = match pos
                .checked_add(consumed)
                .and_then(|p| p.checked_add(token_len))
            {
                Some(p) if p <= pkt.len() => p,
                _ => break,
            };
        }

        let Some((payload_len, consumed)) = decode_quic_varint(&pkt[pos..]) else {
            break;
        };
        let Ok(payload_len) = usize::try_from(payload_len) else {
            break;
        };
        let Some(packet_end) = pos
            .checked_add(consumed)
            .and_then(|p| p.checked_add(payload_len))
        else {
            break;
        };
        if packet_end == 0 || packet_end > pkt.len() {
            break;
        }
        offset += packet_end;
    }
}

/// [`AsyncUdpSocket`] wrapper that translates inbound RFC 9369 QUICv2 long-header packet types
/// for `quinn-proto` while preserving GSO, GRO, ECN, and fragmentation properties of the inner socket.
#[derive(Debug)]
pub(crate) struct QuicV2UdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
}

impl QuicV2UdpSocket {
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>) -> Self {
        Self { inner }
    }
}

impl AsyncUdpSocket for QuicV2UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(msgs)) => {
                for (m, buf) in meta.iter().zip(bufs.iter_mut()).take(msgs) {
                    let total = m.len.min(buf.len());
                    let stride = m.stride.max(1);
                    let mut offset = 0usize;
                    while offset < total {
                        let end = (offset + stride).min(total);
                        translate_quicv2_datagram_inbound(&mut buf[offset..end]);
                        offset = end;
                    }
                }
                Poll::Ready(Ok(msgs))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn initial_suite_from_provider(provider: &Arc<rustls::crypto::CryptoProvider>) -> Option<Suite> {
    provider
        .cipher_suites
        .iter()
        .find_map(|cs| match (cs.suite(), cs.tls13()) {
            (rustls::CipherSuite::TLS13_AES_128_GCM_SHA256, Some(suite)) => {
                Some(suite.quic_suite())
            }
            _ => None,
        })
        .flatten()
}

fn encode_transport_params(params: &TransportParameters) -> Vec<u8> {
    let mut bytes = Vec::new();
    params.write(&mut bytes);
    bytes
}

fn wrap_keys(keys: rustls::quic::Keys, is_v2: bool) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(V2HeaderKey(keys.local.header)),
            remote: Box::new(V2HeaderKey(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(V2PacketKey {
                inner: keys.local.packet,
                is_v2,
            }),
            remote: Box::new(V2PacketKey {
                inner: keys.remote.packet,
                is_v2,
            }),
        },
    }
}

fn derive_initial_keys(version: Version, dst_cid: ConnectionId, side: Side, suite: &Suite) -> Keys {
    let keys = suite.keys(&dst_cid, to_rustls_side(side), version);
    wrap_keys(keys, matches!(version, Version::V2))
}

fn retry_integrity_params(version: Version) -> ([u8; 12], [u8; 16]) {
    match version {
        Version::V1 => (RETRY_INTEGRITY_NONCE_V1, RETRY_INTEGRITY_KEY_V1),
        Version::V2 => (RETRY_INTEGRITY_NONCE_V2, RETRY_INTEGRITY_KEY_V2),
        Version::V1Draft => (RETRY_INTEGRITY_NONCE_DRAFT, RETRY_INTEGRITY_KEY_DRAFT),
        _ => (RETRY_INTEGRITY_NONCE_V1, RETRY_INTEGRITY_KEY_V1),
    }
}

struct V2HeaderKey(Box<dyn HeaderProtectionKey>);

impl HeaderKey for V2HeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.0
            .decrypt_in_place(
                &sample[..self.0.sample_len()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .expect("header protection decrypt sample length validated by quinn-proto");
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.0
            .encrypt_in_place(
                &sample[..self.0.sample_len()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .expect("header protection encrypt sample length validated by quinn-proto");
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct V2PacketKey {
    inner: Box<dyn RustlsPacketKey>,
    is_v2: bool,
}

impl PacketKey for V2PacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        if self.is_v2 && is_quicv2_long_header(&buf[..header_len]) {
            buf[0] = v1_to_v2_first_byte(buf[0]);
        }
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let tag_len = self.inner.tag_len();
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - tag_len);
        let tag = self
            .inner
            .encrypt_in_place(packet, &*header, payload)
            .expect("AEAD encrypt_in_place failed");
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = if self.is_v2 && is_quicv2_long_header(header) {
            if header.len() <= 128 {
                let mut wire_hdr = [0u8; 128];
                wire_hdr[..header.len()].copy_from_slice(header);
                wire_hdr[0] = v1_to_v2_first_byte(wire_hdr[0]);
                self.inner
                    .decrypt_in_place(packet, &wire_hdr[..header.len()], payload.as_mut())
                    .map_err(|_| CryptoError)?
                    .len()
            } else {
                let mut wire_hdr = header.to_vec();
                wire_hdr[0] = v1_to_v2_first_byte(wire_hdr[0]);
                self.inner
                    .decrypt_in_place(packet, &wire_hdr, payload.as_mut())
                    .map_err(|_| CryptoError)?
                    .len()
            }
        } else {
            self.inner
                .decrypt_in_place(packet, header, payload.as_mut())
                .map_err(|_| CryptoError)?
                .len()
        };
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.inner.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.inner.integrity_limit()
    }
}

struct QuicV2Session {
    version: Version,
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: RustlsQuicConnection,
    suite: Suite,
}

impl QuicV2Session {
    fn side(&self) -> Side {
        match self.inner {
            RustlsQuicConnection::Client(_) => Side::Client,
            RustlsQuicConnection::Server(_) => Side::Server,
        }
    }

    fn is_v2(&self) -> bool {
        matches!(self.version, Version::V2)
    }
}

impl Session for QuicV2Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        derive_initial_keys(self.version, *dst_cid, side, &self.suite)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(quinn::crypto::rustls::HandshakeData {
            protocol: self.inner.alpn_protocol().map(Into::into),
            server_name: match self.inner {
                RustlsQuicConnection::Client(_) => None,
                RustlsQuicConnection::Server(ref session) => session.server_name().map(Into::into),
            },
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|v| -> Box<dyn Any> {
            Box::new(
                v.iter()
                    .map(|c| c.clone().into_owned())
                    .collect::<Vec<CertificateDer<'static>>>(),
            )
        })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((
            Box::new(V2HeaderKey(keys.header)),
            Box::new(V2PacketKey {
                inner: keys.packet,
                is_v2: self.is_v2(),
            }),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self.inner {
            RustlsQuicConnection::Client(ref session) => Some(session.is_early_data_accepted()),
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.inner.read_hs(buf).map_err(|e| {
            if let Some(alert) = self.inner.alert() {
                TransportError {
                    code: TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: e.to_string(),
                }
            } else {
                TransportError {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: format!("TLS error: {e}"),
                }
            }
        })?;
        if !self.got_handshake_data {
            let have_server_name = match self.inner {
                RustlsQuicConnection::Client(_) => false,
                RustlsQuicConnection::Server(ref session) => session.server_name().is_some(),
            };
            if self.inner.alpn_protocol().is_some() || have_server_name || !self.is_handshaking() {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(buf) => match TransportParameters::read(self.side(), &mut io::Cursor::new(buf)) {
                Ok(params) => Ok(Some(params)),
                Err(e) => Err(e.into()),
            },
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(wrap_keys(keys, self.is_v2()))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        let is_v2 = self.is_v2();
        Some(KeyPair {
            local: Box::new(V2PacketKey {
                inner: keys.local,
                is_v2,
            }),
            remote: Box::new(V2PacketKey {
                inner: keys.remote,
                is_v2,
            }),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start_in_payload) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut pseudo_packet =
            Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + payload.len());
        pseudo_packet.push(orig_dst_cid.len() as u8);
        pseudo_packet.extend_from_slice(orig_dst_cid);
        let hdr_offset = pseudo_packet.len();
        pseudo_packet.extend_from_slice(header);
        if self.is_v2() && is_quicv2_long_header(&pseudo_packet[hdr_offset..]) {
            // QuicV2UdpSocket translated wire v2 Retry (0b00) to v1 Retry (0b11) for quinn-proto;
            // restore wire byte 0 for RFC 9369 §3.3.3 Retry Integrity Tag verification.
            pseudo_packet[hdr_offset] = v1_to_v2_first_byte(pseudo_packet[hdr_offset]);
        }
        let tag_start = pseudo_packet.len() + tag_start_in_payload;
        pseudo_packet.extend_from_slice(payload);

        let (nonce_bytes, key_bytes) = retry_integrity_params(self.version);
        let cipher = Aes128Gcm::new_from_slice(&key_bytes).expect("16-byte Retry AEAD key");
        let nonce = Nonce::from_slice(&nonce_bytes);
        let (aad, tag_bytes) = pseudo_packet.split_at(tag_start);
        let tag = Tag::from_slice(tag_bytes);
        let mut empty = [];
        cipher
            .decrypt_in_place_detached(nonce, aad, &mut empty, tag)
            .is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)?;
        Ok(())
    }
}

/// QUIC client crypto config supporting both RFC 9369 QUICv2 (`0x6b3343cf`) and QUICv1 (`0x00000001`).
pub(crate) struct QuicV2ClientConfig {
    inner: Arc<rustls::ClientConfig>,
    initial: Suite,
}

impl QuicV2ClientConfig {
    pub(crate) fn try_from_rustls(inner: rustls::ClientConfig) -> crate::Result<Self> {
        let inner = Arc::new(inner);
        let initial = initial_suite_from_provider(inner.crypto_provider()).ok_or_else(|| {
            crate::QuicError::Conn("no QUIC initial cipher suite (TLS13_AES_128_GCM_SHA256)".into())
        })?;
        Ok(Self { inner, initial })
    }
}

impl crypto::ClientConfig for QuicV2ClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let version = interpret_version(version)?;
        let sni = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        let conn = rustls::quic::ClientConnection::new(
            self.inner.clone(),
            version,
            sni,
            encode_transport_params(params),
        )
        .expect("rustls ClientConfig validated for TLS 1.3 QUIC");
        Ok(Box::new(QuicV2Session {
            version,
            got_handshake_data: false,
            next_secrets: None,
            inner: RustlsQuicConnection::Client(conn),
            suite: self.initial,
        }))
    }
}

/// QUIC server crypto config accepting both RFC 9369 QUICv2 (`0x6b3343cf`) and QUICv1 (`0x00000001`).
pub(crate) struct QuicV2ServerConfig {
    inner: Arc<rustls::ServerConfig>,
    initial: Suite,
}

impl QuicV2ServerConfig {
    pub(crate) fn try_from_rustls(inner: rustls::ServerConfig) -> crate::Result<Self> {
        let inner = Arc::new(inner);
        let initial = initial_suite_from_provider(inner.crypto_provider()).ok_or_else(|| {
            crate::QuicError::Conn("no QUIC initial cipher suite (TLS13_AES_128_GCM_SHA256)".into())
        })?;
        Ok(Self { inner, initial })
    }
}

impl crypto::ServerConfig for QuicV2ServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        let version = interpret_version(version)?;
        Ok(derive_initial_keys(
            version,
            *dst_cid,
            Side::Server,
            &self.initial,
        ))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let version = interpret_version(version).expect("initial_keys already validated version");
        let (nonce_bytes, key_bytes) = retry_integrity_params(version);

        let mut pseudo_packet = Vec::with_capacity(1 + orig_dst_cid.len() + packet.len());
        pseudo_packet.push(orig_dst_cid.len() as u8);
        pseudo_packet.extend_from_slice(orig_dst_cid);
        let hdr_offset = pseudo_packet.len();
        pseudo_packet.extend_from_slice(packet);
        if matches!(version, Version::V2) && is_quicv2_long_header(&pseudo_packet[hdr_offset..]) {
            pseudo_packet[hdr_offset] = v1_to_v2_first_byte(pseudo_packet[hdr_offset]);
        }

        let cipher = Aes128Gcm::new_from_slice(&key_bytes).expect("16-byte Retry AEAD key");
        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = cipher
            .encrypt_in_place_detached(nonce, &pseudo_packet, &mut [])
            .expect("AES-128-GCM tag generation failed");
        let mut result = [0u8; 16];
        result.copy_from_slice(tag.as_slice());
        result
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let version = interpret_version(version).expect("initial_keys already validated version");
        let conn = rustls::quic::ServerConnection::new(
            self.inner.clone(),
            version,
            encode_transport_params(params),
        )
        .expect("rustls ServerConfig validated for TLS 1.3 QUIC");
        Box::new(QuicV2Session {
            version,
            got_handshake_data: false,
            next_secrets: None,
            inner: RustlsQuicConnection::Server(conn),
            suite: self.initial,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_type_rotation_is_bijective_and_matches_rfc9369() {
        // RFC 9369 §3.2 mapping:
        // v1 Initial(0) <-> v2 Initial(1)
        // v1 0-RTT(1)   <-> v2 0-RTT(2)
        // v1 Handshake(2) <-> v2 Handshake(3)
        // v1 Retry(3)   <-> v2 Retry(0)
        for fixed_and_low in [0x40u8, 0x00, 0x43, 0x4f, 0x05] {
            for (v1_ty, v2_ty) in [(0u8, 1u8), (1, 2), (2, 3), (3, 0)] {
                let b_v1 = LONG_HEADER_FORM | (v1_ty << 4) | fixed_and_low;
                let b_v2 = LONG_HEADER_FORM | (v2_ty << 4) | fixed_and_low;
                assert_eq!(v1_to_v2_first_byte(b_v1), b_v2);
                assert_eq!(v2_to_v1_first_byte(b_v2), b_v1);
            }
        }
    }

    #[test]
    fn inbound_translation_handles_coalesced_v2_initial_handshake_and_1rtt() {
        let mut dgram = Vec::new();

        // Packet 1: QUICv2 Initial (v2_type = 0b01 -> byte0 = 0xD1), 4-byte dcid, 4-byte scid,
        // 0-byte token, 8-byte payload.
        let init_off = dgram.len();
        dgram.push(0xD1); // 1101_0001: Long, Fixed, v2 Initial (01), pn_len=1
        dgram.extend_from_slice(&QUIC_VERSION_V2.to_be_bytes());
        dgram.push(4);
        dgram.extend_from_slice(&[1, 2, 3, 4]);
        dgram.push(4);
        dgram.extend_from_slice(&[5, 6, 7, 8]);
        dgram.push(0); // token_len = 0
        dgram.push(8); // payload_len = 8
        dgram.extend_from_slice(&[0xAA; 8]);

        // Packet 2: QUICv2 Handshake (v2_type = 0b11 -> byte0 = 0xF2), 4-byte dcid, 4-byte scid,
        // 6-byte payload.
        let hs_off = dgram.len();
        dgram.push(0xF2); // 1111_0010: Long, Fixed, v2 Handshake (11), pn_len=2
        dgram.extend_from_slice(&QUIC_VERSION_V2.to_be_bytes());
        dgram.push(4);
        dgram.extend_from_slice(&[1, 2, 3, 4]);
        dgram.push(4);
        dgram.extend_from_slice(&[5, 6, 7, 8]);
        dgram.push(6); // payload_len = 6
        dgram.extend_from_slice(&[0xBB; 6]);

        // Packet 3: Short header (1-RTT) — must not be touched.
        let short_off = dgram.len();
        dgram.push(0x63); // 0110_0011: Short header
        dgram.extend_from_slice(&[0xCC; 10]);

        translate_quicv2_datagram_inbound(&mut dgram);

        // Initial translated from 0xD1 (0b01) -> 0xC1 (0b00)
        assert_eq!(dgram[init_off], 0xC1);
        // Handshake translated from 0xF2 (0b11) -> 0xE2 (0b10)
        assert_eq!(dgram[hs_off], 0xE2);
        // Short header untouched
        assert_eq!(dgram[short_off], 0x63);
    }

    #[test]
    fn inbound_translation_leaves_quicv1_and_version_negotiation_untouched() {
        let mut v1 = vec![0xC0];
        v1.extend_from_slice(&QUIC_VERSION_V1.to_be_bytes());
        v1.extend_from_slice(&[4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0, 4, 9, 9, 9, 9]);
        let orig_v1 = v1.clone();
        translate_quicv2_datagram_inbound(&mut v1);
        assert_eq!(v1, orig_v1);

        let mut vn = vec![0xD5, 0, 0, 0, 0, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8];
        let orig_vn = vn.clone();
        translate_quicv2_datagram_inbound(&mut vn);
        assert_eq!(vn, orig_vn);
    }

    #[test]
    fn inbound_translation_handles_truncated_packets_without_panicking() {
        for len in 0..16 {
            let mut pkt = vec![0xD0; len];
            if len >= 5 {
                pkt[1..5].copy_from_slice(&QUIC_VERSION_V2.to_be_bytes());
            }
            translate_quicv2_datagram_inbound(&mut pkt);
        }
    }

    #[test]
    fn decode_quic_varint_handles_all_widths() {
        assert_eq!(decode_quic_varint(&[0x25]), Some((37, 1)));
        assert_eq!(decode_quic_varint(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(
            decode_quic_varint(&[0x9d, 0x7f, 0x3e, 0x7d]),
            Some((494_878_333, 4))
        );
        assert_eq!(
            decode_quic_varint(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]),
            Some((151_288_809_941_952_652, 8))
        );
        assert_eq!(decode_quic_varint(&[0x7b]), None);
    }
}
