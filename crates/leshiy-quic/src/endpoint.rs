//! quinn endpoint construction: BBR server + client with RFC 9369 QUICv2 (`0x6b3343cf`) default,
//! transparent QUICv1 (`0x00000001`) fallback, adaptive transport profiles, and SHA-256 cert pinning
//! or webpki roots.

use crate::Result;
use crate::quicv2::{QuicV2ClientConfig, QuicV2ServerConfig, QuicV2UdpSocket};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::{Endpoint, EndpointConfig, ServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub use crate::quicv2::{QUIC_VERSION_V1, QUIC_VERSION_V2, SUPPORTED_QUIC_VERSIONS};

/// Adaptive QUIC transport profile controlling idle timeout and keepalive cadence (all using BBR).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum QuicTransportProfile {
    /// General browsing and streaming: BBR, 45s idle timeout, 25s keepalive.
    #[default]
    Balanced,
    /// Low-latency real-time calls and gaming: BBR, 30s idle timeout, 15s keepalive.
    Interactive,
    /// Mobile battery-saving doze mode: BBR, 120s idle timeout, keepalive disabled so the radio
    /// modem is not woken periodically while idle.
    MobileDoze,
}

impl QuicTransportProfile {
    /// Maximum idle duration before tearing down a quiet QUIC connection.
    pub const fn idle_timeout(self) -> Duration {
        match self {
            Self::Balanced => Duration::from_secs(45),
            Self::Interactive => Duration::from_secs(30),
            Self::MobileDoze => Duration::from_secs(120),
        }
    }

    /// Periodic PING keepalive cadence (`None` disables keepalive PINGs, e.g. in [`Self::MobileDoze`]).
    pub const fn keep_alive_interval(self) -> Option<Duration> {
        match self {
            Self::Balanced => Some(Duration::from_secs(25)),
            Self::Interactive => Some(Duration::from_secs(15)),
            Self::MobileDoze => None,
        }
    }
}

/// Adopted Phase 08 per-stream QUIC receive window (2 MiB).
///
/// Release A-B-B-A at 210 ms RTT (8 MiB, 2 blocks x 5 runs): +16.6% DL / +15.5% UL vs Q0 (1.25 MB),
/// +6.5% on 4 concurrent streams, lower concurrent probe latency (298.1 ms vs 307.9 ms), lower CPU,
/// and zero VmRSS growth (whereas 4 MiB regressed 4-stream probe latency to 406.7 ms).
pub const DEFAULT_QUIC_STREAM_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024;
/// Adopted Phase 08 bounded connection-level QUIC receive window (16 MiB).
///
/// Explicitly bounds total buffered receive bytes per connection (Quinn's upstream default is
/// `VarInt::MAX` = unbounded) so high concurrent stream counts cannot exhaust RAM on a 2 GiB
/// `small` VPS.
pub const DEFAULT_QUIC_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
/// Adopted default concurrent bidirectional QUIC stream ceiling per connection (`512`).
///
/// Replaces Quinn's upstream default of `100`, which is quickly saturated on desktop TUN sessions
/// where browser tabs, OS services, and background apps routinely hold 110–140 simultaneous TCP
/// `CONNECT` and `CONNECT-UDP` streams open. Memory stays strictly bounded by
/// [`DEFAULT_QUIC_RECEIVE_WINDOW`] (16 MiB per connection) and server egress semaphores.
pub const DEFAULT_QUIC_MAX_CONCURRENT_BIDI_STREAMS: u32 = 512;
/// Adopted Phase 08 best-effort UDP socket receive buffer (`SO_RCVBUF`, 2 MiB).
///
/// Eliminated 100% of loopback burst `RcvbufErrors` (13 -> 0 across 5 runs) and improved 210 ms
/// 4-stream throughput (+4.0%) without RSS or latency regression; OS clamping/errors are tolerated.
pub const DEFAULT_QUIC_UDP_RECV_BUFFER_SIZE: usize = 2 * 1024 * 1024;
/// Adopted live-telemetry best-effort UDP socket send buffer (`SO_SNDBUF`, 2 MiB).
///
/// Live Nuxblur SpeedLab runs at 226 Mbps sustained QUIC recorded `udp_rcvbuf_errors = 0` with
/// 2 MiB `SO_RCVBUF` while `udp_sndbuf_errors = 1126` under the OS default `SO_SNDBUF`. Requesting
/// 2 MiB `SO_SNDBUF` mirrors `SO_RCVBUF`; OS clamping/errors are tolerated and [`QuicTuningConfig::baseline_q0`]
/// keeps `None` for controlled A/B rollback.
pub const DEFAULT_QUIC_UDP_SEND_BUFFER_SIZE: usize = 2 * 1024 * 1024;

/// Optional QUIC flow-control and UDP socket buffer tuning (`AEGIS-FIX-PLAN-RU.md` §7.3 & §8).
///
/// - [`Self::default`] / [`Self::baseline_q0`] leaves every field `None` (exact upstream Quinn
///   0.11.9 + OS defaults) for A/B experiments and instant rollback.
/// - [`Self::aegis_default`] applies the experimentally justified defaults (2 MiB stream
///   window, 16 MiB bounded connection receive window, 512 max concurrent bidirectional streams,
///   2 MiB best-effort `SO_RCVBUF`, 2 MiB best-effort `SO_SNDBUF`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicTuningConfig {
    /// Optional per-stream QUIC receive window in bytes (`TransportConfig::stream_receive_window`).
    pub stream_receive_window: Option<u32>,
    /// Optional connection-level QUIC receive window in bytes (`TransportConfig::receive_window`).
    /// Strongly recommended whenever raising `stream_receive_window` or `max_concurrent_bidi_streams`
    /// so concurrent streams cannot multiply memory unboundedly on a 2 GiB VPS.
    pub receive_window: Option<u32>,
    /// Optional per-connection QUIC send window in bytes (`TransportConfig::send_window`).
    pub send_window: Option<u64>,
    /// Optional maximum concurrent bidirectional streams per connection
    /// (`TransportConfig::max_concurrent_bidi_streams`).
    pub max_concurrent_bidi_streams: Option<u32>,
    /// Optional `SO_RCVBUF` request (bytes) on the underlying UDP socket.
    pub udp_recv_buffer_size: Option<usize>,
    /// Optional `SO_SNDBUF` request (bytes) on the underlying UDP socket.
    pub udp_send_buffer_size: Option<usize>,
}

impl QuicTuningConfig {
    /// Unmodified upstream Quinn 0.11.9 + OS defaults (Q0 baseline).
    pub const fn baseline_q0() -> Self {
        Self {
            stream_receive_window: None,
            receive_window: None,
            send_window: None,
            max_concurrent_bidi_streams: None,
            udp_recv_buffer_size: None,
            udp_send_buffer_size: None,
        }
    }

    /// Experimentally justified production defaults: 2 MiB per-stream receive window,
    /// 16 MiB bounded connection receive window, 512 concurrent bidirectional streams,
    /// 2 MiB best-effort `SO_RCVBUF`, and 2 MiB best-effort `SO_SNDBUF` (Quinn default
    /// 10 MB `send_window`).
    pub const fn aegis_default() -> Self {
        Self {
            stream_receive_window: Some(DEFAULT_QUIC_STREAM_RECEIVE_WINDOW),
            receive_window: Some(DEFAULT_QUIC_RECEIVE_WINDOW),
            send_window: None,
            max_concurrent_bidi_streams: Some(DEFAULT_QUIC_MAX_CONCURRENT_BIDI_STREAMS),
            udp_recv_buffer_size: Some(DEFAULT_QUIC_UDP_RECV_BUFFER_SIZE),
            udp_send_buffer_size: Some(DEFAULT_QUIC_UDP_SEND_BUFFER_SIZE),
        }
    }

    /// Override maximum concurrent bidirectional streams per connection (`None` keeps Quinn's
    /// upstream default of 100 for A/B experiments).
    pub const fn with_max_concurrent_bidi_streams(mut self, max_streams: Option<u32>) -> Self {
        self.max_concurrent_bidi_streams = max_streams;
        self
    }

    /// Override `SO_RCVBUF` request (bytes) on the underlying UDP socket.
    pub const fn with_udp_recv_buffer_size(mut self, bytes: Option<usize>) -> Self {
        self.udp_recv_buffer_size = bytes;
        self
    }

    /// Override `SO_SNDBUF` request (bytes) on the underlying UDP socket (`None` keeps OS default
    /// for controlled A/B experiments, M6).
    pub const fn with_udp_send_buffer_size(mut self, bytes: Option<usize>) -> Self {
        self.udp_send_buffer_size = bytes;
        self
    }
}

fn bbr_transport_for(
    profile: QuicTransportProfile,
    tuning: QuicTuningConfig,
) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    // `try_from` only fails for a duration exceeding quinn's varint ceiling — impossible for our
    // bounded profile constants (30s..120s).
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(profile.idle_timeout())
            .expect("profile idle timeout is a valid QUIC idle timeout"),
    ));
    transport.keep_alive_interval(profile.keep_alive_interval());
    if let Some(stream_win) = tuning.stream_receive_window {
        transport.stream_receive_window(quinn::VarInt::from_u32(stream_win));
    }
    if let Some(conn_win) = tuning.receive_window {
        transport.receive_window(quinn::VarInt::from_u32(conn_win));
    }
    if let Some(send_win) = tuning.send_window {
        transport.send_window(send_win);
    }
    if let Some(max_bidi) = tuning.max_concurrent_bidi_streams {
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(max_bidi));
    }
    Arc::new(transport)
}

fn quic_endpoint_config() -> EndpointConfig {
    let mut ep_cfg = EndpointConfig::default();
    ep_cfg.supported_versions(SUPPORTED_QUIC_VERSIONS.to_vec());
    ep_cfg
}

/// How the client verifies the server's TLS certificate.
#[derive(Clone)]
pub enum CertVerification {
    /// Verify against the Mozilla webpki roots (SNI is threaded via `ep.connect` call-site).
    Roots,
    /// Trust exactly the cert whose end-entity DER SHA-256 equals this pin (self-signed self-host).
    Pinned([u8; 32]),
}

/// Compute the SHA-256 digest of a certificate DER encoding.
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(der);
    h.finalize().into()
}

/// Server endpoint with BBR congestion control accepting both QUICv2 (`0x6b3343cf`) and
/// QUICv1 (`0x00000001`), using [`QuicTransportProfile::Balanced`].
pub fn server_endpoint(
    listen: std::net::SocketAddr,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Endpoint> {
    server_endpoint_with_profile(listen, certs, key, QuicTransportProfile::default())
}

/// Server endpoint with BBR congestion control accepting both QUICv2 (`0x6b3343cf`) and
/// QUICv1 (`0x00000001`), configured with the specified [`QuicTransportProfile`].
pub fn server_endpoint_with_profile(
    listen: std::net::SocketAddr,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    profile: QuicTransportProfile,
) -> Result<Endpoint> {
    let (ep, _audit) = server_endpoint_with_tuning(
        listen,
        certs,
        key,
        profile,
        QuicTuningConfig::aegis_default(),
    )?;
    Ok(ep)
}

/// Server endpoint with BBR congestion control accepting both QUICv2 (`0x6b3343cf`) and
/// QUICv1 (`0x00000001`), using [`QuicTransportProfile::Balanced`] and returning the pre/post-wrap
/// [`crate::stats::UdpSocketBuffers`] audit (M6).
pub fn server_endpoint_with_audit(
    listen: std::net::SocketAddr,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(Endpoint, crate::stats::UdpSocketBuffers)> {
    server_endpoint_with_tuning(
        listen,
        certs,
        key,
        QuicTransportProfile::default(),
        QuicTuningConfig::aegis_default(),
    )
}

/// Server endpoint with explicit [`QuicTuningConfig`] and pre/post-wrap [`crate::stats::UdpSocketBuffers`]
/// readback for Phase 07/08 diagnostics and experiments.
pub fn server_endpoint_with_tuning(
    listen: std::net::SocketAddr,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    profile: QuicTransportProfile,
    tuning: QuicTuningConfig,
) -> Result<(Endpoint, crate::stats::UdpSocketBuffers)> {
    server_endpoint_with_limits(listen, certs, key, profile, tuning, None)
}

/// Server endpoint with explicit [`QuicTuningConfig`], optional pre-accept `max_incoming` bound
/// (H4, replacing Quinn's 65536 / 100 MiB default on small VPS nodes), and pre/post-wrap
/// [`crate::stats::UdpSocketBuffers`] audit (M6).
pub fn server_endpoint_with_limits(
    listen: std::net::SocketAddr,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    profile: QuicTransportProfile,
    tuning: QuicTuningConfig,
    max_incoming: Option<usize>,
) -> Result<(Endpoint, crate::stats::UdpSocketBuffers)> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let mut tls = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| crate::QuicError::Conn(format!("server tls: {e}")))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| crate::QuicError::Conn(format!("server cert: {e}")))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // 0-RTT is left DISABLED (rustls default). The CONNECT / CONNECT-UDP requests carried over
    // this transport are non-idempotent (they dial egress and consume the user's data cap), and
    // TLS 1.3 / QUIC early data is replayable within the ticket window. Accepting it would let a
    // credential-holder replay a captured 0-RTT flight to amplify egress dials, and let an on-path
    // adversary replay a victim's flight to burn their data cap — both without any crypto break
    // (H4). Enabling it later requires gating non-idempotent requests behind a replay cache.
    tls.max_early_data_size = 0;
    let quic_crypto = QuicV2ServerConfig::try_from_rustls(tls)?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(bbr_transport_for(profile, tuning));
    if let Some(limit) = max_incoming {
        let bounded = limit.max(1);
        // Bound Quinn's pre-accept `Incoming` table & buffers proportionally to ResourceProfile so
        // an unauthenticated Initial flood cannot chew 100 MiB before `accept()` sees it (H4).
        const PER_INCOMING_BUF_BYTES: u64 = 256 * 1024;
        const MAX_TOTAL_INCOMING_BUF_BYTES: u64 = 16 * 1024 * 1024;
        cfg.max_incoming(bounded);
        cfg.incoming_buffer_size(PER_INCOMING_BUF_BYTES);
        cfg.incoming_buffer_size_total(
            (bounded as u64)
                .saturating_mul(PER_INCOMING_BUF_BYTES)
                .min(MAX_TOTAL_INCOMING_BUF_BYTES),
        );
    }
    // Build the UDP socket ourselves so a v6 wildcard is dual-stack (accepts
    // IPv4 clients as v4-mapped), wrap it for RFC 9369 QUICv2 inbound type translation,
    // then hand it to quinn via Endpoint::new_with_abstract_socket.
    let (socket, pre_audit) = server_udp_socket(listen, tuning)?;
    let probe_sock = socket.try_clone().ok();
    let runtime = quinn::default_runtime()
        .ok_or_else(|| crate::QuicError::Conn("no async runtime".into()))?;
    let async_socket = runtime.wrap_udp_socket(socket)?;
    let audit = match probe_sock {
        Some(ref p) => crate::stats::read_after_wrap(p, pre_audit),
        None => pre_audit,
    };
    let v2_socket = Arc::new(QuicV2UdpSocket::new(async_socket));
    let ep =
        Endpoint::new_with_abstract_socket(quic_endpoint_config(), Some(cfg), v2_socket, runtime)?;
    Ok((ep, audit))
}

/// Bind the QUIC/UDP server socket. For a v6 wildcard/literal (`[::]`), enable
/// dual-stack (`IPV6_V6ONLY=false`) so the one socket also serves IPv4 clients as
/// v4-mapped; a v4 literal binds v4-only.
fn server_udp_socket(
    listen: SocketAddr,
    tuning: QuicTuningConfig,
) -> Result<(std::net::UdpSocket, crate::stats::UdpSocketBuffers)> {
    let domain = if listen.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|e| crate::QuicError::Conn(format!("udp socket: {e}")))?;
    if listen.is_ipv6() {
        sock.set_only_v6(false)
            .map_err(|e| crate::QuicError::Conn(format!("IPV6_V6ONLY(false): {e}")))?;
    }
    sock.set_reuse_address(true).ok();
    let audit = crate::stats::configure_and_read_before_wrap(
        &sock,
        listen.is_ipv6(),
        tuning.udp_recv_buffer_size,
        tuning.udp_send_buffer_size,
    );
    sock.bind(&listen.into())
        .map_err(|e| crate::QuicError::Conn(format!("bind {listen}: {e}")))?;
    Ok((sock.into(), audit))
}

/// Wildcard client bind matching the family of the QUIC server target: a v4 UDP
/// socket cannot reach a v6 server endpoint (and vice versa), so the client
/// socket must be bound in the target's address family.
fn client_bind_wildcard(target: SocketAddr) -> SocketAddr {
    if target.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    }
}

fn client_udp_socket(
    bind_addr: SocketAddr,
    tuning: QuicTuningConfig,
) -> Result<(std::net::UdpSocket, crate::stats::UdpSocketBuffers)> {
    let domain = if bind_addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|e| crate::QuicError::Conn(format!("client udp socket: {e}")))?;
    if bind_addr.is_ipv6() {
        sock.set_only_v6(false).ok();
    }
    let audit = crate::stats::configure_and_read_before_wrap(
        &sock,
        bind_addr.is_ipv6(),
        tuning.udp_recv_buffer_size,
        tuning.udp_send_buffer_size,
    );
    sock.bind(&bind_addr.into())
        .map_err(|e| crate::QuicError::Conn(format!("client bind {bind_addr}: {e}")))?;
    Ok((sock.into(), audit))
}

/// Build a [`quinn::ClientConfig`] targeting an explicit QUIC protocol `version`
/// ([`QUIC_VERSION_V2`] or [`QUIC_VERSION_V1`]) and [`QuicTransportProfile`].
///
/// Useful with [`Endpoint::connect_with`] when falling back from QUICv2 to QUICv1 on a legacy
/// server.
pub fn client_config_with_version(
    verification: CertVerification,
    profile: QuicTransportProfile,
    version: u32,
) -> Result<quinn::ClientConfig> {
    client_config_with_version_and_tuning(
        verification,
        profile,
        version,
        QuicTuningConfig::aegis_default(),
    )
}

/// Build a [`quinn::ClientConfig`] with explicit [`QuicTuningConfig`].
pub fn client_config_with_version_and_tuning(
    verification: CertVerification,
    profile: QuicTransportProfile,
    version: u32,
    tuning: QuicTuningConfig,
) -> Result<quinn::ClientConfig> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let builder = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| crate::QuicError::Conn(format!("client tls: {e}")))?;
    let mut crypto = match verification {
        CertVerification::Roots => {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        CertVerification::Pinned(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier { pin }))
            .with_no_client_auth(),
    };
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = QuicV2ClientConfig::try_from_rustls(crypto)?;
    let mut ccfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    ccfg.transport_config(bbr_transport_for(profile, tuning));
    ccfg.version(version);
    Ok(ccfg)
}

/// Client endpoint using the specified certificate verification strategy and transport profile,
/// defaulting to QUICv2 (`0x6b3343cf`) while supporting QUICv1 (`0x00000001`) fallback on the
/// same endpoint via [`client_config_with_version`].
pub fn client_endpoint_with_profile(
    verification: CertVerification,
    target: SocketAddr,
    profile: QuicTransportProfile,
) -> Result<Endpoint> {
    let (ep, _audit) = client_endpoint_with_tuning(
        verification,
        target,
        profile,
        QuicTuningConfig::aegis_default(),
    )?;
    Ok(ep)
}

/// Client endpoint with explicit [`QuicTuningConfig`] and pre/post-wrap [`crate::stats::UdpSocketBuffers`]
/// readback for Phase 07/08 diagnostics and experiments.
pub fn client_endpoint_with_tuning(
    verification: CertVerification,
    target: SocketAddr,
    profile: QuicTransportProfile,
    tuning: QuicTuningConfig,
) -> Result<(Endpoint, crate::stats::UdpSocketBuffers)> {
    let (socket, pre_audit) = client_udp_socket(client_bind_wildcard(target), tuning)?;
    let probe_sock = socket.try_clone().ok();
    let runtime = quinn::default_runtime()
        .ok_or_else(|| crate::QuicError::Conn("no async runtime".into()))?;
    let async_socket = runtime.wrap_udp_socket(socket)?;
    let audit = match probe_sock {
        Some(ref p) => crate::stats::read_after_wrap(p, pre_audit),
        None => pre_audit,
    };
    let v2_socket = Arc::new(QuicV2UdpSocket::new(async_socket));
    let mut ep =
        Endpoint::new_with_abstract_socket(quic_endpoint_config(), None, v2_socket, runtime)?;
    let ccfg =
        client_config_with_version_and_tuning(verification, profile, QUIC_VERSION_V2, tuning)?;
    ep.set_default_client_config(ccfg);
    Ok((ep, audit))
}

/// Client endpoint using the specified certificate verification strategy and default
/// [`QuicTransportProfile::Balanced`], preferring QUICv2 (`0x6b3343cf`), with its UDP
/// socket bound in the same address family as `target`.
pub fn client_endpoint(verification: CertVerification, target: SocketAddr) -> Result<Endpoint> {
    client_endpoint_with_profile(verification, target, QuicTransportProfile::default())
}

/// A [`rustls::client::danger::ServerCertVerifier`] that accepts exactly the cert whose
/// end-entity DER SHA-256 matches the stored pin.
///
/// # Security
/// This verifier skips CA-chain, hostname, and expiry checks (appropriate for a self-signed cert
/// that is pinned out-of-band). It DOES verify the TLS handshake signatures, proving that the
/// server possesses the pinned cert's private key. Blanket-accepting signatures without
/// verification would be an authentication bypass.
#[derive(Debug)]
struct PinnedVerifier {
    pin: [u8; 32],
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer,
        _intermediates: &[CertificateDer],
        _server_name: &rustls::pki_types::ServerName,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if cert_sha256(end_entity.as_ref()) == self.pin {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate pin mismatch".into()))
        }
    }

    // CRITICAL: still verify the handshake signatures (proves the server holds the pinned
    // cert's private key); we only skip CA-chain / hostname / expiry (fine — we pinned the
    // exact cert).
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    fn test_self_signed() -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        [u8; 32],
    ) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let pin = cert_sha256(cert_der.as_ref());
        let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
        (vec![cert_der], key_der, pin)
    }

    /// Spawn a transparent UDP forwarder that records the first byte and 4-byte QUIC version of
    /// every Long Header packet observed on the wire in both directions.
    async fn spawn_wire_capture_proxy(
        upstream: SocketAddr,
    ) -> (SocketAddr, Arc<Mutex<Vec<(bool, u8, u32)>>>) {
        let proxy = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let captured: Arc<Mutex<Vec<(bool, u8, u32)>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();

        tokio::spawn(async move {
            let mut client_addr: Option<SocketAddr> = None;
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = proxy.recv_from(&mut buf).await else {
                    break;
                };
                let from_client = from != upstream;
                if from_client {
                    client_addr = Some(from);
                }
                if n >= 5 && (buf[0] & 0x80) != 0 {
                    let ver = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                    captured_clone
                        .lock()
                        .unwrap()
                        .push((from_client, buf[0], ver));
                }
                let dst = if from_client {
                    upstream
                } else if let Some(cli) = client_addr {
                    cli
                } else {
                    continue;
                };
                let _ = proxy.send_to(&buf[..n], dst).await;
            }
        });

        (proxy_addr, captured)
    }

    /// Build a legacy QUICv1-only quinn server using quinn's stock `QuicServerConfig` (does NOT
    /// support `0x6b3343cf`), simulating an un-upgraded peer to test transparent v2 -> v1 fallback.
    fn legacy_v1_only_server_endpoint(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Endpoint {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let mut tls = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
        Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    #[test]
    fn transport_profile_timings_match_spec() {
        assert_eq!(
            QuicTransportProfile::default(),
            QuicTransportProfile::Balanced
        );

        assert_eq!(
            QuicTransportProfile::Balanced.idle_timeout(),
            Duration::from_secs(45)
        );
        assert_eq!(
            QuicTransportProfile::Balanced.keep_alive_interval(),
            Some(Duration::from_secs(25))
        );

        assert_eq!(
            QuicTransportProfile::Interactive.idle_timeout(),
            Duration::from_secs(30)
        );
        assert_eq!(
            QuicTransportProfile::Interactive.keep_alive_interval(),
            Some(Duration::from_secs(15))
        );

        assert_eq!(
            QuicTransportProfile::MobileDoze.idle_timeout(),
            Duration::from_secs(120)
        );
        assert_eq!(QuicTransportProfile::MobileDoze.keep_alive_interval(), None);
    }

    #[test]
    fn client_bind_wildcard_matches_target_family() {
        let v4: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(client_bind_wildcard(v4), "0.0.0.0:0".parse().unwrap());
        assert_eq!(client_bind_wildcard(v6), "[::]:0".parse().unwrap());
    }

    #[test]
    fn server_udp_socket_matches_family() {
        let (v6, _) =
            server_udp_socket("[::]:0".parse().unwrap(), QuicTuningConfig::default()).unwrap();
        assert!(v6.local_addr().unwrap().is_ipv6());
        let (v4, _) =
            server_udp_socket("0.0.0.0:0".parse().unwrap(), QuicTuningConfig::default()).unwrap();
        assert!(v4.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn client_endpoint_binds_target_family() {
        // The client UDP socket must match the server's family — a v4 socket cannot
        // reach a v6 QUIC endpoint. Verified via the bound local address.
        let v4: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let ep4 = client_endpoint(CertVerification::Roots, v4).unwrap();
        assert!(ep4.local_addr().unwrap().is_ipv4());

        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let ep6 = client_endpoint(CertVerification::Roots, v6).unwrap();
        assert!(ep6.local_addr().unwrap().is_ipv6());
    }

    #[tokio::test]
    async fn real_quicv2_handshake_uses_rfc9369_wire_format() {
        let (certs, key, pin) = test_self_signed();
        let srv = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let (proxy_addr, captured) = spawn_wire_capture_proxy(srv_addr).await;

        let accept_task = tokio::spawn(async move {
            let incoming = srv.accept().await.expect("server incoming");
            let conn = incoming.await.expect("server QUICv2 handshake");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            let msg = recv.read_to_end(1024).await.expect("read_to_end");
            send.write_all(&msg).await.expect("echo write");
            send.finish().expect("finish");
            // Keep connection alive briefly until client reads echo.
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let cli = client_endpoint_with_profile(
            CertVerification::Pinned(pin),
            proxy_addr,
            QuicTransportProfile::Interactive,
        )
        .unwrap();
        let conn = cli
            .connect(proxy_addr, "example.test")
            .unwrap()
            .await
            .expect("client QUICv2 handshake");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"rfc9369-quicv2-ping").await.unwrap();
        send.finish().unwrap();
        let echoed = recv.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"rfc9369-quicv2-ping");
        accept_task.await.unwrap();

        let packets = captured.lock().unwrap().clone();
        assert!(
            !packets.is_empty(),
            "expected captured QUIC long-header packets on wire"
        );
        // Client Initial must carry version 0x6b3343cf and RFC 9369 Initial packet type 0b01.
        let client_initial = packets
            .iter()
            .find(|(from_client, _, _)| *from_client)
            .expect("captured client long-header packet");
        assert_eq!(client_initial.2, QUIC_VERSION_V2);
        assert_eq!(
            (client_initial.1 & 0x30) >> 4,
            0b01,
            "RFC 9369 QUICv2 Initial packet type bits must be 0b01"
        );

        // Server Initial must also carry version 0x6b3343cf and RFC 9369 Initial type 0b01.
        let server_initial = packets
            .iter()
            .find(|(from_client, _, _)| !*from_client)
            .expect("captured server long-header packet");
        assert_eq!(server_initial.2, QUIC_VERSION_V2);
        assert_eq!(
            (server_initial.1 & 0x30) >> 4,
            0b01,
            "RFC 9369 QUICv2 Server Initial packet type bits must be 0b01"
        );
        // Every long-header packet in this connection must be QUICv2.
        assert!(packets.iter().all(|(_, _, ver)| *ver == QUIC_VERSION_V2));
    }

    #[tokio::test]
    async fn server_also_accepts_quicv1_clients() {
        let (certs, key, pin) = test_self_signed();
        let srv = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let (proxy_addr, captured) = spawn_wire_capture_proxy(srv_addr).await;

        let accept_task = tokio::spawn(async move {
            let incoming = srv.accept().await.expect("server incoming");
            let conn = incoming.await.expect("server QUICv1 handshake");
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg = recv.read_to_end(1024).await.unwrap();
            send.write_all(&msg).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let cli = client_endpoint(CertVerification::Pinned(pin), proxy_addr).unwrap();
        let v1_cfg = client_config_with_version(
            CertVerification::Pinned(pin),
            QuicTransportProfile::MobileDoze,
            QUIC_VERSION_V1,
        )
        .unwrap();
        let conn = cli
            .connect_with(v1_cfg, proxy_addr, "example.test")
            .unwrap()
            .await
            .expect("QUICv1 client handshake to dual-version server");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"quicv1-compat").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(1024).await.unwrap(), b"quicv1-compat");
        accept_task.await.unwrap();

        let packets = captured.lock().unwrap().clone();
        assert!(!packets.is_empty());
        assert!(packets.iter().all(|(_, _, ver)| *ver == QUIC_VERSION_V1));
        let client_initial = packets
            .iter()
            .find(|(from_client, _, _)| *from_client)
            .unwrap();
        assert_eq!(
            (client_initial.1 & 0x30) >> 4,
            0b00,
            "RFC 9000 QUICv1 Initial packet type bits must be 0b00"
        );
    }

    #[tokio::test]
    async fn client_falls_back_from_quicv2_to_quicv1_on_legacy_server() {
        let (certs, key, pin) = test_self_signed();
        let legacy_srv = legacy_v1_only_server_endpoint(certs, key);
        let srv_addr = legacy_srv.local_addr().unwrap();
        let (proxy_addr, captured) = spawn_wire_capture_proxy(srv_addr).await;

        let accept_task = tokio::spawn(async move {
            let incoming = legacy_srv.accept().await.expect("legacy server incoming");
            let conn = incoming.await.expect("legacy server QUICv1 handshake");
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg = recv.read_to_end(1024).await.unwrap();
            send.write_all(&msg).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let cli = client_endpoint(CertVerification::Pinned(pin), proxy_addr).unwrap();
        // Default attempt is QUICv2 -> legacy v1-only server sends Version Negotiation -> VersionMismatch.
        let v2_err = cli
            .connect(proxy_addr, "example.test")
            .unwrap()
            .await
            .expect_err("legacy v1-only server must reject QUICv2 with VersionMismatch");
        assert!(
            matches!(v2_err, quinn::ConnectionError::VersionMismatch),
            "expected VersionMismatch, got {v2_err:?}"
        );

        // Transparent fallback to QUICv1 on the exact same Endpoint succeeds.
        let v1_cfg = client_config_with_version(
            CertVerification::Pinned(pin),
            QuicTransportProfile::Balanced,
            QUIC_VERSION_V1,
        )
        .unwrap();
        let conn = cli
            .connect_with(v1_cfg, proxy_addr, "example.test")
            .unwrap()
            .await
            .expect("QUICv1 fallback handshake must succeed");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"fallback-v1-ok").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(1024).await.unwrap(), b"fallback-v1-ok");
        accept_task.await.unwrap();

        // Confirm wire sequence saw QUICv2 attempt, Version Negotiation (0), then QUICv1 handshake.
        let packets = captured.lock().unwrap().clone();
        assert!(packets.iter().any(|(c, _, v)| *c && *v == QUIC_VERSION_V2));
        assert!(packets.iter().any(|(c, _, v)| !*c && *v == 0));
        assert!(packets.iter().any(|(c, _, v)| *c && *v == QUIC_VERSION_V1));
    }

    #[tokio::test]
    async fn server_endpoint_audit_defaults_sndbuf_to_2mib_and_supports_overrides() {
        let default_tuning = QuicTuningConfig::aegis_default();
        assert_eq!(
            default_tuning.udp_recv_buffer_size,
            Some(DEFAULT_QUIC_UDP_RECV_BUFFER_SIZE)
        );
        assert_eq!(
            default_tuning.udp_send_buffer_size,
            Some(DEFAULT_QUIC_UDP_SEND_BUFFER_SIZE),
            "aegis_default SO_SNDBUF must request 2 MiB to eliminate sustained-QUIC sndbuf errors"
        );
        let q0 = QuicTuningConfig::baseline_q0();
        assert_eq!(q0.udp_recv_buffer_size, None);
        assert_eq!(
            q0.udp_send_buffer_size, None,
            "baseline_q0 SO_SNDBUF must remain None for A/B rollback"
        );

        let (certs, key, _) = test_self_signed();
        let (ep1, audit_default) =
            server_endpoint_with_audit("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
        assert_eq!(
            audit_default.requested_recv,
            Some(DEFAULT_QUIC_UDP_RECV_BUFFER_SIZE)
        );
        assert_eq!(
            audit_default.requested_send,
            Some(DEFAULT_QUIC_UDP_SEND_BUFFER_SIZE)
        );
        assert!(audit_default.effective_recv_before_wrap.is_some());
        assert!(audit_default.effective_recv_after_wrap.is_some());
        assert!(audit_default.effective_send_before_wrap.is_some());
        assert!(audit_default.effective_send_after_wrap.is_some());
        ep1.close(0u32.into(), b"done");

        let (certs2, key2, _) = test_self_signed();
        let explicit_snd = default_tuning.with_udp_send_buffer_size(Some(512 * 1024));
        assert_eq!(explicit_snd.udp_send_buffer_size, Some(512 * 1024));
        let (ep2, audit_snd) = server_endpoint_with_limits(
            "127.0.0.1:0".parse().unwrap(),
            certs2,
            key2,
            QuicTransportProfile::Balanced,
            explicit_snd,
            Some(32),
        )
        .unwrap();
        assert_eq!(audit_snd.requested_send, Some(512 * 1024));
        assert!(audit_snd.effective_send_before_wrap.is_some());
        assert!(audit_snd.effective_send_after_wrap.is_some());
        ep2.close(0u32.into(), b"done");

        let (certs3, key3, _) = test_self_signed();
        let rollback_snd = default_tuning.with_udp_send_buffer_size(None);
        assert_eq!(rollback_snd.udp_send_buffer_size, None);
        let (ep3, audit_none) = server_endpoint_with_limits(
            "127.0.0.1:0".parse().unwrap(),
            certs3,
            key3,
            QuicTransportProfile::Balanced,
            rollback_snd,
            Some(32),
        )
        .unwrap();
        assert_eq!(audit_none.requested_send, None);
        ep3.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn aegis_default_allows_over_100_concurrent_bidi_streams() {
        assert_eq!(
            QuicTuningConfig::aegis_default().max_concurrent_bidi_streams,
            Some(DEFAULT_QUIC_MAX_CONCURRENT_BIDI_STREAMS)
        );
        assert_eq!(
            QuicTuningConfig::baseline_q0().max_concurrent_bidi_streams,
            None
        );

        const CONCURRENT_STREAMS: usize = 150;

        let (certs, key, pin) = test_self_signed();
        let srv = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
        let srv_addr = srv.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let incoming = srv.accept().await.expect("server incoming");
            let conn = incoming.await.expect("server handshake");
            let mut streams = Vec::with_capacity(CONCURRENT_STREAMS);
            for _ in 0..CONCURRENT_STREAMS {
                let (send, mut recv) =
                    tokio::time::timeout(Duration::from_secs(5), conn.accept_bi())
                        .await
                        .expect("accept_bi must not stall past Quinn default 100")
                        .expect("accept_bi ok");
                let mut buf = [0u8; 4];
                recv.read_exact(&mut buf).await.unwrap();
                streams.push((send, recv, buf));
            }
            for (mut send, _recv, buf) in streams {
                send.write_all(&buf).await.unwrap();
                send.finish().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let cli = client_endpoint(CertVerification::Pinned(pin), srv_addr).unwrap();
        let conn = cli
            .connect(srv_addr, "example.test")
            .unwrap()
            .await
            .expect("client handshake");

        // Hold all 150 streams open simultaneously BEFORE any stream closes — would stall at
        // stream 101 if Quinn's upstream default (100) were still active.
        let mut client_streams = Vec::with_capacity(CONCURRENT_STREAMS);
        for i in 0..CONCURRENT_STREAMS {
            let (mut send, recv) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
                .await
                .unwrap_or_else(|_| panic!("open_bi stalled at stream {i} (limit too low)"))
                .expect("open_bi ok");
            let tag = (i as u32).to_be_bytes();
            send.write_all(&tag).await.unwrap();
            send.finish().unwrap();
            client_streams.push((recv, tag));
        }

        for (mut recv, expected) in client_streams {
            let got = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(16))
                .await
                .expect("read_to_end must complete promptly")
                .unwrap();
            assert_eq!(got.as_slice(), &expected);
        }

        accept_task.await.unwrap();
    }
}
