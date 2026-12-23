//! `RealTransport`: dials a `leshiy://` URI to a live tunnel using the 4-tier
//! Leshiy-AEGIS adaptive fallback ladder (`L1 QUICv2 -> L2 REALITY -> L3 MicroPool -> L4 DNS`),
//! per-route health cache ([`NetworkProfileCache`]), and anti-burst ClientHello
//! rate limiter ([`HandshakePacer`]).

use crate::adapter::dns::DnsTunnel;
use crate::adapter::quic::QuicTunnel;
use crate::adapter::reality::RealityTunnel;
use crate::error::{ClientError, Result};
use crate::ladder::{AegisTier, FreezeCooldownGuard, HandshakePacer, NetworkProfileCache};
use crate::settings::TransportPref;
use crate::transport::{Transport, Tunnel};
use async_trait::async_trait;
use leshiy_quic::client::{QuicConn, connect_quic_multi};
use leshiy_quic::endpoint::CertVerification;
use leshiy_quic::hopping::{PortHopConfig, PortHopper};
use leshiy_reality::client::{ClientDialOptions, connect_reality_with_options};
use leshiy_reality::config::{QuicEndpoint, RealityUri};
use leshiy_reality::error::RealityError;
use leshiy_reality::micro_pool::{MicroPoolConfig, connect_reality_micro_pool};
use leshiy_tls::desync::DesyncMode;
use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const QUIC_AUTO_TIMEOUT: Duration = Duration::from_secs(3);
const QUIC_EXPLICIT_TIMEOUT: Duration = Duration::from_secs(5);
const REALITY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const QUIC_HOP_INTERVAL_SECS: u64 = 60;
const QUIC_HOP_CANDIDATES_PER_ADDR: usize = 3;

static DEFAULT_PROFILE_CACHE: OnceLock<Arc<NetworkProfileCache>> = OnceLock::new();
static DEFAULT_HANDSHAKE_PACER: OnceLock<Arc<HandshakePacer>> = OnceLock::new();

fn default_profile_cache() -> Arc<NetworkProfileCache> {
    Arc::clone(DEFAULT_PROFILE_CACHE.get_or_init(|| Arc::new(NetworkProfileCache::new())))
}

fn default_handshake_pacer() -> Arc<HandshakePacer> {
    Arc::clone(DEFAULT_HANDSHAKE_PACER.get_or_init(|| Arc::new(HandshakePacer::new())))
}

/// The production transport: dials real QUICv2 / REALITY / Micro-Pool / DNS connections
/// using the 4-tier AEGIS adaptive ladder, [`NetworkProfileCache`], and [`HandshakePacer`].
///
/// Optionally carries injected `cache` and `pacer` instances via [`Self::with_cache`]; when
/// omitted (e.g. [`RealTransport::default()`] or the [`RealTransport`] value constant),
/// uses the shared process-wide cache and pacer so adaptive state persists across reconnects.
#[derive(Debug, Default, Clone)]
pub struct RealTransport {
    cache: Option<Arc<NetworkProfileCache>>,
    pacer: Option<Arc<HandshakePacer>>,
}

/// Value-namespace constant preserving 100% source compatibility with existing callers
/// written against the original unit struct (`RealTransport.dial(...)`,
/// `spawn_supervisor(RealTransport, ...)`, `ReconnectingTunnel::spawn(RealTransport, ...)`).
#[allow(non_upper_case_globals)]
pub const RealTransport: RealTransport = RealTransport {
    cache: None,
    pacer: None,
};

impl RealTransport {
    /// Construct a [`RealTransport`] backed by explicit [`NetworkProfileCache`] and
    /// [`HandshakePacer`] instances (recommended for multi-network setups and tests).
    pub fn with_cache(cache: Arc<NetworkProfileCache>, pacer: Arc<HandshakePacer>) -> Self {
        Self {
            cache: Some(cache),
            pacer: Some(pacer),
        }
    }

    /// Return the active [`NetworkProfileCache`] (injected or process-wide default).
    pub fn cache(&self) -> Arc<NetworkProfileCache> {
        self.cache.clone().unwrap_or_else(default_profile_cache)
    }

    /// Return the active [`HandshakePacer`] (injected or process-wide default).
    pub fn pacer(&self) -> Arc<HandshakePacer> {
        self.pacer.clone().unwrap_or_else(default_handshake_pacer)
    }
}

#[async_trait]
impl Transport for RealTransport {
    async fn dial(&self, uri: &str, pref: TransportPref) -> Result<Box<dyn Tunnel>> {
        let parsed = RealityUri::parse(uri).map_err(|_| ClientError::ConnectFailed)?;
        let cache = self.cache();
        let pacer = self.pacer();
        let route_key = parsed.server_addr.as_str();

        match pref {
            TransportPref::Quic => dial_quic(&parsed, QUIC_EXPLICIT_TIMEOUT).await,
            TransportPref::Tcp => dial_reality_direct(&parsed, route_key, &cache, &pacer).await,
            TransportPref::MicroPool => dial_micro_pool(&parsed, route_key, &cache, &pacer).await,
            TransportPref::Dns => dial_dns(&parsed).await,
            TransportPref::Auto => dial_auto(&parsed, route_key, &cache, &pacer).await,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RealityDialFailure {
    /// TCP connect itself was actively refused (port unreachable, not mid-handshake DPI).
    ConnectionRefused,
    /// Handshake timed out (typical 2-segment PQ ClientHello drop or blackhole).
    Timeout,
    /// Peer or middlebox sent RST / closed socket during handshake (typical SNI RST).
    ResetOrEof,
    /// Other TLS/protocol failure.
    Other,
}

fn classify_reality_error(err: &RealityError) -> RealityDialFailure {
    match err {
        RealityError::Io(io) => match io.kind() {
            ErrorKind::ConnectionRefused => RealityDialFailure::ConnectionRefused,
            ErrorKind::TimedOut => RealityDialFailure::Timeout,
            ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionAborted => RealityDialFailure::ResetOrEof,
            _ => RealityDialFailure::Other,
        },
        _ => RealityDialFailure::Other,
    }
}

async fn dial_reality_once(
    parsed: &RealityUri,
    route_key: &str,
    sni: &str,
    opts: ClientDialOptions,
    pacer: &HandshakePacer,
) -> std::result::Result<RealityTunnel, RealityDialFailure> {
    let _permit = pacer.acquire(route_key).await;
    let mut cfg = parsed.client.clone();
    cfg.sni = sni.to_string();
    match tokio::time::timeout(
        REALITY_CONNECT_TIMEOUT,
        connect_reality_with_options(&parsed.server_addr, cfg, opts),
    )
    .await
    {
        Ok(Ok(conn)) => Ok(RealityTunnel { conn }),
        Ok(Err(err)) => Err(classify_reality_error(&err)),
        Err(_) => Err(RealityDialFailure::Timeout),
    }
}

async fn dial_reality_direct(
    parsed: &RealityUri,
    route_key: &str,
    cache: &NetworkProfileCache,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let sni = cache.select_sni(route_key, &parsed.sni_pool, &parsed.client.sni);
    let tunnel = dial_reality_once(parsed, route_key, sni, opts, pacer)
        .await
        .map_err(|_| ClientError::ConnectFailed)?;
    Ok(Box::new(tunnel))
}

async fn dial_reality_adaptive(
    parsed: &RealityUri,
    route_key: &str,
    cache: &Arc<NetworkProfileCache>,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let guard = FreezeCooldownGuard::new(Arc::clone(cache), route_key);
    let initial_opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let initial_sni = cache
        .select_sni(route_key, &parsed.sni_pool, &parsed.client.sni)
        .to_string();

    let first_err =
        match dial_reality_once(parsed, route_key, &initial_sni, initial_opts.clone(), pacer).await
        {
            Ok(tunnel) => return Ok(Box::new(tunnel)),
            Err(e) => e,
        };

    // Fast fail on closed port so Auto escalates straight to the next tier.
    if first_err == RealityDialFailure::ConnectionRefused {
        return Err(ClientError::ConnectFailed);
    }

    let has_alt_sni = parsed.sni_pool.len() > 1;
    let next_sni = if has_alt_sni {
        cache.advance_sni(route_key);
        cache
            .select_sni(route_key, &parsed.sni_pool, &parsed.client.sni)
            .to_string()
    } else {
        initial_sni.clone()
    };

    // Step 1 on SNI RST: escalate Off -> Combined desync while keeping the TLS fingerprint
    // intact (works even during an active 120s Anti-Flap Shield cooldown!).
    if first_err == RealityDialFailure::ResetOrEof && initial_opts.desync != DesyncMode::Combined {
        let mut desync_opts = initial_opts.clone();
        desync_opts.desync = DesyncMode::Combined;
        if let Ok(tunnel) =
            dial_reality_once(parsed, route_key, &next_sni, desync_opts, pacer).await
        {
            cache.mark_sni_rst(route_key);
            return Ok(Box::new(tunnel));
        }
    }

    // Step 2: coherent PQ -> Classic fallback + Combined desync, strictly obeying
    // `FreezeCooldownGuard` (never mutate TLS fingerprint while 120s cooldown is active!).
    let mut fallback_opts = initial_opts.clone();
    let mut escalated_desync = false;
    if fallback_opts.desync != DesyncMode::Combined {
        fallback_opts.desync = DesyncMode::Combined;
        escalated_desync = true;
    }

    let mut fell_back_classic = false;
    if fallback_opts.profile.supports_mlkem() && guard.allow_fingerprint_change() {
        let classic = fallback_opts.profile.non_pq_fallback();
        fallback_opts.profile = guard.choose_retry_profile(&fallback_opts.profile, classic);
        fell_back_classic = !fallback_opts.profile.supports_mlkem();
    }

    let already_tried_exact = first_err == RealityDialFailure::ResetOrEof
        && initial_opts.desync != DesyncMode::Combined
        && !fell_back_classic;
    let meaningful_change =
        !already_tried_exact && (fell_back_classic || escalated_desync || has_alt_sni);

    if meaningful_change
        && let Ok(tunnel) =
            dial_reality_once(parsed, route_key, &next_sni, fallback_opts, pacer).await
    {
        if fell_back_classic {
            cache.mark_pq_dropped(route_key);
        }
        if escalated_desync {
            cache.mark_sni_rst(route_key);
        }
        return Ok(Box::new(tunnel));
    }

    Err(ClientError::ConnectFailed)
}

async fn dial_micro_pool(
    parsed: &RealityUri,
    route_key: &str,
    cache: &NetworkProfileCache,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let _permit = pacer.acquire(route_key).await;
    let opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let pool = MicroPoolConfig {
        max_bytes_per_conn: 12 * 1024,
        max_records_per_conn: 16,
        min_dial_pacing: pacer.min_spacing(),
        sni_pool: parsed.sni_pool.clone(),
    };
    let mut cfg = parsed.client.clone();
    cfg.sni = cache
        .select_sni(route_key, &parsed.sni_pool, &parsed.client.sni)
        .to_string();

    let conn = tokio::time::timeout(
        REALITY_CONNECT_TIMEOUT,
        connect_reality_micro_pool(&parsed.server_addr, cfg, opts, pool),
    )
    .await
    .map_err(|_| ClientError::ConnectFailed)?
    .map_err(|_| ClientError::ConnectFailed)?;
    Ok(Box::new(RealityTunnel { conn }))
}

async fn dial_dns(parsed: &RealityUri) -> Result<Box<dyn Tunnel>> {
    let dns = parsed.dns.as_ref().ok_or(ClientError::ConnectFailed)?;
    let tunnel = tokio::time::timeout(
        DNS_CONNECT_TIMEOUT,
        DnsTunnel::connect_with_fallback(dns, Some(&parsed.server_addr)),
    )
    .await
    .map_err(|_| ClientError::ConnectFailed)??;
    Ok(Box::new(tunnel))
}

async fn dial_quic(parsed: &RealityUri, timeout: Duration) -> Result<Box<dyn Tunnel>> {
    let q = parsed.quic.as_ref().ok_or(ClientError::ConnectFailed)?;
    let conn = tokio::time::timeout(
        timeout,
        connect_quic_from(
            q,
            parsed.client.short_id,
            parsed.quic_hop_range,
            parsed.client.server_public,
        ),
    )
    .await
    .map_err(|_| ClientError::ConnectFailed)??;
    Ok(Box::new(QuicTunnel { conn }))
}

async fn dial_auto(
    parsed: &RealityUri,
    route_key: &str,
    cache: &Arc<NetworkProfileCache>,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let plan = cache.recommended_plan(route_key, parsed);
    for tier in plan {
        match tier {
            AegisTier::L1QuicV2 => match dial_quic(parsed, QUIC_AUTO_TIMEOUT).await {
                Ok(tunnel) => return Ok(tunnel),
                Err(_) => {
                    tracing::debug!(
                        route = route_key,
                        "L1 QUICv2 failed; caching udp_dead for 10m and escalating"
                    );
                    cache.mark_udp_dead(route_key);
                }
            },
            AegisTier::L2Reality => {
                if let Ok(tunnel) = dial_reality_adaptive(parsed, route_key, cache, pacer).await {
                    return Ok(tunnel);
                }
            }
            AegisTier::L3MicroPool => {
                if let Ok(tunnel) = dial_micro_pool(parsed, route_key, cache, pacer).await {
                    return Ok(tunnel);
                }
            }
            AegisTier::L4DnsEmergency => {
                if let Ok(tunnel) = dial_dns(parsed).await {
                    return Ok(tunnel);
                }
            }
        }
    }
    Err(ClientError::ConnectFailed)
}

/// Expand resolved QUIC addresses with deterministic [`PortHopper`] candidates when
/// `qhop=<min>-<max>` is present, preserving IP family and deduplicating while keeping the
/// base port as a final fallback.
pub(crate) fn build_quic_candidate_addrs(
    base_addrs: &[SocketAddr],
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
    now_secs: u64,
) -> Vec<SocketAddr> {
    let Some((min_port, max_port)) = hop_range else {
        return base_addrs.to_vec();
    };
    let Ok(hopper) = PortHopper::new(PortHopConfig {
        min_port,
        max_port,
        interval_secs: QUIC_HOP_INTERVAL_SECS,
        secret: server_public,
    }) else {
        return base_addrs.to_vec();
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &base in base_addrs {
        for cand in hopper.candidate_addrs(base, now_secs, QUIC_HOP_CANDIDATES_PER_ADDR) {
            if seen.insert(cand) {
                out.push(cand);
            }
        }
    }
    for &base in base_addrs {
        if seen.insert(base) {
            out.push(base);
        }
    }
    out
}

async fn connect_quic_from(
    q: &QuicEndpoint,
    short_id: [u8; 8],
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
) -> Result<QuicConn> {
    // M2: never silently fall back to public-CA validation. The QUIC transport's
    // only strong server binding is the cert pin (qcert=); without it, anyone who
    // can present a publicly-trusted cert for the SNI could terminate the tunnel.
    // Refuse the unpinned QUIC path so dial() falls back to the pinned REALITY
    // transport instead of downgrading.
    let Some(pin) = q.cert_sha256 else {
        return Err(ClientError::ConnectFailed);
    };
    let verification = CertVerification::Pinned(pin);
    let base_addrs: Vec<SocketAddr> = tokio::net::lookup_host(&q.addr)
        .await
        .map_err(|_| ClientError::ConnectFailed)?
        .collect();
    if base_addrs.is_empty() {
        return Err(ClientError::ConnectFailed);
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let addrs = build_quic_candidate_addrs(&base_addrs, hop_range, server_public, now_secs);
    connect_quic_multi(&addrs, &q.sni, short_id, verification)
        .await
        .map_err(|_| ClientError::ConnectFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use leshiy_core::handshake::PROTOCOL_MAJOR;
    use leshiy_core::mux::{Mux, Role};
    use leshiy_core::version::{CAP_DATAGRAM, CAP_FLOWCONTROL, CAP_KEEPALIVE, Hello};
    use leshiy_dns::{DnsServerConfig, DnsTunnelServer};
    use leshiy_reality::config::{AegisUriOptions, DnsEndpoint, format_reality_uri_aegis};

    #[tokio::test]
    async fn quic_without_pin_is_refused() {
        // No qcert= pin must NOT silently downgrade to public-CA validation (M2):
        // connect_quic_from returns an error so dial() falls back to REALITY.
        let q = QuicEndpoint {
            addr: "127.0.0.1:1".into(),
            sni: "example.com".into(),
            cert_sha256: None,
        };
        assert!(
            connect_quic_from(&q, [0u8; 8], None, [0u8; 32])
                .await
                .is_err()
        );
    }

    #[test]
    fn build_quic_candidate_addrs_uses_port_hopper_and_keeps_base_fallback() {
        let base: SocketAddr = "203.0.113.5:8443".parse().unwrap();
        let pk = [0x99u8; 32];
        let now = 1_750_000_000;

        let plain = build_quic_candidate_addrs(&[base], None, pk, now);
        assert_eq!(plain, vec![base]);

        let hopped = build_quic_candidate_addrs(&[base], Some((20_000, 20_500)), pk, now);
        assert_eq!(hopped.len(), 4); // 3 hopped candidates + base fallback
        let hopper = PortHopper::new(PortHopConfig {
            min_port: 20_000,
            max_port: 20_500,
            interval_secs: QUIC_HOP_INTERVAL_SECS,
            secret: pk,
        })
        .unwrap();
        assert_eq!(hopped[0].port(), hopper.current_port(now));
        assert!(
            hopped[..3]
                .iter()
                .all(|a| (20_000..=20_500).contains(&a.port()))
        );
        assert_eq!(hopped[3], base);
    }

    #[tokio::test]
    async fn auto_ladder_escalates_to_tier4_dns_when_tcp_is_unreachable() {
        let psk = [0x5au8; 32];
        let domain = "auto.leshiy.test";
        let mut dns_server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            psk.to_vec(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        ))
        .await
        .unwrap();
        let dns_addr = dns_server.udp_local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let stream = dns_server.accept().await.unwrap();
            let (r, w) = stream.split();
            let mut mux = Mux::start(
                r,
                w,
                Hello::new(
                    PROTOCOL_MAJOR,
                    1,
                    CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL,
                ),
                Role::Server,
            )
            .await
            .unwrap();
            let incoming = mux.accept().await.unwrap();
            let data = incoming.recv().await.unwrap();
            incoming.send(data).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        // Closed TCP loopback port so L2 & L3 fail immediately while L4 DNS succeeds.
        let closed_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_tcp.local_addr().unwrap().to_string();
        drop(closed_tcp);

        let dns_ep = DnsEndpoint {
            domain: domain.into(),
            resolvers: vec![dns_addr.to_string()],
            psk,
        };
        let uri = format_reality_uri_aegis(
            &[0x11u8; 32],
            &closed_addr,
            "www.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                dns: Some(&dns_ep),
                ..Default::default()
            },
        );

        let transport = RealTransport::with_cache(
            Arc::new(NetworkProfileCache::new()),
            Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
        );
        let tunnel = transport
            .dial(&uri, TransportPref::Auto)
            .await
            .expect("Auto ladder must escalate to Tier-4 DNS");
        let stream = tunnel.open("ladder.test:443").await.unwrap();
        stream.send(Bytes::from_static(b"tier4-ok")).await.unwrap();
        let got = stream.recv().await.unwrap();
        assert_eq!(got.as_ref(), b"tier4-ok");

        srv_task.abort();
    }
}
