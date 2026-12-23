//! Tier-4 emergency Multipath DNS / RFC 7766 TCP-53 transport adapter.
//!
//! Wraps [`leshiy_dns::DnsTunnelClient`] + [`leshiy_core::mux::Mux`] into [`DnsTunnel`]
//! implementing [`Tunnel`], so emergency DNS fallback works identically to
//! [`crate::adapter::RealityTunnel`] and [`crate::adapter::QuicTunnel`].

use crate::adapter::reality::{MuxDatagramFlow, MuxProxyStream};
use crate::error::{ClientError, Result};
use crate::stream::{DatagramFlow, ProxyStream};
use crate::transport::Tunnel;
use async_trait::async_trait;
use leshiy_core::handshake::PROTOCOL_MAJOR;
use leshiy_core::mux::{KeepaliveConfig, Mux, MuxOptions, Role, RttHandle};
use leshiy_core::shaping::EarlyPaddingConfig;
use leshiy_core::version::{
    CAP_DATAGRAM, CAP_FLOWCONTROL, CAP_ICMP, CAP_IDLE_TOLERANCE, CAP_KEEPALIVE, CAP_QOS_VIP, Hello,
};
use leshiy_dns::{
    DnsClientConfig, DnsTransportMode, DnsTunnelClient, ResolverEndpoint, TunnelStatsHandle,
};
use leshiy_reality::config::DnsEndpoint;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{Mutex, watch};

/// Default fallback recursive resolvers used only when a `DnsEndpoint` omits `dnsr=` and
/// no server address fallback can be resolved.
const FALLBACK_PUBLIC_RESOLVERS: &[&str] = &["77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"];

/// Default idle tolerance advertised by Tier-4 DNS clients (seconds).
const DNS_CLIENT_IDLE_TOLERANCE: u32 = 600;

fn dns_client_hello() -> Hello {
    Hello {
        version: PROTOCOL_MAJOR,
        min_supported: 1,
        capabilities: CAP_DATAGRAM
            | CAP_KEEPALIVE
            | CAP_FLOWCONTROL
            | CAP_ICMP
            | CAP_IDLE_TOLERANCE
            | CAP_QOS_VIP,
        idle_tolerance: DNS_CLIENT_IDLE_TOLERANCE,
    }
}

fn dns_mux_options() -> MuxOptions {
    MuxOptions {
        keepalive: KeepaliveConfig::aegis_default(),
        // Never emit TLS-in-TLS early padding frames over the narrow DNS pipe.
        early_padding: EarlyPaddingConfig::disabled(),
        qos_vip: true,
        ..MuxOptions::default()
    }
}

/// Resolve a resolver entry (`"ip:port"`, `"ip"`, `"host:port"`, or `"host"`) into
/// concrete `SocketAddr`s, defaulting the port to `53` when omitted.
async fn resolve_one_resolver(raw: &str) -> Vec<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return vec![sock];
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, 53)];
    }
    // Try direct `host:port` lookup first; if it lacks a port, append `:53`.
    if let Ok(addrs) = tokio::net::lookup_host(trimmed).await {
        let collected: Vec<SocketAddr> = addrs.collect();
        if !collected.is_empty() {
            return collected;
        }
    }
    let with_port = format!("{trimmed}:53");
    tokio::net::lookup_host(&with_port)
        .await
        .map(|it| it.collect())
        .unwrap_or_default()
}

/// Extract the host part (without port) from a `host:port` or `[ipv6]:port` string.
fn strip_port(addr: &str) -> &str {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, _)) = rest.split_once(']')
    {
        return ipv6;
    }
    // Single colon => host:port; multiple colons => bare IPv6 literal.
    if trimmed.matches(':').count() == 1
        && let Some((host, _)) = trimmed.rsplit_once(':')
    {
        return host;
    }
    trimmed
}

/// Build a deduplicated list of [`ResolverEndpoint::auto`] targets (automatic `TC=1` ->
/// RFC 7766 TCP/53 escalation) from `DnsEndpoint.resolvers` and optional `fallback_server_addr`.
pub(crate) async fn resolve_dns_endpoints(
    resolvers: &[String],
    fallback_server_addr: Option<&str>,
) -> Result<Vec<ResolverEndpoint>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for entry in resolvers {
        for addr in resolve_one_resolver(entry).await {
            if seen.insert(addr) {
                out.push(ResolverEndpoint::auto(addr));
            }
        }
    }

    if out.is_empty()
        && let Some(server_addr) = fallback_server_addr
    {
        let host = strip_port(server_addr);
        for addr in resolve_one_resolver(host).await {
            let port53 = SocketAddr::new(addr.ip(), 53);
            if seen.insert(port53) {
                out.push(ResolverEndpoint::auto(port53));
            }
        }
    }

    if out.is_empty() {
        for raw in FALLBACK_PUBLIC_RESOLVERS {
            if let Ok(addr) = raw.parse::<SocketAddr>()
                && seen.insert(addr)
            {
                out.push(ResolverEndpoint::auto(addr));
            }
        }
    }

    if out.is_empty() {
        return Err(ClientError::ConnectFailed);
    }
    Ok(out)
}

/// A live Tier-4 emergency Multipath DNS / RFC 7766 TCP-53 tunnel.
pub struct DnsTunnel {
    mux: Arc<Mutex<Mux>>,
    rtt: RttHandle,
    closed: watch::Receiver<bool>,
    stats: Option<TunnelStatsHandle>,
    session_id: u32,
    primary_resolver: Option<SocketAddr>,
}

impl DnsTunnel {
    /// Connect using an explicit [`DnsClientConfig`] and start the [`Mux`] session.
    pub async fn connect_config(config: DnsClientConfig) -> Result<Self> {
        let primary_resolver = match &config.mode {
            DnsTransportMode::Udp(addr) | DnsTransportMode::Tcp(addr) => Some(*addr),
            DnsTransportMode::Multipath(eps) => eps.first().map(|e| e.addr),
        };
        let stream = DnsTunnelClient::connect(config)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        let session_id = stream.session_id();
        let stats = stream.stats();
        let (r, w) = stream.split();
        let started =
            Mux::start_with_options(r, w, dns_client_hello(), Role::Client, dns_mux_options())
                .await
                .map_err(|_| ClientError::ConnectFailed)?;

        let rtt = started.rtt_handle();
        let closed = started.closed_receiver();
        Ok(Self {
            mux: Arc::new(Mutex::new(started)),
            rtt,
            closed,
            stats,
            session_id,
            primary_resolver,
        })
    }

    /// Connect to a [`DnsEndpoint`] from a `leshiy://` URI using
    /// [`DnsTransportMode::Multipath`] with [`ResolverEndpoint::auto`] (automatic `TC=1`
    /// escalation to RFC 7766 TCP/53).
    pub async fn connect(endpoint: &DnsEndpoint) -> Result<Self> {
        Self::connect_with_fallback(endpoint, None).await
    }

    /// Like [`Self::connect`], falling back to `fallback_server_addr` on port 53 if
    /// `endpoint.resolvers` is empty.
    pub async fn connect_with_fallback(
        endpoint: &DnsEndpoint,
        fallback_server_addr: Option<&str>,
    ) -> Result<Self> {
        let resolvers = resolve_dns_endpoints(&endpoint.resolvers, fallback_server_addr).await?;
        let config = DnsClientConfig::new(
            endpoint.domain.clone(),
            endpoint.psk.to_vec(),
            DnsTransportMode::Multipath(resolvers),
        );
        Self::connect_config(config).await
    }

    /// Negotiated DNS tunnel session identifier.
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    /// Live multipath DNS carrier statistics handle, if available.
    pub fn stats(&self) -> Option<TunnelStatsHandle> {
        self.stats.clone()
    }
}

#[async_trait]
impl Tunnel for DnsTunnel {
    async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
        let stream = self
            .mux
            .lock()
            .await
            .open(target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(MuxProxyStream(stream)))
    }

    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let stream = self
            .mux
            .lock()
            .await
            .open_datagram(target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(MuxDatagramFlow(stream)))
    }

    async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let stream = self
            .mux
            .lock()
            .await
            .open_icmp(target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(MuxDatagramFlow(stream)))
    }

    async fn closed(&self) {
        let mut rx = self.closed.clone();
        let _ = rx.wait_for(|v| *v).await;
    }

    fn rtt_micros(&self) -> Option<u64> {
        if *self.closed.borrow() {
            return None;
        }
        if let Some(us) = self.rtt.micros() {
            return Some(us);
        }
        let stats = self.stats.as_ref()?.snapshot();
        let min_ms = stats
            .resolvers
            .iter()
            .filter(|r| r.total_successes > 0 && r.ewma_rtt_ms.is_finite())
            .map(|r| r.ewma_rtt_ms)
            .fold(f64::INFINITY, f64::min);
        if min_ms.is_finite() {
            Some(((min_ms * 1000.0).round().max(1.0)) as u64)
        } else {
            None
        }
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        if let Some(stats) = self.stats.as_ref().map(TunnelStatsHandle::snapshot) {
            if let Some(best) = stats
                .resolvers
                .iter()
                .filter(|r| r.healthy && r.total_successes > 0)
                .min_by(|a, b| {
                    let ra = if a.ewma_rtt_ms.is_finite() {
                        a.ewma_rtt_ms
                    } else {
                        f64::INFINITY
                    };
                    let rb = if b.ewma_rtt_ms.is_finite() {
                        b.ewma_rtt_ms
                    } else {
                        f64::INFINITY
                    };
                    ra.total_cmp(&rb)
                })
            {
                return Some(best.addr);
            }
            if let Some(healthy) = stats.resolvers.iter().find(|r| r.healthy) {
                return Some(healthy.addr);
            }
            if let Some(first) = stats.resolvers.first() {
                return Some(first.addr);
            }
        }
        self.primary_resolver
    }

    fn transport_kind(&self) -> Option<crate::health::TransportKind> {
        if let Some(stats) = self.stats.as_ref().map(TunnelStatsHandle::snapshot)
            && let Some(active) = stats
                .resolvers
                .iter()
                .filter(|r| r.healthy && r.total_successes > 0)
                .min_by(|a, b| a.ewma_rtt_ms.total_cmp(&b.ewma_rtt_ms))
        {
            return Some(if active.using_tcp {
                crate::health::TransportKind::Tcp
            } else {
                crate::health::TransportKind::Udp
            });
        }
        Some(crate::health::TransportKind::Udp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use leshiy_dns::{DnsServerConfig, DnsTunnelServer};
    use std::time::Duration;

    fn test_server_hello() -> Hello {
        Hello::new(
            PROTOCOL_MAJOR,
            1,
            CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL | CAP_ICMP | CAP_QOS_VIP,
        )
    }

    /// Spawn a loopback authoritative DNS tunnel server that runs a server-side `Mux`
    /// echoing all accepted stream/datagram payloads back to the client.
    async fn spawn_echo_dns_server(
        domain: &str,
        psk: [u8; 32],
        force_tc: bool,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        // Bind a matched (UDP + TCP) loopback port so `ResolverEndpoint::auto(addr)` can
        // seamlessly escalate UDP -> TCP/53 on the exact same SocketAddr.
        let mut bound_server = None;
        for _ in 0..16 {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let mut srv_cfg = DnsServerConfig::new(domain, psk.to_vec(), Some(addr), Some(addr));
            srv_cfg.force_udp_truncation = force_tc;
            if let Ok(srv) = DnsTunnelServer::bind(srv_cfg).await {
                bound_server = Some((addr, srv));
                break;
            }
        }
        let (addr, mut server) = bound_server.expect("bind matched UDP+TCP loopback DNS server");

        let task = tokio::spawn(async move {
            let Ok(stream) = server.accept().await else {
                return;
            };
            let (r, w) = stream.split();
            let mut mux = Mux::start(r, w, test_server_hello(), Role::Server)
                .await
                .expect("server mux start");
            while let Ok(incoming) = mux.accept().await {
                tokio::spawn(async move {
                    while let Ok(chunk) = incoming.recv().await {
                        if chunk.is_empty() {
                            break;
                        }
                        if incoming.send(chunk).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn dns_tunnel_loopback_e2e_stream_and_rtt() {
        let psk = [0x42u8; 32];
        let domain = "e2e.leshiy.test";
        let (addr, server_task) = spawn_echo_dns_server(domain, psk, false).await;

        let endpoint = DnsEndpoint {
            domain: domain.into(),
            resolvers: vec![addr.to_string()],
            psk,
        };
        let tunnel = DnsTunnel::connect(&endpoint)
            .await
            .expect("DnsTunnel::connect over loopback UDP/53");
        assert_ne!(tunnel.session_id(), 0);
        assert_eq!(
            tunnel.remote_addr(),
            Some(addr),
            "DnsTunnel::remote_addr() must report the active resolver SocketAddr"
        );
        assert!(
            tunnel.rtt_micros().is_some(),
            "DnsTunnel must report RTT immediately after handshake"
        );

        let stream = tunnel
            .open("echo.test:443")
            .await
            .expect("open proxied stream over DnsTunnel");
        let payload = Bytes::from_static(b"aegis-tier4-dns-tunnel-e2e-payload");
        stream.send(payload.clone()).await.expect("send over dns");

        let mut received = Vec::new();
        while received.len() < payload.len() {
            let chunk = stream.recv().await.expect("recv over dns");
            assert!(!chunk.is_empty());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, payload.as_ref());

        // Also test open_datagram on the same DnsTunnel.
        let mut dg = tunnel
            .open_datagram("echo.test:5353")
            .await
            .expect("open_datagram over DnsTunnel");
        dg.send(Bytes::from_static(b"dns-dgram-ping"))
            .await
            .expect("send datagram");
        let reply = dg.recv().await.expect("recv datagram");
        assert_eq!(reply.as_ref(), b"dns-dgram-ping");
        dg.close().await.unwrap();

        stream.close().await.unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn dns_tunnel_tc1_auto_escalates_to_tcp53() {
        let psk = [0x77u8; 32];
        let domain = "tc.leshiy.test";
        let (addr, server_task) = spawn_echo_dns_server(domain, psk, true).await;

        let endpoint = DnsEndpoint {
            domain: domain.into(),
            resolvers: vec![addr.to_string()],
            psk,
        };
        let tunnel = tokio::time::timeout(Duration::from_secs(10), DnsTunnel::connect(&endpoint))
            .await
            .expect("connect must not hang")
            .expect("DnsTunnel must escalate TC=1 UDP -> RFC 7766 TCP/53");

        let stream = tunnel.open("tcp53.test:443").await.unwrap();
        let payload = Bytes::from_static(b"rfc7766-tcp53-fallback-ok");
        stream.send(payload.clone()).await.unwrap();
        let mut received = Vec::new();
        while received.len() < payload.len() {
            received.extend_from_slice(&stream.recv().await.unwrap());
        }
        assert_eq!(received, payload.as_ref());

        let snap = tunnel.stats().expect("stats handle").snapshot();
        assert!(
            snap.tcp_fallbacks >= 1,
            "expected >= 1 TC=1 -> TCP/53 escalation, got {snap:?}"
        );
        assert!(snap.resolvers.iter().any(|r| r.using_tcp));

        server_task.abort();
    }

    #[tokio::test]
    async fn resolve_dns_endpoints_handles_ip_socket_and_fallback() {
        let eps = resolve_dns_endpoints(&["127.0.0.1".into(), "127.0.0.1:5353".into()], None)
            .await
            .unwrap();
        assert_eq!(eps.len(), 2);
        assert_eq!(
            eps[0],
            ResolverEndpoint::auto("127.0.0.1:53".parse().unwrap())
        );
        assert_eq!(
            eps[1],
            ResolverEndpoint::auto("127.0.0.1:5353".parse().unwrap())
        );

        let fb = resolve_dns_endpoints(&[], Some("127.0.0.1:443"))
            .await
            .unwrap();
        assert_eq!(
            fb,
            vec![ResolverEndpoint::auto("127.0.0.1:53".parse().unwrap())]
        );
    }
}
