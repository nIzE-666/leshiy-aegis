use crate::{QuicError, Result};
use bytes::{Buf, Bytes};
use http::Method;
use leshiy_reality::client::socks5_accept;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A live QUIC connection, ready to issue HTTP/3 CONNECT tunnels.
/// The embedded driver task lives as long as this value is alive.
/// Dropping `QuicConn` lets the connection close gracefully.
pub struct QuicConn {
    pub(crate) send_req: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub(crate) short_id: [u8; 8],
    pub(crate) closed: tokio::sync::watch::Receiver<bool>,
    /// Raw QUIC connection for CONNECT-UDP datagram I/O (the h3 driver owns the wrapped one).
    pub(crate) dgram_conn: quinn::Connection,
    /// Demux table routing inbound datagrams to their per-target association channels.
    pub(crate) registry: crate::dgram::DatagramRegistry,
    /// Negotiated QUIC protocol version (`QUIC_VERSION_V2` or `QUIC_VERSION_V1`).
    pub(crate) quic_version: u32,
    /// Effective pre/post-wrap UDP socket buffer audit captured when the client endpoint bound.
    pub(crate) socket_buffers: crate::stats::UdpSocketBuffers,
}

fn bearer_auth(short_id: [u8; 8]) -> String {
    format!("Bearer {}", hex::encode(short_id))
}

impl QuicConn {
    /// Resolves once the QUIC connection has closed (its h3 driver finished).
    /// Used by the supervisor to trigger reconnect.
    pub async fn closed(&self) {
        let mut rx = self.closed.clone();
        let _ = rx.wait_for(|v| *v).await;
    }

    /// Current smoothed QUIC round-trip time estimate in microseconds, or `None` once closed.
    pub fn rtt_micros(&self) -> Option<u64> {
        if self.dgram_conn.close_reason().is_some() {
            return None;
        }
        u64::try_from(self.dgram_conn.rtt().as_micros()).ok()
    }

    /// Process-unique Quinn connection identifier for detecting reconnects across stat intervals.
    pub fn stable_id(&self) -> usize {
        self.dgram_conn.stable_id()
    }

    /// Point-in-time snapshot of [`quinn::Connection::stats()`] (§7.2).
    pub fn stats_snapshot(&self) -> crate::stats::QuicStatsSnapshot {
        crate::stats::QuicStatsSnapshot::from_connection(&self.dgram_conn)
    }

    /// Pre/post-wrap `SO_RCVBUF`/`SO_SNDBUF` audit for this connection's UDP socket (§8).
    pub fn socket_buffers(&self) -> &crate::stats::UdpSocketBuffers {
        &self.socket_buffers
    }

    /// The QUIC protocol version negotiated for this connection
    /// ([`crate::endpoint::QUIC_VERSION_V2`] or [`crate::endpoint::QUIC_VERSION_V1`]).
    pub fn quic_version(&self) -> u32 {
        self.quic_version
    }

    /// The remote server [`SocketAddr`] that this QUIC connection actually connected to.
    ///
    /// Allows route management to exclude the exact dialed server IP when DNS or port-hopping
    /// supplied multiple candidates.
    pub fn remote_addr(&self) -> SocketAddr {
        self.dgram_conn.remote_address()
    }

    /// Open a CONNECT-UDP association (RFC 9298) to `target` ("host:port") and return a
    /// [`QuicDatagramFlow`] carrying UDP datagrams both ways over HTTP/3 datagrams.
    pub async fn open_datagram(&self, target: &str) -> Result<QuicDatagramFlow> {
        let auth = bearer_auth(self.short_id);
        let mut send_req = self.send_req.clone();
        // Extended CONNECT: method CONNECT + `:protocol = connect-udp` (carried in extensions).
        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri(target)
            .header(http::header::AUTHORIZATION, &auth)
            .extension(h3::ext::Protocol::CONNECT_UDP)
            .body(())
            .map_err(|e| QuicError::Conn(e.to_string()))?;
        let mut stream = send_req
            .send_request(req)
            .await
            .map_err(|e| QuicError::Conn(e.to_string()))?;
        let resp = stream
            .recv_response()
            .await
            .map_err(|e| QuicError::Conn(e.to_string()))?;
        if resp.status() != 200 {
            return Err(QuicError::ConnectStatus(resp.status().as_u16()));
        }
        let stream_id = stream.id();
        let inbound = crate::dgram::register(&self.registry, stream_id).await;
        Ok(QuicDatagramFlow {
            dgram_conn: self.dgram_conn.clone(),
            registry: self.registry.clone(),
            stream_id,
            receive: tokio::sync::Mutex::new(DatagramReceive {
                inbound,
                stream,
                ended: false,
            }),
        })
    }
}

/// A live CONNECT-UDP association: `send` puts a UDP datagram to the target, `recv` yields one
/// back. Holds the request stream open for the association's lifetime — dropping this ends it.
pub struct QuicDatagramFlow {
    dgram_conn: quinn::Connection,
    registry: crate::dgram::DatagramRegistry,
    stream_id: h3::quic::StreamId,
    receive: tokio::sync::Mutex<DatagramReceive>,
}

struct DatagramReceive {
    inbound: tokio::sync::mpsc::Receiver<Bytes>,
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    ended: bool,
}

impl QuicDatagramFlow {
    /// Send one UDP datagram to the association's target.
    pub async fn send(&self, payload: Bytes) -> Result<()> {
        let dg = crate::dgram::encode(self.stream_id, payload);
        self.dgram_conn
            .send_datagram(dg)
            .map_err(|e| QuicError::Conn(e.to_string()))
    }

    /// Receive the next UDP datagram from the target. `None` once the connection/association ends.
    pub async fn recv(&self) -> Option<Bytes> {
        let mut state = self.receive.lock().await;
        if state.ended {
            return None;
        }
        let DatagramReceive {
            inbound, stream, ..
        } = &mut *state;
        let result = loop {
            tokio::select! {
                value = inbound.recv() => break value,
                _ = self.dgram_conn.closed() => break None,
                value = stream.recv_data() => match value {
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break None,
                },
            }
        };
        if result.is_none() {
            state.ended = true;
            state.inbound.close();
            crate::dgram::deregister(&self.registry, self.stream_id).await;
        }
        result
    }
}

impl Drop for QuicDatagramFlow {
    fn drop(&mut self) {
        // Remove our demux entry so the table doesn't accumulate stale associations over a
        // long-lived connection. Deregistration is async; do it detached (best-effort).
        let (registry, stream_id) = (self.registry.clone(), self.stream_id);
        tokio::spawn(async move {
            crate::dgram::deregister(&registry, stream_id).await;
        });
    }
}

/// Establish a QUIC connection to `server_addr` using the default
/// [`crate::endpoint::QuicTransportProfile::Balanced`] profile (preferring QUICv2 with transparent
/// QUICv1 fallback) and return a [`QuicConn`].
/// The HTTP/3 connection driver is spawned onto the Tokio runtime and runs
/// for the lifetime of the returned handle.
pub async fn connect_quic(
    server_addr: SocketAddr,
    server_name: &str,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
) -> Result<QuicConn> {
    connect_quic_with_profile(
        server_addr,
        server_name,
        short_id,
        verification,
        crate::endpoint::QuicTransportProfile::default(),
    )
    .await
}

/// Establish a QUIC connection to `server_addr` with an explicit
/// [`crate::endpoint::QuicTransportProfile`], attempting QUICv2 (`0x6b3343cf`) first and
/// transparently falling back to QUICv1 (`0x00000001`) if the server signals a version mismatch.
pub async fn connect_quic_with_profile(
    server_addr: SocketAddr,
    server_name: &str,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
    profile: crate::endpoint::QuicTransportProfile,
) -> Result<QuicConn> {
    connect_quic_with_tuning(
        server_addr,
        server_name,
        short_id,
        verification,
        profile,
        crate::endpoint::QuicTuningConfig::aegis_default(),
    )
    .await
}

/// Establish a QUIC connection with explicit [`crate::endpoint::QuicTuningConfig`] (used by
/// Phase 07/08 controlled single-variable experiments).
pub async fn connect_quic_with_tuning(
    server_addr: SocketAddr,
    server_name: &str,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
    profile: crate::endpoint::QuicTransportProfile,
    tuning: crate::endpoint::QuicTuningConfig,
) -> Result<QuicConn> {
    let (ep, socket_buffers) = crate::endpoint::client_endpoint_with_tuning(
        verification.clone(),
        server_addr,
        profile,
        tuning,
    )?;
    let (conn, quic_version) = match ep
        .connect(server_addr, server_name)
        .map_err(|e| QuicError::Conn(e.to_string()))?
        .await
    {
        Ok(conn) => (conn, crate::endpoint::QUIC_VERSION_V2),
        Err(quinn::ConnectionError::VersionMismatch) => {
            let v1_cfg = crate::endpoint::client_config_with_version_and_tuning(
                verification,
                profile,
                crate::endpoint::QUIC_VERSION_V1,
                tuning,
            )?;
            let conn = ep
                .connect_with(v1_cfg, server_addr, server_name)
                .map_err(|e| QuicError::Conn(e.to_string()))?
                .await
                .map_err(|e| QuicError::Conn(e.to_string()))?;
            (conn, crate::endpoint::QUIC_VERSION_V1)
        }
        Err(e) => return Err(QuicError::Conn(e.to_string())),
    };
    // Keep a clone of the raw QUIC connection for CONNECT-UDP datagram I/O; the h3 driver owns the
    // wrapped one. Enable extended CONNECT (to send `:protocol=connect-udp`) and H3 datagrams.
    let dgram_conn = conn.clone();
    let mut builder = h3::client::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let (mut driver, send_req): (h3::client::Connection<h3_quinn::Connection, Bytes>, _) = builder
        .build(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    // The driver MUST stay alive for the whole connection — poll it forever.
    // When it completes, the connection has closed: flip the `closed` signal.
    let (closed_tx, closed_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        let _ = closed_tx.send(true);
    });
    // One demux task per connection fans inbound datagrams out to their per-target associations.
    let registry = crate::dgram::new_registry();
    tokio::spawn(crate::dgram::demux_loop(
        dgram_conn.clone(),
        registry.clone(),
    ));
    Ok(QuicConn {
        send_req,
        short_id,
        closed: closed_rx,
        dgram_conn,
        registry,
        quic_version,
        socket_buffers,
    })
}

static LAST_GOOD_ADDRS: OnceLock<crate::happy_eyeballs::LastGoodAddrCache> = OnceLock::new();

/// Process-local Happy Eyeballs cache of the last working server [`SocketAddr`] per host key.
pub fn last_good_addr_cache() -> &'static crate::happy_eyeballs::LastGoodAddrCache {
    LAST_GOOD_ADDRS.get_or_init(crate::happy_eyeballs::LastGoodAddrCache::new)
}

fn host_cache_key(server_name: &str, verification: &crate::endpoint::CertVerification) -> String {
    match verification {
        crate::endpoint::CertVerification::Roots => format!("{server_name}|roots"),
        crate::endpoint::CertVerification::Pinned(pin) => {
            format!("{server_name}|pin:{}", hex::encode(pin))
        }
    }
}

/// Scope key for [`last_good_addr_cache`] incorporating optional `network_scope` and
/// `network_epoch` alongside `server_name` and `verification`, so distinct networks and network
/// epochs never bleed cached Happy Eyeballs address ordering into each other (M4).
pub fn scoped_host_cache_key(
    network_scope: Option<&str>,
    network_epoch: Option<u64>,
    server_name: &str,
    verification: &crate::endpoint::CertVerification,
) -> String {
    let base = host_cache_key(server_name, verification);
    match (
        network_scope.map(str::trim).filter(|s| !s.is_empty()),
        network_epoch,
    ) {
        (Some(scope), Some(epoch)) => format!("{scope}|e={epoch}|{base}"),
        (Some(scope), None) => format!("{scope}|{base}"),
        (None, Some(epoch)) => format!("e={epoch}|{base}"),
        (None, None) => base,
    }
}

/// Deferred [`crate::happy_eyeballs::LastGoodAddrCache`] action produced by
/// [`connect_quic_multi_deferred`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicAddrCacheAction {
    Record(SocketAddr),
    Invalidate,
}

/// Deferred Happy Eyeballs address-cache update bound to an explicit scoped `cache_key`.
///
/// Callers with epoch/attempt commit guards (e.g. `leshiy-client`'s `DeferredDialCommit`) invoke
/// [`Self::apply`] ONLY after confirming their dial's `network_epoch` and monotonic `attempt_id`
/// are still current, ensuring discarded stale-epoch dials never reorder future candidate lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicAddrCacheUpdate {
    pub cache_key: String,
    pub action: QuicAddrCacheAction,
}

impl QuicAddrCacheUpdate {
    /// Apply this staged mutation to the process-local [`last_good_addr_cache`].
    pub fn apply(&self) {
        let cache = last_good_addr_cache();
        match self.action {
            QuicAddrCacheAction::Record(addr) => cache.record(&self.cache_key, addr),
            QuicAddrCacheAction::Invalidate => cache.invalidate(&self.cache_key),
        }
    }
}

/// Race resolved candidate addresses (e.g. AAAA/A or port-hopped targets) using RFC 8305-inspired
/// Happy Eyeballs ordering and staggered bounded concurrency, returning the first QUIC connection
/// that establishes and cleanly aborting losing in-flight attempts.
///
/// The winning [`SocketAddr`] is cached in the process-local [`last_good_addr_cache`] so subsequent
/// reconnects promote it first.
pub async fn connect_quic_multi(
    addrs: &[SocketAddr],
    server_name: &str,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
) -> Result<QuicConn> {
    connect_quic_multi_with_profile(
        addrs,
        server_name,
        short_id,
        verification,
        crate::endpoint::QuicTransportProfile::default(),
    )
    .await
}

/// As [`connect_quic_multi`], using an explicit [`crate::endpoint::QuicTransportProfile`].
pub async fn connect_quic_multi_with_profile(
    addrs: &[SocketAddr],
    server_name: &str,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
    profile: crate::endpoint::QuicTransportProfile,
) -> Result<QuicConn> {
    connect_quic_multi_with_budget(
        addrs,
        server_name,
        short_id,
        verification,
        profile,
        crate::happy_eyeballs::DEFAULT_TOTAL_BUDGET,
    )
    .await
}

/// Race resolved candidate addresses using Happy Eyeballs ordering scoped to `cache_key`
/// (typically built via [`scoped_host_cache_key`]) WITHOUT mutating [`last_good_addr_cache`]
/// eagerly.
///
/// Returns `(result, cache_update)` so callers with epoch/attempt commit guards can commit or
/// discard the address-cache mutation atomically with dial publication (M4).
pub async fn connect_quic_multi_deferred(
    addrs: &[SocketAddr],
    server_name: &str,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
    profile: crate::endpoint::QuicTransportProfile,
    total_budget: Duration,
    cache_key: String,
) -> (Result<QuicConn>, Option<QuicAddrCacheUpdate>) {
    let cache = last_good_addr_cache();
    let preferred = cache.get(&cache_key);
    let ordered = crate::happy_eyeballs::interleave_candidates(addrs.to_vec(), preferred);
    let server_name_owned = server_name.to_owned();

    let race_result = crate::happy_eyeballs::race_candidates(
        ordered,
        total_budget,
        crate::happy_eyeballs::DEFAULT_STAGGER_DELAY,
        crate::happy_eyeballs::DEFAULT_MAX_CONCURRENT,
        move |addr| {
            let sni = server_name_owned.clone();
            let ver = verification.clone();
            async move { connect_quic_with_profile(addr, &sni, short_id, ver, profile).await }
        },
    )
    .await;

    match race_result {
        Ok((winning_addr, conn)) => (
            Ok(conn),
            Some(QuicAddrCacheUpdate {
                cache_key,
                action: QuicAddrCacheAction::Record(winning_addr),
            }),
        ),
        Err(err) => {
            let update = if !matches!(err, crate::happy_eyeballs::RaceError::EmptyCandidates) {
                Some(QuicAddrCacheUpdate {
                    cache_key,
                    action: QuicAddrCacheAction::Invalidate,
                })
            } else {
                None
            };
            (Err(err.into()), update)
        }
    }
}

/// As [`connect_quic_multi_with_profile`], with an explicit overall dial budget shared across all
/// Happy Eyeballs candidate attempts (max 2 concurrent, 250 ms stagger).
pub async fn connect_quic_multi_with_budget(
    addrs: &[SocketAddr],
    server_name: &str,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
    profile: crate::endpoint::QuicTransportProfile,
    total_budget: Duration,
) -> Result<QuicConn> {
    let cache_key = host_cache_key(server_name, &verification);
    let (res, update) = connect_quic_multi_deferred(
        addrs,
        server_name,
        short_id,
        verification,
        profile,
        total_budget,
        cache_key,
    )
    .await;
    if let Some(u) = update {
        u.apply();
    }
    res
}

/// Bind a SOCKS5 listener on `socks_addr` and forward every CONNECT request
/// over the established QUIC connection.
pub async fn serve_socks5(conn: QuicConn, socks_addr: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(socks_addr).await?;
    serve_socks5_on(conn, listener).await
}

/// As [`serve_socks5`], but on a listener the caller already bound, so bind failures
/// surface before the caller announces readiness or mutates host state.
pub async fn serve_socks5_on(conn: QuicConn, listener: TcpListener) -> Result<()> {
    let auth = bearer_auth(conn.short_id);
    let send_req = conn.send_req;
    loop {
        let (cli, _) = listener.accept().await?;
        cli.set_nodelay(true).ok();
        // Clone the sender — SendRequest<h3_quinn::OpenStreams, Bytes> is Clone.
        let send_req = send_req.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            let Ok((target, cli)) = socks5_accept(cli).await.map_err(|_| ()) else {
                return;
            };
            let _ = tunnel_one(send_req, &auth, &target, cli).await;
        });
    }
}

/// Run the QUIC client: connect to `server_addr` using the given `verification` strategy,
/// then listen on `socks_addr` and proxy SOCKS5 CONNECT requests over the QUIC connection.
/// The `short_id` is sent as a standard `authorization: Bearer <hex>` header on each tunnel
/// request.
///
/// This is a convenience compose of [`connect_quic`] + [`serve_socks5`].
pub async fn run_quic_client(
    server_addr: SocketAddr,
    server_name: &str,
    socks_addr: SocketAddr,
    short_id: [u8; 8],
    verification: crate::endpoint::CertVerification,
) -> Result<()> {
    serve_socks5(
        connect_quic(server_addr, server_name, short_id, verification).await?,
        socks_addr,
    )
    .await
}

/// Open an H3 CONNECT tunnel to `target` on the given [`QuicConn`] and return the
/// split send/recv halves.  This is the same CONNECT handshake as `tunnel_one` but
/// returns the stream halves instead of piping a TcpStream — used by `ConnectorEgress`.
pub async fn open_connect(
    conn: &QuicConn,
    target: &str,
) -> Result<(
    h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
)> {
    let auth = bearer_auth(conn.short_id);
    let mut send_req = conn.send_req.clone();
    let req = http::Request::builder()
        .method(Method::CONNECT)
        .uri(target)
        .header(http::header::AUTHORIZATION, &auth)
        .body(())
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    let mut stream = send_req
        .send_request(req)
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    let resp = stream
        .recv_response()
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    if resp.status() != 200 {
        // Per-stream failure on a HEALTHY connection (e.g. the Exit's egress replied
        // 502 because netguard blocked the target). Typed so the caller does NOT tear
        // down the whole connector connection over a single bad target.
        return Err(QuicError::ConnectStatus(resp.status().as_u16()));
    }
    Ok(stream.split())
}

async fn tunnel_one(
    mut send_req: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    auth: &str,
    target: &str,
    cli: tokio::net::TcpStream,
) -> Result<()> {
    let req = http::Request::builder()
        .method(Method::CONNECT)
        .uri(target)
        .header(http::header::AUTHORIZATION, auth)
        .body(())
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    let mut stream = send_req
        .send_request(req)
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    let resp = stream
        .recv_response()
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    if resp.status() != 200 {
        return Err(QuicError::Conn(format!("connect status {}", resp.status())));
    }
    let (mut send, mut recv) = stream.split();
    let (mut cr, mut cw) = cli.into_split();
    let c2q = async move {
        let mut b = vec![0u8; 16384];
        loop {
            let n = cr.read(&mut b).await?;
            if n == 0 {
                break;
            }
            send.send_data(Bytes::copy_from_slice(&b[..n]))
                .await
                .map_err(|e| QuicError::Conn(e.to_string()))?;
        }
        let _ = send.finish().await;
        Ok::<(), QuicError>(())
    };
    let q2c = async move {
        while let Some(mut chunk) = recv
            .recv_data()
            .await
            .map_err(|e| QuicError::Conn(e.to_string()))?
        {
            while chunk.has_remaining() {
                let c = chunk.chunk();
                let n = c.len();
                cw.write_all(c).await?;
                chunk.advance(n);
            }
        }
        Ok::<(), QuicError>(())
    };
    let _ = tokio::join!(c2q, q2c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::CertVerification;

    #[test]
    fn r4_m4_scoped_host_cache_key_isolates_networks_and_epochs_and_defers_updates() {
        let ver = CertVerification::Pinned([0x42u8; 32]);
        let key_a_e0 = scoped_host_cache_key(Some("wifi-a"), Some(0), "edge.example.test", &ver);
        let key_b_e1 = scoped_host_cache_key(Some("lte-b"), Some(1), "edge.example.test", &ver);
        let key_a_e2 = scoped_host_cache_key(Some("wifi-a"), Some(2), "edge.example.test", &ver);
        assert_ne!(key_a_e0, key_b_e1);
        assert_ne!(key_a_e0, key_a_e2);
        assert_ne!(key_b_e1, key_a_e2);

        let cache = last_good_addr_cache();
        cache.invalidate(&key_a_e0);
        cache.invalidate(&key_b_e1);
        cache.invalidate(&key_a_e2);

        let addr_a0: SocketAddr = "198.51.100.11:8443".parse().unwrap();
        let addr_a2: SocketAddr = "198.51.100.22:8443".parse().unwrap();

        // Unapplied deferred update MUST NOT touch the shared cache!
        let stale_update = QuicAddrCacheUpdate {
            cache_key: key_a_e0.clone(),
            action: QuicAddrCacheAction::Record(addr_a0),
        };
        assert_eq!(cache.get(&key_a_e0), None);
        assert_eq!(cache.get(&key_b_e1), None);
        assert_eq!(cache.get(&key_a_e2), None);

        // Applying an epoch-2 update ONLY affects key_a_e2 (never key_b_e1 or key_a_e0).
        let fresh_update = QuicAddrCacheUpdate {
            cache_key: key_a_e2.clone(),
            action: QuicAddrCacheAction::Record(addr_a2),
        };
        fresh_update.apply();
        assert_eq!(cache.get(&key_a_e2), Some(addr_a2));
        assert_eq!(cache.get(&key_b_e1), None);
        assert_eq!(cache.get(&key_a_e0), None);

        // Even if someone applied the epoch-0 update separately, epoch-2 and B remain untouched.
        stale_update.apply();
        assert_eq!(cache.get(&key_a_e2), Some(addr_a2));
        assert_eq!(cache.get(&key_b_e1), None);

        // Clean up process-local cache entries used by this test.
        cache.invalidate(&key_a_e0);
        cache.invalidate(&key_b_e1);
        cache.invalidate(&key_a_e2);
    }

    #[tokio::test]
    async fn r4_m4_connect_quic_multi_deferred_empty_candidates_produces_no_cache_mutation() {
        let ver = CertVerification::Pinned([0x43u8; 32]);
        let key = scoped_host_cache_key(Some("wifi-empty"), Some(99), "empty.example.test", &ver);
        let cache = last_good_addr_cache();
        let addr: SocketAddr = "198.51.100.33:8443".parse().unwrap();
        cache.record(&key, addr);

        let (res, update) = connect_quic_multi_deferred(
            &[],
            "empty.example.test",
            [1u8; 8],
            ver,
            crate::endpoint::QuicTransportProfile::default(),
            Duration::from_millis(50),
            key.clone(),
        )
        .await;
        assert!(res.is_err());
        assert!(update.is_none());
        assert_eq!(cache.get(&key), Some(addr));
        cache.invalidate(&key);
    }
}
