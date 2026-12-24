//! QUIC/HTTP3 server: h3 dispatch, CONNECT auth tunnel + web masquerade (ADR-0019, ADR-0023).
use crate::masquerade::Masquerade;
use crate::{QuicError, Result};
use bytes::{Buf, Bytes};
use http::{Method, StatusCode};
use leshiy_reality::egress::Egress;
use leshiy_reality::user::{UserLimits, UserStore};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Conservative default concurrent QUIC connection cap matching `SmallVps` (1–2 GiB RAM VPS, H4).
pub const DEFAULT_MAX_QUIC_CONNS: usize = 128;
/// Conservative default per-IP (/32 v4, /64 v6) concurrent QUIC connection cap (H4).
pub const DEFAULT_MAX_QUIC_CONNS_PER_IP: usize = 16;
/// Conservative default concurrent pre-auth/pending QUIC handshakes (H4).
pub const DEFAULT_MAX_PENDING_HANDSHAKES: usize = 32;
/// Wall-clock bound on completing an incoming QUIC handshake before releasing its slot (H4).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum silence in the remaining direction after the opposite direction cleanly half-closes (P0.2).
pub const QUIC_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard total cap for draining a half-closed stream even under slow trickle traffic (P0.2).
pub const QUIC_HALF_CLOSE_TOTAL_LIMIT: Duration = Duration::from_secs(600);
/// Overall wall-clock bound on dialing egress (`open` / `open_udp`) while holding a shared egress
/// permit (M2).
pub const DEFAULT_EGRESS_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// Polling interval for `UserStore::still_allowed` re-checks during egress open and active relays.
const QUIC_REVOCATION_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Maximum pre-200 pipelined client bytes buffered while waiting for TCP `egress.open()`.
const MAX_PRE_OPEN_BUFFER_BYTES: usize = 64 * 1024;
/// Bounded timeout when writing an HTTP error response (`502`/`503`/`504`) after dropping permits.
const ERROR_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Pre-auth and concurrent connection admission limits for the QUIC server (H4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicConnectionLimits {
    /// Maximum total concurrent QUIC connections (active + handshaking).
    pub max_conns: usize,
    /// Maximum concurrent QUIC connections per source bucket (/32 v4, /64 v6).
    pub max_conns_per_ip: usize,
    /// Maximum concurrent in-flight QUIC handshakes waiting on `incoming.await`.
    pub max_pending_handshakes: usize,
}

impl Default for QuicConnectionLimits {
    fn default() -> Self {
        Self {
            max_conns: DEFAULT_MAX_QUIC_CONNS,
            max_conns_per_ip: DEFAULT_MAX_QUIC_CONNS_PER_IP,
            max_pending_handshakes: DEFAULT_MAX_PENDING_HANDSHAKES,
        }
    }
}

/// Runtime options for [`serve_quic_on_endpoint_with_options`].
#[derive(Clone)]
pub struct QuicServerOptions {
    /// Concurrent total, per-IP, and pending-handshake admission caps (H4).
    pub connection_limits: QuicConnectionLimits,
    /// Wall-clock limit for completing an incoming QUIC handshake.
    pub handshake_timeout: Duration,
    /// Idle bound on the remaining half-open direction after receiving FIN (P0.2).
    pub half_close_idle_timeout: Duration,
    /// Hard total bound on draining a half-closed stream even under slow trickle traffic (P0.2).
    pub half_close_total_limit: Duration,
    /// Overall wall-clock bound on `egress.open` / `egress.open_udp` while holding a shared
    /// egress permit (M2).
    pub egress_open_timeout: Duration,
    /// Optional server-side telemetry + datagram diagnostics collector.
    pub telemetry: Option<Arc<crate::stats::QuicServerTelemetry>>,
    /// Optional privacy-safe callback for datagram decode/demux/send drop events.
    pub datagram_hook: Option<crate::stats::DatagramDiagHook>,
    /// Optional shared L1+L2 session/connection admission semaphore (High #5).
    /// When set, each accepted QUIC connection acquires one RAII permit before spawning
    /// (silently ignoring excess connections when exhausted, releasing synchronously on drop).
    pub shared_session_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    /// Optional shared concurrent egress tunnel semaphore (High #5) bounding simultaneous
    /// outbound TCP CONNECT and CONNECT-UDP relays across L1 QUIC and L2 REALITY.
    /// When exhausted, new tunnel requests receive HTTP 503 Service Unavailable cleanly.
    pub shared_egress_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    /// Test-only hook: optional pause right after sending CONNECT-UDP `200 OK` to verify that
    /// server-side `DatagramRegistry` registration happens BEFORE `200 OK` (P0.0).
    #[doc(hidden)]
    pub udp_post_response_delay: Option<Duration>,
}

impl Default for QuicServerOptions {
    fn default() -> Self {
        Self {
            connection_limits: QuicConnectionLimits::default(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            half_close_idle_timeout: QUIC_HALF_CLOSE_IDLE_TIMEOUT,
            half_close_total_limit: QUIC_HALF_CLOSE_TOTAL_LIMIT,
            egress_open_timeout: DEFAULT_EGRESS_OPEN_TIMEOUT,
            telemetry: None,
            datagram_hook: None,
            shared_session_semaphore: None,
            shared_egress_semaphore: None,
            udp_post_response_delay: None,
        }
    }
}

impl QuicServerOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_connection_limits(mut self, limits: QuicConnectionLimits) -> Self {
        self.connection_limits = limits;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn with_half_close_timeouts(mut self, idle: Duration, total: Duration) -> Self {
        self.half_close_idle_timeout = idle;
        self.half_close_total_limit = total;
        self
    }

    pub fn with_egress_open_timeout(mut self, timeout: Duration) -> Self {
        self.egress_open_timeout = timeout;
        self
    }

    pub fn with_telemetry(mut self, telemetry: Arc<crate::stats::QuicServerTelemetry>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    pub fn with_datagram_hook(mut self, hook: crate::stats::DatagramDiagHook) -> Self {
        self.datagram_hook = Some(hook);
        self
    }

    pub fn with_shared_session_semaphore(mut self, semaphore: Arc<tokio::sync::Semaphore>) -> Self {
        self.shared_session_semaphore = Some(semaphore);
        self
    }

    pub fn with_shared_egress_semaphore(mut self, semaphore: Arc<tokio::sync::Semaphore>) -> Self {
        self.shared_egress_semaphore = Some(semaphore);
        self
    }

    #[doc(hidden)]
    pub fn with_udp_post_response_delay(mut self, delay: Duration) -> Self {
        self.udp_post_response_delay = Some(delay);
        self
    }
}

struct UdpTaskGuard {
    diagnostics: Arc<crate::stats::DatagramDiagnostics>,
}

impl UdpTaskGuard {
    fn enter(diagnostics: Arc<crate::stats::DatagramDiagnostics>) -> Self {
        diagnostics.inc_udp_tasks();
        Self { diagnostics }
    }
}

impl Drop for UdpTaskGuard {
    fn drop(&mut self) {
        self.diagnostics.dec_udp_tasks();
    }
}

/// RAII shutdown guard owned by [`serve_quic_on_endpoint_with_options`].
///
/// When the QUIC server accept loop exits or is aborted/dropped (e.g. during QUIC server reload or
/// restart), signals all in-flight connection and request tasks (including hung `egress.open` /
/// `open_udp` calls) and closes the endpoint so shared session and egress permits return promptly
/// to baseline (M2).
struct ServerShutdownGuard {
    endpoint: quinn::Endpoint,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl Drop for ServerShutdownGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.endpoint.close(0u32.into(), b"server shutdown");
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if shutdown_rx.wait_for(|&s| s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn run_quic_server(
    listen: SocketAddr,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    store: Arc<dyn UserStore>,
    masquerade: Masquerade,
    egress: Arc<dyn Egress>,
) -> Result<()> {
    run_quic_server_with_options(
        listen,
        certs,
        key,
        store,
        masquerade,
        egress,
        QuicServerOptions::default(),
    )
    .await
}

/// Bind a QUIC server endpoint with bounded incoming limits and socket buffer audit capture (M6/H4),
/// then run the accept loop with [`QuicServerOptions`].
pub async fn run_quic_server_with_options(
    listen: SocketAddr,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    store: Arc<dyn UserStore>,
    masquerade: Masquerade,
    egress: Arc<dyn Egress>,
    options: QuicServerOptions,
) -> Result<()> {
    let (ep, audit) = crate::endpoint::server_endpoint_with_limits(
        listen,
        certs,
        key,
        crate::endpoint::QuicTransportProfile::default(),
        crate::endpoint::QuicTuningConfig::aegis_default(),
        Some(options.connection_limits.max_pending_handshakes),
    )?;
    if let Some(ref tel) = options.telemetry {
        tel.record_server_socket_buffers(audit);
    }
    serve_quic_on_endpoint_with_options(ep, store, masquerade, egress, options).await
}

/// Run the accept loop on an already-built [`quinn::Endpoint`], spawning a detached
/// per-connection handler for each incoming connection.
///
/// Exposed so callers (e.g. tests) can own the `Endpoint` and call
/// `endpoint.close(..)` to immediately tear down ALL of its live connections — which
/// `run_quic_server` cannot offer because it owns the endpoint internally.
pub async fn serve_quic_on_endpoint(
    endpoint: quinn::Endpoint,
    store: Arc<dyn UserStore>,
    masquerade: Masquerade,
    egress: Arc<dyn Egress>,
) -> Result<()> {
    serve_quic_on_endpoint_with_telemetry(endpoint, store, masquerade, egress, None).await
}

/// Run the accept loop on an already-built [`quinn::Endpoint`], optionally recording per-stream
/// `send_data`/`recv_data`/egress wait timings and before/after [`crate::stats::QuicStatsDelta`]
/// into `telemetry` (§7.2).
pub async fn serve_quic_on_endpoint_with_telemetry(
    endpoint: quinn::Endpoint,
    store: Arc<dyn UserStore>,
    masquerade: Masquerade,
    egress: Arc<dyn Egress>,
    telemetry: Option<Arc<crate::stats::QuicServerTelemetry>>,
) -> Result<()> {
    let mut opts = QuicServerOptions::new();
    opts.telemetry = telemetry;
    serve_quic_on_endpoint_with_options(endpoint, store, masquerade, egress, opts).await
}

/// Run the accept loop on an already-built [`quinn::Endpoint`] configured via [`QuicServerOptions`].
pub async fn serve_quic_on_endpoint_with_options(
    endpoint: quinn::Endpoint,
    store: Arc<dyn UserStore>,
    masquerade: Masquerade,
    egress: Arc<dyn Egress>,
    options: QuicServerOptions,
) -> Result<()> {
    // Pre-auth admission control bound to ResourceProfile (H4/H5): no client cert is required, so
    // without bounded total, per-IP, and pending-handshake limits an unauthenticated flood could
    // exhaust RAM/FDs on a 1.9 GiB VPS before auth runs. Excess attempts are ignored silently
    // (no response), so admission control is not a probe oracle.
    let max_conns = options.connection_limits.max_conns.max(1);
    let max_conns_per_ip = options
        .connection_limits
        .max_conns_per_ip
        .clamp(1, max_conns);
    let max_pending = options
        .connection_limits
        .max_pending_handshakes
        .clamp(1, max_conns);
    let limiter = leshiy_reality::connlimit::ConnLimiter::new(max_conns, max_conns_per_ip);
    let pending_handshakes = Arc::new(tokio::sync::Semaphore::new(max_pending));
    let shared_session_sem = options.shared_session_semaphore.clone();
    let datagram_diag = options
        .telemetry
        .as_ref()
        .map(|t| t.datagram_diagnostics())
        .unwrap_or_else(|| Arc::new(crate::stats::DatagramDiagnostics::new()));
    if let Some(hook) = options.datagram_hook.clone() {
        datagram_diag.set_hook(Some(hook));
    }
    let handshake_timeout = options.handshake_timeout;
    let options = Arc::new(options);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let _shutdown_guard = ServerShutdownGuard {
        endpoint: endpoint.clone(),
        shutdown_tx,
    };
    while let Some(incoming) = endpoint.accept().await {
        let ip = leshiy_reality::netguard::canonical_ip(incoming.remote_address().ip());
        let Some(guard) = limiter.try_acquire(ip) else {
            incoming.ignore();
            continue;
        };
        let shared_session_permit = match &shared_session_sem {
            Some(sem) => match sem.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    drop(guard);
                    incoming.ignore();
                    continue;
                }
            },
            None => None,
        };
        let Ok(handshake_permit) = pending_handshakes.clone().try_acquire_owned() else {
            drop(shared_session_permit);
            drop(guard);
            incoming.ignore();
            continue;
        };
        let (store, masq, egress, options, datagram_diag, mut conn_shutdown_rx) = (
            store.clone(),
            masquerade.clone(),
            egress.clone(),
            options.clone(),
            datagram_diag.clone(),
            shutdown_rx.clone(),
        );
        tokio::spawn(async move {
            let _guard = guard; // released synchronously when the connection handler returns/drops
            let _shared_session_permit = shared_session_permit;
            let conn = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut conn_shutdown_rx) => {
                    drop(handshake_permit);
                    return;
                }
                res = tokio::time::timeout(handshake_timeout, incoming) => match res {
                    Ok(Ok(conn)) => {
                        drop(handshake_permit);
                        conn
                    }
                    _ => {
                        drop(handshake_permit);
                        return;
                    }
                },
            };
            let _ = serve_h3_conn(
                conn,
                store,
                masq,
                egress,
                options,
                datagram_diag,
                conn_shutdown_rx,
            )
            .await;
        });
    }
    Ok(())
}

/// Maximum QPACK header-section size we advertise to peers (H3 SETTINGS), in bytes (M7).
const MAX_FIELD_SECTION_SIZE: u64 = 16 * 1024;

async fn serve_h3_conn(
    conn: quinn::Connection,
    store: Arc<dyn UserStore>,
    masq: Masquerade,
    egress: Arc<dyn Egress>,
    options: Arc<QuicServerOptions>,
    datagram_diag: Arc<crate::stats::DatagramDiagnostics>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    if *shutdown_rx.borrow_and_update() {
        return Ok(());
    }
    // Keep a clone of the raw QUIC connection for connection-level datagram I/O (CONNECT-UDP);
    // the h3 driver owns the wrapped one. Enable extended CONNECT (so `:protocol=connect-udp` is
    // accepted) and H3 datagrams in the SETTINGS.
    let dgram_conn = conn.clone();
    let mut builder = h3::server::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    // Cap the QPACK header-block budget we advertise. h3's default is effectively unbounded
    // (VarInt::MAX), which — with no client cert required — lets a peer consume sizable pre-auth
    // memory via oversized header blocks. 16 KiB is far above any real leshiy-auth/:authority
    // header and far below anything useful for abuse (M7).
    builder.max_field_section_size(MAX_FIELD_SECTION_SIZE);
    let mut h3 = tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        res = builder.build(h3_quinn::Connection::new(conn)) => {
            res.map_err(|e| QuicError::Conn(e.to_string()))?
        }
    };
    // One demux task per connection fans inbound datagrams out to their CONNECT-UDP handlers.
    // Use a process-wide monotonic opaque session ID (Low-2) instead of pointer-derived
    // `conn.stable_id()` so exported diagnostics/events/hooks never collide across drops.
    let conn_id = crate::stats::next_quic_session_id();
    let registry = crate::dgram::new_registry_with_diagnostics_and_conn(datagram_diag, conn_id);
    tokio::spawn(crate::dgram::demux_loop(
        dgram_conn.clone(),
        registry.clone(),
    ));
    loop {
        if *shutdown_rx.borrow_and_update() {
            break;
        }
        let resolver = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => break,
            accepted = h3.accept() => match accepted {
                Ok(Some(resolver)) => resolver,
                Ok(None) | Err(_) => break,
            },
        };
        let (req, stream) = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => break,
            resolved = resolver.resolve_request() => match resolved {
                Ok(x) => x,
                Err(_) => continue,
            },
        };
        let (store, masq, egress, options) =
            (store.clone(), masq.clone(), egress.clone(), options.clone());
        let (dgram_conn, registry, req_shutdown_rx) =
            (dgram_conn.clone(), registry.clone(), shutdown_rx.clone());
        tokio::spawn(async move {
            let _ = handle_request(
                req,
                stream,
                store,
                masq,
                egress,
                dgram_conn,
                registry,
                options,
                req_shutdown_rx,
            )
            .await;
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_request(
    req: http::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    store: Arc<dyn UserStore>,
    masq: Masquerade,
    egress: Arc<dyn Egress>,
    dgram_conn: quinn::Connection,
    registry: crate::dgram::DatagramRegistry,
    options: Arc<QuicServerOptions>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    if *req.method() == Method::CONNECT
        && let Some(sid) = auth_short_id(&req)
        && let Some(limits) = store.authorize(&sid, now_secs())
        && let Some(target) = req.uri().authority().map(|a| a.as_str().to_string())
    {
        // Extended CONNECT with `:protocol = connect-udp` (RFC 9298) → UDP datagram tunnel;
        // a plain CONNECT → TCP stream tunnel.
        let is_udp =
            req.extensions().get::<h3::ext::Protocol>() == Some(&h3::ext::Protocol::CONNECT_UDP);
        if is_udp {
            return tunnel_udp(
                stream,
                &target,
                sid,
                limits,
                store,
                egress,
                dgram_conn,
                registry,
                options,
                shutdown_rx,
            )
            .await;
        }
        return tunnel(
            stream,
            &target,
            sid,
            limits,
            store,
            egress,
            dgram_conn,
            options,
            shutdown_rx,
        )
        .await;
    }
    serve_masquerade(req, stream, masq).await
}

fn decode_short_id_hex(v: &str) -> Option<[u8; 8]> {
    if v.len() != 16 {
        return None;
    }
    let bytes = hex::decode(v).ok()?;
    bytes.as_slice().try_into().ok()
}

fn auth_short_id(req: &http::Request<()>) -> Option<[u8; 8]> {
    if let Some(auth) = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        // Standard RFC 9110/6750 Bearer scheme (case-insensitive scheme token).
        if auth.len() > 7
            && auth.as_bytes()[..7].eq_ignore_ascii_case(b"bearer ")
            && let Some(sid) = decode_short_id_hex(&auth[7..])
        {
            return Some(sid);
        }
    }
    // Legacy backwards-compatible custom header.
    let v = req.headers().get("leshiy-auth")?.to_str().ok()?;
    decode_short_id_hex(v)
}

async fn serve_masquerade(
    req: http::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    masq: Masquerade,
) -> Result<()> {
    match masq {
        Masquerade::Page(html) => serve_masquerade_page(req, stream, html).await,
        Masquerade::Reverse(origin) => serve_masquerade_reverse(req, stream, &origin).await,
    }
}

/// Static-page masquerade: 200 + `html` for GET/HEAD "/", else 404.
async fn serve_masquerade_page(
    req: http::Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    html: String,
) -> Result<()> {
    let is_head = *req.method() == Method::HEAD;
    // Serve 200 only for GET or HEAD "/"; unauthorized CONNECT and everything else gets 404.
    // HEAD gets the correct status but NO body (RFC 9110 §9.3.2).
    let path_root = req.uri().path() == "/" && *req.method() != Method::CONNECT;
    let (status, body, ctype) = if (*req.method() == Method::GET || is_head) && path_root {
        (StatusCode::OK, html, "text/html; charset=utf-8")
    } else {
        (
            StatusCode::NOT_FOUND,
            "Not Found".to_string(),
            "text/plain; charset=utf-8",
        )
    };
    // Carry a realistic content-type so the canned page isn't trivially distinguishable from a
    // genuine H3 response by its missing headers (M8).
    let resp = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, ctype)
        .body(())
        .unwrap();
    stream
        .send_response(resp)
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    if !is_head {
        stream
            .send_data(Bytes::from(body))
            .await
            .map_err(|e| QuicError::Conn(e.to_string()))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    Ok(())
}

/// Reverse-proxy masquerade: fetch the request's method+path from the operator's real HTTP origin
/// and relay its status + body, so a prober sees a credible site. A HEAD gets the origin's status
/// with no body; an unreachable origin yields a 502.
async fn serve_masquerade_reverse(
    req: http::Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    origin: &str,
) -> Result<()> {
    let is_head = *req.method() == Method::HEAD;
    // CONNECT never reverse-proxies (an unauthorized CONNECT is a probe): map it to a 404 fetch by
    // requesting a path that the origin will 404 — but simplest is to only proxy GET/HEAD and 404
    // everything else, matching the static path's behavior.
    let proxied = *req.method() == Method::GET || is_head;
    let (status, headers, body) = if proxied {
        match crate::masquerade::fetch_origin(origin, req.method().as_str(), req.uri().path()).await
        {
            Some(r) => (
                StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_GATEWAY),
                r.headers,
                r.body,
            ),
            None => (
                StatusCode::BAD_GATEWAY,
                vec![(
                    "content-type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                )],
                b"Bad Gateway".to_vec(),
            ),
        }
    } else {
        (
            StatusCode::NOT_FOUND,
            vec![(
                "content-type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            b"Not Found".to_vec(),
        )
    };
    // Forward the allowlisted origin headers so the reverse-proxied response looks like a genuine
    // H3 fetch of the backend, not a header-stripped stub (M8). Invalid header names/values from
    // the origin are skipped rather than aborting the response.
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &headers {
        if let (Ok(n), Ok(v)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::header::HeaderValue::from_str(value),
        ) {
            builder = builder.header(n, v);
        }
    }
    let resp = builder
        .body(())
        .unwrap_or_else(|_| http::Response::builder().status(status).body(()).unwrap());
    stream
        .send_response(resp)
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    if !is_head {
        stream
            .send_data(Bytes::from(body))
            .await
            .map_err(|e| QuicError::Conn(e.to_string()))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    Ok(())
}

/// Await `fut`, applying `idle_limit` (per I/O step) and `total_limit` (since `peer_done` flipped)
/// once the opposite direction has cleanly half-closed (P0.2).
async fn await_half_close_step<F, T>(
    fut: F,
    peer_done: &tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    idle_limit: Duration,
    total_limit: Duration,
) -> std::result::Result<T, QuicError>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    let mut peer_done = peer_done.clone();
    loop {
        let done = *peer_done.borrow_and_update();
        if let Some(done_at) = done {
            let total_rem =
                (done_at + total_limit).saturating_duration_since(tokio::time::Instant::now());
            if total_rem.is_zero() {
                return Err(QuicError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "half-close drain total limit exceeded",
                )));
            }
            let budget = idle_limit.min(total_rem);
            return tokio::time::timeout(budget, &mut fut).await.map_err(|_| {
                QuicError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "half-close drain idle timeout",
                ))
            });
        }
        tokio::select! {
            biased;
            res = &mut fut => return Ok(res),
            changed = peer_done.changed() => {
                if changed.is_err() {
                    return Ok(fut.await);
                }
            }
        }
    }
}

enum QuicOpenAbort {
    EgressErr,
    TimedOut,
    ClientGone,
    PolicyDenied,
    ServerShutdown,
}

/// Race `egress.open` / `egress.open_udp` against an overall dial deadline, client stream
/// closure/reset, connection close, user revocation, and QUIC server reload/shutdown so a hung
/// DNS/TCP/UDP dial can never hold a shared egress slot after caller departure or reload (M2).
#[allow(clippy::too_many_arguments)]
async fn open_egress_guarded<F, T>(
    make_open: impl FnOnce() -> F,
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    dgram_conn: &quinn::Connection,
    sid: &[u8; 8],
    store: &dyn UserStore,
    open_timeout: Duration,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
    mut early_up: Option<&mut Vec<Bytes>>,
) -> std::result::Result<T, QuicOpenAbort>
where
    F: std::future::Future<Output = leshiy_reality::Result<T>>,
{
    if *shutdown_rx.borrow_and_update() {
        return Err(QuicOpenAbort::ServerShutdown);
    }
    if dgram_conn.close_reason().is_some() {
        return Err(QuicOpenAbort::ClientGone);
    }
    if !store.still_allowed(sid, now_secs()) {
        return Err(QuicOpenAbort::PolicyDenied);
    }

    let open_fut = make_open();
    tokio::pin!(open_fut);

    let deadline = tokio::time::sleep(open_timeout);
    tokio::pin!(deadline);

    let mut revoke_tick = tokio::time::interval(QUIC_REVOCATION_POLL_INTERVAL);
    revoke_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    revoke_tick.tick().await;

    let mut early_bytes = 0usize;
    let opened = loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown_rx) => return Err(QuicOpenAbort::ServerShutdown),
            _ = dgram_conn.closed() => return Err(QuicOpenAbort::ClientGone),
            _ = revoke_tick.tick() => {
                if !store.still_allowed(sid, now_secs()) {
                    return Err(QuicOpenAbort::PolicyDenied);
                }
            }
            _ = &mut deadline => return Err(QuicOpenAbort::TimedOut),
            recv = stream.recv_data() => match recv {
                Ok(Some(mut chunk)) => {
                    let n = chunk.remaining();
                    if let Some(bufs) = early_up.as_deref_mut() {
                        if early_bytes.saturating_add(n) > MAX_PRE_OPEN_BUFFER_BYTES {
                            return Err(QuicOpenAbort::ClientGone);
                        }
                        if n > 0 {
                            bufs.push(chunk.copy_to_bytes(n));
                            early_bytes += n;
                        }
                    }
                }
                Ok(None) | Err(_) => return Err(QuicOpenAbort::ClientGone),
            },
            res = &mut open_fut => break res,
        }
    };

    if *shutdown_rx.borrow_and_update() {
        drop(opened);
        return Err(QuicOpenAbort::ServerShutdown);
    }
    if dgram_conn.close_reason().is_some() {
        drop(opened);
        return Err(QuicOpenAbort::ClientGone);
    }
    if !store.still_allowed(sid, now_secs()) {
        drop(opened);
        return Err(QuicOpenAbort::PolicyDenied);
    }

    opened.map_err(|_| QuicOpenAbort::EgressErr)
}

async fn send_error_status_bounded(
    stream: &mut h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    status: StatusCode,
) {
    let _ = tokio::time::timeout(ERROR_RESPONSE_TIMEOUT, async {
        let _ = stream
            .send_response(http::Response::builder().status(status).body(()).unwrap())
            .await;
        let _ = stream.finish().await;
    })
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn tunnel(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    target: &str,
    sid: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    dgram_conn: quinn::Connection,
    options: Arc<QuicServerOptions>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut stream = stream;
    let telemetry = options.telemetry.clone();
    let half_close_idle = options.half_close_idle_timeout;
    let half_close_total = options.half_close_total_limit;
    let open_timeout = options.egress_open_timeout;
    let before_stats = telemetry
        .as_ref()
        .map(|_| crate::stats::QuicStatsSnapshot::from_connection(&dgram_conn));

    // Bound concurrent outbound egress tunnels across L1+L2 before dialing (High #5).
    // Rejects cleanly with HTTP 503 without tearing down the QUIC connection when exhausted.
    let _egress_permit = match &options.shared_egress_semaphore {
        Some(sem) => match sem.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                send_error_status_bounded(&mut stream, StatusCode::SERVICE_UNAVAILABLE).await;
                if let (Some(tel), Some(before)) = (telemetry, before_stats) {
                    let after = crate::stats::QuicStatsSnapshot::from_connection(&dgram_conn);
                    tel.record_stream_errored(0, 0, before, after);
                }
                return Ok(());
            }
        },
        None => None,
    };

    // Open egress connection guarded against dial timeout, client stream close/cancel,
    // revocation, and QUIC server reload/shutdown so `_egress_permit` never lingers (M2).
    let mut early_up = Vec::new();
    let (mut er, mut ew) = match open_egress_guarded(
        || egress.open(target),
        &mut stream,
        &dgram_conn,
        &sid,
        &*store,
        open_timeout,
        &mut shutdown_rx,
        Some(&mut early_up),
    )
    .await
    {
        Ok(halves) => halves,
        Err(reason) => {
            drop(_egress_permit);
            match reason {
                QuicOpenAbort::EgressErr => {
                    send_error_status_bounded(&mut stream, StatusCode::BAD_GATEWAY).await;
                }
                QuicOpenAbort::TimedOut => {
                    send_error_status_bounded(&mut stream, StatusCode::GATEWAY_TIMEOUT).await;
                }
                QuicOpenAbort::ClientGone
                | QuicOpenAbort::PolicyDenied
                | QuicOpenAbort::ServerShutdown => {
                    stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                }
            }
            if let (Some(tel), Some(before)) = (telemetry, before_stats) {
                let after = crate::stats::QuicStatsSnapshot::from_connection(&dgram_conn);
                tel.record_stream_errored(0, 0, before, after);
            }
            return Ok(());
        }
    };

    // Send 200, then bidirectional relay over the split h3 stream.
    let send_200 = tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown_rx) => Err(QuicError::Conn("server shutdown".into())),
        _ = dgram_conn.closed() => Err(QuicError::Conn("connection closed".into())),
        res = stream.send_response(http::Response::builder().status(200).body(()).unwrap()) => {
            res.map_err(|e| QuicError::Conn(e.to_string()))
        }
    };
    if let Err(e) = send_200 {
        drop(_egress_permit);
        if let (Some(tel), Some(before)) = (telemetry, before_stats) {
            let after = crate::stats::QuicStatsSnapshot::from_connection(&dgram_conn);
            tel.record_stream_errored(0, 0, before, after);
        }
        return Err(e);
    }

    // split() -> (RequestStream<SendStream<Bytes>, Bytes>, RequestStream<RecvStream, Bytes>)
    let (mut send, mut recv) = stream.split();

    const FLUSH: u64 = 64 * 1024;

    let mut acc_down = 0u64;
    let mut acc_up = 0u64;
    let mut total_down = 0u64;
    let mut total_up = 0u64;
    let mut down_finished = false;
    let mut up_finished = false;
    let tel_down = telemetry.clone();
    let tel_up = telemetry.clone();
    let (peer_done_tx, peer_done_rx) =
        tokio::sync::watch::channel::<Option<tokio::time::Instant>>(None);
    let mark_done = || {
        peer_done_tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(tokio::time::Instant::now());
                true
            } else {
                false
            }
        });
    };

    let result = {
        let down = async {
            let mut buf = vec![0u8; 16384];
            loop {
                let er_t0 = tel_down.as_ref().map(|_| std::time::Instant::now());
                let n = await_half_close_step(
                    er.read(&mut buf),
                    &peer_done_rx,
                    half_close_idle,
                    half_close_total,
                )
                .await??;
                if let (Some(tel), Some(t0)) = (&tel_down, er_t0) {
                    tel.record_egress_read_wait(
                        t0.elapsed().as_micros().min(u64::MAX as u128) as u64
                    );
                }
                if n == 0 {
                    break;
                }
                if let Some(tb) = &limits.down {
                    await_half_close_step(
                        tb.consume(n as u64),
                        &peer_done_rx,
                        half_close_idle,
                        half_close_total,
                    )
                    .await?;
                }
                let sd_t0 = tel_down.as_ref().map(|_| std::time::Instant::now());
                await_half_close_step(
                    send.send_data(Bytes::copy_from_slice(&buf[..n])),
                    &peer_done_rx,
                    half_close_idle,
                    half_close_total,
                )
                .await?
                .map_err(|e| QuicError::Conn(e.to_string()))?;
                if let (Some(tel), Some(t0)) = (&tel_down, sd_t0) {
                    tel.record_send_data_wait(t0.elapsed().as_micros().min(u64::MAX as u128) as u64);
                }
                acc_down += n as u64;
                total_down += n as u64;
                if acc_down >= FLUSH {
                    store.add_usage(&sid, 0, acc_down);
                    acc_down = 0;
                    if !store.still_allowed(&sid, now_secs()) {
                        return Err(QuicError::Conn("session ended".into()));
                    }
                }
            }
            // Mark half-close BEFORE potentially blocking `send.finish()` so an unbounded first
            // FIN/shutdown cannot stall forever when the opposite half stays silent (High #1).
            mark_done();
            await_half_close_step(
                send.finish(),
                &peer_done_rx,
                half_close_idle,
                half_close_total,
            )
            .await?
            .map_err(|e| QuicError::Conn(e.to_string()))?;
            down_finished = true;
            Ok::<(), QuicError>(())
        };
        let up = async {
            for early in early_up {
                let n = early.len();
                if let Some(tb) = &limits.up {
                    await_half_close_step(
                        tb.consume(n as u64),
                        &peer_done_rx,
                        half_close_idle,
                        half_close_total,
                    )
                    .await?;
                }
                let ew_t0 = tel_up.as_ref().map(|_| std::time::Instant::now());
                await_half_close_step(
                    ew.write_all(&early),
                    &peer_done_rx,
                    half_close_idle,
                    half_close_total,
                )
                .await??;
                if let (Some(tel), Some(t0)) = (&tel_up, ew_t0) {
                    tel.record_egress_write_wait(
                        t0.elapsed().as_micros().min(u64::MAX as u128) as u64
                    );
                }
                acc_up += n as u64;
                total_up += n as u64;
                if acc_up >= FLUSH {
                    store.add_usage(&sid, acc_up, 0);
                    acc_up = 0;
                    if !store.still_allowed(&sid, now_secs()) {
                        return Err(QuicError::Conn("session ended".into()));
                    }
                }
            }
            loop {
                let rd_t0 = tel_up.as_ref().map(|_| std::time::Instant::now());
                let maybe_chunk = await_half_close_step(
                    recv.recv_data(),
                    &peer_done_rx,
                    half_close_idle,
                    half_close_total,
                )
                .await?
                .map_err(|e| QuicError::Conn(e.to_string()))?;
                if let (Some(tel), Some(t0)) = (&tel_up, rd_t0) {
                    tel.record_recv_data_wait(t0.elapsed().as_micros().min(u64::MAX as u128) as u64);
                }
                let Some(mut chunk) = maybe_chunk else {
                    break;
                };
                while chunk.has_remaining() {
                    let c = chunk.chunk();
                    let n = c.len();
                    if let Some(tb) = &limits.up {
                        await_half_close_step(
                            tb.consume(n as u64),
                            &peer_done_rx,
                            half_close_idle,
                            half_close_total,
                        )
                        .await?;
                    }
                    let ew_t0 = tel_up.as_ref().map(|_| std::time::Instant::now());
                    await_half_close_step(
                        ew.write_all(c),
                        &peer_done_rx,
                        half_close_idle,
                        half_close_total,
                    )
                    .await??;
                    if let (Some(tel), Some(t0)) = (&tel_up, ew_t0) {
                        tel.record_egress_write_wait(
                            t0.elapsed().as_micros().min(u64::MAX as u128) as u64,
                        );
                    }
                    chunk.advance(n);
                    acc_up += n as u64;
                    total_up += n as u64;
                    if acc_up >= FLUSH {
                        store.add_usage(&sid, acc_up, 0);
                        acc_up = 0;
                        if !store.still_allowed(&sid, now_secs()) {
                            return Err(QuicError::Conn("session ended".into()));
                        }
                    }
                }
            }
            // Mark half-close BEFORE potentially blocking `ew.shutdown()` so an unbounded first
            // FIN/shutdown cannot stall forever when the opposite half stays silent (High #1).
            mark_done();
            await_half_close_step(
                ew.shutdown(),
                &peer_done_rx,
                half_close_idle,
                half_close_total,
            )
            .await??;
            up_finished = true;
            Ok::<(), QuicError>(())
        };
        let revoked = async {
            let mut tick = tokio::time::interval(QUIC_REVOCATION_POLL_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if !store.still_allowed(&sid, now_secs()) {
                    break;
                }
            }
        };
        // Normal EOF preserves bounded half-close (P0.2); errors, timeouts, server reload, and
        // policy expiry cancel the opposite direction immediately and reset unfinished H3 halves.
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => Err(QuicError::Conn("server shutdown".into())),
            () = revoked => Err(QuicError::Conn("session revoked".into())),
            r = async { tokio::try_join!(down, up).map(|_| ()) } => r,
        }
    };
    if result.is_err() {
        if !down_finished {
            send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
        if !up_finished {
            recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
    store.add_usage(&sid, acc_up, acc_down);
    if let (Some(tel), Some(before)) = (telemetry, before_stats) {
        let after = crate::stats::QuicStatsSnapshot::from_connection(&dgram_conn);
        tel.record_stream_outcome(result.is_ok(), total_down, total_up, before, after);
    }
    result
}

/// Relay a CONNECT-UDP association (RFC 9298): HTTP datagrams on this request stream ↔ a UDP
/// egress socket. Inbound datagrams arrive via the connection demux (`registry`); outbound go out
/// as connection-level QUIC datagrams framed for this stream. The association ends when the client
/// closes the request stream, the UDP socket errors, or the user is revoked.
#[allow(clippy::too_many_arguments)]
async fn tunnel_udp(
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    target: &str,
    sid: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    dgram_conn: quinn::Connection,
    registry: crate::dgram::DatagramRegistry,
    options: Arc<QuicServerOptions>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let diag = registry.diagnostics().clone();
    let _task_guard = UdpTaskGuard::enter(diag.clone());
    let conn_id = registry.conn_id();
    let stream_id = stream.id();
    let raw_stream_id = stream_id.into_inner();
    let post_response_delay = options.udp_post_response_delay;
    let open_timeout = options.egress_open_timeout;

    // Bound concurrent outbound egress tunnels across L1+L2 before binding a UDP socket (High #5).
    let _egress_permit = match &options.shared_egress_semaphore {
        Some(sem) => match sem.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                send_error_status_bounded(&mut stream, StatusCode::SERVICE_UNAVAILABLE).await;
                return Ok(());
            }
        },
        None => None,
    };

    // Open the UDP egress guarded against dial timeout, client stream close/cancel, revocation,
    // and QUIC server reload/shutdown so `_egress_permit` never lingers (M2).
    let udp = match open_egress_guarded(
        || egress.open_udp(target),
        &mut stream,
        &dgram_conn,
        &sid,
        &*store,
        open_timeout,
        &mut shutdown_rx,
        None,
    )
    .await
    {
        Ok(u) => u,
        Err(reason) => {
            drop(_egress_permit);
            match reason {
                QuicOpenAbort::EgressErr => {
                    send_error_status_bounded(&mut stream, StatusCode::BAD_GATEWAY).await;
                }
                QuicOpenAbort::TimedOut => {
                    send_error_status_bounded(&mut stream, StatusCode::GATEWAY_TIMEOUT).await;
                }
                QuicOpenAbort::ClientGone
                | QuicOpenAbort::PolicyDenied
                | QuicOpenAbort::ServerShutdown => {
                    stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                }
            }
            return Ok(());
        }
    };
    // Register the inbound channel in `DatagramRegistry` BEFORE sending HTTP 200 OK so the
    // client's very first datagram can never race server-side association setup (P0.0).
    // The synchronous `std::sync::Mutex` is released before `.await`, and `_reg_guard` guarantees
    // immediate deregistration on `send_response` error, cancellation, EOF, or revocation.
    let (mut inbound, _reg_guard) = crate::dgram::register_guarded(&registry, stream_id);
    tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        _ = dgram_conn.closed() => return Ok(()),
        res = stream.send_response(http::Response::builder().status(200).body(()).unwrap()) => {
            res.map_err(|e| QuicError::Conn(e.to_string()))?;
        }
    }
    if let Some(delay) = post_response_delay {
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
            _ = dgram_conn.closed() => return Ok(()),
            () = tokio::time::sleep(delay) => {}
        }
    }
    let upload = async {
        while let Some(payload) = inbound.recv().await {
            if let Some(tb) = &limits.up {
                tb.consume(payload.len() as u64).await;
            }
            if let Ok(n) = udp.send(&payload).await {
                store.add_usage(&sid, n as u64, 0);
            }
        }
    };
    let download = async {
        let mut buf = vec![0; 65535];
        while let Ok(n) = udp.recv(&mut buf).await {
            if let Some(tb) = &limits.down {
                tb.consume(n as u64).await;
            }
            let dg = crate::dgram::encode(stream_id, Bytes::copy_from_slice(&buf[..n]));
            match dgram_conn.send_datagram(dg) {
                Ok(()) => store.add_usage(&sid, 0, n as u64),
                Err(quinn::SendDatagramError::TooLarge) => {
                    diag.record_too_large(conn_id, raw_stream_id);
                }
                Err(quinn::SendDatagramError::UnsupportedByPeer) => {
                    diag.record_send_unsupported_by_peer(conn_id, raw_stream_id);
                    break;
                }
                Err(quinn::SendDatagramError::Disabled) => {
                    diag.record_send_disabled(conn_id, raw_stream_id);
                    break;
                }
                Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                    diag.record_send_connection_lost(conn_id, raw_stream_id);
                    break;
                }
            }
        }
    };
    let revoked = async {
        let mut tick = tokio::time::interval(QUIC_REVOCATION_POLL_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if !store.still_allowed(&sid, now_secs()) {
                break;
            }
        }
    };
    let closed = async { while matches!(stream.recv_data().await, Ok(Some(_))) {} };
    tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown_rx) => {},
        () = upload => {},
        () = download => {},
        () = revoked => {},
        () = closed => {},
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_accepts_bearer_and_legacy_headers() {
        let sid = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hex_sid = hex::encode(sid);

        let req_bearer = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::AUTHORIZATION, format!("Bearer {hex_sid}"))
            .body(())
            .unwrap();
        assert_eq!(auth_short_id(&req_bearer), Some(sid));

        let req_bearer_lower = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::AUTHORIZATION, format!("bearer {hex_sid}"))
            .body(())
            .unwrap();
        assert_eq!(auth_short_id(&req_bearer_lower), Some(sid));

        let req_legacy = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header("leshiy-auth", &hex_sid)
            .body(())
            .unwrap();
        assert_eq!(auth_short_id(&req_legacy), Some(sid));
    }

    #[test]
    fn auth_rejects_malformed_or_missing_headers() {
        let req_none = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        assert_eq!(auth_short_id(&req_none), None);

        let req_basic = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::AUTHORIZATION, "Basic 0123456789abcdef")
            .body(())
            .unwrap();
        assert_eq!(auth_short_id(&req_basic), None);

        let req_short = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::AUTHORIZATION, "Bearer 01234567")
            .body(())
            .unwrap();
        assert_eq!(auth_short_id(&req_short), None);

        let req_nonhex = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::AUTHORIZATION, "Bearer zzzzzzzzzzzzzzzz")
            .body(())
            .unwrap();
        assert_eq!(auth_short_id(&req_nonhex), None);
    }

    #[tokio::test]
    async fn await_half_close_step_bounds_first_pending_shutdown_but_allows_live_idle() {
        let (tx, rx) = tokio::sync::watch::channel::<Option<tokio::time::Instant>>(None);
        let idle = Duration::from_millis(60);
        let total = Duration::from_secs(2);

        // Before first EOF (`None`), live bidirectional idle longer than `idle` must NOT time out.
        let live = await_half_close_step(
            async {
                tokio::time::sleep(Duration::from_millis(130)).await;
                42usize
            },
            &rx,
            idle,
            total,
        )
        .await
        .expect("live step before first EOF must not time out");
        assert_eq!(live, 42);

        // Once first EOF marks half-close BEFORE awaiting shutdown/finish, a Pending future times
        // out within `idle` instead of hanging forever (High #1).
        tx.send_if_modified(|slot| {
            *slot = Some(tokio::time::Instant::now());
            true
        });
        let t0 = std::time::Instant::now();
        let err = await_half_close_step(std::future::pending::<()>(), &rx, idle, total)
            .await
            .expect_err("first pending shutdown after mark_done must time out");
        assert!(
            matches!(err, QuicError::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut),
            "expected TimedOut, got {err:?}"
        );
        assert!(
            t0.elapsed() >= Duration::from_millis(40) && t0.elapsed() < Duration::from_secs(1),
            "expected timeout near {idle:?}, elapsed {:?}",
            t0.elapsed()
        );
    }
}
