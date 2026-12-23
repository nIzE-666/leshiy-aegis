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

/// Runtime options for [`serve_quic_on_endpoint_with_options`].
#[derive(Clone, Default)]
pub struct QuicServerOptions {
    /// Optional server-side telemetry + datagram diagnostics collector.
    pub telemetry: Option<Arc<crate::stats::QuicServerTelemetry>>,
    /// Optional privacy-safe callback for datagram decode/demux/send drop events.
    pub datagram_hook: Option<crate::stats::DatagramDiagHook>,
    /// Test-only hook: optional pause right after sending CONNECT-UDP `200 OK` to verify that
    /// server-side `DatagramRegistry` registration happens BEFORE `200 OK` (P0.0).
    #[doc(hidden)]
    pub udp_post_response_delay: Option<Duration>,
}

impl QuicServerOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_telemetry(mut self, telemetry: Arc<crate::stats::QuicServerTelemetry>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    pub fn with_datagram_hook(mut self, hook: crate::stats::DatagramDiagHook) -> Self {
        self.datagram_hook = Some(hook);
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
    let ep = crate::endpoint::server_endpoint(listen, certs, key)?;
    serve_quic_on_endpoint(ep, store, masquerade, egress).await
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
    // Pre-auth admission control, mirroring the REALITY/TCP server: no client cert is required, so
    // without this an unauthenticated peer could open unbounded concurrent QUIC connections — each
    // spawning an h3 driver + demux task with per-stream flow-control buffers — before any auth
    // runs (H5). A rejected attempt is ignored silently (no response), so it's not a probe oracle.
    let limiter =
        leshiy_reality::connlimit::ConnLimiter::new(MAX_QUIC_CONNS, MAX_QUIC_CONNS_PER_IP);
    let datagram_diag = options
        .telemetry
        .as_ref()
        .map(|t| t.datagram_diagnostics())
        .unwrap_or_else(|| Arc::new(crate::stats::DatagramDiagnostics::new()));
    if let Some(hook) = options.datagram_hook.clone() {
        datagram_diag.set_hook(Some(hook));
    }
    let options = Arc::new(options);
    while let Some(incoming) = endpoint.accept().await {
        let ip = leshiy_reality::netguard::canonical_ip(incoming.remote_address().ip());
        let Some(guard) = limiter.try_acquire(ip) else {
            incoming.ignore();
            continue;
        };
        let (store, masq, egress, options, datagram_diag) = (
            store.clone(),
            masquerade.clone(),
            egress.clone(),
            options.clone(),
            datagram_diag.clone(),
        );
        tokio::spawn(async move {
            let _guard = guard; // released when the connection handler returns
            if let Ok(conn) = incoming.await {
                let _ = serve_h3_conn(conn, store, masq, egress, options, datagram_diag).await;
            }
        });
    }
    Ok(())
}

/// Total concurrent QUIC connections serviced at once (mirrors the REALITY server's cap).
const MAX_QUIC_CONNS: usize = 4096;
/// Concurrent QUIC connections from a single source bucket (/32 v4, /64 v6).
const MAX_QUIC_CONNS_PER_IP: usize = 64;
/// Maximum QPACK header-section size we advertise to peers (H3 SETTINGS), in bytes (M7).
const MAX_FIELD_SECTION_SIZE: u64 = 16 * 1024;

async fn serve_h3_conn(
    conn: quinn::Connection,
    store: Arc<dyn UserStore>,
    masq: Masquerade,
    egress: Arc<dyn Egress>,
    options: Arc<QuicServerOptions>,
    datagram_diag: Arc<crate::stats::DatagramDiagnostics>,
) -> Result<()> {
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
    let mut h3 = builder
        .build(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    // One demux task per connection fans inbound datagrams out to their CONNECT-UDP handlers.
    let registry = crate::dgram::new_registry_with_diagnostics(datagram_diag);
    tokio::spawn(crate::dgram::demux_loop(
        dgram_conn.clone(),
        registry.clone(),
    ));
    while let Ok(Some(resolver)) = h3.accept().await {
        let (req, stream) = match resolver.resolve_request().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let (store, masq, egress, options) =
            (store.clone(), masq.clone(), egress.clone(), options.clone());
        let (dgram_conn, registry) = (dgram_conn.clone(), registry.clone());
        tokio::spawn(async move {
            let _ = handle_request(
                req, stream, store, masq, egress, dgram_conn, registry, options,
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
                options.udp_post_response_delay,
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
            options.telemetry.clone(),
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

#[allow(clippy::too_many_arguments)]
async fn tunnel(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    target: &str,
    sid: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    dgram_conn: quinn::Connection,
    telemetry: Option<Arc<crate::stats::QuicServerTelemetry>>,
) -> Result<()> {
    let mut stream = stream;
    let before_stats = telemetry
        .as_ref()
        .map(|_| crate::stats::QuicStatsSnapshot::from_connection(&dgram_conn));

    // Open egress connection. Netguard is enforced inside DirectEgress / the egress impl.
    // On failure send 502 so the legitimate client gets a clean proxy error.
    let (mut er, mut ew) = match egress.open(target).await {
        Ok(halves) => halves,
        Err(_) => {
            let _ = stream
                .send_response(http::Response::builder().status(502).body(()).unwrap())
                .await;
            let _ = stream.finish().await;
            return Ok(());
        }
    };

    // Send 200, then bidirectional relay over the split h3 stream.
    stream
        .send_response(http::Response::builder().status(200).body(()).unwrap())
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;

    // split() -> (RequestStream<SendStream<Bytes>, Bytes>, RequestStream<RecvStream, Bytes>)
    let (mut send, mut recv) = stream.split();

    const FLUSH: u64 = 64 * 1024;

    let mut acc_down = 0u64;
    let mut acc_up = 0u64;
    let mut total_down = 0u64;
    let mut total_up = 0u64;
    let tel_down = telemetry.clone();
    let tel_up = telemetry.clone();
    let result = {
        let down = async {
            let mut buf = vec![0u8; 16384];
            loop {
                let er_t0 = tel_down.as_ref().map(|_| std::time::Instant::now());
                let n = er.read(&mut buf).await?;
                if let (Some(tel), Some(t0)) = (&tel_down, er_t0) {
                    tel.record_egress_read_wait(
                        t0.elapsed().as_micros().min(u64::MAX as u128) as u64
                    );
                }
                if n == 0 {
                    break;
                }
                if let Some(tb) = &limits.down {
                    tb.consume(n as u64).await;
                }
                let sd_t0 = tel_down.as_ref().map(|_| std::time::Instant::now());
                send.send_data(Bytes::copy_from_slice(&buf[..n]))
                    .await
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
            send.finish()
                .await
                .map_err(|e| QuicError::Conn(e.to_string()))?;
            Ok::<(), QuicError>(())
        };
        let up = async {
            loop {
                let rd_t0 = tel_up.as_ref().map(|_| std::time::Instant::now());
                let maybe_chunk = recv
                    .recv_data()
                    .await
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
                        tb.consume(n as u64).await;
                    }
                    let ew_t0 = tel_up.as_ref().map(|_| std::time::Instant::now());
                    ew.write_all(c).await?;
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
            ew.shutdown().await?;
            Ok::<(), QuicError>(())
        };
        let revoked = async {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tick.tick().await;
                if !store.still_allowed(&sid, now_secs()) {
                    break;
                }
            }
        };
        // Normal EOF preserves half-close; errors and policy expiry terminate both halves.
        tokio::select! {
            r = async { tokio::try_join!(down, up).map(|_| ()) } => r,
            () = revoked => Ok(()),
        }
    };
    store.add_usage(&sid, acc_up, acc_down);
    if let (Some(tel), Some(before)) = (telemetry, before_stats) {
        let after = crate::stats::QuicStatsSnapshot::from_connection(&dgram_conn);
        tel.record_stream_finished(total_down, total_up, before, after);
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
    post_response_delay: Option<Duration>,
) -> Result<()> {
    let diag = registry.diagnostics().clone();
    let _task_guard = UdpTaskGuard::enter(diag.clone());
    let stream_id = stream.id();
    let raw_stream_id = stream_id.into_inner();
    // Open the UDP egress; on failure reply 502 so the client sees a clean proxy error.
    let udp = match egress.open_udp(target).await {
        Ok(u) => u,
        Err(_) => {
            let _ = stream
                .send_response(http::Response::builder().status(502).body(()).unwrap())
                .await;
            let _ = stream.finish().await;
            return Ok(());
        }
    };
    // Register the inbound channel in `DatagramRegistry` BEFORE sending HTTP 200 OK so the
    // client's very first datagram can never race server-side association setup (P0.0).
    // The synchronous `std::sync::Mutex` is released before `.await`, and `_reg_guard` guarantees
    // immediate deregistration on `send_response` error, cancellation, EOF, or revocation.
    let (mut inbound, _reg_guard) = crate::dgram::register_guarded(&registry, stream_id);
    stream
        .send_response(http::Response::builder().status(200).body(()).unwrap())
        .await
        .map_err(|e| QuicError::Conn(e.to_string()))?;
    if let Some(delay) = post_response_delay {
        tokio::time::sleep(delay).await;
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
                    diag.record_too_large(raw_stream_id);
                }
                Err(quinn::SendDatagramError::UnsupportedByPeer) => {
                    diag.record_send_unsupported_by_peer(raw_stream_id);
                    break;
                }
                Err(quinn::SendDatagramError::Disabled) => {
                    diag.record_send_disabled(raw_stream_id);
                    break;
                }
                Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                    diag.record_send_connection_lost(raw_stream_id);
                    break;
                }
            }
        }
    };
    let revoked = async {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            tick.tick().await;
            if !store.still_allowed(&sid, now_secs()) {
                break;
            }
        }
    };
    let closed = async { while matches!(stream.recv_data().await, Ok(Some(_))) {} };
    tokio::select! {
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
}
