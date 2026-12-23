//! REALITY server: classify connections; relay unauthorized/prober traffic to dest.
use crate::auth::{AuthPayload, aad_from_client_hello, derive_auth_key, open_session_id};
use crate::config::ServerAuthConfig;
use leshiy_tls::ja::extract_client_hello_fields;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    Authed { short_id: [u8; 8], client_time: u32 },
    Unauthed,
}

/// Full classification result that also exposes the derived `auth_key` on success.
pub enum ClassificationFull {
    Authed {
        short_id: [u8; 8],
        client_time: u32,
        auth_key: Zeroizing<[u8; 32]>,
    },
    Unauthed,
}

/// Full classification of a ClientHello — returns the derived `auth_key` on success.
/// The short_id membership check has been removed; the UserStore is now the registry.
/// ANY failure (crypto, SNI, timestamp) => Unauthed (anti-probe).
pub fn classify_full(ch: &[u8], cfg: &ServerAuthConfig, now_secs: u32) -> ClassificationFull {
    let fields = match extract_client_hello_fields(ch) {
        Ok(f) => f,
        Err(_) => return ClassificationFull::Unauthed,
    };

    // Collect each validity condition WITHOUT early-returning, so the X25519 DH + HKDF + AEAD
    // work below runs for every well-formed ClientHello regardless of which check ultimately
    // fails. Otherwise a disallowed-SNI probe returns before doing any crypto while a
    // crypto-invalid-but-allowed-SNI probe pays the full cost — a timing oracle for "is my SNI
    // guess correct?" (M2). Every rejection still lands on the identical silent relay fallback.
    let sni_ok = matches!(&fields.sni, Some(s) if cfg.sni_allowed(s));
    let session_ok = fields.session_id.len() == 32;
    let keyshare_ok = fields.key_share_x25519.is_some();
    // Use the real client key share when present, else a fixed dummy so the DH still runs.
    let client_pub = fields.key_share_x25519.unwrap_or([0x09u8; 32]);

    // recompute shared + auth_key, then open the session_id — unconditionally.
    let server_secret = StaticSecret::from(*cfg.static_secret);
    let shared = Zeroizing::new(
        server_secret
            .diffie_hellman(&PublicKey::from(client_pub))
            .to_bytes(),
    );
    let auth_key = derive_auth_key(&shared, &fields.random);
    let aad = aad_from_client_hello(ch);
    // Zero-padded so the AEAD open is attempted even when session_id is the wrong length.
    let mut sid = [0u8; 32];
    let n = fields.session_id.len().min(32);
    sid[..n].copy_from_slice(&fields.session_id[..n]);
    let opened = open_session_id(&auth_key, &fields.random, &sid, &aad);

    // Now fold in every condition. Any failure => Unauthed (anti-probe).
    let Some(pt) = opened else {
        return ClassificationFull::Unauthed;
    };
    if !(sni_ok && session_ok && keyshare_ok) {
        return ClassificationFull::Unauthed;
    }
    let payload = AuthPayload::decode(&pt);
    // NOTE: short_id membership check removed — UserStore is now the registry.
    // timestamp window
    let diff = now_secs.abs_diff(payload.unix_secs) as u64;
    if diff > cfg.max_time_diff.as_secs() {
        return ClassificationFull::Unauthed;
    }
    ClassificationFull::Authed {
        short_id: payload.short_id,
        client_time: payload.unix_secs,
        auth_key,
    }
}

/// Pure classification of a ClientHello. ANY failure => Unauthed (anti-probe).
/// Delegates to `classify_full`; discards the `auth_key`.
pub fn classify(ch: &[u8], cfg: &ServerAuthConfig, now_secs: u32) -> Classification {
    match classify_full(ch, cfg, now_secs) {
        ClassificationFull::Authed {
            short_id,
            client_time,
            ..
        } => Classification::Authed {
            short_id,
            client_time,
        },
        ClassificationFull::Unauthed => Classification::Unauthed,
    }
}

use crate::egress::Egress;
use crate::handshake::ServerCert;
use crate::metrics::{MetricsSink, NoopMetricsSink};
use crate::micro_pool::{MICRO_POOL_MAX_DATA_CHUNK, derive_resume_key};
use crate::session_registry::LifecycleError;
pub use crate::session_registry::{RegistryLimits, SessionRegistry};
use crate::tunnel::{DEFAULT_POST_HANDSHAKE_TICKETS, establish_server, into_transport};
use crate::user::{UserLimits, UserStore};
use leshiy_core::continuity::{
    ContinuityConfig, ContinuityState, ContinuityTransport, ResumeAckPayload, ResumeToken,
};
use leshiy_core::frame::{Frame, FrameType, base_type};
use leshiy_core::handshake::PROTOCOL_MAJOR;
use leshiy_core::mux::{Mux, Role};
use leshiy_core::transport::{FrameRead, FrameWrite};
use leshiy_core::version::Hello;
use leshiy_tls::record::{read_client_hello_message, read_record};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

static NOOP_METRICS: NoopMetricsSink = NoopMetricsSink;

/// Runtime options for [`run_reality_server_with_options`] and
/// [`serve_connection_with_options`].
#[derive(Clone)]
pub struct RealityServerOptions {
    /// Shared [`SessionRegistry`] tracking continuity sessions and Qeli lifecycle states.
    pub sessions: Arc<SessionRegistry>,
    /// Optional zero-allocation [`MetricsSink`] receiving live server telemetry hooks.
    pub metrics: Option<Arc<dyn MetricsSink>>,
}

impl Default for RealityServerOptions {
    fn default() -> Self {
        Self {
            sessions: Arc::new(SessionRegistry::new()),
            metrics: None,
        }
    }
}

impl RealityServerOptions {
    /// Create default options with a fresh Small-VPS [`SessionRegistry`] and no metrics sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Use a caller-supplied [`SessionRegistry`].
    pub fn with_sessions(mut self, sessions: Arc<SessionRegistry>) -> Self {
        self.sessions = sessions;
        self
    }

    /// Attach a zero-allocation [`MetricsSink`] for hot-path telemetry callbacks.
    pub fn with_metrics(mut self, metrics: Arc<dyn MetricsSink>) -> Self {
        self.metrics = Some(metrics);
        self
    }
}

/// Zero-allocation RAII guard ensuring every connection attempt records exactly one
/// `on_connection_success` or `on_connection_failure`, even on early error returns or cancellation.
struct ConnectionOutcomeGuard<'a> {
    metrics: &'a dyn MetricsSink,
    resolved: bool,
}

impl<'a> ConnectionOutcomeGuard<'a> {
    #[inline]
    fn new(metrics: &'a dyn MetricsSink) -> Self {
        metrics.on_connection_attempt();
        Self {
            metrics,
            resolved: false,
        }
    }

    #[inline]
    fn mark_success(&mut self) {
        if !self.resolved {
            self.resolved = true;
            self.metrics.on_connection_success();
        }
    }

    #[inline]
    fn mark_failure(&mut self) {
        if !self.resolved {
            self.resolved = true;
            self.metrics.on_connection_failure();
        }
    }
}

impl Drop for ConnectionOutcomeGuard<'_> {
    fn drop(&mut self) {
        if !self.resolved {
            self.metrics.on_connection_failure();
        }
    }
}

/// RAII guard guaranteeing every `on_stream_open` is paired with exactly one `on_stream_close`.
struct StreamMetricsGuard {
    metrics: Option<Arc<dyn MetricsSink>>,
}

impl StreamMetricsGuard {
    #[inline]
    fn open(metrics: Option<Arc<dyn MetricsSink>>) -> Self {
        if let Some(ref m) = metrics {
            m.on_stream_open();
        }
        Self { metrics }
    }
}

impl Drop for StreamMetricsGuard {
    fn drop(&mut self) {
        if let Some(ref m) = self.metrics {
            m.on_stream_close();
        }
    }
}

pub(crate) fn server_hello() -> Hello {
    Hello {
        version: PROTOCOL_MAJOR,
        min_supported: 1,
        capabilities: leshiy_core::version::CAP_DATAGRAM
            | leshiy_core::version::CAP_KEEPALIVE
            | leshiy_core::version::CAP_FLOWCONTROL
            | leshiy_core::version::CAP_ICMP
            | leshiy_core::version::CAP_IDLE_TOLERANCE
            | leshiy_core::version::CAP_EARLY_PADDING
            | leshiy_core::version::CAP_QOS_VIP
            | leshiy_core::version::CAP_SESSION_RESUME
            | leshiy_core::version::CAP_MICRO_POOL
            | leshiy_core::version::CAP_HALF_CLOSE
            | leshiy_core::version::CAP_EXTENDED_WINDOW,
        // A server never suspends, so it asks for nothing beyond the default; advertising the cap
        // is what lets it *honour* a sleeping client's request (ADR-0031).
        idle_tolerance: leshiy_core::version::DEFAULT_IDLE_TOLERANCE,
    }
}

/// Yields one already-read frame first, then delegates all subsequent reads to `inner`.
struct PrependFrameReader<R> {
    first: Option<Frame>,
    inner: R,
}

impl<R: FrameRead + Send> FrameRead for PrependFrameReader<R> {
    async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
        if let Some(frame) = self.first.take() {
            return Ok(frame);
        }
        self.inner.read_frame().await
    }
}

/// Drive the per-session stream accept loop on an established server [`Mux`].
async fn serve_mux_streams(
    mut mux: Mux,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    download_chunk: usize,
    metrics: Option<Arc<dyn MetricsSink>>,
) -> crate::Result<()> {
    loop {
        let mut stream = mux
            .accept()
            .await
            .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;
        let sid = short_id;
        let lim = limits.clone();
        let st = store.clone();
        let eg = egress.clone();
        let stream_guard = StreamMetricsGuard::open(metrics.clone());
        let stream_metrics = metrics.clone();
        tokio::spawn(async move {
            let _stream_guard = stream_guard;
            let sink: &dyn MetricsSink = stream_metrics.as_deref().unwrap_or(&NOOP_METRICS);
            let clean = match stream.kind {
                leshiy_core::mux::StreamKind::Udp => {
                    relay_datagram(&mut stream, sid, lim, st, eg, sink)
                        .await
                        .is_ok()
                }
                leshiy_core::mux::StreamKind::Tcp => {
                    match relay_stream_chunked(&mut stream, sid, lim, st, eg, download_chunk, sink)
                        .await
                    {
                        Ok(RelayTermination::CleanEof) => true,
                        Ok(
                            RelayTermination::PolicyDenied
                            | RelayTermination::DrainTimeout
                            | RelayTermination::TransportError
                            | RelayTermination::EgressError,
                        )
                        | Err(_) => false,
                    }
                }
                leshiy_core::mux::StreamKind::Icmp => {
                    relay_icmp(&mut stream, sid, lim, st, eg, sink)
                        .await
                        .is_ok()
                }
            };
            if clean {
                let _ = tokio::time::timeout(SERVER_STREAM_CLEANUP_TIMEOUT, stream.close()).await;
            } else {
                let _ = tokio::time::timeout(SERVER_STREAM_CLEANUP_TIMEOUT, stream.reset()).await;
            }
        });
    }
}

/// Handle one client connection: mirror the first record(s) to dest, then relay (prober/garbage)
/// or take over (authed) and tunnel the mux streams to their targets.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection<S>(
    client: S,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    replay: Arc<crate::replay::ReplayGuard>,
    now_secs: u32,
) -> crate::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_connection_with_metrics(
        client,
        cfg,
        store,
        egress,
        cert,
        replay,
        now_secs,
        Arc::new(SessionRegistry::new()),
        None,
    )
    .await
}

/// Like [`serve_connection`], with a shared [`SessionRegistry`] enabling Session Continuity
/// (`FrameType::Resume` registration at `epoch == 0` and seamless carrier migration at
/// `epoch >= 1`).
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection_with_sessions<S>(
    client: S,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    replay: Arc<crate::replay::ReplayGuard>,
    now_secs: u32,
    sessions: Arc<SessionRegistry>,
) -> crate::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_connection_with_metrics(
        client, cfg, store, egress, cert, replay, now_secs, sessions, None,
    )
    .await
}

/// Like [`serve_connection`], configured via [`RealityServerOptions`] (shared
/// [`SessionRegistry`] and optional [`MetricsSink`]).
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection_with_options<S>(
    client: S,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    replay: Arc<crate::replay::ReplayGuard>,
    now_secs: u32,
    options: RealityServerOptions,
) -> crate::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_connection_with_metrics(
        client,
        cfg,
        store,
        egress,
        cert,
        replay,
        now_secs,
        options.sessions,
        options.metrics,
    )
    .await
}

/// Like [`serve_connection_with_sessions`], additionally invoking zero-allocation [`MetricsSink`]
/// hooks on connection attempts/outcomes, stream open/close, transferred bytes, reconnects, and
/// session resume attempts.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection_with_metrics<S>(
    mut client: S,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    replay: Arc<crate::replay::ReplayGuard>,
    now_secs: u32,
    sessions: Arc<SessionRegistry>,
    metrics: Option<Arc<dyn MetricsSink>>,
) -> crate::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let sink: &dyn MetricsSink = metrics.as_deref().unwrap_or(&NOOP_METRICS);
    let mut outcome = ConnectionOutcomeGuard::new(sink);
    // 1. Read the client's initial ClientHello handshake message (transparently reassembling
    //    multi-record ClientHellos from TlsRecordSplit / Combined desync), bounded so a peer
    //    that completes TCP and stalls can't pin its ConnLimiter slot forever (H1).
    let (ch_payload, raw_wire) =
        match tokio::time::timeout(INITIAL_READ_TIMEOUT, read_client_hello_message(&mut client))
            .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(_)) | Err(_) => return Ok(()),
        };
    // 2. dial dest (bounded), forward the verbatim raw wire record(s). Peek the SNI from the
    //    reassembled ClientHello so a multi-name deployment mirrors each advertised name to its
    //    OWN origin (per-SNI dest); a garbage/non-ClientHello record falls back to default dest.
    let peek_sni = leshiy_tls::ja::extract_client_hello_fields(&ch_payload)
        .ok()
        .and_then(|f| f.sni);
    let mut dest = match connect_dest(cfg.dest_for(peek_sni.as_deref()), DEST_CONNECT_TIMEOUT).await
    {
        Some(d) => d,
        None => {
            // H4: a dest-dial failure must NOT produce an instant zero-byte close
            // — that is an active-probe distinguisher from a genuine TLS site.
            // Absorb client bytes for a bounded, per-connection-jittered period so
            // the failure resembles a stalled/overloaded server.
            //
            // The dial is bounded by DEST_CONNECT_TIMEOUT: a `dest` whose SYN (or
            // DNS lookup) black-holes — e.g. a container that can't resolve/reach
            // the borrowed site — must NOT hang the connection forever. Without the
            // bound, `TcpStream::connect` blocks on the OS timeout (tens of seconds)
            // and every client stalls with no response and no close.
            stall_then_drop(&mut client, &raw_wire).await;
            return Ok(());
        }
    };
    dest.set_nodelay(true).ok();
    dest.write_all(&raw_wire).await?;
    dest.flush().await?;
    // 3. decide
    let fields = leshiy_tls::ja::extract_client_hello_fields(&ch_payload);
    if fields.is_err() {
        // garbage that still framed as a record → just relay to dest
        let _ = tokio::io::copy_bidirectional(&mut client, &mut dest).await;
        return Ok(());
    }
    // The MTProxy MAC is checked for every ClientHello when enabled, before knowing whether the
    // REALITY auth succeeds, so its (small) cost does not split the two outcomes in timing.
    let mtproxy = cfg.mtproxy.as_ref().and_then(|secret| {
        crate::mtproxy::authenticate(&ch_payload, secret, now_secs, cfg.max_time_diff)
    });
    match classify_full(&ch_payload, &cfg, now_secs) {
        ClassificationFull::Unauthed => {
            // A replayed MTProxy hello gets the dest, like a replayed REALITY one: answering it
            // would confirm to a censor that this recorded handshake opens a proxy.
            let fresh = |a: &crate::mtproxy::Authenticated| {
                fields.as_ref().ok().is_some_and(|f| {
                    crate::replay::replay_key(a.digest(), &f.session_id)
                        .is_some_and(|k| !replay.check_and_record(k, now_secs as u64))
                })
            };
            if let Some(auth) = mtproxy.filter(fresh) {
                outcome.mark_success();
                return crate::mtproxy::serve(client, dest, auth, egress).await;
            }
            outcome.mark_failure();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut dest).await;
            Ok(())
        }
        ClassificationFull::Authed {
            auth_key, short_id, ..
        } => {
            // Anti-replay: an exact replay of a previously-seen authenticated
            // ClientHello must NOT trigger the takeover behavior (which would be
            // a confirmation oracle for the censor). Downgrade to a genuine dest
            // relay — byte-identical to the Unauthed path. Legitimate clients use
            // a fresh random per connection, so they never collide.
            if let Ok(f) = &fields
                && let Some(key) = crate::replay::replay_key(&f.random, &f.session_id)
                && replay.check_and_record(key, now_secs as u64)
            {
                outcome.mark_failure();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut dest).await;
                return Ok(());
            }
            // Consult the UserStore: unknown/disabled/expired/over-cap → genuine dest session
            // (anti-probe: a rejected user gets a real dest session, indistinguishable from a prober).
            let now64 = now_secs as u64;
            let limits = match store.authorize(&short_id, now64) {
                Some(l) => l,
                None => {
                    // dest is still alive (we only read the ServerHello in the authed-ok branch below)
                    outcome.mark_failure();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut dest).await;
                    return Ok(());
                }
            };

            // steal dest's ServerHello (its first record), then drop dest. Bounded so a
            // slow/throttled dest can't hang an authorized client's connect and pin its
            // admission slot indefinitely (M1).
            let dest_sh_rec =
                match tokio::time::timeout(INITIAL_READ_TIMEOUT, read_record(&mut dest)).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(_)) | Err(_) => return Ok(()),
                };
            let _ = dest.shutdown().await;
            drop(dest);
            let (cr, cw) = tokio::io::split(client);
            let (session, r, w) =
                establish_server(cr, cw, &ch_payload, &dest_sh_rec.payload, &auth_key, &cert)
                    .await?;
            let (mut tr, mut tw) = into_transport(&session, Role::Server, r, w);

            // Anti-Aparecium (RFC 8446 §4.6.1): emit 2 realistic encrypted post-handshake
            // NewSessionTicket records immediately after handshake completion, mimicking
            // OpenSSL/Nginx. Clients transparently skip them in `TlsFrameReader::recv()`.
            tw.send_new_session_ticket(DEFAULT_POST_HANDSHAKE_TICKETS)
                .await
                .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;

            // Inspect the first inner frame to distinguish:
            // - `FrameType::Hello`: standard single-carrier Mux session.
            // - `FrameType::Resume` with `epoch == 0`: register a new ContinuityTransport session.
            // - `FrameType::Resume` with `epoch >= 1`: migrate an existing live session onto (tr, tw).
            let first_frame =
                match tokio::time::timeout(INITIAL_READ_TIMEOUT, tr.read_frame()).await {
                    Ok(Ok(f)) => f,
                    Ok(Err(_)) | Err(_) => return Ok(()),
                };

            let bt = base_type(first_frame.ftype);
            if bt == FrameType::Resume as u8 {
                let token = ResumeToken::decode(&first_frame.payload)
                    .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;
                let server_public =
                    PublicKey::from(&StaticSecret::from(*cfg.static_secret)).to_bytes();
                let resume_key = derive_resume_key(&server_public, &short_id, token.session_id);
                if token.epoch == 0 {
                    if !token.verify(&resume_key) {
                        let nack = ResumeAckPayload {
                            session_id: token.session_id,
                            epoch: 0,
                            peer_last_recv_seq: 0,
                            accepted: false,
                        };
                        let _ = tw
                            .write_frame(&Frame {
                                stream_id: 0,
                                ftype: FrameType::ResumeAck as u8,
                                payload: bytes::Bytes::from(nack.encode()),
                            })
                            .await;
                        return Err(crate::RealityError::Malformed(
                            "invalid continuity registration HMAC".into(),
                        ));
                    }

                    let mut cont_cfg =
                        ContinuityConfig::new(token.session_id, resume_key, Role::Server);
                    cont_cfg.migrate_timeout = sessions.limits().orphan_ttl;
                    cont_cfg.ring_capacity = sessions.limits().ring_bytes_per_session();
                    let (cont_r, mut cont_w, controller) =
                        ContinuityTransport::new(tr, tw, cont_cfg).into_parts();

                    if !sessions.register(token.session_id, short_id, controller.clone()) {
                        let nack = ResumeAckPayload {
                            session_id: token.session_id,
                            epoch: 0,
                            peer_last_recv_seq: 0,
                            accepted: false,
                        };
                        let _ = cont_w
                            .write_frame(&Frame {
                                stream_id: 0,
                                ftype: FrameType::ResumeAck as u8,
                                payload: bytes::Bytes::from(nack.encode()),
                            })
                            .await;
                        controller.close().await;
                        return Err(crate::RealityError::Malformed(
                            "continuity session registry full or duplicate session_id".into(),
                        ));
                    }

                    let ack = ResumeAckPayload {
                        session_id: token.session_id,
                        epoch: 0,
                        peer_last_recv_seq: 0,
                        accepted: true,
                    };
                    if let Err(e) = cont_w
                        .write_frame(&Frame {
                            stream_id: 0,
                            ftype: FrameType::ResumeAck as u8,
                            payload: bytes::Bytes::from(ack.encode()),
                        })
                        .await
                    {
                        sessions.remove(&token.session_id);
                        controller.close().await;
                        return Err(crate::RealityError::Malformed(e.to_string()));
                    }

                    let mux_res = Mux::start_with_options(
                        cont_r,
                        cont_w,
                        server_hello(),
                        Role::Server,
                        sessions.limits().mux_options(),
                    )
                    .await;
                    let res = match mux_res {
                        Ok(mux) => {
                            outcome.mark_success();
                            let download_chunk = if mux.negotiated.capabilities
                                & leshiy_core::version::CAP_MICRO_POOL
                                != 0
                            {
                                MICRO_POOL_MAX_DATA_CHUNK
                            } else {
                                leshiy_core::frame::MAX_FRAME_PAYLOAD
                            };
                            // Watch carrier drops in real time to drive Qeli Active -> Detached
                            // transitions through OrphanLimiter and arm generation-guarded reap.
                            let orphan_watcher = {
                                let sessions = sessions.clone();
                                let controller = controller.clone();
                                let sid = token.session_id;
                                let orphan_ttl = sessions.limits().orphan_ttl;
                                tokio::spawn(async move {
                                    let mut rx = controller.state_receiver();
                                    let mut reap_handle: Option<tokio::task::JoinHandle<()>> = None;
                                    loop {
                                        if rx.changed().await.is_err() {
                                            break;
                                        }
                                        let current_state = *rx.borrow();
                                        match current_state {
                                            ContinuityState::WaitingForCarrier { .. } => {
                                                if let Some(h) = reap_handle.take() {
                                                    h.abort();
                                                }
                                                let buffered = controller.buffered_bytes();
                                                match sessions.detach_session(&sid, buffered) {
                                                    Ok(ticket) => {
                                                        let reap_sessions = sessions.clone();
                                                        reap_handle = Some(tokio::spawn(async move {
                                                            tokio::time::sleep(orphan_ttl).await;
                                                            let _ = reap_sessions
                                                                .try_reap_session(ticket);
                                                        }));
                                                    }
                                                    Err(
                                                        LifecycleError::OrphanTotalLimitExceeded { .. }
                                                        | LifecycleError::OrphanPerUserLimitExceeded {
                                                            ..
                                                        }
                                                        | LifecycleError::OrphanBufferLimitExceeded {
                                                            ..
                                                        },
                                                    ) => {
                                                        sessions.remove(&sid);
                                                        controller.close().await;
                                                        break;
                                                    }
                                                    Err(_) => {}
                                                }
                                            }
                                            ContinuityState::Connected { .. } => {
                                                if let Some(h) = reap_handle.take() {
                                                    h.abort();
                                                }
                                            }
                                            ContinuityState::Closed => break,
                                        }
                                    }
                                    if let Some(h) = reap_handle.take() {
                                        h.abort();
                                    }
                                })
                            };
                            let serve_res = serve_mux_streams(
                                mux,
                                short_id,
                                limits,
                                store,
                                egress,
                                download_chunk,
                                metrics.clone(),
                            )
                            .await;
                            orphan_watcher.abort();
                            serve_res
                        }
                        Err(e) => Err(crate::RealityError::Malformed(e.to_string())),
                    };
                    sessions.remove(&token.session_id);
                    controller.close().await;
                    res
                } else {
                    // Verify ResumeToken HMAC BEFORE acquiring a lifecycle reservation so a
                    // forged/corrupt token can never disturb an Active or Detached session.
                    if !token.verify(&resume_key) {
                        sink.on_resume_attempt(false);
                        let nack = ResumeAckPayload {
                            session_id: token.session_id,
                            epoch: token.epoch,
                            peer_last_recv_seq: 0,
                            accepted: false,
                        };
                        let _ = tw
                            .write_frame(&Frame {
                                stream_id: 0,
                                ftype: FrameType::ResumeAck as u8,
                                payload: bytes::Bytes::from(nack.encode()),
                            })
                            .await;
                        return Ok(());
                    }

                    match sessions.begin_resume_session(
                        &token.session_id,
                        &short_id,
                        u64::from(token.epoch),
                    ) {
                        Ok((reservation, controller)) => {
                            match controller.accept_resumed_carrier(tr, tw, token).await {
                                Ok(()) => match sessions.commit_resume_session(reservation) {
                                    Ok(()) => {
                                        outcome.mark_success();
                                        sink.on_reconnect();
                                        sink.on_resume_attempt(true);
                                    }
                                    Err(_) => {
                                        // User was revoked while resume was in flight: shut down
                                        // the newly attached carrier immediately.
                                        controller.close().await;
                                        sink.on_resume_attempt(false);
                                    }
                                },
                                Err(_) => {
                                    let _ = sessions.abort_resume_session(reservation);
                                    sink.on_resume_attempt(false);
                                }
                            }
                            Ok(())
                        }
                        Err(_) => {
                            sink.on_resume_attempt(false);
                            let nack = ResumeAckPayload {
                                session_id: token.session_id,
                                epoch: token.epoch,
                                peer_last_recv_seq: 0,
                                accepted: false,
                            };
                            let _ = tw
                                .write_frame(&Frame {
                                    stream_id: 0,
                                    ftype: FrameType::ResumeAck as u8,
                                    payload: bytes::Bytes::from(nack.encode()),
                                })
                                .await;
                            Ok(())
                        }
                    }
                }
            } else if bt == FrameType::Hello as u8 {
                let reader = PrependFrameReader {
                    first: Some(first_frame),
                    inner: tr,
                };
                let mux = Mux::start_with_options(
                    reader,
                    tw,
                    server_hello(),
                    Role::Server,
                    sessions.limits().mux_options(),
                )
                .await
                .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;
                outcome.mark_success();
                serve_mux_streams(
                    mux,
                    short_id,
                    limits,
                    store,
                    egress,
                    leshiy_core::frame::MAX_FRAME_PAYLOAD,
                    metrics.clone(),
                )
                .await
            } else {
                Err(crate::RealityError::Malformed(format!(
                    "unexpected first tunnel frame type {bt}"
                )))
            }
        }
    }
}

/// Upper bound on the dest dial (TCP connect + any DNS resolution). A slow or
/// black-holed `dest` beyond this is treated as unreachable → `stall_then_drop`,
/// so a connection can never hang indefinitely on the borrowed-site dial.
const DEST_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Wall-clock bound on the first client record read and the dest ServerHello read. A peer (or a
/// throttled dest) that stalls mid-read must be dropped rather than pin a `ConnLimiter` slot
/// forever (H1/M1). Generous — a real handshake sends its first record immediately.
const INITIAL_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Connect to `dest`, bounded by `timeout`. Returns `None` on either a connect
/// error or a timeout — both mean "dest is not usable right now" and map to the
/// same anti-probe stall path, so the caller need not distinguish them.
async fn connect_dest(dest: &str, timeout: std::time::Duration) -> Option<TcpStream> {
    match tokio::time::timeout(timeout, TcpStream::connect(dest)).await {
        Ok(Ok(s)) => Some(s),
        Ok(Err(_)) => None, // connect refused / unreachable
        Err(_) => None,     // timed out (SYN or DNS black-holed)
    }
}

/// Absorb client bytes for a bounded, per-connection-jittered period, then drop.
/// Used when dest is unreachable so we don't emit a tell-tale instant close (H4).
/// The jitter is derived from the client's first record so it varies per peer
/// without needing an RNG, and is bounded to a few seconds.
async fn stall_then_drop<S>(client: &mut S, seed: &[u8])
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    use tokio::io::AsyncReadExt;
    let h = seed
        .iter()
        .fold(0u64, |a, &b| a.wrapping_mul(31).wrapping_add(b as u64));
    let secs = 1 + (h % 8); // 1..=8 seconds
    let deadline = tokio::time::sleep(std::time::Duration::from_secs(secs));
    tokio::pin!(deadline);
    let mut buf = [0u8; 1024];
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            r = client.read(&mut buf) => match r {
                Ok(0) | Err(_) => break, // peer gave up
                Ok(_) => {}              // discard and keep absorbing
            }
        }
    }
}

/// Structured reason why a server-side TCP relay ended (§5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayTermination {
    /// Both directions (or legacy full-close stream) finished cleanly at EOF.
    CleanEof,
    /// User was revoked, expired, or exhausted their quota.
    PolicyDenied,
    /// Opposite direction cleanly half-closed, then the remaining direction stalled past the
    /// idle or total half-close drain ceiling.
    DrainTimeout,
    /// Tunnel / mux transport closed abnormally or reset before clean EOF.
    TransportError,
    /// Target egress TCP socket failed with an I/O error.
    EgressError,
}

const SERVER_HALF_CLOSE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const SERVER_HALF_CLOSE_TOTAL_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);
const SERVER_STREAM_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Await `fut`, applying `idle_limit` (per call) and `total_limit` (since `peer_done` flipped)
/// once the opposite direction has cleanly half-closed.
async fn await_half_close_step<F, T>(
    fut: F,
    peer_done: &tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    idle_limit: std::time::Duration,
    total_limit: std::time::Duration,
) -> std::result::Result<T, ()>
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
                return Err(());
            }
            let budget = idle_limit.min(total_rem);
            return tokio::time::timeout(budget, &mut fut).await.map_err(|_| ());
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

/// Open an egress connection to the stream's target and relay bytes both ways.
/// Throttles via per-user TokenBuckets (None = unlimited, skips consume entirely).
/// Reports usage every ~64 KB (atomic-only, ADR-0019 hot-path discipline).
#[cfg(test)]
async fn relay_stream(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
) -> crate::Result<()> {
    relay_stream_chunked(
        stream,
        short_id,
        limits,
        store,
        egress,
        leshiy_core::frame::MAX_FRAME_PAYLOAD,
        &NOOP_METRICS,
    )
    .await
    .map(|_| ())
}

async fn relay_stream_chunked(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    max_download_chunk: usize,
    metrics: &dyn MetricsSink,
) -> crate::Result<RelayTermination> {
    relay_stream_chunked_with_limits(
        stream,
        short_id,
        limits,
        store,
        egress,
        max_download_chunk,
        metrics,
        SERVER_HALF_CLOSE_IDLE_TIMEOUT,
        SERVER_HALF_CLOSE_TOTAL_LIMIT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_stream_chunked_with_limits(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    max_download_chunk: usize,
    metrics: &dyn MetricsSink,
    idle_limit: std::time::Duration,
    total_limit: std::time::Duration,
) -> crate::Result<RelayTermination> {
    let download_chunk = max_download_chunk.clamp(1, leshiy_core::frame::MAX_FRAME_PAYLOAD);
    let (mut ur, mut uw) = egress
        .open(&stream.target)
        .await
        .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;
    let mut acc_up: u64 = 0;
    let mut acc_down: u64 = 0;
    const FLUSH: u64 = 64 * 1024; // report usage every ~64 KB (ADR-0019: atomic-only)
    // M4: re-check authorization on a timer too, so revocation / expiry / data-cap
    // bounds a *live* session within ~2s instead of waiting for the next 64 KB flush
    // (which a trickle of small streams may never reach).
    let mut revoke_tick = tokio::time::interval(std::time::Duration::from_secs(2));
    revoke_tick.tick().await; // consume the immediate first tick
    let stream = &*stream;
    let half_close = stream.supports_half_close();

    let outcome: crate::Result<RelayTermination> = if half_close {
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

        let upload = async {
            // client → target = UP
            loop {
                let chunk = match await_half_close_step(
                    stream.recv_chunk(),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await
                {
                    Ok(Ok(Some(b))) => b,
                    Ok(Ok(None)) => {
                        // P0.2: record first EOF BEFORE calling `uw.shutdown()` so both
                        // egress shutdown and the reverse download drain are strictly bounded,
                        // and propagate egress shutdown errors instead of swallowing them.
                        mark_done();
                        match await_half_close_step(
                            uw.shutdown(),
                            &peer_done_rx,
                            idle_limit,
                            total_limit,
                        )
                        .await
                        {
                            Ok(Ok(())) => return Ok(()),
                            Ok(Err(_)) => return Err(RelayTermination::EgressError),
                            Err(()) => return Err(RelayTermination::DrainTimeout),
                        }
                    }
                    Ok(Err(_)) => return Err(RelayTermination::TransportError),
                    Err(()) => return Err(RelayTermination::DrainTimeout),
                };
                let blen = chunk.len() as u64;
                if let Some(tb) = &limits.up {
                    tb.consume(blen).await;
                }
                match await_half_close_step(
                    uw.write_all(&chunk),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return Err(RelayTermination::EgressError),
                    Err(()) => return Err(RelayTermination::DrainTimeout),
                }
                metrics.on_bytes_transferred(blen, 0);
                acc_up += blen;
                if acc_up >= FLUSH {
                    store.add_usage(&short_id, acc_up, 0);
                    acc_up = 0;
                    if !store.still_allowed(&short_id, now_secs()) {
                        return Err(RelayTermination::PolicyDenied);
                    }
                }
            }
        };
        let download = async {
            // target → client = DOWN
            loop {
                let mut b = vec![0u8; download_chunk];
                let n = match await_half_close_step(
                    ur.read(&mut b),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await
                {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(RelayTermination::EgressError),
                    Err(()) => return Err(RelayTermination::DrainTimeout),
                };
                b.truncate(n);
                if b.is_empty() {
                    // P0.2: record first EOF BEFORE `stream.shutdown_write()` so a blocked
                    // mux writer queue cannot hang indefinitely; emit FIFO FIN after all
                    // queued DATA while keeping upload open if the client is still transmitting.
                    mark_done();
                    match await_half_close_step(
                        stream.shutdown_write(),
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                    )
                    .await
                    {
                        Ok(Ok(())) => return Ok(()),
                        Ok(Err(_)) => return Err(RelayTermination::TransportError),
                        Err(()) => return Err(RelayTermination::DrainTimeout),
                    }
                }
                let blen = b.len() as u64;
                if let Some(tb) = &limits.down {
                    tb.consume(blen).await;
                }
                match await_half_close_step(
                    stream.send(b.into()),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return Err(RelayTermination::TransportError),
                    Err(()) => return Err(RelayTermination::DrainTimeout),
                }
                metrics.on_bytes_transferred(0, blen);
                acc_down += blen;
                if acc_down >= FLUSH {
                    store.add_usage(&short_id, 0, acc_down);
                    acc_down = 0;
                    if !store.still_allowed(&short_id, now_secs()) {
                        return Err(RelayTermination::PolicyDenied);
                    }
                }
            }
        };
        let revoked = async {
            loop {
                revoke_tick.tick().await;
                if !store.still_allowed(&short_id, now_secs()) {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            () = revoked => Ok(RelayTermination::PolicyDenied),
            res = async { tokio::try_join!(upload, download) } => match res {
                Ok(((), ())) => Ok(RelayTermination::CleanEof),
                Err(reason) => Ok(reason),
            },
        }
    } else {
        // Legacy peer without CAP_HALF_CLOSE: never emit FIN frames; preserve full-close
        // semantics while still separating clean EOF, policy denial, egress error, and transport
        // loss.
        let upload = async {
            loop {
                match stream.recv_chunk().await {
                    Ok(Some(b)) => {
                        let blen = b.len() as u64;
                        if let Some(tb) = &limits.up {
                            tb.consume(blen).await;
                        }
                        if uw.write_all(&b).await.is_err() {
                            return RelayTermination::EgressError;
                        }
                        metrics.on_bytes_transferred(blen, 0);
                        acc_up += blen;
                        if acc_up >= FLUSH {
                            store.add_usage(&short_id, acc_up, 0);
                            acc_up = 0;
                            if !store.still_allowed(&short_id, now_secs()) {
                                return RelayTermination::PolicyDenied;
                            }
                        }
                    }
                    Ok(None) => return RelayTermination::CleanEof,
                    Err(_) => return RelayTermination::TransportError,
                }
            }
        };
        let download = async {
            loop {
                let mut b = vec![0u8; download_chunk];
                let n = match ur.read(&mut b).await {
                    Ok(n) => n,
                    Err(_) => return RelayTermination::EgressError,
                };
                b.truncate(n);
                if b.is_empty() {
                    return RelayTermination::CleanEof;
                }
                let blen = b.len() as u64;
                if let Some(tb) = &limits.down {
                    tb.consume(blen).await;
                }
                if stream.send(b.into()).await.is_err() {
                    return RelayTermination::TransportError;
                }
                metrics.on_bytes_transferred(0, blen);
                acc_down += blen;
                if acc_down >= FLUSH {
                    store.add_usage(&short_id, 0, acc_down);
                    acc_down = 0;
                    if !store.still_allowed(&short_id, now_secs()) {
                        return RelayTermination::PolicyDenied;
                    }
                }
            }
        };
        let revoked = async {
            loop {
                revoke_tick.tick().await;
                if !store.still_allowed(&short_id, now_secs()) {
                    break;
                }
            }
        };
        let term = tokio::select! {
            biased;
            () = revoked => RelayTermination::PolicyDenied,
            r = upload => r,
            r = download => r,
        };
        Ok(term)
    };
    // Dropping the egress halves terminates both directions, even under backpressure.
    store.add_usage(&short_id, acc_up, acc_down); // final flush, including error/revocation exits
    outcome
}

/// Relay UDP datagrams between a mux datagram stream and a UDP egress socket.
/// Each `stream.recv()` is one datagram out; each `udp.recv()` is one datagram back.
/// A per-iteration idle timer expires the association (UDP has no teardown signal);
/// the client closing the flow (CLOSE frame) also ends it via a `stream.recv()` error.
async fn relay_datagram(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    metrics: &dyn MetricsSink,
) -> crate::Result<()> {
    let udp = egress.open_udp(&stream.target).await?;
    let stream = &*stream;
    let activity = std::sync::Mutex::new(tokio::time::Instant::now());
    let upload = async {
        while let Ok(b) = stream.recv().await {
            *activity.lock().unwrap() = tokio::time::Instant::now();
            if let Some(tb) = &limits.up {
                tb.consume(b.len() as u64).await;
            }
            if let Ok(n) = udp.send(&b).await {
                store.add_usage(&short_id, n as u64, 0);
                metrics.on_bytes_transferred(n as u64, 0);
            }
        }
        Ok(())
    };
    let download = async {
        let mut buf = vec![0; 65535];
        while let Ok(n) = udp.recv(&mut buf).await {
            *activity.lock().unwrap() = tokio::time::Instant::now();
            if let Some(tb) = &limits.down {
                tb.consume(n as u64).await;
            }
            stream
                .send(buf[..n].to_vec().into())
                .await
                .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;
            store.add_usage(&short_id, 0, n as u64);
            metrics.on_bytes_transferred(0, n as u64);
        }
        Ok(())
    };
    // Cancellation ends this association; never retry a partially sent mux payload.
    tokio::select! {
        r = upload => r,
        r = download => r,
        () = datagram_expired(&activity, std::time::Duration::from_secs(60), &*store, &short_id) => Ok(()),
    }
}

/// Relay ICMP **echo** between a mux `icmp:` association and an unprivileged ping socket
/// (ADR-0030). Mirrors [`relay_datagram`] — same idle expiry, same re-auth tick, same token
/// buckets — with two ICMP-specific jobs.
///
/// First, only echo *requests* go out. Anything else the client managed to put on the wire is
/// dropped here rather than trusted, so this relay can never be used to emit a Redirect or a
/// forged Destination Unreachable.
///
/// Second, the identifier. A ping socket stamps its own local port over the echo id on send, so
/// the reply comes back bearing the kernel's id, not the one the user's `ping` chose — and their
/// `ping` would discard it as unrelated. Restore the id we last forwarded, then re-checksum: v4
/// here, v6 by the client, which is the only side that knows the addresses its pseudo-header
/// covers.
async fn relay_icmp(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    metrics: &dyn MetricsSink,
) -> crate::Result<()> {
    let v6 = stream
        .target
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false);
    let icmp = egress.open_icmp(&stream.target).await?;
    let stream = &*stream;
    let activity = std::sync::Mutex::new(tokio::time::Instant::now());
    let last_id = std::sync::Mutex::new(None);
    let upload = async {
        while let Ok(b) = stream.recv().await {
            let Some(echo) = leshiy_core::icmp::parse_echo_request(&b, v6) else {
                continue;
            };
            *activity.lock().unwrap() = tokio::time::Instant::now();
            *last_id.lock().unwrap() = Some(echo.id);
            if let Some(tb) = &limits.up {
                tb.consume(b.len() as u64).await;
            }
            if let Ok(n) = icmp.send(&b).await {
                store.add_usage(&short_id, n as u64, 0);
                metrics.on_bytes_transferred(n as u64, 0);
            }
        }
        Ok(())
    };
    let download = async {
        let mut buf = vec![0; 65535];
        while let Ok(n) = icmp.recv(&mut buf).await {
            *activity.lock().unwrap() = tokio::time::Instant::now();
            let mut msg = buf[..n].to_vec();
            if let Some(id) = *last_id.lock().unwrap()
                && leshiy_core::icmp::set_id(&mut msg, id)
                && !v6
            {
                let _ = leshiy_core::icmp::set_v4_checksum(&mut msg);
            }
            if let Some(tb) = &limits.down {
                tb.consume(n as u64).await;
            }
            stream
                .send(msg.into())
                .await
                .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;
            store.add_usage(&short_id, 0, n as u64);
            metrics.on_bytes_transferred(0, n as u64);
        }
        Ok(())
    };
    tokio::select! {
        r = upload => r,
        r = download => r,
        () = datagram_expired(&activity, std::time::Duration::from_secs(30), &*store, &short_id) => Ok(()),
    }
}

async fn datagram_expired(
    activity: &std::sync::Mutex<tokio::time::Instant>,
    idle: std::time::Duration,
    store: &dyn UserStore,
    sid: &[u8; 8],
) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        let deadline = *activity.lock().unwrap() + idle;
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                if activity.lock().unwrap().elapsed() >= idle { return; }
            }
            _ = tick.tick() => if !store.still_allowed(sid, now_secs()) { return; },
        }
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn datagram_idle_deadline_ignores_auth_ticks() {
    let sid = [1; 8];
    let store = crate::user::InMemoryUserStore::from_short_ids([sid]);
    for seconds in [30, 60] {
        let start = tokio::time::Instant::now();
        let activity = std::sync::Mutex::new(start);
        datagram_expired(
            &activity,
            std::time::Duration::from_secs(seconds),
            &store,
            &sid,
        )
        .await;
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(seconds));
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Accept loop: spawn `serve_connection_with_metrics` per connection with a shared
/// [`SessionRegistry`] and the current wall-clock seconds.
pub async fn run_reality_server(
    listener: tokio::net::TcpListener,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
) -> crate::Result<()> {
    run_reality_server_with_metrics(
        listener,
        cfg,
        store,
        egress,
        cert,
        Arc::new(SessionRegistry::new()),
        None,
    )
    .await
}

/// Like [`run_reality_server`], using a caller-provided [`SessionRegistry`] (enabling
/// cross-listener session continuity or external observability).
pub async fn run_reality_server_with_sessions(
    listener: tokio::net::TcpListener,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    sessions: Arc<SessionRegistry>,
) -> crate::Result<()> {
    run_reality_server_with_metrics(listener, cfg, store, egress, cert, sessions, None).await
}

/// Like [`run_reality_server`], configured via [`RealityServerOptions`] (shared
/// [`SessionRegistry`] and optional zero-allocation [`MetricsSink`]).
pub async fn run_reality_server_with_options(
    listener: tokio::net::TcpListener,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    options: RealityServerOptions,
) -> crate::Result<()> {
    run_reality_server_with_metrics(
        listener,
        cfg,
        store,
        egress,
        cert,
        options.sessions,
        options.metrics,
    )
    .await
}

/// Like [`run_reality_server_with_sessions`], additionally attaching an optional zero-allocation
/// [`MetricsSink`] invoked on every connection, stream, transfer chunk, reconnect, and resume.
pub async fn run_reality_server_with_metrics(
    listener: tokio::net::TcpListener,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    sessions: Arc<SessionRegistry>,
    metrics: Option<Arc<dyn MetricsSink>>,
) -> crate::Result<()> {
    // One replay guard for the whole listener; TTL covers the full acceptance
    // window (±max_time_diff each side) so a replayed authed CH is caught for as
    // long as it would still classify as Authed.
    let replay = Arc::new(crate::replay::ReplayGuard::new(
        cfg.max_time_diff.saturating_mul(2),
    ));
    // Pre-auth admission control (H3): bound total + per-IP concurrent
    // connections so an unauthenticated flood can neither exhaust the server
    // nor reflect onto dest.
    let limiter = crate::connlimit::ConnLimiter::new(MAX_TOTAL_CONNS, MAX_CONNS_PER_IP);
    let mut backoff = crate::acceptloop::AcceptBackoff::new();
    loop {
        // A per-connection accept() error (EMFILE/ENFILE under FD pressure, or a peer that
        // RSTs while still in the accept queue) must never terminate the listener: propagating
        // it here would exit run_reality_server and, with no supervisor above, kill the whole
        // daemon for every current and future user (C1).
        //
        // But "log and continue" is not enough on its own. Under EMFILE the listener stays
        // readable and accept() re-fails immediately, so an unthrottled retry is a busy loop —
        // and a `warn!` per iteration is a log flood that fills the disk. Both have been observed
        // in production; see `acceptloop` for the incident. Back off exponentially and log at most
        // once per window, carrying the suppressed count.
        let (sock, peer) = match listener.accept().await {
            Ok(x) => {
                backoff.record_success();
                x
            }
            Err(e) => {
                let f = backoff.record_failure(std::time::Instant::now());
                if let Some(suppressed) = f.log_suppressed {
                    tracing::warn!(error = %e, suppressed, "accept failed; backing off");
                }
                tokio::time::sleep(f.delay).await;
                continue;
            }
        };
        // Admit before doing any work (including the dial to dest). On rejection
        // the socket is dropped immediately. Normalize a v4-mapped peer (dual-stack
        // listener) so a v4 client isn't limited separately from its `::ffff:` form.
        let Some(guard) = limiter.try_acquire(crate::netguard::canonical_ip(peer.ip())) else {
            if let Some(ref m) = metrics {
                m.on_connection_attempt();
                m.on_connection_failure();
            }
            continue;
        };
        sock.set_nodelay(true).ok();
        // OS-level TCP keepalive as the backstop against permanently-leaked FDs. The mux's own
        // keepalive only engages when the peer advertises CAP_KEEPALIVE; against a peer that does
        // not, the reader blocks on a plain read with no timeout, so a silently blackholed link
        // (TSPU drop, mobile NAT rebind — neither sends FIN/RST) pins one FD and one ConnLimiter
        // slot *forever*. That is how a server reaches EMFILE. Probes are ordinary empty ACKs that
        // every mainstream TLS server emits, so this is not a DPI signal.
        let ka = socket2::TcpKeepalive::new()
            .with_time(KEEPALIVE_IDLE)
            .with_interval(KEEPALIVE_INTERVAL);
        socket2::SockRef::from(&sock).set_tcp_keepalive(&ka).ok();
        let (c, st, eg, ce, rp, sess, m) = (
            cfg.clone(),
            store.clone(),
            egress.clone(),
            cert.clone(),
            replay.clone(),
            sessions.clone(),
            metrics.clone(),
        );
        tokio::spawn(async move {
            let _guard = guard; // released when the connection finishes
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let _ = serve_connection_with_metrics(sock, c, st, eg, ce, rp, now, sess, m).await;
        });
    }
}

/// Idle time before the kernel starts probing an accepted connection.
const KEEPALIVE_IDLE: std::time::Duration = std::time::Duration::from_secs(120);
/// Gap between keepalive probes once probing starts. With the default retry count a dead peer is
/// reaped in a few minutes, which is what returns its FD and its admission slot.
const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Total concurrent connections the listener will service at once (H3).
///
/// NOTE: this bounds *connections*, not file descriptors, and each connection costs at least two
/// (the client socket plus the dest/egress socket). It is therefore only meaningful if the process
/// FD limit is comfortably above `2 * MAX_TOTAL_CONNS`; under systemd's 1024 default the FD
/// ceiling is hit first and `accept()` fails with EMFILE long before this cap engages. The shipped
/// unit sets `LimitNOFILE=65535` for exactly this reason.
const MAX_TOTAL_CONNS: usize = 4096;
/// Concurrent connections allowed from a single source IP (H3).
const MAX_CONNS_PER_IP: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::build_authed_client_hello;
    use crate::config::{ClientAuthConfig, ServerAuthConfig};
    use crate::user::InMemoryUserStore;
    use std::collections::HashSet;
    use std::time::Duration;
    use x25519_dalek::{PublicKey, StaticSecret};
    use zeroize::Zeroizing;

    fn server_cfg(secret: [u8; 32]) -> ServerAuthConfig {
        ServerAuthConfig {
            static_secret: Zeroizing::new(secret),
            server_names: HashSet::from(["www.example.com".to_string()]),
            short_ids: HashSet::from([[1u8, 2, 3, 4, 0, 0, 0, 0]]),
            max_time_diff: Duration::from_secs(120),
            dest: "www.example.com:443".into(),
            dest_by_sni: Default::default(),
            mtproxy: None,
        }
    }

    fn authed_ch(server_secret: [u8; 32], short_id: [u8; 8], sni: &str, now: u32) -> Vec<u8> {
        let server_public = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
        let cfg = ClientAuthConfig {
            server_public,
            short_id,
            sni: sni.into(),
        };
        build_authed_client_hello(&leshiy_tls::fingerprint::Profile::yandex(), &cfg, now).0
    }

    #[test]
    fn classifies_authed() {
        let ch = authed_ch(
            [0x55; 32],
            [1, 2, 3, 4, 0, 0, 0, 0],
            "www.example.com",
            1000,
        );
        match classify(&ch, &server_cfg([0x55; 32]), 1000) {
            Classification::Authed {
                short_id,
                client_time,
            } => {
                assert_eq!(short_id, [1, 2, 3, 4, 0, 0, 0, 0]);
                assert_eq!(client_time, 1000);
            }
            Classification::Unauthed => panic!("should be authed"),
        }
    }

    #[test]
    fn unauthed_wrong_server_key() {
        let ch = authed_ch(
            [0x55; 32],
            [1, 2, 3, 4, 0, 0, 0, 0],
            "www.example.com",
            1000,
        );
        assert!(matches!(
            classify(&ch, &server_cfg([0x66; 32]), 1000),
            Classification::Unauthed
        ));
    }

    /// Previously "unknown short_id → Unauthed" (when classify_full did membership checks).
    /// Now classify_full returns Authed for any crypto-valid client; the UserStore decides
    /// whether the connection proceeds. Assert: crypto-valid but absent short_id is Authed
    /// at classify level, and store.authorize returns None for the absent id.
    #[test]
    fn unknown_short_id_is_authed_by_classify_store_rejects() {
        let ch = authed_ch(
            [0x55; 32],
            [9, 9, 9, 9, 0, 0, 0, 0], // not in server_cfg's short_ids
            "www.example.com",
            1000,
        );
        // classify_full now returns Authed (membership no longer checked here)
        match classify_full(&ch, &server_cfg([0x55; 32]), 1000) {
            ClassificationFull::Authed { short_id, .. } => {
                assert_eq!(short_id, [9, 9, 9, 9, 0, 0, 0, 0]);
                // The store (seeded with known ids only) rejects the absent id
                let store = InMemoryUserStore::from_short_ids([[1u8, 2, 3, 4, 0, 0, 0, 0]]);
                assert!(store.authorize(&short_id, 1000).is_none());
            }
            ClassificationFull::Unauthed => {
                panic!("classify_full should return Authed for crypto-valid client")
            }
        }
    }

    #[test]
    fn replay_of_authed_clienthello_is_detected() {
        // Mirrors serve_connection's anti-replay path: extract the CH fields,
        // derive the replay key, and confirm the guard flags an exact replay.
        use crate::replay::{ReplayGuard, replay_key};
        let ch = authed_ch(
            [0x55; 32],
            [1, 2, 3, 4, 0, 0, 0, 0],
            "www.example.com",
            1000,
        );
        let f = leshiy_tls::ja::extract_client_hello_fields(&ch).unwrap();
        let key = replay_key(&f.random, &f.session_id).expect("32-byte fields");
        let guard = ReplayGuard::new(Duration::from_secs(240));
        assert!(
            !guard.check_and_record(key, 1000),
            "first sight is not a replay"
        );
        assert!(
            guard.check_and_record(key, 1001),
            "identical CH within window is a replay"
        );
    }

    #[test]
    fn unauthed_stale_timestamp() {
        let ch = authed_ch(
            [0x55; 32],
            [1, 2, 3, 4, 0, 0, 0, 0],
            "www.example.com",
            1000,
        );
        // now is 1000 + 200s > 120s window
        assert!(matches!(
            classify(&ch, &server_cfg([0x55; 32]), 1200),
            Classification::Unauthed
        ));
    }

    #[test]
    fn unauthed_bad_sni() {
        let ch = authed_ch(
            [0x55; 32],
            [1, 2, 3, 4, 0, 0, 0, 0],
            "not-allowed.com",
            1000,
        );
        assert!(matches!(
            classify(&ch, &server_cfg([0x55; 32]), 1000),
            Classification::Unauthed
        ));
    }

    #[test]
    fn unauthed_plain_clienthello() {
        // a plain (non-auth) ClientHello: random session_id
        let ch = leshiy_tls::client_hello::build_client_hello(
            &leshiy_tls::fingerprint::Profile::yandex(),
            "www.example.com",
            &[3u8; 32],
            &[0u8; 1184],
            [4u8; 32],
        );
        assert!(matches!(
            classify(&ch, &server_cfg([0x55; 32]), 1000),
            Classification::Unauthed
        ));
    }

    #[tokio::test]
    async fn relay_receives_while_target_to_client_credit_is_exhausted() {
        use bytes::Bytes;
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::Hello,
        };
        struct Reader(tokio::sync::mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for Reader {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                self.0.recv().await.ok_or(leshiy_core::Error::Closed)
            }
        }
        struct Writer(tokio::sync::mpsc::UnboundedSender<Frame>);
        impl FrameWrite for Writer {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                self.0
                    .send(frame.clone())
                    .map_err(|_| leshiy_core::Error::Closed)
            }
        }
        struct Source {
            reads: usize,
            exhausted: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for Source {
            async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.reads == 17 {
                    self.exhausted.notify_one();
                }
                buf.fill(7);
                Ok(buf.len())
            }
        }
        struct Sink(Arc<tokio::sync::Notify>);
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for Sink {
            async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                assert_eq!(buf, b"reverse-progress");
                self.0.notify_one();
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct TestEgress {
            received: Arc<tokio::sync::Notify>,
            exhausted: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl Egress for TestEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                Ok((
                    Box::new(Source {
                        reads: 0,
                        exhausted: self.exhausted.clone(),
                    }),
                    Box::new(Sink(self.received.clone())),
                ))
            }
        }
        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let hello = Hello::new(1, 1, leshiy_core::version::CAP_FLOWCONTROL);
        let (a, b) = tokio::join!(
            Mux::start(Reader(a_rx), Writer(b_tx), hello, Role::Client),
            Mux::start(Reader(b_rx), Writer(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let client = a.open("target:443").await.unwrap();
        let mut server = b.accept().await.unwrap();
        let received = Arc::new(tokio::sync::Notify::new());
        let store = Arc::new(InMemoryUserStore::from_short_ids([[1; 8]]));
        let exhausted = Arc::new(tokio::sync::Notify::new());
        let egress = Arc::new(TestEgress {
            received: received.clone(),
            exhausted: exhausted.clone(),
        });
        let relay = tokio::spawn(async move {
            relay_stream(
                &mut server,
                [1; 8],
                UserLimits {
                    up: None,
                    down: None,
                },
                store,
                egress,
            )
            .await
        });
        // Drain less than the 128KiB credit-update threshold, then stop receiving.
        // The continuously readable target exhausts its initial 256KiB credit.
        client.recv().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), exhausted.notified())
            .await
            .unwrap();
        client
            .send(Bytes::from_static(b"reverse-progress"))
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), received.notified()).await;
        relay.abort();
        let _ = relay.await;
        assert!(
            result.is_ok(),
            "exhausted download credit must not suppress upload receive"
        );
    }

    #[tokio::test]
    async fn datagram_receives_while_target_to_client_credit_is_exhausted() {
        use bytes::Bytes;
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::Hello,
        };
        struct Reader(tokio::sync::mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for Reader {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                self.0.recv().await.ok_or(leshiy_core::Error::Closed)
            }
        }
        struct Writer(tokio::sync::mpsc::UnboundedSender<Frame>);
        impl FrameWrite for Writer {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                self.0
                    .send(frame.clone())
                    .map_err(|_| leshiy_core::Error::Closed)
            }
        }
        struct Datagram {
            reads: std::sync::atomic::AtomicUsize,
            received: Arc<tokio::sync::Notify>,
            exhausted: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl crate::egress::UdpEgress for Datagram {
            async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
                assert_eq!(buf, b"reverse-progress");
                self.received.notify_one();
                Ok(buf.len())
            }
            async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self
                    .reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    == 16
                {
                    self.exhausted.notify_one();
                }
                buf[..16000].fill(7);
                Ok(16000)
            }
        }
        struct TestEgress {
            received: Arc<tokio::sync::Notify>,
            exhausted: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl Egress for TestEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                unreachable!()
            }
            async fn open_udp(&self, _: &str) -> crate::Result<Box<dyn crate::egress::UdpEgress>> {
                Ok(Box::new(Datagram {
                    reads: Default::default(),
                    received: self.received.clone(),
                    exhausted: self.exhausted.clone(),
                }))
            }
        }
        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let hello = Hello::new(
            1,
            1,
            leshiy_core::version::CAP_FLOWCONTROL | leshiy_core::version::CAP_DATAGRAM,
        );
        let (a, b) = tokio::join!(
            Mux::start(Reader(a_rx), Writer(b_tx), hello, Role::Client),
            Mux::start(Reader(b_rx), Writer(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let client = a.open_datagram("target:443").await.unwrap();
        let mut server = b.accept().await.unwrap();
        let received = Arc::new(tokio::sync::Notify::new());
        let store = Arc::new(InMemoryUserStore::from_short_ids([[1; 8]]));
        let exhausted = Arc::new(tokio::sync::Notify::new());
        let egress = Arc::new(TestEgress {
            received: received.clone(),
            exhausted: exhausted.clone(),
        });
        let relay = tokio::spawn(async move {
            relay_datagram(
                &mut server,
                [1; 8],
                UserLimits {
                    up: None,
                    down: None,
                },
                store,
                egress,
                &NOOP_METRICS,
            )
            .await
        });
        // Drain less than the 128KiB credit-update threshold, then stop receiving.
        // The continuously readable target exhausts its initial 256KiB credit.
        client.recv().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), exhausted.notified())
            .await
            .unwrap();
        client
            .send(Bytes::from_static(b"reverse-progress"))
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), received.notified()).await;
        relay.abort();
        let _ = relay.await;
        assert!(
            result.is_ok(),
            "exhausted download credit must not suppress upload receive"
        );
    }

    #[tokio::test]
    async fn connect_dest_returns_some_on_live_listener() {
        // A reachable dest connects well within the timeout → Some(stream).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let got = connect_dest(&addr, Duration::from_secs(2)).await;
        assert!(got.is_some(), "live listener must connect");
    }

    #[tokio::test]
    async fn connect_dest_returns_none_on_refused() {
        // Bind then drop a listener so the port is closed → connect is refused
        // fast. Refusal and timeout share the None branch (→ stall_then_drop).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        let got = connect_dest(&addr, Duration::from_secs(2)).await;
        assert!(got.is_none(), "refused dest must map to None");
    }

    #[tokio::test(start_paused = true)]
    async fn dest_dial_timeout_maps_to_none() {
        // Deterministically exercise connect_dest's timeout arm: a connect that
        // never completes within the budget must yield None (→ stall_then_drop),
        // NOT hang. A real black-holed socket can't be simulated reliably in a
        // unit test, so mirror the exact arm with a never-completing future.
        // `start_paused` auto-advances the clock, so the 5s budget elapses
        // instantly rather than blocking the test.
        let never = std::future::pending::<std::io::Result<TcpStream>>();
        let out: Option<TcpStream> = match tokio::time::timeout(DEST_CONNECT_TIMEOUT, never).await {
            Ok(Ok(s)) => Some(s),
            _ => None,
        };
        assert!(out.is_none(), "an unfinishable dial must time out to None");
    }

    #[test]
    fn classify_full_returns_auth_key() {
        let ch = authed_ch(
            [0x55; 32],
            [1, 2, 3, 4, 0, 0, 0, 0],
            "www.example.com",
            1000,
        );
        match classify_full(&ch, &server_cfg([0x55; 32]), 1000) {
            ClassificationFull::Authed {
                short_id, auth_key, ..
            } => {
                assert_eq!(short_id, [1, 2, 3, 4, 0, 0, 0, 0]);
                assert_eq!(auth_key.len(), 32);
            }
            ClassificationFull::Unauthed => panic!("should be authed"),
        }
    }

    /// H1: a client that completes the TCP handshake and then stays silent must be dropped by
    /// the first-read timeout, not pin its admission slot forever. `start_paused` auto-advances
    /// the virtual clock so the 10s `INITIAL_READ_TIMEOUT` elapses instantly; the outer 30s guard
    /// only fails the test if `serve_connection` hangs.
    #[tokio::test(start_paused = true)]
    async fn first_read_times_out_on_a_stalled_client() {
        use crate::handshake::ServerCert;
        use crate::replay::ReplayGuard;

        // Keep `client_side` alive but silent so the server's read pends (not EOF).
        let (client_side, server_side) = tokio::io::duplex(4096);
        let cfg = Arc::new(server_cfg([0x55; 32]));
        let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::from_short_ids([[
            1u8, 2, 3, 4, 0, 0, 0, 0,
        ]]));
        let egress: Arc<dyn Egress> = Arc::new(crate::DirectEgress::new());
        let cert = Arc::new(ServerCert::generate());
        let replay = Arc::new(ReplayGuard::new(Duration::from_secs(240)));

        let res = tokio::time::timeout(
            Duration::from_secs(30),
            serve_connection(server_side, cfg, store, egress, cert, replay, 1000),
        )
        .await;

        assert!(
            res.is_ok(),
            "serve_connection must return after the first-read timeout, not hang on a silent peer"
        );
        drop(client_side);
    }

    #[tokio::test]
    async fn relay_stream_client_fin_bounds_pending_egress_shutdown_and_propagates_errors() {
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
        };
        struct ChanReader(tokio::sync::mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for ChanReader {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                self.0.recv().await.ok_or(leshiy_core::Error::Closed)
            }
        }
        struct ChanWriter(tokio::sync::mpsc::UnboundedSender<Frame>);
        impl FrameWrite for ChanWriter {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                self.0
                    .send(frame.clone())
                    .map_err(|_| leshiy_core::Error::Closed)
            }
        }
        struct PendingRead;
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for PendingRead {
            async fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                std::future::pending().await
            }
        }
        #[derive(Clone, Copy)]
        enum EgressShutdownBehavior {
            PendingForever,
            BrokenPipe,
        }
        struct ShutdownWrite(EgressShutdownBehavior);
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for ShutdownWrite {
            async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                match self.0 {
                    EgressShutdownBehavior::PendingForever => std::future::pending().await,
                    EgressShutdownBehavior::BrokenPipe => Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "egress write shutdown failed",
                    )),
                }
            }
        }
        struct StaticEgress(EgressShutdownBehavior);
        #[async_trait::async_trait]
        impl Egress for StaticEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                Ok((Box::new(PendingRead), Box::new(ShutdownWrite(self.0))))
            }
        }

        // Case 1: client FIN + egress uw.shutdown() pending forever -> bounded DrainTimeout.
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("target:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            cli.shutdown_write().await.unwrap();

            let store = Arc::new(InMemoryUserStore::from_short_ids([[1; 8]]));
            let egress = Arc::new(StaticEgress(EgressShutdownBehavior::PendingForever));
            let term = tokio::time::timeout(
                Duration::from_secs(1),
                relay_stream_chunked_with_limits(
                    &mut srv,
                    [1; 8],
                    UserLimits {
                        up: None,
                        down: None,
                    },
                    store,
                    egress,
                    leshiy_core::frame::MAX_FRAME_PAYLOAD,
                    &NOOP_METRICS,
                    Duration::from_millis(50),
                    Duration::from_millis(200),
                ),
            )
            .await
            .expect("client FIN with pending uw.shutdown() must not hang")
            .unwrap();
            assert_eq!(term, RelayTermination::DrainTimeout);
        }

        // Case 2: client FIN + egress uw.shutdown() returning BrokenPipe -> EgressError (not CleanEof).
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("target:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            cli.shutdown_write().await.unwrap();

            let store = Arc::new(InMemoryUserStore::from_short_ids([[1; 8]]));
            let egress = Arc::new(StaticEgress(EgressShutdownBehavior::BrokenPipe));
            let term = tokio::time::timeout(
                Duration::from_secs(1),
                relay_stream_chunked_with_limits(
                    &mut srv,
                    [1; 8],
                    UserLimits {
                        up: None,
                        down: None,
                    },
                    store,
                    egress,
                    leshiy_core::frame::MAX_FRAME_PAYLOAD,
                    &NOOP_METRICS,
                    Duration::from_millis(50),
                    Duration::from_millis(200),
                ),
            )
            .await
            .expect("client FIN with erroring uw.shutdown() must finish")
            .unwrap();
            assert_eq!(term, RelayTermination::EgressError);
        }
    }

    #[tokio::test]
    async fn relay_stream_egress_eof_bounds_blocked_mux_shutdown_write() {
        use leshiy_core::{
            frame::{Frame, FrameType, base_type},
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_HALF_CLOSE, Hello},
        };
        struct ChanReader(tokio::sync::mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for ChanReader {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                self.0.recv().await.ok_or(leshiy_core::Error::Closed)
            }
        }
        struct ChanWriter(tokio::sync::mpsc::UnboundedSender<Frame>);
        impl FrameWrite for ChanWriter {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                self.0
                    .send(frame.clone())
                    .map_err(|_| leshiy_core::Error::Closed)
            }
        }
        /// Lets HELLO pass, then stalls on the first DATA frame so the 256-slot mux writer
        /// queue fills and `stream.shutdown_write()` blocks in `tx.reserve().await`.
        struct BlockingAfterHelloWriter {
            tx: tokio::sync::mpsc::UnboundedSender<Frame>,
            stalled: bool,
        }
        impl FrameWrite for BlockingAfterHelloWriter {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                if base_type(frame.ftype) == FrameType::Hello as u8 {
                    return self
                        .tx
                        .send(frame.clone())
                        .map_err(|_| leshiy_core::Error::Closed);
                }
                self.stalled = true;
                std::future::pending::<()>().await;
                Ok(())
            }
        }
        struct BurstThenEofRead(usize);
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for BurstThenEofRead {
            async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                // Emit 257 tiny 1-byte chunks: 1 blocks in writer, 256 fill the channel so the
                // next `stream.shutdown_write()` MUST pend in `tx.reserve().await`.
                if self.0 < 257 {
                    self.0 += 1;
                    buf[0] = b'x';
                    return Ok(1);
                }
                Ok(0)
            }
        }
        struct NoopWrite;
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for NoopWrite {
            async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct BurstEgress;
        #[async_trait::async_trait]
        impl Egress for BurstEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                Ok((Box::new(BurstThenEofRead(0)), Box::new(NoopWrite)))
            }
        }

        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        // Flow control off so all 257 1-byte chunks enter the bulk queue immediately without
        // waiting for WindowUpdate, causing `stream.shutdown_write()` to block on channel capacity.
        let hello = Hello::new(1, 1, CAP_HALF_CLOSE);
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(
                ChanReader(b_rx),
                BlockingAfterHelloWriter {
                    tx: a_tx,
                    stalled: false,
                },
                hello,
                Role::Server,
            ),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let _cli = a.open("target:443").await.unwrap();
        let mut srv = b.accept().await.unwrap();

        let store = Arc::new(InMemoryUserStore::from_short_ids([[1; 8]]));
        let egress = Arc::new(BurstEgress);
        let term = tokio::time::timeout(
            Duration::from_secs(1),
            relay_stream_chunked_with_limits(
                &mut srv,
                [1; 8],
                UserLimits {
                    up: None,
                    down: None,
                },
                store,
                egress,
                1,
                &NOOP_METRICS,
                Duration::from_millis(50),
                Duration::from_millis(200),
            ),
        )
        .await
        .expect("egress EOF with blocked stream.shutdown_write() must not hang")
        .unwrap();
        assert_eq!(term, RelayTermination::DrainTimeout);
    }

    #[tokio::test]
    async fn relay_stream_normal_bidirectional_idle_before_first_eof_succeeds() {
        use bytes::Bytes;
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
        };
        struct ChanReader(tokio::sync::mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for ChanReader {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                self.0.recv().await.ok_or(leshiy_core::Error::Closed)
            }
        }
        struct ChanWriter(tokio::sync::mpsc::UnboundedSender<Frame>);
        impl FrameWrite for ChanWriter {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                self.0
                    .send(frame.clone())
                    .map_err(|_| leshiy_core::Error::Closed)
            }
        }
        struct DuplexRead(tokio::io::ReadHalf<tokio::io::DuplexStream>);
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for DuplexRead {
            async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                use tokio::io::AsyncReadExt;
                self.0.read(buf).await
            }
        }
        struct DuplexWrite(tokio::io::WriteHalf<tokio::io::DuplexStream>);
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for DuplexWrite {
            async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                self.0.write_all(buf).await
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                self.0.shutdown().await
            }
        }
        struct EchoEgress;
        #[async_trait::async_trait]
        impl Egress for EchoEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                use tokio::io::AsyncReadExt;
                let (relay_end, mut target_end) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        let n = target_end.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            let _ = target_end.shutdown().await;
                            break;
                        }
                        if target_end.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let (r, w) = tokio::io::split(relay_end);
                Ok((Box::new(DuplexRead(r)), Box::new(DuplexWrite(w))))
            }
        }

        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let cli = a.open("target:443").await.unwrap();
        let mut srv = b.accept().await.unwrap();

        let store = Arc::new(InMemoryUserStore::from_short_ids([[1; 8]]));
        let egress = Arc::new(EchoEgress);
        let relay = tokio::spawn(async move {
            relay_stream_chunked_with_limits(
                &mut srv,
                [1; 8],
                UserLimits {
                    up: None,
                    down: None,
                },
                store,
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                Duration::from_millis(40),
                Duration::from_millis(400),
            )
            .await
        });

        cli.send(Bytes::from_static(b"msg1")).await.unwrap();
        assert_eq!(cli.recv_chunk().await.unwrap().unwrap().as_ref(), b"msg1");
        // Idle longer than idle_limit (40ms) BEFORE any EOF: must NOT trigger DrainTimeout!
        tokio::time::sleep(Duration::from_millis(100)).await;
        cli.send(Bytes::from_static(b"msg2")).await.unwrap();
        assert_eq!(cli.recv_chunk().await.unwrap().unwrap().as_ref(), b"msg2");
        cli.shutdown_write().await.unwrap();
        assert!(cli.recv_chunk().await.unwrap().is_none());

        let term = relay.await.unwrap().unwrap();
        assert_eq!(term, RelayTermination::CleanEof);
    }
}
