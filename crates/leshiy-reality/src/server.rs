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
use crate::session_registry::{
    LifecycleError, MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS, PreOpenBudget,
    PreOpenPermit,
};
pub use crate::session_registry::{MigrationGuard, RegistryLimits, SessionRegistry};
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
    /// Optional cross-transport (L1 QUIC + L2 REALITY) global session admission semaphore.
    ///
    /// When configured, direct L2 sessions and newly registered continuity L2 sessions
    /// (`epoch == 0`) acquire an RAII [`tokio::sync::OwnedSemaphorePermit`] for the session
    /// lifetime and reject cleanly when exhausted.
    pub shared_session_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    /// Optional cross-transport (L1 QUIC + L2 REALITY) global active egress relay semaphore.
    ///
    /// When configured, every active egress relay acquires an RAII
    /// [`tokio::sync::OwnedSemaphorePermit`] prior to opening egress and releases it on drop.
    pub shared_egress_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    /// Overall wall-clock bound on `egress.open` / `open_udp` / `open_icmp` while holding a
    /// shared egress permit (M2).
    pub egress_open_timeout: std::time::Duration,
}

impl Default for RealityServerOptions {
    fn default() -> Self {
        Self {
            sessions: Arc::new(SessionRegistry::new()),
            metrics: None,
            shared_session_semaphore: None,
            shared_egress_semaphore: None,
            egress_open_timeout: SERVER_EGRESS_OPEN_TIMEOUT,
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

    /// Attach an optional cross-transport global session admission semaphore shared with L1/QUIC.
    pub fn with_shared_session_semaphore(mut self, semaphore: Arc<tokio::sync::Semaphore>) -> Self {
        self.shared_session_semaphore = Some(semaphore);
        self
    }

    /// Attach an optional cross-transport global active egress relay semaphore shared with L1/QUIC.
    pub fn with_shared_egress_semaphore(mut self, semaphore: Arc<tokio::sync::Semaphore>) -> Self {
        self.shared_egress_semaphore = Some(semaphore);
        self
    }

    /// Override the overall wall-clock bound on `egress.open` / `open_udp` / `open_icmp` (M2).
    pub fn with_egress_open_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.egress_open_timeout = timeout;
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

/// Polling interval for `UserStore::still_allowed` re-checks when a user is disabled, expired,
/// or crosses their data cap without an explicit `SessionRegistry::revoke_user` call.
const REVOCATION_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Resolves once `revoked_rx` observes `true`. If all senders drop while still `false`, pends
/// forever so `tokio::select!` loops never busy-spin on `watch::error::RecvError`.
async fn wait_for_revoked(revoked_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if revoked_rx.wait_for(|r| *r).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// `FrameRead` wrapper that terminates immediately with `Error::Closed` when the session's
/// revocation watch channel flips to `true`, ensuring direct L2 `Mux` sessions drop their TCP
/// carrier promptly without waiting for a peer frame or keepalive idle timeout (H2).
struct RevocableFrameRead<R> {
    inner: R,
    revoked: tokio::sync::watch::Receiver<bool>,
}

impl<R: FrameRead + Send> FrameRead for RevocableFrameRead<R> {
    async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
        if *self.revoked.borrow_and_update() {
            return Err(leshiy_core::Error::Closed);
        }
        tokio::select! {
            biased;
            res = self.revoked.wait_for(|r| *r) => {
                let _ = res;
                Err(leshiy_core::Error::Closed)
            }
            frame = self.inner.read_frame() => frame,
        }
    }
}

/// `FrameWrite` wrapper paired with [`RevocableFrameRead`] so outbound writes also abort
/// immediately on session revocation instead of blocking on TCP backpressure (H2).
struct RevocableFrameWrite<W> {
    inner: W,
    revoked: tokio::sync::watch::Receiver<bool>,
}

impl<W: FrameWrite + Send> FrameWrite for RevocableFrameWrite<W> {
    async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
        if *self.revoked.borrow_and_update() {
            return Err(leshiy_core::Error::Closed);
        }
        tokio::select! {
            biased;
            res = self.revoked.wait_for(|r| *r) => {
                let _ = res;
                Err(leshiy_core::Error::Closed)
            }
            res = self.inner.write_frame(frame) => res,
        }
    }
}

/// Never-completing `FrameRead` backing the zero-buffer lifecycle sentinel registered in
/// [`SessionRegistry`] for direct L2 (`FrameType::Hello`) sessions.
struct PendingFrameRead;

impl FrameRead for PendingFrameRead {
    async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
        std::future::pending().await
    }
}

/// Never-completing `FrameWrite` paired with [`PendingFrameRead`].
struct PendingFrameWrite;

impl FrameWrite for PendingFrameWrite {
    async fn write_frame(&mut self, _frame: &Frame) -> leshiy_core::Result<()> {
        std::future::pending().await
    }
}

/// Aborts a helper background task on drop so session teardown / cancellation never leaks tasks.
struct AbortTaskGuard(tokio::task::JoinHandle<()>);

impl Drop for AbortTaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Flips a boolean watch channel to `true` on drop so task cancellation/exit immediately notifies
/// all spawned per-stream relays to unwind and release shared egress permits (M2/M3).
struct SendTrueOnDrop(tokio::sync::watch::Sender<bool>);

impl Drop for SendTrueOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// RAII registration of an epoch-0 Continuity session inside [`SessionRegistry`] (M3).
///
/// Mirrors [`DirectSessionGuard`]: guarantees that if the epoch-0 connection future is cancelled
/// or dropped between `sessions.register`, `ResumeAck`, `Mux::start_with_options`, and
/// `serve_mux_streams`, the registry entry is removed synchronously (releasing `max_sessions`,
/// `max_sessions_per_user`, `max_total_buffer_bytes`, and any held `OrphanLease`) and
/// `controller.close()` is triggered so coordinator tasks terminate cleanly.
struct ContinuitySessionGuard {
    sessions: Arc<SessionRegistry>,
    session_id: leshiy_core::continuity::SessionId,
    controller: leshiy_core::continuity::ContinuityController,
    disarmed: bool,
}

impl ContinuitySessionGuard {
    fn new(
        sessions: Arc<SessionRegistry>,
        session_id: leshiy_core::continuity::SessionId,
        controller: leshiy_core::continuity::ContinuityController,
    ) -> Self {
        Self {
            sessions,
            session_id,
            controller,
            disarmed: false,
        }
    }

    async fn finish(mut self) {
        self.disarmed = true;
        self.sessions.remove(&self.session_id);
        self.controller.close().await;
    }
}

impl Drop for ContinuitySessionGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.sessions.remove(&self.session_id);
        let ctrl = self.controller.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                ctrl.close().await;
            });
        }
    }
}

/// RAII registration of a direct L2 (`FrameType::Hello`) session inside [`SessionRegistry`].
///
/// Gives direct L2 sessions two invariants shared with Continuity L2 sessions:
/// 1. Instant notification when [`SessionRegistry::revoke_user`] evicts the user (H2).
/// 2. Bounded global (`max_sessions`) and per-user (`max_sessions_per_user`) admission enforced
///    by the configured [`leshiy_core::ResourceProfile`] (H3), with deterministic synchronous slot
///    release on disconnect, error, or task cancellation.
struct DirectSessionGuard {
    sessions: Arc<SessionRegistry>,
    session_id: leshiy_core::continuity::SessionId,
    controller: leshiy_core::continuity::ContinuityController,
    _reader: leshiy_core::continuity::ContinuityReader,
    _writer: leshiy_core::continuity::ContinuityWriter,
}

impl DirectSessionGuard {
    fn try_register(
        sessions: Arc<SessionRegistry>,
        short_id: [u8; 8],
    ) -> std::result::Result<Self, crate::session_registry::RegisterError> {
        use rand::RngCore;
        let session_id = leshiy_core::continuity::SessionId::generate();
        let mut unexposed_key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *unexposed_key);
        let mut cont_cfg = ContinuityConfig::new(session_id, *unexposed_key, Role::Server);
        cont_cfg.ring_capacity = 0;
        cont_cfg.migrate_timeout = std::time::Duration::ZERO;
        let (reader, writer, controller) =
            ContinuityTransport::new(PendingFrameRead, PendingFrameWrite, cont_cfg).into_parts();
        // Reserve 0 retransmit-ring bytes (direct L2 has no continuity ring) while still counting
        // against `max_sessions` and `max_sessions_per_user`.
        if let Err(err) =
            sessions.try_register_with_budget(session_id, short_id, controller.clone(), 0)
        {
            // Dropping `reader`/`writer` closes the sentinel channels so its tasks exit at once.
            drop((reader, writer));
            return Err(err);
        }
        Ok(Self {
            sessions,
            session_id,
            controller,
            _reader: reader,
            _writer: writer,
        })
    }
}

impl Drop for DirectSessionGuard {
    fn drop(&mut self) {
        self.sessions.remove(&self.session_id);
    }
}

/// Bridge a [`leshiy_core::continuity::ContinuityController`]'s `Closed` state into a session's
/// revocation watch channel so [`SessionRegistry::revoke_user`] terminates live streams and direct
/// L2 mux loops immediately.
fn spawn_controller_revocation_bridge(
    controller: leshiy_core::continuity::ContinuityController,
    revoked_tx: tokio::sync::watch::Sender<bool>,
) -> AbortTaskGuard {
    AbortTaskGuard(tokio::spawn(async move {
        let mut st_rx = controller.state_receiver();
        if *st_rx.borrow_and_update() == ContinuityState::Closed {
            let _ = revoked_tx.send(true);
            return;
        }
        while st_rx.changed().await.is_ok() {
            if *st_rx.borrow() == ContinuityState::Closed {
                let _ = revoked_tx.send(true);
                break;
            }
        }
    }))
}

fn try_acquire_optional_permit(
    semaphore: &Option<Arc<tokio::sync::Semaphore>>,
) -> std::result::Result<Option<tokio::sync::OwnedSemaphorePermit>, ()> {
    match semaphore {
        Some(sem) => sem.clone().try_acquire_owned().map(Some).map_err(|_| ()),
        None => Ok(None),
    }
}

/// Drive the per-session stream accept loop on an established server [`Mux`].
#[allow(clippy::too_many_arguments)]
async fn serve_mux_streams(
    mut mux: Mux,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    download_chunk: usize,
    metrics: Option<Arc<dyn MetricsSink>>,
    shared_egress_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    pre_open_budget: Arc<PreOpenBudget>,
    egress_open_timeout: std::time::Duration,
    revoked_tx: tokio::sync::watch::Sender<bool>,
    mut revoked_rx: tokio::sync::watch::Receiver<bool>,
) -> crate::Result<()> {
    let _revoke_on_drop = SendTrueOnDrop(revoked_tx.clone());
    let mux_closed_rx = mux.closed_receiver();
    let mut revoke_tick = tokio::time::interval(REVOCATION_POLL_INTERVAL);
    revoke_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    revoke_tick.tick().await; // consume immediate first tick

    loop {
        if *revoked_rx.borrow_and_update() || !store.still_allowed(&short_id, now_secs()) {
            let _ = revoked_tx.send(true);
            return Ok(());
        }

        let accepted = tokio::select! {
            biased;
            () = wait_for_revoked(&mut revoked_rx) => return Ok(()),
            _ = revoke_tick.tick() => {
                if !store.still_allowed(&short_id, now_secs()) {
                    let _ = revoked_tx.send(true);
                    return Ok(());
                }
                continue;
            }
            accepted = mux.accept() => accepted,
        };
        let mut stream = match accepted {
            Ok(s) => s,
            Err(e) => {
                if *revoked_rx.borrow_and_update() {
                    return Ok(());
                }
                return Err(crate::RealityError::Malformed(e.to_string()));
            }
        };

        // H2: reject newly opened streams BEFORE spawning or opening any egress socket if the
        // user was revoked/disabled, then tear down the live MUX session promptly.
        if *revoked_rx.borrow_and_update() || !store.still_allowed(&short_id, now_secs()) {
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(50), stream.reset()).await;
            let _ = revoked_tx.send(true);
            return Ok(());
        }

        // H5: enforce optional cross-transport global active egress cap before spawning or
        // opening any egress socket; reject excess streams cleanly without killing the session.
        let Ok(egress_permit) = try_acquire_optional_permit(&shared_egress_semaphore) else {
            tracing::debug!(
                stream_id = stream.id(),
                "rejecting mux stream: shared egress admission limit reached"
            );
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(50), stream.reset()).await;
            continue;
        };

        let sid = short_id;
        let lim = limits.clone();
        let st = store.clone();
        let eg = egress.clone();
        let stream_guard = StreamMetricsGuard::open(metrics.clone());
        let stream_metrics = metrics.clone();
        let stream_revoked_tx = revoked_tx.clone();
        let stream_revoked_rx = revoked_rx.clone();
        let stream_closed_rx = mux_closed_rx.clone();
        let stream_pre_open_budget = pre_open_budget.clone();
        tokio::spawn(async move {
            let _stream_guard = stream_guard;
            let egress_permit = egress_permit;
            let sink: &dyn MetricsSink = stream_metrics.as_deref().unwrap_or(&NOOP_METRICS);
            let (clean, policy_denied) = match stream.kind {
                leshiy_core::mux::StreamKind::Udp => match relay_datagram_with_revocation(
                    &mut stream,
                    sid,
                    lim,
                    st,
                    eg,
                    sink,
                    egress_open_timeout,
                    &stream_pre_open_budget,
                    &stream_revoked_tx,
                    stream_revoked_rx,
                    stream_closed_rx,
                )
                .await
                {
                    Ok(RelayTermination::CleanEof) => (true, false),
                    Ok(RelayTermination::PolicyDenied) => (false, true),
                    Ok(
                        RelayTermination::DrainTimeout
                        | RelayTermination::TransportError
                        | RelayTermination::EgressError,
                    )
                    | Err(_) => (false, false),
                },
                leshiy_core::mux::StreamKind::Tcp => match relay_stream_chunked_with_revocation(
                    &mut stream,
                    sid,
                    lim,
                    st,
                    eg,
                    download_chunk,
                    sink,
                    SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                    SERVER_HALF_CLOSE_TOTAL_LIMIT,
                    egress_open_timeout,
                    &stream_pre_open_budget,
                    &stream_revoked_tx,
                    stream_revoked_rx,
                    stream_closed_rx,
                )
                .await
                {
                    Ok(RelayTermination::CleanEof) => (true, false),
                    Ok(RelayTermination::PolicyDenied) => (false, true),
                    Ok(
                        RelayTermination::DrainTimeout
                        | RelayTermination::TransportError
                        | RelayTermination::EgressError,
                    )
                    | Err(_) => (false, false),
                },
                leshiy_core::mux::StreamKind::Icmp => match relay_icmp_with_revocation(
                    &mut stream,
                    sid,
                    lim,
                    st,
                    eg,
                    sink,
                    egress_open_timeout,
                    &stream_pre_open_budget,
                    &stream_revoked_tx,
                    stream_revoked_rx,
                    stream_closed_rx,
                )
                .await
                {
                    Ok(RelayTermination::CleanEof) => (true, false),
                    Ok(RelayTermination::PolicyDenied) => (false, true),
                    Ok(
                        RelayTermination::DrainTimeout
                        | RelayTermination::TransportError
                        | RelayTermination::EgressError,
                    )
                    | Err(_) => (false, false),
                },
            };
            drop(egress_permit);
            if let Err(err) =
                finish_mux_stream_cleanup(&stream, clean, SERVER_STREAM_CLEANUP_TIMEOUT).await
            {
                tracing::debug!(
                    stream_id = stream.id(),
                    error = %err,
                    "REALITY server stream cleanup completed with error after clean relay"
                );
            }
            if policy_denied {
                let _ = stream_revoked_tx.send(true);
            }
        });
    }
}

async fn finish_mux_stream_cleanup(
    stream: &leshiy_core::mux::Stream,
    clean: bool,
    cleanup_timeout: std::time::Duration,
) -> crate::Result<()> {
    if clean {
        match tokio::time::timeout(cleanup_timeout, stream.close()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                tracing::warn!(
                    stream_id = stream.id(),
                    error = %e,
                    "REALITY server graceful stream close failed; resetting stream"
                );
                match tokio::time::timeout(cleanup_timeout, stream.reset()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(re)) => {
                        tracing::debug!(
                            stream_id = stream.id(),
                            error = %re,
                            "REALITY server fallback reset failed after close error"
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            stream_id = stream.id(),
                            "REALITY server fallback reset timed out after close error"
                        );
                    }
                }
                Err(crate::RealityError::Malformed(e.to_string()))
            }
            Err(_) => {
                tracing::warn!(
                    stream_id = stream.id(),
                    "REALITY server graceful stream close timed out; resetting stream"
                );
                match tokio::time::timeout(cleanup_timeout, stream.reset()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(re)) => {
                        tracing::debug!(
                            stream_id = stream.id(),
                            error = %re,
                            "REALITY server fallback reset failed after close timeout"
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            stream_id = stream.id(),
                            "REALITY server fallback reset timed out after close timeout"
                        );
                    }
                }
                Err(crate::RealityError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "REALITY server stream close timed out",
                )))
            }
        }
    } else {
        match tokio::time::timeout(cleanup_timeout, stream.reset()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::debug!(
                    stream_id = stream.id(),
                    error = %e,
                    "REALITY server cleanup reset failed after abnormal relay exit"
                );
            }
            Err(_) => {
                tracing::warn!(
                    stream_id = stream.id(),
                    "REALITY server cleanup reset timed out after abnormal relay exit"
                );
            }
        }
        Ok(())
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
    serve_connection_with_options(
        client,
        cfg,
        store,
        egress,
        cert,
        replay,
        now_secs,
        RealityServerOptions::default(),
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
    serve_connection_with_options(
        client,
        cfg,
        store,
        egress,
        cert,
        replay,
        now_secs,
        RealityServerOptions::new().with_sessions(sessions),
    )
    .await
}

/// Like [`serve_connection_with_sessions`], additionally invoking zero-allocation [`MetricsSink`]
/// hooks on connection attempts/outcomes, stream open/close, transferred bytes, reconnects, and
/// session resume attempts.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection_with_metrics<S>(
    client: S,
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
    let mut opts = RealityServerOptions::new().with_sessions(sessions);
    if let Some(m) = metrics {
        opts = opts.with_metrics(m);
    }
    serve_connection_with_options(client, cfg, store, egress, cert, replay, now_secs, opts).await
}

/// Like [`serve_connection`], configured via [`RealityServerOptions`] (shared
/// [`SessionRegistry`], optional [`MetricsSink`], and optional cross-transport session/egress
/// admission semaphores).
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection_with_options<S>(
    mut client: S,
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
    let RealityServerOptions {
        sessions,
        metrics,
        shared_session_semaphore,
        shared_egress_semaphore,
        egress_open_timeout,
    } = options;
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
                let Ok(_egress_permit) = try_acquire_optional_permit(&shared_egress_semaphore)
                else {
                    outcome.mark_failure();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut dest).await;
                    return Ok(());
                };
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

                    let Ok(_shared_session_permit) =
                        try_acquire_optional_permit(&shared_session_semaphore)
                    else {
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
                            "shared session admission limit reached".into(),
                        ));
                    };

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
                    // RAII guard mirrors `DirectSessionGuard`: guarantees synchronous registry
                    // removal and controller teardown if this epoch-0 future is cancelled or
                    // dropped at any subsequent `.await` (M3).
                    let continuity_guard = ContinuitySessionGuard::new(
                        sessions.clone(),
                        token.session_id,
                        controller.clone(),
                    );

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
                        continuity_guard.finish().await;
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
                            let (revoked_tx, revoked_rx) = tokio::sync::watch::channel(false);
                            // Watch carrier drops in real time to drive Qeli Active -> Detached
                            // transitions through OrphanLimiter and arm generation-guarded reap.
                            // Wrapped in `AbortTaskGuard` so cancellation never leaks watcher or
                            // reap-timer tasks (M3).
                            let _orphan_watcher = AbortTaskGuard({
                                let sessions = sessions.clone();
                                let controller = controller.clone();
                                let sid = token.session_id;
                                let orphan_ttl = sessions.limits().orphan_ttl;
                                let orphan_revoked_tx = revoked_tx.clone();
                                tokio::spawn(async move {
                                    let mut rx = controller.state_receiver();
                                    let mut _reap_handle: Option<AbortTaskGuard> = None;
                                    if *rx.borrow_and_update() == ContinuityState::Closed {
                                        let _ = orphan_revoked_tx.send(true);
                                        return;
                                    }
                                    loop {
                                        if rx.changed().await.is_err() {
                                            break;
                                        }
                                        let current_state = *rx.borrow();
                                        match current_state {
                                            ContinuityState::WaitingForCarrier { .. } => {
                                                _reap_handle = None;
                                                let buffered = controller.buffered_bytes();
                                                let detach_res = match sessions
                                                    .detach_session(&sid, buffered)
                                                {
                                                    Err(LifecycleError::InvalidTransition {
                                                        from:
                                                            crate::session_registry::SessionState::Detached,
                                                        ..
                                                    }) => sessions
                                                        .ensure_detached_reap_ticket(&sid, buffered),
                                                    other => other,
                                                };
                                                match detach_res {
                                                    Ok(ticket) => {
                                                        let reap_sessions = sessions.clone();
                                                        _reap_handle =
                                                            Some(AbortTaskGuard(tokio::spawn(
                                                                async move {
                                                                    tokio::time::sleep(orphan_ttl)
                                                                        .await;
                                                                    let _ = reap_sessions
                                                                        .try_reap_session(ticket);
                                                                },
                                                            )));
                                                    }
                                                    Err(
                                                        LifecycleError::OrphanTotalLimitExceeded {
                                                            ..
                                                        }
                                                        | LifecycleError::OrphanPerUserLimitExceeded {
                                                            ..
                                                        }
                                                        | LifecycleError::OrphanBufferLimitExceeded {
                                                            ..
                                                        },
                                                    ) => {
                                                        sessions.remove(&sid);
                                                        controller.close().await;
                                                        let _ = orphan_revoked_tx.send(true);
                                                        break;
                                                    }
                                                    Err(_) => {}
                                                }
                                            }
                                            ContinuityState::Connected { .. } => {
                                                _reap_handle = None;
                                            }
                                            ContinuityState::Closed => {
                                                let _ = orphan_revoked_tx.send(true);
                                                break;
                                            }
                                        }
                                    }
                                })
                            });
                            let session_pre_open_budget = PreOpenBudget::with_parent(
                                MAX_SESSION_PRE_OPEN_BYTES,
                                MAX_SESSION_PRE_OPEN_CHUNKS,
                                sessions.pre_open_budget(),
                            );
                            let serve_res = serve_mux_streams(
                                mux,
                                short_id,
                                limits,
                                store,
                                egress,
                                download_chunk,
                                metrics.clone(),
                                shared_egress_semaphore.clone(),
                                session_pre_open_budget,
                                egress_open_timeout,
                                revoked_tx.clone(),
                                revoked_rx,
                            )
                            .await;
                            let _ = revoked_tx.send(true);
                            drop(_orphan_watcher);
                            serve_res
                        }
                        Err(e) => Err(crate::RealityError::Malformed(e.to_string())),
                    };
                    continuity_guard.finish().await;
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

                    // RAII `MigrationGuard` is transferred atomically into the continuity
                    // coordinator's pre-`ResumeAck` commit + post-teardown rollback hooks via
                    // `accept_resumed_carrier_with_hooks`, guaranteeing that dropping or
                    // cancelling this task before reply can never desynchronize `SessionRegistry`
                    // from `ContinuityController` or emit premature `ResumeAck` (M3 / N5 / R4-04).
                    match sessions.begin_migration(
                        &token.session_id,
                        &short_id,
                        u64::from(token.epoch),
                    ) {
                        Ok(migration) => {
                            let controller = migration.controller().clone();
                            let (hooks, revoked_mid_swap) = migration.into_swap_hooks();
                            match controller
                                .accept_resumed_carrier_with_hooks(tr, tw, token, hooks)
                                .await
                            {
                                Ok(()) => {
                                    outcome.mark_success();
                                    sink.on_reconnect();
                                    sink.on_resume_attempt(true);
                                }
                                Err(_) => {
                                    if revoked_mid_swap.load(std::sync::atomic::Ordering::Acquire) {
                                        controller.close().await;
                                    }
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
                if !store.still_allowed(&short_id, now64) {
                    return Err(crate::RealityError::Malformed("user policy denied".into()));
                }
                let _shared_session_permit = try_acquire_optional_permit(&shared_session_semaphore)
                    .map_err(|()| {
                        crate::RealityError::Malformed(
                            "shared session admission limit reached".into(),
                        )
                    })?;
                let direct_guard = DirectSessionGuard::try_register(sessions.clone(), short_id)
                    .map_err(|e| {
                        crate::RealityError::Malformed(format!("direct session rejected: {e}"))
                    })?;
                let (revoked_tx, revoked_rx) = tokio::sync::watch::channel(false);
                let _revoke_bridge = spawn_controller_revocation_bridge(
                    direct_guard.controller.clone(),
                    revoked_tx.clone(),
                );
                let reader = RevocableFrameRead {
                    inner: PrependFrameReader {
                        first: Some(first_frame),
                        inner: tr,
                    },
                    revoked: revoked_rx.clone(),
                };
                let writer = RevocableFrameWrite {
                    inner: tw,
                    revoked: revoked_rx.clone(),
                };
                let mux = Mux::start_with_options(
                    reader,
                    writer,
                    server_hello(),
                    Role::Server,
                    sessions.limits().mux_options(),
                )
                .await
                .map_err(|e| crate::RealityError::Malformed(e.to_string()))?;
                outcome.mark_success();
                let session_pre_open_budget = PreOpenBudget::with_parent(
                    MAX_SESSION_PRE_OPEN_BYTES,
                    MAX_SESSION_PRE_OPEN_CHUNKS,
                    sessions.pre_open_budget(),
                );
                let res = serve_mux_streams(
                    mux,
                    short_id,
                    limits,
                    store,
                    egress,
                    leshiy_core::frame::MAX_FRAME_PAYLOAD,
                    metrics.clone(),
                    shared_egress_semaphore.clone(),
                    session_pre_open_budget,
                    egress_open_timeout,
                    revoked_tx.clone(),
                    revoked_rx,
                )
                .await;
                let _ = revoked_tx.send(true);
                drop(_revoke_bridge);
                drop(direct_guard);
                drop(_shared_session_permit);
                res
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
/// Overall wall-clock bound on `egress.open` / `open_udp` / `open_icmp` while holding a shared
/// egress permit (M2).
pub const SERVER_EGRESS_OPEN_TIMEOUT: std::time::Duration =
    crate::egress::TARGET_DIAL_TOTAL_TIMEOUT;
/// Bounded pre-open client buffer so early client DATA/datagrams sent immediately after `OPEN`
/// are preserved while watching the client stream for reset/close during `egress.open()`.
const MAX_PRE_OPEN_BUFFER_BYTES: usize = 256 * 1024;
/// Explicit cap on buffered pre-open chunks per stream so 1-byte chunks cannot inflate queue
/// overhead (N4).
const MAX_PRE_OPEN_CHUNKS: usize = 64;
/// Cap on consecutive zero-length empty chunks received before egress opens (N4).
const MAX_CONSECUTIVE_EMPTY_PRE_OPEN_CHUNKS: usize = 64;

/// Why a half-close relay step aborted early (R4-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HalfCloseStepAbort {
    DrainTimeout,
    RemoteReset,
}

#[inline]
fn merge_earliest_instant(
    a: Option<tokio::time::Instant>,
    b: Option<tokio::time::Instant>,
) -> Option<tokio::time::Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

/// Await `fut`, aborting immediately if `stream` observes a remote reset/close (R4-01).
async fn await_until_remote_reset<F, T>(
    fut: F,
    stream: &leshiy_core::mux::Stream,
) -> std::result::Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    if stream.is_remote_reset() {
        return Err(());
    }
    tokio::pin!(fut);
    tokio::select! {
        biased;
        () = stream.wait_remote_reset() => Err(()),
        res = &mut fut => {
            if stream.is_remote_reset() {
                Err(())
            } else {
                Ok(res)
            }
        }
    }
}

/// Await `fut`, racing EVERY blocking step against `stream.wait_remote_reset()` AND enforcing
/// both `idle_limit` (from `max(last_progress_at, done_at)` — resetting ONLY on completed
/// transfer progress) and `total_limit` (anchored forever to the earliest `done_at` instant,
/// including wire `FIN` behind a saturated pre-open buffer) once either direction has half-closed
/// (N2 / R4-01).
async fn await_half_close_step<F, T>(
    fut: F,
    stream: &leshiy_core::mux::Stream,
    peer_done: &tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    idle_limit: std::time::Duration,
    total_limit: std::time::Duration,
    last_progress_at: Option<tokio::time::Instant>,
) -> std::result::Result<T, HalfCloseStepAbort>
where
    F: std::future::Future<Output = T>,
{
    if stream.is_remote_reset() {
        return Err(HalfCloseStepAbort::RemoteReset);
    }
    tokio::pin!(fut);
    let mut peer_done = peer_done.clone();
    loop {
        let done = *peer_done.borrow_and_update();
        if let Some(done_at) = done {
            let idle_base = match last_progress_at {
                Some(progress_at) => progress_at.max(done_at),
                None => done_at,
            };
            let deadline = (idle_base + idle_limit).min(done_at + total_limit);
            if tokio::time::Instant::now() >= deadline {
                return Err(HalfCloseStepAbort::DrainTimeout);
            }
            tokio::select! {
                biased;
                () = stream.wait_remote_reset() => return Err(HalfCloseStepAbort::RemoteReset),
                res = &mut fut => {
                    if stream.is_remote_reset() {
                        return Err(HalfCloseStepAbort::RemoteReset);
                    }
                    return Ok(res);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(HalfCloseStepAbort::DrainTimeout);
                }
                changed = peer_done.changed() => {
                    if changed.is_err() {
                        // Watch sender dropped; keep enforcing the active deadline + reset watch.
                        tokio::select! {
                            biased;
                            () = stream.wait_remote_reset() => {
                                return Err(HalfCloseStepAbort::RemoteReset);
                            }
                            res = &mut fut => {
                                if stream.is_remote_reset() {
                                    return Err(HalfCloseStepAbort::RemoteReset);
                                }
                                return Ok(res);
                            }
                            _ = tokio::time::sleep_until(deadline) => {
                                return Err(HalfCloseStepAbort::DrainTimeout);
                            }
                        }
                    }
                }
            }
            continue;
        }
        tokio::select! {
            biased;
            () = stream.wait_remote_reset() => return Err(HalfCloseStepAbort::RemoteReset),
            res = &mut fut => {
                if stream.is_remote_reset() {
                    return Err(HalfCloseStepAbort::RemoteReset);
                }
                return Ok(res);
            }
            changed = peer_done.changed() => {
                if changed.is_err() {
                    return await_until_remote_reset(&mut fut, stream)
                        .await
                        .map_err(|()| HalfCloseStepAbort::RemoteReset);
                }
            }
        }
    }
}

/// RAII-accounted pre-open client payload chunk. Dropping this chunk (immediately upon flush to
/// egress or upon stream cancellation/drop) returns its reserved bytes and chunk slot to the
/// session and server-wide [`PreOpenBudget`] (N4).
struct PreOpenChunk {
    bytes: bytes::Bytes,
    _permit: PreOpenPermit,
}

enum RelayChunk {
    PreOpen(PreOpenChunk),
    Live(bytes::Bytes),
}

impl RelayChunk {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::PreOpen(c) => c.bytes.as_ref(),
            Self::Live(b) => b.as_ref(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

#[derive(Default)]
struct PreOpenClientData {
    chunks: std::collections::VecDeque<PreOpenChunk>,
    buffered_bytes: usize,
    /// Earliest monotonic instant when client half-close `FIN` arrived on the wire (even if
    /// buffered behind a saturated pre-open queue) (N2 / R4-01).
    first_eof_at: Option<tokio::time::Instant>,
    /// True ONLY when `stream.recv_chunk()` actually returned `Ok(None)`, guaranteeing no unread
    /// `DATA` chunks remain queued in MUX `rx.items` ahead of `FIN` (R4-01).
    eof_drained: bool,
}

impl PreOpenClientData {
    fn record_eof_at(&mut self, at: tokio::time::Instant) {
        self.first_eof_at = merge_earliest_instant(self.first_eof_at, Some(at));
    }

    fn pop_front(&mut self) -> Option<PreOpenChunk> {
        let chunk = self.chunks.pop_front()?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.bytes.len());
        Some(chunk)
    }

    #[cfg(test)]
    fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    #[cfg(test)]
    fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }
}

enum OpenEgressOutcome<T> {
    Opened(T, PreOpenClientData),
    EgressErr(crate::RealityError),
    PolicyDenied,
    ClientClosed,
    TimedOut,
}

/// Check authorization BEFORE dialing egress, race the egress open future against an overall
/// dial deadline, instant revocation + periodic `UserStore::still_allowed` ticks, MUX session
/// closure, single-stream remote reset (even after client `FIN` or pre-open buffer cap), and
/// bounded early client data buffering (bytes + chunk count + empty-chunk rejection + RAII
/// session/global pre-open budget), then re-check authorization and client liveness immediately
/// AFTER egress open returns so shared egress slots release promptly on client departure or
/// revocation (M2 / N2 / N4).
#[allow(clippy::too_many_arguments)]
async fn open_egress_with_guards<F, T>(
    make_open: impl FnOnce() -> F,
    stream: &leshiy_core::mux::Stream,
    short_id: &[u8; 8],
    store: &dyn UserStore,
    open_timeout: std::time::Duration,
    pre_open_budget: &Arc<PreOpenBudget>,
    revoked_tx: &tokio::sync::watch::Sender<bool>,
    revoked_rx: &mut tokio::sync::watch::Receiver<bool>,
    mux_closed_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> OpenEgressOutcome<T>
where
    F: std::future::Future<Output = crate::Result<T>>,
{
    open_egress_with_guards_and_caps(
        make_open,
        stream,
        short_id,
        store,
        open_timeout,
        pre_open_budget,
        MAX_PRE_OPEN_BUFFER_BYTES,
        MAX_PRE_OPEN_CHUNKS,
        revoked_tx,
        revoked_rx,
        mux_closed_rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn open_egress_with_guards_and_caps<F, T>(
    make_open: impl FnOnce() -> F,
    stream: &leshiy_core::mux::Stream,
    short_id: &[u8; 8],
    store: &dyn UserStore,
    open_timeout: std::time::Duration,
    pre_open_budget: &Arc<PreOpenBudget>,
    max_stream_bytes: usize,
    max_stream_chunks: usize,
    revoked_tx: &tokio::sync::watch::Sender<bool>,
    revoked_rx: &mut tokio::sync::watch::Receiver<bool>,
    mux_closed_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> OpenEgressOutcome<T>
where
    F: std::future::Future<Output = crate::Result<T>>,
{
    if *revoked_rx.borrow_and_update() || !store.still_allowed(short_id, now_secs()) {
        let _ = revoked_tx.send(true);
        return OpenEgressOutcome::PolicyDenied;
    }
    if *mux_closed_rx.borrow_and_update() || stream.is_remote_reset() {
        return OpenEgressOutcome::ClientClosed;
    }

    let open_fut = make_open();
    tokio::pin!(open_fut);

    let dial_deadline = tokio::time::sleep(open_timeout);
    tokio::pin!(dial_deadline);

    let mut revoke_tick = tokio::time::interval(REVOCATION_POLL_INTERVAL);
    revoke_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    revoke_tick.tick().await;

    let half_close = stream.supports_half_close();
    let preserve_empty_datagrams = stream.kind == leshiy_core::mux::StreamKind::Udp;
    let mut pre_open = PreOpenClientData::default();
    if half_close && let Some(fin_at) = stream.remote_fin_at() {
        pre_open.record_eof_at(fin_at);
    }
    let mut watch_remote_fin = half_close && pre_open.first_eof_at.is_none();
    let mut consecutive_empty_chunks = 0usize;
    // Atomically pre-reserve worst-case single-frame capacity BEFORE calling `stream.recv_chunk()`
    // so concurrent streams can never TOCTOU-race for the last budget slot or spuriously close on
    // valid traffic (R4-03). When budget is temporarily full, leave inbound frames parked in MUX
    // RX backpressure while awaiting capacity notifications alongside dial / FIN / RESET.
    let reserve_bytes = if max_stream_bytes >= leshiy_core::frame::MAX_FRAME_PAYLOAD {
        leshiy_core::frame::MAX_FRAME_PAYLOAD
    } else {
        1
    };
    let mut pending_permit: Option<PreOpenPermit> = None;

    let opened = loop {
        let stream_can_buffer = !pre_open.eof_drained
            && pre_open.chunks.len() < max_stream_chunks
            && pre_open
                .buffered_bytes
                .checked_add(reserve_bytes)
                .is_some_and(|next| next <= max_stream_bytes);
        if !stream_can_buffer {
            pending_permit = None;
        }

        let local_budget_notified = pre_open_budget.notified();
        tokio::pin!(local_budget_notified);
        let parent_budget_notified = pre_open_budget.parent_notified();
        tokio::pin!(parent_budget_notified);

        let wait_for_budget = if stream_can_buffer && pending_permit.is_none() {
            local_budget_notified.as_mut().enable();
            if let Some(p) = parent_budget_notified.as_mut().as_pin_mut() {
                p.enable();
            }
            pending_permit = pre_open_budget.try_reserve_pending(reserve_bytes, 1);
            pending_permit.is_none() && pre_open_budget.can_fit(reserve_bytes, 1)
        } else {
            false
        };
        let watch_client = stream_can_buffer && pending_permit.is_some();

        tokio::select! {
            biased;
            () = wait_for_revoked(revoked_rx) => return OpenEgressOutcome::PolicyDenied,
            () = wait_for_revoked(mux_closed_rx) => return OpenEgressOutcome::ClientClosed,
            // Always watch single-stream remote reset/close — even after client FIN, pre-open
            // buffer/chunk saturation, or while waiting for budget capacity (N2 / R4-03).
            () = stream.wait_remote_reset() => return OpenEgressOutcome::ClientClosed,
            _ = revoke_tick.tick() => {
                if !store.still_allowed(short_id, now_secs()) {
                    let _ = revoked_tx.send(true);
                    return OpenEgressOutcome::PolicyDenied;
                }
            }
            _ = &mut dial_deadline => return OpenEgressOutcome::TimedOut,
            // Observe wire FIN promptly even behind a saturated pre-open buffer or while waiting
            // for budget capacity, without pulling from MUX RX or blocking dial/reset (R4-01).
            fin_at = async {
                if watch_remote_fin {
                    stream.wait_remote_fin().await
                } else {
                    std::future::pending().await
                }
            } => {
                watch_remote_fin = false;
                if let Some(at) = fin_at {
                    pre_open.record_eof_at(at);
                }
            }
            () = async {
                if wait_for_budget {
                    match parent_budget_notified.as_mut().as_pin_mut() {
                        Some(p) => {
                            tokio::select! {
                                () = &mut local_budget_notified => {}
                                () = p => {}
                            }
                        }
                        None => local_budget_notified.await,
                    }
                } else {
                    std::future::pending().await
                }
            } => {}
            recv = async {
                if watch_client {
                    stream.recv_chunk().await
                } else {
                    std::future::pending().await
                }
            } => match recv {
                Ok(Some(chunk)) => {
                    if chunk.is_empty() && !preserve_empty_datagrams {
                        // Ignore zero-length TCP/ICMP chunks without pushing into VecDeque; abort
                        // if an abusive peer floods consecutive empty chunks (N4 / R4-05).
                        consecutive_empty_chunks += 1;
                        if consecutive_empty_chunks > MAX_CONSECUTIVE_EMPTY_PRE_OPEN_CHUNKS {
                            return OpenEgressOutcome::ClientClosed;
                        }
                        continue;
                    }
                    consecutive_empty_chunks = 0;
                    let mut permit = pending_permit
                        .take()
                        .expect("pending pre-open permit reserved before recv_chunk");
                    let Some(next_bytes) = pre_open.buffered_bytes.checked_add(chunk.len()) else {
                        return OpenEgressOutcome::ClientClosed;
                    };
                    if pre_open.chunks.len() >= max_stream_chunks || next_bytes > max_stream_bytes {
                        return OpenEgressOutcome::ClientClosed;
                    }
                    if !permit.commit_bytes(chunk.len()) {
                        return OpenEgressOutcome::ClientClosed;
                    }
                    pre_open.buffered_bytes = next_bytes;
                    pre_open.chunks.push_back(PreOpenChunk {
                        bytes: chunk,
                        _permit: permit,
                    });
                }
                Ok(None) => {
                    pending_permit = None;
                    if half_close {
                        pre_open.eof_drained = true;
                        watch_remote_fin = false;
                        let eof_at = stream
                            .remote_fin_at()
                            .unwrap_or_else(tokio::time::Instant::now);
                        pre_open.record_eof_at(eof_at);
                    } else {
                        return OpenEgressOutcome::ClientClosed;
                    }
                }
                Err(_) => return OpenEgressOutcome::ClientClosed,
            },
            r = &mut open_fut => break r,
        }
    };

    drop(pending_permit);
    if half_close && let Some(fin_at) = stream.remote_fin_at() {
        pre_open.record_eof_at(fin_at);
    }

    if *revoked_rx.borrow_and_update() || !store.still_allowed(short_id, now_secs()) {
        let _ = revoked_tx.send(true);
        drop(opened);
        return OpenEgressOutcome::PolicyDenied;
    }
    if *mux_closed_rx.borrow_and_update() || stream.is_remote_reset() {
        drop(opened);
        return OpenEgressOutcome::ClientClosed;
    }

    match opened {
        Ok(val) => OpenEgressOutcome::Opened(val, pre_open),
        Err(err) => OpenEgressOutcome::EgressErr(err),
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
    let (revoked_tx, revoked_rx) = tokio::sync::watch::channel(false);
    let (_closed_tx, closed_rx) = tokio::sync::watch::channel(false);
    let budget = PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
    relay_stream_chunked_with_revocation(
        stream,
        short_id,
        limits,
        store,
        egress,
        leshiy_core::frame::MAX_FRAME_PAYLOAD,
        &NOOP_METRICS,
        SERVER_HALF_CLOSE_IDLE_TIMEOUT,
        SERVER_HALF_CLOSE_TOTAL_LIMIT,
        SERVER_EGRESS_OPEN_TIMEOUT,
        &budget,
        &revoked_tx,
        revoked_rx,
        closed_rx,
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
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
    let (revoked_tx, revoked_rx) = tokio::sync::watch::channel(false);
    let (_closed_tx, closed_rx) = tokio::sync::watch::channel(false);
    let budget = PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
    relay_stream_chunked_with_revocation(
        stream,
        short_id,
        limits,
        store,
        egress,
        max_download_chunk,
        metrics,
        idle_limit,
        total_limit,
        SERVER_EGRESS_OPEN_TIMEOUT,
        &budget,
        &revoked_tx,
        revoked_rx,
        closed_rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_stream_chunked_with_revocation(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    max_download_chunk: usize,
    metrics: &dyn MetricsSink,
    idle_limit: std::time::Duration,
    total_limit: std::time::Duration,
    egress_open_timeout: std::time::Duration,
    pre_open_budget: &Arc<PreOpenBudget>,
    revoked_tx: &tokio::sync::watch::Sender<bool>,
    mut revoked_rx: tokio::sync::watch::Receiver<bool>,
    mut mux_closed_rx: tokio::sync::watch::Receiver<bool>,
) -> crate::Result<RelayTermination> {
    let download_chunk = max_download_chunk.clamp(1, leshiy_core::frame::MAX_FRAME_PAYLOAD);
    let ((mut ur, mut uw), mut pre_open) = match open_egress_with_guards(
        || egress.open(&stream.target),
        stream,
        &short_id,
        &*store,
        egress_open_timeout,
        pre_open_budget,
        revoked_tx,
        &mut revoked_rx,
        &mut mux_closed_rx,
    )
    .await
    {
        OpenEgressOutcome::Opened(halves, pre_open) => (halves, pre_open),
        OpenEgressOutcome::EgressErr(e) => {
            return Err(crate::RealityError::Malformed(e.to_string()));
        }
        OpenEgressOutcome::PolicyDenied => return Ok(RelayTermination::PolicyDenied),
        OpenEgressOutcome::ClientClosed => return Ok(RelayTermination::TransportError),
        OpenEgressOutcome::TimedOut => return Ok(RelayTermination::EgressError),
    };
    let mut acc_up: u64 = 0;
    let mut acc_down: u64 = 0;
    const FLUSH: u64 = 64 * 1024; // report usage every ~64 KB (ADR-0019: atomic-only)
    // M4 / H2: watch both instant session revocation and periodic UserStore re-checks so
    // revocation / expiry / data-cap cuts a live relay promptly without waiting for 64 KB.
    let mut revoke_tick = tokio::time::interval(REVOCATION_POLL_INTERVAL);
    revoke_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    revoke_tick.tick().await; // consume the immediate first tick
    let stream = &*stream;
    let half_close = stream.supports_half_close();
    let store_rev = store.clone();
    let revoked_tx_rev = revoked_tx.clone();
    let mut relay_revoked_rx = revoked_rx.clone();
    let revoked = async move {
        if *relay_revoked_rx.borrow_and_update() || !store_rev.still_allowed(&short_id, now_secs())
        {
            let _ = revoked_tx_rev.send(true);
            return;
        }
        loop {
            tokio::select! {
                biased;
                () = wait_for_revoked(&mut relay_revoked_rx) => return,
                _ = revoke_tick.tick() => {
                    if !store_rev.still_allowed(&short_id, now_secs()) {
                        let _ = revoked_tx_rev.send(true);
                        return;
                    }
                }
            }
        }
    };

    let outcome: crate::Result<RelayTermination> = if half_close {
        // N2 / R4-01: Seed `peer_done_tx` immediately with the earliest wire `FIN` instant
        // (including wire `FIN` queued behind a saturated pre-open buffer!), AND concurrently
        // observe `stream.wait_remote_fin()` so even a wire `FIN` arriving while `upload` is
        // blocked flushing pre-open chunks immediately starts the 30s idle / 600s total timers.
        let initial_eof_at = merge_earliest_instant(pre_open.first_eof_at, stream.remote_fin_at());
        let (peer_done_tx, peer_done_rx) =
            tokio::sync::watch::channel::<Option<tokio::time::Instant>>(initial_eof_at);
        let record_done_at = |at: tokio::time::Instant| {
            peer_done_tx.send_if_modified(|slot| match *slot {
                Some(prev) if prev <= at => false,
                _ => {
                    *slot = Some(at);
                    true
                }
            });
        };
        let mark_done = || record_done_at(tokio::time::Instant::now());
        let remote_fin_observer = async {
            if let Some(fin_at) = stream.wait_remote_fin().await {
                record_done_at(fin_at);
            }
            std::future::pending::<()>().await
        };

        let upload = async {
            // client → target = UP
            let mut up_last_progress_at: Option<tokio::time::Instant> = None;
            loop {
                let chunk = if let Some(pre) = pre_open.pop_front() {
                    if stream.is_remote_reset() {
                        return Err(RelayTermination::TransportError);
                    }
                    RelayChunk::PreOpen(pre)
                } else if pre_open.eof_drained {
                    if let Some(fin_at) = stream.remote_fin_at() {
                        record_done_at(fin_at);
                    } else {
                        mark_done();
                    }
                    match await_half_close_step(
                        uw.shutdown(),
                        stream,
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                        up_last_progress_at,
                    )
                    .await
                    {
                        Ok(Ok(())) => return Ok(()),
                        Ok(Err(_)) => return Err(RelayTermination::EgressError),
                        Err(HalfCloseStepAbort::DrainTimeout) => {
                            return Err(RelayTermination::DrainTimeout);
                        }
                        Err(HalfCloseStepAbort::RemoteReset) => {
                            return Err(RelayTermination::TransportError);
                        }
                    }
                } else {
                    match await_half_close_step(
                        stream.recv_chunk(),
                        stream,
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                        up_last_progress_at,
                    )
                    .await
                    {
                        Ok(Ok(Some(b))) => RelayChunk::Live(b),
                        Ok(Ok(None)) => {
                            // P0.2 / R4-01: record earliest EOF BEFORE calling `uw.shutdown()` so
                            // both egress shutdown and the reverse download drain are strictly
                            // bounded, and propagate egress shutdown errors instead of swallowing.
                            if let Some(fin_at) = stream.remote_fin_at() {
                                record_done_at(fin_at);
                            } else {
                                mark_done();
                            }
                            match await_half_close_step(
                                uw.shutdown(),
                                stream,
                                &peer_done_rx,
                                idle_limit,
                                total_limit,
                                up_last_progress_at,
                            )
                            .await
                            {
                                Ok(Ok(())) => return Ok(()),
                                Ok(Err(_)) => return Err(RelayTermination::EgressError),
                                Err(HalfCloseStepAbort::DrainTimeout) => {
                                    return Err(RelayTermination::DrainTimeout);
                                }
                                Err(HalfCloseStepAbort::RemoteReset) => {
                                    return Err(RelayTermination::TransportError);
                                }
                            }
                        }
                        Ok(Err(_)) | Err(HalfCloseStepAbort::RemoteReset) => {
                            return Err(RelayTermination::TransportError);
                        }
                        Err(HalfCloseStepAbort::DrainTimeout) => {
                            return Err(RelayTermination::DrainTimeout);
                        }
                    }
                };
                let blen = chunk.len() as u64;
                if let Some(tb) = &limits.up {
                    match await_half_close_step(
                        tb.consume(blen),
                        stream,
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                        up_last_progress_at,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(HalfCloseStepAbort::DrainTimeout) => {
                            return Err(RelayTermination::DrainTimeout);
                        }
                        Err(HalfCloseStepAbort::RemoteReset) => {
                            return Err(RelayTermination::TransportError);
                        }
                    }
                }
                if stream.is_remote_reset() {
                    return Err(RelayTermination::TransportError);
                }
                match await_half_close_step(
                    uw.write_all(chunk.as_slice()),
                    stream,
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                    up_last_progress_at,
                )
                .await
                {
                    Ok(Ok(())) => {
                        up_last_progress_at = Some(tokio::time::Instant::now());
                    }
                    Ok(Err(_)) => return Err(RelayTermination::EgressError),
                    Err(HalfCloseStepAbort::DrainTimeout) => {
                        return Err(RelayTermination::DrainTimeout);
                    }
                    Err(HalfCloseStepAbort::RemoteReset) => {
                        return Err(RelayTermination::TransportError);
                    }
                }
                // Explicitly drop `chunk` right after flush so any pre-open RAII permit releases
                // immediately.
                drop(chunk);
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
            let mut down_last_progress_at: Option<tokio::time::Instant> = None;
            loop {
                let mut b = vec![0u8; download_chunk];
                let n = match await_half_close_step(
                    ur.read(&mut b),
                    stream,
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                    down_last_progress_at,
                )
                .await
                {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(RelayTermination::EgressError),
                    Err(HalfCloseStepAbort::DrainTimeout) => {
                        return Err(RelayTermination::DrainTimeout);
                    }
                    Err(HalfCloseStepAbort::RemoteReset) => {
                        return Err(RelayTermination::TransportError);
                    }
                };
                b.truncate(n);
                if b.is_empty() {
                    // P0.2: record first EOF BEFORE `stream.shutdown_write()` so a blocked
                    // mux writer queue cannot hang indefinitely; emit FIFO FIN after all
                    // queued DATA while keeping upload open if the client is still transmitting.
                    mark_done();
                    match await_half_close_step(
                        stream.shutdown_write(),
                        stream,
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                        down_last_progress_at,
                    )
                    .await
                    {
                        Ok(Ok(())) => return Ok(()),
                        Ok(Err(_)) | Err(HalfCloseStepAbort::RemoteReset) => {
                            return Err(RelayTermination::TransportError);
                        }
                        Err(HalfCloseStepAbort::DrainTimeout) => {
                            return Err(RelayTermination::DrainTimeout);
                        }
                    }
                }
                let blen = b.len() as u64;
                if let Some(tb) = &limits.down {
                    match await_half_close_step(
                        tb.consume(blen),
                        stream,
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                        down_last_progress_at,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(HalfCloseStepAbort::DrainTimeout) => {
                            return Err(RelayTermination::DrainTimeout);
                        }
                        Err(HalfCloseStepAbort::RemoteReset) => {
                            return Err(RelayTermination::TransportError);
                        }
                    }
                }
                match await_half_close_step(
                    stream.send(b.into()),
                    stream,
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                    down_last_progress_at,
                )
                .await
                {
                    Ok(Ok(())) => {
                        down_last_progress_at = Some(tokio::time::Instant::now());
                    }
                    Ok(Err(_)) | Err(HalfCloseStepAbort::RemoteReset) => {
                        return Err(RelayTermination::TransportError);
                    }
                    Err(HalfCloseStepAbort::DrainTimeout) => {
                        return Err(RelayTermination::DrainTimeout);
                    }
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
        tokio::select! {
            biased;
            () = revoked => Ok(RelayTermination::PolicyDenied),
            () = remote_fin_observer => unreachable!("remote_fin_observer pends after notifying"),
            res = async { tokio::try_join!(upload, download) } => match res {
                Ok(((), ())) => Ok(RelayTermination::CleanEof),
                Err(reason) => Ok(reason),
            },
        }
    } else {
        // Legacy peer without CAP_HALF_CLOSE: never emit FIN frames; preserve full-close
        // semantics while still separating clean EOF, policy denial, egress error, and transport
        // loss, and cancelling blocked pre-open flushes immediately on remote reset (R4-01).
        let upload = async {
            loop {
                let next = if let Some(pre) = pre_open.pop_front() {
                    if stream.is_remote_reset() {
                        return RelayTermination::TransportError;
                    }
                    Ok(Some(RelayChunk::PreOpen(pre)))
                } else {
                    stream
                        .recv_chunk()
                        .await
                        .map(|opt| opt.map(RelayChunk::Live))
                };
                match next {
                    Ok(Some(chunk)) => {
                        let is_pre_open = matches!(chunk, RelayChunk::PreOpen(_));
                        let blen = chunk.len() as u64;
                        if let Some(tb) = &limits.up {
                            if is_pre_open {
                                if await_until_remote_reset(tb.consume(blen), stream)
                                    .await
                                    .is_err()
                                {
                                    return RelayTermination::TransportError;
                                }
                            } else {
                                tb.consume(blen).await;
                            }
                        }
                        if is_pre_open {
                            if stream.is_remote_reset() {
                                return RelayTermination::TransportError;
                            }
                            match await_until_remote_reset(uw.write_all(chunk.as_slice()), stream)
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) => return RelayTermination::EgressError,
                                Err(()) => return RelayTermination::TransportError,
                            }
                        } else if uw.write_all(chunk.as_slice()).await.is_err() {
                            return RelayTermination::EgressError;
                        }
                        drop(chunk);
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

/// Reason why a UDP/ICMP datagram relay watchdog fired (H2: distinguish idle expiry from policy
/// revocation so revoked associations abort via `stream.reset()` rather than clean `close()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DatagramExpiry {
    Idle,
    PolicyDenied,
}

/// Relay UDP datagrams between a mux datagram stream and a UDP egress socket.
/// Each `stream.recv()` is one datagram out; each `udp.recv()` is one datagram back.
/// A per-iteration idle timer expires the association (UDP has no teardown signal);
/// the client closing the flow (CLOSE frame) also ends it via a `stream.recv()` error.
#[cfg(test)]
async fn relay_datagram(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    metrics: &dyn MetricsSink,
) -> crate::Result<()> {
    let (revoked_tx, revoked_rx) = tokio::sync::watch::channel(false);
    let (_closed_tx, closed_rx) = tokio::sync::watch::channel(false);
    let budget = PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
    match relay_datagram_with_revocation(
        stream,
        short_id,
        limits,
        store,
        egress,
        metrics,
        SERVER_EGRESS_OPEN_TIMEOUT,
        &budget,
        &revoked_tx,
        revoked_rx,
        closed_rx,
    )
    .await?
    {
        RelayTermination::CleanEof => Ok(()),
        RelayTermination::PolicyDenied => {
            Err(crate::RealityError::Malformed("user policy denied".into()))
        }
        other => Err(crate::RealityError::Malformed(format!(
            "udp relay terminated abnormally: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_datagram_with_revocation(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    metrics: &dyn MetricsSink,
    egress_open_timeout: std::time::Duration,
    pre_open_budget: &Arc<PreOpenBudget>,
    revoked_tx: &tokio::sync::watch::Sender<bool>,
    mut revoked_rx: tokio::sync::watch::Receiver<bool>,
    mut mux_closed_rx: tokio::sync::watch::Receiver<bool>,
) -> crate::Result<RelayTermination> {
    let (udp, mut pre_open) = match open_egress_with_guards(
        || egress.open_udp(&stream.target),
        stream,
        &short_id,
        &*store,
        egress_open_timeout,
        pre_open_budget,
        revoked_tx,
        &mut revoked_rx,
        &mut mux_closed_rx,
    )
    .await
    {
        OpenEgressOutcome::Opened(u, pre_open) => (u, pre_open),
        OpenEgressOutcome::EgressErr(e) => return Err(e),
        OpenEgressOutcome::PolicyDenied => return Ok(RelayTermination::PolicyDenied),
        OpenEgressOutcome::ClientClosed => return Ok(RelayTermination::TransportError),
        OpenEgressOutcome::TimedOut => return Ok(RelayTermination::EgressError),
    };
    let stream = &*stream;
    let activity = std::sync::Mutex::new(tokio::time::Instant::now());
    let upload = async {
        loop {
            let chunk = if let Some(pre) = pre_open.pop_front() {
                if stream.is_remote_reset() {
                    return Ok(RelayTermination::TransportError);
                }
                RelayChunk::PreOpen(pre)
            } else {
                match stream.recv().await {
                    Ok(b) => RelayChunk::Live(b),
                    Err(_) => break,
                }
            };
            *activity.lock().unwrap() = tokio::time::Instant::now();
            if let Some(tb) = &limits.up
                && await_until_remote_reset(tb.consume(chunk.len() as u64), stream)
                    .await
                    .is_err()
            {
                return Ok(RelayTermination::TransportError);
            }
            if stream.is_remote_reset() {
                return Ok(RelayTermination::TransportError);
            }
            match await_until_remote_reset(udp.send(chunk.as_slice()), stream).await {
                Ok(Ok(n)) => {
                    drop(chunk);
                    store.add_usage(&short_id, n as u64, 0);
                    metrics.on_bytes_transferred(n as u64, 0);
                    if !store.still_allowed(&short_id, now_secs()) {
                        let _ = revoked_tx.send(true);
                        return Ok(RelayTermination::PolicyDenied);
                    }
                }
                Ok(Err(_)) => {}
                Err(()) => return Ok(RelayTermination::TransportError),
            }
        }
        Ok(RelayTermination::CleanEof)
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
            if !store.still_allowed(&short_id, now_secs()) {
                let _ = revoked_tx.send(true);
                return Ok(RelayTermination::PolicyDenied);
            }
        }
        Ok(RelayTermination::CleanEof)
    };
    // Cancellation ends this association; never retry a partially sent mux payload.
    tokio::select! {
        biased;
        expiry = datagram_expired_with_revocation(
            &activity,
            std::time::Duration::from_secs(60),
            &*store,
            &short_id,
            &mut revoked_rx,
        ) => match expiry {
            DatagramExpiry::Idle => Ok(RelayTermination::CleanEof),
            DatagramExpiry::PolicyDenied => {
                let _ = revoked_tx.send(true);
                Ok(RelayTermination::PolicyDenied)
            }
        },
        r = upload => r,
        r = download => r,
    }
}

/// Relay ICMP **echo** between a mux `icmp:` association and an unprivileged ping socket
/// (ADR-0030). Mirrors [`relay_datagram_with_revocation`] — same idle expiry, same re-auth tick,
/// same token buckets — with two ICMP-specific jobs.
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
#[allow(clippy::too_many_arguments)]
async fn relay_icmp_with_revocation(
    stream: &mut leshiy_core::mux::Stream,
    short_id: [u8; 8],
    limits: UserLimits,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    metrics: &dyn MetricsSink,
    egress_open_timeout: std::time::Duration,
    pre_open_budget: &Arc<PreOpenBudget>,
    revoked_tx: &tokio::sync::watch::Sender<bool>,
    mut revoked_rx: tokio::sync::watch::Receiver<bool>,
    mut mux_closed_rx: tokio::sync::watch::Receiver<bool>,
) -> crate::Result<RelayTermination> {
    let v6 = stream
        .target
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false);
    let (icmp, mut pre_open) = match open_egress_with_guards(
        || egress.open_icmp(&stream.target),
        stream,
        &short_id,
        &*store,
        egress_open_timeout,
        pre_open_budget,
        revoked_tx,
        &mut revoked_rx,
        &mut mux_closed_rx,
    )
    .await
    {
        OpenEgressOutcome::Opened(sock, pre_open) => (sock, pre_open),
        OpenEgressOutcome::EgressErr(e) => return Err(e),
        OpenEgressOutcome::PolicyDenied => return Ok(RelayTermination::PolicyDenied),
        OpenEgressOutcome::ClientClosed => return Ok(RelayTermination::TransportError),
        OpenEgressOutcome::TimedOut => return Ok(RelayTermination::EgressError),
    };
    let stream = &*stream;
    let activity = std::sync::Mutex::new(tokio::time::Instant::now());
    let last_id = std::sync::Mutex::new(None);
    let upload = async {
        loop {
            let chunk = if let Some(pre) = pre_open.pop_front() {
                if stream.is_remote_reset() {
                    return Ok(RelayTermination::TransportError);
                }
                RelayChunk::PreOpen(pre)
            } else {
                match stream.recv().await {
                    Ok(b) => RelayChunk::Live(b),
                    Err(_) => break,
                }
            };
            let Some(echo) = leshiy_core::icmp::parse_echo_request(chunk.as_slice(), v6) else {
                continue;
            };
            *activity.lock().unwrap() = tokio::time::Instant::now();
            *last_id.lock().unwrap() = Some(echo.id);
            if let Some(tb) = &limits.up
                && await_until_remote_reset(tb.consume(chunk.len() as u64), stream)
                    .await
                    .is_err()
            {
                return Ok(RelayTermination::TransportError);
            }
            if stream.is_remote_reset() {
                return Ok(RelayTermination::TransportError);
            }
            match await_until_remote_reset(icmp.send(chunk.as_slice()), stream).await {
                Ok(Ok(n)) => {
                    drop(chunk);
                    store.add_usage(&short_id, n as u64, 0);
                    metrics.on_bytes_transferred(n as u64, 0);
                    if !store.still_allowed(&short_id, now_secs()) {
                        let _ = revoked_tx.send(true);
                        return Ok(RelayTermination::PolicyDenied);
                    }
                }
                Ok(Err(_)) => {}
                Err(()) => return Ok(RelayTermination::TransportError),
            }
        }
        Ok(RelayTermination::CleanEof)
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
            if !store.still_allowed(&short_id, now_secs()) {
                let _ = revoked_tx.send(true);
                return Ok(RelayTermination::PolicyDenied);
            }
        }
        Ok(RelayTermination::CleanEof)
    };
    tokio::select! {
        biased;
        expiry = datagram_expired_with_revocation(
            &activity,
            std::time::Duration::from_secs(30),
            &*store,
            &short_id,
            &mut revoked_rx,
        ) => match expiry {
            DatagramExpiry::Idle => Ok(RelayTermination::CleanEof),
            DatagramExpiry::PolicyDenied => {
                let _ = revoked_tx.send(true);
                Ok(RelayTermination::PolicyDenied)
            }
        },
        r = upload => r,
        r = download => r,
    }
}

#[cfg(test)]
async fn datagram_expired(
    activity: &std::sync::Mutex<tokio::time::Instant>,
    idle: std::time::Duration,
    store: &dyn UserStore,
    sid: &[u8; 8],
) -> DatagramExpiry {
    let (_tx, mut rx) = tokio::sync::watch::channel(false);
    datagram_expired_with_revocation(activity, idle, store, sid, &mut rx).await
}

async fn datagram_expired_with_revocation(
    activity: &std::sync::Mutex<tokio::time::Instant>,
    idle: std::time::Duration,
    store: &dyn UserStore,
    sid: &[u8; 8],
    revoked_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> DatagramExpiry {
    if *revoked_rx.borrow_and_update() || !store.still_allowed(sid, now_secs()) {
        return DatagramExpiry::PolicyDenied;
    }
    let mut tick = tokio::time::interval(REVOCATION_POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        let deadline = *activity.lock().unwrap() + idle;
        tokio::select! {
            biased;
            () = wait_for_revoked(revoked_rx) => return DatagramExpiry::PolicyDenied,
            _ = tick.tick() => {
                if !store.still_allowed(sid, now_secs()) {
                    return DatagramExpiry::PolicyDenied;
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                if activity.lock().unwrap().elapsed() >= idle {
                    return DatagramExpiry::Idle;
                }
            }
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

/// Accept loop: spawn `serve_connection_with_options` per connection with a shared
/// [`SessionRegistry`] and the current wall-clock seconds.
pub async fn run_reality_server(
    listener: tokio::net::TcpListener,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
) -> crate::Result<()> {
    run_reality_server_with_options(
        listener,
        cfg,
        store,
        egress,
        cert,
        RealityServerOptions::default(),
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
    run_reality_server_with_options(
        listener,
        cfg,
        store,
        egress,
        cert,
        RealityServerOptions::new().with_sessions(sessions),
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
    let mut opts = RealityServerOptions::new().with_sessions(sessions);
    if let Some(m) = metrics {
        opts = opts.with_metrics(m);
    }
    run_reality_server_with_options(listener, cfg, store, egress, cert, opts).await
}

/// Like [`run_reality_server`], configured via [`RealityServerOptions`] (shared
/// [`SessionRegistry`], optional zero-allocation [`MetricsSink`], and optional cross-transport
/// session/egress admission semaphores).
pub async fn run_reality_server_with_options(
    listener: tokio::net::TcpListener,
    cfg: Arc<ServerAuthConfig>,
    store: Arc<dyn UserStore>,
    egress: Arc<dyn Egress>,
    cert: Arc<ServerCert>,
    options: RealityServerOptions,
) -> crate::Result<()> {
    // One replay guard for the whole listener; TTL covers the full acceptance
    // window (±max_time_diff each side) so a replayed authed CH is caught for as
    // long as it would still classify as Authed.
    let replay = Arc::new(crate::replay::ReplayGuard::new(
        cfg.max_time_diff.saturating_mul(2),
    ));
    // Pre-auth admission control (H3): tie total pre-auth connection capacity to the configured
    // `ResourceProfile` (`SessionRegistry::limits().max_sessions`) and cap remote source IPs at
    // `MAX_CONNS_PER_IP` without breaking localhost `nginx` reverse proxies (`127.0.0.1` / `::1`).
    let admission = PreAuthAdmission::for_registry_limits(options.sessions.limits());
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
        let Some(guard) = admission.try_acquire(peer.ip()) else {
            if let Some(ref m) = options.metrics {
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
        let (c, st, eg, ce, rp, opts) = (
            cfg.clone(),
            store.clone(),
            egress.clone(),
            cert.clone(),
            replay.clone(),
            options.clone(),
        );
        tokio::spawn(async move {
            let _guard = guard; // released when the connection finishes
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let _ = serve_connection_with_options(sock, c, st, eg, ce, rp, now, opts).await;
        });
    }
}

/// Idle time before the kernel starts probing an accepted connection.
const KEEPALIVE_IDLE: std::time::Duration = std::time::Duration::from_secs(120);
/// Gap between keepalive probes once probing starts. With the default retry count a dead peer is
/// reaped in a few minutes, which is what returns its FD and its admission slot.
const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Hard ceiling on total concurrent connections the listener will service at once (H3).
///
/// NOTE: this bounds *connections*, not file descriptors, and each connection costs at least two
/// (the client socket plus the dest/egress socket). It is therefore only meaningful if the process
/// FD limit is comfortably above `2 * MAX_TOTAL_CONNS`; under systemd's 1024 default the FD
/// ceiling is hit first and `accept()` fails with EMFILE long before this cap engages. The shipped
/// unit sets `LimitNOFILE=65535` for exactly this reason.
const MAX_TOTAL_CONNS: usize = 4096;
/// Concurrent pre-auth connections allowed from a single non-loopback source IP (H3).
const MAX_CONNS_PER_IP: usize = 64;
/// Minimum pre-auth total connection allowance so small custom test registries still permit
/// concurrent handshake attempts before hitting post-auth [`SessionRegistry`] caps.
const MIN_PRE_AUTH_TOTAL_CONNS: usize = 64;

/// Derive the pre-auth TCP connection ceiling from [`RegistryLimits`] (`ResourceProfile`):
/// `4 * max_sessions`, clamped to `[64, 4096]`.
///
/// - `SmallVps` (`max_sessions = 128`) -> `512` (leaves headroom for rotations & dest probes
///   without letting a 2 GB VPS accept 4096 sockets).
/// - `StandardVps` (`max_sessions = 512`) -> `2048`.
/// - `PerformanceVps` (`max_sessions = 1024`) -> `4096`.
const fn pre_auth_total_conn_cap(limits: RegistryLimits) -> usize {
    let scaled = limits.max_sessions.saturating_mul(4);
    if scaled < MIN_PRE_AUTH_TOTAL_CONNS {
        MIN_PRE_AUTH_TOTAL_CONNS
    } else if scaled > MAX_TOTAL_CONNS {
        MAX_TOTAL_CONNS
    } else {
        scaled
    }
}

/// Profile-aware pre-auth admission controller (H3).
///
/// Enforces a `ResourceProfile`-scaled total TCP connection cap across all peers, applies
/// [`MAX_CONNS_PER_IP`] per remote source IPv4 `/32` or IPv6 `/64`, and exempts loopback peers
/// (`127.0.0.1` / `::1`) from the 64-per-IP bucket so a localhost `nginx` stream reverse proxy
/// multiplexing many users onto loopback is never prematurely blocked — while authenticated
/// direct L2 and continuity sessions remain strictly bounded by `ResourceProfile`'s
/// `max_sessions` and `max_sessions_per_user` inside [`SessionRegistry`].
struct PreAuthAdmission {
    #[cfg(test)]
    max_total: usize,
    total_sem: Arc<tokio::sync::Semaphore>,
    remote_per_ip: crate::connlimit::ConnLimiter,
}

struct PreAuthGuard {
    _total_permit: tokio::sync::OwnedSemaphorePermit,
    _remote_guard: Option<crate::connlimit::ConnGuard>,
}

impl PreAuthAdmission {
    fn for_registry_limits(limits: RegistryLimits) -> Self {
        let max_total = pre_auth_total_conn_cap(limits);
        Self {
            #[cfg(test)]
            max_total,
            total_sem: Arc::new(tokio::sync::Semaphore::new(max_total)),
            remote_per_ip: crate::connlimit::ConnLimiter::new(max_total, MAX_CONNS_PER_IP),
        }
    }

    #[cfg(test)]
    fn max_total(&self) -> usize {
        self.max_total
    }

    fn try_acquire(&self, peer_ip: std::net::IpAddr) -> Option<PreAuthGuard> {
        let ip = crate::netguard::canonical_ip(peer_ip);
        let total_permit = self.total_sem.clone().try_acquire_owned().ok()?;
        let remote_guard = if ip.is_loopback() {
            None
        } else {
            Some(self.remote_per_ip.try_acquire(ip)?)
        };
        Some(PreAuthGuard {
            _total_permit: total_permit,
            _remote_guard: remote_guard,
        })
    }
}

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

    async fn spawn_test_rustls_dest(sni: &str) -> (String, tokio::task::JoinHandle<()>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec![sni.to_string()]).unwrap();
        let cert_der: CertificateDer<'static> = cert.into();
        let key_der: PrivateKeyDer<'static> =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let server_cfg = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acc.accept(sock).await;
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn direct_l2_revoke_blocks_new_stream_and_terminates_live_session_and_blocked_relay() {
        use crate::client::{ClientDialOptions, connect_reality_with_options};
        use crate::user::UserAdmin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BlockingRead;
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for BlockingRead {
            async fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                std::future::pending().await
            }
        }
        struct BlockingWrite;
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for BlockingWrite {
            async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
                std::future::pending().await
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct CountingBlockingEgress {
            opens: Arc<AtomicUsize>,
            opened_notify: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl Egress for CountingBlockingEgress {
            async fn open(
                &self,
                _target: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                self.opens.fetch_add(1, Ordering::SeqCst);
                self.opened_notify.notify_waiters();
                Ok((Box::new(BlockingRead), Box::new(BlockingWrite)))
            }
        }

        let sni = "www.example.com";
        let (dest_addr, dest_task) = spawn_test_rustls_dest(sni).await;
        let server_secret = [0x44u8; 32];
        let server_public = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
        let user_a = [0xA1u8; 8];
        let user_b = [0xB2u8; 8];

        let scfg = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new(server_secret),
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([user_a, user_b]),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let cert = Arc::new(ServerCert::generate());
        let store = Arc::new(InMemoryUserStore::from_short_ids([user_a, user_b]));
        let opens = Arc::new(AtomicUsize::new(0));
        let opened_notify = Arc::new(tokio::sync::Notify::new());
        let egress: Arc<dyn Egress> = Arc::new(CountingBlockingEgress {
            opens: opens.clone(),
            opened_notify: opened_notify.clone(),
        });
        let sessions = Arc::new(SessionRegistry::from_resource_profile(
            leshiy_core::ResourceProfile::SmallVps,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr = listener.local_addr().unwrap().to_string();

        let srv_task = tokio::spawn({
            let sessions = sessions.clone();
            let store = store.clone();
            async move {
                let _ = run_reality_server_with_options(
                    listener,
                    scfg,
                    store,
                    egress,
                    cert,
                    RealityServerOptions::new().with_sessions(sessions),
                )
                .await;
            }
        });

        // --- Subcase A: UserStore disable on a live direct L2 session ---
        let conn_a = connect_reality_with_options(
            &saddr,
            ClientAuthConfig {
                server_public,
                short_id: user_a,
                sni: sni.into(),
            },
            ClientDialOptions::default(),
        )
        .await
        .expect("direct L2 connect for user A");

        let s1 = conn_a.open("blocked-target:443").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while opens.load(Ordering::SeqCst) < 1 {
                opened_notify.notified().await;
            }
        })
        .await
        .expect("first stream must open egress");
        // Push data so server relay enters blocked `uw.write_all()`.
        s1.send(bytes::Bytes::from_static(b"in-flight-data"))
            .await
            .unwrap();

        // Disable user A in UserStore WITHOUT dropping TCP!
        assert!(store.set_enabled(&user_a, false));

        // Immediately try opening a second stream on the live direct L2 session:
        // server MUST NOT invoke `egress.open()` for it!
        let _s2 = conn_a.open("forbidden-after-revoke:443").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            opens.load(Ordering::SeqCst),
            1,
            "revoked user must NEVER open a new egress stream on an existing direct L2 session"
        );

        // Both the blocked active relay AND the live direct L2 MUX session must terminate promptly!
        let s1_res = tokio::time::timeout(Duration::from_secs(2), s1.recv_chunk())
            .await
            .expect("blocked active stream must terminate within bounded time on revocation");
        assert!(
            s1_res.is_err(),
            "revoked stream must abort with error, not clean EOF: {s1_res:?}"
        );
        tokio::time::timeout(Duration::from_secs(2), conn_a.closed())
            .await
            .expect("direct L2 MUX session must terminate promptly without waiting for TCP drop");

        // --- Subcase B: SessionRegistry::revoke_user on a live direct L2 session ---
        let conn_b = connect_reality_with_options(
            &saddr,
            ClientAuthConfig {
                server_public,
                short_id: user_b,
                sni: sni.into(),
            },
            ClientDialOptions::default(),
        )
        .await
        .expect("direct L2 connect for user B");
        let sb1 = conn_b.open("blocked-b:443").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while opens.load(Ordering::SeqCst) < 2 {
                opened_notify.notified().await;
            }
        })
        .await
        .expect("user B stream must open egress");

        let evicted = sessions.revoke_user(user_b);
        assert!(
            evicted >= 1,
            "SessionRegistry::revoke_user must evict live direct L2 sessions (evicted={evicted})"
        );
        let sb1_res = tokio::time::timeout(Duration::from_secs(1), sb1.recv_chunk())
            .await
            .expect("SessionRegistry::revoke_user must abort active direct L2 relay immediately");
        assert!(sb1_res.is_err());
        tokio::time::timeout(Duration::from_secs(1), conn_b.closed())
            .await
            .expect("SessionRegistry::revoke_user must tear down direct L2 MUX immediately");

        srv_task.abort();
        dest_task.abort();
    }

    #[tokio::test]
    async fn revocation_cancels_slow_egress_open_and_rechecks_after_open() {
        use crate::user::UserAdmin;
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
        };
        use std::sync::atomic::{AtomicBool, Ordering};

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

        // Case 1: slow `egress.open()` is cancelled promptly when user is revoked mid-connect.
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        struct HangingOpenEgress {
            entered: Arc<tokio::sync::Notify>,
            cancelled: Arc<AtomicBool>,
        }
        #[async_trait::async_trait]
        impl Egress for HangingOpenEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                let _flag = DropFlag(self.cancelled.clone());
                self.entered.notify_one();
                std::future::pending().await
            }
        }

        {
            let sid = [0xC1u8; 8];
            let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
            let entered = Arc::new(tokio::sync::Notify::new());
            let cancelled = Arc::new(AtomicBool::new(false));
            let egress: Arc<dyn Egress> = Arc::new(HangingOpenEgress {
                entered: entered.clone(),
                cancelled: cancelled.clone(),
            });

            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let _cli = a.open("slow-target:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();

            let st = store.clone();
            let relay = tokio::spawn(async move {
                relay_stream_chunked_with_limits(
                    &mut srv,
                    sid,
                    UserLimits {
                        up: None,
                        down: None,
                    },
                    st,
                    egress,
                    leshiy_core::frame::MAX_FRAME_PAYLOAD,
                    &NOOP_METRICS,
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .await
            });

            tokio::time::timeout(Duration::from_secs(1), entered.notified())
                .await
                .expect("egress.open must be entered");
            assert!(store.set_enabled(&sid, false));

            let term = tokio::time::timeout(Duration::from_secs(2), relay)
                .await
                .expect("revocation must cancel in-flight egress.open() promptly")
                .unwrap()
                .unwrap();
            assert_eq!(term, RelayTermination::PolicyDenied);
            assert!(
                cancelled.load(Ordering::Acquire),
                "in-flight egress.open() future must be dropped on revocation"
            );
        }

        // Case 2: user revoked right as `egress.open()` returns -> re-check prevents any relay I/O.
        struct PanicIfUsedRead;
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for PanicIfUsedRead {
            async fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("must not read from egress after post-open revocation check fails")
            }
        }
        struct PanicIfUsedWrite;
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for PanicIfUsedWrite {
            async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
                panic!("must not write to egress after post-open revocation check fails")
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct RevokeDuringOpenEgress {
            store: Arc<InMemoryUserStore>,
            sid: [u8; 8],
        }
        #[async_trait::async_trait]
        impl Egress for RevokeDuringOpenEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                // Simulate admin revoking the user just as connect completes.
                self.store.set_enabled(&self.sid, false);
                Ok((Box::new(PanicIfUsedRead), Box::new(PanicIfUsedWrite)))
            }
        }

        {
            let sid = [0xC2u8; 8];
            let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
            let egress: Arc<dyn Egress> = Arc::new(RevokeDuringOpenEgress {
                store: store.clone(),
                sid,
            });
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let _cli = a.open("race-target:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();

            let term = relay_stream_chunked_with_limits(
                &mut srv,
                sid,
                UserLimits {
                    up: None,
                    down: None,
                },
                store,
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
            assert_eq!(term, RelayTermination::PolicyDenied);
        }
    }

    #[tokio::test]
    async fn udp_relay_policy_revocation_returns_error_for_abortive_reset() {
        use crate::user::UserAdmin;
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_DATAGRAM, CAP_FLOWCONTROL, Hello},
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
        struct PendingUdp;
        #[async_trait::async_trait]
        impl crate::egress::UdpEgress for PendingUdp {
            async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            async fn recv(&self, _buf: &mut [u8]) -> std::io::Result<usize> {
                std::future::pending().await
            }
        }
        struct PendingUdpEgress;
        #[async_trait::async_trait]
        impl Egress for PendingUdpEgress {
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
                Ok(Box::new(PendingUdp))
            }
        }

        let sid = [0xD1u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_DATAGRAM);
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let _cli = a.open_datagram("198.51.100.53:53").await.unwrap();
        let mut srv = b.accept().await.unwrap();

        let st = store.clone();
        let task = tokio::spawn(async move {
            relay_datagram(
                &mut srv,
                sid,
                UserLimits {
                    up: None,
                    down: None,
                },
                st,
                Arc::new(PendingUdpEgress),
                &NOOP_METRICS,
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(store.set_enabled(&sid, false));

        let res = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("UDP relay must terminate promptly on policy revocation")
            .unwrap();
        assert!(
            res.is_err(),
            "UDP relay policy revocation must return Err (so serve_mux_streams calls stream.reset()), not Ok(())"
        );
    }

    #[tokio::test]
    async fn direct_l2_enforces_resource_profile_caps_and_releases_on_disconnect() {
        use crate::client::{ClientDialOptions, connect_reality_with_options};

        let sni = "www.example.com";
        let (dest_addr, dest_task) = spawn_test_rustls_dest(sni).await;
        let server_secret = [0x61u8; 32];
        let server_public = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
        let user_a = [0x11u8; 8];
        let user_b = [0x22u8; 8];
        let user_c = [0x33u8; 8];

        let scfg = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new(server_secret),
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([user_a, user_b, user_c]),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let cert = Arc::new(ServerCert::generate());
        let store = Arc::new(InMemoryUserStore::from_short_ids([user_a, user_b, user_c]));
        let egress: Arc<dyn Egress> = Arc::new(crate::DirectEgress::allowing_private());
        let sessions = Arc::new(SessionRegistry::with_limits(RegistryLimits {
            max_sessions: 3,
            max_total_buffer_bytes: 3 * crate::session_registry::DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 2,
            max_orphaned_sessions: 2,
            orphan_ttl: Duration::from_secs(30),
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr = listener.local_addr().unwrap().to_string();

        let srv_task = tokio::spawn({
            let sessions = sessions.clone();
            async move {
                let _ = run_reality_server_with_options(
                    listener,
                    scfg,
                    store,
                    egress,
                    cert,
                    RealityServerOptions::new().with_sessions(sessions),
                )
                .await;
            }
        });

        let dial = |sid: [u8; 8]| {
            let saddr = saddr.clone();
            async move {
                connect_reality_with_options(
                    &saddr,
                    ClientAuthConfig {
                        server_public,
                        short_id: sid,
                        sni: sni.into(),
                    },
                    ClientDialOptions::default(),
                )
                .await
            }
        };

        // 1. User A opens 2 direct L2 sessions (hits per-user cap = 2).
        let conn_a1 = dial(user_a).await.expect("user A session 1 admitted");
        let conn_a2 = dial(user_a).await.expect("user A session 2 admitted");
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions.user_session_count(&user_a), 2);

        // 2. User A's 3rd concurrent direct L2 session is rejected by per-user cap.
        assert!(
            dial(user_a).await.is_err(),
            "user A 3rd direct L2 session must be rejected by max_sessions_per_user"
        );
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions.user_session_count(&user_a), 2);

        // 3. User B is unaffected by user A's per-user cap and fills global max_sessions (3).
        let conn_b1 = dial(user_b).await.expect("user B session 1 admitted");
        assert_eq!(sessions.len(), 3);
        assert_eq!(sessions.user_session_count(&user_b), 1);

        // 4. User C is rejected by global ResourceProfile max_sessions (3).
        assert!(
            dial(user_c).await.is_err(),
            "user C direct L2 session must be rejected by global max_sessions"
        );
        assert_eq!(sessions.len(), 3);

        // 5. Dropping conn_a1 releases its slot promptly so user C can now connect.
        drop(conn_a1);
        tokio::time::timeout(Duration::from_secs(2), async {
            while sessions.len() != 2 || sessions.user_session_count(&user_a) != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("disconnecting direct L2 session must release SessionRegistry slot");

        let conn_c1 = dial(user_c)
            .await
            .expect("user C admitted once user A freed a slot");
        assert_eq!(sessions.len(), 3);
        assert_eq!(sessions.user_session_count(&user_c), 1);

        // 6. Dropping all remaining connections releases every slot back to 0.
        drop((conn_a2, conn_b1, conn_c1));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !sessions.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all disconnected direct L2 sessions must release slots");

        srv_task.abort();
        dest_task.abort();
    }

    #[tokio::test]
    async fn loopback_nginx_proxy_connections_not_capped_at_64_per_ip_on_small_vps() {
        use tokio::io::AsyncReadExt;

        let sni = "www.example.com";
        let (dest_addr, dest_task) = spawn_test_rustls_dest(sni).await;
        let scfg = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new([0x71u8; 32]),
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([[1u8; 8]]),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let cert = Arc::new(ServerCert::generate());
        let store = Arc::new(InMemoryUserStore::from_short_ids([[1u8; 8]]));
        let egress: Arc<dyn Egress> = Arc::new(crate::DirectEgress::allowing_private());
        let sessions = Arc::new(SessionRegistry::from_resource_profile(
            leshiy_core::ResourceProfile::SmallVps,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let _ = run_reality_server_with_options(
                listener,
                scfg,
                store,
                egress,
                cert,
                RealityServerOptions::new().with_sessions(sessions),
            )
            .await;
        });

        // Simulate a localhost nginx stream proxy forwarding 70 simultaneous client sockets from
        // 127.0.0.1 (exceeds MAX_CONNS_PER_IP = 64, well within SmallVps max_sessions = 128).
        let mut conns = Vec::with_capacity(70);
        for _ in 0..70 {
            let s = TcpStream::connect(saddr).await.unwrap();
            conns.push(s);
        }
        // Give the accept loop a moment to process all 70 sockets.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Socket #69 (the 70th loopback connection) must NOT have been immediately dropped by
        // the 64-per-IP remote flood limiter.
        let mut probe = [0u8; 1];
        let read_res =
            tokio::time::timeout(Duration::from_millis(100), conns[69].read(&mut probe)).await;
        assert!(
            read_res.is_err(),
            "70th loopback connection behind localhost nginx must stay open awaiting ClientHello, got {read_res:?}"
        );

        drop(conns);
        srv_task.abort();
        dest_task.abort();
    }

    #[test]
    fn pre_auth_admission_scales_with_resource_profile_and_distinguishes_loopback_vs_remote() {
        use leshiy_core::ResourceProfile;

        let small = PreAuthAdmission::for_registry_limits(RegistryLimits::from_resource_profile(
            ResourceProfile::SmallVps,
        ));
        let standard = PreAuthAdmission::for_registry_limits(
            RegistryLimits::from_resource_profile(ResourceProfile::StandardVps),
        );
        let perf = PreAuthAdmission::for_registry_limits(RegistryLimits::from_resource_profile(
            ResourceProfile::PerformanceVps,
        ));
        assert_eq!(small.max_total(), 512);
        assert_eq!(standard.max_total(), 2048);
        assert_eq!(perf.max_total(), 4096);

        // Remote IP is strictly capped at MAX_CONNS_PER_IP (64), while another remote IP succeeds.
        let remote_a: std::net::IpAddr = "203.0.113.10".parse().unwrap();
        let remote_b: std::net::IpAddr = "203.0.113.20".parse().unwrap();
        let mut remote_guards = Vec::new();
        for _ in 0..MAX_CONNS_PER_IP {
            remote_guards.push(
                small
                    .try_acquire(remote_a)
                    .expect("remote IP admitted up to MAX_CONNS_PER_IP"),
            );
        }
        assert!(
            small.try_acquire(remote_a).is_none(),
            "remote IP past MAX_CONNS_PER_IP must be rejected"
        );
        assert!(
            small.try_acquire(remote_b).is_some(),
            "distinct remote IP must remain unaffected"
        );
        drop(remote_guards);

        // Loopback (e.g. localhost nginx proxy) is NOT capped at 64, and IS bounded by max_total.
        let lo_v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let lo_v6: std::net::IpAddr = "::1".parse().unwrap();
        let mut lo_guards = Vec::new();
        for i in 0..small.max_total() {
            let ip = if i % 2 == 0 { lo_v4 } else { lo_v6 };
            lo_guards.push(
                small
                    .try_acquire(ip)
                    .expect("loopback connections admitted up to profile total cap"),
            );
        }
        assert!(
            small.try_acquire(lo_v4).is_none(),
            "loopback must still respect profile max_total ceiling"
        );
        drop(lo_guards);
        assert!(
            small.try_acquire(lo_v4).is_some(),
            "dropping guards must release all admission slots"
        );
    }

    #[tokio::test]
    async fn server_stream_cleanup_surfaces_close_error_when_primary_succeeded() {
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_FLOWCONTROL, Hello},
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

        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL);
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let client_stream = a.open("target:443").await.unwrap();
        let server_stream = b.accept().await.unwrap();

        // Tear down client mux so server_stream.close() returns Err(Error::Closed).
        drop(client_stream);
        drop(a);
        let mut b_closed = b.closed_receiver();
        tokio::time::timeout(Duration::from_secs(1), b_closed.wait_for(|c| *c))
            .await
            .expect("server mux must observe closed transport")
            .unwrap();

        let clean_res =
            finish_mux_stream_cleanup(&server_stream, true, Duration::from_millis(50)).await;
        assert!(
            matches!(clean_res, Err(crate::RealityError::Malformed(_))),
            "clean relay + close() Err must surface cleanup error, got {clean_res:?}"
        );

        // When primary already failed (clean == false), reset() error is logged, not surfaced as a new error.
        let err_res =
            finish_mux_stream_cleanup(&server_stream, false, Duration::from_millis(50)).await;
        assert!(
            err_res.is_ok(),
            "secondary reset() error after abnormal relay must not mask primary failure, got {err_res:?}"
        );
    }

    #[tokio::test]
    async fn shared_session_and_egress_semaphores_enforce_caps_and_release_on_drop() {
        use crate::client::{ClientDialOptions, connect_reality_with_options};
        use crate::micro_pool::{MicroPoolConfig, connect_reality_micro_pool};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BlockingRead;
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for BlockingRead {
            async fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                std::future::pending().await
            }
        }
        struct BlockingWrite;
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for BlockingWrite {
            async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct CountingEgress {
            opens: Arc<AtomicUsize>,
            opened_notify: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl Egress for CountingEgress {
            async fn open(
                &self,
                _target: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                self.opens.fetch_add(1, Ordering::SeqCst);
                self.opened_notify.notify_waiters();
                Ok((Box::new(BlockingRead), Box::new(BlockingWrite)))
            }
        }

        let sni = "www.example.com";
        let (dest_addr, dest_task) = spawn_test_rustls_dest(sni).await;
        let server_secret = [0x82u8; 32];
        let server_public = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
        let user_id = [0x42u8; 8];

        let scfg = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new(server_secret),
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([user_id]),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let cert = Arc::new(ServerCert::generate());
        let store = Arc::new(InMemoryUserStore::from_short_ids([user_id]));
        let opens = Arc::new(AtomicUsize::new(0));
        let opened_notify = Arc::new(tokio::sync::Notify::new());
        let egress: Arc<dyn Egress> = Arc::new(CountingEgress {
            opens: opens.clone(),
            opened_notify: opened_notify.clone(),
        });

        // Generous SessionRegistry limits so ONLY the shared semaphores enforce caps.
        let sessions = Arc::new(SessionRegistry::with_limits(RegistryLimits {
            max_sessions: 10,
            max_total_buffer_bytes: 10 * crate::session_registry::DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 10,
            max_orphaned_sessions: 10,
            orphan_ttl: Duration::from_millis(120),
        }));
        let shared_sessions = Arc::new(tokio::sync::Semaphore::new(2));
        let shared_egress = Arc::new(tokio::sync::Semaphore::new(2));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr = listener.local_addr().unwrap().to_string();

        let srv_task = tokio::spawn({
            let sessions = sessions.clone();
            let shared_sessions = shared_sessions.clone();
            let shared_egress = shared_egress.clone();
            async move {
                let _ = run_reality_server_with_options(
                    listener,
                    scfg,
                    store,
                    egress,
                    cert,
                    RealityServerOptions::new()
                        .with_sessions(sessions)
                        .with_shared_session_semaphore(shared_sessions)
                        .with_shared_egress_semaphore(shared_egress),
                )
                .await;
            }
        });

        let client_cfg = || ClientAuthConfig {
            server_public,
            short_id: user_id,
            sni: sni.into(),
        };

        // --- 1. Shared session semaphore enforcement (Direct L2 + Continuity L2) ---
        // Simulate an active L1 QUIC session holding 1 of the 2 shared session permits.
        let l1_session_permit = shared_sessions.clone().try_acquire_owned().unwrap();
        assert_eq!(shared_sessions.available_permits(), 1);

        // First direct L2 session consumes the remaining permit.
        let conn_direct =
            connect_reality_with_options(&saddr, client_cfg(), ClientDialOptions::default())
                .await
                .expect("direct L2 session must be admitted while 1 shared permit remains");
        assert_eq!(
            shared_sessions.available_permits(),
            0,
            "admitted direct L2 session must hold a shared session permit"
        );

        // Excess direct L2 and continuity L2 sessions must be rejected cleanly when exhausted.
        assert!(
            connect_reality_with_options(&saddr, client_cfg(), ClientDialOptions::default())
                .await
                .is_err(),
            "direct L2 session must be rejected when shared session semaphore is exhausted"
        );
        assert!(
            connect_reality_micro_pool(
                &saddr,
                client_cfg(),
                ClientDialOptions::default(),
                MicroPoolConfig::default(),
            )
            .await
            .is_err(),
            "continuity L2 session must be rejected when shared session semaphore is exhausted"
        );

        // Releasing the simulated L1 permit allows a continuity L2 session (epoch == 0) to connect.
        drop(l1_session_permit);
        assert_eq!(shared_sessions.available_permits(), 1);
        let conn_continuity = connect_reality_micro_pool(
            &saddr,
            client_cfg(),
            ClientDialOptions::default(),
            MicroPoolConfig::default(),
        )
        .await
        .expect("continuity L2 session must be admitted once shared permit is available");
        assert_eq!(
            shared_sessions.available_permits(),
            0,
            "admitted continuity L2 session must hold a shared session permit"
        );

        // --- 2. Shared egress semaphore enforcement & release ---
        // Simulate an active L1 egress relay holding 1 of the 2 shared egress permits.
        let l1_egress_permit = shared_egress.clone().try_acquire_owned().unwrap();
        assert_eq!(shared_egress.available_permits(), 1);

        // Stream #1 on direct L2 acquires the remaining egress permit.
        let s1 = conn_direct.open("egress-1.example:443").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while opens.load(Ordering::SeqCst) < 1 {
                opened_notify.notified().await;
            }
        })
        .await
        .expect("first egress relay must open");
        assert_eq!(
            shared_egress.available_permits(),
            0,
            "active egress relay must hold a shared egress permit"
        );

        // Stream #2 must be rejected cleanly via stream reset WITHOUT opening egress or killing
        // the live L2 session.
        let s2 = conn_direct.open("egress-2.example:443").await.unwrap();
        let s2_res = tokio::time::timeout(Duration::from_secs(2), s2.recv_chunk())
            .await
            .expect("rejected stream must terminate promptly");
        assert!(
            s2_res.is_err(),
            "stream rejected by exhausted shared egress semaphore must reset cleanly, got {s2_res:?}"
        );
        assert_eq!(
            opens.load(Ordering::SeqCst),
            1,
            "rejected stream must NEVER invoke egress.open()"
        );

        // Releasing the simulated L1 egress permit allows stream #3 on the same session to open.
        drop(l1_egress_permit);
        assert_eq!(shared_egress.available_permits(), 1);
        let s3 = conn_direct.open("egress-3.example:443").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while opens.load(Ordering::SeqCst) < 2 {
                opened_notify.notified().await;
            }
        })
        .await
        .expect("third stream must open once L1 egress permit is released");
        assert_eq!(shared_egress.available_permits(), 0);

        // Resetting/dropping active streams must release both egress permits back to 2.
        let _ = s1.reset().await;
        let _ = s3.reset().await;
        drop((s1, s2, s3));
        tokio::time::timeout(Duration::from_secs(2), async {
            while shared_egress.available_permits() != 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropping active relays must release all shared egress permits");

        // --- 3. Dropping direct & continuity L2 sessions releases all shared session permits ---
        drop(conn_direct);
        tokio::time::timeout(Duration::from_secs(2), async {
            while shared_sessions.available_permits() != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropping direct L2 session must release its shared session permit");

        drop(conn_continuity);
        tokio::time::timeout(Duration::from_secs(2), async {
            while shared_sessions.available_permits() != 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reaped continuity L2 session must release its shared session permit");

        srv_task.abort();
        dest_task.abort();
    }

    #[tokio::test]
    async fn l2_hung_tcp_and_udp_open_releases_permits_on_client_cancel_disconnect_revocation_and_timeout()
     {
        use crate::client::{ClientDialOptions, connect_reality_with_options};
        use crate::user::UserAdmin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct HungOrOkEgress {
            entered: Arc<tokio::sync::Notify>,
            entered_count: Arc<AtomicUsize>,
            dropped_count: Arc<AtomicUsize>,
        }
        struct EchoRead(tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>);
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for EchoRead {
            async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.recv().await {
                    Some(v) => {
                        let n = v.len().min(buf.len());
                        buf[..n].copy_from_slice(&v[..n]);
                        Ok(n)
                    }
                    None => Ok(0),
                }
            }
        }
        struct EchoWrite(Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>);
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for EchoWrite {
            async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                if let Some(ref tx) = self.0 {
                    let _ = tx.send(buf.to_vec());
                }
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                self.0 = None;
                Ok(())
            }
        }
        #[async_trait::async_trait]
        impl Egress for HungOrOkEgress {
            async fn open(
                &self,
                target: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                if target.starts_with("hung-tcp") {
                    let _g = DropCounter(self.dropped_count.clone());
                    self.entered_count.fetch_add(1, Ordering::SeqCst);
                    self.entered.notify_waiters();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                Ok((Box::new(EchoRead(rx)), Box::new(EchoWrite(Some(tx)))))
            }

            async fn open_udp(
                &self,
                target: &str,
            ) -> crate::Result<Box<dyn crate::egress::UdpEgress>> {
                if target.starts_with("hung-udp") {
                    let _g = DropCounter(self.dropped_count.clone());
                    self.entered_count.fetch_add(1, Ordering::SeqCst);
                    self.entered.notify_waiters();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                Err(crate::RealityError::Malformed("unused".into()))
            }
        }

        let sni = "www.example.com";
        let (dest_addr, dest_task) = spawn_test_rustls_dest(sni).await;
        let server_secret = [0x83u8; 32];
        let server_public = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
        let user_id = [0x43u8; 8];

        let scfg = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new(server_secret),
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([user_id]),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let cert = Arc::new(ServerCert::generate());
        let store = Arc::new(InMemoryUserStore::from_short_ids([user_id]));
        let entered = Arc::new(tokio::sync::Notify::new());
        let entered_count = Arc::new(AtomicUsize::new(0));
        let dropped_count = Arc::new(AtomicUsize::new(0));
        let egress: Arc<dyn Egress> = Arc::new(HungOrOkEgress {
            entered: entered.clone(),
            entered_count: entered_count.clone(),
            dropped_count: dropped_count.clone(),
        });

        let sessions = Arc::new(SessionRegistry::with_limits(RegistryLimits {
            max_sessions: 10,
            max_total_buffer_bytes: 10 * crate::session_registry::DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 10,
            max_orphaned_sessions: 10,
            orphan_ttl: Duration::from_millis(150),
        }));
        let shared_sessions = Arc::new(tokio::sync::Semaphore::new(2));
        let shared_egress = Arc::new(tokio::sync::Semaphore::new(2));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr = listener.local_addr().unwrap().to_string();
        let srv_task = tokio::spawn({
            let scfg = scfg.clone();
            let store = store.clone();
            let egress = egress.clone();
            let cert = cert.clone();
            let sessions = sessions.clone();
            let shared_sessions = shared_sessions.clone();
            let shared_egress = shared_egress.clone();
            async move {
                let _ = run_reality_server_with_options(
                    listener,
                    scfg,
                    store,
                    egress,
                    cert,
                    RealityServerOptions::new()
                        .with_sessions(sessions)
                        .with_shared_session_semaphore(shared_sessions)
                        .with_shared_egress_semaphore(shared_egress)
                        .with_egress_open_timeout(Duration::from_secs(30)),
                )
                .await;
            }
        });

        let wait_entered = |target_n: usize| {
            let entered = entered.clone();
            let entered_count = entered_count.clone();
            async move {
                tokio::time::timeout(Duration::from_secs(2), async {
                    while entered_count.load(Ordering::SeqCst) < target_n {
                        let notified = entered.notified();
                        if entered_count.load(Ordering::SeqCst) >= target_n {
                            break;
                        }
                        notified.await;
                    }
                })
                .await
                .expect("egress open must be entered");
            }
        };
        let wait_permits = |sem: &Arc<tokio::sync::Semaphore>, expected: usize, msg: &str| {
            let sem = sem.clone();
            let msg = msg.to_string();
            async move {
                tokio::time::timeout(Duration::from_secs(3), async {
                    while sem.available_permits() != expected {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{msg}: expected {expected}, got {}",
                        sem.available_permits()
                    )
                });
            }
        };

        let client_cfg = || ClientAuthConfig {
            server_public,
            short_id: user_id,
            sni: sni.into(),
        };

        // Case 1: Client resets/drops hung TCP and UDP streams while MUX stays alive.
        let conn = connect_reality_with_options(&saddr, client_cfg(), ClientDialOptions::default())
            .await
            .expect("connect direct L2");
        assert_eq!(shared_sessions.available_permits(), 1);
        let tcp_s = conn.open("hung-tcp-1:443").await.unwrap();
        let udp_s = conn.open_datagram("hung-udp-1:53").await.unwrap();
        wait_entered(2).await;
        assert_eq!(shared_egress.available_permits(), 0);

        tcp_s.reset().await.unwrap();
        udp_s.reset().await.unwrap();
        drop((tcp_s, udp_s));
        wait_permits(
            &shared_egress,
            2,
            "client stream reset must cancel hung TCP + UDP opens and release egress permits",
        )
        .await;
        assert_eq!(dropped_count.load(Ordering::SeqCst), 2);

        // Sibling stream on the exact same live L2 connection still echoes cleanly (even with
        // early client data + half-close FIN sent immediately before open returns).
        let ok_s = conn.open("ok-echo:443").await.unwrap();
        ok_s.send(bytes::Bytes::from_static(b"l2-still-alive"))
            .await
            .unwrap();
        ok_s.shutdown_write().await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(2), ok_s.recv_chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(echoed.as_ref(), b"l2-still-alive");
        assert!(ok_s.recv_chunk().await.unwrap().is_none());
        drop(ok_s);
        wait_permits(&shared_egress, 2, "echo stream finished").await;

        // Case 2: Client disconnects whole L2 connection mid-hung TCP + UDP opens.
        let _tcp_s2 = conn.open("hung-tcp-2:443").await.unwrap();
        let _udp_s2 = conn.open_datagram("hung-udp-2:53").await.unwrap();
        wait_entered(4).await;
        assert_eq!(shared_egress.available_permits(), 0);
        drop((_tcp_s2, _udp_s2, conn));
        wait_permits(
            &shared_egress,
            2,
            "client disconnect must cancel hung TCP + UDP opens and release egress permits",
        )
        .await;
        wait_permits(
            &shared_sessions,
            2,
            "client disconnect must release shared session permit",
        )
        .await;

        // Case 3: User revocation mid-hung TCP + UDP opens releases both session and egress permits.
        let conn2 =
            connect_reality_with_options(&saddr, client_cfg(), ClientDialOptions::default())
                .await
                .expect("connect second L2");
        let _tcp_s3 = conn2.open("hung-tcp-3:443").await.unwrap();
        let _udp_s3 = conn2.open_datagram("hung-udp-3:53").await.unwrap();
        wait_entered(6).await;
        assert_eq!(shared_egress.available_permits(), 0);
        assert!(store.set_enabled(&user_id, false));
        wait_permits(
            &shared_egress,
            2,
            "user revocation must cancel hung TCP + UDP opens and release egress permits",
        )
        .await;
        wait_permits(
            &shared_sessions,
            2,
            "user revocation must terminate session and release shared session permit",
        )
        .await;
        drop((_tcp_s3, _udp_s3, conn2));
        assert!(store.set_enabled(&user_id, true));
        srv_task.abort();

        // Case 4: Overall `egress_open_timeout` bounds hung TCP + UDP opens and releases permits.
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr2 = listener2.local_addr().unwrap().to_string();
        let srv_task2 = tokio::spawn({
            let sessions = sessions.clone();
            let shared_sessions = shared_sessions.clone();
            let shared_egress = shared_egress.clone();
            async move {
                let _ = run_reality_server_with_options(
                    listener2,
                    scfg,
                    store,
                    egress,
                    cert,
                    RealityServerOptions::new()
                        .with_sessions(sessions)
                        .with_shared_session_semaphore(shared_sessions)
                        .with_shared_egress_semaphore(shared_egress)
                        .with_egress_open_timeout(Duration::from_millis(120)),
                )
                .await;
            }
        });
        let conn3 =
            connect_reality_with_options(&saddr2, client_cfg(), ClientDialOptions::default())
                .await
                .expect("connect third L2");
        let tcp_to = conn3.open("hung-tcp-deadline:443").await.unwrap();
        let udp_to = conn3.open_datagram("hung-udp-deadline:53").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), tcp_to.recv_chunk())
                .await
                .expect("timed-out TCP open must reset stream")
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), udp_to.recv_chunk())
                .await
                .expect("timed-out UDP open must reset stream")
                .is_err()
        );
        wait_permits(
            &shared_egress,
            2,
            "egress_open_timeout must release both TCP and UDP egress permits",
        )
        .await;
        drop((tcp_to, udp_to, conn3));
        wait_permits(&shared_sessions, 2, "final session permits released").await;
        srv_task2.abort();
        dest_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn l2_token_bucket_consume_respects_half_close_idle_and_total_deadlines_both_directions()
    {
        use crate::ratelimit::TokenBucket;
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

        struct ScriptedRead {
            chunks: std::collections::VecDeque<Vec<u8>>,
            eof_at_end: bool,
        }
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for ScriptedRead {
            async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if let Some(chunk) = self.chunks.pop_front() {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    Ok(n)
                } else if self.eof_at_end {
                    Ok(0)
                } else {
                    std::future::pending().await
                }
            }
        }

        struct SinkWrite;
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for SinkWrite {
            async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct ScriptedEgress {
            chunks: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
            eof_at_end: bool,
        }
        #[async_trait::async_trait]
        impl Egress for ScriptedEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                let chunks = std::mem::take(&mut *self.chunks.lock().unwrap());
                Ok((
                    Box::new(ScriptedRead {
                        chunks,
                        eof_at_end: self.eof_at_end,
                    }),
                    Box::new(SinkWrite),
                ))
            }
        }

        let sid = [0xD1u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);

        // --- 1A. Download direction (1 B/s): hits 30s idle deadline inside TokenBucket::consume ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("down-idle:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            // Client half-closes immediately (FIN -> server marks peer_done).
            cli.shutdown_write().await.unwrap();

            // Egress yields 1024 bytes; at 1 B/s `TokenBucket::consume(1024)` would wait 1023s,
            // but MUST abort at the 30s half-close idle deadline!
            let egress: Arc<dyn Egress> = Arc::new(ScriptedEgress {
                chunks: std::sync::Mutex::new(std::collections::VecDeque::from([vec![0xAB; 1024]])),
                eof_at_end: false,
            });
            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_limits(
                &mut srv,
                sid,
                UserLimits {
                    up: None,
                    down: Some(Arc::new(TokenBucket::new(1))),
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
            )
            .await
            .unwrap();
            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "download 1 B/s TokenBucket::consume must hit 30s idle deadline, not 1023s"
            );
            drop((cli, srv, a, b));
        }

        // --- 1B. Download direction (1 B/s): trickle chunks within 30s idle hit 600s total cap ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("down-total:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            cli.shutdown_write().await.unwrap();

            // Drain client recv in background so flow control never blocks.
            let cli_drain =
                tokio::spawn(async move { while let Ok(Some(_)) = cli.recv_chunk().await {} });

            // 40 chunks of 20 bytes each at 1 B/s = 20s/chunk (< 30s idle), 800s total (> 600s total).
            let chunks = std::collections::VecDeque::from(vec![vec![0xCD; 20]; 40]);
            let egress: Arc<dyn Egress> = Arc::new(ScriptedEgress {
                chunks: std::sync::Mutex::new(chunks),
                eof_at_end: false,
            });
            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_limits(
                &mut srv,
                sid,
                UserLimits {
                    up: None,
                    down: Some(Arc::new(TokenBucket::new(1))),
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
            )
            .await
            .unwrap();
            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                "trickling 1 B/s download must hit 600s total post-FIN cap inside TokenBucket::consume"
            );
            cli_drain.abort();
            drop((srv, a, b));
        }

        // --- 2A. Upload direction (1 B/s): hits 30s idle deadline inside TokenBucket::consume ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("up-idle:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            // Client sends 1024 bytes; egress immediately sends EOF -> server marks peer_done.
            cli.send(bytes::Bytes::from(vec![0xEF; 1024]))
                .await
                .unwrap();

            let egress: Arc<dyn Egress> = Arc::new(ScriptedEgress {
                chunks: std::sync::Mutex::new(std::collections::VecDeque::new()),
                eof_at_end: true,
            });
            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_limits(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
            )
            .await
            .unwrap();
            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "upload 1 B/s TokenBucket::consume must hit 30s idle deadline, not 1023s"
            );
            drop((cli, srv, a, b));
        }

        // --- 2B. Upload direction (1 B/s): trickle chunks within 30s idle hit 600s total cap ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("up-total:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            // Send 40 chunks of 20 bytes each (20s/chunk < 30s idle, 800s total > 600s total),
            // keeping `cli` alive after observing server FIN so we do not send an abortive reset.
            let cli_feed = tokio::spawn(async move {
                for _ in 0..40 {
                    if cli.send(bytes::Bytes::from(vec![0x11; 20])).await.is_err() {
                        break;
                    }
                }
                let _ = cli.recv_chunk().await;
                std::future::pending::<()>().await;
                drop(cli);
            });

            let egress: Arc<dyn Egress> = Arc::new(ScriptedEgress {
                chunks: std::sync::Mutex::new(std::collections::VecDeque::new()),
                eof_at_end: true,
            });
            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_limits(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store,
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
            )
            .await
            .unwrap();
            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                "trickling 1 B/s upload must hit 600s total post-FIN cap inside TokenBucket::consume"
            );
            cli_feed.abort();
            drop((srv, a, b));
        }
    }

    #[tokio::test]
    async fn continuity_epoch0_cancellation_and_migration_guard_drop_clean_up_registry_and_permits()
    {
        use crate::client::ClientDialOptions;
        use crate::micro_pool::{connect_reality_resumable, dial_reality_carrier};
        use crate::session_registry::SessionState;

        let sni = "www.example.com";
        let (dest_addr, dest_task) = spawn_test_rustls_dest(sni).await;
        let server_secret = [0x84u8; 32];
        let server_public = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
        let user_id = [0x44u8; 8];
        let scfg = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new(server_secret),
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([user_id]),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let cert = Arc::new(ServerCert::generate());
        let store = Arc::new(InMemoryUserStore::from_short_ids([user_id]));
        let egress: Arc<dyn Egress> = Arc::new(crate::DirectEgress::allowing_private());
        let replay = Arc::new(crate::replay::ReplayGuard::new(Duration::from_secs(240)));
        let sessions = Arc::new(SessionRegistry::with_limits(RegistryLimits {
            max_sessions: 10,
            max_total_buffer_bytes: 10 * crate::session_registry::DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 10,
            max_orphaned_sessions: 10,
            orphan_ttl: Duration::from_millis(150),
        }));
        let shared_sessions = Arc::new(tokio::sync::Semaphore::new(1));

        let client_cfg = || ClientAuthConfig {
            server_public,
            short_id: user_id,
            sni: sni.into(),
        };

        // --- Part 1: Aborting an epoch-0 `serve_connection_with_options` future cleans up
        //     SessionRegistry synchronously (matching DirectSessionGuard) and frees the permit ---
        let listener1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr1 = listener1.local_addr().unwrap().to_string();
        let now = now_secs() as u32;
        let epoch0_srv = tokio::spawn({
            let scfg = scfg.clone();
            let store = store.clone();
            let egress = egress.clone();
            let cert = cert.clone();
            let replay = replay.clone();
            let sessions = sessions.clone();
            let shared_sessions = shared_sessions.clone();
            async move {
                let (sock, _) = listener1.accept().await.unwrap();
                let _ = serve_connection_with_options(
                    sock,
                    scfg,
                    store,
                    egress,
                    cert,
                    replay,
                    now,
                    RealityServerOptions::new()
                        .with_sessions(sessions)
                        .with_shared_session_semaphore(shared_sessions),
                )
                .await;
            }
        });

        let (conn0, ctrl0) =
            connect_reality_resumable(&saddr1, client_cfg(), ClientDialOptions::default())
                .await
                .expect("epoch-0 continuity connect");
        let sid0 = ctrl0.session_id();
        assert_eq!(sessions.len(), 1);
        assert_eq!(shared_sessions.available_permits(), 0);
        let server_ctrl0 = sessions
            .get_for_user(&sid0, &user_id)
            .expect("registered in SessionRegistry");
        let mut srv_st0 = server_ctrl0.state_receiver();

        // Force-cancel the server epoch-0 handler task while session is live!
        epoch0_srv.abort();
        let _ = epoch0_srv.await;

        assert_eq!(
            sessions.len(),
            0,
            "ContinuitySessionGuard Drop must synchronously remove cancelled epoch-0 session"
        );
        assert_eq!(sessions.total_buffer_bytes(), 0);
        assert_eq!(
            shared_sessions.available_permits(),
            1,
            "shared session permit must return immediately on epoch-0 cancellation"
        );
        tokio::time::timeout(
            Duration::from_secs(2),
            srv_st0.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .expect("cancelled epoch-0 ContinuityController must close promptly")
        .unwrap();
        ctrl0.close().await;
        drop(conn0);

        // --- Part 2: Full-pool migration (successful, cancelled via MigrationGuard drop, and
        //     repeated migrations) with zero stuck Resuming state and full slot release ---
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr2 = listener2.local_addr().unwrap().to_string();
        let srv_task = tokio::spawn({
            let sessions = sessions.clone();
            let shared_sessions = shared_sessions.clone();
            async move {
                let _ = run_reality_server_with_options(
                    listener2,
                    scfg,
                    store,
                    egress,
                    cert,
                    RealityServerOptions::new()
                        .with_sessions(sessions)
                        .with_shared_session_semaphore(shared_sessions),
                )
                .await;
            }
        });

        let (conn1, ctrl1) =
            connect_reality_resumable(&saddr2, client_cfg(), ClientDialOptions::default())
                .await
                .expect("epoch-0 continuity connect fills 1-slot pool");
        let sid1 = ctrl1.session_id();
        assert_eq!(shared_sessions.available_permits(), 0);
        assert_eq!(sessions.lifecycle_state(&sid1), Some(SessionState::Active));

        // 2a. Successful real migration (epoch 1) while pool is completely full (0 permits left).
        let (r1, w1) = dial_reality_carrier(&saddr2, &client_cfg(), &ClientDialOptions::default())
            .await
            .expect("dial epoch-1 carrier");
        ctrl1
            .swap_carrier(r1, w1)
            .await
            .expect("epoch-1 migration must succeed at full pool without extra session permit");
        assert_eq!(shared_sessions.available_permits(), 0);
        assert_eq!(sessions.lifecycle_state(&sid1), Some(SessionState::Active));

        // 2b. Simulate cancelled proactive migration between `begin_migration` and `commit` at
        //     full pool (before old carrier stops -> restores Active, never stuck in Resuming or
        //     stranded in Detached!) (R4-04).
        {
            let _dropped_guard = sessions
                .begin_migration(&sid1, &user_id, 2)
                .expect("begin_migration at full pool");
            assert_eq!(
                sessions.lifecycle_state(&sid1),
                Some(SessionState::Resuming)
            );
            // Guard dropped without commit while old carrier stays live -> restores Active!
        }
        assert_eq!(
            sessions.lifecycle_state(&sid1),
            Some(SessionState::Active),
            "dropped proactive MigrationGuard before carrier stop must restore Active"
        );

        // 2c. Repeated real migrations (epoch 2 then epoch 3) succeed at full pool after cancel.
        for expected_epoch in [2u32, 3u32] {
            let (r, w) =
                dial_reality_carrier(&saddr2, &client_cfg(), &ClientDialOptions::default())
                    .await
                    .expect("dial retry carrier");
            ctrl1
                .swap_carrier(r, w)
                .await
                .expect("repeated migration must succeed after cancelled MigrationGuard");
            assert_eq!(ctrl1.epoch(), expected_epoch);
            assert_eq!(shared_sessions.available_permits(), 0);
            assert_eq!(sessions.lifecycle_state(&sid1), Some(SessionState::Active));
        }

        // 2d. Final close releases session registry entry and shared session permit back to 1.
        ctrl1.close().await;
        drop(conn1);
        tokio::time::timeout(Duration::from_secs(3), async {
            while shared_sessions.available_permits() != 1 || !sessions.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("final close must release both shared session permit and SessionRegistry entry");

        srv_task.abort();
        dest_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn n2_pre_open_fin_governs_30s_idle_and_600s_total_deadlines_and_releases_permit() {
        use crate::ratelimit::TokenBucket;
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

        enum ReverseMode {
            Silent,
            TrickleEvery(Duration),
        }

        struct ScriptedRead {
            mode: ReverseMode,
        }
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for ScriptedRead {
            async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.mode {
                    ReverseMode::Silent => std::future::pending().await,
                    ReverseMode::TrickleEvery(step) => {
                        tokio::time::sleep(step).await;
                        buf[0] = 0x7F;
                        Ok(1)
                    }
                }
            }
        }

        struct ScriptedWrite {
            hang: bool,
            written: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for ScriptedWrite {
            async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                if self.hang {
                    std::future::pending::<()>().await;
                }
                self.written
                    .fetch_add(buf.len(), std::sync::atomic::Ordering::AcqRel);
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct DelayedEgress {
            dial_delay: Duration,
            reverse_mode: fn() -> ReverseMode,
            hang_write: bool,
            written: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl Egress for DelayedEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                tokio::time::sleep(self.dial_delay).await;
                Ok((
                    Box::new(ScriptedRead {
                        mode: (self.reverse_mode)(),
                    }),
                    Box::new(ScriptedWrite {
                        hang: self.hang_write,
                        written: self.written.clone(),
                    }),
                ))
            }
        }

        let sid = [0xE2u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
        let dial_delay = Duration::from_secs(5);

        // 1A. DATA(1024B) + FIN before dial completes, silent reverse + 1 B/s TokenBucket ->
        //     30s idle fires from the true pre-open FIN instant (t0 + 30s, NOT t0 + 35s or 1023s),
        //     releasing both the shared egress permit and pre-open byte budget.
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("n2-silent-tb:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            cli.send(bytes::Bytes::from(vec![0xAA; 1024]))
                .await
                .unwrap();
            cli.shutdown_write().await.unwrap();

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::Silent,
                hang_write: false,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let (_cl_tx, cl_rx) = tokio::sync::watch::channel(false);

            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "30s idle deadline must fire from pre-open FIN instant (not post-dial or 1023s)"
            );
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            drop((cli, srv, a, b));
        }

        // 1B. DATA(1024B) + FIN before dial completes, active trickling reverse + 1 B/s
        //     TokenBucket -> proves upload's own TokenBucket::consume enforces 30s from pre-open FIN.
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("n2-trickle-tb:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            cli.send(bytes::Bytes::from(vec![0xBB; 1024]))
                .await
                .unwrap();
            cli.shutdown_write().await.unwrap();
            let cli_drain =
                tokio::spawn(async move { while let Ok(Some(_)) = cli.recv_chunk().await {} });

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::TrickleEvery(Duration::from_secs(10)),
                hang_write: false,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let (_cl_tx, cl_rx) = tokio::sync::watch::channel(false);

            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "upload TokenBucket::consume during pre-open flush must hit 30s from pre-open FIN"
            );
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            cli_drain.abort();
            drop((srv, a, b));
        }

        // 1C. DATA(1024B) + FIN before dial completes, active trickling reverse + hung `write_all`
        //     -> proves `write_all` during pre-open flush hits 30s idle from pre-open FIN instant.
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("n2-hung-write:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            cli.send(bytes::Bytes::from(vec![0xCC; 1024]))
                .await
                .unwrap();
            cli.shutdown_write().await.unwrap();
            let cli_drain =
                tokio::spawn(async move { while let Ok(Some(_)) = cli.recv_chunk().await {} });

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::TrickleEvery(Duration::from_secs(10)),
                hang_write: true,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let (_cl_tx, cl_rx) = tokio::sync::watch::channel(false);

            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: None,
                    down: None,
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "hung write_all during pre-open flush must hit 30s idle from pre-open FIN"
            );
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            cli_drain.abort();
            drop((srv, a, b));
        }

        // 1D. 40 x 20B pre-open chunks + FIN before 5s dial completes, 1 B/s TokenBucket (20s per
        //     chunk < 30s idle, 800s > 600s total) -> hits 600s total from true pre-open FIN!
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("n2-total-600s:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            for _ in 0..40 {
                cli.send(bytes::Bytes::from(vec![0xDD; 20])).await.unwrap();
            }
            cli.shutdown_write().await.unwrap();
            let cli_drain =
                tokio::spawn(async move { while let Ok(Some(_)) = cli.recv_chunk().await {} });

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::TrickleEvery(Duration::from_secs(15)),
                hang_write: false,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let (_cl_tx, cl_rx) = tokio::sync::watch::channel(false);

            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store,
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                "600s total deadline must fire from pre-open FIN instant (595s after 5s dial)"
            );
            assert!(
                written.load(std::sync::atomic::Ordering::Acquire) > 0,
                "pre-open chunks should trickle until hitting 600s total ceiling"
            );
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            cli_drain.abort();
            drop((srv, a, b));
        }
    }

    #[tokio::test]
    async fn n2_single_stream_reset_after_fin_and_buffer_cap_cancels_dial_with_zero_egress_bytes() {
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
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
            async fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                std::future::pending().await
            }
        }

        struct CountingWrite(Arc<std::sync::atomic::AtomicUsize>);
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for CountingWrite {
            async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                self.0
                    .fetch_add(buf.len(), std::sync::atomic::Ordering::AcqRel);
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct GatedEgress {
            gate: Arc<tokio::sync::Notify>,
            written: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl Egress for GatedEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                self.gate.notified().await;
                Ok((
                    Box::new(PendingRead),
                    Box::new(CountingWrite(self.written.clone())),
                ))
            }
        }

        let sid = [0xE3u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW);

        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let mux_closed_rx = b.closed_receiver();

        // Keep a sibling stream alive on the exact same MUX throughout both single-stream resets.
        let sib_cli = a.open("sibling:443").await.unwrap();
        let sib_srv = b.accept().await.unwrap();

        let shared_egress = Arc::new(tokio::sync::Semaphore::new(1));
        let budget = PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
        let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);

        // --- Case A: Single-stream reset AFTER pre-open DATA + FIN (watch_client == false) ---
        {
            let cli = a.open("reset-after-fin:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            let gate = Arc::new(tokio::sync::Notify::new());
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(GatedEgress {
                gate: gate.clone(),
                written: written.clone(),
            });

            let permit = shared_egress.clone().try_acquire_owned().unwrap();
            let relay_handle = tokio::spawn({
                let store = store.clone();
                let budget = budget.clone();
                let rev_tx = rev_tx.clone();
                let rev_rx = rev_rx.clone();
                let mux_closed_rx = mux_closed_rx.clone();
                async move {
                    let _permit = permit;
                    relay_stream_chunked_with_revocation(
                        &mut srv,
                        sid,
                        UserLimits {
                            up: None,
                            down: None,
                        },
                        store,
                        egress,
                        leshiy_core::frame::MAX_FRAME_PAYLOAD,
                        &NOOP_METRICS,
                        SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                        SERVER_HALF_CLOSE_TOTAL_LIMIT,
                        Duration::from_secs(30),
                        &budget,
                        &rev_tx,
                        rev_rx,
                        mux_closed_rx,
                    )
                    .await
                }
            });

            cli.send(bytes::Bytes::from(vec![0x55; 4096]))
                .await
                .unwrap();
            cli.shutdown_write().await.unwrap();

            // Wait until server buffered the 4096B + FIN into pre-open (watch_client = false).
            tokio::time::timeout(Duration::from_secs(2), async {
                while budget.used_bytes() < 4096 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("pre-open DATA should be buffered during hung dial");
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Single-stream reset while MUX stays alive!
            cli.reset().await.unwrap();
            let term = tokio::time::timeout(Duration::from_secs(2), relay_handle)
                .await
                .expect("single-stream reset after FIN must cancel dial immediately")
                .unwrap()
                .unwrap();
            assert_eq!(term, RelayTermination::TransportError);
            assert_eq!(
                written.load(std::sync::atomic::Ordering::Acquire),
                0,
                "ZERO pre-open bytes may reach egress after single-stream reset post-FIN"
            );
            assert_eq!(shared_egress.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
        }

        // --- Case B: Single-stream reset AFTER pre-open buffer cap (watch_client == false) ---
        {
            let cli = a.open("reset-after-cap:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            let gate = Arc::new(tokio::sync::Notify::new());
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(GatedEgress {
                gate: gate.clone(),
                written: written.clone(),
            });

            let permit = shared_egress.clone().try_acquire_owned().unwrap();
            let relay_handle = tokio::spawn({
                let store = store.clone();
                let budget = budget.clone();
                let rev_tx = rev_tx.clone();
                let rev_rx = rev_rx.clone();
                let mux_closed_rx = mux_closed_rx.clone();
                async move {
                    let _permit = permit;
                    relay_stream_chunked_with_revocation(
                        &mut srv,
                        sid,
                        UserLimits {
                            up: None,
                            down: None,
                        },
                        store,
                        egress,
                        leshiy_core::frame::MAX_FRAME_PAYLOAD,
                        &NOOP_METRICS,
                        SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                        SERVER_HALF_CLOSE_TOTAL_LIMIT,
                        Duration::from_secs(30),
                        &budget,
                        &rev_tx,
                        rev_rx,
                        mux_closed_rx,
                    )
                    .await
                }
            });

            // Push 300 KiB so pre-open fills up to its exact <= 256 KiB cap and disables
            // `watch_client`.
            cli.send(bytes::Bytes::from(vec![0x66; 300 * 1024]))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while budget.used_bytes() < 240 * 1024 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("pre-open buffer should saturate near 256 KiB");
            assert!(
                budget.used_bytes() <= MAX_PRE_OPEN_BUFFER_BYTES,
                "pre-open bytes must never exceed exact 256 KiB cap"
            );

            // Reset single stream while MUX stays alive!
            cli.reset().await.unwrap();
            let term = tokio::time::timeout(Duration::from_secs(2), relay_handle)
                .await
                .expect("single-stream reset after pre-open cap must cancel dial immediately")
                .unwrap()
                .unwrap();
            assert_eq!(term, RelayTermination::TransportError);
            assert_eq!(
                written.load(std::sync::atomic::Ordering::Acquire),
                0,
                "ZERO pre-open bytes may reach egress after single-stream reset post-cap"
            );
            assert_eq!(shared_egress.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
        }

        // Sibling stream on the same MUX must still be completely healthy.
        sib_cli
            .send(bytes::Bytes::from_static(b"sibling-alive"))
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), sib_srv.recv_chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got.as_ref(), b"sibling-alive");
        assert!(!*mux_closed_rx.borrow());
        drop((sib_cli, sib_srv, a, b));
    }

    #[tokio::test]
    async fn n4_pre_open_memory_accounting_empty_tiny_exact_cap_and_raii_release() {
        use leshiy_core::{
            frame::{Frame, FrameType},
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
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

        let sid = [0xE4u8; 8];
        let store = InMemoryUserStore::from_short_ids([sid]);
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW);

        // --- 1. Empty chunks are ignored without pushing into VecDeque (and budget stays 0) ---
        {
            let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel();
            let (out_tx, _out_rx) = tokio::sync::mpsc::unbounded_channel();
            let hello_f = Frame {
                stream_id: 0,
                ftype: FrameType::Hello as u8,
                payload: bytes::Bytes::from(hello.encode()),
            };
            in_tx.send(hello_f).unwrap();
            in_tx
                .send(Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: bytes::Bytes::from_static(b"empty-test:443"),
                })
                .unwrap();
            for _ in 0..10 {
                in_tx
                    .send(Frame {
                        stream_id: 1,
                        ftype: FrameType::Data as u8,
                        payload: bytes::Bytes::new(),
                    })
                    .unwrap();
            }
            in_tx
                .send(Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: bytes::Bytes::from_static(b"real"),
                })
                .unwrap();

            let mut srv_mux =
                Mux::start(ChanReader(in_rx), ChanWriter(out_tx), hello, Role::Server)
                    .await
                    .unwrap();
            let srv = srv_mux.accept().await.unwrap();
            let mut mux_closed_rx = srv_mux.closed_receiver();
            let (rev_tx, mut rev_rx) = tokio::sync::watch::channel(false);
            let global =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let session = PreOpenBudget::with_parent(
                MAX_SESSION_PRE_OPEN_BYTES,
                MAX_SESSION_PRE_OPEN_CHUNKS,
                global.clone(),
            );

            let gate = Arc::new(tokio::sync::Notify::new());
            let gate_c = gate.clone();
            let session_c = session.clone();
            let open_task = tokio::spawn(async move {
                open_egress_with_guards(
                    || async move {
                        gate_c.notified().await;
                        Ok(())
                    },
                    &srv,
                    &sid,
                    &store,
                    Duration::from_secs(5),
                    &session_c,
                    &rev_tx,
                    &mut rev_rx,
                    &mut mux_closed_rx,
                )
                .await
            });

            tokio::time::timeout(Duration::from_secs(2), async {
                while session.used_bytes() != 4 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("real chunk buffered while empty chunks skipped");
            gate.notify_one();

            let outcome = open_task.await.unwrap();
            let mut pre_open = match outcome {
                OpenEgressOutcome::Opened((), pre) => pre,
                _ => panic!("expected Opened outcome"),
            };
            assert_eq!(pre_open.chunk_count(), 1, "empty chunks must not be pushed");
            assert_eq!(pre_open.buffered_bytes(), 4);
            assert_eq!(session.used_bytes(), 4);
            assert_eq!(session.used_chunks(), 1);
            assert_eq!(global.used_bytes(), 4);
            assert_eq!(global.used_chunks(), 1);

            let flushed = pre_open.pop_front().unwrap();
            assert_eq!(flushed.bytes.as_ref(), b"real");
            assert_eq!(
                session.used_bytes(),
                4,
                "permit held until chunk drops on flush"
            );
            drop(flushed);
            assert_eq!(session.used_bytes(), 0);
            assert_eq!(session.used_chunks(), 0);
            assert_eq!(global.used_bytes(), 0);
            assert_eq!(global.used_chunks(), 0);
            drop(srv_mux);
        }

        // --- 2. Tiny 1-byte chunks hit explicit MAX_PRE_OPEN_CHUNKS (64) cap cleanly ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("tiny-chunks:443").await.unwrap();
            let srv = b.accept().await.unwrap();
            for i in 0u8..80 {
                cli.send(bytes::Bytes::from(vec![i])).await.unwrap();
            }

            let mut mux_closed_rx = b.closed_receiver();
            let (rev_tx, mut rev_rx) = tokio::sync::watch::channel(false);
            let session =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let gate = Arc::new(tokio::sync::Notify::new());
            let gate_c = gate.clone();
            let session_c = session.clone();
            let store_local = InMemoryUserStore::from_short_ids([sid]);
            let open_task = tokio::spawn(async move {
                let res = open_egress_with_guards(
                    || async move {
                        gate_c.notified().await;
                        Ok(())
                    },
                    &srv,
                    &sid,
                    &store_local,
                    Duration::from_secs(5),
                    &session_c,
                    &rev_tx,
                    &mut rev_rx,
                    &mut mux_closed_rx,
                )
                .await;
                (res, srv)
            });

            tokio::time::timeout(Duration::from_secs(2), async {
                while session.used_chunks() < MAX_PRE_OPEN_CHUNKS {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("64 tiny 1-byte chunks should hit MAX_PRE_OPEN_CHUNKS");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(session.used_chunks(), MAX_PRE_OPEN_CHUNKS);
            assert_eq!(session.used_bytes(), MAX_PRE_OPEN_CHUNKS);

            gate.notify_one();
            let (outcome, srv) = open_task.await.unwrap();
            let mut pre_open = match outcome {
                OpenEgressOutcome::Opened((), pre) => pre,
                _ => panic!("expected Opened after chunk cap"),
            };
            assert_eq!(pre_open.chunk_count(), MAX_PRE_OPEN_CHUNKS);
            assert_eq!(pre_open.buffered_bytes(), MAX_PRE_OPEN_CHUNKS);

            // Drain all 64 buffered + 16 remaining MUX chunks -> 0 loss, full budget release.
            let mut collected = Vec::with_capacity(80);
            while let Some(chunk) = pre_open.pop_front() {
                collected.extend_from_slice(&chunk.bytes);
            }
            assert_eq!(session.used_bytes(), 0);
            assert_eq!(session.used_chunks(), 0);
            while collected.len() < 80 {
                let b = srv.recv_chunk().await.unwrap().unwrap();
                collected.extend_from_slice(&b);
            }
            assert_eq!(collected, (0u8..80).collect::<Vec<u8>>());
            drop((cli, srv, a, b));
        }

        // --- 3. Exact byte cap never exceeded by tail chunk + full RAII release on drop/cancel ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("tail-overflow:443").await.unwrap();
            let srv = b.accept().await.unwrap();
            cli.send(bytes::Bytes::from(vec![0x11; 150])).await.unwrap();
            cli.send(bytes::Bytes::from(vec![0x22; 100])).await.unwrap();

            let mut mux_closed_rx = b.closed_receiver();
            let (rev_tx, mut rev_rx) = tokio::sync::watch::channel(false);
            let global = PreOpenBudget::new(200, 16);
            let session = PreOpenBudget::with_parent(200, 16, global.clone());
            let store_local = InMemoryUserStore::from_short_ids([sid]);
            // 150B + 100B tail chunk exceeds exact 200B cap -> rejected BEFORE pushing!
            let outcome = open_egress_with_guards_and_caps(
                std::future::pending::<crate::Result<()>>,
                &srv,
                &sid,
                &store_local,
                Duration::from_secs(5),
                &session,
                200,
                16,
                &rev_tx,
                &mut rev_rx,
                &mut mux_closed_rx,
            )
            .await;
            assert!(matches!(outcome, OpenEgressOutcome::ClientClosed));
            assert_eq!(session.used_bytes(), 0);
            assert_eq!(session.used_chunks(), 0);
            assert_eq!(global.used_bytes(), 0);
            assert_eq!(global.used_chunks(), 0);
            drop((cli, srv, a, b));
        }

        // --- 4. Dropping/cancelling `open_egress_with_guards` mid-dial releases 100% of budget ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("cancel-drop:443").await.unwrap();
            let srv = b.accept().await.unwrap();
            cli.send(bytes::Bytes::from(vec![0x33; 12_000]))
                .await
                .unwrap();

            let mut mux_closed_rx = b.closed_receiver();
            let (rev_tx, mut rev_rx) = tokio::sync::watch::channel(false);
            let global =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let session = PreOpenBudget::with_parent(
                MAX_SESSION_PRE_OPEN_BYTES,
                MAX_SESSION_PRE_OPEN_CHUNKS,
                global.clone(),
            );
            let store_local = InMemoryUserStore::from_short_ids([sid]);
            let session_c = session.clone();
            let task = tokio::spawn(async move {
                let _ = open_egress_with_guards(
                    std::future::pending::<crate::Result<()>>,
                    &srv,
                    &sid,
                    &store_local,
                    Duration::from_secs(30),
                    &session_c,
                    &rev_tx,
                    &mut rev_rx,
                    &mut mux_closed_rx,
                )
                .await;
            });

            tokio::time::timeout(Duration::from_secs(2), async {
                while session.used_bytes() < 12_000 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("12000B buffered before cancellation");
            assert_eq!(global.used_bytes(), 12_000);
            assert_eq!(global.used_chunks(), 1);

            task.abort();
            let _ = task.await;
            assert_eq!(session.used_bytes(), 0);
            assert_eq!(session.used_chunks(), 0);
            assert_eq!(global.used_bytes(), 0);
            assert_eq!(global.used_chunks(), 0);
            drop((cli, a, b));
        }
    }

    #[tokio::test]
    async fn n5_migration_caller_drop_after_swap_received_keeps_registry_and_controller_consistent()
    {
        use crate::session_registry::SessionState;
        use leshiy_core::continuity::{ContinuityConfig, ContinuityTransport, SessionId};
        use tokio::sync::oneshot;

        struct ChanRead(tokio::sync::mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for ChanRead {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                self.0.recv().await.ok_or(leshiy_core::Error::Closed)
            }
        }
        struct OkWrite;
        impl FrameWrite for OkWrite {
            async fn write_frame(&mut self, _: &Frame) -> leshiy_core::Result<()> {
                Ok(())
            }
        }
        struct BarrierWrite {
            entered: Option<oneshot::Sender<()>>,
            release: Option<oneshot::Receiver<()>>,
        }
        impl FrameWrite for BarrierWrite {
            async fn write_frame(&mut self, _: &Frame) -> leshiy_core::Result<()> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.take() {
                    let _ = rx.await;
                }
                Ok(())
            }
        }

        let sid = SessionId::generate();
        let user_id = [0x55u8; 8];
        let key = [0x99u8; 32];
        let sessions =
            SessionRegistry::from_resource_profile(leshiy_core::ResourceProfile::SmallVps);

        let (c0_tx, c0_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut cfg = ContinuityConfig::new(sid, key, Role::Server);
        cfg.migrate_timeout = Duration::from_secs(10);
        let (_cr, _cw, controller) =
            ContinuityTransport::new(ChanRead(c0_rx), OkWrite, cfg).into_parts();
        sessions
            .try_register(sid, user_id, controller.clone())
            .unwrap();

        // Carrier 0 drops -> WaitingForCarrier { epoch: 0 } -> detach in SessionRegistry.
        let mut st_rx = controller.state_receiver();
        drop(c0_tx);
        tokio::time::timeout(
            Duration::from_secs(2),
            st_rx.wait_for(|s| *s == ContinuityState::WaitingForCarrier { epoch: 0 }),
        )
        .await
        .expect("controller enters WaitingForCarrier")
        .unwrap();
        let _ticket = sessions.detach_session(&sid, 4096).unwrap();
        let gen_before = sessions.session_generation(&sid).unwrap();
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(sessions.active_orphans(), 1);
        assert_eq!(sessions.orphan_buffer_bytes(), 4096);

        // Begin migration at epoch 1 and transfer MigrationGuard into
        // `accept_resumed_carrier_with_hooks` (testing post-commit rollback on caller drop!).
        let migration = sessions.begin_migration(&sid, &user_id, 1).unwrap();
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Resuming));
        let token1 = ResumeToken::sign(&key, sid, 1, 0);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (_c1_tx, c1_rx) = tokio::sync::mpsc::unbounded_channel();

        let caller = tokio::spawn({
            let controller = controller.clone();
            async move {
                let (hooks, _revoked) = migration.into_swap_hooks();
                controller
                    .accept_resumed_carrier_with_hooks(
                        ChanRead(c1_rx),
                        BarrierWrite {
                            entered: Some(entered_tx),
                            release: Some(release_rx),
                        },
                        token1,
                        hooks,
                    )
                    .await
            }
        });

        // Deterministic barrier: wait until coordinator has received `Swap` and started writing
        // `ResumeAck`, BEFORE any oneshot reply is sent.
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("coordinator must receive Swap and hit barrier")
            .unwrap();

        // Drop the caller task while coordinator holds the Swap!
        caller.abort();
        let _ = caller.await;
        let _ = release_tx.send(());

        // Coordinator must roll back the uninvoked MigrationGuard cleanly -> Detached, epoch 0,
        // single generation, single active OrphanLease, 100% consistent registry + controller!
        tokio::time::timeout(Duration::from_secs(2), async {
            while sessions.lifecycle_state(&sid) != Some(SessionState::Detached) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("dropped MigrationGuard must abort back to Detached");

        assert_eq!(controller.epoch(), 0);
        assert_eq!(
            controller.state(),
            ContinuityState::WaitingForCarrier { epoch: 0 }
        );
        assert_eq!(sessions.session_active_epoch(&sid), Some(0));
        assert_eq!(sessions.session_generation(&sid), Some(gen_before));
        assert_eq!(sessions.active_orphans(), 1);
        assert_eq!(sessions.orphan_buffer_bytes(), 4096);

        // Retry migration at epoch 1 succeeds cleanly, bumps generation once, and releases lease.
        let migration_retry = sessions.begin_migration(&sid, &user_id, 1).unwrap();
        let (c2_tx, c2_rx) = tokio::sync::mpsc::unbounded_channel();
        controller
            .accept_resumed_carrier_with_commit(
                ChanRead(c2_rx),
                OkWrite,
                token1,
                Box::new(move || migration_retry.commit().is_ok()),
            )
            .await
            .expect("retry epoch-1 migration must succeed cleanly");

        assert_eq!(controller.epoch(), 1);
        assert_eq!(controller.state(), ContinuityState::Connected { epoch: 1 });
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(sessions.session_active_epoch(&sid), Some(1));
        assert_eq!(sessions.session_generation(&sid), Some(gen_before + 1));
        assert_eq!(sessions.active_orphans(), 0);
        assert_eq!(sessions.orphan_buffer_bytes(), 0);

        // Close session -> full registry + orphan + buffer quota return.
        drop(c2_tx);
        controller.close().await;
        tokio::time::timeout(
            Duration::from_secs(2),
            st_rx.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(sessions.len(), 0);
        assert_eq!(sessions.total_buffer_bytes(), 0);
        assert_eq!(sessions.active_orphans(), 0);
        assert_eq!(sessions.orphan_buffer_bytes(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn r5_r401_fin_behind_saturated_pre_open_64_chunks_and_16x16378_enforces_30s_idle_and_600s_total_from_wire_fin()
     {
        use crate::ratelimit::TokenBucket;
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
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

        enum ReverseMode {
            Silent,
            TrickleEvery(Duration),
        }

        struct ScriptedRead {
            mode: ReverseMode,
        }
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for ScriptedRead {
            async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.mode {
                    ReverseMode::Silent => std::future::pending().await,
                    ReverseMode::TrickleEvery(step) => {
                        tokio::time::sleep(step).await;
                        buf[0] = 0x7F;
                        Ok(1)
                    }
                }
            }
        }

        struct ScriptedWrite {
            hang: bool,
            written: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for ScriptedWrite {
            async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                if self.hang {
                    std::future::pending::<()>().await;
                }
                self.written
                    .fetch_add(buf.len(), std::sync::atomic::Ordering::AcqRel);
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct DelayedEgress {
            dial_delay: Duration,
            reverse_mode: fn() -> ReverseMode,
            hang_write: bool,
            written: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl Egress for DelayedEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                tokio::time::sleep(self.dial_delay).await;
                Ok((
                    Box::new(ScriptedRead {
                        mode: (self.reverse_mode)(),
                    }),
                    Box::new(ScriptedWrite {
                        hang: self.hang_write,
                        written: self.written.clone(),
                    }),
                ))
            }
        }

        let sid = [0xF1u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW);
        let dial_delay = Duration::from_secs(5);

        // --- Variant A1: 64 small chunks (saturates MAX_PRE_OPEN_CHUNKS) + wire FIN during 5s dial,
        //     NO reverse EOF, hung write_all -> 30s idle fires anchored to TRUE wire FIN instant! ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let sib_cli = a.open("sibling-a1:443").await.unwrap();
            let sib_srv = b.accept().await.unwrap();

            let cli = a.open("r401-64chunks-idle:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            for i in 0u8..65 {
                cli.send(bytes::Bytes::from(vec![i; 16])).await.unwrap();
            }
            cli.shutdown_write().await.unwrap();
            // Yield so MUX reader ingests all 65 chunks + wire FIN at t = 0.
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                srv.remote_fin_at().is_some(),
                "MUX must have stamped remote_fin_at before dial begins"
            );

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::Silent,
                hang_write: true,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let cl_rx = b.closed_receiver();

            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: None,
                    down: None,
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "64-chunk saturated pre-open + wire FIN must hit 30s idle from true wire FIN instant"
            );
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            assert_eq!(budget.reserved_bytes(), 0);
            assert_eq!(budget.reserved_chunks(), 0);

            sib_cli
                .send(bytes::Bytes::from_static(b"sib-a1-ok"))
                .await
                .unwrap();
            assert_eq!(
                sib_srv.recv_chunk().await.unwrap().unwrap().as_ref(),
                b"sib-a1-ok"
            );
            drop((cli, srv, sib_cli, sib_srv, a, b));
        }

        // --- Variant A2: 64 small chunks (20B each) + extra chunk + wire FIN during 5s dial,
        //     trickling reverse (no reverse EOF), 1 B/s TokenBucket (20s/chunk < 30s idle,
        //     1300s > 600s total) -> 600s total cap fires anchored to TRUE wire FIN instant! ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("r401-64chunks-total:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            for _ in 0..65 {
                cli.send(bytes::Bytes::from(vec![0xAB; 20])).await.unwrap();
            }
            cli.shutdown_write().await.unwrap();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(srv.remote_fin_at().is_some());
            let cli_drain =
                tokio::spawn(async move { while let Ok(Some(_)) = cli.recv_chunk().await {} });

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::TrickleEvery(Duration::from_secs(15)),
                hang_write: false,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let cl_rx = b.closed_receiver();

            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                "64-chunk saturated pre-open + wire FIN must hit 600s total from true wire FIN instant"
            );
            assert!(written.load(std::sync::atomic::Ordering::Acquire) > 0);
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            cli_drain.abort();
            drop((srv, a, b));
        }

        // --- Variant B: 16 x 16,378 B (262,048 B, leaving 96 B < MAX_FRAME_PAYLOAD) + wire FIN
        //     during 5s dial, trickling reverse (no reverse EOF), slow TokenBucket -> upload's own
        //     30s idle fires anchored to TRUE wire FIN instant! ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let sib_cli = a.open("sibling-b:443").await.unwrap();
            let sib_srv = b.accept().await.unwrap();

            let cli = a.open("r401-16x16378:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            // 16 full MAX_FRAME_PAYLOAD (16,378B) frames = 262,048B (96B shy of 256 KiB).
            for _ in 0..16 {
                cli.send(bytes::Bytes::from(vec![
                    0xCD;
                    leshiy_core::frame::MAX_FRAME_PAYLOAD
                ]))
                .await
                .unwrap();
            }
            cli.shutdown_write().await.unwrap();
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(srv.remote_fin_at().is_some());
            let cli_drain =
                tokio::spawn(async move { while let Ok(Some(_)) = cli.recv_chunk().await {} });

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::TrickleEvery(Duration::from_secs(10)),
                hang_write: false,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let cl_rx = b.closed_receiver();

            let t0 = tokio::time::Instant::now();
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store.clone(),
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "16x16378B saturated pre-open + wire FIN must hit 30s idle from wire FIN instant"
            );
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            assert_eq!(budget.reserved_bytes(), 0);

            sib_cli
                .send(bytes::Bytes::from_static(b"sib-b-ok"))
                .await
                .unwrap();
            assert_eq!(
                sib_srv.recv_chunk().await.unwrap().unwrap().as_ref(),
                b"sib-b-ok"
            );
            cli_drain.abort();
            drop((srv, sib_cli, sib_srv, a, b));
        }

        // --- Variant C: Wire FIN arrives AFTER dial completes WHILE upload is ALREADY blocked in
        //     TokenBucket::consume flushing a pre-open chunk (no reverse EOF) -> remote_fin_observer
        //     activates peer_done_tx immediately and hits 30s idle from true post-open FIN! ---
        {
            let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
            let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
            let (a, b) = tokio::join!(
                Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
                Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
            );
            let mut a = a.unwrap();
            let mut b = b.unwrap();
            let cli = a.open("r401-post-open-fin-during-tb:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            cli.send(bytes::Bytes::from(vec![0xEE; 1024]))
                .await
                .unwrap();

            let permit_sem = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permit_sem.clone().try_acquire_owned().unwrap();
            let budget =
                PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(DelayedEgress {
                dial_delay,
                reverse_mode: || ReverseMode::Silent,
                hang_write: false,
                written: written.clone(),
            });
            let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
            let cl_rx = b.closed_receiver();

            let t0 = tokio::time::Instant::now();
            let fin_task = tokio::spawn(async move {
                // Send wire FIN at t = 10s (5s AFTER dial completed, while upload is blocked in
                // TokenBucket::consume(1024) at 1 B/s!).
                tokio::time::sleep(Duration::from_secs(10)).await;
                cli.shutdown_write().await.unwrap();
                cli
            });
            let term = relay_stream_chunked_with_revocation(
                &mut srv,
                sid,
                UserLimits {
                    up: Some(Arc::new(TokenBucket::new(1))),
                    down: None,
                },
                store,
                egress,
                leshiy_core::frame::MAX_FRAME_PAYLOAD,
                &NOOP_METRICS,
                SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                SERVER_HALF_CLOSE_TOTAL_LIMIT,
                SERVER_EGRESS_OPEN_TIMEOUT,
                &budget,
                &rev_tx,
                rev_rx,
                cl_rx,
            )
            .await
            .unwrap();
            drop(permit);
            let _cli = fin_task.await.unwrap();

            assert_eq!(term, RelayTermination::DrainTimeout);
            assert_eq!(
                t0.elapsed(),
                Duration::from_secs(10) + SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                "post-open wire FIN during blocked pre-open TokenBucket must fire at t_fin + 30s"
            );
            assert_eq!(permit_sem.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
            drop((srv, a, b));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn r5_r401_reset_inside_blocked_token_bucket_and_write_all_aborts_immediately_with_zero_late_bytes()
     {
        use crate::ratelimit::TokenBucket;
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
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

        struct SilentRead;
        #[async_trait::async_trait]
        impl crate::egress::EgressRead for SilentRead {
            async fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                std::future::pending().await
            }
        }

        struct BarrierWrite {
            entered: Option<tokio::sync::oneshot::Sender<()>>,
            hang: bool,
            written: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl crate::egress::EgressWrite for BarrierWrite {
            async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
                if self.hang {
                    std::future::pending::<()>().await;
                }
                self.written
                    .fetch_add(buf.len(), std::sync::atomic::Ordering::AcqRel);
                Ok(())
            }
            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct GatedEgress {
            dial_gate: Arc<tokio::sync::Notify>,
            write_entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            hang_write: bool,
            written: Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl Egress for GatedEgress {
            async fn open(
                &self,
                _: &str,
            ) -> crate::Result<(
                Box<dyn crate::egress::EgressRead>,
                Box<dyn crate::egress::EgressWrite>,
            )> {
                self.dial_gate.notified().await;
                Ok((
                    Box::new(SilentRead),
                    Box::new(BarrierWrite {
                        entered: self.write_entered.lock().unwrap().take(),
                        hang: self.hang_write,
                        written: self.written.clone(),
                    }),
                ))
            }
        }

        let sid = [0xF2u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW);

        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();
        let sib_cli = a.open("sibling-reset:443").await.unwrap();
        let sib_srv = b.accept().await.unwrap();
        let shared_egress = Arc::new(tokio::sync::Semaphore::new(1));
        let budget = PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
        let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
        let cl_rx = b.closed_receiver();

        // --- Case 1: Wire RESET arrives INSIDE a blocked TokenBucket::consume during pre-open flush ---
        {
            let cli = a.open("reset-in-tb:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            let dial_gate = Arc::new(tokio::sync::Notify::new());
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(GatedEgress {
                dial_gate: dial_gate.clone(),
                write_entered: std::sync::Mutex::new(None),
                hang_write: false,
                written: written.clone(),
            });

            let permit = shared_egress.clone().try_acquire_owned().unwrap();
            let relay_handle = tokio::spawn({
                let store = store.clone();
                let budget = budget.clone();
                let rev_tx = rev_tx.clone();
                let rev_rx = rev_rx.clone();
                let cl_rx = cl_rx.clone();
                async move {
                    let _permit = permit;
                    relay_stream_chunked_with_revocation(
                        &mut srv,
                        sid,
                        UserLimits {
                            up: Some(Arc::new(TokenBucket::new(1))),
                            down: None,
                        },
                        store,
                        egress,
                        leshiy_core::frame::MAX_FRAME_PAYLOAD,
                        &NOOP_METRICS,
                        SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                        SERVER_HALF_CLOSE_TOTAL_LIMIT,
                        SERVER_EGRESS_OPEN_TIMEOUT,
                        &budget,
                        &rev_tx,
                        rev_rx,
                        cl_rx,
                    )
                    .await
                }
            });

            cli.send(bytes::Bytes::from(vec![0x77; 4096]))
                .await
                .unwrap();
            while budget.used_bytes() < 4096 {
                tokio::task::yield_now().await;
            }
            // Open egress -> upload pops pre-open chunk and parks in TokenBucket::consume(4096)!
            dial_gate.notify_one();
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(written.load(std::sync::atomic::Ordering::Acquire), 0);

            let t_reset = tokio::time::Instant::now();
            cli.reset().await.unwrap();
            let term = relay_handle.await.unwrap().unwrap();

            assert_eq!(term, RelayTermination::TransportError);
            assert!(
                t_reset.elapsed() < Duration::from_secs(1),
                "reset inside blocked TokenBucket::consume must abort immediately, not at 30s timeout"
            );
            assert_eq!(
                written.load(std::sync::atomic::Ordering::Acquire),
                0,
                "ZERO late bytes may reach egress after reset inside TokenBucket::consume"
            );
            assert_eq!(shared_egress.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
        }

        // --- Case 2: Wire RESET arrives INSIDE a blocked write_all during pre-open flush ---
        {
            let cli = a.open("reset-in-write:443").await.unwrap();
            let mut srv = b.accept().await.unwrap();
            let dial_gate = Arc::new(tokio::sync::Notify::new());
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let egress: Arc<dyn Egress> = Arc::new(GatedEgress {
                dial_gate: dial_gate.clone(),
                write_entered: std::sync::Mutex::new(Some(entered_tx)),
                hang_write: true,
                written: written.clone(),
            });

            let permit = shared_egress.clone().try_acquire_owned().unwrap();
            let relay_handle = tokio::spawn({
                let store = store.clone();
                let budget = budget.clone();
                let rev_tx = rev_tx.clone();
                let rev_rx = rev_rx.clone();
                let cl_rx = cl_rx.clone();
                async move {
                    let _permit = permit;
                    relay_stream_chunked_with_revocation(
                        &mut srv,
                        sid,
                        UserLimits {
                            up: None,
                            down: None,
                        },
                        store,
                        egress,
                        leshiy_core::frame::MAX_FRAME_PAYLOAD,
                        &NOOP_METRICS,
                        SERVER_HALF_CLOSE_IDLE_TIMEOUT,
                        SERVER_HALF_CLOSE_TOTAL_LIMIT,
                        SERVER_EGRESS_OPEN_TIMEOUT,
                        &budget,
                        &rev_tx,
                        rev_rx,
                        cl_rx,
                    )
                    .await
                }
            });

            cli.send(bytes::Bytes::from(vec![0x88; 4096]))
                .await
                .unwrap();
            while budget.used_bytes() < 4096 {
                tokio::task::yield_now().await;
            }
            dial_gate.notify_one();
            entered_rx
                .await
                .expect("relay must enter blocked write_all during pre-open flush");

            let t_reset = tokio::time::Instant::now();
            cli.reset().await.unwrap();
            let term = relay_handle.await.unwrap().unwrap();

            assert_eq!(term, RelayTermination::TransportError);
            assert!(
                t_reset.elapsed() < Duration::from_secs(1),
                "reset inside blocked write_all must abort immediately"
            );
            assert_eq!(written.load(std::sync::atomic::Ordering::Acquire), 0);
            assert_eq!(shared_egress.available_permits(), 1);
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(budget.used_chunks(), 0);
        }

        // Sibling stream on the exact same MUX remains completely healthy.
        sib_cli
            .send(bytes::Bytes::from_static(b"sibling-still-ok"))
            .await
            .unwrap();
        assert_eq!(
            sib_srv.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"sibling-still-ok"
        );
        assert!(!*cl_rx.borrow());
        drop((sib_cli, sib_srv, a, b));
    }

    #[tokio::test]
    async fn r5_r403_concurrent_two_streams_one_slot_no_spurious_close_and_zero_loss() {
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello},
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

        let sid = [0xF3u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW);

        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();

        // Budget has room for EXACTLY 1 chunk (MAX_FRAME_PAYLOAD bytes, 1 chunk)!
        let global = PreOpenBudget::new(leshiy_core::frame::MAX_FRAME_PAYLOAD, 1);
        let sess1 =
            PreOpenBudget::with_parent(leshiy_core::frame::MAX_FRAME_PAYLOAD, 1, global.clone());
        let sess2 =
            PreOpenBudget::with_parent(leshiy_core::frame::MAX_FRAME_PAYLOAD, 1, global.clone());

        let cli1 = a.open("r403-s1:443").await.unwrap();
        let srv1 = b.accept().await.unwrap();
        let cli2 = a.open("r403-s2:443").await.unwrap();
        let srv2 = b.accept().await.unwrap();

        // Queue valid payloads on BOTH streams before both race for the single budget slot!
        let payload1 = vec![0x11u8; 4096];
        let payload2 = vec![0x22u8; 4096];
        cli1.send(bytes::Bytes::from(payload1.clone()))
            .await
            .unwrap();
        cli2.send(bytes::Bytes::from(payload2.clone()))
            .await
            .unwrap();

        let gate1 = Arc::new(tokio::sync::Notify::new());
        let gate2 = Arc::new(tokio::sync::Notify::new());
        let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
        let cl_rx = b.closed_receiver();

        let task1 = tokio::spawn({
            let store = store.clone();
            let sess1 = sess1.clone();
            let gate1 = gate1.clone();
            let rev_tx = rev_tx.clone();
            let mut rev_rx = rev_rx.clone();
            let mut cl_rx = cl_rx.clone();
            async move {
                let res = open_egress_with_guards(
                    || async move {
                        gate1.notified().await;
                        Ok(())
                    },
                    &srv1,
                    &sid,
                    &*store,
                    Duration::from_secs(5),
                    &sess1,
                    &rev_tx,
                    &mut rev_rx,
                    &mut cl_rx,
                )
                .await;
                (res, srv1)
            }
        });
        let task2 = tokio::spawn({
            let store = store.clone();
            let sess2 = sess2.clone();
            let gate2 = gate2.clone();
            let rev_tx = rev_tx.clone();
            let mut rev_rx = rev_rx.clone();
            let mut cl_rx = cl_rx.clone();
            async move {
                let res = open_egress_with_guards(
                    || async move {
                        gate2.notified().await;
                        Ok(())
                    },
                    &srv2,
                    &sid,
                    &*store,
                    Duration::from_secs(5),
                    &sess2,
                    &rev_tx,
                    &mut rev_rx,
                    &mut cl_rx,
                )
                .await;
                (res, srv2)
            }
        });

        // Wait until exactly 1 chunk (4096B) is buffered in the global budget.
        tokio::time::timeout(Duration::from_secs(2), async {
            while global.used_chunks() != 1 || global.used_bytes() != 4096 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("winner must buffer its 4096B chunk into the single budget slot");
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(global.used_chunks(), 1);
        assert_eq!(global.used_bytes(), 4096);
        assert!(
            !task1.is_finished() && !task2.is_finished(),
            "loser must wait on budget notify, NEVER spuriously return ClientClosed!"
        );

        // Identify winner and release its dial first; once winner flushes/drops its chunk, loser
        // wakes via budget Notify and buffers its chunk cleanly with ZERO loss!
        let s1_won = sess1.used_chunks() == 1;
        if s1_won {
            gate1.notify_one();
            let (out1, srv1) = tokio::time::timeout(Duration::from_secs(2), task1)
                .await
                .unwrap()
                .unwrap();
            let mut pre1 = match out1 {
                OpenEgressOutcome::Opened((), pre) => pre,
                _ => panic!("winner stream 1 must return Opened"),
            };
            let chunk1 = pre1.pop_front().expect("winner chunk 1");
            assert_eq!(chunk1.bytes.as_ref(), payload1.as_slice());
            drop(chunk1); // releases global slot -> wakes stream 2!

            // Stream 2 MUST now wake up and buffer its 4096B chunk while still dialing!
            tokio::time::timeout(Duration::from_secs(2), async {
                while sess2.used_bytes() != 4096 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("loser stream 2 must wake on budget release and buffer its chunk cleanly");
            gate2.notify_one();
            let (out2, srv2) = tokio::time::timeout(Duration::from_secs(2), task2)
                .await
                .unwrap()
                .unwrap();
            let mut pre2 = match out2 {
                OpenEgressOutcome::Opened((), pre) => pre,
                _ => panic!("loser stream 2 must return Opened, not ClientClosed"),
            };
            let chunk2 = pre2.pop_front().expect("loser chunk 2");
            assert_eq!(chunk2.bytes.as_ref(), payload2.as_slice());
            drop(chunk2);
            drop((srv1, srv2));
        } else {
            gate2.notify_one();
            let (out2, srv2) = tokio::time::timeout(Duration::from_secs(2), task2)
                .await
                .unwrap()
                .unwrap();
            let mut pre2 = match out2 {
                OpenEgressOutcome::Opened((), pre) => pre,
                _ => panic!("winner stream 2 must return Opened"),
            };
            let chunk2 = pre2.pop_front().expect("winner chunk 2");
            assert_eq!(chunk2.bytes.as_ref(), payload2.as_slice());
            drop(chunk2);

            tokio::time::timeout(Duration::from_secs(2), async {
                while sess1.used_bytes() != 4096 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("loser stream 1 must wake on budget release and buffer its chunk cleanly");
            gate1.notify_one();
            let (out1, srv1) = tokio::time::timeout(Duration::from_secs(2), task1)
                .await
                .unwrap()
                .unwrap();
            let mut pre1 = match out1 {
                OpenEgressOutcome::Opened((), pre) => pre,
                _ => panic!("loser stream 1 must return Opened, not ClientClosed"),
            };
            let chunk1 = pre1.pop_front().expect("loser chunk 1");
            assert_eq!(chunk1.bytes.as_ref(), payload1.as_slice());
            drop(chunk1);
            drop((srv1, srv2));
        }

        // Also verify FIN + RESET remain responsive while a stream is waiting on a full budget!
        let _hold = global
            .try_reserve(leshiy_core::frame::MAX_FRAME_PAYLOAD, 1)
            .expect("fill single global slot");
        let cli3 = a.open("r403-wait-reset:443").await.unwrap();
        let srv3 = b.accept().await.unwrap();
        cli3.send(bytes::Bytes::from_static(b"held-in-mux"))
            .await
            .unwrap();
        let reset_task = tokio::spawn({
            let store = store.clone();
            let sess1 = sess1.clone();
            let rev_tx = rev_tx.clone();
            let mut rev_rx = rev_rx.clone();
            let mut cl_rx = cl_rx.clone();
            async move {
                open_egress_with_guards(
                    std::future::pending::<crate::Result<()>>,
                    &srv3,
                    &sid,
                    &*store,
                    Duration::from_secs(30),
                    &sess1,
                    &rev_tx,
                    &mut rev_rx,
                    &mut cl_rx,
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!reset_task.is_finished());
        cli3.reset().await.unwrap();
        let reset_out = tokio::time::timeout(Duration::from_secs(2), reset_task)
            .await
            .expect("reset while parked on full budget must cancel immediately")
            .unwrap();
        assert!(matches!(reset_out, OpenEgressOutcome::ClientClosed));
        drop(_hold);

        assert_eq!(global.used_bytes(), 0);
        assert_eq!(global.used_chunks(), 0);
        assert_eq!(global.reserved_bytes(), 0);
        assert_eq!(global.reserved_chunks(), 0);
        assert_eq!(sess1.reserved_bytes(), 0);
        assert_eq!(sess2.reserved_bytes(), 0);
        drop((cli1, cli2, a, b));
    }

    #[tokio::test]
    async fn r5_r404_active_proactive_migration_cancel_and_post_stop_failure() {
        use crate::session_registry::{RegistryLimits, SessionState};
        use leshiy_core::continuity::{ContinuityConfig, ContinuityTransport, SessionId};

        struct ChanRead(tokio::sync::mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for ChanRead {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                self.0.recv().await.ok_or(leshiy_core::Error::Closed)
            }
        }
        struct ChanWrite(tokio::sync::mpsc::UnboundedSender<Frame>);
        impl FrameWrite for ChanWrite {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                self.0
                    .send(frame.clone())
                    .map_err(|_| leshiy_core::Error::Closed)
            }
        }
        struct FailWrite;
        impl FrameWrite for FailWrite {
            async fn write_frame(&mut self, _: &Frame) -> leshiy_core::Result<()> {
                Err(leshiy_core::Error::Closed)
            }
        }

        let sid = SessionId::generate();
        let user_id = [0x66u8; 8];
        let key = [0xAAu8; 32];
        let limits = RegistryLimits {
            orphan_ttl: Duration::from_millis(40),
            ..RegistryLimits::small_vps()
        };
        let sessions = SessionRegistry::with_limits(limits);

        let (c0_in_tx, c0_in_rx) = tokio::sync::mpsc::unbounded_channel();
        let (c0_out_tx, mut c0_out_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut cfg = ContinuityConfig::new(sid, key, Role::Server);
        cfg.migrate_timeout = Duration::from_secs(10);
        let (mut cr, mut cw, controller) =
            ContinuityTransport::new(ChanRead(c0_in_rx), ChanWrite(c0_out_tx), cfg).into_parts();
        sessions
            .try_register(sid, user_id, controller.clone())
            .unwrap();
        let gen0 = sessions.session_generation(&sid).unwrap();

        // Populate outbound retransmit ring so we can assert zero premature ack.
        cw.write_frame(&Frame {
            stream_id: 1,
            ftype: FrameType::Data as u8,
            payload: bytes::Bytes::from(vec![0x42u8; 128]),
        })
        .await
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), c0_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ring_before = controller.buffered_bytes();
        assert!(ring_before >= 128);

        // 1. Active-session proactive migration cancelled before coordinator handles swap:
        {
            let migration = sessions.begin_migration(&sid, &user_id, 1).unwrap();
            assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Resuming));
            drop(migration);
        }
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(sessions.session_generation(&sid), Some(gen0));

        // 2. Active-session proactive migration where `on_commit` returns `false`:
        let token1 = ResumeToken::sign(&key, sid, 1, 1);
        {
            let migration = sessions.begin_migration(&sid, &user_id, 1).unwrap();
            let (_c1_in_tx, c1_in_rx) = tokio::sync::mpsc::unbounded_channel();
            let (c1_out_tx, mut c1_out_rx) = tokio::sync::mpsc::unbounded_channel();
            let res = controller
                .accept_resumed_carrier_with_commit(
                    ChanRead(c1_in_rx),
                    ChanWrite(c1_out_tx),
                    token1,
                    Box::new(move || {
                        drop(migration);
                        false
                    }),
                )
                .await;
            assert!(res.is_err());
            assert!(
                c1_out_rx.try_recv().is_err(),
                "peer must receive ZERO ResumeAck when on_commit returns false"
            );
        }
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(controller.state(), ContinuityState::Connected { epoch: 0 });
        assert_eq!(controller.buffered_bytes(), ring_before);

        // Advance past orphan_ttl -> live old carrier MUST NOT be evicted and still forwards data!
        let after_ttl = std::time::Instant::now() + Duration::from_secs(60);
        assert_eq!(sessions.prune_orphans_at(after_ttl), 0);
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Active));
        c0_in_tx
            .send(Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: bytes::Bytes::from_static(b"carrier0-alive-post-ttl"),
            })
            .unwrap();
        let got0 = tokio::time::timeout(Duration::from_secs(2), cr.read_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got0.payload.as_ref(), b"carrier0-alive-post-ttl");

        // 3. Active-session migration where old carrier DOES stop then `write_frame(ResumeAck)` fails:
        //    registry MUST enter `Detached` at epoch 0 and retry cleanly at epoch 1!
        {
            let migration = sessions.begin_migration(&sid, &user_id, 1).unwrap();
            let (hooks, _) = migration.into_swap_hooks();
            let (_c2_in_tx, c2_in_rx) = tokio::sync::mpsc::unbounded_channel();
            let res = controller
                .accept_resumed_carrier_with_hooks(ChanRead(c2_in_rx), FailWrite, token1, hooks)
                .await;
            assert!(res.is_err());
        }
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(sessions.session_active_epoch(&sid), Some(0));
        assert_eq!(
            controller.state(),
            ContinuityState::WaitingForCarrier { epoch: 0 }
        );
        assert_eq!(controller.buffered_bytes(), ring_before);

        // 4. Retry real migration at epoch 1 succeeds cleanly once!
        let migration_ok = sessions.begin_migration(&sid, &user_id, 1).unwrap();
        let (hooks_ok, _) = migration_ok.into_swap_hooks();
        let (c3_in_tx, c3_in_rx) = tokio::sync::mpsc::unbounded_channel();
        let (c3_out_tx, mut c3_out_rx) = tokio::sync::mpsc::unbounded_channel();
        controller
            .accept_resumed_carrier_with_hooks(
                ChanRead(c3_in_rx),
                ChanWrite(c3_out_tx),
                token1,
                hooks_ok,
            )
            .await
            .expect("retry epoch-1 migration must succeed once");
        assert_eq!(sessions.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(sessions.session_active_epoch(&sid), Some(1));
        assert_eq!(sessions.active_orphans(), 0);
        assert_eq!(controller.epoch(), 1);
        assert_eq!(controller.buffered_bytes(), 0);
        let ack_f = tokio::time::timeout(Duration::from_secs(2), c3_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ack = ResumeAckPayload::decode(&ack_f.payload).unwrap();
        assert!(ack.accepted && ack.epoch == 1);

        drop((c0_in_tx, c3_in_tx));
        controller.close().await;
    }

    #[tokio::test]
    async fn r5_r405_udp_pre_open_and_post_open_preserves_zero_length_datagram() {
        use leshiy_core::{
            frame::Frame,
            mux::{Mux, Role},
            transport::{FrameRead, FrameWrite},
            version::{CAP_DATAGRAM, CAP_FLOWCONTROL, Hello},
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

        struct EchoUdp {
            sent_packets: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
            sent_notify: Arc<tokio::sync::Notify>,
            echo_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
            echo_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
        }
        #[async_trait::async_trait]
        impl crate::egress::UdpEgress for EchoUdp {
            async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
                let pkt = buf.to_vec();
                self.sent_packets.lock().unwrap().push(pkt.clone());
                let _ = self.echo_tx.send(pkt);
                self.sent_notify.notify_waiters();
                Ok(buf.len())
            }
            async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
                let mut rx = self.echo_rx.lock().await;
                let Some(pkt) = rx.recv().await else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "udp closed",
                    ));
                };
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok(pkt.len())
            }
        }

        struct GatedUdpEgress {
            dial_gate: Arc<tokio::sync::Notify>,
            sent_packets: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
            sent_notify: Arc<tokio::sync::Notify>,
        }
        #[async_trait::async_trait]
        impl Egress for GatedUdpEgress {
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
                self.dial_gate.notified().await;
                let (echo_tx, echo_rx) = tokio::sync::mpsc::unbounded_channel();
                Ok(Box::new(EchoUdp {
                    sent_packets: self.sent_packets.clone(),
                    sent_notify: self.sent_notify.clone(),
                    echo_tx,
                    echo_rx: tokio::sync::Mutex::new(echo_rx),
                }))
            }
        }

        let sid = [0xF5u8; 8];
        let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_DATAGRAM);

        let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let (a, b) = tokio::join!(
            Mux::start(ChanReader(a_rx), ChanWriter(b_tx), hello, Role::Client),
            Mux::start(ChanReader(b_rx), ChanWriter(a_tx), hello, Role::Server),
        );
        let mut a = a.unwrap();
        let mut b = b.unwrap();

        let cli = a.open_datagram("198.51.100.53:53").await.unwrap();
        let mut srv = b.accept().await.unwrap();

        let dial_gate = Arc::new(tokio::sync::Notify::new());
        let sent_packets = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sent_notify = Arc::new(tokio::sync::Notify::new());
        let budget = PreOpenBudget::new(MAX_SESSION_PRE_OPEN_BYTES, MAX_SESSION_PRE_OPEN_CHUNKS);
        let (rev_tx, rev_rx) = tokio::sync::watch::channel(false);
        let cl_rx = b.closed_receiver();

        let relay_task = tokio::spawn({
            let store = store.clone();
            let budget = budget.clone();
            let egress: Arc<dyn Egress> = Arc::new(GatedUdpEgress {
                dial_gate: dial_gate.clone(),
                sent_packets: sent_packets.clone(),
                sent_notify: sent_notify.clone(),
            });
            async move {
                relay_datagram_with_revocation(
                    &mut srv,
                    sid,
                    UserLimits {
                        up: None,
                        down: None,
                    },
                    store,
                    egress,
                    &NOOP_METRICS,
                    Duration::from_secs(5),
                    &budget,
                    &rev_tx,
                    rev_rx,
                    cl_rx,
                )
                .await
            }
        });

        // 1. Send [empty, non-empty] BEFORE dial completes -> 0-byte UDP datagram MUST be preserved
        //    and counted as 1 chunk (0 bytes) in PreOpenBudget!
        cli.send(bytes::Bytes::new()).await.unwrap();
        cli.send(bytes::Bytes::from_static(b"pre-open-udp"))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while budget.used_chunks() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both pre-open UDP datagrams (including 0-byte) must be buffered");
        assert_eq!(budget.used_chunks(), 2);
        assert_eq!(budget.used_bytes(), b"pre-open-udp".len());

        // Complete UDP egress open -> both pre-open packets flush and echo back in exact order!
        dial_gate.notify_one();
        let echo1 = tokio::time::timeout(Duration::from_secs(2), cli.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        let echo2 = tokio::time::timeout(Duration::from_secs(2), cli.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo1, Some(bytes::Bytes::new()));
        assert_eq!(echo2, Some(bytes::Bytes::from_static(b"pre-open-udp")));
        assert_eq!(budget.used_chunks(), 0);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(budget.reserved_chunks(), 0);

        // 2. Send [empty, non-empty] AFTER dial completes -> identical preservation!
        cli.send(bytes::Bytes::new()).await.unwrap();
        cli.send(bytes::Bytes::from_static(b"post-open-udp"))
            .await
            .unwrap();
        let echo3 = tokio::time::timeout(Duration::from_secs(2), cli.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        let echo4 = tokio::time::timeout(Duration::from_secs(2), cli.recv_chunk())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo3, Some(bytes::Bytes::new()));
        assert_eq!(echo4, Some(bytes::Bytes::from_static(b"post-open-udp")));

        let recorded = sent_packets.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                Vec::new(),
                b"pre-open-udp".to_vec(),
                Vec::new(),
                b"post-open-udp".to_vec(),
            ],
            "UDP egress must receive exact [empty, non-empty] both pre-open and post-open"
        );

        cli.close().await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("UDP relay exits cleanly on client close")
            .unwrap()
            .unwrap();
        drop((a, b));
    }
}
