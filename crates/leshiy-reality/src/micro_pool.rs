//! Server-side [`SessionRegistry`] and client-side `<14 KiB` Micro-Session Pool built on
//! top of [`leshiy_core::continuity::ContinuityTransport`].
//!
//! ## Wire protocol for Session Continuity over REALITY
//!
//! After the REALITY TLS 1.3 handshake completes (and the server emits post-handshake
//! `NewSessionTicket` records, transparently skipped by [`crate::tunnel::TlsFrameReader`]):
//!
//! - **Legacy / non-resumable clients** (`connect_reality`, `connect_reality_with_options`):
//!   the client's first mux frame is [`FrameType::Hello`], and the server runs a normal
//!   single-carrier [`Mux`].
//! - **Resumable / micro-pool initial connection (`epoch == 0`)**:
//!   the client generates a random 128-bit [`SessionId`], derives
//!   `resume_key = derive_resume_key(&server_public, &short_id, session_id)`, and sends a
//!   signed [`FrameType::Resume`] frame with `epoch = 0, last_recv_seq = 0`. The server
//!   verifies the HMAC, registers a new [`ContinuityTransport`] in [`SessionRegistry`],
//!   replies with [`FrameType::ResumeAck`] (`epoch = 0, accepted = true`), and starts the
//!   [`Mux`] over that [`ContinuityTransport`].
//! - **Carrier migration / micro-pool rotation (`epoch >= 1`)**:
//!   the client dials a fresh REALITY TLS 1.3 connection (optionally rotating SNI from
//!   `sni_pool`) and calls [`ContinuityController::swap_carrier`], which sends
//!   [`FrameType::Resume`] (`epoch >= 1`). The server authenticates the REALITY handshake,
//!   verifies that the authenticated `short_id` owns `token.session_id` in
//!   [`SessionRegistry`], and calls [`ContinuityController::accept_resumed_carrier`],
//!   seamlessly moving the live [`Mux`] onto the new TCP/TLS carrier with zero stream drops.

use crate::client::{
    ClientDialOptions, RealityConn, client_hello_version, connect_server, handshake_reality_halves,
};
use crate::config::ClientAuthConfig;
use crate::error::{RealityError, Result};
use crate::tunnel::{TlsFrameReader, TlsFrameWriter};
use bytes::Bytes;
use hkdf::Hkdf;
use leshiy_core::continuity::{
    ContinuityConfig, ContinuityController, ContinuityState, ContinuityTransport, ResumeAckPayload,
    ResumeToken, SessionId,
};
use leshiy_core::frame::{Frame, FrameType, base_type};
use leshiy_core::mux::{Mux, MuxOptions, Role};
use leshiy_core::transport::{FrameRead, FrameWrite};
use sha2::Sha256;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Notify;
use zeroize::Zeroizing;

const RESUME_KEY_INFO: &[u8] = b"leshiy-aegis-session-resume-v1";
/// Per-frame TLS 1.3 wire overhead: 5B TLS record header + 5B Leshiy frame header +
/// 1B inner content type (`0x17`) + 16B AEAD tag = 27 bytes.
const TLS_APP_RECORD_OVERHEAD: usize = 27;
/// Handshake timeout for the initial `epoch == 0` continuity registration exchange.
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Default upper bound on concurrent live continuity sessions tracked by [`SessionRegistry`].
pub const DEFAULT_MAX_SESSIONS: usize = 4096;
/// Maximum TCP `Data` frame payload size used on micro-pool carriers so no single frame can
/// exceed a `<14 KiB` connection budget (TSPU 16 KiB freeze threshold).
pub const MICRO_POOL_MAX_DATA_CHUNK: usize = 2048;

/// Deterministically derive the 32-byte Session Continuity HMAC key shared by client and
/// server for a given `(server_public, short_id, session_id)` triple.
///
/// Formula:
/// `HKDF-SHA256(salt = session_id, ikm = server_public || short_id, info = "leshiy-aegis-session-resume-v1")`
///
/// Because both ends already hold `server_public` (derived from `static_secret` on the server),
/// `short_id` (authenticated by REALITY's ClientHello AEAD and authorized by `UserStore`),
/// and `session_id` (carried inside [`ResumeToken`]), subsequent carrier migrations do not
/// need to persist any ephemeral key material from the first TLS handshake.
pub fn derive_resume_key(
    server_public: &[u8; 32],
    short_id: &[u8; 8],
    session_id: SessionId,
) -> [u8; 32] {
    let mut ikm = Zeroizing::new([0u8; 40]);
    ikm[..32].copy_from_slice(server_public);
    ikm[32..40].copy_from_slice(short_id);
    let hk = Hkdf::<Sha256>::new(Some(session_id.as_bytes()), &ikm[..]);
    let mut out = [0u8; 32];
    hk.expand(RESUME_KEY_INFO, &mut out)
        .expect("32 is a valid HKDF-SHA256 output length");
    out
}

struct SessionEntry {
    short_id: [u8; 8],
    controller: ContinuityController,
}

/// Thread-safe server registry mapping live [`SessionId`]s to their [`ContinuityController`]s,
/// bounded by `max_sessions` with automatic pruning of closed sessions.
#[derive(Clone)]
pub struct SessionRegistry {
    inner: Arc<Mutex<HashMap<SessionId, SessionEntry>>>,
    max_sessions: usize,
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionRegistry {
    /// Create a registry with [`DEFAULT_MAX_SESSIONS`] capacity.
    pub fn new() -> Self {
        Self::with_max_sessions(DEFAULT_MAX_SESSIONS)
    }

    /// Create a registry bounded to at most `max_sessions` concurrent live sessions.
    pub fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            max_sessions,
        }
    }

    /// Register a newly established continuity session owned by `short_id`.
    ///
    /// Prunes closed sessions first. Returns `false` if `session_id` already exists or the
    /// registry is still at `max_sessions` after pruning.
    pub fn register(
        &self,
        session_id: SessionId,
        short_id: [u8; 8],
        controller: ContinuityController,
    ) -> bool {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        if map.contains_key(&session_id) || map.len() >= self.max_sessions {
            return false;
        }
        map.insert(
            session_id,
            SessionEntry {
                short_id,
                controller,
            },
        );
        true
    }

    /// Look up a live session's [`ContinuityController`], verifying that it belongs to
    /// `short_id` (prevents cross-user session hijacking). Closed entries are pruned on hit.
    pub fn get_for_user(
        &self,
        session_id: &SessionId,
        short_id: &[u8; 8],
    ) -> Option<ContinuityController> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(session_id)?;
        if entry.controller.state() == ContinuityState::Closed {
            map.remove(session_id);
            return None;
        }
        if &entry.short_id != short_id {
            return None;
        }
        Some(entry.controller.clone())
    }

    /// Look up a live session's [`ContinuityController`] by `session_id`.
    pub fn get(&self, session_id: &SessionId) -> Option<ContinuityController> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(session_id)?;
        if entry.controller.state() == ContinuityState::Closed {
            map.remove(session_id);
            return None;
        }
        Some(entry.controller.clone())
    }

    /// Remove a session from the registry.
    pub fn remove(&self, session_id: &SessionId) -> Option<ContinuityController> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(session_id).map(|e| e.controller)
    }

    /// Drop all entries whose [`ContinuityController`] has reached [`ContinuityState::Closed`].
    /// Returns the number of pruned entries.
    pub fn prune_closed(&self) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = map.len();
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        before - map.len()
    }

    /// Current number of entries in the registry (pruning closed sessions first).
    pub fn len(&self) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        map.len()
    }

    /// Returns `true` when no live sessions are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Configuration for the `<14 KiB` client-side Micro-Session Pool ([`connect_reality_micro_pool`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicroPoolConfig {
    /// Maximum wire bytes transferred on a single REALITY TCP connection before proactively
    /// rotating to a fresh connection (default: `12 * 1024` — safely under TSPU's 16 KiB
    /// mid-stream freeze threshold even including TLS handshake overhead).
    pub max_bytes_per_conn: usize,
    /// Maximum TLS application-data records transferred on a single REALITY TCP connection
    /// before rotating (default: `16`).
    pub max_records_per_conn: usize,
    /// Minimum spacing between successive carrier dials to avoid burst-dial signatures
    /// (default: `450ms`).
    pub min_dial_pacing: Duration,
    /// Multi-SNI pool rotated across successive REALITY connections. When empty, falls back
    /// to `[cfg.sni]`.
    pub sni_pool: Vec<String>,
}

impl Default for MicroPoolConfig {
    fn default() -> Self {
        Self {
            max_bytes_per_conn: 12 * 1024,
            max_records_per_conn: 16,
            min_dial_pacing: Duration::from_millis(450),
            sni_pool: Vec::new(),
        }
    }
}

/// Shared byte and TLS-record accounting state for one REALITY carrier.
pub struct CarrierMeter {
    wire_bytes: AtomicUsize,
    frame_bytes: AtomicUsize,
    records: AtomicUsize,
    non_control_records: AtomicUsize,
    max_bytes: usize,
    max_records: usize,
    exhausted: AtomicBool,
    rotate_notify: Notify,
}

impl CarrierMeter {
    /// Create a fresh meter enforcing `max_bytes` and `max_records` on a carrier.
    pub fn new(max_bytes: usize, max_records: usize) -> Arc<Self> {
        Arc::new(Self {
            wire_bytes: AtomicUsize::new(0),
            frame_bytes: AtomicUsize::new(0),
            records: AtomicUsize::new(0),
            non_control_records: AtomicUsize::new(0),
            max_bytes: max_bytes.max(1),
            max_records: max_records.max(1),
            exhausted: AtomicBool::new(false),
            rotate_notify: Notify::new(),
        })
    }

    /// Record raw wire bytes observed directly on the underlying TCP socket (handshake,
    /// post-handshake NSTs, and TLS records).
    ///
    /// Also triggers rotation immediately if `wire_bytes` reaches `max_bytes` while reading
    /// a TLS record — guaranteeing instant recovery even if a TSPU middlebox freezes a TCP
    /// connection mid-record before `read_record` finishes.
    pub fn add_wire_bytes(&self, n: usize) {
        let total = self
            .wire_bytes
            .fetch_add(n, Ordering::AcqRel)
            .saturating_add(n);
        if self.non_control_records.load(Ordering::Acquire) > 0 && total >= self.max_bytes {
            self.mark_exhausted();
        }
    }

    /// Total bytes accounted on this carrier (exact TCP wire bytes when backed by a counting
    /// socket, or estimated TLS record wire bytes when used standalone).
    pub fn total_bytes(&self) -> usize {
        self.wire_bytes
            .load(Ordering::Acquire)
            .max(self.frame_bytes.load(Ordering::Acquire))
    }

    /// Total application frames observed (TX + RX) on this carrier.
    pub fn total_records(&self) -> usize {
        self.records.load(Ordering::Acquire)
    }

    /// Returns `true` once this carrier has reached its byte or record budget.
    pub fn is_exhausted(&self) -> bool {
        self.exhausted.load(Ordering::Acquire)
    }

    /// Wait until this carrier signals that it is ready to rotate.
    pub async fn notified(&self) {
        self.rotate_notify.notified().await;
    }

    fn mark_exhausted(&self) {
        if !self.exhausted.swap(true, Ordering::AcqRel) {
            self.rotate_notify.notify_one();
        }
    }

    fn should_pause_before_write(&self, next_wire_len: usize) -> bool {
        // Always permit at least one non-control frame per carrier so forward progress is
        // guaranteed even if the TLS handshake consumed most of a small test budget.
        if self.non_control_records.load(Ordering::Acquire) == 0 {
            return false;
        }
        if self.exhausted.load(Ordering::Acquire) {
            return true;
        }
        let projected = self.total_bytes().saturating_add(next_wire_len);
        let recs = self.records.load(Ordering::Acquire);
        projected > self.max_bytes || recs >= self.max_records
    }

    fn should_pause_before_read(&self) -> bool {
        self.non_control_records.load(Ordering::Acquire) > 0
            && self.exhausted.load(Ordering::Acquire)
    }

    fn record_frame(&self, wire_len: usize, is_ctrl: bool) {
        let new_fb = self
            .frame_bytes
            .fetch_add(wire_len, Ordering::AcqRel)
            .saturating_add(wire_len);
        let recs = self
            .records
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let non_ctrl = if is_ctrl {
            self.non_control_records.load(Ordering::Acquire)
        } else {
            self.non_control_records
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1)
        };
        let total = self.wire_bytes.load(Ordering::Acquire).max(new_fb);
        if non_ctrl > 0 && (total >= self.max_bytes || recs >= self.max_records) {
            self.mark_exhausted();
        }
    }
}

fn is_continuity_control_frame(ftype: u8) -> bool {
    let bt = base_type(ftype);
    bt == FrameType::Resume as u8
        || bt == FrameType::ResumeAck as u8
        || bt == FrameType::Hello as u8
}

/// [`FrameRead`] wrapper metering inbound bytes and records on a single REALITY carrier.
///
/// Once the carrier reaches its [`CarrierMeter`] budget (after delivering at least one
/// non-control frame), signals rotation and pauses further reads so `swap_carrier` can
/// cleanly retire the old TCP connection before crossing the 16 KiB threshold.
pub struct MeteredFrameRead<R> {
    inner: R,
    meter: Arc<CarrierMeter>,
}

impl<R> MeteredFrameRead<R> {
    pub fn new(inner: R, meter: Arc<CarrierMeter>) -> Self {
        Self { inner, meter }
    }

    pub fn meter(&self) -> &Arc<CarrierMeter> {
        &self.meter
    }
}

impl<R: FrameRead + Send> FrameRead for MeteredFrameRead<R> {
    async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
        if self.meter.should_pause_before_read() {
            std::future::pending::<()>().await;
        }
        let frame = self.inner.read_frame().await?;
        let is_ctrl = is_continuity_control_frame(frame.ftype);
        let wire_len = TLS_APP_RECORD_OVERHEAD + frame.payload.len();
        self.meter.record_frame(wire_len, is_ctrl);
        Ok(frame)
    }
}

/// [`FrameWrite`] wrapper metering outbound bytes and records on a single REALITY carrier.
///
/// Before writing a non-control frame that would push the carrier past `max_bytes_per_conn`
/// or `max_records_per_conn`, triggers rotation and pauses the write so the frame stays
/// safely buffered in `ContinuityTransport`'s `RetransmitRing` and is sent first on the
/// freshly dialed replacement carrier.
pub struct MeteredFrameWrite<W> {
    inner: W,
    meter: Arc<CarrierMeter>,
}

impl<W> MeteredFrameWrite<W> {
    pub fn new(inner: W, meter: Arc<CarrierMeter>) -> Self {
        Self { inner, meter }
    }

    pub fn meter(&self) -> &Arc<CarrierMeter> {
        &self.meter
    }
}

impl<W: FrameWrite + Send> FrameWrite for MeteredFrameWrite<W> {
    async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
        let is_ctrl = is_continuity_control_frame(frame.ftype);
        let wire_len = TLS_APP_RECORD_OVERHEAD + frame.payload.len();
        if !is_ctrl && self.meter.should_pause_before_write(wire_len) {
            self.meter.mark_exhausted();
            std::future::pending::<()>().await;
        }
        self.inner.write_frame(frame).await?;
        self.meter.record_frame(wire_len, is_ctrl);
        Ok(())
    }
}

/// [`FrameWrite`] adapter that splits oversized TCP [`FrameType::Data`] frames into
/// `<= max_chunk` zero-copy slices before they enter [`ContinuityTransport`].
///
/// Guarantees that every sequenced `Data` frame fits comfortably inside a single
/// `<14 KiB` micro-session carrier budget. Non-`Data` frames pass through untouched.
pub struct ChunkingFrameWriter<W> {
    inner: W,
    max_chunk: usize,
}

impl<W> ChunkingFrameWriter<W> {
    pub fn new(inner: W, max_chunk: usize) -> Self {
        Self {
            inner,
            max_chunk: max_chunk.max(1),
        }
    }
}

impl<W: FrameWrite + Send> FrameWrite for ChunkingFrameWriter<W> {
    async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
        if base_type(frame.ftype) == FrameType::Data as u8 && frame.payload.len() > self.max_chunk {
            let mut offset = 0usize;
            while offset < frame.payload.len() {
                let end = (offset + self.max_chunk).min(frame.payload.len());
                let slice = Frame {
                    stream_id: frame.stream_id,
                    ftype: frame.ftype,
                    payload: frame.payload.slice(offset..end),
                };
                self.inner.write_frame(&slice).await?;
                offset = end;
            }
            return Ok(());
        }
        self.inner.write_frame(frame).await
    }
}

struct CountingRead<R> {
    inner: R,
    meter: Arc<CarrierMeter>,
}

impl<R: AsyncRead + Unpin> AsyncRead for CountingRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                self.meter.add_wire_bytes(delta);
            }
        }
        poll
    }
}

struct CountingWrite<W> {
    inner: W,
    meter: Arc<CarrierMeter>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CountingWrite<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            self.meter.add_wire_bytes(n);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Dial a fresh authenticated REALITY TLS 1.3 carrier without starting a [`Mux`].
///
/// Intended for external supervisors (such as `leshiy-client`) that pass the returned
/// halves directly into [`ContinuityController::swap_carrier`] on carrier drop,
/// Wi-Fi↔4G handover, or QUIC↔TCP fallback.
pub async fn dial_reality_carrier(
    server_addr: &str,
    cfg: &ClientAuthConfig,
    opts: &ClientDialOptions,
) -> Result<(
    TlsFrameReader<OwnedReadHalf>,
    TlsFrameWriter<OwnedWriteHalf>,
)> {
    let sock = connect_server(server_addr)
        .await
        .map_err(RealityError::Io)?;
    sock.set_nodelay(true).ok();
    let (cr, cw) = sock.into_split();
    handshake_reality_halves(cr, cw, cfg, opts).await
}

type MeteredRealityReader = MeteredFrameRead<TlsFrameReader<CountingRead<OwnedReadHalf>>>;
type MeteredRealityWriter = MeteredFrameWrite<TlsFrameWriter<CountingWrite<OwnedWriteHalf>>>;

async fn dial_metered_carrier(
    server_addr: &str,
    cfg: &ClientAuthConfig,
    opts: &ClientDialOptions,
    pool: &MicroPoolConfig,
) -> Result<(
    MeteredRealityReader,
    MeteredRealityWriter,
    Arc<CarrierMeter>,
)> {
    let sock = connect_server(server_addr)
        .await
        .map_err(RealityError::Io)?;
    sock.set_nodelay(true).ok();
    let meter = CarrierMeter::new(pool.max_bytes_per_conn, pool.max_records_per_conn);
    let (cr, cw) = sock.into_split();
    let cr = CountingRead {
        inner: cr,
        meter: meter.clone(),
    };
    let cw = CountingWrite {
        inner: cw,
        meter: meter.clone(),
    };
    let (tr, tw) = handshake_reality_halves(cr, cw, cfg, opts).await?;
    Ok((
        MeteredFrameRead::new(tr, meter.clone()),
        MeteredFrameWrite::new(tw, meter.clone()),
        meter,
    ))
}

/// Perform the initial `epoch == 0` Session Continuity registration handshake on a fresh
/// REALITY carrier before handing it to [`ContinuityTransport`].
async fn register_continuity_session<R, W>(
    reader: &mut R,
    writer: &mut W,
    session_id: SessionId,
    resume_key: &[u8; 32],
) -> Result<()>
where
    R: FrameRead + Send,
    W: FrameWrite + Send,
{
    let token = ResumeToken::sign(resume_key, session_id, 0, 0);
    let frame = Frame {
        stream_id: 0,
        ftype: FrameType::Resume as u8,
        payload: Bytes::from(token.encode()),
    };
    tokio::time::timeout(REGISTRATION_TIMEOUT, async {
        writer
            .write_frame(&frame)
            .await
            .map_err(|e| RealityError::Malformed(format!("continuity register write: {e}")))?;
        loop {
            let reply = reader
                .read_frame()
                .await
                .map_err(|e| RealityError::Malformed(format!("continuity register read: {e}")))?;
            let bt = base_type(reply.ftype);
            if bt == FrameType::Padding as u8 || bt == FrameType::MigrateHint as u8 {
                continue;
            }
            if bt != FrameType::ResumeAck as u8 {
                return Err(RealityError::Malformed(format!(
                    "expected ResumeAck for epoch 0 registration, got frame type {bt}"
                )));
            }
            let ack = ResumeAckPayload::decode(&reply.payload)
                .map_err(|e| RealityError::Malformed(e.to_string()))?;
            if ack.session_id != session_id || ack.epoch != 0 || !ack.accepted {
                return Err(RealityError::Malformed(format!(
                    "server rejected continuity session registration (accepted={}, epoch={})",
                    ack.accepted, ack.epoch
                )));
            }
            return Ok(());
        }
    })
    .await
    .map_err(|_| RealityError::Malformed("continuity registration timed out".into()))?
}

/// Connect to the REALITY server over a [`ContinuityTransport`], returning both the
/// [`RealityConn`] and its [`ContinuityController`].
///
/// An external supervisor (e.g. `leshiy-client`) can keep the [`ContinuityController`] and
/// call [`ContinuityController::swap_carrier`] with a carrier from [`dial_reality_carrier`]
/// (or another transport such as QUIC) on link loss, Wi-Fi↔4G roaming, or transport fallback
/// without tearing down any active mux streams.
pub async fn connect_reality_resumable(
    server_addr: &str,
    cfg: ClientAuthConfig,
    opts: ClientDialOptions,
) -> Result<(RealityConn, ContinuityController)> {
    let session_id = SessionId::generate();
    let resume_key = derive_resume_key(&cfg.server_public, &cfg.short_id, session_id);

    let (mut tr, mut tw) = dial_reality_carrier(server_addr, &cfg, &opts).await?;
    register_continuity_session(&mut tr, &mut tw, session_id, &resume_key).await?;

    let cont_cfg = ContinuityConfig::new(session_id, resume_key, Role::Client);
    let (cont_r, cont_w, controller) = ContinuityTransport::new(tr, tw, cont_cfg).into_parts();

    let mux_opts = if opts.aegis_mux {
        MuxOptions::aegis_default()
    } else {
        MuxOptions::default()
    };
    let started = Mux::start_with_options(
        cont_r,
        cont_w,
        client_hello_version(),
        Role::Client,
        mux_opts,
    )
    .await
    .map_err(|e| RealityError::Malformed(e.to_string()))?;

    Ok((RealityConn::from_mux(started), controller))
}

/// Connect to the REALITY server using a `<14 KiB` Micro-Session Pool layered over
/// [`ContinuityTransport`].
///
/// A background rotator monitors the active carrier's wire bytes and TLS record count.
/// Before reaching `pool.max_bytes_per_conn` (default 12 KiB) or `pool.max_records_per_conn`
/// (default 16) — or immediately if the underlying carrier drops — it respects
/// `pool.min_dial_pacing`, rotates across `pool.sni_pool`, dials a fresh REALITY TCP
/// connection, swaps the carrier via [`ContinuityController::swap_carrier`], and cleanly
/// retires the old TCP socket before hitting TSPU's 16 KiB connection freeze threshold.
pub async fn connect_reality_micro_pool(
    server_addr: &str,
    cfg: ClientAuthConfig,
    opts: ClientDialOptions,
    pool: MicroPoolConfig,
) -> Result<RealityConn> {
    let sni_list: Vec<String> = {
        let mut v: Vec<String> = pool
            .sni_pool
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if v.is_empty() {
            v.push(cfg.sni.clone());
        }
        v
    };

    let session_id = SessionId::generate();
    let resume_key = derive_resume_key(&cfg.server_public, &cfg.short_id, session_id);

    let mut initial_cfg = cfg.clone();
    initial_cfg.sni = sni_list[0].clone();

    let (mut metered_r, mut metered_w, initial_meter) =
        dial_metered_carrier(server_addr, &initial_cfg, &opts, &pool).await?;
    register_continuity_session(&mut metered_r, &mut metered_w, session_id, &resume_key).await?;

    let cont_cfg = ContinuityConfig::new(session_id, resume_key, Role::Client);
    let (cont_r, cont_w, controller) =
        ContinuityTransport::new(metered_r, metered_w, cont_cfg).into_parts();

    let chunk_limit = (pool.max_bytes_per_conn / 4).clamp(512, MICRO_POOL_MAX_DATA_CHUNK);
    let chunked_w = ChunkingFrameWriter::new(cont_w, chunk_limit);

    let mux_opts = if opts.aegis_mux {
        MuxOptions::aegis_default()
    } else {
        MuxOptions::default()
    };
    let started = Mux::start_with_options(
        cont_r,
        chunked_w,
        client_hello_version(),
        Role::Client,
        mux_opts,
    )
    .await
    .map_err(|e| RealityError::Malformed(e.to_string()))?;

    let conn = RealityConn::from_mux(started);
    let mut mux_closed = conn.closed_receiver();
    let server_addr = server_addr.to_string();

    tokio::spawn(async move {
        let mut sni_idx: usize = 1;
        let mut last_dial = tokio::time::Instant::now();
        let mut active_meter = initial_meter;
        let mut state_rx = controller.state_receiver();

        loop {
            if *mux_closed.borrow() || *state_rx.borrow() == ContinuityState::Closed {
                break;
            }

            let need_rotate = if active_meter.is_exhausted()
                || matches!(
                    *state_rx.borrow(),
                    ContinuityState::WaitingForCarrier { .. }
                ) {
                true
            } else {
                tokio::select! {
                    biased;
                    _ = mux_closed.wait_for(|c| *c) => false,
                    res = state_rx.changed() => {
                        if res.is_err() {
                            false
                        } else {
                            matches!(*state_rx.borrow(), ContinuityState::WaitingForCarrier { .. })
                        }
                    }
                    _ = active_meter.notified() => true,
                }
            };

            if !need_rotate {
                if *mux_closed.borrow() || *state_rx.borrow() == ContinuityState::Closed {
                    break;
                }
                continue;
            }

            let elapsed = last_dial.elapsed();
            if elapsed < pool.min_dial_pacing {
                let wait = pool.min_dial_pacing - elapsed;
                tokio::select! {
                    biased;
                    _ = mux_closed.wait_for(|c| *c) => break,
                    _ = tokio::time::sleep(wait) => {}
                }
            }

            if *mux_closed.borrow() || *state_rx.borrow() == ContinuityState::Closed {
                break;
            }

            let mut next_cfg = cfg.clone();
            next_cfg.sni = sni_list[sni_idx % sni_list.len()].clone();
            sni_idx = sni_idx.wrapping_add(1);
            last_dial = tokio::time::Instant::now();

            match dial_metered_carrier(&server_addr, &next_cfg, &opts, &pool).await {
                Ok((new_r, new_w, new_meter)) => {
                    match controller.swap_carrier(new_r, new_w).await {
                        Ok(()) => {
                            active_meter = new_meter;
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "micro-pool carrier swap failed");
                            if *state_rx.borrow() == ContinuityState::Closed {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "micro-pool redial failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }

        controller.close().await;
    });

    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    struct ChanRead(mpsc::UnboundedReceiver<Frame>);
    impl FrameRead for ChanRead {
        async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
            self.0.recv().await.ok_or(leshiy_core::Error::Closed)
        }
    }

    struct ChanWrite(mpsc::UnboundedSender<Frame>);
    impl FrameWrite for ChanWrite {
        async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
            self.0
                .send(frame.clone())
                .map_err(|_| leshiy_core::Error::Closed)
        }
    }

    #[test]
    fn derive_resume_key_is_deterministic_and_domain_separated() {
        let pk = [0x11u8; 32];
        let sid = [1, 2, 3, 4, 5, 6, 7, 8];
        let sess_a = SessionId::from_bytes([0xaa; 16]);
        let sess_b = SessionId::from_bytes([0xbb; 16]);

        let k1 = derive_resume_key(&pk, &sid, sess_a);
        let k2 = derive_resume_key(&pk, &sid, sess_a);
        let k3 = derive_resume_key(&pk, &sid, sess_b);
        let k4 = derive_resume_key(&pk, &[9; 8], sess_a);

        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
    }

    #[test]
    fn micro_pool_config_defaults_match_aegis_spec() {
        let cfg = MicroPoolConfig::default();
        assert_eq!(cfg.max_bytes_per_conn, 12 * 1024);
        assert_eq!(cfg.max_records_per_conn, 16);
        assert_eq!(cfg.min_dial_pacing, Duration::from_millis(450));
        assert!(cfg.sni_pool.is_empty());
    }

    #[tokio::test]
    async fn session_registry_enforces_user_ownership_cap_and_prunes_closed() {
        let reg = SessionRegistry::with_max_sessions(1);
        let sid_a = [1u8; 8];
        let sid_b = [2u8; 8];
        let sess1 = SessionId::generate();
        let sess2 = SessionId::generate();

        let (tx1, rx1) = mpsc::unbounded_channel();
        let t1 = ContinuityTransport::new(
            ChanRead(rx1),
            ChanWrite(tx1),
            ContinuityConfig::new(sess1, [0x42; 32], Role::Server),
        );
        let ctrl1 = t1.controller();

        assert!(reg.register(sess1, sid_a, ctrl1.clone()));
        assert_eq!(reg.len(), 1);
        // Same user finds the controller; a different user cannot hijack it.
        assert!(reg.get_for_user(&sess1, &sid_a).is_some());
        assert!(reg.get_for_user(&sess1, &sid_b).is_none());

        // Cap = 1 rejects a second live session.
        let (tx2, rx2) = mpsc::unbounded_channel();
        let t2 = ContinuityTransport::new(
            ChanRead(rx2),
            ChanWrite(tx2),
            ContinuityConfig::new(sess2, [0x43; 32], Role::Server),
        );
        let ctrl2 = t2.controller();
        assert!(!reg.register(sess2, sid_b, ctrl2.clone()));

        // Closing sess1 lets the registry auto-prune it and accept sess2.
        let mut st = ctrl1.state_receiver();
        ctrl1.close().await;
        let _ = st.wait_for(|s| *s == ContinuityState::Closed).await;
        assert!(reg.register(sess2, sid_b, ctrl2.clone()));
        assert_eq!(reg.len(), 1);
        ctrl2.close().await;
        drop((t1, t2));
    }

    #[tokio::test]
    async fn chunking_frame_writer_splits_large_data_frames_only() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut w = ChunkingFrameWriter::new(ChanWrite(tx), 100);

        let payload = vec![0x5au8; 250];
        w.write_frame(&Frame {
            stream_id: 3,
            ftype: FrameType::Data as u8,
            payload: Bytes::from(payload.clone()),
        })
        .await
        .unwrap();

        // Non-Data frame > 100 bytes passes through untouched.
        w.write_frame(&Frame {
            stream_id: 4,
            ftype: FrameType::Datagram as u8,
            payload: Bytes::from(vec![0x77u8; 180]),
        })
        .await
        .unwrap();

        let mut reassembled = Vec::new();
        for expected_len in [100, 100, 50] {
            let f = rx.recv().await.unwrap();
            assert_eq!(f.stream_id, 3);
            assert_eq!(f.ftype, FrameType::Data as u8);
            assert_eq!(f.payload.len(), expected_len);
            reassembled.extend_from_slice(&f.payload);
        }
        assert_eq!(reassembled, payload);

        let dg = rx.recv().await.unwrap();
        assert_eq!(dg.ftype, FrameType::Datagram as u8);
        assert_eq!(dg.payload.len(), 180);
    }

    #[tokio::test]
    async fn metered_writer_signals_rotation_and_pauses_before_exceeding_cap() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let meter = CarrierMeter::new(150, 16);
        let mut mw = MeteredFrameWrite::new(ChanWrite(tx), meter.clone());

        // First frame (80 + 27 = 107B) passes.
        mw.write_frame(&Frame {
            stream_id: 1,
            ftype: FrameType::Data as u8,
            payload: Bytes::from(vec![1u8; 80]),
        })
        .await
        .unwrap();
        assert!(!meter.is_exhausted());
        assert_eq!(rx.recv().await.unwrap().payload.len(), 80);

        // Second frame (80 + 27 = 107B -> projected 214 > 150) triggers rotation and pauses.
        let paused = tokio::time::timeout(
            Duration::from_millis(50),
            mw.write_frame(&Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: Bytes::from(vec![2u8; 80]),
            }),
        )
        .await;
        assert!(paused.is_err(), "write exceeding budget must pause");
        assert!(meter.is_exhausted());
        assert!(
            rx.try_recv().is_err(),
            "second frame must not leak onto old carrier"
        );
    }
}
