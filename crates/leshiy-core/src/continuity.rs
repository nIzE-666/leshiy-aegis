//! Session Continuity Layer ("Неубиваемая нить") for Leshiy-AEGIS.
//!
//! Decouples logical [`crate::mux::Mux`] streams from transient network carriers (TCP/TLS/QUIC).
//! Every sequenced outbound frame is assigned a monotonic `seq: u64` and retained in a bounded
//! [`RetransmitRing`]. When the underlying carrier fails — or is proactively rotated — the
//! [`ContinuityReader`] / [`ContinuityWriter`] pause cleanly instead of tearing down the mux,
//! wait for [`ContinuityController::swap_carrier`] (up to `migrate_timeout`), perform an
//! authenticated `Resume` / `ResumeAck` handshake (HMAC-SHA256 + strictly monotonic `epoch`),
//! retransmit any unacknowledged frames, and continue seamlessly without dropping a single
//! open [`crate::mux::Stream`].

use crate::error::{Error, Result};
use crate::frame::{Frame, FrameType, base_type};
use crate::mux::Role;
use crate::transport::{FrameRead, FrameWrite};
use bytes::Bytes;
use core::fmt;
use core::future::Future;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Byte length of [`SessionId`].
pub const SESSION_ID_LEN: usize = 16;
/// Byte length of a Session Continuity resume MAC key.
pub const RESUME_KEY_LEN: usize = 32;
/// Wire length of an encoded [`ResumeToken`]: `session_id(16) + epoch(4) + last_recv_seq(8) + mac(32)`.
pub const RESUME_TOKEN_LEN: usize = 60;
/// Wire length of an encoded [`ResumeAckPayload`]: `session_id(16) + epoch(4) + peer_last_recv_seq(8) + accepted(1)`.
pub const RESUME_ACK_LEN: usize = 29;
/// Leading sequence number header length of [`SeqEnvelope`].
pub const SEQ_HEADER_LEN: usize = 8;
/// Default [`RetransmitRing`] capacity (512 KiB).
pub const DEFAULT_RING_CAPACITY: usize = 512 * 1024;
/// Default time to wait for a replacement carrier before tearing down the mux.
pub const DEFAULT_MIGRATE_TIMEOUT: Duration = Duration::from_secs(15);
/// Default timeout for the `Resume` / `ResumeAck` exchange on a replacement carrier.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const OUTBOUND_QUEUE_DEPTH: usize = 64;
const INBOUND_QUEUE_DEPTH: usize = 64;

/// 128-bit random identifier for a persistent AEGIS session across carrier migrations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; SESSION_ID_LEN]);

impl SessionId {
    /// Generate a cryptographically random 128-bit session identifier using [`OsRng`].
    pub fn generate() -> Self {
        let mut bytes = [0u8; SESSION_ID_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; SESSION_ID_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SESSION_ID_LEN] {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

fn compute_resume_mac(
    resume_key: &[u8],
    session_id: SessionId,
    epoch: u32,
    last_recv_seq: u64,
) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(resume_key).expect("HMAC-SHA256 accepts any key length");
    mac.update(&session_id.0);
    mac.update(&epoch.to_be_bytes());
    mac.update(&last_recv_seq.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    out
}

/// Authenticated migration token carried in [`FrameType::Resume`].
///
/// Authenticated via `HMAC-SHA256(resume_key, session_id || epoch || last_recv_seq)` and
/// verified in constant time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeToken {
    pub session_id: SessionId,
    pub epoch: u32,
    pub last_recv_seq: u64,
    pub mac: [u8; 32],
}

impl ResumeToken {
    /// Construct and sign a new [`ResumeToken`].
    pub fn sign(resume_key: &[u8], session_id: SessionId, epoch: u32, last_recv_seq: u64) -> Self {
        let mac = compute_resume_mac(resume_key, session_id, epoch, last_recv_seq);
        Self {
            session_id,
            epoch,
            last_recv_seq,
            mac,
        }
    }

    /// Verify the token's HMAC-SHA256 tag in constant time.
    pub fn verify(&self, resume_key: &[u8]) -> bool {
        let expected =
            compute_resume_mac(resume_key, self.session_id, self.epoch, self.last_recv_seq);
        bool::from(expected.ct_eq(&self.mac))
    }

    /// Encode as 60 big-endian bytes: `session_id(16) || epoch(4) || last_recv_seq(8) || mac(32)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESUME_TOKEN_LEN);
        out.extend_from_slice(&self.session_id.0);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.last_recv_seq.to_be_bytes());
        out.extend_from_slice(&self.mac);
        out
    }

    /// Decode from exactly 60 wire bytes.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != RESUME_TOKEN_LEN {
            return Err(Error::Protocol(format!(
                "invalid ResumeToken length: {} (expected {RESUME_TOKEN_LEN})",
                buf.len()
            )));
        }
        let mut sid = [0u8; SESSION_ID_LEN];
        sid.copy_from_slice(&buf[0..16]);
        let epoch = u32::from_be_bytes(buf[16..20].try_into().unwrap());
        let last_recv_seq = u64::from_be_bytes(buf[20..28].try_into().unwrap());
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&buf[28..60]);
        Ok(Self {
            session_id: SessionId(sid),
            epoch,
            last_recv_seq,
            mac,
        })
    }
}

/// Migration acknowledgement payload carried in [`FrameType::ResumeAck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeAckPayload {
    pub session_id: SessionId,
    pub epoch: u32,
    pub peer_last_recv_seq: u64,
    pub accepted: bool,
}

impl ResumeAckPayload {
    /// Encode as 29 big-endian bytes:
    /// `session_id(16) || epoch(4) || peer_last_recv_seq(8) || accepted(1)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESUME_ACK_LEN);
        out.extend_from_slice(&self.session_id.0);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.peer_last_recv_seq.to_be_bytes());
        out.push(u8::from(self.accepted));
        out
    }

    /// Decode from exactly 29 wire bytes.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != RESUME_ACK_LEN {
            return Err(Error::Protocol(format!(
                "invalid ResumeAckPayload length: {} (expected {RESUME_ACK_LEN})",
                buf.len()
            )));
        }
        let mut sid = [0u8; SESSION_ID_LEN];
        sid.copy_from_slice(&buf[0..16]);
        let epoch = u32::from_be_bytes(buf[16..20].try_into().unwrap());
        let peer_last_recv_seq = u64::from_be_bytes(buf[20..28].try_into().unwrap());
        let accepted = match buf[28] {
            0 => false,
            1 => true,
            other => {
                return Err(Error::Protocol(format!(
                    "invalid ResumeAckPayload accepted flag: {other}"
                )));
            }
        };
        Ok(Self {
            session_id: SessionId(sid),
            epoch,
            peer_last_recv_seq,
            accepted,
        })
    }
}

/// Pure binary envelope pairing a monotonic sequence number with a [`Frame`]:
/// `seq (8-byte BE) || frame.encode()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeqEnvelope {
    pub seq: u64,
    pub frame: Frame,
}

impl SeqEnvelope {
    pub fn new(seq: u64, frame: Frame) -> Self {
        Self { seq, frame }
    }

    /// Serialize to `seq.to_be_bytes() || frame.encode()`.
    pub fn encode(&self) -> Vec<u8> {
        let encoded_frame = self.frame.encode();
        let mut out = Vec::with_capacity(SEQ_HEADER_LEN + encoded_frame.len());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&encoded_frame);
        out
    }

    /// Decode from a borrowed slice.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        Self::decode_from_bytes(Bytes::copy_from_slice(buf))
    }

    /// Zero-copy decode from an owned [`Bytes`] buffer.
    pub fn decode_from_bytes(buf: Bytes) -> Result<Self> {
        if buf.len() < SEQ_HEADER_LEN {
            return Err(Error::Protocol(
                "SeqEnvelope shorter than 8-byte seq header".into(),
            ));
        }
        let seq = u64::from_be_bytes(buf[0..SEQ_HEADER_LEN].try_into().unwrap());
        let frame = Frame::decode_from_bytes(buf.slice(SEQ_HEADER_LEN..))?;
        Ok(Self { seq, frame })
    }
}

/// Error returned by [`RetransmitRing::push`] when older entries had to be evicted to respect
/// the byte-capacity ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("retransmit ring overflow (evicted up to seq {evicted_up_to})")]
pub struct RingOverflow {
    /// Highest sequence number that has been evicted due to ring capacity overflow.
    pub evicted_up_to: u64,
}

fn frame_accounting_bytes(frame: &Frame) -> usize {
    // 5-byte frame header + payload length so even empty-payload control frames consume space.
    5 + frame.payload.len()
}

/// Bounded ring buffer retaining outbound `(seq, Frame)` items for lossless retransmission
/// across carrier migrations.
#[derive(Clone, Debug)]
pub struct RetransmitRing {
    entries: VecDeque<SeqEnvelope>,
    total_bytes: usize,
    max_bytes: usize,
    evicted_up_to: u64,
}

impl Default for RetransmitRing {
    fn default() -> Self {
        Self::new(DEFAULT_RING_CAPACITY)
    }
}

impl RetransmitRing {
    /// Create a ring buffer bounded by `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            total_bytes: 0,
            max_bytes,
            evicted_up_to: 0,
        }
    }

    /// Append `(seq, frame)` to the ring.
    ///
    /// If inserting would exceed `max_bytes`, oldest entries are safely evicted until the new
    /// entry fits and `Err(RingOverflow)` is returned so callers are notified that the sliding
    /// window advanced. If a single frame exceeds `max_bytes`, the ring is cleared and
    /// `Err(RingOverflow)` is returned.
    pub fn push(&mut self, seq: u64, frame: Frame) -> std::result::Result<(), RingOverflow> {
        let size = frame_accounting_bytes(&frame);
        if size > self.max_bytes {
            while let Some(old) = self.entries.pop_front() {
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(frame_accounting_bytes(&old.frame));
                self.evicted_up_to = self.evicted_up_to.max(old.seq);
            }
            self.evicted_up_to = self.evicted_up_to.max(seq);
            return Err(RingOverflow {
                evicted_up_to: self.evicted_up_to,
            });
        }

        let mut overflowed = false;
        while self.total_bytes + size > self.max_bytes {
            let Some(old) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self
                .total_bytes
                .saturating_sub(frame_accounting_bytes(&old.frame));
            self.evicted_up_to = self.evicted_up_to.max(old.seq);
            overflowed = true;
        }

        self.total_bytes += size;
        self.entries.push_back(SeqEnvelope::new(seq, frame));

        if overflowed {
            Err(RingOverflow {
                evicted_up_to: self.evicted_up_to,
            })
        } else {
            Ok(())
        }
    }

    /// Discard all buffered frames with `entry.seq <= seq`.
    pub fn ack_up_to(&mut self, seq: u64) {
        while let Some(front) = self.entries.front() {
            if front.seq <= seq {
                let removed = self.entries.pop_front().unwrap();
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(frame_accounting_bytes(&removed.frame));
            } else {
                break;
            }
        }
    }

    /// Return all buffered frames strictly newer than `peer_last_recv_seq`, in sequence order,
    /// ready to be retransmitted after a carrier migration.
    pub fn unacked_since(&self, peer_last_recv_seq: u64) -> Vec<SeqEnvelope> {
        self.entries
            .iter()
            .filter(|env| env.seq > peer_last_recv_seq)
            .cloned()
            .collect()
    }

    /// Returns `true` if at least one unacknowledged frame newer than `peer_last_recv_seq` was
    /// already evicted due to capacity overflow.
    pub fn has_gap_for(&self, peer_last_recv_seq: u64) -> bool {
        peer_last_recv_seq < self.evicted_up_to
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn evicted_up_to(&self) -> u64 {
        self.evicted_up_to
    }
}

/// Boxed `Send` future alias for object-safe frame transport traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe adapter over [`FrameRead`], allowing carriers of different concrete types
/// (TCP Noise, REALITY TLS, QUIC, duplex) to be swapped at runtime.
pub trait DynFrameRead: Send {
    fn read_frame_boxed(&mut self) -> BoxFuture<'_, Result<Frame>>;
}

/// Object-safe adapter over [`FrameWrite`], allowing carriers of different concrete types
/// to be swapped at runtime.
pub trait DynFrameWrite: Send {
    fn write_frame_boxed<'a>(&'a mut self, frame: &'a Frame) -> BoxFuture<'a, Result<()>>;
}

impl<T: FrameRead + Send> DynFrameRead for T {
    fn read_frame_boxed(&mut self) -> BoxFuture<'_, Result<Frame>> {
        Box::pin(self.read_frame())
    }
}

impl<T: FrameWrite + Send> DynFrameWrite for T {
    fn write_frame_boxed<'a>(&'a mut self, frame: &'a Frame) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.write_frame(frame))
    }
}

/// Configuration for [`ContinuityTransport`].
#[derive(Clone)]
pub struct ContinuityConfig {
    pub session_id: SessionId,
    /// Shared secret key authenticating [`ResumeToken`]s via HMAC-SHA256 (zeroized on drop).
    pub resume_key: Zeroizing<[u8; RESUME_KEY_LEN]>,
    pub role: Role,
    /// Byte cap for the outbound [`RetransmitRing`] (default [`DEFAULT_RING_CAPACITY`]).
    pub ring_capacity: usize,
    /// Maximum time to pause waiting for [`ContinuityController::swap_carrier`] after a carrier
    /// drops before tearing down the mux (default [`DEFAULT_MIGRATE_TIMEOUT`]).
    pub migrate_timeout: Duration,
    /// Maximum time allowed for the `Resume` / `ResumeAck` handshake on a new carrier
    /// (default [`DEFAULT_HANDSHAKE_TIMEOUT`]).
    pub handshake_timeout: Duration,
}

impl fmt::Debug for ContinuityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContinuityConfig")
            .field("session_id", &self.session_id)
            .field("resume_key", &"<redacted>")
            .field("role", &self.role)
            .field("ring_capacity", &self.ring_capacity)
            .field("migrate_timeout", &self.migrate_timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl ContinuityConfig {
    pub fn new(session_id: SessionId, resume_key: [u8; RESUME_KEY_LEN], role: Role) -> Self {
        Self {
            session_id,
            resume_key: Zeroizing::new(resume_key),
            role,
            ring_capacity: DEFAULT_RING_CAPACITY,
            migrate_timeout: DEFAULT_MIGRATE_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

/// Observable lifecycle state of a [`ContinuityTransport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinuityState {
    /// Active carrier attached at the given migration `epoch` (`0` = initial carrier).
    Connected { epoch: u32 },
    /// Carrier lost; reader and writer are paused awaiting [`ContinuityController::swap_carrier`].
    WaitingForCarrier { epoch: u32 },
    /// Session terminated (mux closed, controller closed, or `migrate_timeout` expired).
    Closed,
}

/// Shared predicate deciding which frames participate in the reliable continuity sequence.
///
/// Carrier-level control/shaping frames (`Padding`, `Resume`, `ResumeAck`, `MigrateHint`) are
/// ephemeral and NEVER occupy sequence numbers or [`RetransmitRing`] space. Both reader and
/// writer use this exact predicate so `next_seq` and `last_recv_seq` stay in strict lockstep.
fn is_sequenced_frame(ftype: u8) -> bool {
    let bt = base_type(ftype);
    bt != FrameType::Padding as u8
        && bt != FrameType::Resume as u8
        && bt != FrameType::ResumeAck as u8
        && bt != FrameType::MigrateHint as u8
}

/// Read half of a [`ContinuityTransport`]; implements [`FrameRead`] for [`crate::mux::Mux`].
pub struct ContinuityReader {
    in_rx: mpsc::Receiver<Result<Frame>>,
}

impl FrameRead for ContinuityReader {
    async fn read_frame(&mut self) -> Result<Frame> {
        self.in_rx.recv().await.unwrap_or(Err(Error::Closed))
    }
}

/// Write half of a [`ContinuityTransport`]; implements [`FrameWrite`] for [`crate::mux::Mux`].
pub struct ContinuityWriter {
    out_tx: mpsc::Sender<Frame>,
}

impl FrameWrite for ContinuityWriter {
    fn write_frame(&mut self, frame: &Frame) -> impl Future<Output = Result<()>> + Send {
        let owned = frame.clone();
        async move { self.out_tx.send(owned).await.map_err(|_| Error::Closed) }
    }
}

/// Atomic commit callback invoked by the continuity coordinator BEFORE tearing down any live
/// carrier and BEFORE writing `ResumeAck` on the wire (N5 / R4-04).
///
/// Returning `false` aborts activation cleanly with zero wire `ResumeAck`, zero ring ack, zero
/// epoch bump, zero task spawn, and leaves any active carrier intact. Dropping the hook without
/// invoking it allows RAII guards captured inside the closure (such as `MigrationGuard`) to roll
/// back deterministically on cancellation or failure.
pub type SwapCommitHook = Box<dyn FnOnce() -> bool + Send>;

/// Rollback callback invoked if `on_commit` already succeeded and the coordinator tore down any
/// previous carrier, but writing `ResumeAck` or checking post-teardown ring continuity then failed
/// before new-carrier activation (R4-04).
pub type SwapRollbackHook = Box<dyn FnOnce() + Send>;

/// Lifecycle callbacks transferred into the continuity coordinator for an atomic carrier swap
/// (N5 / R4-04).
#[derive(Default)]
pub struct SwapHooks {
    /// Invoked synchronously BEFORE stopping any active carrier and BEFORE writing `ResumeAck`
    /// on the wire. Returning `false` aborts cleanly with zero `ResumeAck`, zero ring ack, zero
    /// epoch bump, and preserves any live carrier.
    pub on_commit: Option<SwapCommitHook>,
    /// Invoked ONLY if `on_commit` returned `true` and subsequent post-teardown validation or
    /// `ResumeAck` transmission failed before carrier activation.
    pub on_rollback: Option<SwapRollbackHook>,
}

impl SwapHooks {
    /// Wrap a single [`SwapCommitHook`] with no post-commit rollback hook.
    pub fn with_commit(on_commit: SwapCommitHook) -> Self {
        Self {
            on_commit: Some(on_commit),
            on_rollback: None,
        }
    }
}

enum SwapRequest {
    Swap {
        new_r: Box<dyn DynFrameRead>,
        new_w: Box<dyn DynFrameWrite>,
        pre_token: Option<ResumeToken>,
        hooks: SwapHooks,
        reply: oneshot::Sender<Result<()>>,
    },
    Close,
}

/// Supervisor handle for inspecting and migrating a live [`ContinuityTransport`].
///
/// Cheaply [`Clone`]able and `Send + Sync`.
#[derive(Clone)]
pub struct ContinuityController {
    session_id: SessionId,
    role: Role,
    swap_tx: mpsc::Sender<SwapRequest>,
    state_rx: watch::Receiver<ContinuityState>,
    epoch: Arc<AtomicU32>,
    last_recv_seq: Arc<AtomicU64>,
    buffered_bytes: Arc<AtomicUsize>,
}

/// Alias for [`ContinuityController`].
pub type ContinuityHandle = ContinuityController;

impl ContinuityController {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn epoch(&self) -> u32 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn last_recv_seq(&self) -> u64 {
        self.last_recv_seq.load(Ordering::Acquire)
    }

    /// Current live byte occupancy of this continuity transport's outbound [`RetransmitRing`].
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes.load(Ordering::Acquire)
    }

    pub fn state(&self) -> ContinuityState {
        *self.state_rx.borrow()
    }

    /// Subscribe to carrier state transitions (e.g. wait for [`ContinuityState::WaitingForCarrier`]
    /// to trigger an immediate redial + [`Self::swap_carrier`]).
    pub fn state_receiver(&self) -> watch::Receiver<ContinuityState> {
        self.state_rx.clone()
    }

    async fn send_swap(
        &self,
        new_reader: Box<dyn DynFrameRead>,
        new_writer: Box<dyn DynFrameWrite>,
        pre_token: Option<ResumeToken>,
        hooks: SwapHooks,
    ) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.swap_tx
            .send(SwapRequest::Swap {
                new_r: new_reader,
                new_w: new_writer,
                pre_token,
                hooks,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Error::Closed)?;
        reply_rx.await.map_err(|_| Error::Closed)?
    }

    /// Hot-swap the underlying carrier to `(new_reader, new_writer)`.
    ///
    /// - On [`Role::Client`]: tears down the previous carrier, increments `epoch`, sends a signed
    ///   [`FrameType::Resume`], awaits [`FrameType::ResumeAck`], and retransmits all unacked
    ///   frames from the [`RetransmitRing`].
    /// - On [`Role::Server`]: reads [`FrameType::Resume`] from `new_reader`, validates HMAC +
    ///   `session_id` + `epoch > current_epoch` *before* disturbing any active carrier, then
    ///   tears down the old carrier, sends [`FrameType::ResumeAck`], and retransmits unacked
    ///   server frames.
    pub async fn swap_carrier<R, W>(&self, new_reader: R, new_writer: W) -> Result<()>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        self.swap_carrier_boxed(Box::new(new_reader), Box::new(new_writer))
            .await
    }

    /// Like [`Self::swap_carrier`], additionally transferring `on_commit` into the coordinator so
    /// external state (e.g. a registry lease) commits atomically before emitting `ResumeAck` and
    /// aborts on drop if the caller cancels or the swap fails (N5 / R4-04).
    pub async fn swap_carrier_with_commit<R, W>(
        &self,
        new_reader: R,
        new_writer: W,
        on_commit: SwapCommitHook,
    ) -> Result<()>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        self.swap_carrier_boxed_with_commit(Box::new(new_reader), Box::new(new_writer), on_commit)
            .await
    }

    /// Like [`Self::swap_carrier_with_commit`], additionally allowing a rollback hook if carrier
    /// teardown or `ResumeAck` transmission fails after `on_commit` succeeded (R4-04).
    pub async fn swap_carrier_with_hooks<R, W>(
        &self,
        new_reader: R,
        new_writer: W,
        hooks: SwapHooks,
    ) -> Result<()>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        self.swap_carrier_boxed_with_hooks(Box::new(new_reader), Box::new(new_writer), hooks)
            .await
    }

    /// Boxed variant of [`Self::swap_carrier`] for dynamic carrier types.
    pub async fn swap_carrier_boxed(
        &self,
        new_reader: Box<dyn DynFrameRead>,
        new_writer: Box<dyn DynFrameWrite>,
    ) -> Result<()> {
        self.send_swap(new_reader, new_writer, None, SwapHooks::default())
            .await
    }

    /// Boxed variant of [`Self::swap_carrier_with_commit`] for dynamic carrier types.
    pub async fn swap_carrier_boxed_with_commit(
        &self,
        new_reader: Box<dyn DynFrameRead>,
        new_writer: Box<dyn DynFrameWrite>,
        on_commit: SwapCommitHook,
    ) -> Result<()> {
        self.send_swap(
            new_reader,
            new_writer,
            None,
            SwapHooks::with_commit(on_commit),
        )
        .await
    }

    /// Boxed variant of [`Self::swap_carrier_with_hooks`] for dynamic carrier types.
    pub async fn swap_carrier_boxed_with_hooks(
        &self,
        new_reader: Box<dyn DynFrameRead>,
        new_writer: Box<dyn DynFrameWrite>,
        hooks: SwapHooks,
    ) -> Result<()> {
        self.send_swap(new_reader, new_writer, None, hooks).await
    }

    /// Server-side carrier swap when the accept loop already read and decoded the incoming
    /// [`FrameType::Resume`] frame to look up this controller by `token.session_id`.
    ///
    /// Validates `token` (session ID, constant-time HMAC, and strictly monotonic `epoch`)
    /// before cancelling the active carrier.
    pub async fn accept_resumed_carrier<R, W>(
        &self,
        new_reader: R,
        new_writer: W,
        token: ResumeToken,
    ) -> Result<()>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        self.accept_resumed_carrier_boxed(Box::new(new_reader), Box::new(new_writer), token)
            .await
    }

    /// Like [`Self::accept_resumed_carrier`], transferring `on_commit` into the coordinator so
    /// external registry reservations commit BEFORE emitting `ResumeAck` and automatically
    /// roll back if the caller task drops before reply (N5 / R4-04).
    pub async fn accept_resumed_carrier_with_commit<R, W>(
        &self,
        new_reader: R,
        new_writer: W,
        token: ResumeToken,
        on_commit: SwapCommitHook,
    ) -> Result<()>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        self.accept_resumed_carrier_boxed_with_commit(
            Box::new(new_reader),
            Box::new(new_writer),
            token,
            on_commit,
        )
        .await
    }

    /// Like [`Self::accept_resumed_carrier_with_commit`], accepting full [`SwapHooks`] (both
    /// pre-`ResumeAck` commit and post-teardown failure rollback) (R4-04).
    pub async fn accept_resumed_carrier_with_hooks<R, W>(
        &self,
        new_reader: R,
        new_writer: W,
        token: ResumeToken,
        hooks: SwapHooks,
    ) -> Result<()>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        self.accept_resumed_carrier_boxed_with_hooks(
            Box::new(new_reader),
            Box::new(new_writer),
            token,
            hooks,
        )
        .await
    }

    /// Boxed variant of [`Self::accept_resumed_carrier`].
    pub async fn accept_resumed_carrier_boxed(
        &self,
        new_reader: Box<dyn DynFrameRead>,
        new_writer: Box<dyn DynFrameWrite>,
        token: ResumeToken,
    ) -> Result<()> {
        self.send_swap(new_reader, new_writer, Some(token), SwapHooks::default())
            .await
    }

    /// Boxed variant of [`Self::accept_resumed_carrier_with_commit`].
    pub async fn accept_resumed_carrier_boxed_with_commit(
        &self,
        new_reader: Box<dyn DynFrameRead>,
        new_writer: Box<dyn DynFrameWrite>,
        token: ResumeToken,
        on_commit: SwapCommitHook,
    ) -> Result<()> {
        self.send_swap(
            new_reader,
            new_writer,
            Some(token),
            SwapHooks::with_commit(on_commit),
        )
        .await
    }

    /// Boxed variant of [`Self::accept_resumed_carrier_with_hooks`].
    pub async fn accept_resumed_carrier_boxed_with_hooks(
        &self,
        new_reader: Box<dyn DynFrameRead>,
        new_writer: Box<dyn DynFrameWrite>,
        token: ResumeToken,
        hooks: SwapHooks,
    ) -> Result<()> {
        self.send_swap(new_reader, new_writer, Some(token), hooks)
            .await
    }

    /// Terminate the continuity session immediately, closing both mux halves.
    pub async fn close(&self) {
        let _ = self.swap_tx.send(SwapRequest::Close).await;
    }
}

/// Persistent session-continuity transport wrapping replaceable [`FrameRead`] / [`FrameWrite`]
/// carriers underneath a [`crate::mux::Mux`].
pub struct ContinuityTransport {
    reader: ContinuityReader,
    writer: ContinuityWriter,
    controller: ContinuityController,
}

/// Alias for [`ContinuityTransport`].
pub type SessionChannel = ContinuityTransport;

impl ContinuityTransport {
    /// Start a continuity transport over an initial carrier `(reader, writer)`.
    pub fn new<R, W>(reader: R, writer: W, config: ContinuityConfig) -> Self
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        Self::from_boxed(Box::new(reader), Box::new(writer), config)
    }

    /// Start a continuity transport over boxed dynamic carrier halves.
    pub fn from_boxed(
        reader: Box<dyn DynFrameRead>,
        writer: Box<dyn DynFrameWrite>,
        config: ContinuityConfig,
    ) -> Self {
        let (in_tx, in_rx) = mpsc::channel::<Result<Frame>>(INBOUND_QUEUE_DEPTH);
        let (out_tx, out_rx) = mpsc::channel::<Frame>(OUTBOUND_QUEUE_DEPTH);
        let (swap_tx, swap_rx) = mpsc::channel::<SwapRequest>(8);
        let (state_tx, state_rx) = watch::channel(ContinuityState::Connected { epoch: 0 });
        let epoch_atomic = Arc::new(AtomicU32::new(0));
        let last_recv_seq_atomic = Arc::new(AtomicU64::new(0));
        let buffered_bytes_atomic = Arc::new(AtomicUsize::new(0));

        let controller = ContinuityController {
            session_id: config.session_id,
            role: config.role,
            swap_tx,
            state_rx,
            epoch: epoch_atomic.clone(),
            last_recv_seq: last_recv_seq_atomic.clone(),
            buffered_bytes: buffered_bytes_atomic.clone(),
        };

        tokio::spawn(run_coordinator(
            config,
            reader,
            writer,
            in_tx,
            out_rx,
            swap_rx,
            state_tx,
            epoch_atomic,
            last_recv_seq_atomic,
            buffered_bytes_atomic,
        ));

        Self {
            reader: ContinuityReader { in_rx },
            writer: ContinuityWriter { out_tx },
            controller,
        }
    }

    /// Split into `(ContinuityReader, ContinuityWriter, ContinuityController)` to pass the halves
    /// into [`crate::mux::Mux::start`] while keeping the controller for carrier migration.
    pub fn into_parts(self) -> (ContinuityReader, ContinuityWriter, ContinuityController) {
        (self.reader, self.writer, self.controller)
    }

    /// Clone the [`ContinuityController`] without consuming the transport.
    pub fn controller(&self) -> ContinuityController {
        self.controller.clone()
    }
}

impl FrameRead for ContinuityTransport {
    fn read_frame(&mut self) -> impl Future<Output = Result<Frame>> + Send {
        self.reader.read_frame()
    }
}

impl FrameWrite for ContinuityTransport {
    fn write_frame(&mut self, frame: &Frame) -> impl Future<Output = Result<()>> + Send {
        self.writer.write_frame(frame)
    }
}

// --- Internal carrier tasks & coordinator engine -----------------------------------------------

struct ReaderExit {
    last_recv_seq: u64,
    mux_closed: bool,
}

struct WriterExit {
    out_rx: mpsc::Receiver<Frame>,
    ring: RetransmitRing,
    next_seq: u64,
    mux_closed: bool,
}

struct ActiveCarrier {
    cancel_tx: watch::Sender<bool>,
    reader_task: tokio::task::JoinHandle<ReaderExit>,
    writer_task: tokio::task::JoinHandle<WriterExit>,
}

struct DisconnectedState {
    out_rx: mpsc::Receiver<Frame>,
    ring: RetransmitRing,
    next_seq: u64,
}

#[allow(clippy::too_many_arguments)]
fn spawn_carrier_tasks(
    mut carrier_r: Box<dyn DynFrameRead>,
    mut carrier_w: Box<dyn DynFrameWrite>,
    in_tx: mpsc::Sender<Result<Frame>>,
    mut out_rx: mpsc::Receiver<Frame>,
    mut ring: RetransmitRing,
    mut next_seq: u64,
    mut recv_seq: u64,
    retransmit: Vec<SeqEnvelope>,
    last_recv_seq_atomic: Arc<AtomicU64>,
    buffered_bytes_atomic: Arc<AtomicUsize>,
    evicted_up_to_atomic: Arc<AtomicU64>,
) -> ActiveCarrier {
    let (cancel_tx, mut r_cancel) = watch::channel(false);
    let mut w_cancel = cancel_tx.subscribe();

    let reader_task = tokio::spawn(async move {
        let mut mux_closed = false;
        loop {
            if *r_cancel.borrow() {
                break;
            }
            // Reserve a slot in `in_tx` BEFORE reading from the carrier so delivering the frame
            // and incrementing `recv_seq` happen atomically with zero possibility of losing a
            // frame or double-counting on cancellation.
            let permit = tokio::select! {
                biased;
                _ = r_cancel.wait_for(|c| *c) => break,
                p = in_tx.reserve() => match p {
                    Ok(p) => p,
                    Err(_) => {
                        mux_closed = true;
                        break;
                    }
                }
            };

            let frame = tokio::select! {
                biased;
                _ = r_cancel.wait_for(|c| *c) => break,
                res = carrier_r.read_frame_boxed() => match res {
                    Ok(f) => f,
                    Err(_) => break,
                }
            };

            let bt = base_type(frame.ftype);
            if bt == FrameType::Resume as u8 || bt == FrameType::ResumeAck as u8 {
                // Unexpected control frame on an already-active carrier: drop permit, keep seq.
                continue;
            }

            if is_sequenced_frame(frame.ftype) {
                recv_seq += 1;
                last_recv_seq_atomic.store(recv_seq, Ordering::Release);
            }
            permit.send(Ok(frame));
        }
        ReaderExit {
            last_recv_seq: recv_seq,
            mux_closed,
        }
    });

    let writer_task = tokio::spawn(async move {
        let mut mux_closed = false;
        let mut carrier_failed = false;

        // First flush any unacknowledged frames requested by the migration handshake.
        for env in retransmit {
            if *w_cancel.borrow() {
                carrier_failed = true;
                break;
            }
            let write_res = tokio::select! {
                biased;
                _ = w_cancel.wait_for(|c| *c) => {
                    carrier_failed = true;
                    break;
                }
                res = carrier_w.write_frame_boxed(&env.frame) => res,
            };
            if write_res.is_err() {
                carrier_failed = true;
                break;
            }
        }

        if !carrier_failed {
            loop {
                if *w_cancel.borrow() {
                    break;
                }
                let frame = tokio::select! {
                    biased;
                    _ = w_cancel.wait_for(|c| *c) => break,
                    opt = out_rx.recv() => match opt {
                        Some(f) => f,
                        None => {
                            mux_closed = true;
                            break;
                        }
                    }
                };

                if is_sequenced_frame(frame.ftype) {
                    let seq = next_seq;
                    next_seq += 1;
                    // Insert into the ring BEFORE attempting carrier write so a mid-write
                    // failure still preserves the frame for instant retransmission.
                    if let Err(overflow) = ring.push(seq, frame.clone()) {
                        evicted_up_to_atomic.store(overflow.evicted_up_to, Ordering::Release);
                        tracing::debug!(%overflow, "continuity retransmit ring evicted oldest frames");
                    }
                    buffered_bytes_atomic.store(ring.buffered_bytes(), Ordering::Release);
                }

                let write_res = tokio::select! {
                    biased;
                    _ = w_cancel.wait_for(|c| *c) => break,
                    res = carrier_w.write_frame_boxed(&frame) => res,
                };
                if write_res.is_err() {
                    break;
                }
            }
        }

        WriterExit {
            out_rx,
            ring,
            next_seq,
            mux_closed,
        }
    });

    ActiveCarrier {
        cancel_tx,
        reader_task,
        writer_task,
    }
}

async fn read_expected_frame(
    reader: &mut Box<dyn DynFrameRead>,
    expected: FrameType,
    timeout: Duration,
) -> Result<Frame> {
    tokio::time::timeout(timeout, async {
        loop {
            let f = reader.read_frame_boxed().await?;
            let bt = base_type(f.ftype);
            if bt == FrameType::Padding as u8 || bt == FrameType::MigrateHint as u8 {
                continue;
            }
            if bt != expected as u8 {
                return Err(Error::Protocol(format!(
                    "expected {expected:?} frame during continuity handshake, got type {bt}"
                )));
            }
            return Ok(f);
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}

fn validate_server_token(
    config: &ContinuityConfig,
    current_epoch: u32,
    token: &ResumeToken,
) -> Result<()> {
    if token.session_id != config.session_id {
        return Err(Error::Protocol("ResumeToken session_id mismatch".into()));
    }
    if !token.verify(&config.resume_key[..]) {
        return Err(Error::Protocol(
            "ResumeToken HMAC verification failed".into(),
        ));
    }
    if token.epoch <= current_epoch {
        return Err(Error::Protocol(format!(
            "ResumeToken epoch {} is not greater than current epoch {current_epoch} (anti-replay)",
            token.epoch
        )));
    }
    Ok(())
}

async fn recv_swap_request(
    swap_rx: &mut mpsc::Receiver<SwapRequest>,
    controller_dropped: bool,
) -> Option<SwapRequest> {
    if controller_dropped {
        std::future::pending().await
    } else {
        swap_rx.recv().await
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_coordinator(
    config: ContinuityConfig,
    initial_r: Box<dyn DynFrameRead>,
    initial_w: Box<dyn DynFrameWrite>,
    in_tx: mpsc::Sender<Result<Frame>>,
    out_rx: mpsc::Receiver<Frame>,
    mut swap_rx: mpsc::Receiver<SwapRequest>,
    state_tx: watch::Sender<ContinuityState>,
    epoch_atomic: Arc<AtomicU32>,
    last_recv_seq_atomic: Arc<AtomicU64>,
    buffered_bytes_atomic: Arc<AtomicUsize>,
) {
    let mut current_epoch: u32 = 0;
    let mut last_recv_seq: u64 = 0;
    let mut controller_dropped = false;

    let ring = RetransmitRing::new(config.ring_capacity);
    let evicted_up_to_atomic = Arc::new(AtomicU64::new(0));
    let mut active = Some(spawn_carrier_tasks(
        initial_r,
        initial_w,
        in_tx.clone(),
        out_rx,
        ring,
        1,
        0,
        Vec::new(),
        last_recv_seq_atomic.clone(),
        buffered_bytes_atomic.clone(),
        evicted_up_to_atomic.clone(),
    ));
    let mut disconnected: Option<DisconnectedState> = None;
    let mut migrate_deadline: Option<tokio::time::Instant> = None;

    loop {
        if let Some(mut carrier) = active.take() {
            enum ActiveEvent {
                ReaderDone(std::result::Result<ReaderExit, tokio::task::JoinError>),
                WriterDone(std::result::Result<WriterExit, tokio::task::JoinError>),
                Swap(Option<SwapRequest>),
            }

            let event = tokio::select! {
                res = &mut carrier.reader_task => ActiveEvent::ReaderDone(res),
                res = &mut carrier.writer_task => ActiveEvent::WriterDone(res),
                req = recv_swap_request(&mut swap_rx, controller_dropped) => ActiveEvent::Swap(req),
            };

            match event {
                ActiveEvent::ReaderDone(res) => {
                    let _ = carrier.cancel_tx.send(true);
                    let w_exit = match carrier.writer_task.await {
                        Ok(w) => w,
                        Err(_) => break,
                    };
                    let r_exit = match res {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    last_recv_seq = r_exit.last_recv_seq;
                    last_recv_seq_atomic.store(last_recv_seq, Ordering::Release);
                    if r_exit.mux_closed || w_exit.mux_closed || controller_dropped {
                        break;
                    }
                    disconnected = Some(DisconnectedState {
                        out_rx: w_exit.out_rx,
                        ring: w_exit.ring,
                        next_seq: w_exit.next_seq,
                    });
                    migrate_deadline = Some(tokio::time::Instant::now() + config.migrate_timeout);
                    let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                        epoch: current_epoch,
                    });
                }
                ActiveEvent::WriterDone(res) => {
                    let _ = carrier.cancel_tx.send(true);
                    let r_exit = match carrier.reader_task.await {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    let w_exit = match res {
                        Ok(w) => w,
                        Err(_) => break,
                    };
                    last_recv_seq = r_exit.last_recv_seq;
                    last_recv_seq_atomic.store(last_recv_seq, Ordering::Release);
                    if r_exit.mux_closed || w_exit.mux_closed || controller_dropped {
                        break;
                    }
                    disconnected = Some(DisconnectedState {
                        out_rx: w_exit.out_rx,
                        ring: w_exit.ring,
                        next_seq: w_exit.next_seq,
                    });
                    migrate_deadline = Some(tokio::time::Instant::now() + config.migrate_timeout);
                    let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                        epoch: current_epoch,
                    });
                }
                ActiveEvent::Swap(None) => {
                    // All controllers dropped while carrier is still alive; keep running on it.
                    controller_dropped = true;
                    active = Some(carrier);
                }
                ActiveEvent::Swap(Some(SwapRequest::Close)) => {
                    let _ = carrier.cancel_tx.send(true);
                    let _ = carrier.reader_task.await;
                    let _ = carrier.writer_task.await;
                    break;
                }
                ActiveEvent::Swap(Some(SwapRequest::Swap {
                    mut new_r,
                    mut new_w,
                    pre_token,
                    hooks,
                    mut reply,
                })) => {
                    let SwapHooks {
                        on_commit,
                        on_rollback,
                    } = hooks;

                    if reply.is_closed() {
                        active = Some(carrier);
                        continue;
                    }

                    // On the server, authenticate & anti-replay check the incoming ResumeToken,
                    // pre-check ring continuity, and run `on_commit` BEFORE cancelling the live
                    // carrier and BEFORE writing `ResumeAck` on the wire (N5 / R4-04).
                    if config.role == Role::Server {
                        let token_res = match pre_token {
                            Some(t) => Ok(t),
                            None => tokio::select! {
                                biased;
                                _ = reply.closed() => {
                                    active = Some(carrier);
                                    continue;
                                }
                                res = read_expected_frame(
                                    &mut new_r,
                                    FrameType::Resume,
                                    config.handshake_timeout,
                                ) => res.and_then(|f| ResumeToken::decode(&f.payload)),
                            },
                        };
                        let token = match token_res.and_then(|t| {
                            validate_server_token(&config, current_epoch, &t).map(|()| t)
                        }) {
                            Ok(t) => t,
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                active = Some(carrier);
                                continue;
                            }
                        };

                        if reply.is_closed() {
                            active = Some(carrier);
                            continue;
                        }

                        let evicted = evicted_up_to_atomic.load(Ordering::Acquire);
                        if token.last_recv_seq < evicted {
                            let nack = ResumeAckPayload {
                                session_id: config.session_id,
                                epoch: token.epoch,
                                peer_last_recv_seq: last_recv_seq_atomic.load(Ordering::Acquire),
                                accepted: false,
                            };
                            let _ = tokio::time::timeout(
                                config.handshake_timeout,
                                new_w.write_frame_boxed(&Frame {
                                    stream_id: 0,
                                    ftype: FrameType::ResumeAck as u8,
                                    payload: Bytes::from(nack.encode()),
                                }),
                            )
                            .await;
                            let _ = reply.send(Err(Error::Protocol(format!(
                                "server retransmit ring gap: client_last_recv_seq={} < evicted_up_to={evicted}",
                                token.last_recv_seq,
                            ))));
                            active = Some(carrier);
                            continue;
                        }

                        // Invoke `on_commit` BEFORE tearing down the live carrier AND BEFORE
                        // emitting `ResumeAck` on the wire (R4-04). If it rejects, zero
                        // `ResumeAck` leaves the server, the ring is untouched, and the live
                        // carrier stays Active.
                        if let Some(commit) = on_commit
                            && !commit()
                        {
                            let _ = reply.send(Err(Error::Closed));
                            active = Some(carrier);
                            continue;
                        }

                        // Tear down the previous carrier so `last_recv_seq` and `ring` are exact.
                        let _ = carrier.cancel_tx.send(true);
                        let r_exit = match carrier.reader_task.await {
                            Ok(r) => r,
                            Err(_) => {
                                if let Some(rb) = on_rollback {
                                    rb();
                                }
                                let _ = reply.send(Err(Error::Closed));
                                break;
                            }
                        };
                        let w_exit = match carrier.writer_task.await {
                            Ok(w) => w,
                            Err(_) => {
                                if let Some(rb) = on_rollback {
                                    rb();
                                }
                                let _ = reply.send(Err(Error::Closed));
                                break;
                            }
                        };
                        last_recv_seq = r_exit.last_recv_seq;
                        last_recv_seq_atomic.store(last_recv_seq, Ordering::Release);
                        if r_exit.mux_closed || w_exit.mux_closed {
                            if let Some(rb) = on_rollback {
                                rb();
                            }
                            let _ = reply.send(Err(Error::Closed));
                            break;
                        }

                        let mut state = DisconnectedState {
                            out_rx: w_exit.out_rx,
                            ring: w_exit.ring,
                            next_seq: w_exit.next_seq,
                        };

                        if reply.is_closed() {
                            if let Some(rb) = on_rollback {
                                rb();
                            }
                            disconnected = Some(state);
                            migrate_deadline =
                                Some(tokio::time::Instant::now() + config.migrate_timeout);
                            let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                epoch: current_epoch,
                            });
                            continue;
                        }

                        let handshake_res = tokio::select! {
                            biased;
                            _ = reply.closed() => None,
                            res = complete_server_resume_ack(
                                &config,
                                last_recv_seq,
                                &state.ring,
                                new_r,
                                new_w,
                                token,
                            ) => Some(res),
                        };

                        match handshake_res {
                            Some(Ok(prepared)) => {
                                if reply.is_closed() {
                                    if let Some(rb) = on_rollback {
                                        rb();
                                    }
                                    disconnected = Some(state);
                                    migrate_deadline =
                                        Some(tokio::time::Instant::now() + config.migrate_timeout);
                                    let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                        epoch: current_epoch,
                                    });
                                    continue;
                                }
                                drop(on_rollback);
                                current_epoch = prepared.next_epoch;
                                epoch_atomic.store(current_epoch, Ordering::Release);
                                state.ring.ack_up_to(prepared.peer_ack_seq);
                                buffered_bytes_atomic
                                    .store(state.ring.buffered_bytes(), Ordering::Release);
                                active = Some(spawn_carrier_tasks(
                                    prepared.ready_r,
                                    prepared.ready_w,
                                    in_tx.clone(),
                                    state.out_rx,
                                    state.ring,
                                    state.next_seq,
                                    last_recv_seq,
                                    prepared.retransmit,
                                    last_recv_seq_atomic.clone(),
                                    buffered_bytes_atomic.clone(),
                                    evicted_up_to_atomic.clone(),
                                ));
                                let _ = state_tx.send(ContinuityState::Connected {
                                    epoch: current_epoch,
                                });
                                let _ = reply.send(Ok(()));
                            }
                            Some(Err(e)) => {
                                if let Some(rb) = on_rollback {
                                    rb();
                                }
                                let _ = reply.send(Err(e));
                                disconnected = Some(state);
                                migrate_deadline =
                                    Some(tokio::time::Instant::now() + config.migrate_timeout);
                                let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                    epoch: current_epoch,
                                });
                            }
                            None => {
                                if let Some(rb) = on_rollback {
                                    rb();
                                }
                                disconnected = Some(state);
                                migrate_deadline =
                                    Some(tokio::time::Instant::now() + config.migrate_timeout);
                                let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                    epoch: current_epoch,
                                });
                            }
                        }
                        continue;
                    }

                    // Client-side proactive swap: tear down old carrier so `last_recv_seq` and
                    // `ring` are exact, perform Resume -> ResumeAck handshake, then commit.
                    let _ = carrier.cancel_tx.send(true);
                    let r_exit = match carrier.reader_task.await {
                        Ok(r) => r,
                        Err(_) => {
                            let _ = reply.send(Err(Error::Closed));
                            break;
                        }
                    };
                    let w_exit = match carrier.writer_task.await {
                        Ok(w) => w,
                        Err(_) => {
                            let _ = reply.send(Err(Error::Closed));
                            break;
                        }
                    };
                    last_recv_seq = r_exit.last_recv_seq;
                    last_recv_seq_atomic.store(last_recv_seq, Ordering::Release);
                    if r_exit.mux_closed || w_exit.mux_closed {
                        let _ = reply.send(Err(Error::Closed));
                        break;
                    }

                    let mut state = DisconnectedState {
                        out_rx: w_exit.out_rx,
                        ring: w_exit.ring,
                        next_seq: w_exit.next_seq,
                    };

                    if reply.is_closed() {
                        disconnected = Some(state);
                        migrate_deadline =
                            Some(tokio::time::Instant::now() + config.migrate_timeout);
                        let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                            epoch: current_epoch,
                        });
                        continue;
                    }

                    let handshake_res = tokio::select! {
                        biased;
                        _ = reply.closed() => None,
                        res = complete_client_migration_handshake(
                            &config,
                            current_epoch,
                            last_recv_seq,
                            &state.ring,
                            new_r,
                            new_w,
                        ) => Some(res),
                    };

                    match handshake_res {
                        Some(Ok(prepared)) => {
                            if reply.is_closed() {
                                disconnected = Some(state);
                                migrate_deadline =
                                    Some(tokio::time::Instant::now() + config.migrate_timeout);
                                let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                    epoch: current_epoch,
                                });
                                continue;
                            }
                            if let Some(commit) = on_commit
                                && !commit()
                            {
                                let _ = reply.send(Err(Error::Closed));
                                disconnected = Some(state);
                                migrate_deadline =
                                    Some(tokio::time::Instant::now() + config.migrate_timeout);
                                let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                    epoch: current_epoch,
                                });
                                continue;
                            }
                            drop(on_rollback);
                            current_epoch = prepared.next_epoch;
                            epoch_atomic.store(current_epoch, Ordering::Release);
                            state.ring.ack_up_to(prepared.peer_ack_seq);
                            buffered_bytes_atomic
                                .store(state.ring.buffered_bytes(), Ordering::Release);
                            active = Some(spawn_carrier_tasks(
                                prepared.ready_r,
                                prepared.ready_w,
                                in_tx.clone(),
                                state.out_rx,
                                state.ring,
                                state.next_seq,
                                last_recv_seq,
                                prepared.retransmit,
                                last_recv_seq_atomic.clone(),
                                buffered_bytes_atomic.clone(),
                                evicted_up_to_atomic.clone(),
                            ));
                            let _ = state_tx.send(ContinuityState::Connected {
                                epoch: current_epoch,
                            });
                            let _ = reply.send(Ok(()));
                        }
                        Some(Err(e)) => {
                            let _ = reply.send(Err(e));
                            disconnected = Some(state);
                            migrate_deadline =
                                Some(tokio::time::Instant::now() + config.migrate_timeout);
                            let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                epoch: current_epoch,
                            });
                        }
                        None => {
                            disconnected = Some(state);
                            migrate_deadline =
                                Some(tokio::time::Instant::now() + config.migrate_timeout);
                            let _ = state_tx.send(ContinuityState::WaitingForCarrier {
                                epoch: current_epoch,
                            });
                        }
                    }
                }
            }
        } else if let Some(mut state) = disconnected.take() {
            if controller_dropped {
                break;
            }
            let deadline = migrate_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + config.migrate_timeout);

            enum WaitEvent {
                Timeout,
                MuxDropped,
                Swap(Option<SwapRequest>),
            }

            let event = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => WaitEvent::Timeout,
                _ = in_tx.closed() => WaitEvent::MuxDropped,
                req = swap_rx.recv() => WaitEvent::Swap(req),
            };

            match event {
                WaitEvent::Timeout => {
                    tracing::warn!(
                        session_id = %config.session_id,
                        epoch = current_epoch,
                        "continuity migration timed out waiting for a new carrier"
                    );
                    break;
                }
                WaitEvent::MuxDropped => break,
                WaitEvent::Swap(None) | WaitEvent::Swap(Some(SwapRequest::Close)) => break,
                WaitEvent::Swap(Some(SwapRequest::Swap {
                    mut new_r,
                    mut new_w,
                    pre_token,
                    hooks,
                    mut reply,
                })) => {
                    let SwapHooks {
                        on_commit,
                        on_rollback,
                    } = hooks;

                    if reply.is_closed() {
                        disconnected = Some(state);
                        continue;
                    }

                    if config.role == Role::Server {
                        let token_res = match pre_token {
                            Some(t) => Ok(t),
                            None => tokio::select! {
                                biased;
                                _ = reply.closed() => {
                                    disconnected = Some(state);
                                    continue;
                                }
                                res = read_expected_frame(
                                    &mut new_r,
                                    FrameType::Resume,
                                    config.handshake_timeout,
                                ) => res.and_then(|f| ResumeToken::decode(&f.payload)),
                            },
                        };
                        let token = match token_res.and_then(|t| {
                            validate_server_token(&config, current_epoch, &t).map(|()| t)
                        }) {
                            Ok(t) => t,
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                disconnected = Some(state);
                                continue;
                            }
                        };

                        if reply.is_closed() {
                            disconnected = Some(state);
                            continue;
                        }

                        // Check ring continuity BEFORE `on_commit` and BEFORE emitting `ResumeAck`
                        // (R4-04).
                        if state.ring.has_gap_for(token.last_recv_seq) {
                            let nack = ResumeAckPayload {
                                session_id: config.session_id,
                                epoch: token.epoch,
                                peer_last_recv_seq: last_recv_seq,
                                accepted: false,
                            };
                            let _ = tokio::time::timeout(
                                config.handshake_timeout,
                                new_w.write_frame_boxed(&Frame {
                                    stream_id: 0,
                                    ftype: FrameType::ResumeAck as u8,
                                    payload: Bytes::from(nack.encode()),
                                }),
                            )
                            .await;
                            let _ = reply.send(Err(Error::Protocol(format!(
                                "server retransmit ring gap: client_last_recv_seq={} < evicted_up_to={}",
                                token.last_recv_seq,
                                state.ring.evicted_up_to()
                            ))));
                            disconnected = Some(state);
                            continue;
                        }

                        // Invoke `on_commit` BEFORE writing `ResumeAck` on the wire (R4-04).
                        // If rejected, zero `ResumeAck` is written, zero ring ack occurs, and
                        // epoch stays unchanged.
                        if let Some(commit) = on_commit
                            && !commit()
                        {
                            let _ = reply.send(Err(Error::Closed));
                            disconnected = Some(state);
                            continue;
                        }

                        let handshake_res = tokio::select! {
                            biased;
                            _ = reply.closed() => None,
                            res = complete_server_resume_ack(
                                &config,
                                last_recv_seq,
                                &state.ring,
                                new_r,
                                new_w,
                                token,
                            ) => Some(res),
                        };

                        match handshake_res {
                            Some(Ok(prepared)) => {
                                if reply.is_closed() {
                                    if let Some(rb) = on_rollback {
                                        rb();
                                    }
                                    disconnected = Some(state);
                                    continue;
                                }
                                drop(on_rollback);
                                current_epoch = prepared.next_epoch;
                                epoch_atomic.store(current_epoch, Ordering::Release);
                                state.ring.ack_up_to(prepared.peer_ack_seq);
                                buffered_bytes_atomic
                                    .store(state.ring.buffered_bytes(), Ordering::Release);
                                active = Some(spawn_carrier_tasks(
                                    prepared.ready_r,
                                    prepared.ready_w,
                                    in_tx.clone(),
                                    state.out_rx,
                                    state.ring,
                                    state.next_seq,
                                    last_recv_seq,
                                    prepared.retransmit,
                                    last_recv_seq_atomic.clone(),
                                    buffered_bytes_atomic.clone(),
                                    evicted_up_to_atomic.clone(),
                                ));
                                migrate_deadline = None;
                                let _ = state_tx.send(ContinuityState::Connected {
                                    epoch: current_epoch,
                                });
                                let _ = reply.send(Ok(()));
                            }
                            Some(Err(e)) => {
                                if let Some(rb) = on_rollback {
                                    rb();
                                }
                                let _ = reply.send(Err(e));
                                disconnected = Some(state);
                            }
                            None => {
                                if let Some(rb) = on_rollback {
                                    rb();
                                }
                                disconnected = Some(state);
                            }
                        }
                        continue;
                    }

                    let handshake_res = tokio::select! {
                        biased;
                        _ = reply.closed() => None,
                        res = complete_client_migration_handshake(
                            &config,
                            current_epoch,
                            last_recv_seq,
                            &state.ring,
                            new_r,
                            new_w,
                        ) => Some(res),
                    };

                    match handshake_res {
                        Some(Ok(prepared)) => {
                            if reply.is_closed() {
                                disconnected = Some(state);
                                continue;
                            }
                            if let Some(commit) = on_commit
                                && !commit()
                            {
                                let _ = reply.send(Err(Error::Closed));
                                disconnected = Some(state);
                                continue;
                            }
                            drop(on_rollback);
                            current_epoch = prepared.next_epoch;
                            epoch_atomic.store(current_epoch, Ordering::Release);
                            state.ring.ack_up_to(prepared.peer_ack_seq);
                            buffered_bytes_atomic
                                .store(state.ring.buffered_bytes(), Ordering::Release);
                            active = Some(spawn_carrier_tasks(
                                prepared.ready_r,
                                prepared.ready_w,
                                in_tx.clone(),
                                state.out_rx,
                                state.ring,
                                state.next_seq,
                                last_recv_seq,
                                prepared.retransmit,
                                last_recv_seq_atomic.clone(),
                                buffered_bytes_atomic.clone(),
                                evicted_up_to_atomic.clone(),
                            ));
                            migrate_deadline = None;
                            let _ = state_tx.send(ContinuityState::Connected {
                                epoch: current_epoch,
                            });
                            let _ = reply.send(Ok(()));
                        }
                        Some(Err(e)) => {
                            let _ = reply.send(Err(e));
                            disconnected = Some(state);
                        }
                        None => {
                            disconnected = Some(state);
                        }
                    }
                }
            }
        } else {
            break;
        }
    }

    buffered_bytes_atomic.store(0, Ordering::Release);
    let _ = state_tx.send(ContinuityState::Closed);
}

struct PreparedMigration {
    ready_r: Box<dyn DynFrameRead>,
    ready_w: Box<dyn DynFrameWrite>,
    next_epoch: u32,
    peer_ack_seq: u64,
    retransmit: Vec<SeqEnvelope>,
}

#[allow(clippy::too_many_arguments)]
async fn complete_client_migration_handshake(
    config: &ContinuityConfig,
    current_epoch: u32,
    last_recv_seq: u64,
    ring: &RetransmitRing,
    mut new_r: Box<dyn DynFrameRead>,
    mut new_w: Box<dyn DynFrameWrite>,
) -> Result<PreparedMigration> {
    let next_epoch = current_epoch
        .checked_add(1)
        .ok_or_else(|| Error::Protocol("continuity epoch exhausted".into()))?;

    let token = ResumeToken::sign(
        &config.resume_key[..],
        config.session_id,
        next_epoch,
        last_recv_seq,
    );
    let resume_frame = Frame {
        stream_id: 0,
        ftype: FrameType::Resume as u8,
        payload: Bytes::from(token.encode()),
    };
    tokio::time::timeout(
        config.handshake_timeout,
        new_w.write_frame_boxed(&resume_frame),
    )
    .await
    .map_err(|_| Error::Timeout)??;

    let ack_frame =
        read_expected_frame(&mut new_r, FrameType::ResumeAck, config.handshake_timeout).await?;
    let ack = ResumeAckPayload::decode(&ack_frame.payload)?;
    if ack.session_id != config.session_id || ack.epoch != next_epoch || !ack.accepted {
        return Err(Error::Protocol(format!(
            "resume rejected by server (accepted={}, epoch={}, expected={next_epoch})",
            ack.accepted, ack.epoch
        )));
    }
    if ring.has_gap_for(ack.peer_last_recv_seq) {
        return Err(Error::Protocol(format!(
            "client retransmit ring gap: peer_last_recv_seq={} < evicted_up_to={}",
            ack.peer_last_recv_seq,
            ring.evicted_up_to()
        )));
    }
    let retransmit = ring.unacked_since(ack.peer_last_recv_seq);
    Ok(PreparedMigration {
        ready_r: new_r,
        ready_w: new_w,
        next_epoch,
        peer_ack_seq: ack.peer_last_recv_seq,
        retransmit,
    })
}

async fn complete_server_resume_ack(
    config: &ContinuityConfig,
    last_recv_seq: u64,
    ring: &RetransmitRing,
    new_r: Box<dyn DynFrameRead>,
    mut new_w: Box<dyn DynFrameWrite>,
    token: ResumeToken,
) -> Result<PreparedMigration> {
    if ring.has_gap_for(token.last_recv_seq) {
        let nack = ResumeAckPayload {
            session_id: config.session_id,
            epoch: token.epoch,
            peer_last_recv_seq: last_recv_seq,
            accepted: false,
        };
        let _ = tokio::time::timeout(
            config.handshake_timeout,
            new_w.write_frame_boxed(&Frame {
                stream_id: 0,
                ftype: FrameType::ResumeAck as u8,
                payload: Bytes::from(nack.encode()),
            }),
        )
        .await;
        return Err(Error::Protocol(format!(
            "server retransmit ring gap: client_last_recv_seq={} < evicted_up_to={}",
            token.last_recv_seq,
            ring.evicted_up_to()
        )));
    }

    let ack = ResumeAckPayload {
        session_id: config.session_id,
        epoch: token.epoch,
        peer_last_recv_seq: last_recv_seq,
        accepted: true,
    };
    let ack_frame = Frame {
        stream_id: 0,
        ftype: FrameType::ResumeAck as u8,
        payload: Bytes::from(ack.encode()),
    };
    tokio::time::timeout(
        config.handshake_timeout,
        new_w.write_frame_boxed(&ack_frame),
    )
    .await
    .map_err(|_| Error::Timeout)??;

    let retransmit = ring.unacked_since(token.last_recv_seq);
    Ok(PreparedMigration {
        ready_r: new_r,
        ready_w: new_w,
        next_epoch: token.epoch,
        peer_ack_seq: token.last_recv_seq,
        retransmit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{PROTOCOL_MAJOR, generate_keypair};
    use crate::mux::Mux;
    use crate::session::Session;
    use crate::version::{CAP_FLOWCONTROL, CAP_SESSION_RESUME, Hello};
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    fn test_key() -> [u8; 32] {
        [0x5Au8; 32]
    }

    #[test]
    fn session_id_generation_is_unique_and_formats_hex() {
        let a = SessionId::generate();
        let b = SessionId::generate();
        assert_ne!(a, b);
        assert_eq!(a.to_string().len(), 32);
    }

    #[test]
    fn resume_token_sign_verify_and_roundtrip() {
        let sid = SessionId::generate();
        let key = test_key();
        let tok = ResumeToken::sign(&key, sid, 7, 123456);
        let wire = tok.encode();
        assert_eq!(wire.len(), RESUME_TOKEN_LEN);

        let decoded = ResumeToken::decode(&wire).unwrap();
        assert_eq!(decoded, tok);
        assert!(decoded.verify(&key));

        // Wrong key fails constant-time verification.
        let mut wrong_key = key;
        wrong_key[0] ^= 0x01;
        assert!(!decoded.verify(&wrong_key));

        // Tampering with any field invalidates MAC.
        let mut bad_epoch = decoded;
        bad_epoch.epoch += 1;
        assert!(!bad_epoch.verify(&key));

        let mut bad_seq = decoded;
        bad_seq.last_recv_seq += 1;
        assert!(!bad_seq.verify(&key));

        let mut bad_mac = decoded;
        bad_mac.mac[31] ^= 0x80;
        assert!(!bad_mac.verify(&key));

        // Short / oversized buffers are rejected.
        assert!(ResumeToken::decode(&wire[..wire.len() - 1]).is_err());
    }

    #[test]
    fn resume_ack_payload_roundtrip_and_validation() {
        let sid = SessionId::generate();
        for accepted in [true, false] {
            let ack = ResumeAckPayload {
                session_id: sid,
                epoch: 42,
                peer_last_recv_seq: 999,
                accepted,
            };
            let wire = ack.encode();
            assert_eq!(wire.len(), RESUME_ACK_LEN);
            assert_eq!(ResumeAckPayload::decode(&wire).unwrap(), ack);
        }

        let mut bad = ResumeAckPayload {
            session_id: sid,
            epoch: 1,
            peer_last_recv_seq: 0,
            accepted: true,
        }
        .encode();
        bad[28] = 2;
        assert!(ResumeAckPayload::decode(&bad).is_err());
    }

    #[test]
    fn seq_envelope_roundtrip() {
        let f = Frame {
            stream_id: 11,
            ftype: FrameType::Data as u8,
            payload: Bytes::from_static(b"continuity-payload"),
        };
        let env = SeqEnvelope::new(77, f);
        let wire = env.encode();
        assert_eq!(wire.len(), 8 + 5 + b"continuity-payload".len());
        assert_eq!(SeqEnvelope::decode(&wire).unwrap(), env);
        assert_eq!(
            SeqEnvelope::decode_from_bytes(Bytes::from(wire)).unwrap(),
            env
        );
        assert!(SeqEnvelope::decode(&[0u8; 7]).is_err());
    }

    #[test]
    fn retransmit_ring_tracks_acks_and_evicts_on_overflow() {
        // Each 100-byte payload frame accounts for 105 bytes. Capacity 250 fits 2 frames (210B).
        let mut ring = RetransmitRing::new(250);
        let mk = |b: u8| Frame {
            stream_id: 1,
            ftype: FrameType::Data as u8,
            payload: Bytes::from(vec![b; 100]),
        };

        assert!(ring.push(1, mk(1)).is_ok());
        assert!(ring.push(2, mk(2)).is_ok());
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.buffered_bytes(), 210);

        // 3rd frame overflows 250B -> evicts seq 1, stores seq 3, returns Err(RingOverflow).
        let err = ring.push(3, mk(3)).unwrap_err();
        assert_eq!(err, RingOverflow { evicted_up_to: 1 });
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.buffered_bytes(), 210);
        assert!(ring.has_gap_for(0));
        assert!(!ring.has_gap_for(1));

        // unacked_since(1) returns [2, 3]; unacked_since(2) returns [3].
        let u1 = ring.unacked_since(1);
        assert_eq!(u1.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![2, 3]);
        let u2 = ring.unacked_since(2);
        assert_eq!(u2.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3]);

        // Acking up to 2 leaves only seq 3.
        ring.ack_up_to(2);
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.buffered_bytes(), 105);
        assert_eq!(ring.unacked_since(2).len(), 1);
        assert!(ring.unacked_since(3).is_empty());

        // Single frame larger than max_bytes clears ring and reports overflow.
        let huge = Frame {
            stream_id: 1,
            ftype: FrameType::Data as u8,
            payload: Bytes::from(vec![9u8; 300]),
        };
        assert_eq!(
            ring.push(4, huge).unwrap_err(),
            RingOverflow { evicted_up_to: 4 }
        );
        assert!(ring.is_empty());
        assert_eq!(ring.buffered_bytes(), 0);
    }

    struct KillSwitch {
        killed: AtomicBool,
        wakers: std::sync::Mutex<Vec<std::task::Waker>>,
    }

    impl KillSwitch {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                killed: AtomicBool::new(false),
                wakers: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn is_killed(&self) -> bool {
            self.killed.load(Ordering::Acquire)
        }

        fn register(&self, waker: &std::task::Waker) {
            self.wakers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(waker.clone());
        }

        fn kill(&self) {
            self.killed.store(true, Ordering::Release);
            let wakers: Vec<_> = self
                .wakers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .collect();
            for w in wakers {
                w.wake();
            }
        }
    }

    /// Wrapper around `DuplexStream` with a kill switch that immediately simulates a brutal
    /// TCP RST (`ConnectionReset`) on both read and write halves and wakes parked tasks.
    struct KillableIo {
        inner: DuplexStream,
        switch: Arc<KillSwitch>,
    }

    impl KillableIo {
        fn pair(max_buf_size: usize) -> (Self, Self, Arc<KillSwitch>) {
            let (a, b) = tokio::io::duplex(max_buf_size);
            let switch = KillSwitch::new();
            (
                Self {
                    inner: a,
                    switch: switch.clone(),
                },
                Self {
                    inner: b,
                    switch: switch.clone(),
                },
                switch,
            )
        }
    }

    impl AsyncRead for KillableIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.switch.is_killed() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "carrier killed",
                )));
            }
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Pending => {
                    self.switch.register(cx.waker());
                    if self.switch.is_killed() {
                        Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "carrier killed",
                        )))
                    } else {
                        Poll::Pending
                    }
                }
                ready => ready,
            }
        }
    }

    impl AsyncWrite for KillableIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.switch.is_killed() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "carrier killed",
                )));
            }
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Pending => {
                    self.switch.register(cx.waker());
                    if self.switch.is_killed() {
                        Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "carrier killed",
                        )))
                    } else {
                        Poll::Pending
                    }
                }
                ready => ready,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.switch.is_killed() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "carrier killed",
                )));
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn establish_noise_carrier(
        server_pub: &[u8],
        server_priv: &[u8],
        client_priv: &[u8],
        buf_size: usize,
    ) -> (
        crate::session::SessionReader<KillableIo>,
        crate::session::SessionWriter<KillableIo>,
        crate::session::SessionReader<KillableIo>,
        crate::session::SessionWriter<KillableIo>,
        Arc<KillSwitch>,
    ) {
        let (c_io, s_io, kill_switch) = KillableIo::pair(buf_size);
        let sp = server_pub.to_vec();
        let spriv = server_priv.to_vec();
        let cpriv = client_priv.to_vec();
        let (c_sess, s_sess) = tokio::join!(
            Session::connect(c_io, &sp, &cpriv, PROTOCOL_MAJOR),
            Session::accept(s_io, &spriv, PROTOCOL_MAJOR),
        );
        let (c_r, c_w) = c_sess.unwrap().into_halves();
        let (s_r, s_w) = s_sess.unwrap().into_halves();
        (c_r, c_w, s_r, s_w, kill_switch)
    }

    fn pattern_bytes(stream_idx: usize, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((stream_idx * 131 + i * 17 + (i >> 8) * 31) & 0xFF) as u8)
            .collect()
    }

    /// Hardcore E2E test:
    /// - Bring up Client + Server `Mux` over `ContinuityTransport` (backed by real Noise AEAD
    ///   sessions over `tokio::io::duplex`).
    /// - Open 3 parallel `Stream`s.
    /// - Transfer 100 KiB per stream, FORCIBLY KILL Carrier 1 mid-transfer, swap to Carrier 2
    ///   via `swap_carrier`, and send another 100 KiB per stream (200 KiB per stream, 600 KiB
    ///   total).
    /// - Verify ALL 200 KiB on ALL 3 streams arrive bit-for-bit identically without a single
    ///   broken `Stream` or mux close.
    #[tokio::test]
    async fn e2e_three_parallel_streams_survive_brutal_mid_transfer_carrier_drop() {
        const HALF_BYTES: usize = 100 * 1024;
        const TOTAL_BYTES: usize = 2 * HALF_BYTES;

        let server_kp = generate_keypair().unwrap();
        let client_kp = generate_keypair().unwrap();
        let sid = SessionId::generate();
        let key = test_key();

        let (c_r1, c_w1, s_r1, s_w1, kill1) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            16 * 1024,
        )
        .await;

        let (cc_r, cc_w, c_ctrl) =
            ContinuityTransport::new(c_r1, c_w1, ContinuityConfig::new(sid, key, Role::Client))
                .into_parts();
        let (sc_r, sc_w, s_ctrl) =
            ContinuityTransport::new(s_r1, s_w1, ContinuityConfig::new(sid, key, Role::Server))
                .into_parts();

        let hello = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_SESSION_RESUME);
        let (c_mux_res, s_mux_res) = tokio::join!(
            Mux::start(cc_r, cc_w, hello, Role::Client),
            Mux::start(sc_r, sc_w, hello, Role::Server),
        );
        let mut c_mux = c_mux_res.unwrap();
        let mut s_mux = s_mux_res.unwrap();
        let c_closed = c_mux.closed_receiver();
        let s_closed = s_mux.closed_receiver();

        // Open 3 parallel streams and accept them on the server.
        let mut client_streams = Vec::new();
        for idx in 0..3 {
            client_streams.push(c_mux.open(&format!("stream-{idx}:443")).await.unwrap());
        }

        let server_task = tokio::spawn(async move {
            let mut handles = Vec::new();
            for _ in 0..3 {
                let s = s_mux.accept().await.unwrap();
                handles.push(tokio::spawn(async move {
                    let mut got = Vec::with_capacity(TOTAL_BYTES);
                    while got.len() < TOTAL_BYTES {
                        let chunk = s.recv().await.expect("server stream must not break");
                        got.extend_from_slice(&chunk);
                    }
                    // Echo a short confirmation back after receiving all 200 KiB to prove
                    // bidirectional liveness on the migrated carrier.
                    s.send(Bytes::from(format!("ok:{}:{}", s.target, got.len())))
                        .await
                        .expect("server reply must succeed");
                    (s.target, got)
                }));
            }
            let mut results = Vec::new();
            for h in handles {
                results.push(h.await.unwrap());
            }
            results
        });

        let expected: Vec<Vec<u8>> = (0..3).map(|idx| pattern_bytes(idx, TOTAL_BYTES)).collect();
        let phase2_gate = Arc::new(tokio::sync::Notify::new());
        let phase1_done = Arc::new(tokio::sync::Barrier::new(4)); // 3 senders + coordinator

        // Spawn 3 parallel stream senders: send first 100 KiB, wait for carrier drop + swap,
        // send second 100 KiB, then read the server's confirmation.
        let mut sender_handles = Vec::new();
        for (idx, stream) in client_streams.into_iter().enumerate() {
            let data = expected[idx].clone();
            let gate = phase2_gate.clone();
            let barrier = phase1_done.clone();
            sender_handles.push(tokio::spawn(async move {
                // Phase 1: push first 100 KiB in 4 KiB chunks.
                for chunk in data[..HALF_BYTES].chunks(4096) {
                    stream
                        .send(Bytes::copy_from_slice(chunk))
                        .await
                        .expect("phase 1 send must not fail");
                }
                barrier.wait().await;

                // Wait for carrier drop + swap (or overlap mid-flight!).
                gate.notified().await;

                // Phase 2: push remaining 100 KiB after carrier migration.
                for chunk in data[HALF_BYTES..].chunks(4096) {
                    stream
                        .send(Bytes::copy_from_slice(chunk))
                        .await
                        .expect("phase 2 send must not fail");
                }

                let ack = stream
                    .recv()
                    .await
                    .expect("server confirmation must arrive");
                assert_eq!(
                    ack.as_ref(),
                    format!("ok:stream-{idx}:443:{TOTAL_BYTES}").as_bytes()
                );
            }));
        }

        // Wait until all 3 streams have queued their first 100 KiB — frames are actively
        // in-flight across Carrier 1 and inside the RetransmitRing.
        phase1_done.wait().await;

        // BRUTALLY KILL Carrier 1 mid-transfer!
        kill1.kill();

        // Both ends transition to WaitingForCarrier, and neither mux reports closed!
        let mut c_state = c_ctrl.state_receiver();
        let mut s_state = s_ctrl.state_receiver();
        tokio::time::timeout(
            Duration::from_secs(2),
            c_state.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .expect("client continuity should enter WaitingForCarrier")
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            s_state.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .expect("server continuity should enter WaitingForCarrier")
        .unwrap();
        assert!(!*c_closed.borrow(), "client mux must survive carrier drop");
        assert!(!*s_closed.borrow(), "server mux must survive carrier drop");

        // Establish Carrier 2 and hot-swap both ends concurrently.
        let (c_r2, c_w2, s_r2, s_w2, _kill2) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            16 * 1024,
        )
        .await;
        let (c_swap, s_swap) = tokio::join!(
            c_ctrl.swap_carrier(c_r2, c_w2),
            s_ctrl.swap_carrier(s_r2, s_w2),
        );
        c_swap.expect("client swap_carrier must succeed");
        s_swap.expect("server swap_carrier must succeed");
        assert_eq!(c_ctrl.epoch(), 1);
        assert_eq!(s_ctrl.epoch(), 1);

        // Unblock Phase 2 (remaining 100 KiB on all 3 streams).
        phase2_gate.notify_waiters();

        for h in sender_handles {
            tokio::time::timeout(Duration::from_secs(10), h)
                .await
                .expect("sender must finish without hanging")
                .unwrap();
        }
        let server_results = tokio::time::timeout(Duration::from_secs(10), server_task)
            .await
            .expect("server must receive all 600 KiB")
            .unwrap();

        assert_eq!(server_results.len(), 3);
        for (target, received) in server_results {
            let idx: usize = target
                .strip_prefix("stream-")
                .unwrap()
                .strip_suffix(":443")
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(received.len(), TOTAL_BYTES);
            assert_eq!(
                received, expected[idx],
                "stream {idx} payload must match bit-for-bit across carrier drop"
            );
        }
        assert!(!*c_closed.borrow());
        assert!(!*s_closed.borrow());
    }

    #[tokio::test]
    async fn server_rejects_bad_hmac_and_replayed_epoch_without_breaking_live_carrier() {
        let server_kp = generate_keypair().unwrap();
        let client_kp = generate_keypair().unwrap();
        let sid = SessionId::generate();
        let key = test_key();

        let (c_r1, c_w1, s_r1, s_w1, _kill1) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            16 * 1024,
        )
        .await;

        let (cc_r, cc_w, c_ctrl) =
            ContinuityTransport::new(c_r1, c_w1, ContinuityConfig::new(sid, key, Role::Client))
                .into_parts();
        let (sc_r, sc_w, s_ctrl) =
            ContinuityTransport::new(s_r1, s_w1, ContinuityConfig::new(sid, key, Role::Server))
                .into_parts();

        let hello = Hello::new(1, 1, CAP_SESSION_RESUME);
        let (mut c_mux, mut s_mux) = tokio::try_join!(
            Mux::start(cc_r, cc_w, hello, Role::Client),
            Mux::start(sc_r, sc_w, hello, Role::Server),
        )
        .unwrap();

        let c_stream = c_mux.open("alive:443").await.unwrap();
        let s_stream = s_mux.accept().await.unwrap();

        // 1. Forged token (wrong MAC) via `accept_resumed_carrier` must fail and leave carrier 1 untouched.
        let (_a_r, _a_w, bogus_r, bogus_w, _kill_b) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            4096,
        )
        .await;
        let mut forged = ResumeToken::sign(&key, sid, 1, 0);
        forged.mac[0] ^= 0xFF;
        assert!(
            s_ctrl
                .accept_resumed_carrier(bogus_r, bogus_w, forged)
                .await
                .is_err()
        );

        // 2. Replayed epoch (epoch 0 <= current_epoch 0) must also fail without killing carrier 1.
        let (_a_r2, _a_w2, bogus_r2, bogus_w2, _kill_b2) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            4096,
        )
        .await;
        let stale = ResumeToken::sign(&key, sid, 0, 0);
        assert!(
            s_ctrl
                .accept_resumed_carrier(bogus_r2, bogus_w2, stale)
                .await
                .is_err()
        );

        // Live carrier 1 must still deliver data cleanly!
        c_stream
            .send(Bytes::from_static(b"still-alive"))
            .await
            .unwrap();
        assert_eq!(s_stream.recv().await.unwrap().as_ref(), b"still-alive");

        // 3. Legitimate migration using server's pre-read `accept_resumed_carrier` succeeds.
        let (c_r2, c_w2, mut s_r2, s_w2, _kill2) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            8192,
        )
        .await;
        let client_swap = tokio::spawn({
            let c_ctrl = c_ctrl.clone();
            async move { c_ctrl.swap_carrier(c_r2, c_w2).await }
        });
        let first = s_r2.read_frame().await.unwrap();
        assert_eq!(base_type(first.ftype), FrameType::Resume as u8);
        let parsed_token = ResumeToken::decode(&first.payload).unwrap();
        s_ctrl
            .accept_resumed_carrier(s_r2, s_w2, parsed_token)
            .await
            .unwrap();
        client_swap.await.unwrap().unwrap();

        assert_eq!(c_ctrl.epoch(), 1);
        assert_eq!(s_ctrl.epoch(), 1);

        c_stream
            .send(Bytes::from_static(b"post-migrate"))
            .await
            .unwrap();
        assert_eq!(s_stream.recv().await.unwrap().as_ref(), b"post-migrate");
    }

    #[tokio::test(start_paused = true)]
    async fn migrate_timeout_closes_session_when_no_carrier_arrives() {
        struct FailReader;
        impl FrameRead for FailReader {
            async fn read_frame(&mut self) -> Result<Frame> {
                Err(Error::Closed)
            }
        }
        struct OkWriter;
        impl FrameWrite for OkWriter {
            async fn write_frame(&mut self, _: &Frame) -> Result<()> {
                Ok(())
            }
        }

        let mut cfg = ContinuityConfig::new(SessionId::generate(), test_key(), Role::Client);
        cfg.migrate_timeout = Duration::from_secs(5);
        let (mut r, _w, ctrl) = ContinuityTransport::new(FailReader, OkWriter, cfg).into_parts();

        let mut state_rx = ctrl.state_receiver();
        state_rx
            .wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. }))
            .await
            .unwrap();

        // Advance past migrate_timeout -> reader cleanly returns Err(Error::Closed).
        let res = tokio::time::timeout(Duration::from_secs(6), r.read_frame())
            .await
            .expect("reader must terminate after migrate_timeout");
        assert!(matches!(res, Err(Error::Closed)));
        assert_eq!(ctrl.state(), ContinuityState::Closed);
    }

    /// Full-stack AEGIS E2E test: bidirectional early padding (`CAP_EARLY_PADDING`) + VIP QoS
    /// (`CAP_QOS_VIP`) + Session Continuity (`CAP_SESSION_RESUME`) across TWO consecutive
    /// carrier kills (`epoch 0 -> 1 -> 2`), proving unsequenced `Padding` frames never desync
    /// sequence numbers and bidirectional streams remain intact across multiple migrations.
    #[tokio::test]
    async fn e2e_full_aegis_stack_survives_double_migration_with_early_padding_and_vip() {
        use crate::mux::MuxOptions;
        use crate::version::{CAP_DATAGRAM, CAP_EARLY_PADDING, CAP_QOS_VIP};

        let server_kp = generate_keypair().unwrap();
        let client_kp = generate_keypair().unwrap();
        let sid = SessionId::generate();
        let key = test_key();

        let (c_r1, c_w1, s_r1, s_w1, kill1) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            8 * 1024,
        )
        .await;

        let (cc_r, cc_w, c_ctrl) =
            ContinuityTransport::new(c_r1, c_w1, ContinuityConfig::new(sid, key, Role::Client))
                .into_parts();
        let (sc_r, sc_w, s_ctrl) =
            ContinuityTransport::new(s_r1, s_w1, ContinuityConfig::new(sid, key, Role::Server))
                .into_parts();

        let hello = Hello::new(
            1,
            1,
            CAP_DATAGRAM | CAP_FLOWCONTROL | CAP_EARLY_PADDING | CAP_QOS_VIP | CAP_SESSION_RESUME,
        );
        let opts = MuxOptions::aegis_default();
        let (mut c_mux, mut s_mux) = tokio::try_join!(
            Mux::new_with_options(cc_r, cc_w, hello, Role::Client, opts),
            Mux::new_with_options(sc_r, sc_w, hello, Role::Server, opts),
        )
        .unwrap();

        let tcp_c = c_mux.open("app.example:443").await.unwrap();
        let dns_c = c_mux.open_datagram("1.1.1.1:53").await.unwrap();

        let srv = tokio::spawn(async move {
            let s1 = s_mux.accept().await.unwrap();
            let s2 = s_mux.accept().await.unwrap();
            let (tcp_s, dns_s) = if s1.target == "app.example:443" {
                (s1, s2)
            } else {
                (s2, s1)
            };
            let h_tcp = tokio::spawn(async move {
                let mut got = Vec::new();
                while got.len() < 3 * 32 * 1024 {
                    let b = tcp_s.recv().await.unwrap();
                    got.extend_from_slice(&b);
                }
                tcp_s.send(Bytes::from(got)).await.unwrap();
            });
            let h_dns = tokio::spawn(async move {
                for _ in 0..3 {
                    let q = dns_s.recv().await.unwrap();
                    dns_s.send(q).await.unwrap();
                }
            });
            h_tcp.await.unwrap();
            h_dns.await.unwrap();
        });

        let payload = pattern_bytes(7, 3 * 32 * 1024);

        // Epoch 0: send first third + DNS query, then kill Carrier 1.
        for c in payload[..32 * 1024].chunks(4096) {
            tcp_c.send(Bytes::copy_from_slice(c)).await.unwrap();
        }
        dns_c
            .send(Bytes::from_static(b"dns-epoch-0"))
            .await
            .unwrap();
        kill1.kill();

        let (c_r2, c_w2, s_r2, s_w2, kill2) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            8 * 1024,
        )
        .await;
        tokio::try_join!(
            c_ctrl.swap_carrier(c_r2, c_w2),
            s_ctrl.swap_carrier(s_r2, s_w2)
        )
        .unwrap();
        assert_eq!(c_ctrl.epoch(), 1);
        assert_eq!(s_ctrl.epoch(), 1);

        // Epoch 1: send second third + DNS query, then kill Carrier 2.
        for c in payload[32 * 1024..64 * 1024].chunks(4096) {
            tcp_c.send(Bytes::copy_from_slice(c)).await.unwrap();
        }
        dns_c
            .send(Bytes::from_static(b"dns-epoch-1"))
            .await
            .unwrap();
        kill2.kill();

        let (c_r3, c_w3, s_r3, s_w3, _kill3) = establish_noise_carrier(
            &server_kp.public,
            &server_kp.private,
            &client_kp.private,
            8 * 1024,
        )
        .await;
        tokio::try_join!(
            c_ctrl.swap_carrier(c_r3, c_w3),
            s_ctrl.swap_carrier(s_r3, s_w3)
        )
        .unwrap();
        assert_eq!(c_ctrl.epoch(), 2);
        assert_eq!(s_ctrl.epoch(), 2);

        // Epoch 2: send final third + DNS query, verify all echoed payloads bit-for-bit.
        for c in payload[64 * 1024..].chunks(4096) {
            tcp_c.send(Bytes::copy_from_slice(c)).await.unwrap();
        }
        dns_c
            .send(Bytes::from_static(b"dns-epoch-2"))
            .await
            .unwrap();

        let mut echoed_tcp = Vec::with_capacity(payload.len());
        while echoed_tcp.len() < payload.len() {
            let chunk = tokio::time::timeout(Duration::from_secs(5), tcp_c.recv())
                .await
                .unwrap()
                .unwrap();
            echoed_tcp.extend_from_slice(&chunk);
        }
        assert_eq!(echoed_tcp, payload);

        let mut echoed_dns = Vec::new();
        for _ in 0..3 {
            echoed_dns.push(
                tokio::time::timeout(Duration::from_secs(5), dns_c.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(echoed_dns[0].as_ref(), b"dns-epoch-0");
        assert_eq!(echoed_dns[1].as_ref(), b"dns-epoch-1");
        assert_eq!(echoed_dns[2].as_ref(), b"dns-epoch-2");

        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .unwrap()
            .unwrap();
    }

    /// N5 / R4-04: Dropping the caller task AFTER the coordinator receives `Swap` (paused before
    /// `on_commit` on a deterministic read barrier) MUST abort activation with ZERO `ResumeAck`
    /// written, ZERO epoch bump, ZERO task spawn, ZERO `Connected` event, and automatic RAII
    /// rollback of the commit hook's owned guard; similarly, an `on_commit` hook returning `false`
    /// MUST abort cleanly BEFORE emitting any `ResumeAck` on the wire, without bumping `epoch` or
    /// emitting `Connected`.
    #[tokio::test]
    async fn n5_swap_commit_hook_aborts_cleanly_on_caller_drop_or_false_commit() {
        struct PendingRead;
        impl FrameRead for PendingRead {
            async fn read_frame(&mut self) -> Result<Frame> {
                std::future::pending().await
            }
        }
        struct BarrierRead {
            entered: Option<oneshot::Sender<()>>,
            release: Option<oneshot::Receiver<()>>,
        }
        impl FrameRead for BarrierRead {
            async fn read_frame(&mut self) -> Result<Frame> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.take() {
                    let _ = rx.await;
                }
                std::future::pending().await
            }
        }
        struct EofRead;
        impl FrameRead for EofRead {
            async fn read_frame(&mut self) -> Result<Frame> {
                Err(Error::Closed)
            }
        }
        struct OkWrite;
        impl FrameWrite for OkWrite {
            async fn write_frame(&mut self, _: &Frame) -> Result<()> {
                Ok(())
            }
        }
        struct CountingWrite {
            writes: Arc<AtomicUsize>,
        }
        impl FrameWrite for CountingWrite {
            async fn write_frame(&mut self, _: &Frame) -> Result<()> {
                self.writes.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
        }
        struct DropGuard {
            aborted: Arc<AtomicBool>,
            committed: bool,
        }
        impl DropGuard {
            fn commit(mut self) {
                self.committed = true;
            }
        }
        impl Drop for DropGuard {
            fn drop(&mut self) {
                if !self.committed {
                    self.aborted.store(true, Ordering::Release);
                }
            }
        }

        let sid = SessionId::generate();
        let key = test_key();
        let mut cfg = ContinuityConfig::new(sid, key, Role::Server);
        cfg.migrate_timeout = Duration::from_secs(10);
        let (_r, _w, ctrl) = ContinuityTransport::new(EofRead, OkWrite, cfg).into_parts();

        let mut st_rx = ctrl.state_receiver();
        tokio::time::timeout(
            Duration::from_secs(2),
            st_rx.wait_for(|s| *s == ContinuityState::WaitingForCarrier { epoch: 0 }),
        )
        .await
        .expect("server enters WaitingForCarrier")
        .unwrap();

        // 1. Caller drops AFTER coordinator received Swap and paused reading ResumeToken
        //    (BEFORE `on_commit` and BEFORE any `ResumeAck` write!).
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let aborted = Arc::new(AtomicBool::new(false));
        let commit_called = Arc::new(AtomicBool::new(false));
        let writes = Arc::new(AtomicUsize::new(0));
        let token1 = ResumeToken::sign(&key, sid, 1, 0);

        let guard = DropGuard {
            aborted: aborted.clone(),
            committed: false,
        };
        let commit_called_c = commit_called.clone();
        let caller = tokio::spawn({
            let ctrl = ctrl.clone();
            let writes = writes.clone();
            async move {
                ctrl.swap_carrier_with_commit(
                    BarrierRead {
                        entered: Some(entered_tx),
                        release: Some(release_rx),
                    },
                    CountingWrite { writes },
                    Box::new(move || {
                        commit_called_c.store(true, Ordering::Release);
                        guard.commit();
                        true
                    }),
                )
                .await
            }
        });

        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("coordinator must receive Swap and reach read_frame barrier")
            .unwrap();
        assert_eq!(writes.load(Ordering::Acquire), 0);

        // Abort/drop caller BEFORE oneshot reply arrives!
        caller.abort();
        let _ = caller.await;
        let _ = release_tx.send(());

        // Wait for coordinator to drop the owned commit hook / RAII guard.
        tokio::time::timeout(Duration::from_secs(2), async {
            while !aborted.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("dropped Swap must drop uninvoked commit hook and roll back RAII guard");

        assert!(
            !commit_called.load(Ordering::Acquire),
            "commit hook must NOT be called when caller dropped before activation"
        );
        assert_eq!(
            writes.load(Ordering::Acquire),
            0,
            "ZERO ResumeAck frames may be written when caller drops before commit"
        );
        assert_eq!(ctrl.epoch(), 0, "dropped Swap must NOT bump epoch");
        assert_eq!(
            ctrl.state(),
            ContinuityState::WaitingForCarrier { epoch: 0 },
            "dropped Swap must NOT emit Connected"
        );

        // 2. Commit hook returning `false` also aborts cleanly BEFORE writing any `ResumeAck`,
        //    with zero epoch bump / Connected.
        let hook_ran = Arc::new(AtomicBool::new(false));
        let hook_ran_c = hook_ran.clone();
        let reject_writes = Arc::new(AtomicUsize::new(0));
        let reject_res = ctrl
            .accept_resumed_carrier_with_commit(
                PendingRead,
                CountingWrite {
                    writes: reject_writes.clone(),
                },
                token1,
                Box::new(move || {
                    hook_ran_c.store(true, Ordering::Release);
                    false
                }),
            )
            .await;
        assert!(matches!(reject_res, Err(Error::Closed)));
        assert!(hook_ran.load(Ordering::Acquire));
        assert_eq!(
            reject_writes.load(Ordering::Acquire),
            0,
            "ZERO ResumeAck frames may be sent when on_commit returns false (R4-04)"
        );
        assert_eq!(ctrl.epoch(), 0, "false commit must NOT bump epoch");
        assert_eq!(
            ctrl.state(),
            ContinuityState::WaitingForCarrier { epoch: 0 },
            "false commit must NOT emit Connected"
        );

        // 3. Subsequent legitimate epoch-1 commit succeeds cleanly (same epoch 1 wasn't burned!).
        let ok_ran = Arc::new(AtomicBool::new(false));
        let ok_ran_c = ok_ran.clone();
        ctrl.accept_resumed_carrier_with_commit(
            PendingRead,
            OkWrite,
            token1,
            Box::new(move || {
                ok_ran_c.store(true, Ordering::Release);
                true
            }),
        )
        .await
        .expect("retry epoch-1 swap after aborted swaps must succeed");
        assert!(ok_ran.load(Ordering::Acquire));
        assert_eq!(ctrl.epoch(), 1);
        assert_eq!(ctrl.state(), ContinuityState::Connected { epoch: 1 });
        ctrl.close().await;
    }

    /// R4-04: On an ALREADY `Connected` (Active) server session:
    /// 1. Dropping a proactive swap caller before commit OR returning `false` from `on_commit`
    ///    sends ZERO `ResumeAck` on the wire, does NOT ack the outbound `RetransmitRing`, leaves
    ///    the original carrier completely live & forwarding, and preserves epoch 0.
    /// 2. If `on_commit` returns `true` and the old carrier stops, then writing `ResumeAck` fails
    ///    with I/O error -> `on_rollback` runs, ring is NOT acked, server enters
    ///    `WaitingForCarrier { epoch: 0 }`, and a retry at epoch 1 succeeds cleanly once.
    #[tokio::test]
    async fn r5_r404_active_session_swap_cancel_and_false_commit_preserve_live_carrier_zero_resume_ack()
     {
        struct ChanRead(mpsc::UnboundedReceiver<Frame>);
        impl FrameRead for ChanRead {
            async fn read_frame(&mut self) -> Result<Frame> {
                self.0.recv().await.ok_or(Error::Closed)
            }
        }
        struct ChanWrite(mpsc::UnboundedSender<Frame>);
        impl FrameWrite for ChanWrite {
            async fn write_frame(&mut self, frame: &Frame) -> Result<()> {
                self.0.send(frame.clone()).map_err(|_| Error::Closed)
            }
        }
        struct FailWrite;
        impl FrameWrite for FailWrite {
            async fn write_frame(&mut self, _: &Frame) -> Result<()> {
                Err(Error::Closed)
            }
        }
        struct BarrierRead {
            entered: Option<oneshot::Sender<()>>,
            release: Option<oneshot::Receiver<()>>,
        }
        impl FrameRead for BarrierRead {
            async fn read_frame(&mut self) -> Result<Frame> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.take() {
                    let _ = rx.await;
                }
                std::future::pending().await
            }
        }

        let sid = SessionId::generate();
        let key = test_key();
        let mut cfg = ContinuityConfig::new(sid, key, Role::Server);
        cfg.migrate_timeout = Duration::from_secs(10);

        let (c0_in_tx, c0_in_rx) = mpsc::unbounded_channel();
        let (c0_out_tx, mut c0_out_rx) = mpsc::unbounded_channel();
        let (mut cr, mut cw, ctrl) =
            ContinuityTransport::new(ChanRead(c0_in_rx), ChanWrite(c0_out_tx), cfg).into_parts();

        // Write 2 outbound sequenced frames on carrier 0 so `RetransmitRing` is non-empty!
        for seq_idx in 0u8..2 {
            cw.write_frame(&Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: Bytes::from(vec![seq_idx; 64]),
            })
            .await
            .unwrap();
        }
        for _ in 0..2 {
            let _ = tokio::time::timeout(Duration::from_secs(2), c0_out_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        let ring_bytes_before = ctrl.buffered_bytes();
        assert!(
            ring_bytes_before >= 128,
            "outbound ring must retain unacked frames before migration"
        );

        // 1. Caller drops while coordinator is reading ResumeToken on an Active session ->
        //    ZERO ResumeAck sent, ring NOT acked, old carrier 0 stays completely live!
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (c1_out_tx, mut c1_out_rx) = mpsc::unbounded_channel();
        let c1_caller = tokio::spawn({
            let ctrl = ctrl.clone();
            async move {
                ctrl.swap_carrier_with_commit(
                    BarrierRead {
                        entered: Some(entered_tx),
                        release: Some(release_rx),
                    },
                    ChanWrite(c1_out_tx),
                    Box::new(|| panic!("on_commit must NOT run when caller dropped early")),
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .unwrap()
            .unwrap();
        c1_caller.abort();
        let _ = c1_caller.await;
        let _ = release_tx.send(());
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(
            c1_out_rx.try_recv().is_err(),
            "peer must receive ZERO ResumeAck when proactive swap cancels"
        );
        assert_eq!(ctrl.epoch(), 0);
        assert_eq!(ctrl.state(), ContinuityState::Connected { epoch: 0 });
        assert_eq!(
            ctrl.buffered_bytes(),
            ring_bytes_before,
            "ring must NOT be acked when proactive swap cancels"
        );

        // 2. `on_commit` returns `false` on Active session with `last_recv_seq = 2` ->
        //    ZERO ResumeAck sent, ring NOT acked, live carrier 0 STILL forwards frames!
        let token1 = ResumeToken::sign(&key, sid, 1, 2);
        let (_c2_in_tx, c2_in_rx) = mpsc::unbounded_channel();
        let (c2_out_tx, mut c2_out_rx) = mpsc::unbounded_channel();
        let reject_res = ctrl
            .accept_resumed_carrier_with_commit(
                ChanRead(c2_in_rx),
                ChanWrite(c2_out_tx),
                token1,
                Box::new(|| false),
            )
            .await;
        assert!(matches!(reject_res, Err(Error::Closed)));
        assert!(
            c2_out_rx.try_recv().is_err(),
            "peer must receive ZERO ResumeAck when on_commit returns false"
        );
        assert_eq!(ctrl.epoch(), 0);
        assert_eq!(ctrl.state(), ContinuityState::Connected { epoch: 0 });
        assert_eq!(
            ctrl.buffered_bytes(),
            ring_bytes_before,
            "ring must NOT be acked when on_commit returns false"
        );

        // Prove original carrier 0 is STILL live and forwarding bidirectionally!
        c0_in_tx
            .send(Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: Bytes::from_static(b"still-on-carrier-0"),
            })
            .unwrap();
        let got0 = tokio::time::timeout(Duration::from_secs(2), cr.read_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got0.payload.as_ref(), b"still-on-carrier-0");

        // 3. `on_commit` returns `true` -> old carrier stops -> `write_frame(ResumeAck)` fails
        //    -> `on_rollback` runs, ring NOT acked, controller enters WaitingForCarrier { 0 }!
        let rolled_back = Arc::new(AtomicBool::new(false));
        let rolled_back_c = rolled_back.clone();
        let (_c3_in_tx, c3_in_rx) = mpsc::unbounded_channel();
        let fail_res = ctrl
            .accept_resumed_carrier_with_hooks(
                ChanRead(c3_in_rx),
                FailWrite,
                token1,
                SwapHooks {
                    on_commit: Some(Box::new(|| true)),
                    on_rollback: Some(Box::new(move || {
                        rolled_back_c.store(true, Ordering::Release);
                    })),
                },
            )
            .await;
        assert!(fail_res.is_err());
        assert!(
            rolled_back.load(Ordering::Acquire),
            "on_rollback must run when post-stop ResumeAck write fails"
        );
        assert_eq!(ctrl.epoch(), 0);
        assert_eq!(
            ctrl.state(),
            ContinuityState::WaitingForCarrier { epoch: 0 }
        );
        assert_eq!(
            ctrl.buffered_bytes(),
            ring_bytes_before,
            "ring must NOT be acked when ResumeAck write fails"
        );

        // 4. Subsequent real migration at epoch 1 succeeds ONCE, sends ResumeAck, and acks ring!
        let (c4_in_tx, c4_in_rx) = mpsc::unbounded_channel();
        let (c4_out_tx, mut c4_out_rx) = mpsc::unbounded_channel();
        let rb_not_called = Arc::new(AtomicBool::new(false));
        let rb_not_called_c = rb_not_called.clone();
        ctrl.accept_resumed_carrier_with_hooks(
            ChanRead(c4_in_rx),
            ChanWrite(c4_out_tx),
            token1,
            SwapHooks {
                on_commit: Some(Box::new(|| true)),
                on_rollback: Some(Box::new(move || {
                    rb_not_called_c.store(true, Ordering::Release);
                })),
            },
        )
        .await
        .expect("real migration at epoch 1 must succeed once");
        assert!(!rb_not_called.load(Ordering::Acquire));
        assert_eq!(ctrl.epoch(), 1);
        assert_eq!(ctrl.state(), ContinuityState::Connected { epoch: 1 });
        assert_eq!(ctrl.buffered_bytes(), 0, "ring acked after epoch 1 commit");

        let ack_frame = tokio::time::timeout(Duration::from_secs(2), c4_out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(base_type(ack_frame.ftype), FrameType::ResumeAck as u8);
        let ack = ResumeAckPayload::decode(&ack_frame.payload).unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.epoch, 1);

        drop((c0_in_tx, c4_in_tx));
        ctrl.close().await;
    }
}
