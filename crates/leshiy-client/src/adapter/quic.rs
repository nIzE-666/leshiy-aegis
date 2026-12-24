//! QUIC transport adapter: wraps `QuicConn` and its h3 CONNECT streams.
use crate::error::{ClientError, Result};
use crate::stream::{DatagramFlow, ProxyStream};
use crate::transport::Tunnel;
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use leshiy_quic::client::{QuicConn, QuicDatagramFlow, open_connect};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

/// HTTP/3 stream-level error code sent on QUIC `RESET_STREAM` and `STOP_SENDING` when
/// [`ProxyStream::reset`] aborts a stream (RFC 9114 §4.1.1 / §8.1).
const H3_ABORT_CODE: h3::error::Code = h3::error::Code::H3_REQUEST_CANCELLED;

/// Bounded wait when acquiring directional stream locks inside [`QuicProxyStream::reset`] while
/// an in-flight `send`/`recv`/`shutdown_write` unwinds after observing the abort watch signal.
const RESET_LOCK_TIMEOUT: Duration = Duration::from_millis(250);

/// Bounded grace window for flushing a deferred `h3-quinn 0.0.12` `pending_stop` into a wire
/// `STOP_SENDING(H3_REQUEST_CANCELLED)` frame when `reset()` cancels an in-flight `recv_data()`.
///
/// Sized generously (30s, matching server half-close idle) so a peer staying silent for >= 1s
/// before sending more data, FIN, or RESET still observes `STOP_SENDING(0x10c)` rather than
/// `quinn::RecvStream::drop`'s fallback `STOP_SENDING(0)`, while connection closure wakes
/// `recv_data()` immediately and concurrency is strictly bounded (P1.1).
const PENDING_STOP_FLUSH_TIMEOUT: Duration = Duration::from_secs(30);

/// Process-wide cap on concurrent background `STOP_SENDING` flush tasks so an abusive peer cannot
/// accumulate unbounded cleanup tasks across long-lived connections (P1.1).
const MAX_PENDING_STOP_FLUSH_TASKS: usize = 64;

fn pending_stop_flush_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_STOP_FLUSH_TASKS)))
}

#[cfg(test)]
static ACTIVE_PENDING_STOP_FLUSH_TASKS: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
fn pending_stop_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct PendingStopTaskGuard {
    counter: Arc<AtomicUsize>,
}

impl PendingStopTaskGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        #[cfg(test)]
        ACTIVE_PENDING_STOP_FLUSH_TASKS.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for PendingStopTaskGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        #[cfg(test)]
        ACTIVE_PENDING_STOP_FLUSH_TASKS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Cap on consecutive zero-length H3 DATA frames skipped by `recv()` so an abusive peer cannot
/// spin the reader loop without delivering data or EOF.
const MAX_CONSECUTIVE_EMPTY_DATA_CHUNKS: usize = 64;

struct SendHalf {
    stream: Option<h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>>,
    write_finished: bool,
    reset: bool,
}

impl SendHalf {
    fn abort(&mut self) {
        if let Some(mut s) = self.stream.take() {
            // Explicit abortive QUIC RESET_STREAM(H3_REQUEST_CANCELLED) BEFORE drop so
            // `quinn::SendStream::drop` never sends a graceful FIN.
            s.stop_stream(H3_ABORT_CODE);
            drop(s);
        }
        self.reset = true;
    }
}

struct RecvHalf {
    stream: Option<h3::client::RequestStream<h3_quinn::RecvStream, Bytes>>,
    eof: bool,
    reset: bool,
    /// True whenever `poll_recv_data()` may have left the inner `quinn::RecvStream` parked inside
    /// `h3_quinn::RecvStream::read_chunk_fut`. Note that `h3::frame::FrameStream::poll_data()`
    /// eagerly calls `try_recv()` before returning buffered DATA chunks, so `read_chunk_fut` may
    /// remain parked even after `poll_recv_data()` returned `Poll::Ready(Ok(Some(_)))`; it is only
    /// guaranteed unparked before the first `recv()` or after `Ok(None)` / `Err(_)`.
    read_in_flight: bool,
    pending_stop_tasks: Arc<AtomicUsize>,
    #[cfg(test)]
    pending_stop_flush_timeout: Duration,
}

impl RecvHalf {
    fn abort(&mut self) {
        if let Some(mut r) = self.stream.take() {
            let was_read_in_flight = self.read_in_flight;
            self.read_in_flight = false;
            if was_read_in_flight {
                // `h3-quinn 0.0.12` moves `quinn::RecvStream` into `read_chunk_fut` across
                // `Poll::Pending`, deferring `stop_sending` into `pending_stop` until `poll_data`
                // next resolves. Dropping `r` immediately while `read_chunk_fut` is still parked
                // invokes `quinn::RecvStream::drop` -> `STOP_SENDING(0)` instead of
                // `H3_REQUEST_CANCELLED` (`0x10c`) (P1.1).
                //
                // Crucially, we must NOT set `pending_stop` before polling `r.recv_data()` (or
                // poll `r` again after `stop_sending`): stopping `quinn::RecvStream` mid-DATA
                // frame causes `h3::frame::FrameStream` to observe `Ok(None)` before
                // `remaining_data == 0` and close the whole HTTP/3 connection with
                // `H3_FRAME_ERROR` (`UnexpectedEnd`). Instead, wait for at most ONE
                // `poll_recv_data` / `recv_data` completion so `h3_quinn::RecvStream` restores
                // `self.stream = Some(quinn::RecvStream)`, then call
                // `r.stop_sending(H3_ABORT_CODE)` directly and drop `r` without polling again.
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                if r.poll_recv_data(&mut cx).is_ready() {
                    r.stop_sending(H3_ABORT_CODE);
                    drop(r);
                } else if let Ok(handle) = tokio::runtime::Handle::try_current()
                    && let Ok(permit) = pending_stop_flush_semaphore().clone().try_acquire_owned()
                {
                    let task_guard = PendingStopTaskGuard::enter(self.pending_stop_tasks.clone());
                    #[cfg(test)]
                    let flush_timeout = self.pending_stop_flush_timeout;
                    #[cfg(not(test))]
                    let flush_timeout = PENDING_STOP_FLUSH_TIMEOUT;
                    handle.spawn(async move {
                        let _permit = permit;
                        let _task_guard = task_guard;
                        let _ = tokio::time::timeout(flush_timeout, r.recv_data()).await;
                        r.stop_sending(H3_ABORT_CODE);
                        drop(r);
                    });
                } else {
                    r.stop_sending(H3_ABORT_CODE);
                    drop(r);
                }
            } else {
                // `h3_quinn::RecvStream` holds `Some(quinn::RecvStream)` directly, so
                // `stop_sending` emits wire `STOP_SENDING(H3_REQUEST_CANCELLED)` synchronously and
                // sets `all_data_read = true`, making `drop(r)` a no-op.
                r.stop_sending(H3_ABORT_CODE);
                drop(r);
            }
        }
        self.reset = true;
    }
}

/// `ProxyStream` over an h3 CONNECT stream pair.
struct QuicProxyStream {
    send: tokio::sync::Mutex<SendHalf>,
    recv: tokio::sync::Mutex<RecvHalf>,
    aborted: AtomicBool,
    abort_tx: tokio::sync::watch::Sender<bool>,
    /// Kept alive inside `QuicProxyStream` so `abort_tx` always has at least one active receiver
    /// and abort signals persist even when zero operations are currently awaiting.
    abort_rx: tokio::sync::watch::Receiver<bool>,
    #[cfg(test)]
    pending_stop_tasks: Arc<AtomicUsize>,
}

impl QuicProxyStream {
    fn new(
        send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    ) -> Self {
        Self::new_inner(send, recv, PENDING_STOP_FLUSH_TIMEOUT)
    }

    #[cfg(test)]
    fn new_with_flush_timeout(
        send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
        flush_timeout: Duration,
    ) -> Self {
        Self::new_inner(send, recv, flush_timeout)
    }

    fn new_inner(
        send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
        #[allow(unused_variables)] flush_timeout: Duration,
    ) -> Self {
        let (abort_tx, abort_rx) = tokio::sync::watch::channel(false);
        let pending_stop_tasks = Arc::new(AtomicUsize::new(0));
        Self {
            send: tokio::sync::Mutex::new(SendHalf {
                stream: Some(send),
                write_finished: false,
                reset: false,
            }),
            recv: tokio::sync::Mutex::new(RecvHalf {
                stream: Some(recv),
                eof: false,
                reset: false,
                read_in_flight: false,
                pending_stop_tasks: pending_stop_tasks.clone(),
                #[cfg(test)]
                pending_stop_flush_timeout: flush_timeout,
            }),
            aborted: AtomicBool::new(false),
            abort_tx,
            abort_rx,
            #[cfg(test)]
            pending_stop_tasks,
        }
    }

    #[cfg(test)]
    fn pending_stop_task_counter(&self) -> Arc<AtomicUsize> {
        self.pending_stop_tasks.clone()
    }
}

#[async_trait]
impl ProxyStream for QuicProxyStream {
    async fn send(&self, data: Bytes) -> Result<()> {
        if self.aborted.load(Ordering::Acquire) {
            return Err(ClientError::ConnectFailed);
        }
        let mut guard = self.send.lock().await;
        if guard.reset || guard.write_finished || self.aborted.load(Ordering::Acquire) {
            if self.aborted.load(Ordering::Acquire) && !guard.reset {
                guard.abort();
            }
            return Err(ClientError::ConnectFailed);
        }
        if data.is_empty() {
            return Ok(());
        }
        let mut abort_rx = self.abort_rx.clone();
        if self.aborted.load(Ordering::Acquire) || *abort_rx.borrow_and_update() {
            guard.abort();
            return Err(ClientError::ConnectFailed);
        }
        let send_res = {
            let Some(stream) = guard.stream.as_mut() else {
                return Err(ClientError::ConnectFailed);
            };
            tokio::select! {
                biased;
                _ = abort_rx.wait_for(|&aborted| aborted) => None,
                res = stream.send_data(data) => Some(res),
            }
        };
        match send_res {
            None => {
                guard.abort();
                Err(ClientError::ConnectFailed)
            }
            Some(Ok(())) => Ok(()),
            Some(Err(_)) => Err(ClientError::ConnectFailed),
        }
    }

    async fn recv(&self) -> Result<Bytes> {
        if self.aborted.load(Ordering::Acquire) {
            return Err(ClientError::ConnectFailed);
        }
        let mut guard = self.recv.lock().await;
        if guard.reset || self.aborted.load(Ordering::Acquire) {
            if self.aborted.load(Ordering::Acquire) && !guard.reset {
                guard.abort();
            }
            return Err(ClientError::ConnectFailed);
        }
        if guard.eof {
            return Ok(Bytes::new());
        }
        let mut abort_rx = self.abort_rx.clone();
        if self.aborted.load(Ordering::Acquire) || *abort_rx.borrow_and_update() {
            guard.abort();
            return Err(ClientError::ConnectFailed);
        }
        let mut empty_chunks = 0usize;
        loop {
            if self.aborted.load(Ordering::Acquire) {
                guard.abort();
                return Err(ClientError::ConnectFailed);
            }
            let recv_res = {
                let RecvHalf {
                    stream,
                    eof,
                    reset,
                    read_in_flight,
                    ..
                } = &mut *guard;
                let Some(stream) = stream.as_mut() else {
                    *read_in_flight = false;
                    return if *eof && !*reset {
                        Ok(Bytes::new())
                    } else {
                        Err(ClientError::ConnectFailed)
                    };
                };
                // Track precisely whether `h3_quinn::RecvStream::poll_data` may have left
                // `quinn::RecvStream` parked in `read_chunk_fut`, including when
                // `FrameStream::poll_data` eagerly polled `try_recv()` -> `Pending` before
                // returning an already-buffered DATA chunk (P1.1).
                let recv_fut = std::future::poll_fn(|cx| match stream.poll_recv_data(cx) {
                    std::task::Poll::Pending => {
                        *read_in_flight = true;
                        std::task::Poll::Pending
                    }
                    std::task::Poll::Ready(Ok(Some(chunk))) => {
                        *read_in_flight = true;
                        std::task::Poll::Ready(Ok(Some(chunk)))
                    }
                    std::task::Poll::Ready(res) => {
                        *read_in_flight = false;
                        std::task::Poll::Ready(res)
                    }
                });
                tokio::select! {
                    biased;
                    _ = abort_rx.wait_for(|&aborted| aborted) => None,
                    res = recv_fut => Some(res),
                }
            };
            match recv_res {
                None => {
                    guard.abort();
                    return Err(ClientError::ConnectFailed);
                }
                Some(Ok(Some(mut chunk))) => {
                    // h3 yields a `Buf`; the common single-chunk case returns its
                    // backing `Bytes` without an extra copy.
                    let n = chunk.remaining();
                    if n == 0 {
                        empty_chunks += 1;
                        if empty_chunks > MAX_CONSECUTIVE_EMPTY_DATA_CHUNKS {
                            guard.abort();
                            return Err(ClientError::ConnectFailed);
                        }
                        continue;
                    }
                    return Ok(chunk.copy_to_bytes(n));
                }
                Some(Ok(None)) => {
                    guard.eof = true;
                    return Ok(Bytes::new()); // graceful EOF
                }
                Some(Err(_)) => {
                    guard.abort();
                    return Err(ClientError::ConnectFailed);
                }
            }
        }
    }

    async fn shutdown_write(&self) -> Result<()> {
        if self.aborted.load(Ordering::Acquire) {
            return Err(ClientError::ConnectFailed);
        }
        let mut guard = self.send.lock().await;
        if guard.reset || self.aborted.load(Ordering::Acquire) {
            if !guard.reset {
                guard.abort();
            }
            return Err(ClientError::ConnectFailed);
        }
        // Guard against calling `finish()` twice (h3-quinn 0.0.12 errors with ClosedStream).
        if guard.write_finished {
            return Ok(());
        }
        let mut abort_rx = self.abort_rx.clone();
        if self.aborted.load(Ordering::Acquire) || *abort_rx.borrow_and_update() {
            guard.abort();
            return Err(ClientError::ConnectFailed);
        }
        let finish_res = {
            let Some(stream) = guard.stream.as_mut() else {
                return Err(ClientError::ConnectFailed);
            };
            tokio::select! {
                biased;
                _ = abort_rx.wait_for(|&aborted| aborted) => None,
                res = stream.finish() => Some(res),
            }
        };
        match finish_res {
            None => {
                guard.abort();
                Err(ClientError::ConnectFailed)
            }
            Some(Ok(())) => {
                guard.write_finished = true;
                Ok(())
            }
            Some(Err(_)) => Err(ClientError::ConnectFailed),
        }
    }

    async fn close(&self) -> Result<()> {
        if self.aborted.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut guard = self.send.lock().await;
        if guard.reset || guard.write_finished || self.aborted.load(Ordering::Acquire) {
            if self.aborted.load(Ordering::Acquire) && !guard.reset {
                guard.abort();
            }
            return Ok(());
        }
        let mut abort_rx = self.abort_rx.clone();
        if self.aborted.load(Ordering::Acquire) || *abort_rx.borrow_and_update() {
            guard.abort();
            return Ok(());
        }
        let finish_res = {
            let Some(stream) = guard.stream.as_mut() else {
                return Ok(());
            };
            tokio::select! {
                biased;
                _ = abort_rx.wait_for(|&aborted| aborted) => None,
                res = stream.finish() => Some(res),
            }
        };
        match finish_res {
            None => {
                guard.abort();
                Ok(())
            }
            Some(Ok(())) => {
                guard.write_finished = true;
                Ok(())
            }
            Some(Err(_)) => Err(ClientError::ConnectFailed),
        }
    }

    async fn reset(&self) -> Result<()> {
        self.aborted.store(true, Ordering::Release);
        let _ = self.abort_tx.send_replace(true);

        // Abort both directions concurrently with bounded lock acquisition so in-flight
        // blocked writes/reads unwind immediately via `abort_tx` and never call `finish()`.
        let abort_send = async {
            match tokio::time::timeout(RESET_LOCK_TIMEOUT, self.send.lock()).await {
                Ok(mut guard) => {
                    guard.abort();
                    true
                }
                Err(_) => false,
            }
        };
        let abort_recv = async {
            match tokio::time::timeout(RESET_LOCK_TIMEOUT, self.recv.lock()).await {
                Ok(mut guard) => {
                    guard.abort();
                    true
                }
                Err(_) => false,
            }
        };
        let (send_aborted, recv_aborted) = tokio::join!(abort_send, abort_recv);
        if send_aborted && recv_aborted {
            Ok(())
        } else {
            Err(ClientError::ConnectFailed)
        }
    }

    fn supports_half_close(&self) -> bool {
        true
    }
}

impl Drop for QuicProxyStream {
    fn drop(&mut self) {
        if self.aborted.load(Ordering::Acquire) {
            if let Ok(mut guard) = self.send.try_lock()
                && !guard.reset
            {
                guard.abort();
            }
            if let Ok(mut guard) = self.recv.try_lock()
                && !guard.reset
            {
                guard.abort();
            }
        }
    }
}

/// A live QUIC tunnel.
pub struct QuicTunnel {
    pub(crate) conn: QuicConn,
}

impl QuicTunnel {
    /// Wrap an established [`QuicConn`] as a [`Tunnel`].
    pub fn from_conn(conn: QuicConn) -> Self {
        Self { conn }
    }

    /// Borrow the underlying [`QuicConn`] (for live Quinn stats snapshots and socket audits).
    pub fn conn(&self) -> &QuicConn {
        &self.conn
    }
}

#[async_trait]
impl Tunnel for QuicTunnel {
    async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
        let (send, recv) = open_connect(&self.conn, target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(QuicProxyStream::new(send, recv)))
    }
    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let flow = self
            .conn
            .open_datagram(target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(QuicDatagram { flow }))
    }
    async fn closed(&self) {
        self.conn.closed().await;
    }
    fn rtt_micros(&self) -> Option<u64> {
        self.conn.rtt_micros()
    }
    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        Some(self.conn.remote_addr())
    }
    fn transport_kind(&self) -> Option<crate::health::TransportKind> {
        Some(crate::health::TransportKind::Udp)
    }
}

/// `DatagramFlow` over a QUIC CONNECT-UDP association.
struct QuicDatagram {
    flow: QuicDatagramFlow,
}

#[async_trait]
impl DatagramFlow for QuicDatagram {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        self.flow
            .send(data)
            .await
            .map_err(|_| ClientError::ConnectFailed)
    }
    async fn recv(&mut self) -> Result<Bytes> {
        match self.flow.recv().await {
            Some(b) => Ok(b),
            None => Ok(Bytes::new()), // association/connection closed
        }
    }
    async fn recv_datagram(&mut self) -> Result<Option<Bytes>> {
        // Typed EOF distinction (N8): returns `Ok(Some(b))` for ANY received datagram —
        // including genuine 0-byte UDP packets (`b.is_empty()`) — and `Ok(None)` ONLY when the
        // underlying CONNECT-UDP association cleanly terminates.
        Ok(self.flow.recv().await)
    }
    async fn close(&mut self) -> Result<()> {
        // Dropping `QuicDatagramFlow` closes the underlying request stream and deregisters the
        // association; there's no separate graceful-close step.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;
    use leshiy_quic::client::connect_quic;
    use leshiy_quic::endpoint::{CertVerification, cert_sha256, server_endpoint};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{Notify, mpsc};

    #[derive(Debug)]
    enum ServerEvent {
        NormalEof {
            received: Vec<u8>,
        },
        AbortMidResponseRecv {
            clean_eof: bool,
            remote_terminate_code: Option<h3::error::Code>,
        },
        AbortMidResponseSend {
            stopped: bool,
            remote_terminate_code: Option<h3::error::Code>,
        },
        BusyWriteRecv {
            clean_eof: bool,
            remote_terminate_code: Option<h3::error::Code>,
        },
    }

    async fn spawn_test_h3_server() -> (
        QuicTunnel,
        mpsc::UnboundedReceiver<ServerEvent>,
        Arc<Notify>,
        tokio::task::JoinHandle<()>,
    ) {
        let (tunnel, ev_rx, release_busy_read, _silent_tx, srv_task) =
            spawn_test_h3_server_with_silent_gate().await;
        (tunnel, ev_rx, release_busy_read, srv_task)
    }

    async fn spawn_test_h3_server_with_silent_gate() -> (
        QuicTunnel,
        mpsc::UnboundedReceiver<ServerEvent>,
        Arc<Notify>,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["quic-reset.test".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let pin = cert_sha256(cert_der.as_ref());
        let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

        let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), vec![cert_der], key_der).unwrap();
        let addr = ep.local_addr().unwrap();

        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let release_busy_read = Arc::new(Notify::new());
        let release_busy_read_srv = release_busy_read.clone();
        let (silent_gate_tx, silent_gate_rx) = tokio::sync::watch::channel(false);

        let srv_task = tokio::spawn(async move {
            let Some(incoming) = ep.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else {
                return;
            };
            let dgram_conn = conn.clone();
            let mut builder = h3::server::builder();
            builder.enable_extended_connect(true).enable_datagram(true);
            let Ok(mut h3_conn) = builder.build(h3_quinn::Connection::new(conn)).await else {
                return;
            };
            while let Ok(Some(resolver)) = h3_conn.accept().await {
                let Ok((req, mut stream)) = resolver.resolve_request().await else {
                    continue;
                };
                let target = req
                    .uri()
                    .authority()
                    .map(|a| a.as_str().to_string())
                    .unwrap_or_default();
                let ev_tx = ev_tx.clone();
                let release_busy_read = release_busy_read_srv.clone();
                let mut silent_gate_rx = silent_gate_rx.clone();
                let dgram_conn = dgram_conn.clone();
                tokio::spawn(async move {
                    let stream_id = stream.id();
                    // Default `http::Response<()>` is `200 OK`.
                    if stream.send_response(Default::default()).await.is_err() {
                        return;
                    }
                    let (mut send, mut recv) = stream.split();
                    match target.as_str() {
                        "normal-eof:443" => {
                            let mut received = Vec::new();
                            while let Ok(Some(mut chunk)) = recv.recv_data().await {
                                let n = chunk.remaining();
                                received.extend_from_slice(&chunk.copy_to_bytes(n));
                            }
                            let _ = ev_tx.send(ServerEvent::NormalEof { received });
                            tokio::time::sleep(Duration::from_millis(30)).await;
                            let _ = send.send_data(Bytes::from_static(b"delayed-part-1|")).await;
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            let _ = send.send_data(Bytes::from_static(b"delayed-part-2")).await;
                            let _ = send.finish().await;
                        }
                        "abort-mid-response:443" => {
                            if send
                                .send_data(Bytes::from_static(b"first-chunk"))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let ev_r = ev_tx.clone();
                            let r_task = tokio::spawn(async move {
                                loop {
                                    match recv.recv_data().await {
                                        Ok(Some(_)) => continue,
                                        Ok(None) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: true,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: Some(code),
                                            });
                                            break;
                                        }
                                        Err(_) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                    }
                                }
                            });
                            let ev_s = ev_tx.clone();
                            let s_task = tokio::spawn(async move {
                                let mut stopped = false;
                                let mut remote_terminate_code = None;
                                for _ in 0..200 {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                    match send.send_data(Bytes::from(vec![0x42u8; 4096])).await {
                                        Ok(()) => continue,
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            stopped = true;
                                            remote_terminate_code = Some(code);
                                            break;
                                        }
                                        Err(_) => {
                                            stopped = true;
                                            break;
                                        }
                                    }
                                }
                                let _ = ev_s.send(ServerEvent::AbortMidResponseSend {
                                    stopped,
                                    remote_terminate_code,
                                });
                            });
                            let _ = tokio::join!(r_task, s_task);
                        }
                        "abort-in-flight-recv:443" => {
                            // Send one initial chunk, wait until client has parked an active
                            // `recv()` inside `h3_quinn::RecvStream::read_chunk_fut` and called
                            // `reset()`, then push chunks and verify BOTH peer directions observe
                            // `H3_REQUEST_CANCELLED` (`RESET_STREAM` + `STOP_SENDING`).
                            if send
                                .send_data(Bytes::from_static(b"first-chunk"))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let ev_r = ev_tx.clone();
                            let r_task = tokio::spawn(async move {
                                loop {
                                    match recv.recv_data().await {
                                        Ok(Some(_)) => continue,
                                        Ok(None) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: true,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: Some(code),
                                            });
                                            break;
                                        }
                                        Err(_) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                    }
                                }
                            });
                            let ev_s = ev_tx.clone();
                            let s_task = tokio::spawn(async move {
                                // Pause longer than client's in-flight recv setup + reset() so
                                // client's `read_chunk_fut` is definitely parked when reset fires.
                                tokio::time::sleep(Duration::from_millis(90)).await;
                                let mut stopped = false;
                                let mut remote_terminate_code = None;
                                for _ in 0..200 {
                                    match send.send_data(Bytes::from(vec![0x43u8; 4096])).await {
                                        Ok(()) => {
                                            tokio::time::sleep(Duration::from_millis(10)).await;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            stopped = true;
                                            remote_terminate_code = Some(code);
                                            break;
                                        }
                                        Err(_) => {
                                            stopped = true;
                                            break;
                                        }
                                    }
                                }
                                let _ = ev_s.send(ServerEvent::AbortMidResponseSend {
                                    stopped,
                                    remote_terminate_code,
                                });
                            });
                            let _ = tokio::join!(r_task, s_task);
                        }
                        "busy-write-cancel:443" => {
                            // Deliberately do NOT drain recv until client triggers busy-write
                            // cancellation/reset so the QUIC stream flow-control window fills.
                            release_busy_read.notified().await;
                            loop {
                                match recv.recv_data().await {
                                    Ok(Some(_)) => continue,
                                    Ok(None) => {
                                        let _ = ev_tx.send(ServerEvent::BusyWriteRecv {
                                            clean_eof: true,
                                            remote_terminate_code: None,
                                        });
                                        break;
                                    }
                                    Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                        let _ = ev_tx.send(ServerEvent::BusyWriteRecv {
                                            clean_eof: false,
                                            remote_terminate_code: Some(code),
                                        });
                                        break;
                                    }
                                    Err(_) => {
                                        let _ = ev_tx.send(ServerEvent::BusyWriteRecv {
                                            clean_eof: false,
                                            remote_terminate_code: None,
                                        });
                                        break;
                                    }
                                }
                            }
                        }
                        "server-reset:443" => {
                            let _ = send
                                .send_data(Bytes::from_static(b"prefix-before-abort"))
                                .await;
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            send.stop_stream(h3::error::Code::H3_CONNECT_ERROR);
                        }
                        "sibling-echo:443" => {
                            while let Ok(Some(mut chunk)) = recv.recv_data().await {
                                let n = chunk.remaining();
                                let data = chunk.copy_to_bytes(n);
                                if send.send_data(data).await.is_err() {
                                    break;
                                }
                            }
                            let _ = send.finish().await;
                        }
                        "stop-sending-before-close:443" => {
                            recv.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                            let _ = send.send_data(Bytes::from_static(b"stopped")).await;
                            let _ = send.finish().await;
                        }
                        "abort-silent-peer-then-send:443" => {
                            // P1.1 silent peer >= 1s: send one initial chunk, then stay completely
                            // silent for 1.2s (far past old 250ms timeout) after client `reset()`
                            // during an active in-flight recv, then resume sending and verify BOTH
                            // RESET_STREAM(0x10c) and STOP_SENDING(0x10c) are observed cleanly.
                            if send
                                .send_data(Bytes::from_static(b"first-chunk"))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let ev_r = ev_tx.clone();
                            let r_task = tokio::spawn(async move {
                                loop {
                                    match recv.recv_data().await {
                                        Ok(Some(_)) => continue,
                                        Ok(None) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: true,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: Some(code),
                                            });
                                            break;
                                        }
                                        Err(_) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                    }
                                }
                            });
                            let ev_s = ev_tx.clone();
                            let s_task = tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(1200)).await;
                                let mut stopped = false;
                                let mut remote_terminate_code = None;
                                for _ in 0..200 {
                                    match send.send_data(Bytes::from(vec![0x44u8; 4096])).await {
                                        Ok(()) => {
                                            tokio::time::sleep(Duration::from_millis(10)).await;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            stopped = true;
                                            remote_terminate_code = Some(code);
                                            break;
                                        }
                                        Err(_) => {
                                            stopped = true;
                                            break;
                                        }
                                    }
                                }
                                let _ = ev_s.send(ServerEvent::AbortMidResponseSend {
                                    stopped,
                                    remote_terminate_code,
                                });
                            });
                            let _ = tokio::join!(r_task, s_task);
                        }
                        "abort-silent-peer-no-data:443" => {
                            // P1.1 silent peer >= 1s that NEVER sends any more DATA: stays silent
                            // for 1.1s after client reset, then closes its send side cleanly.
                            if send
                                .send_data(Bytes::from_static(b"first-chunk"))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let ev_r = ev_tx.clone();
                            let r_task = tokio::spawn(async move {
                                loop {
                                    match recv.recv_data().await {
                                        Ok(Some(_)) => continue,
                                        Ok(None) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: true,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: Some(code),
                                            });
                                            break;
                                        }
                                        Err(_) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                    }
                                }
                            });
                            let s_task = tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(1100)).await;
                                send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                            });
                            let _ = tokio::join!(r_task, s_task);
                        }
                        "abort-silent-gated:443" => {
                            // R4-12: send one initial chunk, then stay completely silent until
                            // `silent_gate_rx` flips true, then attempt `send_data` so all 64/65
                            // peers observe exact RESET_STREAM and STOP_SENDING error codes.
                            if send
                                .send_data(Bytes::from_static(b"first-chunk"))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let ev_r = ev_tx.clone();
                            let r_task = tokio::spawn(async move {
                                loop {
                                    match recv.recv_data().await {
                                        Ok(Some(_)) => continue,
                                        Ok(None) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: true,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: Some(code),
                                            });
                                            break;
                                        }
                                        Err(_) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                    }
                                }
                            });
                            let ev_s = ev_tx.clone();
                            let s_task = tokio::spawn(async move {
                                let _ = silent_gate_rx.wait_for(|&released| released).await;
                                let mut stopped = false;
                                let mut remote_terminate_code = None;
                                for _ in 0..200 {
                                    match send.send_data(Bytes::from(vec![0x45u8; 4096])).await {
                                        Ok(()) => {
                                            tokio::time::sleep(Duration::from_millis(10)).await;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            stopped = true;
                                            remote_terminate_code = Some(code);
                                            break;
                                        }
                                        Err(_) => {
                                            stopped = true;
                                            break;
                                        }
                                    }
                                }
                                let _ = ev_s.send(ServerEvent::AbortMidResponseSend {
                                    stopped,
                                    remote_terminate_code,
                                });
                            });
                            let _ = tokio::join!(r_task, s_task);
                        }
                        "abort-silent-exceed-timeout:443" => {
                            // R4-12: send one initial chunk, then stay silent for 450ms (> 200ms
                            // test flush timeout) before sending so we verify flush-task exit on
                            // timeout + peer observation of RESET_STREAM(0x10c) & STOP_SENDING.
                            if send
                                .send_data(Bytes::from_static(b"first-chunk"))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let ev_r = ev_tx.clone();
                            let r_task = tokio::spawn(async move {
                                loop {
                                    match recv.recv_data().await {
                                        Ok(Some(_)) => continue,
                                        Ok(None) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: true,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: Some(code),
                                            });
                                            break;
                                        }
                                        Err(_) => {
                                            let _ = ev_r.send(ServerEvent::AbortMidResponseRecv {
                                                clean_eof: false,
                                                remote_terminate_code: None,
                                            });
                                            break;
                                        }
                                    }
                                }
                            });
                            let ev_s = ev_tx.clone();
                            let s_task = tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(450)).await;
                                let mut stopped = false;
                                let mut remote_terminate_code = None;
                                for _ in 0..200 {
                                    match send.send_data(Bytes::from(vec![0x46u8; 4096])).await {
                                        Ok(()) => {
                                            tokio::time::sleep(Duration::from_millis(10)).await;
                                        }
                                        Err(h3::error::StreamError::RemoteTerminate { code }) => {
                                            stopped = true;
                                            remote_terminate_code = Some(code);
                                            break;
                                        }
                                        Err(_) => {
                                            stopped = true;
                                            break;
                                        }
                                    }
                                }
                                let _ = ev_s.send(ServerEvent::AbortMidResponseSend {
                                    stopped,
                                    remote_terminate_code,
                                });
                            });
                            let _ = tokio::join!(r_task, s_task);
                        }
                        "zero-byte-udp:53" => {
                            // N8: CONNECT-UDP server emitting non-empty -> genuine 0-byte ->
                            // non-empty HTTP/3 datagrams, then closing cleanly on client ack.
                            fn encode_h3_dgram(stream_id: u64, payload: &[u8]) -> Bytes {
                                let q = stream_id / 4;
                                let mut out = Vec::with_capacity(8 + payload.len());
                                if q < 64 {
                                    out.push(q as u8);
                                } else if q < 16_384 {
                                    out.extend_from_slice(&((q as u16) | 0x4000).to_be_bytes());
                                } else {
                                    out.extend_from_slice(
                                        &((q as u32) | 0x8000_0000).to_be_bytes(),
                                    );
                                }
                                out.extend_from_slice(payload);
                                Bytes::from(out)
                            }
                            let raw_id = stream_id.into_inner();
                            // Wait for client's initial "go" datagram so its demux table is ready.
                            let Ok(_) = dgram_conn.read_datagram().await else {
                                return;
                            };
                            for payload in [
                                b"before-empty".as_slice(),
                                b"".as_slice(),
                                b"after-empty".as_slice(),
                            ] {
                                let _ = dgram_conn.send_datagram(encode_h3_dgram(raw_id, payload));
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                            // Wait for client's ack datagram before cleanly finishing the stream.
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                dgram_conn.read_datagram(),
                            )
                            .await;
                            let _ = send.finish().await;
                        }
                        _ => {
                            send.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                        }
                    }
                });
            }
        });

        let conn = connect_quic(
            addr,
            "quic-reset.test",
            [1, 2, 3, 4, 5, 6, 7, 8],
            CertVerification::Pinned(pin),
        )
        .await
        .expect("connect loopback QUIC test server");

        (
            QuicTunnel::from_conn(conn),
            ev_rx,
            release_busy_read,
            silent_gate_tx,
            srv_task,
        )
    }

    #[tokio::test]
    async fn p11_l1_normal_eof_shutdown_write_allows_delayed_response_and_guards_double_finish() {
        let (tunnel, mut ev_rx, _rel, srv_task) = spawn_test_h3_server().await;

        let stream = tunnel.open("normal-eof:443").await.unwrap();
        stream
            .send(Bytes::from_static(b"request-body"))
            .await
            .unwrap();
        stream.shutdown_write().await.unwrap();

        // Calling shutdown_write() a second time and then close() MUST be idempotent and MUST NOT
        // fail with h3-quinn 0.0.12 double-finish ClosedStream!
        stream
            .shutdown_write()
            .await
            .expect("second shutdown_write must be guarded and idempotent");

        // Delayed server response must still arrive completely until clean EOF.
        let mut resp = Vec::new();
        loop {
            let chunk = tokio::time::timeout(Duration::from_secs(5), stream.recv())
                .await
                .expect("recv delayed response")
                .unwrap();
            if chunk.is_empty() {
                break;
            }
            resp.extend_from_slice(&chunk);
        }
        assert_eq!(resp, b"delayed-part-1|delayed-part-2");

        stream
            .close()
            .await
            .expect("close after shutdown_write must be guarded and idempotent");

        let ev = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
            .await
            .expect("server event")
            .unwrap();
        match ev {
            ServerEvent::NormalEof { received } => assert_eq!(received, b"request-body"),
            other => panic!("unexpected server event: {other:?}"),
        }

        drop(stream);
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn p11_l1_abortive_reset_mid_response_distinguished_from_clean_eof_and_sibling_healthy() {
        let _sem_lock = pending_stop_test_lock().lock().await;
        let (tunnel, mut ev_rx, _rel, srv_task) = spawn_test_h3_server().await;

        // Open a sibling stream BEFORE the abort on the exact same QUIC connection.
        let sibling = tunnel.open("sibling-echo:443").await.unwrap();
        sibling
            .send(Bytes::from_static(b"sibling-before"))
            .await
            .unwrap();
        assert_eq!(sibling.recv().await.unwrap().as_ref(), b"sibling-before");

        // Open target stream, read the first response chunk, then explicitly call reset().
        let stream = tunnel.open("abort-mid-response:443").await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("first chunk")
            .unwrap();
        assert_eq!(first.as_ref(), b"first-chunk");

        // Explicit abortive reset while keeping `stream` alive (must send RESET_STREAM + STOP_SENDING
        // immediately, NOT graceful finish(), and NOT rely on Drop).
        tokio::time::timeout(Duration::from_secs(2), stream.reset())
            .await
            .expect("reset must complete bounded")
            .unwrap();

        // Subsequent send/recv on the reset stream must fail explicitly (not look like clean EOF).
        assert!(
            stream
                .send(Bytes::from_static(b"after-reset"))
                .await
                .is_err()
        );
        assert!(stream.recv().await.is_err());

        // Collect BOTH server-side observations:
        // 1. Server recv MUST see RemoteTerminate(H3_REQUEST_CANCELLED), NOT clean EOF!
        // 2. Server send MUST see STOP_SENDING error!
        let mut saw_recv = None;
        let mut saw_send = None;
        for _ in 0..2 {
            let ev = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
                .await
                .expect("server must observe abortive reset promptly")
                .unwrap();
            match ev {
                ServerEvent::AbortMidResponseRecv {
                    clean_eof,
                    remote_terminate_code,
                } => saw_recv = Some((clean_eof, remote_terminate_code)),
                ServerEvent::AbortMidResponseSend {
                    stopped,
                    remote_terminate_code,
                } => saw_send = Some((stopped, remote_terminate_code)),
                other => panic!("unexpected event: {other:?}"),
            }
        }
        let (clean_eof, code) = saw_recv.expect("server recv event");
        assert!(
            !clean_eof,
            "abortive reset() MUST NOT look like clean EOF at remote peer"
        );
        assert_eq!(
            code,
            Some(h3::error::Code::H3_REQUEST_CANCELLED),
            "abortive reset() must signal H3_REQUEST_CANCELLED"
        );
        assert_eq!(
            saw_send,
            Some((true, Some(h3::error::Code::H3_REQUEST_CANCELLED))),
            "abortive reset() must stop server's sending side with STOP_SENDING(H3_REQUEST_CANCELLED)"
        );

        // Keep `stream` alive until AFTER checking sibling health to prove reset acted immediately.
        sibling
            .send(Bytes::from_static(b"sibling-after"))
            .await
            .unwrap();
        assert_eq!(sibling.recv().await.unwrap().as_ref(), b"sibling-after");
        sibling.shutdown_write().await.unwrap();
        assert!(sibling.recv().await.unwrap().is_empty());

        // A brand-new stream opened AFTER reset on the same QuicTunnel must also work cleanly.
        let fresh = tunnel.open("sibling-echo:443").await.unwrap();
        fresh.send(Bytes::from_static(b"fresh-ok")).await.unwrap();
        assert_eq!(fresh.recv().await.unwrap().as_ref(), b"fresh-ok");
        fresh.shutdown_write().await.unwrap();
        assert!(fresh.recv().await.unwrap().is_empty());

        drop(stream);
        drop(sibling);
        drop(fresh);
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn p11_l1_cancellation_during_busy_write_and_receiver_failure_preserve_sibling() {
        let (tunnel, mut ev_rx, release_busy_read, srv_task) = spawn_test_h3_server().await;

        let sibling = tunnel.open("sibling-echo:443").await.unwrap();
        sibling.send(Bytes::from_static(b"alive-1")).await.unwrap();
        assert_eq!(sibling.recv().await.unwrap().as_ref(), b"alive-1");

        // 1. Cancellation during busy write (concurrent reset while send() is blocked on QUIC
        //    stream flow-control window because the server is not reading yet).
        let busy_stream: Arc<Box<dyn ProxyStream>> =
            Arc::new(tunnel.open("busy-write-cancel:443").await.unwrap());
        let busy_writer = {
            let s = busy_stream.clone();
            tokio::spawn(async move {
                let block = Bytes::from(vec![0x5Au8; 64 * 1024]);
                for _ in 0..128 {
                    // > 2 MiB QUIC stream window -> blocks in send_data().
                    s.send(block.clone()).await?;
                }
                Ok::<(), ClientError>(())
            })
        };
        // Give writer enough time to fill the 2 MiB loopback stream window and park inside send().
        tokio::time::sleep(Duration::from_millis(80)).await;

        tokio::time::timeout(Duration::from_secs(2), busy_stream.reset())
            .await
            .expect("concurrent reset during busy write must not hang")
            .unwrap();
        let writer_res = tokio::time::timeout(Duration::from_secs(2), busy_writer)
            .await
            .expect("blocked writer must abort promptly after reset")
            .unwrap();
        assert!(
            writer_res.is_err(),
            "blocked writer must fail on reset, got {writer_res:?}"
        );

        release_busy_read.notify_one();
        let ev = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
            .await
            .expect("server must observe busy-write reset")
            .unwrap();
        match ev {
            ServerEvent::BusyWriteRecv {
                clean_eof,
                remote_terminate_code,
            } => {
                assert!(
                    !clean_eof,
                    "cancelled busy write reset must NOT look like clean EOF"
                );
                assert_eq!(
                    remote_terminate_code,
                    Some(h3::error::Code::H3_REQUEST_CANCELLED)
                );
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // 1b. Cancellation of a blocked send() future (dropped via timeout/select) followed by
        //     explicit reset(): must send RESET_STREAM(H3_REQUEST_CANCELLED), never graceful FIN.
        let cancelled_stream = tunnel.open("busy-write-cancel:443").await.unwrap();
        let timed_out = tokio::time::timeout(Duration::from_millis(80), async {
            let block = Bytes::from(vec![0xA5u8; 64 * 1024]);
            for _ in 0..128 {
                cancelled_stream.send(block.clone()).await?;
            }
            Ok::<(), ClientError>(())
        })
        .await;
        assert!(
            timed_out.is_err(),
            "busy write should block on QUIC stream flow-control window"
        );
        tokio::time::timeout(Duration::from_secs(2), cancelled_stream.reset())
            .await
            .expect("reset after dropped send future must complete bounded")
            .unwrap();
        release_busy_read.notify_one();
        let ev_cancel = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
            .await
            .expect("server must observe dropped-write reset")
            .unwrap();
        match ev_cancel {
            ServerEvent::BusyWriteRecv {
                clean_eof,
                remote_terminate_code,
            } => {
                assert!(
                    !clean_eof,
                    "reset after cancelled busy write must NOT look like clean EOF"
                );
                assert_eq!(
                    remote_terminate_code,
                    Some(h3::error::Code::H3_REQUEST_CANCELLED)
                );
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // 2. Receiver failure: remote resets stream mid-response -> recv() MUST return Err (not
        //    clean EOF), and subsequent reset() cleans up cleanly without harming sibling streams.
        let rx_fail = tunnel.open("server-reset:443").await.unwrap();
        let prefix = tokio::time::timeout(Duration::from_secs(5), rx_fail.recv())
            .await
            .expect("prefix chunk")
            .unwrap();
        assert_eq!(prefix.as_ref(), b"prefix-before-abort");
        let after_abort = tokio::time::timeout(Duration::from_secs(5), rx_fail.recv())
            .await
            .expect("receiver failure must surface promptly");
        assert!(
            after_abort.is_err(),
            "remote stream reset must return Err, NOT Ok(Bytes::new()) clean EOF, got {after_abort:?}"
        );
        rx_fail.reset().await.unwrap();

        // Sibling stream on the same QUIC connection must still be completely healthy.
        sibling.send(Bytes::from_static(b"alive-2")).await.unwrap();
        assert_eq!(sibling.recv().await.unwrap().as_ref(), b"alive-2");
        sibling.shutdown_write().await.unwrap();
        assert!(sibling.recv().await.unwrap().is_empty());

        drop(busy_stream);
        drop(rx_fail);
        drop(sibling);
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn reset_with_zero_subscribers_persists_abort_for_subsequent_subscribers() {
        let (tunnel, _ev_rx, _rel, srv_task) = spawn_test_h3_server().await;
        let (send, recv) = open_connect(tunnel.conn(), "sibling-echo:443")
            .await
            .expect("open h3 connect stream");
        let stream = QuicProxyStream::new(send, recv);

        // Invoke reset() when zero in-flight operations are subscribed to abort notifications.
        stream
            .reset()
            .await
            .expect("uncontended reset must succeed");

        let mut sub = stream.abort_tx.subscribe();
        assert!(
            *sub.borrow_and_update(),
            "reset() with zero active operations must still persist `true` in abort watch channel"
        );

        drop(stream);
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn reset_returns_err_when_directional_lock_times_out() {
        let (tunnel, _ev_rx, _rel, srv_task) = spawn_test_h3_server().await;

        // 1. Send half lock held across reset() -> must return Err(ConnectFailed), not Ok(()).
        let (send_a, recv_a) = open_connect(tunnel.conn(), "sibling-echo:443")
            .await
            .expect("open stream A");
        let stream_a = QuicProxyStream::new(send_a, recv_a);
        let send_guard = stream_a.send.lock().await;
        let res_a = stream_a.reset().await;
        assert!(
            matches!(res_a, Err(ClientError::ConnectFailed)),
            "reset() must fail when send lock times out, got {res_a:?}"
        );
        drop(send_guard);
        stream_a
            .reset()
            .await
            .expect("subsequent reset after releasing send lock must succeed");

        // 2. Recv half lock held across reset() -> must return Err(ConnectFailed), not Ok(()).
        let (send_b, recv_b) = open_connect(tunnel.conn(), "sibling-echo:443")
            .await
            .expect("open stream B");
        let stream_b = QuicProxyStream::new(send_b, recv_b);
        let recv_guard = stream_b.recv.lock().await;
        let res_b = stream_b.reset().await;
        assert!(
            matches!(res_b, Err(ClientError::ConnectFailed)),
            "reset() must fail when recv lock times out, got {res_b:?}"
        );
        drop(recv_guard);
        stream_b
            .reset()
            .await
            .expect("subsequent reset after releasing recv lock must succeed");

        drop((stream_a, stream_b));
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn close_surfaces_finish_error_and_preserves_idempotency() {
        let (tunnel, _ev_rx, _rel, srv_task) = spawn_test_h3_server().await;

        // 1. Server sends STOP_SENDING on the stream's receive half before client calls close(),
        //    so un-aborted stream.finish() fails and close() MUST surface Err(ConnectFailed).
        let (send, recv) = open_connect(tunnel.conn(), "stop-sending-before-close:443")
            .await
            .expect("open stream");
        let stream = QuicProxyStream::new(send, recv);
        let marker = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("marker chunk")
            .unwrap();
        assert_eq!(marker.as_ref(), b"stopped");
        // Drain server FIN so the peer's STOP_SENDING frame has definitely been processed.
        let eof = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("server eof")
            .unwrap();
        assert!(eof.is_empty());

        let close_res = stream.close().await;
        assert!(
            matches!(close_res, Err(ClientError::ConnectFailed)),
            "close() must surface finish() error when un-aborted write finish fails, got {close_res:?}"
        );

        // 2. Idempotency: close() after reset() must still return Ok(()).
        stream.reset().await.unwrap();
        stream
            .close()
            .await
            .expect("close() after reset() must remain idempotent Ok(())");

        // 3. Idempotency: close() after successful shutdown_write() must still return Ok(()).
        let healthy = tunnel.open("sibling-echo:443").await.unwrap();
        healthy.shutdown_write().await.unwrap();
        healthy
            .close()
            .await
            .expect("close() after shutdown_write() must remain idempotent Ok(())");

        drop((stream, healthy));
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn p11_l1_reset_during_in_flight_recv_delivers_stop_sending_and_reset_stream_with_sibling_healthy()
     {
        let _sem_lock = pending_stop_test_lock().lock().await;
        let (tunnel, mut ev_rx, _rel, srv_task) = spawn_test_h3_server().await;

        // Open sibling stream on the exact same QUIC connection before the in-flight abort.
        let sibling = tunnel.open("sibling-echo:443").await.unwrap();
        sibling
            .send(Bytes::from_static(b"sibling-pre-inflight"))
            .await
            .unwrap();
        assert_eq!(
            sibling.recv().await.unwrap().as_ref(),
            b"sibling-pre-inflight"
        );

        let target: Arc<Box<dyn ProxyStream>> =
            Arc::new(tunnel.open("abort-in-flight-recv:443").await.unwrap());
        let first = tokio::time::timeout(Duration::from_secs(5), target.recv())
            .await
            .expect("first chunk")
            .unwrap();
        assert_eq!(first.as_ref(), b"first-chunk");

        // Park a real concurrent `recv()` task inside `h3_quinn::RecvStream::poll_data`
        // (`read_chunk_fut` active, `self.stream == None`) while server pauses 90ms.
        let reader_task = {
            let s = target.clone();
            tokio::spawn(async move { s.recv().await })
        };
        tokio::time::sleep(Duration::from_millis(35)).await;

        // Invoke reset() while `reader_task` is actively parked in `recv_data()`.
        tokio::time::timeout(Duration::from_secs(2), target.reset())
            .await
            .expect("reset during in-flight recv must complete promptly")
            .unwrap();

        let reader_res = tokio::time::timeout(Duration::from_secs(2), reader_task)
            .await
            .expect("in-flight recv must unwind promptly on reset")
            .unwrap();
        assert!(
            reader_res.is_err(),
            "in-flight recv aborted by reset() must return Err, got {reader_res:?}"
        );

        // Verify peer observes BOTH `RESET_STREAM(H3_REQUEST_CANCELLED)` on server recv AND
        // `STOP_SENDING(H3_REQUEST_CANCELLED)` (`0x10c`, NOT Drop's code 0!) on server send.
        let mut saw_recv = None;
        let mut saw_send = None;
        for _ in 0..2 {
            let ev = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
                .await
                .expect("server must observe both RESET_STREAM and STOP_SENDING")
                .unwrap();
            match ev {
                ServerEvent::AbortMidResponseRecv {
                    clean_eof,
                    remote_terminate_code,
                } => saw_recv = Some((clean_eof, remote_terminate_code)),
                ServerEvent::AbortMidResponseSend {
                    stopped,
                    remote_terminate_code,
                } => saw_send = Some((stopped, remote_terminate_code)),
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert_eq!(
            saw_recv,
            Some((false, Some(h3::error::Code::H3_REQUEST_CANCELLED))),
            "server recv must observe RESET_STREAM(H3_REQUEST_CANCELLED), not clean EOF"
        );
        assert_eq!(
            saw_send,
            Some((true, Some(h3::error::Code::H3_REQUEST_CANCELLED))),
            "server send must observe STOP_SENDING(H3_REQUEST_CANCELLED) (0x10c), not Drop code 0"
        );

        // Also verify externally-cancelled (dropped via timeout) in-flight `recv()` followed by
        // `reset()` delivers the exact same `RESET_STREAM` + `STOP_SENDING(H3_REQUEST_CANCELLED)`
        // without poisoning the HTTP/3 connection.
        let target2 = tunnel.open("abort-in-flight-recv:443").await.unwrap();
        let first2 = tokio::time::timeout(Duration::from_secs(5), target2.recv())
            .await
            .expect("first chunk on stream 2")
            .unwrap();
        assert_eq!(first2.as_ref(), b"first-chunk");
        let timed_out_recv = tokio::time::timeout(Duration::from_millis(35), target2.recv()).await;
        assert!(
            timed_out_recv.is_err(),
            "in-flight recv on stream 2 should park in read_chunk_fut until timeout"
        );
        tokio::time::timeout(Duration::from_secs(2), target2.reset())
            .await
            .expect("reset after dropped in-flight recv must complete promptly")
            .unwrap();

        let mut saw_recv2 = None;
        let mut saw_send2 = None;
        for _ in 0..2 {
            let ev = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
                .await
                .expect("server must observe both RESET_STREAM and STOP_SENDING on stream 2")
                .unwrap();
            match ev {
                ServerEvent::AbortMidResponseRecv {
                    clean_eof,
                    remote_terminate_code,
                } => saw_recv2 = Some((clean_eof, remote_terminate_code)),
                ServerEvent::AbortMidResponseSend {
                    stopped,
                    remote_terminate_code,
                } => saw_send2 = Some((stopped, remote_terminate_code)),
                other => panic!("unexpected event on stream 2: {other:?}"),
            }
        }
        assert_eq!(
            saw_recv2,
            Some((false, Some(h3::error::Code::H3_REQUEST_CANCELLED))),
            "stream 2 server recv must observe RESET_STREAM(H3_REQUEST_CANCELLED)"
        );
        assert_eq!(
            saw_send2,
            Some((true, Some(h3::error::Code::H3_REQUEST_CANCELLED))),
            "stream 2 server send must observe STOP_SENDING(H3_REQUEST_CANCELLED) (0x10c)"
        );

        // Sibling stream on the same QUIC connection stays completely healthy.
        sibling
            .send(Bytes::from_static(b"sibling-post-inflight"))
            .await
            .unwrap();
        assert_eq!(
            sibling.recv().await.unwrap().as_ref(),
            b"sibling-post-inflight"
        );
        sibling.shutdown_write().await.unwrap();
        assert!(sibling.recv().await.unwrap().is_empty());

        drop(target);
        drop(target2);
        drop(sibling);
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn p11_l1_reset_during_in_flight_recv_silent_peer_over_1s_delivers_stop_sending_and_leaks_zero_tasks()
     {
        let _sem_lock = pending_stop_test_lock().lock().await;
        let (tunnel, mut ev_rx, _rel, srv_task) = spawn_test_h3_server().await;

        let sibling = tunnel.open("sibling-echo:443").await.unwrap();
        sibling
            .send(Bytes::from_static(b"sib-pre-silent"))
            .await
            .unwrap();
        assert_eq!(sibling.recv().await.unwrap().as_ref(), b"sib-pre-silent");

        // --- Part 1: Silent peer for 1.2s (> 1s) after client reset() during active recv(), then
        //     server resumes sending -> MUST observe BOTH RESET_STREAM(0x10c) and
        //     STOP_SENDING(0x10c) (NOT Drop's code 0!), sibling stays healthy, and 0 tasks leak! ---
        let (send1, recv1) = open_connect(tunnel.conn(), "abort-silent-peer-then-send:443")
            .await
            .expect("open silent-peer stream 1");
        let stream1 = Arc::new(QuicProxyStream::new(send1, recv1));
        let tasks1 = stream1.pending_stop_task_counter();

        let first = tokio::time::timeout(Duration::from_secs(5), stream1.recv())
            .await
            .expect("first chunk")
            .unwrap();
        assert_eq!(first.as_ref(), b"first-chunk");

        let reader1 = {
            let s = stream1.clone();
            tokio::spawn(async move { s.recv().await })
        };
        tokio::time::sleep(Duration::from_millis(35)).await;

        // Reset completes immediately while peer stays silent for 1.2s.
        tokio::time::timeout(Duration::from_millis(500), stream1.reset())
            .await
            .expect("reset during silent in-flight recv must complete promptly")
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), reader1)
                .await
                .expect("in-flight reader must unwind promptly")
                .unwrap()
                .is_err()
        );

        // Server recv observes RESET_STREAM(0x10c) IMMEDIATELY during the 1.2s silence.
        let recv_ev = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
            .await
            .expect("server recv must observe RESET_STREAM(0x10c) promptly")
            .unwrap();
        match recv_ev {
            ServerEvent::AbortMidResponseRecv {
                clean_eof,
                remote_terminate_code,
            } => {
                assert!(!clean_eof, "reset must not look like clean EOF");
                assert_eq!(
                    remote_terminate_code,
                    Some(h3::error::Code::H3_REQUEST_CANCELLED)
                );
            }
            other => panic!("expected AbortMidResponseRecv, got {other:?}"),
        }

        // Sibling stream stays completely healthy right in the middle of the 1.2s silence!
        sibling
            .send(Bytes::from_static(b"sib-during-silence"))
            .await
            .unwrap();
        assert_eq!(
            sibling.recv().await.unwrap().as_ref(),
            b"sib-during-silence"
        );

        // After 1.2s silence, server attempts to send -> observes STOP_SENDING(0x10c), NOT code 0!
        let send_ev = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
            .await
            .expect("server send must observe STOP_SENDING(0x10c) after 1.2s silence")
            .unwrap();
        match send_ev {
            ServerEvent::AbortMidResponseSend {
                stopped,
                remote_terminate_code,
            } => {
                assert!(stopped, "server send must be stopped");
                assert_eq!(
                    remote_terminate_code,
                    Some(h3::error::Code::H3_REQUEST_CANCELLED),
                    "silent peer > 1s must observe STOP_SENDING(0x10c), NOT quinn Drop code 0"
                );
            }
            other => panic!("expected AbortMidResponseSend, got {other:?}"),
        }

        // Background pending-stop flush task must exit cleanly with 0 leaked tasks!
        tokio::time::timeout(Duration::from_secs(2), async {
            while tasks1.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pending-stop flush task for stream 1 must exit cleanly with 0 tasks leaked");

        // --- Part 2: Silent peer for 1.1s that NEVER sends further DATA (only closes stream) ->
        //     server observes RESET_STREAM(0x10c), sibling stays healthy, and 0 tasks leak! ---
        let (send2, recv2) = open_connect(tunnel.conn(), "abort-silent-peer-no-data:443")
            .await
            .expect("open silent-peer stream 2");
        let stream2 = Arc::new(QuicProxyStream::new(send2, recv2));
        let tasks2 = stream2.pending_stop_task_counter();

        let first2 = tokio::time::timeout(Duration::from_secs(5), stream2.recv())
            .await
            .expect("first chunk stream 2")
            .unwrap();
        assert_eq!(first2.as_ref(), b"first-chunk");

        let reader2 = {
            let s = stream2.clone();
            tokio::spawn(async move { s.recv().await })
        };
        tokio::time::sleep(Duration::from_millis(35)).await;
        stream2.reset().await.unwrap();
        assert!(reader2.await.unwrap().is_err());

        let recv_ev2 = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
            .await
            .expect("stream 2 server recv must observe RESET_STREAM(0x10c)")
            .unwrap();
        match recv_ev2 {
            ServerEvent::AbortMidResponseRecv {
                clean_eof,
                remote_terminate_code,
            } => {
                assert!(!clean_eof);
                assert_eq!(
                    remote_terminate_code,
                    Some(h3::error::Code::H3_REQUEST_CANCELLED)
                );
            }
            other => panic!("unexpected event for stream 2: {other:?}"),
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while tasks2.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pending-stop flush task for no-data silent peer must exit with 0 tasks leaked");

        sibling
            .send(Bytes::from_static(b"sib-post-silent"))
            .await
            .unwrap();
        assert_eq!(sibling.recv().await.unwrap().as_ref(), b"sib-post-silent");
        sibling.shutdown_write().await.unwrap();
        assert!(sibling.recv().await.unwrap().is_empty());

        drop((stream1, stream2, sibling, tunnel));
        srv_task.abort();
    }

    #[tokio::test]
    async fn n8_quic_datagram_recv_datagram_distinguishes_zero_byte_packet_from_eof() {
        let (tunnel, _ev_rx, _rel, srv_task) = spawn_test_h3_server().await;

        let mut flow = tunnel
            .open_datagram("zero-byte-udp:53")
            .await
            .expect("open CONNECT-UDP association");
        flow.send(Bytes::from_static(b"go"))
            .await
            .expect("trigger server datagrams");

        let d1 = tokio::time::timeout(Duration::from_secs(3), flow.recv_datagram())
            .await
            .expect("first datagram")
            .expect("first datagram ok");
        assert_eq!(d1, Some(Bytes::from_static(b"before-empty")));

        // Genuine 0-byte UDP packet MUST arrive as `Ok(Some(empty))`, NOT `Ok(None)` EOF!
        let d2 = tokio::time::timeout(Duration::from_secs(3), flow.recv_datagram())
            .await
            .expect("zero-byte datagram")
            .expect("zero-byte datagram ok");
        assert_eq!(
            d2,
            Some(Bytes::new()),
            "zero-length UDP datagram must return Ok(Some(empty)), not Ok(None) EOF"
        );

        let d3 = tokio::time::timeout(Duration::from_secs(3), flow.recv_datagram())
            .await
            .expect("third datagram after empty")
            .expect("third datagram ok");
        assert_eq!(d3, Some(Bytes::from_static(b"after-empty")));

        // Ack receipt so server closes the CONNECT-UDP stream cleanly -> typed `Ok(None)` EOF!
        flow.send(Bytes::from_static(b"got-all-3")).await.unwrap();
        let eof = tokio::time::timeout(Duration::from_secs(3), flow.recv_datagram())
            .await
            .expect("clean EOF after server close")
            .expect("clean EOF ok");
        assert_eq!(
            eof, None,
            "closed CONNECT-UDP association must return Ok(None)"
        );

        flow.close().await.unwrap();
        drop(flow);
        drop(tunnel);
        srv_task.abort();
    }

    #[tokio::test]
    async fn r5_r412_pending_stop_64_65_cap_and_timeout_exceeded_returns_all_permits_zero_leaks() {
        let _sem_lock = pending_stop_test_lock().lock().await;
        // Wait briefly for any prior unrelated test's cleanup tasks to return all 64 permits.
        tokio::time::timeout(Duration::from_secs(2), async {
            while pending_stop_flush_semaphore().available_permits() != MAX_PENDING_STOP_FLUSH_TASKS
                || ACTIVE_PENDING_STOP_FLUSH_TASKS.load(Ordering::Acquire) != 0
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("semaphore must start clean at 64 permits and 0 active flush tasks");

        // --- Part 1: Saturate all 64 MAX_PENDING_STOP_FLUSH_TASKS permits with silent peers,
        //     trigger the 65th reset, verify cap <= 64, observe peer codes on both sides, release,
        //     and assert 0 active tasks and all 64 permits returned! ---
        {
            let (tunnel, mut ev_rx, _rel, silent_gate_tx, srv_task) =
                spawn_test_h3_server_with_silent_gate().await;

            let sibling = tunnel.open("sibling-echo:443").await.unwrap();
            sibling.send(Bytes::from_static(b"sib-64")).await.unwrap();
            assert_eq!(sibling.recv().await.unwrap().as_ref(), b"sib-64");

            let mut streams = Vec::with_capacity(MAX_PENDING_STOP_FLUSH_TASKS + 1);
            let mut readers = Vec::with_capacity(MAX_PENDING_STOP_FLUSH_TASKS + 1);
            for idx in 0..=MAX_PENDING_STOP_FLUSH_TASKS {
                let (send, recv) = open_connect(tunnel.conn(), "abort-silent-gated:443")
                    .await
                    .unwrap_or_else(|e| panic!("open silent stream {idx}: {e}"));
                let s = Arc::new(QuicProxyStream::new(send, recv));
                let first = tokio::time::timeout(Duration::from_secs(5), s.recv())
                    .await
                    .expect("initial chunk")
                    .unwrap();
                assert_eq!(first.as_ref(), b"first-chunk");
                let reader = {
                    let s = s.clone();
                    tokio::spawn(async move { s.recv().await })
                };
                streams.push(s);
                readers.push(reader);
            }
            // Give all 65 readers time to park inside `h3_quinn::RecvStream::read_chunk_fut`.
            tokio::time::sleep(Duration::from_millis(60)).await;

            // Reset the first 64 streams -> saturates all 64 background flush permits!
            for s in &streams[..MAX_PENDING_STOP_FLUSH_TASKS] {
                tokio::time::timeout(Duration::from_millis(500), s.reset())
                    .await
                    .expect("reset stream in 0..64 must complete promptly")
                    .unwrap();
            }
            assert_eq!(
                ACTIVE_PENDING_STOP_FLUSH_TASKS.load(Ordering::Acquire),
                MAX_PENDING_STOP_FLUSH_TASKS,
                "first 64 silent resets must occupy all 64 bounded flush task slots"
            );
            assert_eq!(
                pending_stop_flush_semaphore().available_permits(),
                0,
                "all 64 process-wide permits must be in use"
            );

            // Trigger the 65th silent reset -> MUST NOT spawn a 65th task; falls back synchronously!
            tokio::time::timeout(
                Duration::from_millis(500),
                streams[MAX_PENDING_STOP_FLUSH_TASKS].reset(),
            )
            .await
            .expect("65th reset under saturated semaphore must complete immediately")
            .unwrap();
            assert_eq!(
                ACTIVE_PENDING_STOP_FLUSH_TASKS.load(Ordering::Acquire),
                MAX_PENDING_STOP_FLUSH_TASKS,
                "active flush tasks must NEVER exceed MAX_PENDING_STOP_FLUSH_TASKS (64)"
            );
            assert_eq!(pending_stop_flush_semaphore().available_permits(), 0);
            assert_eq!(
                streams[MAX_PENDING_STOP_FLUSH_TASKS]
                    .pending_stop_task_counter()
                    .load(Ordering::Acquire),
                0,
                "65th stream must fall back without spawning a background task"
            );

            for reader in readers {
                assert!(
                    tokio::time::timeout(Duration::from_secs(2), reader)
                        .await
                        .expect("parked reader must unwind")
                        .unwrap()
                        .is_err()
                );
            }

            // Release all 65 silent server peers so they attempt `send_data` and report codes.
            let _ = silent_gate_tx.send(true);

            let total_streams = MAX_PENDING_STOP_FLUSH_TASKS + 1;
            let mut recv_cancelled_count = 0usize;
            let mut send_stopped_count = 0usize;
            let mut send_0x10c_count = 0usize;
            let mut send_fallback_count = 0usize;
            for _ in 0..(total_streams * 2) {
                let ev = tokio::time::timeout(Duration::from_secs(10), ev_rx.recv())
                    .await
                    .expect("server must report RESET_STREAM and STOP_SENDING for all 65 streams")
                    .unwrap();
                match ev {
                    ServerEvent::AbortMidResponseRecv {
                        clean_eof,
                        remote_terminate_code,
                    } => {
                        assert!(!clean_eof, "reset must never look like clean EOF");
                        assert_eq!(
                            remote_terminate_code,
                            Some(h3::error::Code::H3_REQUEST_CANCELLED)
                        );
                        recv_cancelled_count += 1;
                    }
                    ServerEvent::AbortMidResponseSend {
                        stopped,
                        remote_terminate_code,
                    } => {
                        assert!(stopped, "server send must be stopped on all 65 streams");
                        send_stopped_count += 1;
                        if remote_terminate_code == Some(h3::error::Code::H3_REQUEST_CANCELLED) {
                            send_0x10c_count += 1;
                        } else {
                            send_fallback_count += 1;
                        }
                    }
                    other => panic!("unexpected event: {other:?}"),
                }
            }
            assert_eq!(recv_cancelled_count, total_streams);
            assert_eq!(send_stopped_count, total_streams);
            assert_eq!(
                send_0x10c_count, MAX_PENDING_STOP_FLUSH_TASKS,
                "all 64 permit-backed streams must deliver exact STOP_SENDING(0x10c)"
            );
            assert_eq!(
                send_fallback_count, 1,
                "only the 65th overflow stream may use synchronous Drop fallback"
            );

            // All 64 flush tasks must exit cleanly and return 100% of semaphore permits!
            tokio::time::timeout(Duration::from_secs(3), async {
                while ACTIVE_PENDING_STOP_FLUSH_TASKS.load(Ordering::Acquire) != 0
                    || pending_stop_flush_semaphore().available_permits()
                        != MAX_PENDING_STOP_FLUSH_TASKS
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("all 64 flush tasks must exit cleanly and return all 64 permits");
            assert_eq!(ACTIVE_PENDING_STOP_FLUSH_TASKS.load(Ordering::Acquire), 0);
            assert_eq!(
                pending_stop_flush_semaphore().available_permits(),
                MAX_PENDING_STOP_FLUSH_TASKS
            );

            // Sibling stream stays healthy throughout 64/65 saturation!
            sibling
                .send(Bytes::from_static(b"sib-post-65"))
                .await
                .unwrap();
            assert_eq!(sibling.recv().await.unwrap().as_ref(), b"sib-post-65");
            sibling.shutdown_write().await.unwrap();
            assert!(sibling.recv().await.unwrap().is_empty());

            drop((streams, sibling, tunnel));
            srv_task.abort();
        }

        // --- Part 2: Silent peer exceeding `pending_stop_flush_timeout` (200ms test timeout with
        //     450ms silent peer) -> flush task exits cleanly on timeout, peer receives
        //     RESET_STREAM(0x10c) + fallback STOP_SENDING, active tasks == 0, permits == 64! ---
        {
            let (tunnel, mut ev_rx, _rel, srv_task) = spawn_test_h3_server().await;
            let (send, recv) = open_connect(tunnel.conn(), "abort-silent-exceed-timeout:443")
                .await
                .expect("open timeout-exceeded stream");
            let stream = Arc::new(QuicProxyStream::new_with_flush_timeout(
                send,
                recv,
                Duration::from_millis(200),
            ));
            let tasks = stream.pending_stop_task_counter();

            let first = tokio::time::timeout(Duration::from_secs(5), stream.recv())
                .await
                .expect("first chunk")
                .unwrap();
            assert_eq!(first.as_ref(), b"first-chunk");

            let reader = {
                let s = stream.clone();
                tokio::spawn(async move { s.recv().await })
            };
            tokio::time::sleep(Duration::from_millis(35)).await;

            stream.reset().await.unwrap();
            assert!(reader.await.unwrap().is_err());
            assert_eq!(tasks.load(Ordering::Acquire), 1);
            assert_eq!(
                pending_stop_flush_semaphore().available_permits(),
                MAX_PENDING_STOP_FLUSH_TASKS - 1
            );

            // Server recv immediately observes RESET_STREAM(0x10c).
            let recv_ev = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
                .await
                .expect("server recv observes RESET_STREAM(0x10c)")
                .unwrap();
            match recv_ev {
                ServerEvent::AbortMidResponseRecv {
                    clean_eof,
                    remote_terminate_code,
                } => {
                    assert!(!clean_eof);
                    assert_eq!(
                        remote_terminate_code,
                        Some(h3::error::Code::H3_REQUEST_CANCELLED)
                    );
                }
                other => panic!("unexpected recv event: {other:?}"),
            }

            // Flush task MUST exit on its 200ms timeout (well before server wakes at 450ms!) and
            // return its semaphore permit with 0 active tasks.
            tokio::time::timeout(Duration::from_millis(380), async {
                while tasks.load(Ordering::Acquire) != 0
                    || ACTIVE_PENDING_STOP_FLUSH_TASKS.load(Ordering::Acquire) != 0
                    || pending_stop_flush_semaphore().available_permits()
                        != MAX_PENDING_STOP_FLUSH_TASKS
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("flush task must exit cleanly at 200ms timeout and return all 64 permits");

            // At 450ms, server attempts `send_data` and observes fallback STOP_SENDING (`stopped`).
            let send_ev = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
                .await
                .expect("server send must observe STOP_SENDING after timeout fallback")
                .unwrap();
            match send_ev {
                ServerEvent::AbortMidResponseSend { stopped, .. } => {
                    assert!(
                        stopped,
                        "server send must be stopped by fallback STOP_SENDING after timeout"
                    );
                }
                other => panic!("unexpected send event: {other:?}"),
            }

            assert_eq!(ACTIVE_PENDING_STOP_FLUSH_TASKS.load(Ordering::Acquire), 0);
            assert_eq!(
                pending_stop_flush_semaphore().available_permits(),
                MAX_PENDING_STOP_FLUSH_TASKS
            );

            drop((stream, tunnel));
            srv_task.abort();
        }
    }
}
