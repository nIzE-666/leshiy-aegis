//! Bidirectional copy between a local client socket and a `ProxyStream`, counting
//! bytes in each direction for live speed display.
use crate::error::{ClientError, Result};
use crate::stats::ByteCounters;
use crate::stream::ProxyStream;
use bytes::BytesMut;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

/// Read-buffer size: refilled per read, handed downstream as a zero-copy `Bytes`.
const READ_CHUNK: usize = 16384;

/// Maximum silence allowed in the remaining direction after the opposite direction has cleanly
/// half-closed (prevents leaked half-open relays without aborting healthy slow downloads).
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard total cap for draining a half-closed stream even under slow trickle traffic.
const HALF_CLOSE_TOTAL_LIMIT: Duration = Duration::from_secs(600);

/// Bounded timeout for write-side FIN (`shutdown_write`), local socket `shutdown()`, and stream
/// teardown (`reset()` / `close()`). Applied only after EOF or error — never on live traffic.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Pump bytes between `client` and `stream`, tallying upload (client→tunnel) and download
/// (tunnel→client) bytes into `counters`.
///
/// - When `stream.supports_half_close()` is `true` (QUIC L1 or L2 with `CAP_HALF_CLOSE`), each
///   direction propagates clean FIN independently (`shutdown_write()` / `cw.shutdown()`) so a
///   client that finishes sending a request and closes its write half still receives the full
///   delayed server response, bounded by [`HALF_CLOSE_IDLE_TIMEOUT`],
///   [`HALF_CLOSE_TOTAL_LIMIT`], and [`SHUTDOWN_TIMEOUT`].
/// - Errors from `stream.recv()`, writes, or `shutdown()` are NEVER silently treated as clean EOF;
///   any error cancels the reverse direction, triggers bounded urgent `stream.reset()`, and
///   returns the original root cause.
pub async fn pump<C, S>(client: C, stream: &mut S, counters: Arc<ByteCounters>) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: ProxyStream + ?Sized,
{
    pump_with_limits(
        client,
        stream,
        counters,
        HALF_CLOSE_IDLE_TIMEOUT,
        HALF_CLOSE_TOTAL_LIMIT,
        SHUTDOWN_TIMEOUT,
    )
    .await
}

async fn await_half_close_step<F, T>(
    fut: F,
    peer_done: &tokio::sync::watch::Receiver<Option<Instant>>,
    idle_limit: Duration,
    total_limit: Duration,
) -> std::result::Result<T, ClientError>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    let mut peer_done = peer_done.clone();
    loop {
        let done = *peer_done.borrow_and_update();
        if let Some(done_at) = done {
            let total_rem = done_at
                .checked_add(total_limit)
                .map(|deadline| deadline.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::MAX);
            if total_rem.is_zero() {
                return Err(ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "half-close drain total limit exceeded",
                )));
            }
            let budget = idle_limit.min(total_rem);
            return tokio::time::timeout(budget, &mut fut).await.map_err(|_| {
                ClientError::Io(std::io::Error::new(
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

async fn await_shutdown_step<F, T>(
    fut: F,
    peer_done: &tokio::sync::watch::Receiver<Option<Instant>>,
    shutdown_limit: Duration,
    total_limit: Duration,
    timeout_msg: &'static str,
) -> std::result::Result<T, ClientError>
where
    F: std::future::Future<Output = T>,
{
    let budget = if let Some(done_at) = *peer_done.borrow() {
        let total_rem = done_at
            .checked_add(total_limit)
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::MAX);
        if total_rem.is_zero() {
            return Err(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "half-close drain total limit exceeded",
            )));
        }
        shutdown_limit.min(total_rem)
    } else {
        shutdown_limit
    };
    tokio::time::timeout(budget, fut).await.map_err(|_| {
        ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            timeout_msg,
        ))
    })
}

async fn write_all_counted<W: AsyncWrite + Unpin>(
    cw: &mut W,
    mut buf: &[u8],
    counters: &ByteCounters,
) -> std::io::Result<()> {
    while !buf.is_empty() {
        match cw.write(buf).await {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                counters.add_down(n as u64);
                buf = &buf[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn write_all_counted_half_close<W: AsyncWrite + Unpin>(
    cw: &mut W,
    mut buf: &[u8],
    counters: &ByteCounters,
    peer_done: &tokio::sync::watch::Receiver<Option<Instant>>,
    idle_limit: Duration,
    total_limit: Duration,
) -> Result<()> {
    while !buf.is_empty() {
        match await_half_close_step(cw.write(buf), peer_done, idle_limit, total_limit).await? {
            Ok(0) => {
                return Err(ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                )));
            }
            Ok(n) => {
                counters.add_down(n as u64);
                buf = &buf[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ClientError::Io(e)),
        }
    }
    Ok(())
}

async fn pump_with_limits<C, S>(
    client: C,
    stream: &mut S,
    counters: Arc<ByteCounters>,
    idle_limit: Duration,
    total_limit: Duration,
    shutdown_limit: Duration,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: ProxyStream + ?Sized,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let half_close = stream.supports_half_close();
    let result: Result<()> = if half_close {
        let (peer_done_tx, peer_done_rx) = tokio::sync::watch::channel::<Option<Instant>>(None);
        let mark_done = || {
            peer_done_tx.send_if_modified(|slot| {
                if slot.is_none() {
                    *slot = Some(Instant::now());
                    true
                } else {
                    false
                }
            });
        };

        let upload = async {
            let mut rbuf = BytesMut::with_capacity(READ_CHUNK);
            loop {
                let n = await_half_close_step(
                    cr.read_buf(&mut rbuf),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await??;
                if n == 0 {
                    // Record first EOF BEFORE shutdown_write() so half-close bounding starts
                    // immediately even if shutdown_write() blocks.
                    mark_done();
                    await_shutdown_step(
                        stream.shutdown_write(),
                        &peer_done_rx,
                        shutdown_limit,
                        total_limit,
                        "stream shutdown_write timed out",
                    )
                    .await??;
                    return Ok(());
                }
                let chunk = rbuf.split().freeze();
                let len = chunk.len() as u64;
                await_half_close_step(stream.send(chunk), &peer_done_rx, idle_limit, total_limit)
                    .await??;
                counters.add_up(len);
                rbuf.reserve(READ_CHUNK);
            }
        };
        let download = async {
            loop {
                match await_half_close_step(stream.recv(), &peer_done_rx, idle_limit, total_limit)
                    .await??
                {
                    b if !b.is_empty() => {
                        write_all_counted_half_close(
                            &mut cw,
                            &b,
                            &counters,
                            &peer_done_rx,
                            idle_limit,
                            total_limit,
                        )
                        .await?;
                    }
                    _ => {
                        // Record first EOF BEFORE local shutdown() and propagate shutdown errors
                        // (e.g. BrokenPipe) rather than swallowing them as clean EOF.
                        mark_done();
                        await_shutdown_step(
                            cw.shutdown(),
                            &peer_done_rx,
                            shutdown_limit,
                            total_limit,
                            "local client shutdown timed out",
                        )
                        .await??;
                        return Ok(());
                    }
                }
            }
        };
        tokio::try_join!(upload, download).map(|_| ())
    } else {
        // Legacy peer without CAP_HALF_CLOSE: keep single-completion termination while still
        // propagating `stream.recv()` and `cw.shutdown()` errors rather than collapsing them to
        // clean EOF.
        let upload = async {
            let mut rbuf = BytesMut::with_capacity(READ_CHUNK);
            loop {
                if cr.read_buf(&mut rbuf).await? == 0 {
                    return Ok(());
                }
                let chunk = rbuf.split().freeze();
                let len = chunk.len() as u64;
                stream.send(chunk).await?;
                counters.add_up(len);
                rbuf.reserve(READ_CHUNK);
            }
        };
        let download = async {
            loop {
                match stream.recv().await? {
                    b if !b.is_empty() => {
                        write_all_counted(&mut cw, &b, &counters).await?;
                    }
                    _ => {
                        tokio::time::timeout(shutdown_limit, cw.shutdown())
                            .await
                            .map_err(|_| {
                                ClientError::Io(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "local client shutdown timed out",
                                ))
                            })??;
                        return Ok(());
                    }
                }
            }
        };
        tokio::select! {
            result = upload => result,
            result = download => result,
        }
    };

    if result.is_err() {
        match tokio::time::timeout(shutdown_limit, stream.reset()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "pump cleanup reset failed after primary error");
            }
            Err(_) => {
                tracing::warn!("pump cleanup reset timed out after primary error");
            }
        }
        return result;
    }
    match tokio::time::timeout(shutdown_limit, stream.close()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "pump graceful stream close failed; resetting stream");
            match tokio::time::timeout(shutdown_limit, stream.reset()).await {
                Ok(Ok(())) => {}
                Ok(Err(re)) => {
                    tracing::debug!(error = %re, "pump fallback reset failed after close error");
                }
                Err(_) => {
                    tracing::warn!("pump fallback reset timed out after close error");
                }
            }
            Err(e)
        }
        Err(_) => {
            tracing::warn!("pump graceful stream close timed out; resetting stream");
            match tokio::time::timeout(shutdown_limit, stream.reset()).await {
                Ok(Ok(())) => {}
                Ok(Err(re)) => {
                    tracing::debug!(error = %re, "pump fallback reset failed after close timeout");
                }
                Err(_) => {
                    tracing::warn!("pump fallback reset timed out after close timeout");
                }
            }
            Err(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "stream close timed out",
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ClientError;
    use async_trait::async_trait;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// Fake stream: returns queued download chunks then clean EOF (`Ok(Bytes::new())`); records
    /// uploads. `recv_pends` makes `recv` hang forever once the queue empties.
    struct FakeStream {
        incoming: Mutex<VecDeque<bytes::Bytes>>,
        recv_pends: bool,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    #[async_trait]
    impl ProxyStream for FakeStream {
        async fn send(&self, data: bytes::Bytes) -> Result<()> {
            self.sent.lock().unwrap().extend_from_slice(&data);
            Ok(())
        }
        async fn recv(&self) -> Result<bytes::Bytes> {
            if let Some(chunk) = { self.incoming.lock().unwrap().pop_front() } {
                Ok(chunk)
            } else if self.recv_pends {
                std::future::pending::<()>().await;
                unreachable!()
            } else {
                Ok(bytes::Bytes::new())
            }
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct BlockedSend {
        sending: tokio::sync::Notify,
        release: Arc<tokio::sync::Notify>,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    #[async_trait]
    impl ProxyStream for BlockedSend {
        async fn send(&self, data: bytes::Bytes) -> Result<()> {
            // A partial write before blocking catches accidental cancellation/retry.
            self.sent.lock().unwrap().extend_from_slice(&data[..1]);
            self.sending.notify_one();
            self.release.notified().await;
            self.sent.lock().unwrap().extend_from_slice(&data[1..]);
            Ok(())
        }
        async fn recv(&self) -> Result<bytes::Bytes> {
            self.sending.notified().await;
            Ok(bytes::Bytes::from_static(b"reply"))
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn blocked_upload_does_not_block_download() {
        let (client, mut peer) = tokio::io::duplex(64);
        let release = Arc::new(tokio::sync::Notify::new());
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut stream = BlockedSend {
            sending: tokio::sync::Notify::new(),
            release: release.clone(),
            sent: sent.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let peer = async {
                peer.write_all(b"request").await.unwrap();
                let mut reply = [0; 5];
                peer.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"reply");
                assert_eq!(&*sent.lock().unwrap(), b"r");
                release.notify_one();
                peer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(pump(client, &mut stream, counters.clone()), peer);
            result.unwrap();
        })
        .await
        .expect("blocked upload prevented reverse progress");
        assert_eq!(counters.totals(), (7, 5));
        assert_eq!(&*sent.lock().unwrap(), b"request");
    }

    #[tokio::test]
    async fn blocked_download_does_not_block_upload() {
        // The download chunk exceeds the entire local socket capacity. Do not drain
        // it until the upload has crossed the tunnel boundary.
        let (client, mut peer) = tokio::io::duplex(8);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut fake = FakeStream {
            incoming: Mutex::new(VecDeque::from([bytes::Bytes::from_static(
                b"download larger than socket",
            )])),
            recv_pends: true,
            sent: sent.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let peer_work = async {
                while counters.totals().1 == 0 {
                    tokio::task::yield_now().await;
                }
                peer.write_all(b"request").await.unwrap();
                while sent.lock().unwrap().is_empty() {
                    tokio::task::yield_now().await;
                }
                assert_eq!(&*sent.lock().unwrap(), b"request");
                let mut data = [0; 27];
                peer.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"download larger than socket");
                peer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(pump(client, &mut fake, counters.clone()), peer_work);
            result.unwrap();
        })
        .await
        .expect("blocked download prevented reverse progress");
        assert_eq!(counters.totals(), (7, 27));
    }

    #[tokio::test]
    async fn pump_counts_upload() {
        let (client, mut peer) = tokio::io::duplex(1024);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut fake = FakeStream {
            incoming: Mutex::new(VecDeque::new()),
            recv_pends: true, // recv never fires; isolate the upload path
            sent: sent.clone(),
        };
        let counters = Arc::new(ByteCounters::new());

        // Write 5 bytes client→tunnel, then close the write half to end the loop.
        let writer = tokio::spawn(async move {
            peer.write_all(b"hello").await.unwrap();
            peer.shutdown().await.unwrap();
        });

        pump(client, &mut fake, counters.clone()).await.unwrap();
        writer.await.unwrap();

        assert_eq!(counters.totals().0, 5, "upload bytes");
        assert_eq!(&*sent.lock().unwrap(), b"hello");
    }

    #[tokio::test]
    async fn pump_counts_download() {
        // Keep the peer end alive (never writes/closes) so the client-read arm pends.
        let (client, _peer_keepalive) = tokio::io::duplex(1024);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut incoming = VecDeque::new();
        incoming.push_back(bytes::Bytes::from_static(b"world!!")); // 7 bytes
        let mut fake = FakeStream {
            incoming: Mutex::new(incoming),
            recv_pends: false, // after the one chunk, recv errors => EOF
            sent: sent.clone(),
        };
        let counters = Arc::new(ByteCounters::new());

        pump(client, &mut fake, counters.clone()).await.unwrap();

        assert_eq!(counters.totals().1, 7, "download bytes");
    }

    #[tokio::test]
    async fn pump_propagates_recv_error_and_triggers_reset() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct ErroringStream {
            reset_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for ErroringStream {
            async fn send(&self, _data: bytes::Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                Err(ClientError::ConnectFailed)
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let (client, _peer_keepalive) = tokio::io::duplex(1024);
        let reset_called = Arc::new(AtomicBool::new(false));
        let mut s = ErroringStream {
            reset_called: reset_called.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        let res = pump(client, &mut s, counters).await;
        assert!(
            res.is_err(),
            "stream recv error must NOT collapse to Ok(())"
        );
        assert!(
            reset_called.load(Ordering::Acquire),
            "error must trigger reset()"
        );
    }

    #[tokio::test]
    async fn pump_half_close_delivers_delayed_large_response_and_handles_mid_write_drop() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct HalfCloseStream {
            sent: Arc<Mutex<Vec<u8>>>,
            write_shut_done: Arc<AtomicBool>,
            write_shut: Arc<tokio::sync::Notify>,
            resp: Mutex<Option<bytes::Bytes>>,
            reset_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for HalfCloseStream {
            async fn send(&self, data: bytes::Bytes) -> Result<()> {
                self.sent.lock().unwrap().extend_from_slice(&data);
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                while !self.write_shut_done.load(Ordering::Acquire) {
                    self.write_shut.notified().await;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(self.resp.lock().unwrap().take().unwrap_or_default())
            }
            async fn shutdown_write(&self) -> Result<()> {
                self.write_shut_done.store(true, Ordering::Release);
                self.write_shut.notify_waiters();
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        // Case 1: client writes request + shuts down write half, then receives delayed response.
        let (client, mut peer) = tokio::io::duplex(4096);
        let payload = vec![0xABu8; 40_000];
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reset_called = Arc::new(AtomicBool::new(false));
        let mut s = HalfCloseStream {
            sent: sent.clone(),
            write_shut_done: Arc::new(AtomicBool::new(false)),
            write_shut: Arc::new(tokio::sync::Notify::new()),
            resp: Mutex::new(Some(bytes::Bytes::from(payload.clone()))),
            reset_called: reset_called.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        let peer_task = tokio::spawn(async move {
            peer.write_all(b"POST /verify").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.unwrap();
            got
        });
        pump(client, &mut s, counters.clone()).await.unwrap();
        let got = peer_task.await.unwrap();
        assert_eq!(got, payload);
        assert_eq!(&*sent.lock().unwrap(), b"POST /verify");
        assert!(!reset_called.load(Ordering::Acquire));

        // Case 2: peer stops reading mid-write_all -> explicit error, reset called, no duplicate.
        let (client2, peer2) = tokio::io::duplex(64);
        let sent2 = Arc::new(Mutex::new(Vec::new()));
        let reset2 = Arc::new(AtomicBool::new(false));
        let mut s2 = HalfCloseStream {
            sent: sent2.clone(),
            write_shut_done: Arc::new(AtomicBool::new(true)),
            write_shut: Arc::new(tokio::sync::Notify::new()),
            resp: Mutex::new(Some(bytes::Bytes::from(vec![0xCDu8; 16_384]))),
            reset_called: reset2.clone(),
        };
        s2.write_shut.notify_waiters();
        drop(peer2); // receiver gone mid-write
        let res2 = pump(client2, &mut s2, Arc::new(ByteCounters::new())).await;
        assert!(
            res2.is_err(),
            "mid-write peer drop must return explicit Err"
        );
        assert!(
            reset2.load(Ordering::Acquire),
            "mid-write error must call reset()"
        );
        assert!(
            sent2.lock().unwrap().is_empty(),
            "must not duplicate/re-send prefix"
        );
    }

    // ---- P0.2 deterministic fake-clock tests ----

    use std::io::ErrorKind;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};

    enum WriteMode {
        Normal,
        Pending,
        Error(ErrorKind),
    }

    enum ShutdownMode {
        Ok,
        Pending,
        Error(ErrorKind),
    }

    /// Test `AsyncRead + AsyncWrite` local socket whose write/shutdown behavior is scriptable.
    struct FaultyClient {
        reader: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        write_mode: WriteMode,
        shutdown_mode: ShutdownMode,
    }

    impl FaultyClient {
        fn new(
            duplex: tokio::io::DuplexStream,
            write_mode: WriteMode,
            shutdown_mode: ShutdownMode,
        ) -> Self {
            let (reader, writer) = tokio::io::split(duplex);
            Self {
                reader,
                writer,
                write_mode,
                shutdown_mode,
            }
        }
    }

    impl AsyncRead for FaultyClient {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.reader).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for FaultyClient {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            match self.write_mode {
                WriteMode::Normal => Pin::new(&mut self.writer).poll_write(cx, buf),
                WriteMode::Pending => Poll::Pending,
                WriteMode::Error(kind) => Poll::Ready(Err(std::io::Error::new(kind, "write err"))),
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.writer).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            match self.shutdown_mode {
                ShutdownMode::Ok => Pin::new(&mut self.writer).poll_shutdown(cx),
                ShutdownMode::Pending => Poll::Pending,
                ShutdownMode::Error(kind) => {
                    Poll::Ready(Err(std::io::Error::new(kind, "shutdown err")))
                }
            }
        }
    }

    #[tokio::test]
    async fn p02_variant_a_local_eof_pending_shutdown_write_and_silent_recv_times_out_bounded() {
        struct StuckShutdownStream {
            sent: Arc<Mutex<Vec<u8>>>,
            reset_called: Arc<AtomicBool>,
            reset_pends: bool,
        }

        #[async_trait]
        impl ProxyStream for StuckShutdownStream {
            async fn send(&self, data: bytes::Bytes) -> Result<()> {
                self.sent.lock().unwrap().extend_from_slice(&data);
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                std::future::pending::<()>().await;
                unreachable!()
            }
            async fn shutdown_write(&self) -> Result<()> {
                std::future::pending::<()>().await;
                unreachable!()
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                if self.reset_pends {
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        // Case A1: shutdown_write hangs forever, recv silent, reset completes normally.
        let (client, mut peer) = tokio::io::duplex(256);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reset_called = Arc::new(AtomicBool::new(false));
        let mut stream = StuckShutdownStream {
            sent: sent.clone(),
            reset_called: reset_called.clone(),
            reset_pends: false,
        };
        let counters = Arc::new(ByteCounters::new());
        peer.write_all(b"req").await.unwrap();
        peer.shutdown().await.unwrap();

        let idle = Duration::from_millis(160);
        let total = Duration::from_millis(450);
        let shutdown = Duration::from_millis(40);
        let t0 = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_millis(600),
            pump_with_limits(client, &mut stream, counters.clone(), idle, total, shutdown),
        )
        .await
        .expect("Variant A1: pump must fail within bounded timeout, not hang");

        assert!(
            matches!(res, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "Variant A1: expected TimedOut, got {res:?}"
        );
        assert!(
            t0.elapsed() < idle,
            "Variant A1: stuck shutdown_write must time out at shutdown_limit before idle_limit, took {:?}",
            t0.elapsed()
        );
        assert!(reset_called.load(Ordering::Acquire));
        assert_eq!(&*sent.lock().unwrap(), b"req");
        assert_eq!(counters.totals(), (3, 0));

        // Case A2: both shutdown_write AND reset hang forever -> still bounded, no hung task.
        let (client2, mut peer2) = tokio::io::duplex(256);
        let reset_called2 = Arc::new(AtomicBool::new(false));
        let mut stream2 = StuckShutdownStream {
            sent: Arc::new(Mutex::new(Vec::new())),
            reset_called: reset_called2.clone(),
            reset_pends: true,
        };
        peer2.shutdown().await.unwrap();

        let res2 = tokio::time::timeout(
            Duration::from_millis(600),
            pump_with_limits(
                client2,
                &mut stream2,
                Arc::new(ByteCounters::new()),
                idle,
                total,
                shutdown,
            ),
        )
        .await
        .expect("Variant A2: pump with hanging reset must still terminate bounded");
        assert!(
            matches!(res2, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "Variant A2: expected original TimedOut preserved, got {res2:?}"
        );
        assert!(reset_called2.load(Ordering::Acquire));

        // Case A3: clean shutdown_write followed by silent recv -> times out at idle_limit
        // (not prematurely at shutdown_limit) and triggers reset().
        struct CleanFinSilentRecv {
            reset_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for CleanFinSilentRecv {
            async fn send(&self, _data: bytes::Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                std::future::pending::<()>().await;
                unreachable!()
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }
        let (client3, mut peer3) = tokio::io::duplex(256);
        let reset3 = Arc::new(AtomicBool::new(false));
        let mut s3 = CleanFinSilentRecv {
            reset_called: reset3.clone(),
        };
        peer3.shutdown().await.unwrap();
        let t3 = Instant::now();
        let res3 = tokio::time::timeout(
            Duration::from_millis(600),
            pump_with_limits(
                client3,
                &mut s3,
                Arc::new(ByteCounters::new()),
                idle,
                total,
                shutdown,
            ),
        )
        .await
        .expect("Variant A3: silent recv after clean FIN must time out at idle_limit");
        assert!(
            matches!(res3, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "Variant A3: expected TimedOut, got {res3:?}"
        );
        assert!(
            t3.elapsed() >= idle.saturating_sub(Duration::from_millis(15)),
            "Variant A3: must wait full idle_limit, took {:?}",
            t3.elapsed()
        );
        assert!(reset3.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn p02_variant_b_remote_eof_pending_or_broken_pipe_local_shutdown() {
        struct EofStream {
            incoming: Mutex<VecDeque<bytes::Bytes>>,
            half_close: bool,
            reset_called: Arc<AtomicBool>,
            reset_fails: bool,
        }

        #[async_trait]
        impl ProxyStream for EofStream {
            async fn send(&self, _data: bytes::Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                Ok(self
                    .incoming
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_default())
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                if self.reset_fails {
                    Err(ClientError::ConnectFailed)
                } else {
                    Ok(())
                }
            }
            fn supports_half_close(&self) -> bool {
                self.half_close
            }
        }

        let idle = Duration::from_millis(160);
        let total = Duration::from_millis(450);
        let shutdown = Duration::from_millis(40);

        // Case B1: half-close stream remote EOF, local poll_shutdown stays Pending forever.
        let (duplex, _peer_keepalive) = tokio::io::duplex(256);
        let client = FaultyClient::new(duplex, WriteMode::Normal, ShutdownMode::Pending);
        let reset_b1 = Arc::new(AtomicBool::new(false));
        let mut s1 = EofStream {
            incoming: Mutex::new(VecDeque::from([bytes::Bytes::from_static(b"resp")])),
            half_close: true,
            reset_called: reset_b1.clone(),
            reset_fails: false,
        };
        let c1 = Arc::new(ByteCounters::new());
        let t0 = Instant::now();
        let res1 = tokio::time::timeout(
            Duration::from_millis(600),
            pump_with_limits(client, &mut s1, c1.clone(), idle, total, shutdown),
        )
        .await
        .expect("Variant B1: pending local poll_shutdown must time out, not hang");
        assert!(
            matches!(res1, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "Variant B1: expected TimedOut, got {res1:?}"
        );
        assert!(t0.elapsed() < idle);
        assert!(reset_b1.load(Ordering::Acquire));
        assert_eq!(c1.totals(), (0, 4));

        // Case B2: half-close stream remote EOF, local poll_shutdown returns BrokenPipe,
        // AND subsequent reset() also fails -> BrokenPipe MUST be preserved (not clean EOF
        // and not masked by reset error).
        let (duplex2, _peer_keepalive2) = tokio::io::duplex(256);
        let client2 = FaultyClient::new(
            duplex2,
            WriteMode::Normal,
            ShutdownMode::Error(ErrorKind::BrokenPipe),
        );
        let reset_b2 = Arc::new(AtomicBool::new(false));
        let mut s2 = EofStream {
            incoming: Mutex::new(VecDeque::from([bytes::Bytes::from_static(b"resp")])),
            half_close: true,
            reset_called: reset_b2.clone(),
            reset_fails: true,
        };
        let res2 = pump_with_limits(
            client2,
            &mut s2,
            Arc::new(ByteCounters::new()),
            idle,
            total,
            shutdown,
        )
        .await;
        assert!(
            matches!(res2, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::BrokenPipe),
            "Variant B2: expected BrokenPipe preserved, got {res2:?}"
        );
        assert!(reset_b2.load(Ordering::Acquire));

        // Case B3: legacy stream (supports_half_close = false) remote EOF + BrokenPipe shutdown.
        let (duplex3, _peer_keepalive3) = tokio::io::duplex(256);
        let client3 = FaultyClient::new(
            duplex3,
            WriteMode::Normal,
            ShutdownMode::Error(ErrorKind::BrokenPipe),
        );
        let reset_b3 = Arc::new(AtomicBool::new(false));
        let mut s3 = EofStream {
            incoming: Mutex::new(VecDeque::from([bytes::Bytes::from_static(b"resp")])),
            half_close: false,
            reset_called: reset_b3.clone(),
            reset_fails: true,
        };
        let res3 = pump_with_limits(
            client3,
            &mut s3,
            Arc::new(ByteCounters::new()),
            idle,
            total,
            shutdown,
        )
        .await;
        assert!(
            matches!(res3, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::BrokenPipe),
            "Variant B3: legacy shutdown must preserve BrokenPipe, got {res3:?}"
        );
        assert!(reset_b3.load(Ordering::Acquire));

        // Case B4: local poll_write returns BrokenPipe -> propagates BrokenPipe (even if reset
        // also fails) and does NOT count unconfirmed download bytes.
        let (duplex4, _peer_keepalive4) = tokio::io::duplex(256);
        let client4 = FaultyClient::new(
            duplex4,
            WriteMode::Error(ErrorKind::BrokenPipe),
            ShutdownMode::Ok,
        );
        let reset_b4 = Arc::new(AtomicBool::new(false));
        let mut s4 = EofStream {
            incoming: Mutex::new(VecDeque::from([bytes::Bytes::from_static(
                b"never-written",
            )])),
            half_close: true,
            reset_called: reset_b4.clone(),
            reset_fails: true,
        };
        let c4 = Arc::new(ByteCounters::new());
        let res4 = pump_with_limits(client4, &mut s4, c4.clone(), idle, total, shutdown).await;
        assert!(
            matches!(res4, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::BrokenPipe),
            "Variant B4: write BrokenPipe must be preserved, got {res4:?}"
        );
        assert!(reset_b4.load(Ordering::Acquire));
        assert_eq!(
            c4.totals().1,
            0,
            "failed download write must NOT increment download counter"
        );

        // Case B5: legacy stream remote EOF + Pending local poll_shutdown -> bounded TimedOut.
        let (duplex5, _peer_keepalive5) = tokio::io::duplex(256);
        let client5 = FaultyClient::new(duplex5, WriteMode::Normal, ShutdownMode::Pending);
        let reset_b5 = Arc::new(AtomicBool::new(false));
        let mut s5 = EofStream {
            incoming: Mutex::new(VecDeque::from([bytes::Bytes::from_static(b"resp")])),
            half_close: false,
            reset_called: reset_b5.clone(),
            reset_fails: false,
        };
        let res5 = tokio::time::timeout(
            Duration::from_millis(600),
            pump_with_limits(
                client5,
                &mut s5,
                Arc::new(ByteCounters::new()),
                idle,
                total,
                shutdown,
            ),
        )
        .await
        .expect("Variant B5: legacy pending local poll_shutdown must time out bounded");
        assert!(
            matches!(res5, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "Variant B5: expected TimedOut, got {res5:?}"
        );
        assert!(reset_b5.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn p02_variant_c_clean_half_close_delayed_payload_both_directions() {
        struct DelayedRespStream {
            sent: Arc<Mutex<Vec<u8>>>,
            write_shut_done: Arc<AtomicBool>,
            write_shut: Arc<tokio::sync::Notify>,
            chunks: Mutex<VecDeque<(Duration, bytes::Bytes)>>,
            reset_called: Arc<AtomicBool>,
        }

        #[async_trait]
        impl ProxyStream for DelayedRespStream {
            async fn send(&self, data: bytes::Bytes) -> Result<()> {
                self.sent.lock().unwrap().extend_from_slice(&data);
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                while !self.write_shut_done.load(Ordering::Acquire) {
                    self.write_shut.notified().await;
                }
                let next = self.chunks.lock().unwrap().pop_front();
                match next {
                    Some((delay, chunk)) => {
                        tokio::time::sleep(delay).await;
                        Ok(chunk)
                    }
                    None => Ok(bytes::Bytes::new()),
                }
            }
            async fn shutdown_write(&self) -> Result<()> {
                self.write_shut_done.store(true, Ordering::Release);
                self.write_shut.notify_waiters();
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let idle = Duration::from_millis(200);
        let total = Duration::from_secs(2);
        let shutdown = Duration::from_millis(100);

        // Direction 1: local FIN followed by delayed multi-chunk remote response (64 KiB).
        let (client, mut peer) = tokio::io::duplex(4096);
        let expected: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
        let chunks: VecDeque<(Duration, bytes::Bytes)> = expected
            .chunks(16_384)
            .enumerate()
            .map(|(i, c)| {
                let d = if i == 0 {
                    Duration::from_millis(30)
                } else {
                    Duration::from_millis(10)
                };
                (d, bytes::Bytes::copy_from_slice(c))
            })
            .collect();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let reset_called = Arc::new(AtomicBool::new(false));
        let mut s = DelayedRespStream {
            sent: sent.clone(),
            write_shut_done: Arc::new(AtomicBool::new(false)),
            write_shut: Arc::new(tokio::sync::Notify::new()),
            chunks: Mutex::new(chunks),
            reset_called: reset_called.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        let peer_task = tokio::spawn(async move {
            peer.write_all(b"GET /big").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.unwrap();
            got
        });
        pump_with_limits(client, &mut s, counters.clone(), idle, total, shutdown)
            .await
            .unwrap();
        let got = peer_task.await.unwrap();
        assert_eq!(got, expected);
        assert_eq!(&*sent.lock().unwrap(), b"GET /big");
        assert_eq!(counters.totals(), (8, 65_536));
        assert!(!reset_called.load(Ordering::Acquire));

        // Direction 2: remote FIN first, followed by delayed multi-chunk local upload (64 KiB).
        let (client2, mut peer2) = tokio::io::duplex(4096);
        let sent2 = Arc::new(Mutex::new(Vec::new()));
        let reset_called2 = Arc::new(AtomicBool::new(false));
        let mut s2 = DelayedRespStream {
            sent: sent2.clone(),
            write_shut_done: Arc::new(AtomicBool::new(true)), // recv proceeds immediately
            write_shut: Arc::new(tokio::sync::Notify::new()),
            chunks: Mutex::new(VecDeque::from([(
                Duration::ZERO,
                bytes::Bytes::from_static(b"READY"),
            )])),
            reset_called: reset_called2.clone(),
        };
        let counters2 = Arc::new(ByteCounters::new());
        let upload_expected = expected.clone();
        let peer_task2 = tokio::spawn(async move {
            let mut banner = Vec::new();
            peer2.read_to_end(&mut banner).await.unwrap();
            assert_eq!(banner, b"READY");
            for chunk in upload_expected.chunks(16_384) {
                tokio::time::sleep(Duration::from_millis(15)).await;
                peer2.write_all(chunk).await.unwrap();
            }
            peer2.shutdown().await.unwrap();
        });
        pump_with_limits(client2, &mut s2, counters2.clone(), idle, total, shutdown)
            .await
            .unwrap();
        peer_task2.await.unwrap();
        assert_eq!(*sent2.lock().unwrap(), expected);
        assert_eq!(counters2.totals(), (65_536, 5));
        assert!(!reset_called2.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn p02_live_bidirectional_traffic_not_timed_out_before_eof() {
        struct QuietLiveStream {
            sent: Arc<Mutex<Vec<u8>>>,
            got_req: Arc<tokio::sync::Notify>,
            replied: AtomicBool,
        }

        #[async_trait]
        impl ProxyStream for QuietLiveStream {
            async fn send(&self, data: bytes::Bytes) -> Result<()> {
                self.sent.lock().unwrap().extend_from_slice(&data);
                self.got_req.notify_one();
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                if !self.replied.swap(true, Ordering::AcqRel) {
                    self.got_req.notified().await;
                    Ok(bytes::Bytes::from_static(b"pong"))
                } else {
                    Ok(bytes::Bytes::new())
                }
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let idle = Duration::from_millis(40);
        let total = Duration::from_millis(120);
        let shutdown = Duration::from_millis(30);
        let (client, mut peer) = tokio::io::duplex(256);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut s = QuietLiveStream {
            sent: sent.clone(),
            got_req: Arc::new(tokio::sync::Notify::new()),
            replied: AtomicBool::new(false),
        };
        let counters = Arc::new(ByteCounters::new());
        let peer_task = tokio::spawn(async move {
            // Stay completely idle for >3x idle_limit and >5x shutdown_limit before sending.
            tokio::time::sleep(Duration::from_millis(150)).await;
            peer.write_all(b"ping").await.unwrap();
            let mut reply = [0u8; 4];
            peer.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            peer.shutdown().await.unwrap();
            let mut eof = [0u8; 1];
            assert_eq!(peer.read(&mut eof).await.unwrap(), 0);
        });
        pump_with_limits(client, &mut s, counters.clone(), idle, total, shutdown)
            .await
            .unwrap();
        peer_task.await.unwrap();
        assert_eq!(&*sent.lock().unwrap(), b"ping");
        assert_eq!(counters.totals(), (4, 4));
    }

    #[tokio::test]
    async fn p02_full_write_queue_counters_post_write_and_sibling_unaffected() {
        struct BlockedWriteQueueStream {
            send_entered: Arc<tokio::sync::Notify>,
            send_error: bool,
            recv_eof_now: bool,
            reset_called: Arc<AtomicBool>,
        }

        #[async_trait]
        impl ProxyStream for BlockedWriteQueueStream {
            async fn send(&self, _data: bytes::Bytes) -> Result<()> {
                self.send_entered.notify_one();
                if self.send_error {
                    return Err(ClientError::ConnectFailed);
                }
                std::future::pending::<()>().await;
                unreachable!()
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                if self.recv_eof_now {
                    self.send_entered.notified().await;
                    Ok(bytes::Bytes::new())
                } else {
                    Ok(bytes::Bytes::from_static(b"blocked-download"))
                }
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        struct HealthySiblingStream {
            sent: Arc<Mutex<Vec<u8>>>,
            incoming: Mutex<VecDeque<bytes::Bytes>>,
        }

        #[async_trait]
        impl ProxyStream for HealthySiblingStream {
            async fn send(&self, data: bytes::Bytes) -> Result<()> {
                self.sent.lock().unwrap().extend_from_slice(&data);
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                Ok(self
                    .incoming
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_default())
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let idle = Duration::from_millis(80);
        let total = Duration::from_millis(300);
        let shutdown = Duration::from_millis(40);

        // 1. Upload full write queue: send() blocks, remote EOF arms half-close idle timer ->
        //    must time out and NEVER count unconfirmed upload bytes!
        let (client_up, mut peer_up) = tokio::io::duplex(256);
        let reset_up = Arc::new(AtomicBool::new(false));
        let mut s_up = BlockedWriteQueueStream {
            send_entered: Arc::new(tokio::sync::Notify::new()),
            send_error: false,
            recv_eof_now: true,
            reset_called: reset_up.clone(),
        };
        let counters_up = Arc::new(ByteCounters::new());
        peer_up.write_all(b"blocked-upload").await.unwrap();

        // Concurrently run a healthy sibling stream to prove sibling streams are unaffected.
        let (sib_client, mut sib_peer) = tokio::io::duplex(256);
        let sib_sent = Arc::new(Mutex::new(Vec::new()));
        let mut sib_stream = HealthySiblingStream {
            incoming: Mutex::new(VecDeque::from([bytes::Bytes::from_static(b"sibling-ok")])),
            sent: sib_sent.clone(),
        };
        let sib_counters = Arc::new(ByteCounters::new());
        let sib_peer_task = tokio::spawn(async move {
            sib_peer.write_all(b"hello-sib").await.unwrap();
            sib_peer.shutdown().await.unwrap();
            let mut got = Vec::new();
            sib_peer.read_to_end(&mut got).await.unwrap();
            assert_eq!(&got, b"sibling-ok");
        });

        let (res_up, res_sib) = tokio::join!(
            tokio::time::timeout(
                Duration::from_millis(600),
                pump_with_limits(
                    client_up,
                    &mut s_up,
                    counters_up.clone(),
                    idle,
                    total,
                    shutdown,
                ),
            ),
            pump_with_limits(
                sib_client,
                &mut sib_stream,
                sib_counters.clone(),
                idle,
                total,
                shutdown,
            ),
        );
        sib_peer_task.await.unwrap();
        res_sib.expect("healthy sibling stream must succeed unaffected");
        assert_eq!(&*sib_sent.lock().unwrap(), b"hello-sib");
        assert_eq!(sib_counters.totals(), (9, 10));

        let res_up = res_up.expect("full upload queue after remote EOF must time out bounded");
        assert!(
            matches!(res_up, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "expected TimedOut on stuck upload queue, got {res_up:?}"
        );
        assert!(reset_up.load(Ordering::Acquire));
        assert_eq!(
            counters_up.totals().0,
            0,
            "unconfirmed blocked upload bytes must NOT be counted"
        );

        // 2. Upload immediate send error: must NOT count unconfirmed upload bytes.
        let (client_err, mut peer_err) = tokio::io::duplex(256);
        let mut s_err = BlockedWriteQueueStream {
            send_entered: Arc::new(tokio::sync::Notify::new()),
            send_error: true,
            recv_eof_now: true,
            reset_called: Arc::new(AtomicBool::new(false)),
        };
        let counters_err = Arc::new(ByteCounters::new());
        peer_err.write_all(b"never-sent").await.unwrap();
        let res_err = pump_with_limits(
            client_err,
            &mut s_err,
            counters_err.clone(),
            idle,
            total,
            shutdown,
        )
        .await;
        assert!(matches!(res_err, Err(ClientError::ConnectFailed)));
        assert_eq!(
            counters_err.totals().0,
            0,
            "failed send bytes must NOT be counted"
        );

        // 3. Download full write queue: local poll_write stays Pending, local sends EOF ->
        //    must time out within half-close idle limit and NEVER count unconfirmed download bytes!
        let (duplex_dn, mut peer_dn) = tokio::io::duplex(256);
        let client_dn = FaultyClient::new(duplex_dn, WriteMode::Pending, ShutdownMode::Ok);
        let reset_dn = Arc::new(AtomicBool::new(false));
        let mut s_dn = BlockedWriteQueueStream {
            send_entered: Arc::new(tokio::sync::Notify::new()),
            send_error: false,
            recv_eof_now: false,
            reset_called: reset_dn.clone(),
        };
        let counters_dn = Arc::new(ByteCounters::new());
        peer_dn.shutdown().await.unwrap();
        let res_dn = tokio::time::timeout(
            Duration::from_millis(600),
            pump_with_limits(
                client_dn,
                &mut s_dn,
                counters_dn.clone(),
                idle,
                total,
                shutdown,
            ),
        )
        .await
        .expect("full download queue after local EOF must time out bounded");
        assert!(
            matches!(res_dn, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "expected TimedOut on stuck download queue, got {res_dn:?}"
        );
        assert!(reset_dn.load(Ordering::Acquire));
        assert_eq!(
            counters_dn.totals().1,
            0,
            "unconfirmed blocked download bytes must NOT be counted"
        );
    }

    #[tokio::test]
    async fn p02_trickle_after_eof_is_capped_by_total_limit() {
        struct TrickleStream {
            reset_called: Arc<AtomicBool>,
        }

        #[async_trait]
        impl ProxyStream for TrickleStream {
            async fn send(&self, _data: bytes::Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(bytes::Bytes::from_static(b"x"))
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let (client, mut peer) = tokio::io::duplex(256);
        let reset_called = Arc::new(AtomicBool::new(false));
        let mut stream = TrickleStream {
            reset_called: reset_called.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        let drain_task = tokio::spawn(async move {
            peer.shutdown().await.unwrap();
            let mut sink = Vec::new();
            let _ = peer.read_to_end(&mut sink).await;
            sink.len()
        });

        let res = tokio::time::timeout(
            Duration::from_millis(600),
            pump_with_limits(
                client,
                &mut stream,
                counters.clone(),
                Duration::from_millis(80),
                Duration::from_millis(120),
                Duration::from_millis(40),
            ),
        )
        .await
        .expect("trickle stream must hit total_limit and exit bounded");
        assert!(
            matches!(res, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "expected TimedOut at total_limit, got {res:?}"
        );
        assert!(reset_called.load(Ordering::Acquire));
        let got = drain_task.await.unwrap();
        assert!(got > 0, "should have received trickle chunks before cap");
        assert_eq!(counters.totals().1, got as u64);
    }

    #[tokio::test]
    async fn pump_surfaces_close_error_when_primary_succeeded_and_preserves_primary_error() {
        struct CloseErrorStream {
            close_fails: bool,
            close_pends: bool,
            reset_called: Arc<AtomicBool>,
            reset_fails: bool,
        }

        #[async_trait]
        impl ProxyStream for CloseErrorStream {
            async fn send(&self, _data: bytes::Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<bytes::Bytes> {
                Ok(bytes::Bytes::new())
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                if self.close_pends {
                    std::future::pending::<()>().await;
                }
                if self.close_fails {
                    Err(ClientError::ConnectFailed)
                } else {
                    Ok(())
                }
            }
            async fn reset(&self) -> Result<()> {
                self.reset_called.store(true, Ordering::Release);
                if self.reset_fails {
                    Err(ClientError::ConnectFailed)
                } else {
                    Ok(())
                }
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let idle = Duration::from_millis(120);
        let total = Duration::from_millis(400);
        let shutdown = Duration::from_millis(40);

        // 1. Primary succeeded cleanly, but graceful stream.close() returns Ok(Err(ConnectFailed)):
        //    must surface Err(ConnectFailed) instead of silently returning Ok(()).
        let (client, mut peer) = tokio::io::duplex(256);
        peer.shutdown().await.unwrap();
        let reset_called = Arc::new(AtomicBool::new(false));
        let mut s = CloseErrorStream {
            close_fails: true,
            close_pends: false,
            reset_called: reset_called.clone(),
            reset_fails: false,
        };
        let res = pump_with_limits(
            client,
            &mut s,
            Arc::new(ByteCounters::new()),
            idle,
            total,
            shutdown,
        )
        .await;
        assert!(
            matches!(res, Err(ClientError::ConnectFailed)),
            "primary Ok(()) + close() Err must surface close error, got {res:?}"
        );
        assert!(reset_called.load(Ordering::Acquire));

        // 2. Primary succeeded cleanly, but graceful stream.close() times out:
        //    must surface TimedOut and invoke fallback reset().
        let (client2, mut peer2) = tokio::io::duplex(256);
        peer2.shutdown().await.unwrap();
        let reset_called2 = Arc::new(AtomicBool::new(false));
        let mut s2 = CloseErrorStream {
            close_fails: false,
            close_pends: true,
            reset_called: reset_called2.clone(),
            reset_fails: false,
        };
        let res2 = pump_with_limits(
            client2,
            &mut s2,
            Arc::new(ByteCounters::new()),
            idle,
            total,
            shutdown,
        )
        .await;
        assert!(
            matches!(res2, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::TimedOut),
            "primary Ok(()) + close() timeout must surface TimedOut, got {res2:?}"
        );
        assert!(reset_called2.load(Ordering::Acquire));

        // 3. Primary failed with BrokenPipe and reset() also failed -> preserve primary BrokenPipe.
        let (duplex3, _peer3) = tokio::io::duplex(256);
        let client3 = FaultyClient::new(
            duplex3,
            WriteMode::Normal,
            ShutdownMode::Error(ErrorKind::BrokenPipe),
        );
        let reset_called3 = Arc::new(AtomicBool::new(false));
        let mut s3 = CloseErrorStream {
            close_fails: true,
            close_pends: false,
            reset_called: reset_called3.clone(),
            reset_fails: true,
        };
        let res3 = pump_with_limits(
            client3,
            &mut s3,
            Arc::new(ByteCounters::new()),
            idle,
            total,
            shutdown,
        )
        .await;
        assert!(
            matches!(res3, Err(ClientError::Io(ref e)) if e.kind() == ErrorKind::BrokenPipe),
            "primary error must be preserved over secondary cleanup error, got {res3:?}"
        );
        assert!(reset_called3.load(Ordering::Acquire));
    }
}
