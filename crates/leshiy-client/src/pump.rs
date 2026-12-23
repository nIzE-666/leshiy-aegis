//! Bidirectional copy between a local client socket and a `ProxyStream`, counting
//! bytes in each direction for live speed display.
use crate::error::{ClientError, Result};
use crate::stats::ByteCounters;
use crate::stream::ProxyStream;
use bytes::BytesMut;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Read-buffer size: refilled per read, handed downstream as a zero-copy `Bytes`.
const READ_CHUNK: usize = 16384;

/// Maximum silence allowed in the remaining direction after the opposite direction has cleanly
/// half-closed (prevents leaked half-open relays without aborting healthy slow downloads).
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard total cap for draining a half-closed stream even under slow trickle traffic.
const HALF_CLOSE_TOTAL_LIMIT: Duration = Duration::from_secs(600);

/// Pump bytes between `client` and `stream`, tallying upload (client→tunnel) and download
/// (tunnel→client) bytes into `counters`.
///
/// - When `stream.supports_half_close()` is `true` (QUIC L1 or L2 with `CAP_HALF_CLOSE`), each
///   direction propagates clean FIN independently (`shutdown_write()` / `cw.shutdown()`) so a
///   client that finishes sending a request and closes its write half still receives the full
///   delayed server response, bounded by [`HALF_CLOSE_IDLE_TIMEOUT`] and
///   [`HALF_CLOSE_TOTAL_LIMIT`].
/// - Errors from `stream.recv()` are NEVER silently treated as clean EOF; any error cancels the
///   reverse direction, triggers urgent `stream.reset()`, and returns the root cause.
pub async fn pump<C, S>(client: C, stream: &mut S, counters: Arc<ByteCounters>) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: ProxyStream + ?Sized,
{
    pump_with_drain_limits(
        client,
        stream,
        counters,
        HALF_CLOSE_IDLE_TIMEOUT,
        HALF_CLOSE_TOTAL_LIMIT,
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
            let total_rem = (done_at + total_limit).saturating_duration_since(Instant::now());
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

async fn pump_with_drain_limits<C, S>(
    client: C,
    stream: &mut S,
    counters: Arc<ByteCounters>,
    idle_limit: Duration,
    total_limit: Duration,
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
                    await_half_close_step(
                        stream.shutdown_write(),
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                    )
                    .await??;
                    mark_done();
                    return Ok(());
                }
                let chunk = rbuf.split().freeze();
                counters.add_up(chunk.len() as u64);
                await_half_close_step(stream.send(chunk), &peer_done_rx, idle_limit, total_limit)
                    .await??;
                rbuf.reserve(READ_CHUNK);
            }
        };
        let download = async {
            loop {
                match await_half_close_step(stream.recv(), &peer_done_rx, idle_limit, total_limit)
                    .await??
                {
                    b if !b.is_empty() => {
                        counters.add_down(b.len() as u64);
                        await_half_close_step(
                            cw.write_all(&b),
                            &peer_done_rx,
                            idle_limit,
                            total_limit,
                        )
                        .await??;
                    }
                    _ => {
                        let _ = cw.shutdown().await;
                        mark_done();
                        return Ok(());
                    }
                }
            }
        };
        tokio::try_join!(upload, download).map(|_| ())
    } else {
        // Legacy peer without CAP_HALF_CLOSE: keep single-completion termination while still
        // propagating `stream.recv()` errors rather than collapsing them to clean EOF.
        let upload = async {
            let mut rbuf = BytesMut::with_capacity(READ_CHUNK);
            loop {
                if cr.read_buf(&mut rbuf).await? == 0 {
                    return Ok(());
                }
                let chunk = rbuf.split().freeze();
                counters.add_up(chunk.len() as u64);
                stream.send(chunk).await?;
                rbuf.reserve(READ_CHUNK);
            }
        };
        let download = async {
            loop {
                match stream.recv().await? {
                    b if !b.is_empty() => {
                        counters.add_down(b.len() as u64);
                        cw.write_all(&b).await?;
                    }
                    _ => {
                        let _ = cw.shutdown().await;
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
        let _ = stream.reset().await;
    } else {
        let _ = stream.close().await;
    }
    result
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
}
