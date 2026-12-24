//! Transport-agnostic tunneled byte stream.
//!
//! Plan 3 implements this for the REALITY mux `Stream` and the QUIC h3 CONNECT
//! stream; the metered pump and tests depend only on this trait.
use crate::error::Result;
use async_trait::async_trait;
pub use bytes::Bytes;

/// A bidirectional byte stream to one target ("host:port") inside a tunnel.
/// One sender and one receiver may run concurrently; implementations must not hold
/// a shared directional lock across I/O. Sends may make partial progress: callers
/// must keep them alive until completion or terminate the whole relay, not retry
/// a cancelled send. Serialize multiple senders/receivers at the caller.
#[async_trait]
pub trait ProxyStream: Send + Sync {
    /// Send payload bytes toward the target.
    async fn send(&self, data: Bytes) -> Result<()>;
    /// Receive the next chunk from the target.
    ///
    /// Contract:
    /// - `Ok(chunk)` with `!chunk.is_empty()` is payload data (implementations MUST NOT return
    ///   empty payload frames as `Ok(Bytes::new())`).
    /// - `Ok(Bytes::new())` is a **clean remote EOF** (peer closed its sending side cleanly).
    /// - `Err(_)` is an **abnormal stream reset or transport error** — callers must NOT silently
    ///   collapse it into a clean EOF.
    async fn recv(&self) -> Result<Bytes>;
    /// Gracefully shut down only the outgoing write half (FIN) while keeping the reverse read
    /// half open, when [`Self::supports_half_close`] is `true`. Must be idempotent when called
    /// more than once or followed by [`Self::close`]. Default is a no-op.
    async fn shutdown_write(&self) -> Result<()> {
        Ok(())
    }
    /// Close the stream gracefully (FIFO after previously accepted writes, best effort).
    async fn close(&self) -> Result<()>;
    /// Urgently abort/reset the stream on both directions without waiting behind queued writes
    /// and without calling graceful `finish()`.
    ///
    /// Concrete transport adapters MUST override this so the remote peer can distinguish an
    /// abortive reset from clean EOF; the default fallback to [`Self::close`] exists only for
    /// simple in-memory test fakes.
    async fn reset(&self) -> Result<()> {
        self.close().await
    }
    /// Whether this stream supports independent write-side half-close (`shutdown_write`).
    fn supports_half_close(&self) -> bool {
        false
    }
}

/// A bidirectional UDP datagram association to one target inside a tunnel.
/// Each `send`/`recv` carries exactly one datagram. `recv` returning an `Err`
/// is treated as end-of-association by callers.
#[async_trait]
pub trait DatagramFlow: Send {
    async fn send(&mut self, data: Bytes) -> Result<()>;
    async fn recv(&mut self) -> Result<Bytes>;
    /// Receive one datagram with typed EOF distinction:
    /// - `Ok(Some(b))` is a received datagram (including a valid zero-length UDP packet when
    ///   `b.is_empty()`),
    /// - `Ok(None)` is clean end-of-association,
    /// - `Err(e)` is an abnormal reset/transport error.
    async fn recv_datagram(&mut self) -> Result<Option<Bytes>> {
        self.recv().await.map(Some)
    }
    async fn close(&mut self) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ClientError;

    use bytes::Bytes;

    /// Minimal fake: yields queued chunks, then errors (EOF). Records what was sent.
    struct EchoOnce {
        outgoing_recorded: std::sync::Mutex<Vec<u8>>,
        to_return: std::sync::Mutex<Option<Bytes>>,
    }

    #[async_trait]
    impl ProxyStream for EchoOnce {
        async fn send(&self, data: Bytes) -> Result<()> {
            self.outgoing_recorded
                .lock()
                .unwrap()
                .extend_from_slice(&data);
            Ok(())
        }
        async fn recv(&self) -> Result<Bytes> {
            self.to_return
                .lock()
                .unwrap()
                .take()
                .ok_or(ClientError::ConnectFailed)
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn datagram_flow_roundtrip() {
        struct Fake {
            last: Vec<u8>,
            ret: Option<Bytes>,
        }
        #[async_trait]
        impl DatagramFlow for Fake {
            async fn send(&mut self, d: Bytes) -> Result<()> {
                self.last = d.to_vec();
                Ok(())
            }
            async fn recv(&mut self) -> Result<Bytes> {
                self.ret.take().ok_or(ClientError::ConnectFailed)
            }
            async fn close(&mut self) -> Result<()> {
                Ok(())
            }
        }
        let mut f = Fake {
            last: vec![],
            ret: Some(Bytes::from_static(b"down")),
        };
        f.send(Bytes::from_static(b"up")).await.unwrap();
        assert_eq!(f.last, b"up");
        assert_eq!(f.recv().await.unwrap().as_ref(), b"down");
        assert!(f.recv().await.is_err());
    }

    #[tokio::test]
    async fn proxy_stream_roundtrip() {
        let s = EchoOnce {
            outgoing_recorded: std::sync::Mutex::new(Vec::new()),
            to_return: std::sync::Mutex::new(Some(Bytes::from_static(b"down"))),
        };
        s.send(Bytes::from_static(b"up")).await.unwrap();
        assert_eq!(*s.outgoing_recorded.lock().unwrap(), b"up");
        assert_eq!(s.recv().await.unwrap().as_ref(), b"down");
        // Second recv => EOF (Err).
        assert!(s.recv().await.is_err());
        s.close().await.unwrap();
    }
}
