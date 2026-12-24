//! REALITY transport adapter: wraps `RealityConn` and its mux `Stream`.
use crate::error::{ClientError, Result};
use crate::stream::{DatagramFlow, ProxyStream};
use crate::transport::Tunnel;
use async_trait::async_trait;
use leshiy_reality::client::RealityConn;

/// `ProxyStream` over a mux stream (shared by REALITY and DNS adapters).
pub(crate) struct MuxProxyStream(pub(crate) leshiy_core::mux::Stream);

/// `DatagramFlow` over a mux datagram stream (shared by REALITY and DNS adapters).
pub(crate) struct MuxDatagramFlow(pub(crate) leshiy_core::mux::Stream);

#[async_trait]
impl DatagramFlow for MuxDatagramFlow {
    async fn send(&mut self, data: bytes::Bytes) -> Result<()> {
        self.0
            .send(data)
            .await
            .map_err(|_| ClientError::ConnectFailed)
    }
    async fn recv(&mut self) -> Result<bytes::Bytes> {
        self.0.recv().await.map_err(|_| ClientError::ConnectFailed)
    }
    async fn recv_datagram(&mut self) -> Result<Option<bytes::Bytes>> {
        match self.0.recv_chunk().await {
            Ok(Some(b)) => Ok(Some(b)),
            Ok(None) => Ok(None),
            Err(_) => Err(ClientError::ConnectFailed),
        }
    }
    async fn close(&mut self) -> Result<()> {
        self.0.close().await.map_err(|_| ClientError::ConnectFailed)
    }
}

/// Cap on consecutive zero-length TCP `DATA` frames skipped by [`MuxProxyStream::recv`] so an
/// abusive peer cannot spin the reader loop without delivering payload or FIN (M2).
const MAX_CONSECUTIVE_EMPTY_DATA_FRAMES: usize = 64;

#[async_trait]
impl ProxyStream for MuxProxyStream {
    async fn send(&self, data: bytes::Bytes) -> Result<()> {
        self.0
            .send(data)
            .await
            .map_err(|_| ClientError::ConnectFailed)
    }
    async fn recv(&self) -> Result<bytes::Bytes> {
        let mut empty_frames = 0usize;
        loop {
            match self.0.recv_chunk().await {
                Ok(Some(b)) if b.is_empty() => {
                    // Never surface a zero-length TCP DATA frame as `Ok(Bytes::new())`, which
                    // `ProxyStream::recv` reserves strictly for clean remote EOF / FIN.
                    empty_frames += 1;
                    if empty_frames > MAX_CONSECUTIVE_EMPTY_DATA_FRAMES {
                        let _ = self.0.reset().await;
                        return Err(ClientError::ConnectFailed);
                    }
                    continue;
                }
                Ok(Some(b)) => return Ok(b),
                Ok(None) => return Ok(bytes::Bytes::new()), // clean remote EOF / FIN
                Err(_) => return Err(ClientError::ConnectFailed),
            }
        }
    }
    async fn shutdown_write(&self) -> Result<()> {
        self.0
            .shutdown_write()
            .await
            .map_err(|_| ClientError::ConnectFailed)
    }
    async fn close(&self) -> Result<()> {
        self.0.close().await.map_err(|_| ClientError::ConnectFailed)
    }
    async fn reset(&self) -> Result<()> {
        self.0.reset().await.map_err(|_| ClientError::ConnectFailed)
    }
    fn supports_half_close(&self) -> bool {
        self.0.supports_half_close()
    }
}

/// A live REALITY tunnel.
pub struct RealityTunnel {
    pub(crate) conn: RealityConn,
    pub(crate) remote_addr: Option<std::net::SocketAddr>,
}

impl RealityTunnel {
    /// Wrap an established [`RealityConn`] as a [`Tunnel`].
    pub fn from_conn(conn: RealityConn, remote_addr: Option<std::net::SocketAddr>) -> Self {
        Self { conn, remote_addr }
    }
}

#[async_trait]
impl Tunnel for RealityTunnel {
    async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
        let stream = self
            .conn
            .open(target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(MuxProxyStream(stream)))
    }
    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let stream = self
            .conn
            .open_datagram(target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(MuxDatagramFlow(stream)))
    }
    async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let stream = self
            .conn
            .open_icmp(target)
            .await
            .map_err(|_| ClientError::ConnectFailed)?;
        Ok(Box::new(MuxDatagramFlow(stream)))
    }
    async fn closed(&self) {
        self.conn.closed().await;
    }
    fn rtt_micros(&self) -> Option<u64> {
        self.conn.rtt_micros()
    }
    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.remote_addr
    }
    fn transport_kind(&self) -> Option<crate::health::TransportKind> {
        Some(crate::health::TransportKind::Tcp)
    }
    fn supports_liveness_probe(&self) -> bool {
        true
    }
    async fn probe_liveness(&self, timeout: std::time::Duration) -> Option<bool> {
        Some(self.conn.probe_liveness(timeout).await)
    }
    async fn probe_liveness_detailed(
        &self,
        timeout: std::time::Duration,
    ) -> Option<crate::transport::LivenessProbeOutcome> {
        Some(self.conn.probe_liveness_detailed(timeout).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use leshiy_core::error::Error as CoreError;
    use leshiy_core::frame::{Frame, FrameType, base_type};
    use leshiy_core::handshake::PROTOCOL_MAJOR;
    use leshiy_core::mux::{Mux, Role};
    use leshiy_core::transport::{FrameRead, FrameWrite};
    use leshiy_core::version::{CAP_FLOWCONTROL, CAP_HALF_CLOSE, Hello};
    use std::time::Duration;
    use tokio::sync::mpsc;

    struct ChanRead(mpsc::Receiver<Frame>);
    struct ChanWrite(mpsc::Sender<Frame>);

    impl FrameRead for ChanRead {
        async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
            self.0.recv().await.ok_or(CoreError::Closed)
        }
    }

    impl FrameWrite for ChanWrite {
        async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
            self.0
                .send(frame.clone())
                .await
                .map_err(|_| CoreError::Closed)
        }
    }

    async fn start_client_mux_with_raw_peer() -> (Mux, mpsc::Sender<Frame>, mpsc::Receiver<Frame>) {
        let (s2c_tx, s2c_rx) = mpsc::channel::<Frame>(256);
        let (c2s_tx, mut c2s_rx) = mpsc::channel::<Frame>(256);

        let hello = Hello::new(PROTOCOL_MAJOR, 1, CAP_HALF_CLOSE | CAP_FLOWCONTROL);
        // Pre-queue peer HELLO so Mux::start completes immediately.
        s2c_tx
            .send(Frame {
                stream_id: 0,
                ftype: FrameType::Hello as u8,
                payload: Bytes::from(hello.encode()),
            })
            .await
            .unwrap();

        let mux = Mux::start(ChanRead(s2c_rx), ChanWrite(c2s_tx), hello, Role::Client)
            .await
            .unwrap();

        // Drain client's HELLO frame.
        let cli_hello = c2s_rx.recv().await.unwrap();
        assert_eq!(base_type(cli_hello.ftype), FrameType::Hello as u8);

        (mux, s2c_tx, c2s_rx)
    }

    #[tokio::test]
    async fn m2_empty_tcp_data_frame_is_not_mistaken_for_clean_eof() {
        let (mut mux, peer_tx, mut peer_rx) = start_client_mux_with_raw_peer().await;

        let stream = mux.open("example.test:443").await.unwrap();
        let stream_id = stream.id();
        let open = peer_rx.recv().await.unwrap();
        assert_eq!(base_type(open.ftype), FrameType::Open as u8);
        assert_eq!(open.stream_id, stream_id);

        // Inject two zero-length TCP DATA frames followed by real payload and then genuine FIN.
        peer_tx
            .send(Frame {
                stream_id,
                ftype: FrameType::Data as u8,
                payload: Bytes::new(),
            })
            .await
            .unwrap();
        peer_tx
            .send(Frame {
                stream_id,
                ftype: FrameType::Data as u8,
                payload: Bytes::new(),
            })
            .await
            .unwrap();
        peer_tx
            .send(Frame {
                stream_id,
                ftype: FrameType::Data as u8,
                payload: Bytes::from_static(b"real-payload"),
            })
            .await
            .unwrap();
        peer_tx
            .send(Frame {
                stream_id,
                ftype: FrameType::Fin as u8,
                payload: Bytes::new(),
            })
            .await
            .unwrap();

        let proxy = MuxProxyStream(stream);
        let first = tokio::time::timeout(Duration::from_secs(2), proxy.recv())
            .await
            .expect("recv after empty DATA frames")
            .expect("empty DATA frames must not error");
        assert_eq!(
            first.as_ref(),
            b"real-payload",
            "zero-length TCP DATA frame MUST NOT be returned as Ok(Bytes::new()) clean EOF"
        );

        let eof = tokio::time::timeout(Duration::from_secs(2), proxy.recv())
            .await
            .expect("recv genuine FIN")
            .expect("FIN must yield clean EOF");
        assert!(eof.is_empty(), "genuine FIN must return Ok(Bytes::new())");
    }

    #[tokio::test]
    async fn m2_empty_tcp_data_frame_before_abort_returns_err_not_eof() {
        let (mut mux, peer_tx, mut peer_rx) = start_client_mux_with_raw_peer().await;

        let stream = mux.open("abort.test:443").await.unwrap();
        let stream_id = stream.id();
        let _ = peer_rx.recv().await.unwrap(); // OPEN

        peer_tx
            .send(Frame {
                stream_id,
                ftype: FrameType::Data as u8,
                payload: Bytes::new(),
            })
            .await
            .unwrap();
        peer_tx
            .send(Frame {
                stream_id,
                ftype: FrameType::Close as u8,
                payload: Bytes::new(),
            })
            .await
            .unwrap();

        let proxy = MuxProxyStream(stream);
        let res = tokio::time::timeout(Duration::from_secs(2), proxy.recv())
            .await
            .expect("recv after empty DATA + CLOSE");
        assert!(
            res.is_err(),
            "empty DATA frame followed by abort CLOSE must return Err, NOT clean EOF: {res:?}"
        );
    }

    #[tokio::test]
    async fn m2_excessive_consecutive_empty_tcp_data_frames_rejected() {
        let (mut mux, peer_tx, mut peer_rx) = start_client_mux_with_raw_peer().await;

        let stream = mux.open("flood.test:443").await.unwrap();
        let stream_id = stream.id();
        let _ = peer_rx.recv().await.unwrap(); // OPEN

        for _ in 0..80 {
            peer_tx
                .send(Frame {
                    stream_id,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::new(),
                })
                .await
                .unwrap();
        }
        peer_tx
            .send(Frame {
                stream_id,
                ftype: FrameType::Data as u8,
                payload: Bytes::from_static(b"too-late"),
            })
            .await
            .unwrap();

        let proxy = MuxProxyStream(stream);
        let res = tokio::time::timeout(Duration::from_secs(2), proxy.recv())
            .await
            .expect("excessive empty DATA frames must fail bounded");
        assert!(
            res.is_err(),
            "flood of consecutive empty DATA frames must be rejected: {res:?}"
        );
    }
}
