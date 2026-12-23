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
    async fn close(&mut self) -> Result<()> {
        self.0.close().await.map_err(|_| ClientError::ConnectFailed)
    }
}

#[async_trait]
impl ProxyStream for MuxProxyStream {
    async fn send(&self, data: bytes::Bytes) -> Result<()> {
        self.0
            .send(data)
            .await
            .map_err(|_| ClientError::ConnectFailed)
    }
    async fn recv(&self) -> Result<bytes::Bytes> {
        match self.0.recv_chunk().await {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Ok(bytes::Bytes::new()), // clean remote EOF / FIN
            Err(_) => Err(ClientError::ConnectFailed),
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
}
