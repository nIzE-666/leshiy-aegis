//! Tier-3 `<14 KiB` REALITY Micro-Session Pool transport adapter.
//!
//! Wraps a Session Continuity [`RealityConn`] established via
//! `leshiy_reality::micro_pool::connect_reality_micro_pool` while tracking the
//! pinned server [`SocketAddr`] used across rotated carriers.

use crate::adapter::reality::{MuxDatagramFlow, MuxProxyStream};
use crate::error::{ClientError, Result};
use crate::health::TransportKind;
use crate::stream::{DatagramFlow, ProxyStream};
use crate::transport::Tunnel;
use async_trait::async_trait;
use leshiy_reality::client::RealityConn;
use std::net::SocketAddr;

/// A live Tier-3 `<14 KiB` REALITY Micro-Session Pool tunnel.
pub struct MicroPoolTunnel {
    pub(crate) conn: RealityConn,
    pub(crate) remote_addr: Option<SocketAddr>,
}

impl MicroPoolTunnel {
    pub(crate) fn new(conn: RealityConn, remote_addr: Option<SocketAddr>) -> Self {
        Self { conn, remote_addr }
    }
}

#[async_trait]
impl Tunnel for MicroPoolTunnel {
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

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    fn transport_kind(&self) -> Option<TransportKind> {
        Some(TransportKind::Tcp)
    }
}
