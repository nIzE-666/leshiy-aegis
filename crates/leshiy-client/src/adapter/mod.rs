//! Real transport adapters bridging the Plan 2 trait seams (`Transport`/`Tunnel`/
//! `ProxyStream`) to `leshiy-reality`, `leshiy-quic`, and `leshiy-dns`.
pub mod dial;
pub mod dns;
pub mod micro_pool;
pub mod quic;
pub mod reality;

pub use dial::{FreezeDetectingTunnel, RealTransport};
pub use dns::DnsTunnel;
pub use micro_pool::MicroPoolTunnel;
pub use quic::QuicTunnel;
pub use reality::RealityTunnel;
