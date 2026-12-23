#![forbid(unsafe_code)]
//! REALITY-style auth + prober passthrough for Leshiy (server front door + client embed).
pub mod acceptloop;
pub mod addr;
pub mod auth;
pub mod client;
pub mod config;
pub mod connlimit;
// The control socket is a Unix-domain-socket server feature (live user management).
// Gate it to Unix so the client embed (e.g. the desktop app) compiles on Windows.
#[cfg(unix)]
pub mod control;
pub mod egress;
pub mod error;
pub mod handshake;
pub mod metrics;
pub mod micro_pool;
pub mod mtproxy;
pub mod netguard;
pub mod ratelimit;
pub mod replay;
pub mod server;
pub mod session_registry;
pub mod sqlite_store;
pub mod tunnel;
pub mod user;

pub use egress::{BlackholeEgress, DirectEgress, Egress, EgressRead, EgressWrite, UdpEgress};
pub use error::{RealityError, Result};
pub use metrics::{MetricsSink, NoopMetricsSink};
