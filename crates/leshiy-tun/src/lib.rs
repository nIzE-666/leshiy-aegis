#![forbid(unsafe_code)]
//! TUN-based full-tunnel engine: device → userspace netstack → leshiy `Tunnel`.
//!
//! VPN mode treats the TUN device as a new traffic *source* feeding the existing tunnel.
//! `ipstack` terminates per-flow TCP/UDP from raw IP packets; each flow is bridged to a
//! mux `Stream` (TCP) or datagram association (UDP). This crate performs privileged
//! operations (TUN creation, routing, DNS) but holds no privilege of its own — the
//! process must already be root / `CAP_NET_ADMIN` (the CLI) or be handed the device by
//! the privileged helper (the GUI, a later phase).

pub mod discover;
pub mod dns_guard;
pub mod engine;
pub mod netstack;
pub mod resolver;
pub mod route_plan;
pub mod sys;

pub use dns_guard::{is_dns_aaaa_query, synthesize_empty_aaaa_response};
pub use engine::{
    AEGIS_SAFE_MTU, MAX_TUN_MTU, MIN_TUN_MTU, TunConfig, TunEngine, TunReadyInfo, clamp_tun_mtu,
};
pub use route_plan::{
    Cidr, Ipv6Policy, KillSwitchMode, RoutePlan, ServerException, ServerIpUpdate,
};
pub use sys::emergency_restore_network;
