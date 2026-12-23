#![forbid(unsafe_code)]
//! Leshiy core protocol: handshake, framing, version negotiation, mux.

pub mod continuity;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod icmp;
pub mod mux;
pub mod mux_diag;
// Android-only: a registry for the `VpnService.protect(fd)` callback, so the outbound tunnel
// socket bypasses the VPN (no loop). Lives here because it's the dependency sink shared by the
// reality/quic dial crates. No-op (absent) on every other platform.
#[cfg(target_os = "android")]
pub mod protect;
pub mod resource_profile;
pub mod session;
pub mod session_lifecycle;
pub mod shaping;
pub mod transport;
pub mod version;

pub use error::{Error, Result};
pub use resource_profile::{ParseResourceProfileError, ResourceLimits, ResourceProfile};
pub use session_lifecycle::{
    LifecycleError, OrphanLease, OrphanLimiter, ReapTicket, ResumeReservation, SessionLifecycle,
    SessionState, UserId,
};
pub use transport::{FrameRead, FrameWrite};
