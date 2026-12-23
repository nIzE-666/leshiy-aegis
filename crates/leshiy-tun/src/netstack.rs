//! Userspace TCP/IP netstack construction. Isolated here so a future `netstack-smoltcp`
//! backend can replace `ipstack` without touching the engine's flow handling.
//!
//! ## `ipstack 1.0.0` half-close & `poll_shutdown` boundary (H1)
//!
//! `ipstack 1.0.0`'s `IpStackTcpStream` has two non-standard TCP half-close behaviors that callers
//! (specifically [`crate::engine`]'s TCP relay) must account for:
//! 1. **Peer FIN with empty send queue (`Established -> CloseWait -> LastAck`):** when the local
//!    application sends `ACK|FIN` and `tcb.get_inflight_packets_total_len() == 0`, `ipstack 1.0.0`
//!    immediately emits `ACK|FIN` back to the local application and advances straight to `LastAck`
//!    instead of remaining in `CloseWait` for a delayed remote response. Even with inflight data,
//!    `ipstack` enforces a 5 s `close_wait_timeout` before forcing `FIN`. Subsequent writes from a
//!    delayed server response after local close return `ErrorKind::BrokenPipe`.
//! 2. **`poll_shutdown` waker & full-close stall:** `IpStackTcpStream::poll_shutdown` returns
//!    `Poll::Pending` until `TcpState::Closed` (not merely until `FIN` is queued) and stores the
//!    waker in a dedicated `self.shutdown` slot that is NOT woken by incoming ACKs on
//!    `write_notify` when unacked data drains. Consequently, `writer.shutdown().await` on a TUN
//!    flow MUST ALWAYS be wrapped in a finite timeout and its errors propagated (never swallowed).
use ipstack::{IpStack, IpStackConfig};
use tun::AsyncDevice;

/// Build the userspace TCP/IP stack over the TUN device. `ipstack` reads/writes raw IP
/// packets on the device (which implements tokio `AsyncRead`/`AsyncWrite`) and yields
/// per-flow TCP/UDP streams from `IpStack::accept`.
pub fn build(device: AsyncDevice, mtu: u16) -> std::io::Result<IpStack> {
    let mut cfg = IpStackConfig::default();
    cfg.mtu(mtu)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok(IpStack::new(cfg, device))
}
