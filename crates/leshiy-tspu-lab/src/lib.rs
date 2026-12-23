#![forbid(unsafe_code)]
//! Adversarial TSPU / Russian DPI 2026 simulator for deterministic local testing.
//!
//! Runs completely in-process on localhost sockets with zero root privileges and zero `unsafe`
//! code, modeling all 7 combat TSPU blocking regimes of 2026:
//! 1. Clean `Passthrough` baseline
//! 2. Mobile `UdpBlackout` (100% UDP drop)
//! 3. `QuicV1SniBlock` with FOCI 2026 4-tuple residual bans (passing RFC 9369 QUICv2 `0x6b3343cf`)
//! 4. `Tcp16KbSilentFreeze` (`L4-25` / `L4-8` silent freeze without RST or FIN)
//! 5. `SiberianBurstFreeze` (`>3` parallel ClientHellos in 400 ms + JA4-flap ban escalation)
//! 6. `SniUnfragmentedRst` (single-record stateless SNI RST bypassed by rootless TLS record splitting)
//! 7. `PqTwoSegmentDrop` (`>1400` B ML-KEM ClientHello silent drop verifying coherent classic fallback)
//! 8. `MobileWhitelistDnsOnly` + [`TspuDnsProxy`] (50% deterministic UDP loss + `TC=1` -> TCP/53)
//!
//! Also provides [`ActiveProbeCheck`] / [`probe_tls_server_flight`] (`Aparecium` active TLS probe).

pub mod diag_harness;
pub mod probe;
pub mod proxy;
pub mod reliability;
pub mod rules;
pub mod selftest;

pub use probe::{
    ActiveProbeCheck, FlightMetrics, ProbeReport, inspect_server_flight_bytes,
    probe_tls_server_flight,
};
pub use proxy::{TspuDnsProxy, TspuTcpProxy, TspuUdpProxy};
pub use reliability::{
    ImpairmentProfile, ImpairmentStats, ImpairmentStatsSnapshot, ImpairmentTcpProxy,
    ImpairmentUdpProxy, OutageBehavior, OutageWindow,
};
pub use rules::{CensorRule, QUIC_VERSION_V1, QUIC_VERSION_V2, TspuStats, TspuStatsSnapshot};
pub use selftest::{ScenarioResult, format_results_table, run_all_scenarios};
