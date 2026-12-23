//! Adversarial TSPU / Russian DPI 2026 censorship rule models and telemetry counters.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// QUIC version 1 (RFC 9000) wire version tag — targeted by TSPU QUIC Initial SNI blockers.
pub const QUIC_VERSION_V1: u32 = 0x0000_0001;

/// QUIC version 2 (RFC 9369) wire version tag — rotates Initial salt/labels and long-header
/// packet type bits, bypassing legacy QUICv1-only TSPU Initial parsers.
pub const QUIC_VERSION_V2: u32 = 0x6b33_43cf;

/// Default TSPU 16 KiB TCP silent-freeze byte budget (TSPU `L4-25` / `L4-8`).
pub const DEFAULT_TCP_FREEZE_BYTE_LIMIT: usize = 16_384;

/// Default broadband packet ceiling for TSPU `L4-25` silent freeze.
pub const DEFAULT_TCP_FREEZE_BROADBAND_PACKETS: usize = 25;

/// Default mobile LTE packet ceiling for TSPU `L4-8` silent freeze.
pub const DEFAULT_TCP_FREEZE_LTE_PACKETS: usize = 8;

/// Default FOCI 2026 4-tuple residual ban duration (420 seconds).
pub const DEFAULT_QUIC_RESIDUAL_BAN: Duration = Duration::from_secs(420);

/// Default Siberian burst-freeze threshold (`> 3` ClientHellos in 400 ms).
pub const DEFAULT_SIBERIAN_MAX_HELLOS: usize = 3;

/// Default Siberian burst-freeze sliding window.
pub const DEFAULT_SIBERIAN_WINDOW: Duration = Duration::from_millis(400);

/// Default Siberian initial freeze duration.
pub const DEFAULT_SIBERIAN_FREEZE: Duration = Duration::from_secs(30);

/// Default Siberian escalated ban duration when client flaps JA4 during freeze.
pub const DEFAULT_SIBERIAN_PENALTY: Duration = Duration::from_secs(120);

/// Default ClientHello byte cap simulating 2-segment post-quantum `X25519MLKEM768` drop.
pub const DEFAULT_PQ_MAX_CLIENT_HELLO_BYTES: usize = 1400;

/// Active adversarial censorship policy enforced by [`crate::proxy::TspuTcpProxy`] and
/// [`crate::proxy::TspuUdpProxy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CensorRule {
    /// Clean network with zero interference (control group).
    Passthrough,

    /// Drops 100% of UDP datagrams (Russian mobile carrier UDP blackout since Oct 2026).
    UdpBlackout,

    /// Parses QUIC Long Headers (`bytes[0] & 0x80 != 0`, version `bytes[1..5]`):
    /// - QUICv1 (`0x0000_0001`): drops the packet and installs a 4-tuple ban for `residual_ban`,
    ///   refreshing the ban timer on every retry arriving on that 4-tuple (exact FOCI 2026 model).
    /// - QUICv2 (`0x6b33_43cf`): passes through untouched (on any non-banned 4-tuple).
    QuicV1SniBlock { residual_ban: Duration },

    /// Allows TCP/TLS handshake and up to `byte_limit` bytes or `packet_limit` packets per
    /// direction, then silently freezes the connection in BOTH directions without RST or FIN
    /// (exact TSPU `L4-25` / `L4-8` blackhole model).
    Tcp16KbSilentFreeze {
        byte_limit: usize,
        packet_limit: usize,
    },

    /// Parses incoming TLS `ClientHello` messages (via `leshiy_tls::ja::extract_client_hello_fields`
    /// and JA4 extraction), tracks parallel handshakes per source IP in sliding `window`:
    /// exceeding `max_hellos` freezes new connections for `freeze_duration`; if the client
    /// changes its JA4 fingerprint during the freeze, escalates the ban to `penalty_duration`
    /// (May–June 2026 Siberian wave model).
    SiberianBurstFreeze {
        max_hellos: usize,
        window: Duration,
        freeze_duration: Duration,
        penalty_duration: Duration,
    },

    /// Inspects TLS Handshake record(s) in the first TCP segment without cross-record or
    /// cross-segment reassembly: if `blocked_sni` appears intact within any single TLS record,
    /// immediately tears down the socket with a TCP RST (`SO_LINGER = 0`); if split across
    /// `>= 2` records (`TlsRecordSplit` / `Combined`) or TCP segments (`TcpWriteSplit`), passes.
    SniUnfragmentedRst { blocked_sni: String },

    /// Silently drops (freezes without RST/FIN) any TLS `ClientHello` handshake message larger
    /// than `max_client_hello_bytes` (e.g. 1400 B, catching 2-segment post-quantum
    /// `X25519MLKEM768` hellos while letting coherent `chrome_classic` / `firefox_classic`
    /// single-segment fallbacks pass).
    PqTwoSegmentDrop { max_client_hello_bytes: usize },

    /// Mobile "Registry of Socially Significant Services" (СЗС) whitelist simulation:
    /// direct VPN TCP/UDP flows are 100% dropped; only explicitly whitelisted DNS endpoints pass
    /// (with configurable deterministic UDP packet loss and optional forced `TC=1` truncation to
    /// exercise automatic RFC 7766 TCP/53 escalation).
    MobileWhitelistDnsOnly {
        allowed_dns_udp: Option<SocketAddr>,
        allowed_dns_tcp: Option<SocketAddr>,
        udp_loss_pct: u8,
        force_udp_tc1: bool,
    },
}

impl CensorRule {
    /// Default QUICv1 SNI blocker with a 420-second FOCI 2026 residual ban.
    pub fn quicv1_sni_block_default() -> Self {
        Self::QuicV1SniBlock {
            residual_ban: DEFAULT_QUIC_RESIDUAL_BAN,
        }
    }

    /// Default broadband TSPU `L4-25` silent freeze (16 KiB / 25 packets).
    pub fn tcp_16kb_broadband() -> Self {
        Self::Tcp16KbSilentFreeze {
            byte_limit: DEFAULT_TCP_FREEZE_BYTE_LIMIT,
            packet_limit: DEFAULT_TCP_FREEZE_BROADBAND_PACKETS,
        }
    }

    /// Default LTE TSPU `L4-8` silent freeze (16 KiB / 8 packets).
    pub fn tcp_16kb_lte() -> Self {
        Self::Tcp16KbSilentFreeze {
            byte_limit: DEFAULT_TCP_FREEZE_BYTE_LIMIT,
            packet_limit: DEFAULT_TCP_FREEZE_LTE_PACKETS,
        }
    }

    /// Default Siberian May–June 2026 burst-freeze parameters (`> 3` hellos in 400 ms).
    pub fn siberian_burst_default() -> Self {
        Self::SiberianBurstFreeze {
            max_hellos: DEFAULT_SIBERIAN_MAX_HELLOS,
            window: DEFAULT_SIBERIAN_WINDOW,
            freeze_duration: DEFAULT_SIBERIAN_FREEZE,
            penalty_duration: DEFAULT_SIBERIAN_PENALTY,
        }
    }

    /// Default post-quantum two-segment ClientHello dropper (1400 B ceiling).
    pub fn pq_drop_default() -> Self {
        Self::PqTwoSegmentDrop {
            max_client_hello_bytes: DEFAULT_PQ_MAX_CLIENT_HELLO_BYTES,
        }
    }

    /// Canonical short label for logs and CLI tables.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Passthrough => "passthrough",
            Self::UdpBlackout => "udp-blackout",
            Self::QuicV1SniBlock { .. } => "quicv1-block",
            Self::Tcp16KbSilentFreeze { .. } => "tcp-16kb-freeze",
            Self::SiberianBurstFreeze { .. } => "siberian-burst",
            Self::SniUnfragmentedRst { .. } => "sni-unfrag-rst",
            Self::PqTwoSegmentDrop { .. } => "pq-2seg-drop",
            Self::MobileWhitelistDnsOnly { .. } => "mobile-whitelist-dns",
        }
    }
}

impl fmt::Display for CensorRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Lock-free atomic telemetry counters collected by TSPU simulator proxies.
#[derive(Debug, Default)]
pub struct TspuStats {
    pub total_tcp_conns: AtomicU64,
    pub total_udp_packets: AtomicU64,
    pub blocked_tcp_conns: AtomicU64,
    pub frozen_16kb_conns: AtomicU64,
    pub burst_freezes: AtomicU64,
    pub penalty_escalations: AtomicU64,
    pub quicv1_dropped: AtomicU64,
    pub quicv2_passed: AtomicU64,
    pub sni_rst_injected: AtomicU64,
    pub pq_oversize_dropped: AtomicU64,
    pub dns_queries_forwarded: AtomicU64,
    pub dns_queries_dropped: AtomicU64,
}

/// Serializable point-in-time snapshot of [`TspuStats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TspuStatsSnapshot {
    pub total_tcp_conns: u64,
    pub total_udp_packets: u64,
    pub blocked_tcp_conns: u64,
    pub frozen_16kb_conns: u64,
    pub burst_freezes: u64,
    pub penalty_escalations: u64,
    pub quicv1_dropped: u64,
    pub quicv2_passed: u64,
    pub sni_rst_injected: u64,
    pub pq_oversize_dropped: u64,
    pub dns_queries_forwarded: u64,
    pub dns_queries_dropped: u64,
}

impl TspuStats {
    /// Create a zeroed statistics collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take a point-in-time serializable snapshot of all counters.
    pub fn snapshot(&self) -> TspuStatsSnapshot {
        TspuStatsSnapshot {
            total_tcp_conns: self.total_tcp_conns.load(Ordering::Relaxed),
            total_udp_packets: self.total_udp_packets.load(Ordering::Relaxed),
            blocked_tcp_conns: self.blocked_tcp_conns.load(Ordering::Relaxed),
            frozen_16kb_conns: self.frozen_16kb_conns.load(Ordering::Relaxed),
            burst_freezes: self.burst_freezes.load(Ordering::Relaxed),
            penalty_escalations: self.penalty_escalations.load(Ordering::Relaxed),
            quicv1_dropped: self.quicv1_dropped.load(Ordering::Relaxed),
            quicv2_passed: self.quicv2_passed.load(Ordering::Relaxed),
            sni_rst_injected: self.sni_rst_injected.load(Ordering::Relaxed),
            pq_oversize_dropped: self.pq_oversize_dropped.load(Ordering::Relaxed),
            dns_queries_forwarded: self.dns_queries_forwarded.load(Ordering::Relaxed),
            dns_queries_dropped: self.dns_queries_dropped.load(Ordering::Relaxed),
        }
    }

    /// Reset all counters back to zero.
    pub fn reset(&self) {
        self.total_tcp_conns.store(0, Ordering::Relaxed);
        self.total_udp_packets.store(0, Ordering::Relaxed);
        self.blocked_tcp_conns.store(0, Ordering::Relaxed);
        self.frozen_16kb_conns.store(0, Ordering::Relaxed);
        self.burst_freezes.store(0, Ordering::Relaxed);
        self.penalty_escalations.store(0, Ordering::Relaxed);
        self.quicv1_dropped.store(0, Ordering::Relaxed);
        self.quicv2_passed.store(0, Ordering::Relaxed);
        self.sni_rst_injected.store(0, Ordering::Relaxed);
        self.pq_oversize_dropped.store(0, Ordering::Relaxed);
        self.dns_queries_forwarded.store(0, Ordering::Relaxed);
        self.dns_queries_dropped.store(0, Ordering::Relaxed);
    }
}

/// Extract the 4-byte QUIC version field from a QUIC Long Header packet.
///
/// Returns `Some(version)` when `pkt.len() >= 5` and the Header Form bit (`0x80`) is set;
/// returns `None` for 1-RTT Short Headers or truncated datagrams.
#[inline]
pub fn parse_quic_long_header_version(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 5 || (pkt[0] & 0x80) == 0 {
        return None;
    }
    Some(u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]))
}

/// Deterministic Bresenham error-diffusion packet-loss decision for 1-based packet sequence
/// number `seq` and loss percentage `loss_pct` (`0..=100`).
///
/// Guarantees exact average loss rate with zero PRNG flakiness:
/// - `loss_pct == 0` never drops.
/// - `loss_pct >= 100` always drops.
/// - `loss_pct == 50` alternates cleanly (forwards odd, drops even).
#[inline]
pub fn should_drop_deterministic(seq_1based: u64, loss_pct: u8) -> bool {
    let pct = u64::from(loss_pct.min(100));
    if pct == 0 {
        return false;
    }
    if pct >= 100 {
        return true;
    }
    let prev = seq_1based.saturating_sub(1);
    (seq_1based.saturating_mul(pct)) / 100 > (prev.saturating_mul(pct)) / 100
}

/// ASCII case-insensitive substring search without allocations.
#[inline]
pub fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|win| win.eq_ignore_ascii_case(needle))
}

/// Stateless single-record TLS SNI DPI inspector matching [`CensorRule::SniUnfragmentedRst`].
///
/// Walks TLS Handshake (`0x16`) record boundaries present inside the first TCP segment without
/// reassembling across TLS record boundaries or across TCP segments. Returns `true` if any
/// single TLS Handshake record payload in `segment` contains `blocked_sni` intact.
pub fn sni_found_intact_in_single_record(segment: &[u8], blocked_sni: &str) -> bool {
    if blocked_sni.is_empty() || segment.len() < 5 || segment[0] != leshiy_tls::record::HANDSHAKE {
        return false;
    }
    let needle = blocked_sni.as_bytes();
    let mut pos = 0usize;
    while pos + 5 <= segment.len() && segment[pos] == leshiy_tls::record::HANDSHAKE {
        let rec_len = u16::from_be_bytes([segment[pos + 3], segment[pos + 4]]) as usize;
        let payload_start = pos + 5;
        let payload_end = payload_start.saturating_add(rec_len).min(segment.len());
        if contains_ascii_case_insensitive(&segment[payload_start..payload_end], needle) {
            return true;
        }
        if payload_start.saturating_add(rec_len) > segment.len() {
            // Record extends beyond the first TCP segment — stateless DPI stops here.
            break;
        }
        pos = payload_end;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_tls::client_hello::build_client_hello;
    use leshiy_tls::desync::{encode_client_hello_record, split_client_hello_records};
    use leshiy_tls::fingerprint::Profile;
    use leshiy_tls::record::{HANDSHAKE, Record};

    #[test]
    fn parses_quic_v1_and_v2_long_headers_and_ignores_short_headers() {
        let v1 = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x08];
        let v2 = [0xd0, 0x6b, 0x33, 0x43, 0xcf, 0x08];
        let short = [0x43, 0x00, 0x00, 0x00, 0x01, 0x08];

        assert_eq!(parse_quic_long_header_version(&v1), Some(QUIC_VERSION_V1));
        assert_eq!(parse_quic_long_header_version(&v2), Some(QUIC_VERSION_V2));
        assert_eq!(parse_quic_long_header_version(&short), None);
        assert_eq!(parse_quic_long_header_version(&[0xc0, 0x00, 0x00]), None);
    }

    #[test]
    fn deterministic_loss_hits_exact_percentage() {
        for pct in [0u8, 10, 25, 33, 50, 75, 100] {
            let dropped = (1..=100)
                .filter(|&seq| should_drop_deterministic(seq, pct))
                .count();
            assert_eq!(dropped, usize::from(pct), "loss_pct={pct}");
        }
    }

    #[test]
    fn single_record_sni_inspector_catches_unfragmented_and_misses_tls_record_split() {
        let sni = "blocked.example.ru";
        let ch = build_client_hello(
            &Profile::yandex(),
            sni,
            &[0x11; 32],
            &[0x22; 1184],
            [0x33; 32],
        );

        let single = encode_client_hello_record(&Record {
            content_type: HANDSHAKE,
            payload: ch.clone(),
        });
        assert!(sni_found_intact_in_single_record(&single, sni));
        assert!(sni_found_intact_in_single_record(
            &single,
            "BLOCKED.EXAMPLE.RU"
        ));

        let split_recs = split_client_hello_records(&ch, sni);
        assert!(split_recs.len() >= 2);
        let mut combined_wire = Vec::new();
        for rec in &split_recs {
            combined_wire.extend_from_slice(&encode_client_hello_record(rec));
        }
        assert!(
            !sni_found_intact_in_single_record(&combined_wire, sni),
            "TlsRecordSplit cuts through SNI so no single TLS record holds the full hostname"
        );
    }

    #[test]
    fn stats_snapshot_serializes_to_json() {
        let stats = TspuStats::new();
        stats.total_tcp_conns.fetch_add(3, Ordering::Relaxed);
        stats.quicv1_dropped.fetch_add(7, Ordering::Relaxed);
        stats.quicv2_passed.fetch_add(11, Ordering::Relaxed);
        let snap = stats.snapshot();
        assert_eq!(snap.total_tcp_conns, 3);
        assert_eq!(snap.quicv1_dropped, 7);
        assert_eq!(snap.quicv2_passed, 11);
        let json = serde_json::to_string(&snap).expect("serialize snapshot");
        let back: TspuStatsSnapshot = serde_json::from_str(&json).expect("deserialize snapshot");
        assert_eq!(back, snap);
    }
}
