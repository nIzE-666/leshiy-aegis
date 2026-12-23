#![forbid(unsafe_code)]
//! CLI runner for `leshiy-tspu-lab` — local TSPU 2026 censorship proxy simulator,
//! Aparecium TLS active prober, and built-in end-to-end selftest suite.

use clap::{Parser, Subcommand, ValueEnum};
use leshiy_tspu_lab::{
    ActiveProbeCheck, CensorRule, TspuDnsProxy, TspuStats, TspuTcpProxy, TspuUdpProxy,
    format_results_table, run_all_scenarios,
};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "leshiy-tspu-lab",
    about = "Deterministic in-process simulator of 2026 Russian TSPU/DPI censorship modes",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run a local adversarial TSPU censor proxy forwarding `--listen` -> `--upstream`.
    Run {
        /// Censorship regime to simulate.
        #[arg(long, value_enum)]
        mode: CliMode,

        /// Local socket address to listen on.
        #[arg(long, default_value = "127.0.0.1:9443")]
        listen: SocketAddr,

        /// Upstream server socket address to forward allowed traffic to.
        #[arg(long)]
        upstream: SocketAddr,

        /// Optional TCP/53 upstream address (used with `--mode whitelist-dns`).
        #[arg(long)]
        upstream_tcp: Option<SocketAddr>,

        /// Optional TCP/53 listen address (used with `--mode whitelist-dns` when `--upstream-tcp` is set).
        #[arg(long)]
        listen_tcp: Option<SocketAddr>,

        /// Byte limit for `16kb` / `16kb-lte` silent freeze mode.
        #[arg(long, default_value_t = 16_384)]
        byte_limit: usize,

        /// Packet/chunk limit for `16kb` mode (ignored by `16kb-lte` which uses 8).
        #[arg(long, default_value_t = 25)]
        packet_limit: usize,

        /// 4-tuple residual ban duration in seconds for `quicv1-block` (FOCI 2026 default: 420s).
        #[arg(long, default_value_t = 420)]
        residual_ban_secs: u64,

        /// Max parallel ClientHellos allowed in `--window-ms` for `burst` mode.
        #[arg(long, default_value_t = 3)]
        max_hellos: usize,

        /// Sliding window in milliseconds for `burst` mode.
        #[arg(long, default_value_t = 400)]
        window_ms: u64,

        /// Initial freeze duration in seconds for `burst` mode.
        #[arg(long, default_value_t = 30)]
        freeze_secs: u64,

        /// Escalated penalty ban duration in seconds on JA4 flap during `burst` freeze.
        #[arg(long, default_value_t = 120)]
        penalty_secs: u64,

        /// Blocked SNI hostname for `sni-rst` mode.
        #[arg(long, default_value = "blocked.example")]
        blocked_sni: String,

        /// Max ClientHello byte length for `pq-drop` mode.
        #[arg(long, default_value_t = 1400)]
        max_ch_bytes: usize,

        /// Deterministic UDP packet loss percentage (`0..=100`) for `whitelist-dns` mode.
        #[arg(long, default_value_t = 50)]
        dns_loss_pct: u8,

        /// Force synthetic `TC=1` truncation on UDP DNS replies for `whitelist-dns` mode.
        #[arg(long, default_value_t = false)]
        force_tc1: bool,

        /// Interval in seconds between periodic stats prints (`0` disables periodic printing).
        #[arg(long, default_value_t = 5)]
        stats_interval_secs: u64,
    },

    /// Execute the built-in 13-scenario end-to-end selftest across all 7 TSPU modes, Aparecium
    /// probe, organic 16 KiB freeze auto-promotion (empty cache), idle-stream negative control,
    /// per-network isolation, live ConnectionManager race + failover, and 10x single-stream roam.
    Selftest {
        /// Output machine-readable JSON instead of a terminal table.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Run an Aparecium active TLS probe (initial ClientHello + replay check) against a target.
    Probe {
        /// Target TLS server socket address (`ip:port`).
        #[arg(long)]
        target: SocketAddr,

        /// SNI hostname to embed in the unauthorized ClientHello.
        #[arg(long)]
        sni: String,

        /// Per-probe timeout in milliseconds.
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,

        /// Output machine-readable JSON report.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliMode {
    Passthrough,
    #[value(name = "16kb")]
    Tcp16Kb,
    #[value(name = "16kb-lte")]
    Tcp16KbLte,
    #[value(name = "quicv1-block")]
    QuicV1Block,
    Burst,
    #[value(name = "sni-rst")]
    SniRst,
    #[value(name = "pq-drop")]
    PqDrop,
    #[value(name = "udp-blackout")]
    UdpBlackout,
    #[value(name = "whitelist-dns")]
    WhitelistDns,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let default_level = match cli.command {
        Command::Selftest { .. } => "error",
        _ => "info",
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();

    match cli.command {
        Command::Selftest { json } => {
            let results = run_all_scenarios().await;
            let all_passed = results.iter().all(|r| r.passed);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&results).expect("serialize selftest report")
                );
            } else {
                println!("leshiy-tspu-lab :: 2026 Adversarial TSPU/DPI Self-Test Suite\n");
                print!("{}", format_results_table(&results));
            }
            if all_passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }

        Command::Probe {
            target,
            sni,
            timeout_ms,
            json,
        } => {
            let report = ActiveProbeCheck::with_random_client_hello(sni)
                .with_timeout(Duration::from_millis(timeout_ms))
                .run(target)
                .await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize probe report")
                );
            } else {
                println!(
                    "Aparecium Active TLS Probe :: {} (SNI: {})",
                    report.target, report.sni
                );
                println!(
                    "  Verdict              : {}",
                    if report.passed { "PASS" } else { "FAIL" }
                );
                println!("  Valid ServerHello    : {}", report.valid_server_hello);
                println!("  Zero-Byte Disconnect : {}", report.zero_byte_disconnect);
                println!("  Replay Consistent    : {}", report.replay_consistent);
                println!(
                    "  Initial Flight       : SH={}B, encrypted={}B, realistic_cert={} ({}ms)",
                    report.initial_flight.server_hello_len,
                    report.initial_flight.encrypted_flight_len,
                    report.initial_flight.has_realistic_cert_size,
                    report.initial_rtt_ms
                );
                println!(
                    "  Replay Flight        : SH={}B, encrypted={}B, realistic_cert={} ({}ms)",
                    report.replay_flight.server_hello_len,
                    report.replay_flight.encrypted_flight_len,
                    report.replay_flight.has_realistic_cert_size,
                    report.replay_rtt_ms
                );
                for note in &report.notes {
                    println!("  Note                 : {note}");
                }
            }
            if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }

        Command::Run {
            mode,
            listen,
            upstream,
            upstream_tcp,
            listen_tcp,
            byte_limit,
            packet_limit,
            residual_ban_secs,
            max_hellos,
            window_ms,
            freeze_secs,
            penalty_secs,
            blocked_sni,
            max_ch_bytes,
            dns_loss_pct,
            force_tc1,
            stats_interval_secs,
        } => {
            if let Err(err) = run_proxy_cli(
                mode,
                listen,
                upstream,
                upstream_tcp,
                listen_tcp,
                byte_limit,
                packet_limit,
                residual_ban_secs,
                max_hellos,
                window_ms,
                freeze_secs,
                penalty_secs,
                blocked_sni,
                max_ch_bytes,
                dns_loss_pct,
                force_tc1,
                stats_interval_secs,
            )
            .await
            {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_proxy_cli(
    mode: CliMode,
    listen: SocketAddr,
    upstream: SocketAddr,
    upstream_tcp: Option<SocketAddr>,
    listen_tcp: Option<SocketAddr>,
    byte_limit: usize,
    packet_limit: usize,
    residual_ban_secs: u64,
    max_hellos: usize,
    window_ms: u64,
    freeze_secs: u64,
    penalty_secs: u64,
    blocked_sni: String,
    max_ch_bytes: usize,
    dns_loss_pct: u8,
    force_tc1: bool,
    stats_interval_secs: u64,
) -> std::io::Result<()> {
    match mode {
        CliMode::WhitelistDns => {
            let tcp_listen = upstream_tcp.map(|_| listen_tcp.unwrap_or(listen));
            let proxy = TspuDnsProxy::start_on(
                Some(listen),
                Some(upstream),
                tcp_listen,
                upstream_tcp,
                dns_loss_pct,
                force_tc1,
            )
            .await?;
            println!(
                "leshiy-tspu-lab running [whitelist-dns] udp={:?} -> {} | tcp={:?} -> {:?} | loss={}% | force_tc1={}",
                proxy.udp_local_addr(),
                upstream,
                proxy.tcp_local_addr(),
                upstream_tcp,
                proxy.loss_pct(),
                proxy.force_tc1(),
            );
            wait_with_stats(proxy.stats(), stats_interval_secs).await;
            let final_snap = proxy.stats().snapshot();
            proxy.shutdown().await;
            println!(
                "Final stats: {}",
                serde_json::to_string(&final_snap).unwrap_or_default()
            );
        }

        CliMode::UdpBlackout | CliMode::QuicV1Block => {
            let rule = match mode {
                CliMode::UdpBlackout => CensorRule::UdpBlackout,
                CliMode::QuicV1Block => CensorRule::QuicV1SniBlock {
                    residual_ban: Duration::from_secs(residual_ban_secs),
                },
                _ => unreachable!(),
            };
            let proxy = TspuUdpProxy::start_on(listen, upstream, rule.clone()).await?;
            println!(
                "leshiy-tspu-lab running [{}] UDP {} -> {} (Ctrl-C to stop)",
                rule.name(),
                proxy.local_addr(),
                proxy.upstream()
            );
            wait_with_stats(proxy.stats(), stats_interval_secs).await;
            let final_snap = proxy.stats().snapshot();
            proxy.shutdown().await;
            println!(
                "Final stats: {}",
                serde_json::to_string(&final_snap).unwrap_or_default()
            );
        }

        CliMode::Passthrough
        | CliMode::Tcp16Kb
        | CliMode::Tcp16KbLte
        | CliMode::Burst
        | CliMode::SniRst
        | CliMode::PqDrop => {
            let rule = match mode {
                CliMode::Passthrough => CensorRule::Passthrough,
                CliMode::Tcp16Kb => CensorRule::Tcp16KbSilentFreeze {
                    byte_limit,
                    packet_limit,
                },
                CliMode::Tcp16KbLte => CensorRule::Tcp16KbSilentFreeze {
                    byte_limit,
                    packet_limit: 8,
                },
                CliMode::Burst => CensorRule::SiberianBurstFreeze {
                    max_hellos,
                    window: Duration::from_millis(window_ms),
                    freeze_duration: Duration::from_secs(freeze_secs),
                    penalty_duration: Duration::from_secs(penalty_secs),
                },
                CliMode::SniRst => CensorRule::SniUnfragmentedRst { blocked_sni },
                CliMode::PqDrop => CensorRule::PqTwoSegmentDrop {
                    max_client_hello_bytes: max_ch_bytes,
                },
                _ => unreachable!(),
            };
            let proxy = TspuTcpProxy::start_on(listen, upstream, rule.clone()).await?;
            println!(
                "leshiy-tspu-lab running [{}] TCP {} -> {} (Ctrl-C to stop)",
                rule.name(),
                proxy.local_addr(),
                proxy.upstream()
            );
            wait_with_stats(proxy.stats(), stats_interval_secs).await;
            let final_snap = proxy.stats().snapshot();
            proxy.shutdown().await;
            println!(
                "Final stats: {}",
                serde_json::to_string(&final_snap).unwrap_or_default()
            );
        }
    }
    Ok(())
}

async fn wait_with_stats(stats: Arc<TspuStats>, interval_secs: u64) {
    if interval_secs == 0 {
        let _ = tokio::signal::ctrl_c().await;
        return;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
    tick.tick().await; // consume immediate tick
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tick.tick() => {
                let snap = stats.snapshot();
                println!("stats: {}", serde_json::to_string(&snap).unwrap_or_default());
            }
        }
    }
}
