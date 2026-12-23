#![forbid(unsafe_code)]
//! Phase 08: Controlled single-variable QUIC window (Q0–Q4) & UDP socket buffer (Q5) experiments
//! in release mode over `PipelinedUdpProxy` at 210 ms RTT (`AEGIS-FIX-PLAN-RU.md` §7.3 & §8).

use bytes::Bytes;
use leshiy_client::Tunnel as _;
use leshiy_client::adapter::quic::QuicTunnel;
use leshiy_quic::client::connect_quic_with_tuning;
use leshiy_quic::endpoint::{
    CertVerification, QuicTransportProfile, QuicTuningConfig, cert_sha256,
    server_endpoint_with_tuning,
};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint_with_telemetry;
use leshiy_quic::stats::QuicServerTelemetry;
use leshiy_reality::egress::{DirectEgress, Egress};
use leshiy_reality::user::{InMemoryUserStore, User, UserStore};
use leshiy_tspu_lab::diag_harness::{DeterministicPattern, LinkEmulationConfig, PipelinedUdpProxy};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const MIB: u32 = 1024 * 1024;

fn self_signed_cert() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    [u8; 32],
) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["quic-bench.test".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let pin = cert_sha256(cert_der.as_ref());
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
    (vec![cert_der], key_der, pin)
}

fn sample_rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
}

const FALLBACK_CLK_TCK_HZ: u64 = 100;

fn parse_clk_tck_hz(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok().filter(|&hz| hz > 0)
}

fn query_os_clk_tck_hz() -> Option<u64> {
    let output = std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    parse_clk_tck_hz(&stdout)
}

/// Returns the host clock tick rate (`CLK_TCK` / `USER_HZ`) read once via `getconf CLK_TCK`,
/// or `None` when the utility is unavailable on the host.
fn detected_os_clk_tck_hz() -> Option<u64> {
    static CACHED: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *CACHED.get_or_init(query_os_clk_tck_hz)
}

/// Convert `/proc/self/stat` CPU ticks to milliseconds using the detected `CLK_TCK` when
/// available, or falling back to the documented POSIX/Linux 100 Hz `USER_HZ` default.
fn ticks_to_ms(ticks: u64, os_clk_tck_hz: Option<u64>) -> u64 {
    let hz = os_clk_tck_hz
        .filter(|&v| v > 0)
        .unwrap_or(FALLBACK_CLK_TCK_HZ);
    let ms = (u128::from(ticks) * 1000 + u128::from(hz) / 2) / u128::from(hz);
    u64::try_from(ms).unwrap_or(u64::MAX)
}

fn parse_proc_stat_cpu_ms(stat: &str, os_clk_tck_hz: Option<u64>) -> Option<u64> {
    let after_comm = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(ticks_to_ms(utime.checked_add(stime)?, os_clk_tck_hz))
}

fn sample_cpu_ms() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_proc_stat_cpu_ms(&stat, detected_os_clk_tck_hz())
}

fn read_udp_snmp_rcv_snd_errors() -> Option<(Option<u64>, Option<u64>)> {
    let content = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut lines = content.lines().filter(|l| l.starts_with("Udp:"));
    let (h, v) = (lines.next()?, lines.next()?);
    let map: HashMap<&str, u64> = h
        .split_whitespace()
        .zip(v.split_whitespace())
        .skip(1)
        .filter_map(|(k, val)| Some((k, val.parse::<u64>().ok()?)))
        .collect();
    Some((
        map.get("RcvbufErrors").copied(),
        map.get("SndbufErrors").copied(),
    ))
}

fn sub_opt(after: Option<u64>, before: Option<u64>) -> Option<u64> {
    match (after, before) {
        (Some(a), Some(b)) => Some(a.saturating_sub(b)),
        _ => None,
    }
}

fn median(vals: &[f64]) -> f64 {
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn median_u64(vals: &[u64]) -> u64 {
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n == 0 {
        0
    } else if n % 2 == 1 {
        sorted[n / 2]
    } else {
        sorted[n / 2 - 1] / 2 + sorted[n / 2] / 2 + (sorted[n / 2 - 1] % 2 + sorted[n / 2] % 2) / 2
    }
}

async fn spawn_quic_target(per_stream_bytes: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mode = hdr[0];
                let seed = 0x0808_0000u64 + u64::from(hdr[1]);
                if mode == b'S' {
                    // Lightweight connection-stats synchronization sentinel (records server
                    // `QuicStatsSnapshot` before/after a multi-stream interval without summing
                    // overlapping per-stream deltas).
                    let _ = sock.write_all(b"OK").await;
                    let _ = sock.shutdown().await;
                } else if mode == b'P' {
                    // Short latency probe echo.
                    let mut pbuf = [0u8; 64];
                    while sock.read_exact(&mut pbuf).await.is_ok() {
                        if sock.write_all(&pbuf).await.is_err() {
                            break;
                        }
                    }
                } else if mode == b'D' {
                    let pat = DeterministicPattern::new(seed);
                    let mut sent = 0usize;
                    while sent < per_stream_bytes {
                        let n = (64 * 1024).min(per_stream_bytes - sent);
                        let chunk = pat.generate(sent as u64, n);
                        if sock.write_all(&chunk).await.is_err() {
                            return;
                        }
                        sent += n;
                    }
                    let _ = sock.shutdown().await;
                } else if mode == b'U' {
                    let mut ver = DeterministicPattern::new(seed).verifier();
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => ver.feed(&buf[..n]),
                            Err(_) => return,
                        }
                    }
                    let ok = ver.finish(per_stream_bytes as u64).is_ok();
                    let _ = sock.write_all(if ok { b"OK" } else { b"ER" }).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    addr
}

/// Explicit outcome of a concurrent latency probe task (M16: never coerced to `0.0` ms on error).
#[derive(Clone, Debug, PartialEq)]
struct ProbeOutcome {
    samples_ok: usize,
    samples_failed: usize,
    max_ms: Option<f64>,
    failure_reason: Option<String>,
}

impl ProbeOutcome {
    fn is_ok(&self) -> bool {
        self.samples_ok > 0
            && self.samples_failed == 0
            && self.max_ms.is_some()
            && self.failure_reason.is_none()
    }
}

fn resolve_probe_join_result(join_res: Result<ProbeOutcome, String>) -> ProbeOutcome {
    match join_res {
        Ok(outcome) => {
            if outcome.samples_ok == 0 && outcome.failure_reason.is_none() {
                ProbeOutcome {
                    samples_ok: 0,
                    samples_failed: outcome.samples_failed.max(1),
                    max_ms: None,
                    failure_reason: Some("probe completed with zero successful samples".into()),
                }
            } else {
                outcome
            }
        }
        Err(join_err) => ProbeOutcome {
            samples_ok: 0,
            samples_failed: 1,
            max_ms: None,
            failure_reason: Some(format!("probe task join failed: {join_err}")),
        },
    }
}

fn aggregate_probe_max_ms<'a>(
    outcomes: impl IntoIterator<Item = Option<&'a ProbeOutcome>>,
) -> Result<Option<f64>, String> {
    let mut max_ms: Option<f64> = None;
    for outcome in outcomes.into_iter().flatten() {
        if !outcome.is_ok() {
            return Err(format!(
                "probe failed (ok={}, failed={}, max_ms={:?}, reason={:?})",
                outcome.samples_ok, outcome.samples_failed, outcome.max_ms, outcome.failure_reason
            ));
        }
        if let Some(ms) = outcome.max_ms {
            max_ms = Some(max_ms.map_or(ms, |cur| cur.max(ms)));
        }
    }
    Ok(max_ms)
}

#[derive(Clone, Debug)]
struct QuicRunResult {
    mbps: f64,
    stream_blocked: u64,
    data_blocked: u64,
    sender_end_cwnd: u64,
    client_lost_packets: u64,
    server_lost_packets: u64,
    sender_lost_packets: u64,
    proxy_dropped: u64,
    probe: Option<ProbeOutcome>,
    cpu_delta_ms: Option<u64>,
    rss_kib: Option<u64>,
    rcvbuf_err_delta: Option<u64>,
    sndbuf_err_delta: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
async fn run_quic_trial(
    rtt: Duration,
    is_download: bool,
    per_stream_bytes: usize,
    streams_count: usize,
    client_tuning: QuicTuningConfig,
    server_tuning: QuicTuningConfig,
    with_probe: bool,
) -> QuicRunResult {
    let (certs, key, pin) = self_signed_cert();
    let sid = [0x42; 8];
    let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: sid,
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let egress: Arc<dyn Egress> = Arc::new(DirectEgress::allowing_private());
    let telemetry = Arc::new(QuicServerTelemetry::new());

    let (srv_ep, _srv_audit) = server_endpoint_with_tuning(
        "127.0.0.1:0".parse().unwrap(),
        certs,
        key,
        QuicTransportProfile::Balanced,
        server_tuning,
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();
    let srv_ep_task = srv_ep.clone();
    let tel_srv = telemetry.clone();
    let srv_handle = tokio::spawn(async move {
        let _ = serve_quic_on_endpoint_with_telemetry(
            srv_ep_task,
            store,
            Masquerade::Page("ok".into()),
            egress,
            Some(tel_srv),
        )
        .await;
    });

    let mut proxy_opt = None;
    let dial_addr = if rtt.is_zero() {
        srv_addr
    } else {
        let cfg = LinkEmulationConfig {
            one_way_delay: rtt / 2,
            loss_permille: 0,
            queue_slots: 16_384,
        };
        let p = PipelinedUdpProxy::start(srv_addr, cfg).await.unwrap();
        let a = p.local_addr();
        proxy_opt = Some(p);
        a
    };

    let target_addr = spawn_quic_target(per_stream_bytes).await;
    let conn = connect_quic_with_tuning(
        dial_addr,
        "quic-bench.test",
        sid,
        CertVerification::Pinned(pin),
        QuicTransportProfile::Balanced,
        client_tuning,
    )
    .await
    .unwrap();
    let tunnel = Arc::new(QuicTunnel::from_conn(conn));

    // Capture server connection-level QuicStatsSnapshot right before the transfer interval via a
    // tiny sentinel stream so single-stream and multi-stream trials both compute ONE exact
    // connection-level server delta without summing overlapping per-stream deltas (M16).
    {
        let sync_stream = tunnel.open(&target_addr.to_string()).await.unwrap();
        sync_stream.send(Bytes::from_static(b"S0")).await.unwrap();
        sync_stream.shutdown_write().await.unwrap();
        let mut ack = Vec::new();
        loop {
            let c = sync_stream.recv().await.unwrap();
            if c.is_empty() {
                break;
            }
            ack.extend_from_slice(&c);
        }
        assert_eq!(&ack, b"OK", "stats sync sentinel must return OK");
        let _ = sync_stream.close().await;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while telemetry.wait_snapshot().completed_streams < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("server must record pre-trial sentinel snapshot");
    let srv_before = telemetry
        .last_conn_snapshot()
        .expect("server pre-trial QuicStatsSnapshot must be available");

    let snmp_before = read_udp_snmp_rcv_snd_errors();
    let cli_before = tunnel.conn().stats_snapshot();
    let cpu_before = sample_cpu_ms();
    let t0 = Instant::now();

    let (probe_stop_tx, mut probe_stop_rx) = tokio::sync::watch::channel(false);
    let probe_task = if with_probe {
        let t_probe = tunnel.clone();
        let target_str = target_addr.to_string();
        Some(tokio::spawn(async move {
            let ps = match t_probe.open(&target_str).await {
                Ok(s) => s,
                Err(e) => {
                    return ProbeOutcome {
                        samples_ok: 0,
                        samples_failed: 1,
                        max_ms: None,
                        failure_reason: Some(format!("probe open failed: {e}")),
                    };
                }
            };
            if let Err(e) = ps.send(Bytes::from_static(b"P0")).await {
                return ProbeOutcome {
                    samples_ok: 0,
                    samples_failed: 1,
                    max_ms: None,
                    failure_reason: Some(format!("probe header send failed: {e}")),
                };
            }
            let mut max_ms: Option<f64> = None;
            let mut samples_ok = 0usize;
            let mut samples_failed = 0usize;
            let mut failure_reason: Option<String> = None;
            let mut seq = 0u8;
            loop {
                let p0 = Instant::now();
                let payload = vec![seq.wrapping_add(1); 64];
                if let Err(e) = ps.send(Bytes::from(payload.clone())).await {
                    samples_failed += 1;
                    failure_reason = Some(format!("probe #{seq} send failed: {e}"));
                    break;
                }
                let mut got = Vec::with_capacity(64);
                while got.len() < 64 {
                    match tokio::time::timeout(Duration::from_secs(5), ps.recv()).await {
                        Ok(Ok(c)) if !c.is_empty() => got.extend_from_slice(&c),
                        Ok(Ok(_)) => {
                            samples_failed += 1;
                            failure_reason = Some(format!(
                                "probe #{seq} unexpected EOF after {}/64 bytes",
                                got.len()
                            ));
                            break;
                        }
                        Ok(Err(e)) => {
                            samples_failed += 1;
                            failure_reason = Some(format!("probe #{seq} recv error: {e}"));
                            break;
                        }
                        Err(_) => {
                            samples_failed += 1;
                            failure_reason = Some(format!("probe #{seq} timed out"));
                            break;
                        }
                    }
                }
                if failure_reason.is_some() {
                    break;
                }
                if got != payload {
                    samples_failed += 1;
                    failure_reason = Some(format!("probe #{seq} echo payload mismatch"));
                    break;
                }
                let ms = p0.elapsed().as_secs_f64() * 1000.0;
                max_ms = Some(max_ms.map_or(ms, |cur| cur.max(ms)));
                samples_ok += 1;
                seq = seq.wrapping_add(1);
                if *probe_stop_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = probe_stop_rx.wait_for(|v| *v) => break,
                    () = tokio::time::sleep(Duration::from_millis(80)) => {}
                }
            }
            let _ = ps.shutdown_write().await;
            let _ = ps.close().await;
            ProbeOutcome {
                samples_ok,
                samples_failed,
                max_ms,
                failure_reason,
            }
        }))
    } else {
        None
    };

    let mut handles = Vec::with_capacity(streams_count);
    for idx in 0..streams_count {
        let tun = tunnel.clone();
        let target_str = target_addr.to_string();
        handles.push(tokio::spawn(async move {
            let s = tun.open(&target_str).await.unwrap();
            let seed = 0x0808_0000u64 + (idx as u64 + 1);
            if is_download {
                s.send(Bytes::copy_from_slice(&[b'D', (idx + 1) as u8]))
                    .await
                    .unwrap();
                s.shutdown_write().await.unwrap();
                let mut ver = DeterministicPattern::new(seed).verifier();
                loop {
                    let c = s.recv().await.unwrap();
                    if c.is_empty() {
                        break;
                    }
                    ver.feed(&c);
                }
                ver.finish(per_stream_bytes as u64).unwrap();
            } else {
                s.send(Bytes::copy_from_slice(&[b'U', (idx + 1) as u8]))
                    .await
                    .unwrap();
                let pat = DeterministicPattern::new(seed);
                let mut sent = 0usize;
                while sent < per_stream_bytes {
                    let n = (32 * 1024).min(per_stream_bytes - sent);
                    s.send(Bytes::from(pat.generate(sent as u64, n)))
                        .await
                        .unwrap();
                    sent += n;
                }
                s.shutdown_write().await.unwrap();
                let mut ack = Vec::new();
                loop {
                    let c = s.recv().await.unwrap();
                    if c.is_empty() {
                        break;
                    }
                    ack.extend_from_slice(&c);
                }
                assert_eq!(&ack, b"OK");
            }
            let _ = s.close().await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let dur = t0.elapsed();
    let _ = probe_stop_tx.send(true);
    let probe = match probe_task {
        Some(t) => Some(resolve_probe_join_result(
            t.await.map_err(|e| e.to_string()),
        )),
        None => None,
    };
    let cpu_after = sample_cpu_ms();
    let cli_after = tunnel.conn().stats_snapshot();
    let snmp_after = read_udp_snmp_rcv_snd_errors();

    let expected_server_streams = 1 + streams_count as u64 + u64::from(with_probe);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ws = telemetry.wait_snapshot();
            if ws.completed_streams + ws.errored_streams >= expected_server_streams {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server must finish recording post-trial stream telemetry");
    let srv_after = telemetry
        .last_conn_snapshot()
        .expect("server post-trial QuicStatsSnapshot must be available");

    let cli_delta = cli_after
        .delta_since(&cli_before)
        .expect("client QUIC connection stable_id must remain constant during trial");
    let srv_delta = srv_after
        .delta_since(&srv_before)
        .expect("server QUIC connection stable_id must remain constant during trial");
    let proxy_dropped = proxy_opt.as_ref().map_or(0, |p| {
        p.dropped_packets.load(std::sync::atomic::Ordering::Relaxed)
    });

    drop(tunnel);
    srv_ep.close(0u32.into(), b"done");
    if let Some(p) = proxy_opt {
        p.shutdown().await;
    }
    srv_handle.abort();

    let total_bytes = per_stream_bytes * streams_count;
    let mbps = (total_bytes as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);

    // Direction-aware attribution (M16):
    // - Download: server is the data sender (server lost_packets, server cwnd, server tx_*_blocked).
    // - Upload:   client is the data sender (client lost_packets, client cwnd, client tx_*_blocked).
    let (stream_blocked, data_blocked, sender_end_cwnd, sender_lost_packets) = if is_download {
        (
            srv_delta.tx_stream_data_blocked,
            srv_delta.tx_data_blocked,
            srv_delta.end_cwnd,
            srv_delta.lost_packets,
        )
    } else {
        (
            cli_delta.tx_stream_data_blocked,
            cli_delta.tx_data_blocked,
            cli_delta.end_cwnd,
            cli_delta.lost_packets,
        )
    };

    let (rcvbuf_err_delta, sndbuf_err_delta) = match (snmp_before, snmp_after) {
        (Some((r0, s0)), Some((r1, s1))) => (sub_opt(r1, r0), sub_opt(s1, s0)),
        _ => (None, None),
    };

    QuicRunResult {
        mbps,
        stream_blocked,
        data_blocked,
        sender_end_cwnd,
        client_lost_packets: cli_delta.lost_packets,
        server_lost_packets: srv_delta.lost_packets,
        sender_lost_packets,
        proxy_dropped,
        probe,
        cpu_delta_ms: sub_opt(cpu_after, cpu_before),
        rss_kib: sample_rss_kib(),
        rcvbuf_err_delta,
        sndbuf_err_delta,
    }
}

#[test]
fn phase08_low19_clk_tck_conversion_does_not_hardcode_10ms() {
    assert_eq!(parse_clk_tck_hz("100\n"), Some(100));
    assert_eq!(parse_clk_tck_hz("250\r\n"), Some(250));
    assert_eq!(parse_clk_tck_hz("0\n"), None);
    assert_eq!(parse_clk_tck_hz("not-a-number"), None);

    assert_eq!(ticks_to_ms(250, Some(100)), 2500);
    assert_eq!(ticks_to_ms(250, Some(250)), 1000);
    assert_eq!(ticks_to_ms(250, Some(1000)), 250);
    assert_eq!(ticks_to_ms(250, None), 2500);

    // Comm field containing spaces and parentheses; utime=150 (idx 11), stime=100 (idx 12).
    let fake_stat = "4242 (test (worker) 1) S 1 2 3 4 5 6 7 8 9 10 150 100 0 0 20 0";
    assert_eq!(parse_proc_stat_cpu_ms(fake_stat, Some(100)), Some(2500));
    assert_eq!(parse_proc_stat_cpu_ms(fake_stat, Some(250)), Some(1000));
    assert_eq!(parse_proc_stat_cpu_ms(fake_stat, Some(1000)), Some(250));
    assert_eq!(parse_proc_stat_cpu_ms(fake_stat, None), Some(2500));

    #[cfg(target_os = "linux")]
    {
        let os_hz = detected_os_clk_tck_hz();
        assert!(
            os_hz.is_some_and(|hz| hz > 0),
            "Linux host should expose positive CLK_TCK via getconf CLK_TCK, got {os_hz:?}"
        );
        assert!(
            sample_cpu_ms().is_some(),
            "Linux host with /proc/self/stat should produce a CPU millisecond sample"
        );
    }
}

#[test]
fn phase08_low19_median_filters_single_noisy_trial() {
    // Even if one trial suffers a severe CI scheduling hiccup, the 3-trial median still
    // reflects the true Q0 vs aegis_default ordering.
    let q0_mbps = [19.5, 19.8, 25.0];
    let aegis_mbps = [15.0, 22.4, 22.9];
    assert!(median(&aegis_mbps) > median(&q0_mbps));

    let q0_blocked = [31, 30, 12];
    let aegis_blocked = [40, 16, 15];
    assert!(median_u64(&aegis_blocked) < median_u64(&q0_blocked));
}

#[test]
fn phase08_m16_probe_failure_is_never_masked_as_zero_ms() {
    let joined_err = resolve_probe_join_result(Err("task panicked".into()));
    assert!(!joined_err.is_ok());
    assert_eq!(joined_err.max_ms, None);
    assert!(joined_err.samples_failed >= 1);
    assert!(
        aggregate_probe_max_ms([Some(&joined_err)]).is_err(),
        "failed probe JoinHandle must return Err, never 0.0 ms"
    );

    let zero_samples = resolve_probe_join_result(Ok(ProbeOutcome {
        samples_ok: 0,
        samples_failed: 0,
        max_ms: None,
        failure_reason: None,
    }));
    assert!(!zero_samples.is_ok());
    assert!(
        aggregate_probe_max_ms([Some(&zero_samples)]).is_err(),
        "probe with zero successful samples must fail, never return 0.0 ms"
    );

    let partial_fail = ProbeOutcome {
        samples_ok: 2,
        samples_failed: 1,
        max_ms: Some(25.0),
        failure_reason: Some("probe #2 timed out".into()),
    };
    assert!(
        aggregate_probe_max_ms([Some(&partial_fail)]).is_err(),
        "partial probe failure must fail aggregation rather than hiding dropped probes"
    );

    let ok1 = ProbeOutcome {
        samples_ok: 3,
        samples_failed: 0,
        max_ms: Some(42.5),
        failure_reason: None,
    };
    let ok2 = ProbeOutcome {
        samples_ok: 4,
        samples_failed: 0,
        max_ms: Some(88.2),
        failure_reason: None,
    };
    assert_eq!(
        aggregate_probe_max_ms([Some(&ok1), Some(&ok2)]).unwrap(),
        Some(88.2)
    );
}

#[tokio::test]
async fn phase08_m16_captures_both_client_and_server_connection_deltas_and_live_probe() {
    let aegis = QuicTuningConfig::aegis_default();
    let r = run_quic_trial(
        Duration::from_millis(40),
        true,
        512 * 1024,
        2,
        aegis,
        aegis,
        true,
    )
    .await;
    assert_eq!(r.client_lost_packets, 0);
    assert_eq!(r.server_lost_packets, 0);
    assert_eq!(r.sender_lost_packets, r.server_lost_packets);
    assert!(
        r.sender_end_cwnd > 0,
        "download trial must record server sender cwnd"
    );
    let probe = r.probe.as_ref().expect("probe outcome must be present");
    assert!(
        probe.is_ok(),
        "live concurrent probe must succeed with >=1 sample and 0 failures: {probe:?}"
    );
    let max_ms = aggregate_probe_max_ms([r.probe.as_ref()])
        .expect("probe aggregation must succeed")
        .expect("max_ms must be Some");
    assert!(
        max_ms >= 20.0,
        "at 40 ms RTT, live probe latency ({max_ms:.2} ms) must reflect real RTT, not 0.0 ms"
    );
}

/// Fast non-ignored verification that adopted [`QuicTuningConfig::aegis_default`] (2 MiB stream
/// window, 16 MiB bounded connection receive window, 2 MiB best-effort `SO_RCVBUF`) beats
/// [`QuicTuningConfig::baseline_q0`] at 210 ms RTT, reduces `STREAM_DATA_BLOCKED`, and interops
/// cleanly in both mixed Q0/new peer combinations with 0 corrupted bytes.
#[tokio::test]
async fn phase08_aegis_default_beats_q0_and_interops_mixed() {
    const FAST_TRIALS: usize = 3;
    const TRIAL_BYTES: usize = 5 * 1024 * 1024;
    let rtt = Duration::from_millis(210);
    let q0 = QuicTuningConfig::baseline_q0();
    let aegis = QuicTuningConfig::aegis_default();

    // Run 3 interleaved quick trials (Q0/aegis, aegis/Q0, Q0/aegis) and compare medians so a
    // single noisy CI scheduling tick cannot flake the throughput or stream_blocked comparison.
    let mut r0_trials = Vec::with_capacity(FAST_TRIALS);
    let mut ra_trials = Vec::with_capacity(FAST_TRIALS);
    for rep in 0..FAST_TRIALS {
        if rep % 2 == 0 {
            r0_trials.push(run_quic_trial(rtt, true, TRIAL_BYTES, 1, q0, q0, false).await);
            ra_trials.push(run_quic_trial(rtt, true, TRIAL_BYTES, 1, aegis, aegis, false).await);
        } else {
            ra_trials.push(run_quic_trial(rtt, true, TRIAL_BYTES, 1, aegis, aegis, false).await);
            r0_trials.push(run_quic_trial(rtt, true, TRIAL_BYTES, 1, q0, q0, false).await);
        }
    }

    let r0_mbps_runs: Vec<f64> = r0_trials.iter().map(|r| r.mbps).collect();
    let ra_mbps_runs: Vec<f64> = ra_trials.iter().map(|r| r.mbps).collect();
    let r0_med_mbps = median(&r0_mbps_runs);
    let ra_med_mbps = median(&ra_mbps_runs);

    let r0_blk_runs: Vec<u64> = r0_trials.iter().map(|r| r.stream_blocked).collect();
    let ra_blk_runs: Vec<u64> = ra_trials.iter().map(|r| r.stream_blocked).collect();
    let r0_med_blocked = median_u64(&r0_blk_runs);
    let ra_med_blocked = median_u64(&ra_blk_runs);

    let ra_med_cli_lost = median_u64(
        &ra_trials
            .iter()
            .map(|r| r.client_lost_packets)
            .collect::<Vec<_>>(),
    );
    let ra_med_srv_lost = median_u64(
        &ra_trials
            .iter()
            .map(|r| r.server_lost_packets)
            .collect::<Vec<_>>(),
    );

    let mixed_old_srv = run_quic_trial(
        Duration::from_millis(40),
        true,
        1024 * 1024,
        1,
        aegis,
        q0,
        false,
    )
    .await;
    let mixed_old_cli = run_quic_trial(
        Duration::from_millis(40),
        false,
        1024 * 1024,
        1,
        q0,
        aegis,
        false,
    )
    .await;

    let r0_rounded: Vec<f64> = r0_mbps_runs
        .iter()
        .map(|v| (v * 100.0).round() / 100.0)
        .collect();
    let ra_rounded: Vec<f64> = ra_mbps_runs
        .iter()
        .map(|v| (v * 100.0).round() / 100.0)
        .collect();
    println!(
        "[Phase 08 fast check 3x median] Q0_med={r0_med_mbps:.2} Mbps (runs={r0_rounded:?}, blocked_med={r0_med_blocked} runs={r0_blk_runs:?}) vs aegis_default_med={ra_med_mbps:.2} Mbps (runs={ra_rounded:?}, blocked_med={ra_med_blocked} runs={ra_blk_runs:?}, cli_lost_med={ra_med_cli_lost}, srv_lost_med={ra_med_srv_lost}) | mixed old_srv={:.2} Mbps, old_cli={:.2} Mbps",
        mixed_old_srv.mbps, mixed_old_cli.mbps
    );
    assert!(
        ra_med_mbps > r0_med_mbps,
        "expected aegis_default 3-trial median ({ra_med_mbps:.2} Mbps, runs={ra_rounded:?}) > Q0 median ({r0_med_mbps:.2} Mbps, runs={r0_rounded:?})"
    );
    assert!(
        ra_med_blocked < r0_med_blocked,
        "expected aegis_default median stream_blocked ({ra_med_blocked}, runs={ra_blk_runs:?}) < Q0 median ({r0_med_blocked}, runs={r0_blk_runs:?})"
    );
    assert_eq!(ra_med_cli_lost, 0);
    assert_eq!(ra_med_srv_lost, 0);
    assert_eq!(mixed_old_srv.client_lost_packets, 0);
    assert_eq!(mixed_old_srv.server_lost_packets, 0);
    assert_eq!(mixed_old_cli.client_lost_packets, 0);
    assert_eq!(mixed_old_cli.server_lost_packets, 0);
}

/// Controlled release-build Q0–Q5 A–B–B–A experiment (§7.3 & §8):
/// Run with:
/// `cargo test --release --locked -p leshiy-tspu-lab --test phase08_quic_tuning_bench run_phase08_q0_to_q5_experiments -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn run_phase08_q0_to_q5_experiments() {
    let rtt = Duration::from_millis(210);
    let q0 = QuicTuningConfig::default();
    let q_2m = QuicTuningConfig {
        stream_receive_window: Some(2 * MIB),
        receive_window: Some(16 * MIB),
        ..QuicTuningConfig::default()
    };
    let q_4m = QuicTuningConfig {
        stream_receive_window: Some(4 * MIB),
        receive_window: Some(16 * MIB),
        ..QuicTuningConfig::default()
    };

    // --- Part A: Download 1-stream 8 MiB @210ms RTT: Q0 vs Q1 (cli=2M) vs Q2 (cli=4M), A-B-C-C-B-A x 2 blocks ---
    println!(
        "\n=== PHASE 08 PART A: DOWNLOAD 1-stream 8MiB @210ms RTT (Q0 vs Q1[cli=2MiB] vs Q2[cli=4MiB]) ==="
    );
    let dl_variants = [
        ("Q0_1.25M", q0, q0),
        ("Q1_cli2M", q_2m, q0),
        ("Q2_cli4M", q_4m, q0),
    ];
    let mut dl_all: [Vec<QuicRunResult>; 3] = Default::default();
    for block in 1..=2 {
        let mut blk: [Vec<f64>; 3] = Default::default();
        for rep in 0..5 {
            let order = if rep % 2 == 0 { [0, 1, 2] } else { [2, 1, 0] };
            for i in order {
                let r = run_quic_trial(
                    rtt,
                    true,
                    8 * 1024 * 1024,
                    1,
                    dl_variants[i].1,
                    dl_variants[i].2,
                    false,
                )
                .await;
                blk[i].push(r.mbps);
                dl_all[i].push(r);
            }
        }
        for i in 0..3 {
            println!(
                "  Block {block} {}: med={:.2} Mbps | min={:.2} | max={:.2} | runs={:?}",
                dl_variants[i].0,
                median(&blk[i]),
                blk[i].iter().copied().fold(f64::INFINITY, f64::min),
                blk[i].iter().copied().fold(f64::NEG_INFINITY, f64::max),
                blk[i]
                    .iter()
                    .map(|v| (v * 100.0).round() / 100.0)
                    .collect::<Vec<_>>()
            );
        }
    }
    let dl_base = median(&dl_all[0].iter().map(|r| r.mbps).collect::<Vec<_>>());
    for i in 0..3 {
        let vals: Vec<f64> = dl_all[i].iter().map(|r| r.mbps).collect();
        let med = median(&vals);
        let gain = ((med / dl_base) - 1.0) * 100.0;
        let avg_blk =
            dl_all[i].iter().map(|r| r.stream_blocked).sum::<u64>() as f64 / dl_all[i].len() as f64;
        let sum_cli_lost: u64 = dl_all[i].iter().map(|r| r.client_lost_packets).sum();
        let sum_srv_lost: u64 = dl_all[i].iter().map(|r| r.server_lost_packets).sum();
        let sum_pdrop: u64 = dl_all[i].iter().map(|r| r.proxy_dropped).sum();
        let sum_cpu: Option<u64> = dl_all[i].iter().map(|r| r.cpu_delta_ms).sum();
        let max_rss = dl_all[i].iter().filter_map(|r| r.rss_kib).max();
        let avg_cwnd =
            dl_all[i].iter().map(|r| r.sender_end_cwnd).sum::<u64>() / dl_all[i].len() as u64;
        println!(
            "SUMMARY [DL_1s_8MiB] {}: med={med:.2} Mbps ({gain:+.1}%) | avg_blocked={avg_blk:.1} | cli_lost={sum_cli_lost} srv_lost={sum_srv_lost} pdrop={sum_pdrop} | srv_cwnd={avg_cwnd} | cpu={sum_cpu:?}ms | max_rss={max_rss:?}KiB",
            dl_variants[i].0
        );
    }

    // --- Part B: Upload 1-stream 8 MiB @210ms RTT: Q0 vs Q3a (srv=2M) vs Q3b (srv=4M), A-B-C-C-B-A x 2 blocks ---
    println!(
        "\n=== PHASE 08 PART B: UPLOAD 1-stream 8MiB @210ms RTT (Q0 vs Q3a[srv=2MiB] vs Q3b[srv=4MiB]) ==="
    );
    let ul_variants = [
        ("Q0_1.25M", q0, q0),
        ("Q3a_srv2M", q0, q_2m),
        ("Q3b_srv4M", q0, q_4m),
    ];
    let mut ul_all: [Vec<QuicRunResult>; 3] = Default::default();
    for block in 1..=2 {
        let mut blk: [Vec<f64>; 3] = Default::default();
        for rep in 0..5 {
            let order = if rep % 2 == 0 { [0, 1, 2] } else { [2, 1, 0] };
            for i in order {
                let r = run_quic_trial(
                    rtt,
                    false,
                    8 * 1024 * 1024,
                    1,
                    ul_variants[i].1,
                    ul_variants[i].2,
                    false,
                )
                .await;
                blk[i].push(r.mbps);
                ul_all[i].push(r);
            }
        }
        for i in 0..3 {
            println!(
                "  Block {block} {}: med={:.2} Mbps | min={:.2} | max={:.2} | runs={:?}",
                ul_variants[i].0,
                median(&blk[i]),
                blk[i].iter().copied().fold(f64::INFINITY, f64::min),
                blk[i].iter().copied().fold(f64::NEG_INFINITY, f64::max),
                blk[i]
                    .iter()
                    .map(|v| (v * 100.0).round() / 100.0)
                    .collect::<Vec<_>>()
            );
        }
    }
    let ul_base = median(&ul_all[0].iter().map(|r| r.mbps).collect::<Vec<_>>());
    for i in 0..3 {
        let vals: Vec<f64> = ul_all[i].iter().map(|r| r.mbps).collect();
        let med = median(&vals);
        let gain = ((med / ul_base) - 1.0) * 100.0;
        let avg_blk =
            ul_all[i].iter().map(|r| r.stream_blocked).sum::<u64>() as f64 / ul_all[i].len() as f64;
        let sum_cli_lost: u64 = ul_all[i].iter().map(|r| r.client_lost_packets).sum();
        let sum_srv_lost: u64 = ul_all[i].iter().map(|r| r.server_lost_packets).sum();
        let sum_cpu: Option<u64> = ul_all[i].iter().map(|r| r.cpu_delta_ms).sum();
        let max_rss = ul_all[i].iter().filter_map(|r| r.rss_kib).max();
        println!(
            "SUMMARY [UL_1s_8MiB] {}: med={med:.2} Mbps ({gain:+.1}%) | avg_blocked={avg_blk:.1} | cli_lost={sum_cli_lost} srv_lost={sum_srv_lost} | cpu={sum_cpu:?}ms | max_rss={max_rss:?}KiB",
            ul_variants[i].0
        );
    }

    // --- Part C: Q4 multi-stream (4 streams x 4 MiB = 16 MiB) + concurrent probe @210ms RTT ---
    println!(
        "\n=== PHASE 08 PART C: Q4 4-STREAM 16MiB + PROBE @210ms RTT (Q0 vs Q4_2M vs Q4_4M) ==="
    );
    let q4_variants = [
        ("Q0_1.25M", q0, q0),
        ("Q4_pair2M", q_2m, q_2m),
        ("Q4_pair4M", q_4m, q_4m),
    ];
    let mut q4_all: [Vec<QuicRunResult>; 3] = Default::default();
    for rep in 0..6 {
        let order = if rep % 2 == 0 { [0, 1, 2] } else { [2, 1, 0] };
        for i in order {
            let r = run_quic_trial(
                rtt,
                true,
                4 * 1024 * 1024,
                4,
                q4_variants[i].1,
                q4_variants[i].2,
                true,
            )
            .await;
            q4_all[i].push(r);
        }
    }
    let q4_base = median(&q4_all[0].iter().map(|r| r.mbps).collect::<Vec<_>>());
    for i in 0..3 {
        let vals: Vec<f64> = q4_all[i].iter().map(|r| r.mbps).collect();
        let med = median(&vals);
        let gain = ((med / q4_base) - 1.0) * 100.0;
        let max_probe = aggregate_probe_max_ms(q4_all[i].iter().map(|r| r.probe.as_ref()))
            .unwrap_or_else(|e| panic!("{} concurrent probe failed: {e}", q4_variants[i].0))
            .expect("Q4 concurrent probe must produce at least one sample");
        let sum_cli_lost: u64 = q4_all[i].iter().map(|r| r.client_lost_packets).sum();
        let sum_srv_lost: u64 = q4_all[i].iter().map(|r| r.server_lost_packets).sum();
        let sum_data_blk: u64 = q4_all[i].iter().map(|r| r.data_blocked).sum();
        let sum_cpu: Option<u64> = q4_all[i].iter().map(|r| r.cpu_delta_ms).sum();
        let max_rss = q4_all[i].iter().filter_map(|r| r.rss_kib).max();
        println!(
            "SUMMARY [DL_4s_16MiB] {}: med={med:.2} Mbps ({gain:+.1}%) | max_probe={max_probe:.1}ms | data_blk={sum_data_blk} | cli_lost={sum_cli_lost} srv_lost={sum_srv_lost} | cpu={sum_cpu:?}ms | max_rss={max_rss:?}KiB",
            q4_variants[i].0
        );
    }

    // --- Part D: Q5 UDP socket buffer experiment (one direction at a time: 1/2/4 MiB) ---
    // Tests BOTH direct fast loopback burst (where Phase 07 saw RcvbufErrors on default 212 KiB!)
    // AND 210 ms RTT 4-stream download vs Q4_4M.
    println!(
        "\n=== PHASE 08 PART D: Q5 UDP SOCKET BUFFERS (direct burst RcvbufErrors + 210ms RTT) ==="
    );
    let q5_cases = [
        ("Q4_4M_os_default", q_4m, q_4m),
        (
            "Q5_rcv_1MiB",
            QuicTuningConfig {
                udp_recv_buffer_size: Some(MIB as usize),
                ..q_4m
            },
            QuicTuningConfig {
                udp_recv_buffer_size: Some(MIB as usize),
                ..q_4m
            },
        ),
        (
            "Q5_rcv_2MiB",
            QuicTuningConfig {
                udp_recv_buffer_size: Some(2 * MIB as usize),
                ..q_4m
            },
            QuicTuningConfig {
                udp_recv_buffer_size: Some(2 * MIB as usize),
                ..q_4m
            },
        ),
        (
            "Q5_rcv_4MiB",
            QuicTuningConfig {
                udp_recv_buffer_size: Some(4 * MIB as usize),
                ..q_4m
            },
            QuicTuningConfig {
                udp_recv_buffer_size: Some(4 * MIB as usize),
                ..q_4m
            },
        ),
        (
            "Q5_snd_2MiB",
            QuicTuningConfig {
                udp_send_buffer_size: Some(2 * MIB as usize),
                ..q_4m
            },
            QuicTuningConfig {
                udp_send_buffer_size: Some(2 * MIB as usize),
                ..q_4m
            },
        ),
    ];
    for (label, ct, st) in q5_cases {
        let mut rcv_errs: Option<u64> = Some(0);
        let mut snd_errs: Option<u64> = Some(0);
        let mut fast_mbps = Vec::new();
        for _ in 0..5 {
            let r = run_quic_trial(Duration::ZERO, true, 4 * 1024 * 1024, 1, ct, st, false).await;
            rcv_errs = match (rcv_errs, r.rcvbuf_err_delta) {
                (Some(a), Some(b)) => Some(a + b),
                _ => None,
            };
            snd_errs = match (snd_errs, r.sndbuf_err_delta) {
                (Some(a), Some(b)) => Some(a + b),
                _ => None,
            };
            fast_mbps.push(r.mbps);
        }
        let mut rtt_mbps = Vec::new();
        let mut rtt_cli_lost = 0u64;
        let mut rtt_srv_lost = 0u64;
        let mut max_rss: Option<u64> = None;
        for _ in 0..4 {
            let r = run_quic_trial(rtt, true, 4 * 1024 * 1024, 4, ct, st, false).await;
            rtt_mbps.push(r.mbps);
            rtt_cli_lost += r.client_lost_packets;
            rtt_srv_lost += r.server_lost_packets;
            if let Some(rss) = r.rss_kib {
                max_rss = Some(max_rss.map_or(rss, |cur| cur.max(rss)));
            }
        }
        println!(
            "SUMMARY [Q5 {label:16}]: direct_4MiB_med={:.1} Mbps (5-run RcvbufErr={rcv_errs:?}, SndbufErr={snd_errs:?}) | 210ms_4s_med={:.2} Mbps (cli_lost={rtt_cli_lost} srv_lost={rtt_srv_lost}) | max_rss={max_rss:?}KiB",
            median(&fast_mbps),
            median(&rtt_mbps)
        );
    }
}
