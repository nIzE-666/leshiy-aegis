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

fn sample_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

fn sample_cpu_ms() -> u64 {
    std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let after_comm = s.rsplit_once(')')?.1;
            let fields: Vec<&str> = after_comm.split_whitespace().collect();
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some((utime + stime) * 10)
        })
        .unwrap_or(0)
}

fn read_udp_snmp_rcv_snd_errors() -> (u64, u64) {
    let Ok(content) = std::fs::read_to_string("/proc/net/snmp") else {
        return (0, 0);
    };
    let mut lines = content.lines().filter(|l| l.starts_with("Udp:"));
    let (Some(h), Some(v)) = (lines.next(), lines.next()) else {
        return (0, 0);
    };
    let map: HashMap<&str, u64> = h
        .split_whitespace()
        .zip(v.split_whitespace())
        .skip(1)
        .filter_map(|(k, val)| Some((k, val.parse::<u64>().ok()?)))
        .collect();
    (
        *map.get("RcvbufErrors").unwrap_or(&0),
        *map.get("SndbufErrors").unwrap_or(&0),
    )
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
                if mode == b'P' {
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

#[derive(Clone, Debug)]
struct QuicRunResult {
    mbps: f64,
    stream_blocked: u64,
    data_blocked: u64,
    end_cwnd: u64,
    lost_packets: u64,
    proxy_dropped: u64,
    probe_max_ms: f64,
    cpu_delta_ms: u64,
    rss_kib: u64,
    rcvbuf_err_delta: u64,
    sndbuf_err_delta: u64,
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

    let (rcv_err_0, snd_err_0) = read_udp_snmp_rcv_snd_errors();
    let cli_before = tunnel.conn().stats_snapshot();
    let cpu_before = sample_cpu_ms();
    let t0 = Instant::now();

    let probe_task = if with_probe {
        let t_probe = tunnel.clone();
        let target_str = target_addr.to_string();
        Some(tokio::spawn(async move {
            let ps = t_probe.open(&target_str).await.unwrap();
            ps.send(Bytes::from_static(b"P0")).await.unwrap();
            let mut max_ms = 0.0f64;
            for seq in 0u8..4 {
                let p0 = Instant::now();
                if ps.send(Bytes::from(vec![seq; 64])).await.is_err() {
                    break;
                }
                let mut got = 0usize;
                while got < 64 {
                    match ps.recv().await {
                        Ok(c) if !c.is_empty() => got += c.len(),
                        _ => break,
                    }
                }
                if got == 64 {
                    let ms = p0.elapsed().as_secs_f64() * 1000.0;
                    if ms > max_ms {
                        max_ms = ms;
                    }
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            let _ = ps.shutdown_write().await;
            let _ = ps.close().await;
            max_ms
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
    let cpu_after = sample_cpu_ms();
    let cli_after = tunnel.conn().stats_snapshot();
    let (rcv_err_1, snd_err_1) = read_udp_snmp_rcv_snd_errors();
    let probe_max_ms = match probe_task {
        Some(t) => t.await.unwrap_or(0.0),
        None => 0.0,
    };

    let cli_delta = cli_after.delta_since(&cli_before).unwrap();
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

    let (stream_blocked, data_blocked) = if is_download {
        (cli_delta.rx_stream_data_blocked, cli_delta.rx_data_blocked)
    } else {
        (cli_delta.tx_stream_data_blocked, cli_delta.tx_data_blocked)
    };

    QuicRunResult {
        mbps,
        stream_blocked,
        data_blocked,
        end_cwnd: cli_delta.end_cwnd,
        lost_packets: cli_delta.lost_packets,
        proxy_dropped,
        probe_max_ms,
        cpu_delta_ms: cpu_after.saturating_sub(cpu_before),
        rss_kib: sample_rss_kib(),
        rcvbuf_err_delta: rcv_err_1.saturating_sub(rcv_err_0),
        sndbuf_err_delta: snd_err_1.saturating_sub(snd_err_0),
    }
}

/// Fast non-ignored verification that adopted [`QuicTuningConfig::aegis_default`] (2 MiB stream
/// window, 16 MiB bounded connection receive window, 2 MiB best-effort `SO_RCVBUF`) beats
/// [`QuicTuningConfig::baseline_q0`] at 210 ms RTT, reduces `STREAM_DATA_BLOCKED`, and interops
/// cleanly in both mixed Q0/new peer combinations with 0 corrupted bytes.
#[tokio::test]
async fn phase08_aegis_default_beats_q0_and_interops_mixed() {
    let rtt = Duration::from_millis(210);
    let q0 = QuicTuningConfig::baseline_q0();
    let aegis = QuicTuningConfig::aegis_default();

    let r0 = run_quic_trial(rtt, true, 6 * 1024 * 1024, 1, q0, q0, false).await;
    let ra = run_quic_trial(rtt, true, 6 * 1024 * 1024, 1, aegis, aegis, false).await;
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

    println!(
        "[Phase 08 fast check] Q0={:.2} Mbps (blocked={}, lost={}) vs aegis_default={:.2} Mbps (blocked={}, lost={}) | mixed old_srv={:.2} Mbps, old_cli={:.2} Mbps",
        r0.mbps,
        r0.stream_blocked,
        r0.lost_packets,
        ra.mbps,
        ra.stream_blocked,
        ra.lost_packets,
        mixed_old_srv.mbps,
        mixed_old_cli.mbps
    );
    assert!(
        ra.mbps > r0.mbps,
        "expected aegis_default ({:.2} Mbps) > Q0 ({:.2} Mbps)",
        ra.mbps,
        r0.mbps
    );
    assert!(
        ra.stream_blocked < r0.stream_blocked,
        "expected aegis_default stream_blocked ({}) < Q0 ({})",
        ra.stream_blocked,
        r0.stream_blocked
    );
    assert_eq!(ra.lost_packets, 0);
    assert_eq!(mixed_old_srv.lost_packets, 0);
    assert_eq!(mixed_old_cli.lost_packets, 0);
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
        let sum_lost: u64 = dl_all[i].iter().map(|r| r.lost_packets).sum();
        let sum_pdrop: u64 = dl_all[i].iter().map(|r| r.proxy_dropped).sum();
        let sum_cpu: u64 = dl_all[i].iter().map(|r| r.cpu_delta_ms).sum();
        let max_rss = dl_all[i].iter().map(|r| r.rss_kib).max().unwrap_or(0);
        let avg_cwnd = dl_all[i].iter().map(|r| r.end_cwnd).sum::<u64>() / dl_all[i].len() as u64;
        println!(
            "SUMMARY [DL_1s_8MiB] {}: med={med:.2} Mbps ({gain:+.1}%) | avg_blocked={avg_blk:.1} | lost={sum_lost} pdrop={sum_pdrop} | cwnd={avg_cwnd} | cpu={sum_cpu}ms | max_rss={max_rss}KiB",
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
        let sum_lost: u64 = ul_all[i].iter().map(|r| r.lost_packets).sum();
        let sum_cpu: u64 = ul_all[i].iter().map(|r| r.cpu_delta_ms).sum();
        let max_rss = ul_all[i].iter().map(|r| r.rss_kib).max().unwrap_or(0);
        println!(
            "SUMMARY [UL_1s_8MiB] {}: med={med:.2} Mbps ({gain:+.1}%) | avg_blocked={avg_blk:.1} | lost={sum_lost} | cpu={sum_cpu}ms | max_rss={max_rss}KiB",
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
        let max_probe = q4_all[i]
            .iter()
            .map(|r| r.probe_max_ms)
            .fold(0.0f64, f64::max);
        let sum_lost: u64 = q4_all[i].iter().map(|r| r.lost_packets).sum();
        let sum_data_blk: u64 = q4_all[i].iter().map(|r| r.data_blocked).sum();
        let sum_cpu: u64 = q4_all[i].iter().map(|r| r.cpu_delta_ms).sum();
        let max_rss = q4_all[i].iter().map(|r| r.rss_kib).max().unwrap_or(0);
        println!(
            "SUMMARY [DL_4s_16MiB] {}: med={med:.2} Mbps ({gain:+.1}%) | max_probe={max_probe:.1}ms | data_blk={sum_data_blk} | lost={sum_lost} | cpu={sum_cpu}ms | max_rss={max_rss}KiB",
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
        let mut rcv_errs = 0u64;
        let mut snd_errs = 0u64;
        let mut fast_mbps = Vec::new();
        for _ in 0..5 {
            let r = run_quic_trial(Duration::ZERO, true, 4 * 1024 * 1024, 1, ct, st, false).await;
            rcv_errs += r.rcvbuf_err_delta;
            snd_errs += r.sndbuf_err_delta;
            fast_mbps.push(r.mbps);
        }
        let mut rtt_mbps = Vec::new();
        let mut rtt_lost = 0u64;
        let mut max_rss = 0u64;
        for _ in 0..4 {
            let r = run_quic_trial(rtt, true, 4 * 1024 * 1024, 4, ct, st, false).await;
            rtt_mbps.push(r.mbps);
            rtt_lost += r.lost_packets;
            max_rss = max_rss.max(r.rss_kib);
        }
        println!(
            "SUMMARY [Q5 {label:16}]: direct_4MiB_med={:.1} Mbps (5-run RcvbufErr={rcv_errs}, SndbufErr={snd_errs}) | 210ms_4s_med={:.2} Mbps (lost={rtt_lost}) | max_rss={max_rss}KiB",
            median(&fast_mbps),
            median(&rtt_mbps)
        );
    }
}
