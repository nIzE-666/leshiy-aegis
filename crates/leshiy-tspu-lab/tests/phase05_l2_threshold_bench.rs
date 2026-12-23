#![forbid(unsafe_code)]
//! Phase 05: L2 MUX flow-control threshold experiment & invariants (`AEGIS-FIX-PLAN-RU.md` §6.2 steps 1–3).
//!
//! Fixes `init_window = 256 KiB` and `MAX_FRAME_PAYLOAD = 16_378` B, and varies ONLY
//! `window_threshold` (`128 KiB -> 64 KiB -> 32 KiB`) across a real pipelined 200 ms RTT TCP link
//! (`PipelinedTcpProxy`) using `leshiy_core::Session` + `Mux` + `MuxDiagnostics`.

use bytes::Bytes;
use leshiy_core::frame::MAX_FRAME_PAYLOAD;
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{
    LEGACY_INIT_WINDOW, LEGACY_MAX_CREDIT, Mux, MuxFlowControlConfig, MuxOptions, Role,
};
use leshiy_core::session::Session;
use leshiy_core::version::{CAP_FLOWCONTROL, CAP_HALF_CLOSE, CAP_QOS_VIP, Hello};
use leshiy_tspu_lab::diag_harness::{DeterministicPattern, LinkEmulationConfig, PipelinedTcpProxy};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};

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

/// Read total process CPU time (user + system ticks in milliseconds, assuming 100 Hz USER_HZ on Linux).
fn sample_cpu_ms() -> u64 {
    std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let after_comm = s.rsplit_once(')')?.1;
            let fields: Vec<&str> = after_comm.split_whitespace().collect();
            // After ')', field 0 is state (3rd overall), so utime is index 11, stime is index 12.
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some((utime + stime) * 10)
        })
        .unwrap_or(0)
}

fn hello_fc() -> Hello {
    Hello::new(
        PROTOCOL_MAJOR,
        PROTOCOL_MAJOR,
        CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_QOS_VIP,
    )
}

async fn establish_mux_pair_over_rtt(
    rtt: Duration,
    client_fc: MuxFlowControlConfig,
    server_fc: MuxFlowControlConfig,
) -> (Mux, Mux, PipelinedTcpProxy) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let proxy = PipelinedTcpProxy::start(srv_addr, LinkEmulationConfig::with_rtt(rtt))
        .await
        .unwrap();
    let proxy_addr = proxy.local_addr();

    let srv_kp = generate_keypair().unwrap();
    let cli_kp = generate_keypair().unwrap();
    let srv_pub = srv_kp.public.clone();

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = tcp.set_nodelay(true);
        let sess = Session::accept(tcp, &srv_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let opts = MuxOptions::aegis_default().with_flow_control(server_fc);
        Mux::start_with_options(r, w, hello_fc(), Role::Server, opts)
            .await
            .unwrap()
    });

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let sess = Session::connect(tcp, &srv_pub, &cli_kp.private, PROTOCOL_MAJOR)
        .await
        .unwrap();
    let (r, w) = sess.into_halves();
    let opts = MuxOptions::aegis_default().with_flow_control(client_fc);
    let client_mux = Mux::start_with_options(r, w, hello_fc(), Role::Client, opts)
        .await
        .unwrap();
    let server_mux = srv_task.await.unwrap();
    (client_mux, server_mux, proxy)
}

#[derive(Clone, Debug)]
struct RunMetrics {
    throughput_mbps: f64,
    duration_ms: f64,
    sender_credit_wait_events: u64,
    sender_credit_wait_ratio: f64,
    sender_writer_queue_wait_us: u64,
    sender_writer_write_us: u64,
    receiver_wu_queued: u64,
    sender_wu_received: u64,
    sender_data_buckets: [u64; 6],
    receiver_wu_buckets: [u64; 5],
    probe_max_ms: f64,
    cpu_delta_ms: u64,
    rss_kib: u64,
}

async fn run_download_trial(
    rtt: Duration,
    total_bytes: usize,
    chunk_schedule: &[usize],
    window_threshold: usize,
    with_concurrent_probe: bool,
) -> RunMetrics {
    let fc = MuxFlowControlConfig {
        init_window: LEGACY_INIT_WINDOW,
        window_threshold,
        max_window_update: LEGACY_MAX_CREDIT,
        max_outbound_window_update: LEGACY_MAX_CREDIT,
        ..MuxFlowControlConfig::default()
    };
    let (mut client_mux, mut server_mux, proxy) = establish_mux_pair_over_rtt(rtt, fc, fc).await;
    let srv_diag = server_mux.diagnostics();
    let cli_diag = client_mux.diagnostics();

    let schedule = chunk_schedule.to_vec();
    let server_handle = tokio::spawn(async move {
        let mut tasks = Vec::new();
        while let Ok(stream) = server_mux.accept().await {
            let sched = schedule.clone();
            tasks.push(tokio::spawn(async move {
                if stream.target == "probe.test:53" {
                    // Echo VIP short probes immediately.
                    while let Ok(Some(req)) = stream.recv_chunk().await {
                        if stream.send(req).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.shutdown_write().await;
                    let _ = stream.close().await;
                } else {
                    // Wait for 1-byte trigger from client then stream deterministic payload.
                    let _ = stream.recv_chunk().await;
                    let pat = DeterministicPattern::new(0xA505_0001);
                    let mut sent = 0usize;
                    let mut idx = 0usize;
                    while sent < total_bytes {
                        let want = sched[idx % sched.len()].min(total_bytes - sent);
                        idx += 1;
                        let chunk = Bytes::from(pat.generate(sent as u64, want));
                        stream.send(chunk).await.unwrap();
                        sent += want;
                    }
                    stream.shutdown_write().await.unwrap();
                    stream.close().await.unwrap();
                }
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        server_mux
    });

    // Optional concurrent VIP probe stream (DNS :53 port uses VIP queue).
    let probe_stream = if with_concurrent_probe {
        Some(client_mux.open("probe.test:53").await.unwrap())
    } else {
        None
    };

    let data_stream = client_mux.open("download.test:443").await.unwrap();

    let cpu_before = sample_cpu_ms();
    let t0 = Instant::now();

    let probe_task = probe_stream.map(|ps| {
        tokio::spawn(async move {
            let mut max_ms = 0.0f64;
            for seq in 0u8..4 {
                let p0 = Instant::now();
                if ps.send(Bytes::from(vec![seq; 64])).await.is_err() {
                    break;
                }
                match ps.recv_chunk().await {
                    Ok(Some(reply)) => {
                        assert_eq!(reply.len(), 64);
                        let ms = p0.elapsed().as_secs_f64() * 1000.0;
                        if ms > max_ms {
                            max_ms = ms;
                        }
                    }
                    _ => break,
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            let _ = ps.shutdown_write().await;
            let _ = ps.close().await;
            max_ms
        })
    });

    // Trigger download.
    data_stream.send(Bytes::from_static(b"G")).await.unwrap();
    let mut verifier = DeterministicPattern::new(0xA505_0001).verifier();
    while let Some(chunk) = data_stream.recv_chunk().await.unwrap() {
        verifier.feed(&chunk);
    }
    verifier.finish(total_bytes as u64).unwrap();
    let dur = t0.elapsed();
    let cpu_after = sample_cpu_ms();

    let probe_max_ms = match probe_task {
        Some(t) => t.await.unwrap_or(0.0),
        None => 0.0,
    };

    let _ = data_stream.shutdown_write().await;
    let _ = data_stream.close().await;
    drop(data_stream);

    let srv_snap = srv_diag.snapshot();
    let cli_snap = cli_diag.snapshot();
    drop(client_mux);
    proxy.shutdown().await;
    let _ = server_handle.await;

    let dur_us = dur.as_micros().max(1) as f64;
    let mbps = (total_bytes as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);

    RunMetrics {
        throughput_mbps: mbps,
        duration_ms: dur.as_secs_f64() * 1000.0,
        sender_credit_wait_events: srv_snap.credit_wait_events,
        sender_credit_wait_ratio: (srv_snap.credit_wait_micros as f64) / dur_us,
        sender_writer_queue_wait_us: srv_snap.writer_queue_wait_micros,
        sender_writer_write_us: srv_snap.writer_write_micros,
        receiver_wu_queued: cli_snap.window_updates_queued,
        sender_wu_received: srv_snap.window_updates_received,
        sender_data_buckets: srv_snap.data_size_buckets,
        receiver_wu_buckets: cli_snap.wu_size_buckets,
        probe_max_ms,
        cpu_delta_ms: cpu_after.saturating_sub(cpu_before),
        rss_kib: sample_rss_kib(),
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

/// Mandatory Phase 05 §6.2 step 2 invariant check:
/// - Sender deducts exact transmitted bytes.
/// - Receiver returns exact drained bytes (including overshoot past threshold) once.
/// - Zero credit drift over multi-window transfers.
#[tokio::test]
async fn phase05_credit_invariants_exact_deduction_and_return() {
    for threshold in [128 * 1024, 64 * 1024, 32 * 1024] {
        let fc = MuxFlowControlConfig {
            init_window: LEGACY_INIT_WINDOW,
            window_threshold: threshold,
            max_window_update: LEGACY_MAX_CREDIT,
            max_outbound_window_update: LEGACY_MAX_CREDIT,
            ..MuxFlowControlConfig::default()
        };
        let (mut client_mux, mut server_mux, proxy) =
            establish_mux_pair_over_rtt(Duration::from_millis(10), fc, fc).await;
        let cli_diag = client_mux.diagnostics();
        let srv_diag = server_mux.diagnostics();

        // Transfer a non-multiple size (1 MiB + 137 B) using variable chunk sizes (1400, 4096, 16378).
        const TOTAL: usize = 1024 * 1024 + 137;
        let srv_task = tokio::spawn(async move {
            let s = server_mux.accept().await.unwrap();
            let mut verifier = DeterministicPattern::new(0x5505_9999).verifier();
            while let Some(chunk) = s.recv_chunk().await.unwrap() {
                verifier.feed(&chunk);
            }
            verifier.finish(TOTAL as u64).unwrap();
            s.shutdown_write().await.unwrap();
            s.close().await.unwrap();
            server_mux
        });

        let c = client_mux.open("upload.invariant:443").await.unwrap();
        let pat = DeterministicPattern::new(0x5505_9999);
        let sched = [1400usize, 4096, MAX_FRAME_PAYLOAD, 513];
        let mut sent = 0usize;
        let mut i = 0usize;
        while sent < TOTAL {
            let n = sched[i % sched.len()].min(TOTAL - sent);
            i += 1;
            c.send(Bytes::from(pat.generate(sent as u64, n)))
                .await
                .unwrap();
            sent += n;
        }
        c.shutdown_write().await.unwrap();
        assert_eq!(c.recv_chunk().await.unwrap(), None);

        // Give any final in-flight WindowUpdate one RTT to settle, then verify credit conservation:
        // Total received credit <= total sent bytes, and available_credit + in_flight == INIT_WINDOW.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let cli_snap = cli_diag.snapshot();
        let srv_snap = srv_diag.snapshot();
        assert_eq!(cli_snap.data_bytes_written, TOTAL as u64);
        assert_eq!(srv_snap.app_bytes_read, TOTAL as u64);
        assert_eq!(srv_snap.late_data_after_close_dropped, 0);
        assert_eq!(srv_snap.rx_buffer_overflow_resets, 0);
        assert_eq!(srv_snap.rx_try_send_failed, 0);
        // Every byte returned by receiver must never exceed total consumed bytes (no double return).
        assert!(
            srv_snap.window_update_bytes_sent <= TOTAL as u64,
            "threshold={threshold}: returned {} > total {}",
            srv_snap.window_update_bytes_sent,
            TOTAL
        );
        // Remainder not yet returned must be strictly less than threshold.
        let unreturned = (TOTAL as u64) - srv_snap.window_update_bytes_sent;
        assert!(
            unreturned < threshold as u64,
            "threshold={threshold}: unreturned {unreturned} >= threshold"
        );
        // Sender available credit == init_window - unreturned (exact conservation, zero leak!).
        let avail = c.available_credit().unwrap() as u64;
        assert_eq!(
            avail + unreturned,
            LEGACY_INIT_WINDOW as u64,
            "threshold={threshold}: credit conservation broken (avail={avail}, unreturned={unreturned})"
        );

        let _ = c.close().await;
        drop(c);
        drop(client_mux);
        proxy.shutdown().await;
        let _ = srv_task.await;
    }
}

/// Fast deterministic verification that lowering `window_threshold` from 128 KiB to 64 KiB
/// reproducibly raises single-stream L2 throughput at 200 ms RTT while keeping 256 KiB window.
#[tokio::test]
async fn phase05_64k_threshold_outperforms_128k_at_200ms_rtt() {
    let rtt = Duration::from_millis(200);
    let payload = 1024 * 1024; // 1 MiB
    let m128 = run_download_trial(rtt, payload, &[MAX_FRAME_PAYLOAD], 128 * 1024, false).await;
    let m64 = run_download_trial(rtt, payload, &[MAX_FRAME_PAYLOAD], 64 * 1024, false).await;

    assert!(
        m64.throughput_mbps > m128.throughput_mbps * 1.15,
        "expected 64 KiB threshold ({:.2} Mbps) to beat 128 KiB ({:.2} Mbps) by >=15% at 200ms RTT",
        m64.throughput_mbps,
        m128.throughput_mbps
    );
}

/// Controlled release-mode A-B-B-A benchmark for Phase 05 (§6.2 steps 1–3, §11.3):
/// Run with:
/// `cargo test --release --locked -p leshiy-tspu-lab --test phase05_l2_threshold_bench run_phase05_abba_experiment -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn run_phase05_abba_experiment() {
    let rtt = Duration::from_millis(200);
    let payload = 2 * 1024 * 1024; // 2 MiB per run -> ~1.6-3.0s per run at 200ms RTT
    let thresholds = [128 * 1024usize, 64 * 1024, 32 * 1024];

    for (mode_name, schedule, with_probe) in [
        ("uniform_16378B", vec![MAX_FRAME_PAYLOAD], false),
        (
            "variable_1400_4096_16378B",
            vec![1400usize, 4096, MAX_FRAME_PAYLOAD, 1400, 4096],
            true,
        ),
    ] {
        println!(
            "\n=== PHASE 05 EXPERIMENT: {mode_name} (window=256KiB, RTT=200ms, payload=2MiB) ==="
        );
        let mut all_mbps: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut all_wait: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut all_wu: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut all_probe: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut all_cpu: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut all_rss: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];

        // Two time blocks, 5 runs per threshold per block, interleaved A-B-C-C-B-A order.
        for block in 1..=2 {
            let mut blk_mbps: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
            for rep in 0..5 {
                let order = if rep % 2 == 0 { [0, 1, 2] } else { [2, 1, 0] };
                for idx in order {
                    let th = thresholds[idx];
                    let m = run_download_trial(rtt, payload, &schedule, th, with_probe).await;
                    blk_mbps[idx].push(m.throughput_mbps);
                    all_mbps[idx].push(m.throughput_mbps);
                    all_wait[idx].push(m.sender_credit_wait_ratio);
                    all_wu[idx].push(m.receiver_wu_queued);
                    all_probe[idx].push(m.probe_max_ms);
                    all_cpu[idx].push(m.cpu_delta_ms);
                    all_rss[idx].push(m.rss_kib);
                    if block == 1 && rep == 0 {
                        println!(
                            "  sample(th={}KiB): {:.3} Mbps | dur={:.0}ms | credit_wait={:.1}% (ev={}) | wr_q_us={} | wr_us={} | wu_tx/rx={}/{} | data_buckets={:?} | wu_buckets={:?}",
                            th / 1024,
                            m.throughput_mbps,
                            m.duration_ms,
                            m.sender_credit_wait_ratio * 100.0,
                            m.sender_credit_wait_events,
                            m.sender_writer_queue_wait_us,
                            m.sender_writer_write_us,
                            m.receiver_wu_queued,
                            m.sender_wu_received,
                            m.sender_data_buckets,
                            m.receiver_wu_buckets,
                        );
                    }
                }
            }
            for idx in 0..3 {
                let th = thresholds[idx] / 1024;
                let vals = &blk_mbps[idx];
                println!(
                    "  Block {block} th={th:3}KiB: median={:.3} Mbps | min={:.3} | max={:.3} | runs={:?}",
                    median(vals),
                    vals.iter().copied().fold(f64::INFINITY, f64::min),
                    vals.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                    vals.iter()
                        .map(|v| (v * 100.0).round() / 100.0)
                        .collect::<Vec<_>>()
                );
            }
        }
        let base_med = median(&all_mbps[0]);
        for idx in 0..3 {
            let th = thresholds[idx] / 1024;
            let med = median(&all_mbps[idx]);
            let gain = ((med / base_med) - 1.0) * 100.0;
            let med_wait = median(&all_wait[idx]) * 100.0;
            let avg_wu = all_wu[idx].iter().sum::<u64>() as f64 / all_wu[idx].len() as f64;
            let max_probe = all_probe[idx].iter().copied().fold(0.0f64, f64::max);
            let sum_cpu: u64 = all_cpu[idx].iter().sum();
            let max_rss = all_rss[idx].iter().copied().max().unwrap_or(0);
            println!(
                "SUMMARY [{mode_name}] th={th:3}KiB: median={med:.3} Mbps ({gain:+.1}% vs 128KiB) | credit_wait_med={med_wait:.1}% | avg_WU={avg_wu:.1} | max_probe={max_probe:.1}ms | cpu_sum={sum_cpu}ms | max_rss={max_rss}KiB"
            );
        }
    }
}
