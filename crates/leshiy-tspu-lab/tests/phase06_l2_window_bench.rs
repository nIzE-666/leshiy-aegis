#![forbid(unsafe_code)]
//! Phase 06: L2 MUX window size A-B-B-A experiment, slot-cap small-frame tests, 4-way mixed
//! version compatibility, and `small` VPS aggregate memory budget verification
//! (`AEGIS-FIX-PLAN-RU.md` §6.2 steps 4–9).

use bytes::Bytes;
use leshiy_core::ResourceProfile;
use leshiy_core::frame::MAX_FRAME_PAYLOAD;
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{
    LEGACY_INIT_WINDOW, LEGACY_MAX_CREDIT, Mux, MuxFlowControlConfig, MuxOptions, Role,
    SMALL_VPS_MAX_SESSION_BUFFERED, WINDOW_THRESHOLD,
};
use leshiy_core::session::Session;
use leshiy_core::version::{
    CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, CAP_QOS_VIP, Hello,
};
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

fn hello_extended() -> Hello {
    Hello::new(
        PROTOCOL_MAJOR,
        PROTOCOL_MAJOR,
        CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_QOS_VIP | CAP_EXTENDED_WINDOW,
    )
}

fn hello_legacy() -> Hello {
    Hello::new(
        PROTOCOL_MAJOR,
        PROTOCOL_MAJOR,
        CAP_FLOWCONTROL | CAP_QOS_VIP,
    )
}

async fn establish_pair(
    rtt: Duration,
    client_hello: Hello,
    server_hello: Hello,
    client_opts: MuxOptions,
    server_opts: MuxOptions,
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
        Mux::start_with_options(r, w, server_hello, Role::Server, server_opts)
            .await
            .unwrap()
    });

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let sess = Session::connect(tcp, &srv_pub, &cli_kp.private, PROTOCOL_MAJOR)
        .await
        .unwrap();
    let (r, w) = sess.into_halves();
    let client_mux = Mux::start_with_options(r, w, client_hello, Role::Client, client_opts)
        .await
        .unwrap();
    let server_mux = srv_task.await.unwrap();
    (client_mux, server_mux, proxy)
}

fn fc_with_window(init_window: usize) -> MuxFlowControlConfig {
    MuxFlowControlConfig {
        init_window,
        window_threshold: WINDOW_THRESHOLD, // fixed at Phase 05 winner: 64 KiB
        max_window_update: init_window.max(LEGACY_MAX_CREDIT),
        max_outbound_window_update: LEGACY_MAX_CREDIT,
        ..MuxFlowControlConfig::default()
    }
}

#[derive(Clone, Debug)]
struct WindowRunMetrics {
    throughput_mbps: f64,
    duration_ms: f64,
    credit_wait_ratio: f64,
    credit_wait_events: u64,
    wu_queued: u64,
    probe_max_ms: f64,
    cpu_delta_ms: u64,
    rss_kib: u64,
}

async fn run_window_download_trial(
    rtt: Duration,
    total_bytes: usize,
    chunk_schedule: &[usize],
    client_window: usize,
    server_window: usize,
    streams_count: usize,
    with_probe: bool,
) -> WindowRunMetrics {
    let cli_opts = MuxOptions::aegis_default().with_flow_control(fc_with_window(client_window));
    let srv_opts = MuxOptions::aegis_default().with_flow_control(fc_with_window(server_window));
    let (mut client_mux, mut server_mux, proxy) =
        establish_pair(rtt, hello_extended(), hello_extended(), cli_opts, srv_opts).await;
    let srv_diag = server_mux.diagnostics();
    let cli_diag = client_mux.diagnostics();

    let per_stream_bytes = total_bytes / streams_count;
    let schedule = chunk_schedule.to_vec();
    let server_handle = tokio::spawn(async move {
        let mut tasks = Vec::new();
        while let Ok(stream) = server_mux.accept().await {
            let sched = schedule.clone();
            tasks.push(tokio::spawn(async move {
                if stream.target == "probe.test:53" {
                    while let Ok(Some(req)) = stream.recv_chunk().await {
                        if stream.send(req).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.shutdown_write().await;
                    let _ = stream.close().await;
                } else {
                    let seed = stream.id() as u64 + 0xA606_0000;
                    let _ = stream.recv_chunk().await;
                    let pat = DeterministicPattern::new(seed);
                    let mut sent = 0usize;
                    let mut idx = 0usize;
                    while sent < per_stream_bytes {
                        let want = sched[idx % sched.len()].min(per_stream_bytes - sent);
                        idx += 1;
                        stream
                            .send(Bytes::from(pat.generate(sent as u64, want)))
                            .await
                            .unwrap();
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

    let probe_stream = if with_probe {
        Some(client_mux.open("probe.test:53").await.unwrap())
    } else {
        None
    };

    let mut data_streams = Vec::with_capacity(streams_count);
    for i in 0..streams_count {
        data_streams.push(client_mux.open(&format!("dl-{i}.test:443")).await.unwrap());
    }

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
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            let _ = ps.shutdown_write().await;
            let _ = ps.close().await;
            max_ms
        })
    });

    let mut join_streams = Vec::with_capacity(streams_count);
    for ds in data_streams {
        join_streams.push(tokio::spawn(async move {
            let seed = ds.id() as u64 + 0xA606_0000;
            ds.send(Bytes::from_static(b"G")).await.unwrap();
            let mut verifier = DeterministicPattern::new(seed).verifier();
            while let Some(chunk) = ds.recv_chunk().await.unwrap() {
                verifier.feed(&chunk);
            }
            verifier.finish(per_stream_bytes as u64).unwrap();
            let _ = ds.shutdown_write().await;
            let _ = ds.close().await;
            drop(ds);
        }));
    }
    for j in join_streams {
        j.await.unwrap();
    }
    let dur = t0.elapsed();
    let cpu_after = sample_cpu_ms();

    let probe_max_ms = match probe_task {
        Some(t) => t.await.unwrap_or(0.0),
        None => 0.0,
    };

    let srv_snap = srv_diag.snapshot();
    let cli_snap = cli_diag.snapshot();
    drop(client_mux);
    proxy.shutdown().await;
    let _ = server_handle.await;

    let dur_us = dur.as_micros().max(1) as f64;
    let actual_total = per_stream_bytes * streams_count;
    let mbps = (actual_total as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);

    WindowRunMetrics {
        throughput_mbps: mbps,
        duration_ms: dur.as_secs_f64() * 1000.0,
        credit_wait_ratio: (srv_snap.credit_wait_micros as f64) / (dur_us * streams_count as f64),
        credit_wait_events: srv_snap.credit_wait_events,
        wu_queued: cli_snap.window_updates_queued,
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

/// Phase 06 §6.2 step 6: verify 512, 1024, 1400, and 16378 B frames fill a full extended window
/// (1 MiB) with a paused reader without hitting spurious `rx_try_send_failed` slot resets!
#[tokio::test]
async fn phase06_small_frames_do_not_overflow_slots_within_extended_window() {
    let ext_win = 1024 * 1024usize; // 1 MiB
    for frame_size in [512usize, 1024, 1400, MAX_FRAME_PAYLOAD] {
        let opts = MuxOptions::aegis_default().with_flow_control(fc_with_window(ext_win));
        let (mut client_mux, mut server_mux, proxy) = establish_pair(
            Duration::from_millis(2),
            hello_extended(),
            hello_extended(),
            opts,
            opts,
        )
        .await;
        assert_eq!(client_mux.flow_control_config().init_window, ext_win);
        assert!(
            client_mux.flow_control_config().rx_channel_slots >= 2048,
            "1 MiB window must allocate >=2048 rx slots for 512 B frames"
        );

        let srv_diag = server_mux.diagnostics();
        let total = ext_win; // Fill one complete 1 MiB window BEFORE server starts reading!
        let server_task = tokio::spawn(async move {
            let s = server_mux.accept().await.unwrap();
            // Deliberately wait so the entire 1 MiB window sits queued in `s`'s inbound channel.
            tokio::time::sleep(Duration::from_millis(60)).await;
            let mut verifier =
                DeterministicPattern::new(0x0606_5120 + frame_size as u64).verifier();
            while let Some(chunk) = s.recv_chunk().await.unwrap() {
                verifier.feed(&chunk);
            }
            verifier.finish(total as u64).unwrap();
            let _ = s.shutdown_write().await;
            let _ = s.close().await;
            drop(s);
            server_mux
        });

        let c = client_mux.open("small-frames.test:443").await.unwrap();
        let pat = DeterministicPattern::new(0x0606_5120 + frame_size as u64);
        let mut sent = 0usize;
        while sent < total {
            let n = frame_size.min(total - sent);
            c.send(Bytes::from(pat.generate(sent as u64, n)))
                .await
                .unwrap();
            sent += n;
        }
        c.shutdown_write().await.unwrap();
        assert_eq!(c.recv_chunk().await.unwrap(), None);
        let _ = c.close().await;
        drop(c);

        let srv_snap = srv_diag.snapshot();
        assert_eq!(
            srv_snap.rx_try_send_failed, 0,
            "frame_size={frame_size} triggered spurious rx_try_send_failed"
        );
        assert_eq!(
            srv_snap.rx_buffer_overflow_resets, 0,
            "frame_size={frame_size} triggered spurious overflow reset"
        );
        drop(client_mux);
        proxy.shutdown().await;
        let _ = server_task.await;
    }
}

/// Phase 06 §6.2 step 8: 4-way mixed-version matrix (`old/old`, `old/new`, `new/old`, `new/new`)
/// proving zero credit clamping loss, zero hangs, and exact bidirectional integrity.
#[tokio::test]
async fn phase06_four_way_mixed_version_compatibility_and_bidirectional_progress() {
    let legacy_opts = MuxOptions::default().with_flow_control(MuxFlowControlConfig {
        init_window: LEGACY_INIT_WINDOW,
        window_threshold: 128 * 1024,
        max_window_update: LEGACY_MAX_CREDIT,
        max_outbound_window_update: LEGACY_MAX_CREDIT,
        ..MuxFlowControlConfig::default()
    });
    let new_opts = MuxOptions::aegis_default().with_flow_control(fc_with_window(1024 * 1024));

    let cases = [
        (
            "old/old",
            hello_legacy(),
            hello_legacy(),
            legacy_opts,
            legacy_opts,
            LEGACY_INIT_WINDOW,
        ),
        (
            "old/new",
            hello_legacy(),
            hello_extended(),
            legacy_opts,
            new_opts,
            LEGACY_INIT_WINDOW,
        ),
        (
            "new/old",
            hello_extended(),
            hello_legacy(),
            new_opts,
            legacy_opts,
            LEGACY_INIT_WINDOW,
        ),
        (
            "new/new",
            hello_extended(),
            hello_extended(),
            new_opts,
            new_opts,
            1024 * 1024,
        ),
    ];

    for (label, ch, sh, co, so, expected_win) in cases {
        let (mut client_mux, mut server_mux, proxy) =
            establish_pair(Duration::from_millis(20), ch, sh, co, so).await;
        assert_eq!(
            client_mux.flow_control_config().init_window,
            expected_win,
            "{label}: unexpected client effective window"
        );
        assert_eq!(
            server_mux.flow_control_config().init_window,
            expected_win,
            "{label}: unexpected server effective window"
        );

        // Transfer > 2x extended window simultaneously in BOTH directions (proves zero credit
        // clamping loss AND simultaneous bidirectional progress!).
        let total = 2 * 1024 * 1024 + 37;
        let server_task = tokio::spawn(async move {
            let s = server_mux.accept().await.unwrap();
            let s = std::sync::Arc::new(s);
            let s_up = s.clone();
            let s_dn = s.clone();
            let rx_task = tokio::spawn(async move {
                let mut v = DeterministicPattern::new(0x1111_0001).verifier();
                while let Some(chunk) = s_up.recv_chunk().await.unwrap() {
                    v.feed(&chunk);
                    if v.bytes_verified() == total as u64 && !s_up.supports_half_close() {
                        break;
                    }
                }
                v.finish(total as u64).unwrap();
            });
            let tx_task = tokio::spawn(async move {
                let pat = DeterministicPattern::new(0x2222_0002);
                let mut sent = 0usize;
                while sent < total {
                    let n = MAX_FRAME_PAYLOAD.min(total - sent);
                    s_dn.send(Bytes::from(pat.generate(sent as u64, n)))
                        .await
                        .unwrap();
                    sent += n;
                }
                s_dn.shutdown_write().await.unwrap();
            });
            tx_task.await.unwrap();
            rx_task.await.unwrap();
            let _ = s.close().await;
            drop(s);
            server_mux
        });

        let c = std::sync::Arc::new(client_mux.open("bidi.mixed:443").await.unwrap());
        let c_up = c.clone();
        let c_dn = c.clone();
        let tx_task = tokio::spawn(async move {
            let pat = DeterministicPattern::new(0x1111_0001);
            let mut sent = 0usize;
            while sent < total {
                let n = MAX_FRAME_PAYLOAD.min(total - sent);
                c_up.send(Bytes::from(pat.generate(sent as u64, n)))
                    .await
                    .unwrap();
                sent += n;
            }
            c_up.shutdown_write().await.unwrap();
        });
        let rx_task = tokio::spawn(async move {
            let mut v = DeterministicPattern::new(0x2222_0002).verifier();
            while let Some(chunk) = c_dn.recv_chunk().await.unwrap() {
                v.feed(&chunk);
                if v.bytes_verified() == total as u64 && !c_dn.supports_half_close() {
                    break;
                }
            }
            v.finish(total as u64).unwrap();
        });
        tokio::time::timeout(Duration::from_secs(20), async {
            tx_task.await.unwrap();
            rx_task.await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("{label}: bidirectional mixed-version transfer stalled"));

        let _ = c.close().await;
        drop(c);
        server_task.await.unwrap();
        drop(client_mux);
        proxy.shutdown().await;
    }
}

/// Phase 06 §6.2 step 7: verify `SmallVps` aggregate session buffer budget (4 MiB) resets an
/// abusive/unread slow stream without exceeding the cap and frees 100% of accounted bytes on drop.
#[tokio::test]
async fn phase06_small_vps_session_buffer_budget_is_bounded_and_leak_free() {
    let srv_opts = MuxOptions::aegis_for_resource_profile(ResourceProfile::SmallVps)
        .with_flow_control(MuxFlowControlConfig {
            init_window: 1024 * 1024,
            window_threshold: WINDOW_THRESHOLD,
            max_window_update: 1024 * 1024,
            max_outbound_window_update: LEGACY_MAX_CREDIT,
            max_buffered: 2 * 1024 * 1024,
            max_session_buffered: SMALL_VPS_MAX_SESSION_BUFFERED,
            rx_channel_slots: 2048,
        });
    let cli_opts = MuxOptions::aegis_default().with_flow_control(fc_with_window(1024 * 1024));
    let (mut client_mux, mut server_mux, proxy) = establish_pair(
        Duration::from_millis(2),
        hello_extended(),
        hello_extended(),
        cli_opts,
        srv_opts,
    )
    .await;

    let srv_diag = server_mux.diagnostics();
    // Open 5 unread slow streams and push 1 MiB into each (5 MiB > 4 MiB SmallVps session cap!).
    let mut client_streams = Vec::new();
    let mut server_streams = Vec::new();
    for i in 0..5 {
        let cs = client_mux
            .open(&format!("slow-{i}.test:443"))
            .await
            .unwrap();
        let ss = server_mux.accept().await.unwrap();
        client_streams.push(cs);
        server_streams.push(ss);
    }

    let payload = Bytes::from(vec![0xABu8; 1024 * 1024]);
    for cs in &client_streams {
        let _ = cs.send(payload.clone()).await;
    }

    // Wait (bounded) for all 5 MiB of queued Noise frames to flush into the server reader.
    let deadline = Instant::now() + Duration::from_secs(5);
    while srv_diag.snapshot().rx_buffer_overflow_resets == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let buffered_now = server_mux.session_buffered_bytes();
    assert!(
        buffered_now <= SMALL_VPS_MAX_SESSION_BUFFERED,
        "SmallVps session_buffered ({buffered_now}) exceeded 4 MiB cap!"
    );
    let snap = srv_diag.snapshot();
    assert!(
        snap.rx_buffer_overflow_resets >= 1,
        "5th slow stream must be reset once 4 MiB SmallVps session cap is hit (resets={}, buffered={buffered_now})",
        snap.rx_buffer_overflow_resets
    );

    // Dropping all server streams must release 100% of accounted bytes (zero leak!).
    drop(server_streams);
    assert_eq!(
        server_mux.session_buffered_bytes(),
        0,
        "dropping unread streams must release 100% of session_buffered bytes"
    );

    drop(client_streams);
    drop(client_mux);
    proxy.shutdown().await;
    drop(server_mux);
}

/// Controlled release-mode A-B-B-A window size benchmark for Phase 06 (§6.2 step 4, §11.3):
/// Run with:
/// `cargo test --release --locked -p leshiy-tspu-lab --test phase06_l2_window_bench run_phase06_window_abba_experiment -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn run_phase06_window_abba_experiment() {
    let rtt = Duration::from_millis(200);
    let windows = [256 * 1024usize, 512 * 1024, 1024 * 1024, 2 * 1024 * 1024];

    // 1. Directional check (§6.2 step 4): raising client window alone does NOT speed up server->client download.
    println!(
        "\n=== PHASE 06 DIRECTION CHECK (server=256KiB vs client=1MiB on download, 4 MiB, 200ms RTT) ==="
    );
    let dl_256_256 = run_window_download_trial(
        rtt,
        4 * 1024 * 1024,
        &[MAX_FRAME_PAYLOAD],
        256 * 1024,
        256 * 1024,
        1,
        false,
    )
    .await;
    let dl_cli1m_srv256 = run_window_download_trial(
        rtt,
        4 * 1024 * 1024,
        &[MAX_FRAME_PAYLOAD],
        1024 * 1024,
        256 * 1024,
        1,
        false,
    )
    .await;
    let dl_cli256_srv1m = run_window_download_trial(
        rtt,
        4 * 1024 * 1024,
        &[MAX_FRAME_PAYLOAD],
        256 * 1024,
        1024 * 1024,
        1,
        false,
    )
    .await;
    println!(
        "  cli=256K / srv=256K: {:.3} Mbps | cli=1M / srv=256K: {:.3} Mbps | cli=256K / srv=1M: {:.3} Mbps",
        dl_256_256.throughput_mbps,
        dl_cli1m_srv256.throughput_mbps,
        dl_cli256_srv1m.throughput_mbps
    );

    // 2. Main A-B-B-A across 2 blocks x 5 reps for 1-stream (4 MiB) & 2-stream + VIP probe (8 MiB).
    for (mode_name, payload, schedule, streams_count, with_probe) in [
        (
            "1stream_uniform_4MiB",
            4 * 1024 * 1024usize,
            vec![MAX_FRAME_PAYLOAD],
            1usize,
            false,
        ),
        (
            "2stream_variable_8MiB_probe",
            8 * 1024 * 1024usize,
            vec![1400usize, 4096, MAX_FRAME_PAYLOAD],
            2usize,
            true,
        ),
    ] {
        println!("\n=== PHASE 06 EXPERIMENT: {mode_name} (threshold=64KiB, RTT=200ms) ===");
        let mut all_mbps: [Vec<f64>; 4] = Default::default();
        let mut all_wait: [Vec<f64>; 4] = Default::default();
        let mut all_wu: [Vec<u64>; 4] = Default::default();
        let mut all_probe: [Vec<f64>; 4] = Default::default();
        let mut all_cpu: [Vec<u64>; 4] = Default::default();
        let mut all_rss: [Vec<u64>; 4] = Default::default();

        for block in 1..=2 {
            let mut blk_mbps: [Vec<f64>; 4] = Default::default();
            for rep in 0..5 {
                let order = if rep % 2 == 0 {
                    [0, 1, 2, 3]
                } else {
                    [3, 2, 1, 0]
                };
                for idx in order {
                    let w = windows[idx];
                    let m = run_window_download_trial(
                        rtt,
                        payload,
                        &schedule,
                        w,
                        w,
                        streams_count,
                        with_probe,
                    )
                    .await;
                    blk_mbps[idx].push(m.throughput_mbps);
                    all_mbps[idx].push(m.throughput_mbps);
                    all_wait[idx].push(m.credit_wait_ratio);
                    all_wu[idx].push(m.wu_queued);
                    all_probe[idx].push(m.probe_max_ms);
                    all_cpu[idx].push(m.cpu_delta_ms);
                    all_rss[idx].push(m.rss_kib);
                    if block == 1 && rep == 0 {
                        println!(
                            "  sample(win={}KiB): {:.3} Mbps | dur={:.0}ms | credit_wait={:.1}% (ev={}) | wu={} | probe_max={:.1}ms",
                            w / 1024,
                            m.throughput_mbps,
                            m.duration_ms,
                            m.credit_wait_ratio * 100.0,
                            m.credit_wait_events,
                            m.wu_queued,
                            m.probe_max_ms
                        );
                    }
                }
            }
            for idx in 0..4 {
                let w = windows[idx] / 1024;
                let vals = &blk_mbps[idx];
                println!(
                    "  Block {block} win={w:4}KiB: median={:.3} Mbps | min={:.3} | max={:.3} | runs={:?}",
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
        for idx in 0..4 {
            let w = windows[idx] / 1024;
            let med = median(&all_mbps[idx]);
            let gain = ((med / base_med) - 1.0) * 100.0;
            let med_wait = median(&all_wait[idx]) * 100.0;
            let avg_wu = all_wu[idx].iter().sum::<u64>() as f64 / all_wu[idx].len() as f64;
            let max_probe = all_probe[idx].iter().copied().fold(0.0f64, f64::max);
            let sum_cpu: u64 = all_cpu[idx].iter().sum();
            let max_rss = all_rss[idx].iter().copied().max().unwrap_or(0);
            println!(
                "SUMMARY [{mode_name}] win={w:4}KiB: median={med:.3} Mbps ({gain:+.1}% vs 256KiB) | credit_wait_med={med_wait:.1}% | avg_WU={avg_wu:.1} | max_probe={max_probe:.1}ms | cpu_sum={sum_cpu}ms | max_rss={max_rss}KiB"
            );
        }
    }
}
