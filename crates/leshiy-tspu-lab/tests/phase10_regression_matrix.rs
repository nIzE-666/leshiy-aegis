#![forbid(unsafe_code)]
//! Phase 10: Comprehensive local regression matrix, 4-way mixed-version compatibility,
//! synthetic UDP loss, long transfers, and release 20x repeat / bounded stability loop
//! (`AEGIS-FIX-PLAN-RU.md` §11.1, §11.3, §12).
//!
//! Fast default tests run under `cargo test --all --locked` in <15-20s.
//! Run the release-targeted 20x L2 @200ms repeat + 16/32/64 MiB + bounded stability loop with:
//! `cargo test --release --locked -p leshiy-tspu-lab --test phase10_regression_matrix phase10_release_20x_l2_200ms_and_64mib_and_stability_soak -- --ignored --nocapture`

use bytes::Bytes;
use leshiy_client::adapter::quic::QuicTunnel;
use leshiy_client::adapter::reality::RealityTunnel;
use leshiy_client::pump::pump;
use leshiy_client::stats::ByteCounters;
use leshiy_client::transport::Tunnel;
use leshiy_core::ResourceProfile;
use leshiy_core::frame::MAX_FRAME_PAYLOAD;
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{
    EXTENDED_INIT_WINDOW, LEGACY_INIT_WINDOW, LEGACY_MAX_CREDIT, Mux, MuxFlowControlConfig,
    MuxOptions, Role, Stream, WINDOW_THRESHOLD,
};
use leshiy_core::session::Session;
use leshiy_core::version::{
    CAP_DATAGRAM, CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, CAP_KEEPALIVE, CAP_QOS_VIP,
    Hello,
};
use leshiy_quic::client::connect_quic_with_tuning;
use leshiy_quic::endpoint::{
    CertVerification, QuicTransportProfile, QuicTuningConfig, cert_sha256,
    server_endpoint_with_tuning,
};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint_with_telemetry;
use leshiy_quic::stats::QuicServerTelemetry;
use leshiy_reality::DirectEgress;
use leshiy_reality::client::{ClientDialOptions, connect_reality_with_options};
use leshiy_reality::config::{ClientAuthConfig, ServerAuthConfig};
use leshiy_reality::egress::Egress;
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::metrics::MetricsSink;
use leshiy_reality::server::{RealityServerOptions, run_reality_server_with_options};
use leshiy_reality::session_registry::SessionRegistry;
use leshiy_reality::user::{InMemoryUserStore, User, UserStore};
use leshiy_tls::desync::DesyncMode;
use leshiy_tls::fingerprint::Profile;
use leshiy_tspu_lab::diag_harness::{
    ControlledHttpServer, ControlledServerConfig, DeterministicPattern, LinkEmulationConfig,
    PipelinedTcpProxy, PipelinedUdpProxy,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const STREAM_CHUNK: usize = 64 * KIB;

/// Exact credit-batched steady-state L2 MUX analytical ceiling (Mbps) for fixed `window_bytes`,
/// `frame_payload`, `threshold_bytes`, and `rtt_ms`.
///
/// The receiver emits a `WINDOW_UPDATE` once unacknowledged consumed bytes reach
/// `threshold_bytes`, which requires `k = ceil(threshold_bytes / frame_payload)` full frames
/// (`batch = k * frame_payload`). Within one `window_bytes` flight, `floor(window_bytes / batch)`
/// complete updates are triggered per RTT.
fn analytical_l2_mux_mbps(
    window_bytes: u64,
    frame_payload: u64,
    threshold_bytes: u64,
    rtt_ms: f64,
) -> f64 {
    let frames_per_update = threshold_bytes.div_ceil(frame_payload);
    let batch_bytes = frames_per_update * frame_payload;
    let batches_per_rtt = window_bytes / batch_bytes;
    let bytes_per_rtt = batches_per_rtt * batch_bytes;
    (bytes_per_rtt as f64 * 8.0) / ((rtt_ms / 1000.0) * 1_000_000.0)
}

/// Exact single-stream BDP analytical ceiling (Mbps) for `window_bytes` at `rtt_ms`.
fn analytical_bdp_mbps(window_bytes: u64, rtt_ms: f64) -> f64 {
    (window_bytes as f64 * 8.0) / ((rtt_ms / 1000.0) * 1_000_000.0)
}

#[test]
fn phase10_synthetic_benchmark_json_analytical_models_match_rtt_formula() {
    let json_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/benchmarks/aegis-lab-results-synthetic.json");
    let raw = std::fs::read_to_string(&json_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", json_path.display()));
    let root: serde_json::Value =
        serde_json::from_str(&raw).expect("synthetic benchmark JSON must be valid JSON");

    let l2 = &root["analytical_models"]["l2_mux_256kib_at_200ms_rtt"];
    let window_bytes = l2["window_bytes"]
        .as_u64()
        .expect("l2_mux_256kib_at_200ms_rtt.window_bytes");
    let l2_rtt_ms = l2["rtt_ms"]
        .as_f64()
        .expect("l2_mux_256kib_at_200ms_rtt.rtt_ms");
    assert_eq!(window_bytes, 262_144);
    assert!((l2_rtt_ms - 200.0).abs() < f64::EPSILON);

    let l2_checks = [
        (
            "frame_payload_16378b.threshold_128kib_mbps",
            l2["frame_payload_16378b"]["threshold_128kib_mbps"].as_f64(),
            analytical_l2_mux_mbps(window_bytes, 16_378, 131_072, l2_rtt_ms),
        ),
        (
            "frame_payload_16378b.threshold_64kib_mbps",
            l2["frame_payload_16378b"]["threshold_64kib_mbps"].as_f64(),
            analytical_l2_mux_mbps(window_bytes, 16_378, 65_536, l2_rtt_ms),
        ),
        (
            "frame_payload_1400b.threshold_128kib_mbps",
            l2["frame_payload_1400b"]["threshold_128kib_mbps"].as_f64(),
            analytical_l2_mux_mbps(window_bytes, 1_400, 131_072, l2_rtt_ms),
        ),
        (
            "frame_payload_1400b.threshold_64kib_mbps",
            l2["frame_payload_1400b"]["threshold_64kib_mbps"].as_f64(),
            analytical_l2_mux_mbps(window_bytes, 1_400, 65_536, l2_rtt_ms),
        ),
    ];

    for (name, recorded_opt, expected) in l2_checks {
        let recorded = recorded_opt.unwrap_or_else(|| panic!("missing {name}"));
        let diff = (recorded - expected).abs();
        assert!(
            diff <= 0.005,
            "{name}: recorded {recorded:.3} Mbps differs from exact {l2_rtt_ms} ms formula {expected:.3} Mbps by {diff:.4} Mbps (> 0.005)"
        );
    }

    let l1 = &root["analytical_models"]["l1_quic_single_stream_at_210ms_rtt"];
    let l1_rtt_ms = l1["rtt_ms"]
        .as_f64()
        .expect("l1_quic_single_stream_at_210ms_rtt.rtt_ms");
    let l1_checks = [
        (
            "stream_window_1_25mb_mbps",
            l1["stream_window_1_25mb_mbps"].as_f64(),
            analytical_bdp_mbps(1_250_000, l1_rtt_ms),
        ),
        (
            "stream_window_2mib_mbps",
            l1["stream_window_2mib_mbps"].as_f64(),
            analytical_bdp_mbps(2 * 1024 * 1024, l1_rtt_ms),
        ),
    ];

    for (name, recorded_opt, expected) in l1_checks {
        let recorded = recorded_opt.unwrap_or_else(|| panic!("missing {name}"));
        let diff = (recorded - expected).abs();
        assert!(
            diff <= 0.005,
            "{name}: recorded {recorded:.3} Mbps differs from exact {l1_rtt_ms} ms formula {expected:.3} Mbps by {diff:.4} Mbps (> 0.005)"
        );
    }
}

fn hello_extended() -> Hello {
    Hello::new(
        PROTOCOL_MAJOR,
        PROTOCOL_MAJOR,
        CAP_DATAGRAM
            | CAP_KEEPALIVE
            | CAP_FLOWCONTROL
            | CAP_QOS_VIP
            | CAP_HALF_CLOSE
            | CAP_EXTENDED_WINDOW,
    )
}

fn hello_legacy() -> Hello {
    Hello::new(
        PROTOCOL_MAJOR,
        PROTOCOL_MAJOR,
        CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL | CAP_QOS_VIP,
    )
}

fn legacy_mux_options() -> MuxOptions {
    MuxOptions::default().with_flow_control(MuxFlowControlConfig {
        init_window: LEGACY_INIT_WINDOW,
        window_threshold: 128 * KIB,
        max_window_update: LEGACY_MAX_CREDIT,
        max_outbound_window_update: LEGACY_MAX_CREDIT,
        ..MuxFlowControlConfig::default()
    })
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

fn sample_fd_count() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd").ok().map(|rd| rd.count())
}

fn median(vals: &[f64]) -> f64 {
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    if n == 0 {
        0.0
    } else if n.is_multiple_of(2) {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    } else {
        sorted[n / 2]
    }
}

async fn establish_mux_pair(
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

async fn send_pattern_chunks(
    stream: &Stream,
    seed: u64,
    total: usize,
    chunk_size: usize,
) -> leshiy_core::Result<()> {
    let pat = DeterministicPattern::new(seed);
    let mut sent = 0usize;
    while sent < total {
        let n = chunk_size.min(total - sent);
        stream
            .send(Bytes::from(pat.generate(sent as u64, n)))
            .await?;
        sent += n;
    }
    Ok(())
}

async fn recv_and_verify_stream(
    stream: &Stream,
    seed: u64,
    expected: usize,
    stop_at_exact_if_legacy: bool,
) -> Result<(), String> {
    let mut verifier = DeterministicPattern::new(seed).verifier();
    while let Some(chunk) = stream
        .recv_chunk()
        .await
        .map_err(|e| format!("stream recv error: {e}"))?
    {
        verifier.feed(&chunk);
        if stop_at_exact_if_legacy
            && !stream.supports_half_close()
            && verifier.bytes_verified() == expected as u64
        {
            break;
        }
    }
    verifier.finish(expected as u64)
}

/// Server accept loop handling synthetic pattern targets:
/// - `probe.test:53`: VIP echo loop
/// - `dl:<bytes>:<seed>`: immediately writes `<bytes>` and closes cleanly
/// - `ul:<bytes>:<seed>`: verifies `<bytes>` until EOF, replies `OK`, closes cleanly
/// - `bidi:<bytes>:<seed_ul>:<seed_dl>`: simultaneous UL verification + DL emission
fn spawn_mux_pattern_server(mut server_mux: Mux) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tasks = Vec::new();
        while let Ok(stream) = server_mux.accept().await {
            tasks.push(tokio::spawn(async move {
                let target = stream.target.clone();
                if target == "probe.test:53" {
                    while let Ok(Some(req)) = stream.recv_chunk().await {
                        if stream.send(req).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.shutdown_write().await;
                    let _ = stream.close().await;
                    return;
                }
                let parts: Vec<&str> = target.split(':').collect();
                match parts.as_slice() {
                    ["dl", len_s, seed_s] => {
                        let len: usize = len_s.parse().unwrap();
                        let seed: u64 = seed_s.parse().unwrap();
                        send_pattern_chunks(&stream, seed, len, STREAM_CHUNK)
                            .await
                            .unwrap();
                        stream.shutdown_write().await.unwrap();
                        stream.close().await.unwrap();
                    }
                    ["ul", len_s, seed_s] => {
                        let len: usize = len_s.parse().unwrap();
                        let seed: u64 = seed_s.parse().unwrap();
                        recv_and_verify_stream(&stream, seed, len, false)
                            .await
                            .unwrap();
                        stream.send(Bytes::from_static(b"OK")).await.unwrap();
                        stream.shutdown_write().await.unwrap();
                        stream.close().await.unwrap();
                    }
                    ["bidi", len_s, seed_ul_s, seed_dl_s] => {
                        let len: usize = len_s.parse().unwrap();
                        let seed_ul: u64 = seed_ul_s.parse().unwrap();
                        let seed_dl: u64 = seed_dl_s.parse().unwrap();
                        let s = Arc::new(stream);
                        let s_rx = s.clone();
                        let s_tx = s.clone();
                        let rx_task = tokio::spawn(async move {
                            recv_and_verify_stream(&s_rx, seed_ul, len, true)
                                .await
                                .unwrap();
                        });
                        let tx_task = tokio::spawn(async move {
                            send_pattern_chunks(&s_tx, seed_dl, len, STREAM_CHUNK)
                                .await
                                .unwrap();
                            s_tx.shutdown_write().await.unwrap();
                        });
                        tx_task.await.unwrap();
                        rx_task.await.unwrap();
                        let _ = s.close().await;
                    }
                    _ => panic!("unexpected synthetic mux target: {target}"),
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    })
}

async fn run_mux_dl_case(client_mux: &mut Mux, len: usize, seed: u64, timeout: Duration) {
    let target = format!("dl:{len}:{seed}");
    let stream = client_mux.open(&target).await.unwrap();
    tokio::time::timeout(timeout, async {
        recv_and_verify_stream(&stream, seed, len, false)
            .await
            .unwrap_or_else(|e| panic!("DL size={len} seed={seed} failed: {e}"));
        let _ = stream.shutdown_write().await;
        let _ = stream.close().await;
    })
    .await
    .unwrap_or_else(|_| panic!("DL size={len} seed={seed} timed out"));
}

async fn run_mux_ul_case(client_mux: &mut Mux, len: usize, seed: u64, timeout: Duration) {
    let target = format!("ul:{len}:{seed}");
    let stream = client_mux.open(&target).await.unwrap();
    tokio::time::timeout(timeout, async {
        send_pattern_chunks(&stream, seed, len, STREAM_CHUNK)
            .await
            .unwrap();
        stream.shutdown_write().await.unwrap();
        let mut ack = Vec::new();
        while let Some(chunk) = stream.recv_chunk().await.unwrap() {
            ack.extend_from_slice(&chunk);
        }
        assert_eq!(
            ack.as_slice(),
            b"OK",
            "UL size={len} seed={seed} server ack"
        );
        let _ = stream.close().await;
    })
    .await
    .unwrap_or_else(|_| panic!("UL size={len} seed={seed} timed out"));
}

async fn run_mux_bidi_case(
    client_mux: &mut Mux,
    len: usize,
    seed_ul: u64,
    seed_dl: u64,
    timeout: Duration,
) -> Duration {
    let target = format!("bidi:{len}:{seed_ul}:{seed_dl}");
    let stream = Arc::new(client_mux.open(&target).await.unwrap());
    let t0 = Instant::now();
    let s_tx = stream.clone();
    let s_rx = stream.clone();
    let tx_task = tokio::spawn(async move {
        send_pattern_chunks(&s_tx, seed_ul, len, STREAM_CHUNK)
            .await
            .unwrap();
        s_tx.shutdown_write().await.unwrap();
    });
    let rx_task = tokio::spawn(async move {
        recv_and_verify_stream(&s_rx, seed_dl, len, true)
            .await
            .unwrap_or_else(|e| panic!("bidi DL size={len} failed: {e}"));
    });
    tokio::time::timeout(timeout, async {
        tx_task.await.unwrap();
        rx_task.await.unwrap();
    })
    .await
    .unwrap_or_else(|_| panic!("bidi size={len} timed out"));
    let dur = t0.elapsed();
    let _ = stream.close().await;
    dur
}

// ============================================================================
// REALITY + MetricsSink harness (for active_streams == 0 & 20x HTTP repeats)
// ============================================================================

#[derive(Default)]
struct ActiveStreamMetricsSink {
    active_streams: AtomicUsize,
    total_opens: AtomicUsize,
    total_closes: AtomicUsize,
}

impl ActiveStreamMetricsSink {
    fn active(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    fn opens(&self) -> usize {
        self.total_opens.load(Ordering::Acquire)
    }

    fn closes(&self) -> usize {
        self.total_closes.load(Ordering::Acquire)
    }
}

impl MetricsSink for ActiveStreamMetricsSink {
    fn on_stream_open(&self) {
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        self.total_opens.fetch_add(1, Ordering::AcqRel);
    }

    fn on_stream_close(&self) {
        self.active_streams.fetch_sub(1, Ordering::AcqRel);
        self.total_closes.fetch_add(1, Ordering::AcqRel);
    }
}

async fn wait_active_streams_zero(metrics: &ActiveStreamMetricsSink, label: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while metrics.active() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{label}: server active_streams did not return to 0 (active={}, opens={}, closes={})",
            metrics.active(),
            metrics.opens(),
            metrics.closes(),
        )
    });
    assert_eq!(metrics.active(), 0, "{label}: active_streams must be 0");
    assert_eq!(
        metrics.opens(),
        metrics.closes(),
        "{label}: stream open/close counters must balance"
    );
}

struct RealityTestEnv {
    server_addr: SocketAddr,
    client_auth: ClientAuthConfig,
    _tasks: Vec<JoinHandle<()>>,
}

impl Drop for RealityTestEnv {
    fn drop(&mut self) {
        for h in &self._tasks {
            h.abort();
        }
    }
}

async fn spawn_reality_env_with_metrics(metrics: Arc<ActiveStreamMetricsSink>) -> RealityTestEnv {
    let sni = "localhost";
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![sni.to_string()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let tls_cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_addr = dest_listener.local_addr().unwrap().to_string();
    let dest_task = tokio::spawn(async move {
        while let Ok((sock, _)) = dest_listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(sock).await;
            });
        }
    });

    let server_static = [0x42u8; 32];
    let server_public = PublicKey::from(&StaticSecret::from(server_static)).to_bytes();
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(server_static),
        server_names: HashSet::from([sni.to_string()]),
        short_ids: HashSet::from([short_id]),
        max_time_diff: Duration::from_secs(120),
        dest: dest_addr,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });
    let server_cert = Arc::new(ServerCert::generate());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::from_short_ids([short_id]));
    let sessions = Arc::new(SessionRegistry::from_resource_profile(
        ResourceProfile::SmallVps,
    ));
    let metrics_sink: Arc<dyn MetricsSink> = metrics;
    let options = RealityServerOptions::new()
        .with_sessions(sessions)
        .with_metrics(metrics_sink);
    let egress = Arc::new(DirectEgress::allowing_private());

    let srv_task = tokio::spawn(async move {
        let _ =
            run_reality_server_with_options(listener, scfg, store, egress, server_cert, options)
                .await;
    });

    let client_auth = ClientAuthConfig {
        server_public,
        sni: sni.to_string(),
        short_id,
    };

    RealityTestEnv {
        server_addr,
        client_auth,
        _tasks: vec![dest_task, srv_task],
    }
}

fn test_dial_opts() -> ClientDialOptions {
    ClientDialOptions {
        profile: Profile::chrome_classic(),
        desync: DesyncMode::Off,
        aegis_mux: true,
    }
}

async fn read_http_response_exact(
    app: &mut tokio::io::DuplexStream,
    carry: &mut Vec<u8>,
    expected_body: usize,
    seed: u64,
    expect_eof_after: bool,
) -> (u64, u64) {
    let mut tmp = vec![0u8; 32 * KIB];
    let hend = loop {
        if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(Duration::from_secs(30), app.read(&mut tmp))
            .await
            .expect("HTTP response header read timed out")
            .unwrap();
        assert!(n > 0, "unexpected EOF before HTTP response headers");
        carry.extend_from_slice(&tmp[..n]);
    };
    let header_str = String::from_utf8_lossy(&carry[..hend]).into_owned();
    assert!(
        header_str.starts_with("HTTP/1.1 200 OK"),
        "unexpected HTTP status: {header_str}"
    );
    let rem = carry.split_off(hend);
    carry.clear();

    let mut ver = DeterministicPattern::new(seed).verifier();
    let mut remaining = expected_body;
    if !rem.is_empty() {
        let take = rem.len().min(remaining);
        ver.feed(&rem[..take]);
        remaining -= take;
        if take < rem.len() {
            carry.extend_from_slice(&rem[take..]);
        }
    }
    while remaining > 0 {
        let n = tokio::time::timeout(Duration::from_secs(30), app.read(&mut tmp))
            .await
            .expect("HTTP response body read timed out")
            .unwrap();
        if n == 0 {
            break;
        }
        let take = n.min(remaining);
        ver.feed(&tmp[..take]);
        remaining -= take;
        if take < n {
            carry.extend_from_slice(&tmp[take..n]);
        }
    }

    let mut extra_after_body = 0u64;
    if expect_eof_after {
        extra_after_body += carry.len() as u64;
        carry.clear();
        loop {
            let n = tokio::time::timeout(Duration::from_secs(30), app.read(&mut tmp))
                .await
                .expect("expected clean EOF after response body")
                .unwrap();
            if n == 0 {
                break;
            }
            extra_after_body += n as u64;
        }
    }

    let received = ver.bytes_verified();
    let lost = (expected_body as u64).saturating_sub(received);
    let dup = received
        .saturating_sub(expected_body as u64)
        .saturating_add(extra_after_body);
    ver.finish(expected_body as u64).unwrap();
    assert_eq!(dup, 0, "unexpected extra/duplicated bytes after body");
    (lost, dup)
}

async fn run_reality_http_get_verified(
    tunnel: &RealityTunnel,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
) -> (f64, u64, u64) {
    let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
    let (client_end, mut app) = tokio::io::duplex(256 * KIB);
    let counters = Arc::new(ByteCounters::new());
    let pump_task = tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

    let t0 = Instant::now();
    let req = format!(
        "GET /bytes?n={body_len}&mode=close&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nConnection: close\r\n\r\n"
    );
    app.write_all(req.as_bytes()).await.unwrap();
    app.shutdown().await.unwrap();

    let mut carry = Vec::new();
    let (lost, dup) = read_http_response_exact(&mut app, &mut carry, body_len, seed, true).await;
    let dur = t0.elapsed();
    pump_task.await.unwrap().unwrap();

    let trace = http.trace_by_req_id(req_id).unwrap();
    assert_eq!(trace.status_code, 200);
    assert_eq!(trace.sent_body_bytes, body_len as u64);

    let mbps = (body_len as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
    (mbps, lost, dup)
}

async fn run_reality_http_post_verified(
    tunnel: &RealityTunnel,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
) -> (f64, u64, u64) {
    let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
    let (client_end, mut app) = tokio::io::duplex(256 * KIB);
    let counters = Arc::new(ByteCounters::new());
    let pump_task = tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

    let t0 = Instant::now();
    let hdr = format!(
        "POST /verify?seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
    );
    app.write_all(hdr.as_bytes()).await.unwrap();

    let pat = DeterministicPattern::new(seed);
    let mut buf = vec![0u8; STREAM_CHUNK];
    let mut sent = 0usize;
    while sent < body_len {
        let n = buf.len().min(body_len - sent);
        pat.fill(sent as u64, &mut buf[..n]);
        app.write_all(&buf[..n]).await.unwrap();
        sent += n;
    }
    app.shutdown().await.unwrap();

    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), app.read_to_end(&mut resp))
        .await
        .expect("POST response timed out")
        .unwrap();
    let dur = t0.elapsed();
    pump_task.await.unwrap().unwrap();

    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK"),
        "POST {req_id} unexpected response: {resp_str}"
    );
    let trace = http.trace_by_req_id(req_id).unwrap();
    assert_eq!(trace.status_code, 200);
    assert!(
        trace.post_pattern_ok,
        "POST {req_id} server pattern verification failed"
    );
    let lost = (body_len as u64).saturating_sub(trace.confirmed_post_bytes);
    let dup = trace.confirmed_post_bytes.saturating_sub(body_len as u64);
    assert_eq!(trace.confirmed_post_bytes, body_len as u64);

    let mbps = (body_len as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
    (mbps, lost, dup)
}

async fn run_reality_http_probe(tunnel: &RealityTunnel, http: &ControlledHttpServer, req_id: &str) {
    let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
    let (client_end, mut app) = tokio::io::duplex(16 * KIB);
    let counters = Arc::new(ByteCounters::new());
    let pump_task = tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

    let req = format!(
        "GET /probe HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nConnection: close\r\n\r\n"
    );
    app.write_all(req.as_bytes()).await.unwrap();
    app.shutdown().await.unwrap();

    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), app.read_to_end(&mut resp))
        .await
        .expect("probe response timed out")
        .unwrap();
    pump_task.await.unwrap().unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "probe resp: {text}");
    assert!(text.ends_with("\r\n\r\nok"), "probe body: {text}");
}

// ============================================================================
// QUIC synthetic target & runner (for 4-way matrix & synthetic UDP loss)
// ============================================================================

fn self_signed_quic_cert() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    [u8; 32],
) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["phase10-lab.test".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let pin = cert_sha256(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    (vec![cert_der], key_der, pin)
}

/// Localhost TCP target speaking a 10-byte binary header `[mode: u8, seed_lo: u8, len: u64 BE]`:
/// - `b'D'`: emits `len` bytes of `DeterministicPattern(0x10D0_0000 + seed_lo)` and shuts down.
/// - `b'B'`: simultaneously verifies `len` uploaded bytes (`0x10B0_0000 + seed_lo`) and emits
///   `len` downloaded bytes (`0x20B0_0000 + seed_lo`) followed by 2-byte `OK`/`ER` trailer.
async fn spawn_quic_pattern_target() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut hdr = [0u8; 10];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mode = hdr[0];
                let seed_lo = u64::from(hdr[1]);
                let len = u64::from_be_bytes(hdr[2..10].try_into().unwrap());
                if mode == b'D' {
                    let pat = DeterministicPattern::new(0x10D0_0000 + seed_lo);
                    let mut buf = vec![0u8; STREAM_CHUNK];
                    let mut sent = 0u64;
                    while sent < len {
                        let n = ((len - sent) as usize).min(buf.len());
                        pat.fill(sent, &mut buf[..n]);
                        if sock.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        sent += n as u64;
                    }
                    let _ = sock.shutdown().await;
                } else if mode == b'B' {
                    let (mut r, mut w) = sock.into_split();
                    let ul_seed = 0x10B0_0000 + seed_lo;
                    let dl_seed = 0x20B0_0000 + seed_lo;
                    let rx_task = tokio::spawn(async move {
                        let mut ver = DeterministicPattern::new(ul_seed).verifier();
                        let mut buf = vec![0u8; STREAM_CHUNK];
                        loop {
                            match r.read(&mut buf).await {
                                Ok(0) => break,
                                Ok(n) => ver.feed(&buf[..n]),
                                Err(_) => return false,
                            }
                        }
                        ver.finish(len).is_ok()
                    });
                    let pat = DeterministicPattern::new(dl_seed);
                    let mut wbuf = vec![0u8; STREAM_CHUNK];
                    let mut sent = 0u64;
                    while sent < len {
                        let n = ((len - sent) as usize).min(wbuf.len());
                        pat.fill(sent, &mut wbuf[..n]);
                        if w.write_all(&wbuf[..n]).await.is_err() {
                            rx_task.abort();
                            return;
                        }
                        sent += n as u64;
                    }
                    let ul_ok = rx_task.await.unwrap_or(false);
                    let _ = w.write_all(if ul_ok { b"OK" } else { b"ER" }).await;
                    let _ = w.shutdown().await;
                }
            });
        }
    });
    (addr, task)
}

struct QuicTransferSpec {
    rtt: Duration,
    loss_permille: u16,
    client_tuning: QuicTuningConfig,
    server_tuning: QuicTuningConfig,
    target_addr: SocketAddr,
    mode: u8,
    len: usize,
    seed_lo: u8,
    budget: Duration,
}

struct QuicTransferOutcome {
    mbps: f64,
    proxy_dropped: u64,
    cli_lost_packets: u64,
    srv_lost_packets: Option<u64>,
}

async fn run_quic_transfer(spec: QuicTransferSpec) -> Result<QuicTransferOutcome, String> {
    let (certs, key, pin) = self_signed_quic_cert();
    let sid = [0x5A; 8];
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

    let (srv_ep, _audit) = server_endpoint_with_tuning(
        "127.0.0.1:0".parse().unwrap(),
        certs,
        key,
        QuicTransportProfile::Balanced,
        spec.server_tuning,
    )
    .map_err(|e| format!("server endpoint: {e}"))?;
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

    let proxy = PipelinedUdpProxy::start(
        srv_addr,
        LinkEmulationConfig {
            one_way_delay: spec.rtt / 2,
            loss_permille: spec.loss_permille,
            queue_slots: 16_384,
        },
    )
    .await
    .map_err(|e| format!("udp proxy: {e}"))?;

    let connect_res = tokio::time::timeout(
        Duration::from_secs(10),
        connect_quic_with_tuning(
            proxy.local_addr(),
            "phase10-lab.test",
            sid,
            CertVerification::Pinned(pin),
            QuicTransportProfile::Balanced,
            spec.client_tuning,
        ),
    )
    .await;

    let conn = match connect_res {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            srv_ep.close(0u32.into(), b"connect-err");
            proxy.shutdown().await;
            srv_handle.abort();
            return Err(format!("quic connect failed: {e}"));
        }
        Err(_) => {
            srv_ep.close(0u32.into(), b"connect-timeout");
            proxy.shutdown().await;
            srv_handle.abort();
            return Err("quic connect timed out".into());
        }
    };

    let tunnel = QuicTunnel::from_conn(conn);
    let cli_before = tunnel.conn().stats_snapshot();
    let t0 = Instant::now();

    let mut hdr = [0u8; 10];
    hdr[0] = spec.mode;
    hdr[1] = spec.seed_lo;
    hdr[2..10].copy_from_slice(&(spec.len as u64).to_be_bytes());
    let target_str = spec.target_addr.to_string();

    let transfer_res: Result<(), String> = tokio::time::timeout(spec.budget, async {
        let stream = tunnel
            .open(&target_str)
            .await
            .map_err(|e| format!("open stream: {e}"))?;
        stream
            .send(Bytes::copy_from_slice(&hdr))
            .await
            .map_err(|e| format!("send hdr: {e}"))?;

        if spec.mode == b'D' {
            stream
                .shutdown_write()
                .await
                .map_err(|e| format!("shutdown_write: {e}"))?;
            let mut ver =
                DeterministicPattern::new(0x10D0_0000 + u64::from(spec.seed_lo)).verifier();
            loop {
                let c = stream.recv().await.map_err(|e| format!("dl recv: {e}"))?;
                if c.is_empty() {
                    break;
                }
                ver.feed(&c);
            }
            ver.finish(spec.len as u64)?;
        } else {
            let ul_seed = 0x10B0_0000 + u64::from(spec.seed_lo);
            let dl_seed = 0x20B0_0000 + u64::from(spec.seed_lo);
            let upload = async {
                let pat = DeterministicPattern::new(ul_seed);
                let mut sent = 0usize;
                while sent < spec.len {
                    let n = (32 * KIB).min(spec.len - sent);
                    stream
                        .send(Bytes::from(pat.generate(sent as u64, n)))
                        .await
                        .map_err(|e| format!("ul send: {e}"))?;
                    sent += n;
                }
                stream
                    .shutdown_write()
                    .await
                    .map_err(|e| format!("ul shutdown_write: {e}"))?;
                Ok::<(), String>(())
            };
            let download = async {
                let mut ver = DeterministicPattern::new(dl_seed).verifier();
                let mut trailer = Vec::with_capacity(2);
                let mut body_rem = spec.len;
                loop {
                    let c = stream.recv().await.map_err(|e| format!("dl recv: {e}"))?;
                    if c.is_empty() {
                        break;
                    }
                    if body_rem > 0 {
                        let take = body_rem.min(c.len());
                        ver.feed(&c[..take]);
                        body_rem -= take;
                        if take < c.len() {
                            trailer.extend_from_slice(&c[take..]);
                        }
                    } else {
                        trailer.extend_from_slice(&c);
                    }
                }
                ver.finish(spec.len as u64)?;
                if trailer != b"OK" {
                    return Err(format!("upload verification trailer mismatch: {trailer:?}"));
                }
                Ok::<(), String>(())
            };
            tokio::try_join!(upload, download)?;
        }
        let _ = stream.close().await;
        Ok(())
    })
    .await
    .map_err(|_| format!("transfer budget {:?} exceeded", spec.budget))
    .and_then(|inner| inner);

    let dur = t0.elapsed();
    let cli_after = tunnel.conn().stats_snapshot();
    let cli_lost_packets = cli_after
        .delta_since(&cli_before)
        .map_or(0, |d| d.lost_packets);
    let proxy_dropped = proxy.dropped_packets.load(Ordering::Relaxed);

    // Wait briefly for server-side stream telemetry flush before tearing down the endpoint so
    // download trials capture true server-sent packet loss instead of only client ACK loss (M16).
    let srv_lost_packets = if transfer_res.is_ok() {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let ws = telemetry.wait_snapshot();
                if ws.completed_streams + ws.errored_streams >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        telemetry.last_stream_delta().map(|d| d.lost_packets)
    } else {
        None
    };

    drop(tunnel);
    srv_ep.close(0u32.into(), b"done");
    proxy.shutdown().await;
    srv_handle.abort();

    transfer_res?;
    let total_bytes = if spec.mode == b'B' {
        spec.len * 2
    } else {
        spec.len
    };
    let mbps = (total_bytes as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
    Ok(QuicTransferOutcome {
        mbps,
        proxy_dropped,
        cli_lost_packets,
        srv_lost_packets,
    })
}

// ============================================================================
// TEST 1: Fragment, Credit, and Owner's Exact Case Boundaries (§11.1)
// ============================================================================

#[tokio::test]
async fn phase10_fragment_and_credit_and_owner_boundaries() {
    assert_eq!(MAX_FRAME_PAYLOAD, 16_378);

    // 1. Fragment boundaries: 1, 16_377, 16_378, 16_379 bytes (both DL & UL).
    {
        let (mut cli, srv, proxy) = establish_mux_pair(
            Duration::from_millis(4),
            hello_extended(),
            hello_extended(),
            MuxOptions::aegis_default(),
            MuxOptions::aegis_default(),
        )
        .await;
        let cli_diag = cli.diagnostics();
        let srv_diag = srv.diagnostics();
        let srv_task = spawn_mux_pattern_server(srv);

        for (i, &size) in [1usize, 16_377, 16_378, 16_379].iter().enumerate() {
            let seed_base = 0x1001_0000 + (i as u64) * 10;
            run_mux_dl_case(&mut cli, size, seed_base + 1, Duration::from_secs(10)).await;
            run_mux_ul_case(&mut cli, size, seed_base + 2, Duration::from_secs(10)).await;
        }

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        assert_eq!(cs.late_data_after_close_dropped, 0);
        assert_eq!(ss.late_data_after_close_dropped, 0);
        assert_eq!(cs.rx_try_send_failed, 0);
        assert_eq!(ss.rx_try_send_failed, 0);
        assert_eq!(cs.rx_buffer_overflow_resets, 0);
        assert_eq!(ss.rx_buffer_overflow_resets, 0);

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }

    // 2. Credit boundaries: 64 KiB ±1/exact, 128 KiB ±1/exact, 256 KiB ±1/exact (both DL & UL)
    //    exercised with init_window = 256 KiB and window_threshold = 64 KiB.
    {
        let fc_256k = MuxFlowControlConfig {
            init_window: LEGACY_INIT_WINDOW,
            window_threshold: WINDOW_THRESHOLD,
            max_window_update: LEGACY_MAX_CREDIT,
            max_outbound_window_update: LEGACY_MAX_CREDIT,
            ..MuxFlowControlConfig::default()
        };
        let opts_256k = MuxOptions::aegis_default().with_flow_control(fc_256k);
        let (mut cli, srv, proxy) = establish_mux_pair(
            Duration::from_millis(4),
            hello_extended(),
            hello_extended(),
            opts_256k,
            opts_256k,
        )
        .await;
        assert_eq!(cli.flow_control_config().init_window, LEGACY_INIT_WINDOW);
        assert_eq!(cli.flow_control_config().window_threshold, WINDOW_THRESHOLD);
        let cli_diag = cli.diagnostics();
        let srv_diag = srv.diagnostics();
        let srv_task = spawn_mux_pattern_server(srv);

        let credit_sizes = [
            64 * KIB - 1,
            64 * KIB,
            64 * KIB + 1,
            128 * KIB - 1,
            128 * KIB,
            128 * KIB + 1,
            256 * KIB - 1,
            256 * KIB,
            256 * KIB + 1,
        ];
        for (i, &size) in credit_sizes.iter().enumerate() {
            let seed_base = 0x1002_0000 + (i as u64) * 10;
            run_mux_dl_case(&mut cli, size, seed_base + 1, Duration::from_secs(10)).await;
            run_mux_ul_case(&mut cli, size, seed_base + 2, Duration::from_secs(10)).await;
        }

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        assert_eq!(cs.late_data_after_close_dropped, 0);
        assert_eq!(ss.late_data_after_close_dropped, 0);
        assert_eq!(cs.rx_try_send_failed, 0);
        assert_eq!(ss.rx_try_send_failed, 0);
        assert_eq!(cs.rx_buffer_overflow_resets, 0);
        assert_eq!(ss.rx_buffer_overflow_resets, 0);

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }

    // 3. Owner's exact case: 4 MiB - 128 KiB, 4 MiB - 1, 4 MiB, 4 MiB + 1 (all bytes delivered
    //    cleanly before normal close, both DL & UL).
    {
        let (mut cli, srv, proxy) = establish_mux_pair(
            Duration::from_millis(2),
            hello_extended(),
            hello_extended(),
            MuxOptions::aegis_default(),
            MuxOptions::aegis_default(),
        )
        .await;
        assert_eq!(cli.flow_control_config().init_window, EXTENDED_INIT_WINDOW);
        let cli_diag = cli.diagnostics();
        let srv_diag = srv.diagnostics();
        let srv_task = spawn_mux_pattern_server(srv);

        let owner_sizes = [4 * MIB - 128 * KIB, 4 * MIB - 1, 4 * MIB, 4 * MIB + 1];
        for (i, &size) in owner_sizes.iter().enumerate() {
            let seed_base = 0x1003_0000 + (i as u64) * 10;
            run_mux_dl_case(&mut cli, size, seed_base + 1, Duration::from_secs(30)).await;
            run_mux_ul_case(&mut cli, size, seed_base + 2, Duration::from_secs(30)).await;
        }

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        assert_eq!(cs.late_data_after_close_dropped, 0);
        assert_eq!(ss.late_data_after_close_dropped, 0);
        assert_eq!(cs.rx_try_send_failed, 0);
        assert_eq!(ss.rx_try_send_failed, 0);
        assert_eq!(cs.rx_buffer_overflow_resets, 0);
        assert_eq!(ss.rx_buffer_overflow_resets, 0);

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }
}

// ============================================================================
// TEST 2: Concurrency (1, 2, 4, 8), Parallel Latency Probe, and Slow Reader
// ============================================================================

#[tokio::test]
async fn phase10_concurrency_starvation_and_slow_reader() {
    for concurrency in [1usize, 2, 4, 8] {
        let (mut cli, srv, proxy) = establish_mux_pair(
            Duration::from_millis(20),
            hello_extended(),
            hello_extended(),
            MuxOptions::aegis_default(),
            MuxOptions::aegis_default(),
        )
        .await;
        let cli_diag = cli.diagnostics();
        let srv_diag = srv.diagnostics();
        let srv_task = spawn_mux_pattern_server(srv);

        // 1 slow reader stream holding inbound data briefly and draining slowly.
        let slow_len = 256 * KIB + 23;
        let slow_seed = 0x1020_0000 + concurrency as u64;
        let slow_stream = cli
            .open(&format!("dl:{slow_len}:{slow_seed}"))
            .await
            .unwrap();

        // 1 parallel short VIP latency probe stream (`:53` routes through VIP QoS queue).
        let probe_stream = cli.open("probe.test:53").await.unwrap();

        // `concurrency` sibling bulk streams.
        let mut sibling_streams = Vec::with_capacity(concurrency);
        for idx in 0..concurrency {
            let len = 256 * KIB + idx * 17 + 11;
            let seed = 0x1021_0000 + (concurrency as u64) * 100 + idx as u64;
            let s = cli.open(&format!("dl:{len}:{seed}")).await.unwrap();
            sibling_streams.push((s, len, seed));
        }

        let slow_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut ver = DeterministicPattern::new(slow_seed).verifier();
            while let Some(chunk) = slow_stream.recv_chunk().await.unwrap() {
                ver.feed(&chunk);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            ver.finish(slow_len as u64).unwrap();
            let _ = slow_stream.shutdown_write().await;
            let _ = slow_stream.close().await;
        });

        let probe_task = tokio::spawn(async move {
            let mut max_ms = 0.0f64;
            for seq in 0u8..6 {
                let p0 = Instant::now();
                let payload = vec![seq.wrapping_mul(17) ^ 0xA5; 64];
                probe_stream
                    .send(Bytes::from(payload.clone()))
                    .await
                    .unwrap();
                let reply = tokio::time::timeout(Duration::from_secs(5), probe_stream.recv_chunk())
                    .await
                    .expect("VIP probe timed out under sibling load")
                    .unwrap()
                    .expect("VIP probe unexpected EOF");
                assert_eq!(reply.as_ref(), payload.as_slice());
                let ms = p0.elapsed().as_secs_f64() * 1000.0;
                if ms > max_ms {
                    max_ms = ms;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let _ = probe_stream.shutdown_write().await;
            let _ = probe_stream.close().await;
            max_ms
        });

        let t0 = Instant::now();
        let mut sibling_tasks = Vec::with_capacity(concurrency);
        for (s, len, seed) in sibling_streams {
            sibling_tasks.push(tokio::spawn(async move {
                recv_and_verify_stream(&s, seed, len, false).await.unwrap();
                let _ = s.shutdown_write().await;
                let _ = s.close().await;
            }));
        }

        tokio::time::timeout(Duration::from_secs(20), async {
            for t in sibling_tasks {
                t.await.unwrap();
            }
        })
        .await
        .unwrap_or_else(|_| panic!("concurrency={concurrency}: sibling stream starved"));
        let siblings_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let max_probe_ms = tokio::time::timeout(Duration::from_secs(10), probe_task)
            .await
            .expect("probe task timed out")
            .unwrap();
        let max_allowed_probe_ms = if cfg!(debug_assertions) {
            1000.0
        } else {
            500.0
        };
        assert!(
            max_probe_ms < max_allowed_probe_ms,
            "concurrency={concurrency}: VIP probe starved (max={max_probe_ms:.1}ms, limit={max_allowed_probe_ms:.1}ms)"
        );

        tokio::time::timeout(Duration::from_secs(15), slow_task)
            .await
            .expect("slow reader did not complete")
            .unwrap();

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        assert_eq!(cs.late_data_after_close_dropped, 0);
        assert_eq!(ss.late_data_after_close_dropped, 0);
        assert_eq!(cs.rx_try_send_failed, 0);
        assert_eq!(ss.rx_try_send_failed, 0);
        assert_eq!(cs.rx_buffer_overflow_resets, 0);
        assert_eq!(ss.rx_buffer_overflow_resets, 0);
        assert_eq!(cli.session_buffered_bytes(), 0);

        println!(
            "[Phase 10 concurrency={concurrency}] siblings_done={siblings_ms:.1}ms | max_vip_probe={max_probe_ms:.1}ms | zero_starvation=true"
        );

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }
}

// ============================================================================
// TEST 3: RTT Sweep (20, 100, 200, 300 ms) & All Termination Modes
// ============================================================================

#[tokio::test]
async fn phase10_rtt_sweep_and_termination_modes() {
    // Part A: Separate RTT sweep runs across 20 ms, 100 ms, 200 ms, 300 ms.
    let sweep_bytes = 2 * MIB + 19;
    for rtt_ms in [20u64, 100, 200, 300] {
        let (mut cli, srv, proxy) = establish_mux_pair(
            Duration::from_millis(rtt_ms),
            hello_extended(),
            hello_extended(),
            MuxOptions::aegis_default(),
            MuxOptions::aegis_default(),
        )
        .await;
        let cli_diag = cli.diagnostics();
        let srv_diag = srv.diagnostics();
        let srv_task = spawn_mux_pattern_server(srv);

        let seed = 0x1030_0000 + rtt_ms;
        let t0 = Instant::now();
        run_mux_dl_case(&mut cli, sweep_bytes, seed, Duration::from_secs(30)).await;
        let dur = t0.elapsed();
        let mbps = (sweep_bytes as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        assert_eq!(cs.late_data_after_close_dropped, 0);
        assert_eq!(ss.late_data_after_close_dropped, 0);
        assert_eq!(cs.rx_try_send_failed, 0);
        assert_eq!(ss.rx_try_send_failed, 0);
        assert_eq!(cli.session_buffered_bytes(), 0);

        println!(
            "[Phase 10 RTT={rtt_ms:3}ms] L2 DL {sweep_bytes} B: {mbps:.2} Mbps | dur={:.0}ms | corruption=0",
            dur.as_secs_f64() * 1000.0
        );

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }

    // Part B: All 5 termination modes over real REALITY + ActiveStreamMetricsSink verifying
    // deterministic outcomes and active_streams returning to 0 after every mode.
    let metrics = Arc::new(ActiveStreamMetricsSink::default());
    let env = spawn_reality_env_with_metrics(metrics.clone()).await;
    let http = ControlledHttpServer::start(ControlledServerConfig::default())
        .await
        .unwrap();

    // Local trickle/hold TCP target for explicit reset & external cancellation modes.
    let trickle_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trickle_addr = trickle_listener.local_addr().unwrap();
    let trickle_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = trickle_listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut mode = [0u8; 1];
                if sock.read_exact(&mut mode).await.is_err() {
                    return;
                }
                if mode[0] == b'H' {
                    // Hold-open echo once then stall awaiting peer close/reset.
                    let _ = sock.write_all(b"HELD").await;
                    let mut sink = [0u8; 1024];
                    while let Ok(n) = sock.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                } else {
                    // Continuous trickle of 4 KiB chunks until peer cancels/drops.
                    let chunk = vec![0x7Au8; 4 * KIB];
                    while sock.write_all(&chunk).await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                }
            });
        }
    });

    let conn = connect_reality_with_options(
        &env.server_addr.to_string(),
        env.client_auth.clone(),
        test_dial_opts(),
    )
    .await
    .unwrap();
    let tunnel = RealityTunnel::from_conn(conn, Some(env.server_addr));

    // Mode 1: Keep-alive reuse (two sequential HTTP responses over ONE mux stream).
    {
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, mut app) = tokio::io::duplex(64 * KIB);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });
        let mut carry = Vec::new();

        let req1 = "GET /bytes?n=65536&mode=keepalive&seed=301 HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p10-ka-1\r\nConnection: keep-alive\r\n\r\n";
        app.write_all(req1.as_bytes()).await.unwrap();
        read_http_response_exact(&mut app, &mut carry, 64 * KIB, 301, false).await;
        assert_eq!(
            metrics.active(),
            1,
            "keep-alive stream must remain active between reused requests"
        );

        let req2 = "GET /bytes?n=32768&mode=close&seed=302 HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p10-ka-2\r\nConnection: close\r\n\r\n";
        app.write_all(req2.as_bytes()).await.unwrap();
        app.shutdown().await.unwrap();
        read_http_response_exact(&mut app, &mut carry, 32 * KIB, 302, true).await;
        pump_task.await.unwrap().unwrap();
        wait_active_streams_zero(&metrics, "termination_keepalive_reuse").await;
    }

    // Mode 2: Immediate EOF right after body.
    {
        let (_mbps, lost, dup) =
            run_reality_http_get_verified(&tunnel, &http, "p10-imm-eof", 192 * KIB + 17, 303).await;
        assert_eq!(lost, 0);
        assert_eq!(dup, 0);
        wait_active_streams_zero(&metrics, "termination_immediate_eof").await;
    }

    // Mode 3: Write FIN (shutdown_write) followed by delayed server response.
    {
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, mut app) = tokio::io::duplex(64 * KIB);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

        let post_len = 96 * KIB + 13;
        let reply_len = 128 * KIB + 29;
        let seed = 304u64;
        let body = DeterministicPattern::new(seed).generate(0, post_len);
        let hdr = format!(
            "POST /verify?reply_bytes={reply_len}&delay_ms=25&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p10-write-fin\r\nContent-Length: {post_len}\r\nConnection: close\r\n\r\n"
        );
        app.write_all(hdr.as_bytes()).await.unwrap();
        app.write_all(&body).await.unwrap();
        // Half-close write side before delayed server reply arrives.
        app.shutdown().await.unwrap();

        let mut carry = Vec::new();
        let (lost, dup) =
            read_http_response_exact(&mut app, &mut carry, reply_len, seed ^ 0x5555_AAAA, true)
                .await;
        assert_eq!(lost, 0);
        assert_eq!(dup, 0);
        pump_task.await.unwrap().unwrap();

        let tr = http.trace_by_req_id("p10-write-fin").unwrap();
        assert_eq!(tr.confirmed_post_bytes, post_len as u64);
        assert!(tr.post_pattern_ok);
        wait_active_streams_zero(&metrics, "termination_write_fin").await;
    }

    // Mode 4: Explicit urgent reset.
    {
        let stream = tunnel.open(&trickle_addr.to_string()).await.unwrap();
        stream.send(Bytes::from_static(b"H")).await.unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("hold-open target ack timed out")
            .unwrap();
        assert_eq!(ack.as_ref(), b"HELD");
        assert_eq!(metrics.active(), 1);

        stream.reset().await.unwrap();
        assert!(
            stream
                .send(Bytes::from_static(b"after-reset"))
                .await
                .is_err(),
            "send after reset must fail deterministically"
        );
        drop(stream);
        wait_active_streams_zero(&metrics, "termination_reset").await;
    }

    // Mode 5a: External cancellation via tokio::select! + urgent reset.
    {
        let mut stream = tunnel.open(&trickle_addr.to_string()).await.unwrap();
        let (client_end, mut app) = tokio::io::duplex(32 * KIB);
        let counters = Arc::new(ByteCounters::new());
        app.write_all(b"T").await.unwrap();

        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let reader_task = tokio::spawn(async move {
            let mut buf = [0u8; 4 * KIB];
            let n = tokio::time::timeout(Duration::from_secs(5), app.read(&mut buf))
                .await
                .expect("trickle read timed out before cancel")
                .unwrap();
            assert!(n > 0);
            let _ = cancel_tx.send(());
            app
        });

        let cancelled = tokio::select! {
            _ = &mut cancel_rx => true,
            _ = pump(client_end, stream.as_mut(), counters) => false,
        };
        assert!(cancelled, "select cancellation arm must win");
        let _ = stream.reset().await;
        drop(stream);
        let app = reader_task.await.unwrap();
        drop(app);
        wait_active_streams_zero(&metrics, "termination_select_cancel").await;
    }

    // Mode 5b: Abrupt local drop of app handle mid-transfer.
    {
        let mut stream = tunnel.open(&trickle_addr.to_string()).await.unwrap();
        let (client_end, mut app) = tokio::io::duplex(32 * KIB);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

        app.write_all(b"T").await.unwrap();
        let mut buf = [0u8; 4 * KIB];
        let n = tokio::time::timeout(Duration::from_secs(5), app.read(&mut buf))
            .await
            .expect("trickle first chunk timed out")
            .unwrap();
        assert!(n > 0);
        // Drop local app immediately while server is streaming.
        drop(app);
        let pump_res = tokio::time::timeout(Duration::from_secs(5), pump_task)
            .await
            .expect("pump must terminate promptly when local app drops")
            .unwrap();
        assert!(
            pump_res.is_err(),
            "abrupt drop mid-trickle should report broken-pipe error, got {pump_res:?}"
        );
        wait_active_streams_zero(&metrics, "termination_drop_cancel").await;
    }

    // Tunnel remains completely healthy after all termination modes.
    run_reality_http_probe(&tunnel, &http, "p10-post-term-probe").await;
    wait_active_streams_zero(&metrics, "post_termination_probe").await;

    trickle_task.abort();
    http.shutdown().await;
}

// ============================================================================
// TEST 4: Mixed-Version 4-Way Compatibility Matrix (L2 MUX + QUIC)
// ============================================================================

#[tokio::test]
async fn phase10_mixed_version_compatibility_matrix() {
    // Part A: All 4 L2 MUX version pairs (old/old, old/new, new/old, new/new).
    let legacy_opts = legacy_mux_options();
    let new_opts = MuxOptions::aegis_default();
    let l2_cases = [
        (
            "l2_old/old",
            hello_legacy(),
            hello_legacy(),
            legacy_opts,
            legacy_opts,
            LEGACY_INIT_WINDOW,
            false,
        ),
        (
            "l2_old/new",
            hello_legacy(),
            hello_extended(),
            legacy_opts,
            new_opts,
            LEGACY_INIT_WINDOW,
            false,
        ),
        (
            "l2_new/old",
            hello_extended(),
            hello_legacy(),
            new_opts,
            legacy_opts,
            LEGACY_INIT_WINDOW,
            false,
        ),
        (
            "l2_new/new",
            hello_extended(),
            hello_extended(),
            new_opts,
            new_opts,
            EXTENDED_INIT_WINDOW,
            true,
        ),
    ];

    for (idx, (label, ch, sh, co, so, expected_win, expected_hc)) in
        l2_cases.into_iter().enumerate()
    {
        let (mut cli, srv, proxy) =
            establish_mux_pair(Duration::from_millis(20), ch, sh, co, so).await;
        assert_eq!(
            cli.flow_control_config().init_window,
            expected_win,
            "{label}: unexpected client effective window"
        );
        assert_eq!(
            srv.flow_control_config().init_window,
            expected_win,
            "{label}: unexpected server effective window"
        );
        let cli_diag = cli.diagnostics();
        let srv_diag = srv.diagnostics();
        let srv_task = spawn_mux_pattern_server(srv);

        // Verify half-close negotiation explicitly on a real stream.
        let probe = cli.open("probe.test:53").await.unwrap();
        assert_eq!(
            probe.supports_half_close(),
            expected_hc,
            "{label}: unexpected half-close capability"
        );
        let _ = probe.shutdown_write().await;
        let _ = probe.close().await;
        drop(probe);

        // >2x legacy 256 KiB window simultaneously in BOTH directions.
        let len = 512 * KIB + 37;
        let seed_ul = 0x1041_0000 + idx as u64;
        let seed_dl = 0x1042_0000 + idx as u64;
        let dur = run_mux_bidi_case(&mut cli, len, seed_ul, seed_dl, Duration::from_secs(20)).await;

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        assert_eq!(cs.rx_try_send_failed, 0, "{label}: cli rx_try_send_failed");
        assert_eq!(ss.rx_try_send_failed, 0, "{label}: srv rx_try_send_failed");
        assert_eq!(
            cs.rx_buffer_overflow_resets, 0,
            "{label}: cli overflow reset"
        );
        assert_eq!(
            ss.rx_buffer_overflow_resets, 0,
            "{label}: srv overflow reset"
        );
        println!(
            "[Phase 10 mixed {label}] win={}KiB half_close={expected_hc} bidi={len}B dur={:.0}ms",
            expected_win / KIB,
            dur.as_secs_f64() * 1000.0
        );

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }

    // Part B: All 4 QUIC config/version pairs (baseline_q0 vs aegis_default).
    let (target_addr, target_task) = spawn_quic_pattern_target().await;
    let q0 = QuicTuningConfig::baseline_q0();
    let aegis = QuicTuningConfig::aegis_default();
    let quic_cases = [
        ("quic_old/old", q0, q0),
        ("quic_old/new", q0, aegis),
        ("quic_new/old", aegis, q0),
        ("quic_new/new", aegis, aegis),
    ];

    for (idx, (label, cli_cfg, srv_cfg)) in quic_cases.into_iter().enumerate() {
        let len = 512 * KIB + 29;
        let out = run_quic_transfer(QuicTransferSpec {
            rtt: Duration::from_millis(20),
            loss_permille: 0,
            client_tuning: cli_cfg,
            server_tuning: srv_cfg,
            target_addr,
            mode: b'B',
            len,
            seed_lo: (idx as u8) + 1,
            budget: Duration::from_secs(20),
        })
        .await
        .unwrap_or_else(|e| panic!("{label}: bidirectional QUIC transfer failed: {e}"));
        assert_eq!(out.proxy_dropped, 0);
        println!(
            "[Phase 10 mixed {label}] bidi={len}B agg={:.2} Mbps cli_lost={} srv_lost={:?}",
            out.mbps, out.cli_lost_packets, out.srv_lost_packets
        );
    }

    target_task.abort();
}

// ============================================================================
// TEST 5: Synthetic UDP Loss (0%, 0.1%, 0.5%, 1%) & Fast Long Transfers (8/12 MiB)
// ============================================================================

#[tokio::test]
async fn phase10_synthetic_udp_loss_and_long_transfers_fast() {
    // Part A: Synthetic QUIC UDP loss sweep (0%, 0.1%, 0.5%, 1%) via PipelinedUdpProxy.
    let (target_addr, target_task) = spawn_quic_pattern_target().await;
    let aegis = QuicTuningConfig::aegis_default();
    let loss_len = 2 * MIB + 37;

    for (idx, &loss_permille) in [0u16, 1, 5, 10].iter().enumerate() {
        let out = run_quic_transfer(QuicTransferSpec {
            rtt: Duration::from_millis(30),
            loss_permille,
            client_tuning: aegis,
            server_tuning: aegis,
            target_addr,
            mode: b'D',
            len: loss_len,
            seed_lo: (idx as u8) + 10,
            budget: Duration::from_secs(25),
        })
        .await
        .unwrap_or_else(|e| panic!("QUIC loss={loss_permille} permille failed: {e}"));

        if loss_permille == 0 {
            assert_eq!(out.proxy_dropped, 0);
            assert_eq!(out.cli_lost_packets, 0);
            assert_eq!(out.srv_lost_packets, Some(0));
        } else {
            assert!(
                out.proxy_dropped > 0,
                "loss_permille={loss_permille} must inject at least 1 real UDP drop"
            );
            assert!(
                out.srv_lost_packets.is_some(),
                "loss_permille={loss_permille} download must capture server QUIC loss telemetry"
            );
            if loss_permille >= 5 {
                assert!(
                    out.srv_lost_packets.unwrap_or(0) > 0,
                    "loss_permille={loss_permille} download must observe server-sent QUIC packet loss (proxy_dropped={}, cli_lost={}, srv_lost={:?})",
                    out.proxy_dropped,
                    out.cli_lost_packets,
                    out.srv_lost_packets
                );
            }
        }
        println!(
            "[Phase 10 UDP loss={:.1}%] DL={loss_len}B {:.2} Mbps | proxy_dropped={} | cli_lost={} | srv_lost={:?} | corruption=0",
            f64::from(loss_permille) / 10.0,
            out.mbps,
            out.proxy_dropped,
            out.cli_lost_packets,
            out.srv_lost_packets
        );
    }

    // Explicit error when transfer budget is exceeded under loss + high RTT (never silent corruption).
    let exhausted = run_quic_transfer(QuicTransferSpec {
        rtt: Duration::from_millis(120),
        loss_permille: 50,
        client_tuning: aegis,
        server_tuning: aegis,
        target_addr,
        mode: b'D',
        len: 2 * MIB,
        seed_lo: 99,
        budget: Duration::from_millis(25),
    })
    .await;
    assert!(
        exhausted.is_err(),
        "exceeded timeout budget must return explicit Err, never silent success"
    );
    target_task.abort();

    // Part B: Fast bidirectional long transfers (8 MiB + 37, 12 MiB + 19 bytes).
    let (mut cli, srv, proxy) = establish_mux_pair(
        Duration::from_millis(2),
        hello_extended(),
        hello_extended(),
        MuxOptions::aegis_default(),
        MuxOptions::aegis_default(),
    )
    .await;
    let cli_diag = cli.diagnostics();
    let srv_diag = srv.diagnostics();
    let srv_task = spawn_mux_pattern_server(srv);

    for (idx, &size) in [8 * MIB + 37, 12 * MIB + 19].iter().enumerate() {
        let seed_ul = 0x1051_0000 + idx as u64;
        let seed_dl = 0x1052_0000 + idx as u64;
        let dur =
            run_mux_bidi_case(&mut cli, size, seed_ul, seed_dl, Duration::from_secs(60)).await;
        let agg_mbps = ((size * 2) as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
        println!(
            "[Phase 10 long bidi fast] size={size}B x2 dirs | dur={:.0}ms | agg={agg_mbps:.2} Mbps | corruption=0",
            dur.as_secs_f64() * 1000.0
        );
    }

    let cs = cli_diag.snapshot();
    let ss = srv_diag.snapshot();
    assert_eq!(cs.late_data_after_close_dropped, 0);
    assert_eq!(ss.late_data_after_close_dropped, 0);
    assert_eq!(cs.rx_try_send_failed, 0);
    assert_eq!(ss.rx_try_send_failed, 0);
    assert_eq!(cs.rx_buffer_overflow_resets, 0);
    assert_eq!(ss.rx_buffer_overflow_resets, 0);

    drop(cli);
    srv_task.await.unwrap();
    proxy.shutdown().await;
}

// ============================================================================
// TEST 6 (#[ignore], --release): 20x Consecutive L2 @200ms Repeats,
// 16/32/64 MiB Bidirectional Long Transfers, and Bounded Stability Loop
// ============================================================================

/// Release-targeted verification suite covering §11.1 & §11.3 item 3:
/// 1. 20 consecutive clean repeats at 200 ms RTT of previously failing L2 scenarios
///    (`4 MiB` GET/POST and `12 MiB` GET/POST) over full REALITY + `PipelinedTcpProxy` +
///    `ControlledHttpServer`, asserting 20/20 passed, 0 lost bytes, 0 duplicated bytes.
/// 2. Full bidirectional long transfers: `16 MiB + 137`, `32 MiB + 251`, `64 MiB + 509` bytes.
/// 3. Bounded lab stability loop (3 warm-up + 20 mixed burst/pause cycles) checking `VmRSS` and
///    open FD count (explicitly a bounded lab loop, NOT a 30-60 min real-clock soak).
///
/// Run with:
/// `cargo test --release --locked -p leshiy-tspu-lab --test phase10_regression_matrix phase10_release_20x_l2_200ms_and_64mib_and_stability_soak -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn phase10_release_20x_l2_200ms_and_64mib_and_stability_soak() {
    // --- Part 1: 20 consecutive clean repeats of 4 MiB & 12 MiB GET/POST at 200 ms RTT ---
    println!(
        "\n=== PHASE 10 PART 1: 20x CONSECUTIVE L2 REPEATS @200ms RTT (4 MiB & 12 MiB GET/POST) ==="
    );
    {
        let metrics = Arc::new(ActiveStreamMetricsSink::default());
        let env = spawn_reality_env_with_metrics(metrics.clone()).await;
        let http = ControlledHttpServer::start(ControlledServerConfig::default())
            .await
            .unwrap();
        let proxy = PipelinedTcpProxy::start(
            env.server_addr,
            LinkEmulationConfig::with_rtt(Duration::from_millis(200)),
        )
        .await
        .unwrap();

        let conn = connect_reality_with_options(
            &proxy.local_addr().to_string(),
            env.client_auth.clone(),
            test_dial_opts(),
        )
        .await
        .unwrap();
        let tunnel = RealityTunnel::from_conn(conn, Some(proxy.local_addr()));

        let scenarios = [
            ("L2_GET_4MiB_200ms", false, 4 * MIB),
            ("L2_POST_4MiB_200ms", true, 4 * MIB),
            ("L2_GET_12MiB_200ms", false, 12 * MIB),
            ("L2_POST_12MiB_200ms", true, 12 * MIB),
        ];

        for (sc_idx, (label, is_post, size)) in scenarios.into_iter().enumerate() {
            let mut mbps_runs = Vec::with_capacity(20);
            let mut passed = 0usize;
            let mut lost_total = 0u64;
            let mut dup_total = 0u64;

            for rep in 0..20usize {
                let req_id = format!("p10-{sc_idx}-{rep}");
                let seed = 0x1060_0000 + (sc_idx as u64) * 1000 + rep as u64;
                let (mbps, lost, dup) = if is_post {
                    run_reality_http_post_verified(&tunnel, &http, &req_id, size, seed).await
                } else {
                    run_reality_http_get_verified(&tunnel, &http, &req_id, size, seed).await
                };
                lost_total += lost;
                dup_total += dup;
                if lost == 0 && dup == 0 {
                    passed += 1;
                }
                mbps_runs.push(mbps);
                wait_active_streams_zero(&metrics, &req_id).await;
            }

            let med = median(&mbps_runs);
            let min = mbps_runs.iter().copied().fold(f64::INFINITY, f64::min);
            let max = mbps_runs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let rounded: Vec<f64> = mbps_runs
                .iter()
                .map(|v| (v * 100.0).round() / 100.0)
                .collect();
            println!(
                "SUMMARY [20x {label}]: passed={passed}/20 | lost_bytes={lost_total} | dup_bytes={dup_total} | median={med:.3} Mbps | min={min:.3} Mbps | max={max:.3} Mbps | runs={rounded:?}"
            );
            assert_eq!(passed, 20, "{label}: all 20 consecutive runs must pass");
            assert_eq!(lost_total, 0, "{label}: 0 lost bytes required");
            assert_eq!(dup_total, 0, "{label}: 0 duplicated bytes required");
        }

        drop(tunnel);
        proxy.shutdown().await;
        http.shutdown().await;
    }

    // --- Part 2: Full bidirectional long transfers (16, 32, 64 MiB + non-multiple tail) ---
    println!("\n=== PHASE 10 PART 2: LONG BIDIRECTIONAL TRANSFERS (16 / 32 / 64 MiB + TAIL) ===");
    {
        let (mut cli, srv, proxy) = establish_mux_pair(
            Duration::from_millis(2),
            hello_extended(),
            hello_extended(),
            MuxOptions::aegis_default(),
            MuxOptions::aegis_default(),
        )
        .await;
        let cli_diag = cli.diagnostics();
        let srv_diag = srv.diagnostics();
        let srv_task = spawn_mux_pattern_server(srv);

        for (idx, &size) in [16 * MIB + 137, 32 * MIB + 251, 64 * MIB + 509]
            .iter()
            .enumerate()
        {
            let seed_ul = 0x1071_0000 + idx as u64;
            let seed_dl = 0x1072_0000 + idx as u64;
            let dur =
                run_mux_bidi_case(&mut cli, size, seed_ul, seed_dl, Duration::from_secs(120)).await;
            let agg_mbps = ((size * 2) as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
            println!(
                "SUMMARY [LONG_BIDI size={size}B]: dur={:.0}ms | agg={agg_mbps:.2} Mbps | per_dir={:.2} Mbps | corruption=0",
                dur.as_secs_f64() * 1000.0,
                agg_mbps / 2.0
            );
        }

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        assert_eq!(cs.late_data_after_close_dropped, 0);
        assert_eq!(ss.late_data_after_close_dropped, 0);
        assert_eq!(cs.rx_try_send_failed, 0);
        assert_eq!(ss.rx_try_send_failed, 0);
        assert_eq!(cs.rx_buffer_overflow_resets, 0);
        assert_eq!(ss.rx_buffer_overflow_resets, 0);
        assert_eq!(cli.session_buffered_bytes(), 0);

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }

    // --- Part 3: Bounded lab stability loop (3 warm-up + 20 mixed burst/pause cycles) ---
    println!(
        "\n=== PHASE 10 PART 3: BOUNDED LAB STABILITY LOOP (20 CYCLES; NOT A 30-60 MIN SOAK) ==="
    );
    {
        let metrics = Arc::new(ActiveStreamMetricsSink::default());
        let env = spawn_reality_env_with_metrics(metrics.clone()).await;
        let http = Arc::new(
            ControlledHttpServer::start(ControlledServerConfig::default())
                .await
                .unwrap(),
        );
        let proxy = PipelinedTcpProxy::start(
            env.server_addr,
            LinkEmulationConfig::with_rtt(Duration::from_millis(20)),
        )
        .await
        .unwrap();

        let conn = connect_reality_with_options(
            &proxy.local_addr().to_string(),
            env.client_auth.clone(),
            test_dial_opts(),
        )
        .await
        .unwrap();
        let tunnel = Arc::new(RealityTunnel::from_conn(conn, Some(proxy.local_addr())));

        let mut rss_baseline: Option<u64> = None;
        let mut rss_max: u64 = 0;
        let mut rss_end: Option<u64> = None;
        let mut fd_baseline: Option<usize> = None;
        let mut fd_max: usize = 0;
        let mut fd_end: Option<usize> = None;

        // 3 warm-up cycles (0..3) + 20 measured cycles (3..23).
        for cycle in 0..23usize {
            let t1 = tunnel.clone();
            let h1 = http.clone();
            let t2 = tunnel.clone();
            let h2 = http.clone();
            let t3 = tunnel.clone();
            let h3 = http.clone();

            let g1 = tokio::spawn(async move {
                run_reality_http_get_verified(
                    &t1,
                    &h1,
                    &format!("soak-g1-{cycle}"),
                    256 * KIB + cycle * 7,
                    0x1081_0000 + cycle as u64,
                )
                .await
            });
            let g2 = tokio::spawn(async move {
                run_reality_http_get_verified(
                    &t2,
                    &h2,
                    &format!("soak-g2-{cycle}"),
                    256 * KIB + cycle * 13,
                    0x1082_0000 + cycle as u64,
                )
                .await
            });
            let p1 = tokio::spawn(async move {
                run_reality_http_post_verified(
                    &t3,
                    &h3,
                    &format!("soak-p1-{cycle}"),
                    128 * KIB + cycle * 11,
                    0x1083_0000 + cycle as u64,
                )
                .await
            });

            let (_, l1, d1) = g1.await.unwrap();
            let (_, l2, d2) = g2.await.unwrap();
            let (_, l3, d3) = p1.await.unwrap();
            assert_eq!(l1 + l2 + l3, 0);
            assert_eq!(d1 + d2 + d3, 0);

            run_reality_http_probe(&tunnel, &http, &format!("soak-probe-{cycle}")).await;
            wait_active_streams_zero(&metrics, &format!("soak-cycle-{cycle}")).await;
            tokio::time::sleep(Duration::from_millis(50)).await;

            if cycle == 2 {
                // Capture post-warmup baseline before the 20 measured cycles.
                rss_baseline = sample_rss_kib();
                fd_baseline = sample_fd_count();
                if let Some(r) = rss_baseline {
                    rss_max = r;
                }
                if let Some(f) = fd_baseline {
                    fd_max = f;
                }
            } else if cycle >= 3 {
                if let Some(r) = sample_rss_kib() {
                    rss_max = rss_max.max(r);
                    rss_end = Some(r);
                }
                if let Some(f) = sample_fd_count() {
                    fd_max = fd_max.max(f);
                    fd_end = Some(f);
                }
            }
        }

        println!(
            "SUMMARY [BOUNDED_STABILITY_20_CYCLES]: rss_baseline_kib={rss_baseline:?} | rss_end_kib={rss_end:?} | rss_max_kib={rss_max} | fd_baseline={fd_baseline:?} | fd_end={fd_end:?} | fd_max={fd_max} | active_streams={} | total_opens={} | total_closes={}",
            metrics.active(),
            metrics.opens(),
            metrics.closes(),
        );

        if let (Some(base), Some(end)) = (fd_baseline, fd_end) {
            assert!(
                end <= base + 8,
                "monotonic FD leak detected across 20 cycles: baseline={base}, end={end}, max={fd_max}"
            );
        }
        if let (Some(base), Some(end)) = (rss_baseline, rss_end) {
            assert!(
                end <= base + 32 * KIB as u64,
                "monotonic VmRSS growth detected across 20 cycles: baseline={base} KiB, end={end} KiB, max={rss_max} KiB"
            );
        }

        drop(tunnel);
        proxy.shutdown().await;
        if let Ok(h) = Arc::try_unwrap(http) {
            h.shutdown().await;
        }
    }
}
