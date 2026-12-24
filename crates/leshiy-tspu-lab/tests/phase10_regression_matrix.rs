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
use leshiy_core::frame::{Frame, FrameType, MAX_FRAME_PAYLOAD, base_type};
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{
    EXTENDED_INIT_WINDOW, LEGACY_INIT_WINDOW, LEGACY_MAX_CREDIT, Mux, MuxFlowControlConfig,
    MuxOptions, Role, Stream, WINDOW_THRESHOLD,
};
use leshiy_core::session::Session;
use leshiy_core::transport::{FrameRead, FrameWrite};
use leshiy_core::version::{
    CAP_DATAGRAM, CAP_EARLY_PADDING, CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE,
    CAP_ICMP, CAP_IDLE_TOLERANCE, CAP_KEEPALIVE, CAP_MICRO_POOL, CAP_QOS_VIP, CAP_SESSION_RESUME,
    Hello, negotiate,
};
use leshiy_quic::client::connect_quic_with_tuning;
use leshiy_quic::endpoint::{
    CertVerification, QuicTransportProfile, QuicTuningConfig, cert_sha256,
    server_endpoint_with_tuning,
};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint_with_telemetry;
use leshiy_quic::stats::{QuicServerTelemetry, QuicStatsSnapshot};
use leshiy_reality::DirectEgress;
use leshiy_reality::auth::derive_auth_key;
use leshiy_reality::client::{
    ClientDialOptions, build_authed_client_hello, connect_reality_with_options,
};
use leshiy_reality::config::{ClientAuthConfig, RealityUri, ServerAuthConfig, format_reality_uri};
use leshiy_reality::egress::Egress;
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::metrics::MetricsSink;
use leshiy_reality::server::{
    ClassificationFull, RealityServerOptions, classify_full, run_reality_server_with_options,
};
use leshiy_reality::session_registry::SessionRegistry;
use leshiy_reality::tunnel::{
    DEFAULT_POST_HANDSHAKE_TICKETS, establish_client, establish_server, into_transport,
};
use leshiy_reality::user::{InMemoryUserStore, User, UserStore};
use leshiy_tls::desync::{DesyncMode, write_client_hello_desync};
use leshiy_tls::fingerprint::Profile;
use leshiy_tls::ja::extract_client_hello_fields;
use leshiy_tls::record::{read_client_hello_message, read_record};
use leshiy_tspu_lab::diag_harness::{
    ControlledHttpServer, ControlledServerConfig, DeterministicPattern, DiagnosticGetOptions,
    LinkEmulationConfig, PipelinedTcpProxy, PipelinedUdpProxy, ReadMode, TransferFailureKind,
    run_diagnostic_get_with_options,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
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
                        });
                        tx_task.await.unwrap();
                        rx_task.await.unwrap();
                        // Emit 2-byte OK trailer only AFTER both directions finished and server
                        // verified 100% of uploaded bytes so the client never drops `Mux` while
                        // its final upload frames are still flushing through the proxy.
                        s.send(Bytes::from_static(b"OK")).await.unwrap();
                        s.shutdown_write().await.unwrap();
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
        let mut ver = DeterministicPattern::new(seed_dl).verifier();
        let mut trailer = Vec::with_capacity(2);
        let mut body_rem = len;
        while let Some(chunk) = s_rx
            .recv_chunk()
            .await
            .unwrap_or_else(|e| panic!("bidi DL size={len} recv failed: {e}"))
        {
            if body_rem > 0 {
                let take = body_rem.min(chunk.len());
                ver.feed(&chunk[..take]);
                body_rem -= take;
                if take < chunk.len() {
                    trailer.extend_from_slice(&chunk[take..]);
                }
            } else {
                trailer.extend_from_slice(&chunk);
            }
            if !s_rx.supports_half_close() && body_rem == 0 && trailer.len() >= 2 {
                break;
            }
        }
        ver.finish(len as u64)
            .unwrap_or_else(|e| panic!("bidi DL size={len} failed: {e}"));
        assert_eq!(
            trailer.as_slice(),
            b"OK",
            "bidi size={len} server upload verification trailer mismatch"
        );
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

const PHASE10_MAX_PROBE_TOTAL: usize = 1_000_000;
const PHASE10_RELEASE_PROBE_MIN_INTERVAL_US: u64 = 400_000;

/// Explicit summary of concurrent latency probes run through a [`RealityTunnel`] (M15/M16).
///
/// Failed probes or a panicked probe task are NEVER coerced to `0.0` ms.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct TunnelProbeReport {
    total: usize,
    ok: usize,
    failed: usize,
    max_rtt_ms: Option<f64>,
    first_sent_us: Option<u64>,
    last_done_us: Option<u64>,
    errors: Vec<String>,
}

impl TunnelProbeReport {
    fn ensure_healthy(&self, label: &str) -> Result<f64, String> {
        self.ensure_healthy_with_min_interval_us(label, 0)
    }

    fn ensure_healthy_with_min_interval_us(
        &self,
        label: &str,
        min_interval_us: u64,
    ) -> Result<f64, String> {
        if self.total == 0 {
            return Err(format!(
                "{label}: concurrent probe recorded total=0 (must execute at least 1 probe)"
            ));
        }
        if self.total > PHASE10_MAX_PROBE_TOTAL || self.ok > PHASE10_MAX_PROBE_TOTAL {
            return Err(format!(
                "{label}: concurrent probe count exceeds sanity bound {PHASE10_MAX_PROBE_TOTAL} (total={}, ok={})",
                self.total, self.ok
            ));
        }
        if self.ok.saturating_add(self.failed) != self.total {
            return Err(format!(
                "{label}: concurrent probe count mismatch: ok={} + failed={} != total={}",
                self.ok, self.failed, self.total
            ));
        }
        if self.failed > 0 || !self.errors.is_empty() {
            return Err(format!(
                "{label}: concurrent probe reported {} failure(s): {:?}",
                self.failed, self.errors
            ));
        }
        let Some(max_ms) = self.max_rtt_ms else {
            return Err(format!(
                "{label}: concurrent probe produced 0 successful samples (never masked as 0.0 ms)"
            ));
        };
        if !max_ms.is_finite() || max_ms <= 0.0 {
            return Err(format!(
                "{label}: concurrent probe max_rtt_ms must be finite and > 0, got {max_ms}"
            ));
        }
        if self.ok == 0 {
            return Err(format!(
                "{label}: concurrent probe recorded ok=0 (never masked as 0.0 ms)"
            ));
        }
        const PROBE_SPAN_CLOCK_TOLERANCE_US: f64 = 1_000.0;
        match (self.first_sent_us, self.last_done_us) {
            (Some(first), Some(last)) => {
                if last <= first {
                    return Err(format!(
                        "{label}: concurrent probe timestamps must satisfy last_done_us > first_sent_us (first_sent_us={first}, last_done_us={last})"
                    ));
                }
                let span_us = last - first;
                let span_f = span_us as f64;
                let required_rtt_us = max_ms * 1000.0;
                if span_f + PROBE_SPAN_CLOCK_TOLERANCE_US < required_rtt_us {
                    return Err(format!(
                        "{label}: concurrent probe span ({span_us} us) is shorter than max_rtt_ms ({max_ms:.3} ms)"
                    ));
                }
                if min_interval_us > 0 {
                    let min_pacing_us =
                        (self.total.saturating_sub(1) as u64).saturating_mul(min_interval_us);
                    let required_total_us = (min_pacing_us as f64) + required_rtt_us;
                    if span_us < min_pacing_us
                        || span_f + PROBE_SPAN_CLOCK_TOLERANCE_US < required_total_us
                    {
                        return Err(format!(
                            "{label}: concurrent probe span ({span_us} us) incompatible with sequential pacing for total={} probes (min_pacing_us={min_pacing_us}, max_rtt_ms={max_ms:.3} ms)",
                            self.total
                        ));
                    }
                }
            }
            other => {
                return Err(format!(
                    "{label}: concurrent probe timestamps invalid (first_sent_us, last_done_us)={other:?}"
                ));
            }
        }
        Ok(max_ms)
    }
}

struct RealityTunnelProbeRunner {
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: JoinHandle<TunnelProbeReport>,
}

impl RealityTunnelProbeRunner {
    fn spawn(
        tunnel: Arc<RealityTunnel>,
        http_addr: SocketAddr,
        interval: Duration,
        probe_timeout: Duration,
        prefix: String,
    ) -> Self {
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let run_start = Instant::now();
        let task = tokio::spawn(async move {
            let mut total = 0usize;
            let mut ok = 0usize;
            let mut failed = 0usize;
            let mut max_rtt_ms: Option<f64> = None;
            let mut first_sent_us: Option<u64> = None;
            let mut last_done_us: Option<u64>;
            let mut errors = Vec::new();
            let mut seq = 0u64;

            loop {
                seq += 1;
                total += 1;
                let sent_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                if first_sent_us.is_none() {
                    first_sent_us = Some(sent_us);
                }
                let p0 = Instant::now();
                let req_id = format!("{prefix}-probe-{seq}");
                let probe_res: Result<(), String> = tokio::time::timeout(probe_timeout, async {
                    let mut stream = tunnel
                        .open(&http_addr.to_string())
                        .await
                        .map_err(|e| format!("open: {e}"))?;
                    let (client_end, mut app) = tokio::io::duplex(16 * KIB);
                    let counters = Arc::new(ByteCounters::new());
                    let pump_task = tokio::spawn(async move {
                        pump(client_end, stream.as_mut(), counters).await
                    });
                    let req = format!(
                        "GET /probe HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nConnection: close\r\n\r\n"
                    );
                    app.write_all(req.as_bytes())
                        .await
                        .map_err(|e| format!("write: {e}"))?;
                    app.shutdown()
                        .await
                        .map_err(|e| format!("shutdown: {e}"))?;
                    let mut resp = Vec::new();
                    app.read_to_end(&mut resp)
                        .await
                        .map_err(|e| format!("read: {e}"))?;
                    pump_task
                        .await
                        .map_err(|e| format!("pump join: {e}"))?
                        .map_err(|e| format!("pump io: {e}"))?;
                    let text = String::from_utf8_lossy(&resp);
                    if !text.starts_with("HTTP/1.1 200 OK") || !text.ends_with("\r\n\r\nok") {
                        return Err(format!("bad probe response: {text:?}"));
                    }
                    Ok(())
                })
                .await
                .map_err(|_| format!("probe #{seq} timed out after {probe_timeout:?}"))
                .and_then(|r| r);

                let elapsed_ms = p0.elapsed().as_secs_f64() * 1000.0;
                let done_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                last_done_us = Some(done_us);
                match probe_res {
                    Ok(()) => {
                        ok += 1;
                        max_rtt_ms = Some(max_rtt_ms.map_or(elapsed_ms, |cur| cur.max(elapsed_ms)));
                    }
                    Err(err) => {
                        failed += 1;
                        if errors.len() < 8 {
                            errors.push(err);
                        }
                    }
                }

                if *stop_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stop_rx.wait_for(|v| *v) => break,
                    () = tokio::time::sleep(interval) => {}
                }
            }

            TunnelProbeReport {
                total,
                ok,
                failed,
                max_rtt_ms,
                first_sent_us,
                last_done_us,
                errors,
            }
        });

        Self { stop_tx, task }
    }

    async fn stop(self) -> TunnelProbeReport {
        let _ = self.stop_tx.send(true);
        match self.task.await {
            Ok(report) => report,
            Err(join_err) => TunnelProbeReport {
                total: 1,
                ok: 0,
                failed: 1,
                max_rtt_ms: None,
                first_sent_us: None,
                last_done_us: None,
                errors: vec![format!("probe runner task panicked/cancelled: {join_err}")],
            },
        }
    }
}

/// Continuously verify HTTP response chunk order, exact byte length, content pattern, and zero
/// duplicate/missing bytes over any `AsyncRead` stream (`DuplexStream`, `TcpStream`, etc.).
async fn read_http_response_exact_io<R>(
    app: &mut R,
    carry: &mut Vec<u8>,
    expected_body: usize,
    seed: u64,
    expect_eof_after: bool,
) -> (u64, u64)
where
    R: tokio::io::AsyncRead + Unpin,
{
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

async fn read_http_response_exact(
    app: &mut tokio::io::DuplexStream,
    carry: &mut Vec<u8>,
    expected_body: usize,
    seed: u64,
    expect_eof_after: bool,
) -> (u64, u64) {
    read_http_response_exact_io(app, carry, expected_body, seed, expect_eof_after).await
}

async fn run_reality_http_get_verified_timed(
    tunnel: &RealityTunnel,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
) -> (f64, f64, u64, u64) {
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

    let transfer_ms = dur.as_secs_f64() * 1000.0;
    let mbps = (body_len as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
    (mbps, transfer_ms, lost, dup)
}

async fn run_reality_http_get_verified(
    tunnel: &RealityTunnel,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
) -> (f64, u64, u64) {
    let (mbps, _transfer_ms, lost, dup) =
        run_reality_http_get_verified_timed(tunnel, http, req_id, body_len, seed).await;
    (mbps, lost, dup)
}

async fn run_reality_http_post_verified_timed(
    tunnel: &RealityTunnel,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
) -> (f64, f64, u64, u64) {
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

    let transfer_ms = dur.as_secs_f64() * 1000.0;
    let mbps = (body_len as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
    (mbps, transfer_ms, lost, dup)
}

async fn run_reality_http_post_verified(
    tunnel: &RealityTunnel,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
) -> (f64, u64, u64) {
    let (mbps, _transfer_ms, lost, dup) =
        run_reality_http_post_verified_timed(tunnel, http, req_id, body_len, seed).await;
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
    /// When `true`, perform a 1-byte end-to-end readiness round-trip after QUIC handshake
    /// BEFORE starting the transfer `budget` timer (Low-3).
    verify_conn_ready_before_budget: bool,
}

fn cli_lost_packets_from_snapshots(
    before: &QuicStatsSnapshot,
    after: &QuicStatsSnapshot,
) -> Option<u64> {
    after.delta_since(before).map(|d| d.lost_packets)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuicTransferPhase {
    Setup,
    Connect,
    Readiness,
    Transfer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QuicTransferError {
    Setup(String),
    ConnectFailed(String),
    ConnectTimedOut(Duration),
    ReadinessFailed(String),
    TransferBudgetExceeded {
        phase: QuicTransferPhase,
        budget: Duration,
        elapsed_ms: u64,
    },
    TransferFailed {
        phase: QuicTransferPhase,
        detail: String,
    },
}

impl QuicTransferError {
    fn phase(&self) -> QuicTransferPhase {
        match self {
            Self::Setup(_) => QuicTransferPhase::Setup,
            Self::ConnectFailed(_) | Self::ConnectTimedOut(_) => QuicTransferPhase::Connect,
            Self::ReadinessFailed(_) => QuicTransferPhase::Readiness,
            Self::TransferBudgetExceeded { phase, .. } | Self::TransferFailed { phase, .. } => {
                *phase
            }
        }
    }
}

impl std::fmt::Display for QuicTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Setup(msg) => write!(f, "setup phase failed: {msg}"),
            Self::ConnectFailed(msg) => write!(f, "connect phase failed: {msg}"),
            Self::ConnectTimedOut(d) => write!(f, "connect phase timed out after {d:?}"),
            Self::ReadinessFailed(msg) => write!(f, "readiness phase failed: {msg}"),
            Self::TransferBudgetExceeded {
                phase,
                budget,
                elapsed_ms,
            } => write!(
                f,
                "transfer budget {budget:?} exceeded in phase {phase:?} (elapsed={elapsed_ms}ms)"
            ),
            Self::TransferFailed { phase, detail } => {
                write!(f, "transfer failed in phase {phase:?}: {detail}")
            }
        }
    }
}

/// Strictly matches ONLY a transfer-phase budget exhaustion error (Low-3); never accepts
/// connect-phase timeouts, readiness failures, or arbitrary transport timeout strings.
fn is_transfer_budget_exceeded(err: &QuicTransferError) -> bool {
    matches!(
        err,
        QuicTransferError::TransferBudgetExceeded {
            phase: QuicTransferPhase::Transfer,
            ..
        }
    )
}

#[test]
fn phase10_low19_client_quic_delta_preserves_none_on_missing_delta() {
    let before = QuicStatsSnapshot {
        stable_id: 1,
        lost_packets: 2,
        ..QuicStatsSnapshot::default()
    };
    let same_conn = QuicStatsSnapshot {
        stable_id: 1,
        lost_packets: 7,
        ..QuicStatsSnapshot::default()
    };
    let reconnected = QuicStatsSnapshot {
        stable_id: 2,
        lost_packets: 1,
        ..QuicStatsSnapshot::default()
    };
    assert_eq!(
        cli_lost_packets_from_snapshots(&before, &same_conn),
        Some(5)
    );
    assert_eq!(
        cli_lost_packets_from_snapshots(&before, &reconnected),
        None,
        "missing QUIC delta on mismatched stable_id must stay None, never coerced to 0"
    );

    // Low-3: ONLY transfer-phase budget exhaustion passes; connect-phase timeouts and generic
    // timeout strings in other phases/errors MUST be rejected.
    assert!(is_transfer_budget_exceeded(
        &QuicTransferError::TransferBudgetExceeded {
            phase: QuicTransferPhase::Transfer,
            budget: Duration::from_millis(25),
            elapsed_ms: 26,
        }
    ));
    assert!(!is_transfer_budget_exceeded(
        &QuicTransferError::TransferBudgetExceeded {
            phase: QuicTransferPhase::Connect,
            budget: Duration::from_millis(25),
            elapsed_ms: 26,
        }
    ));
    assert!(!is_transfer_budget_exceeded(
        &QuicTransferError::ConnectTimedOut(Duration::from_secs(10))
    ));
    assert!(!is_transfer_budget_exceeded(
        &QuicTransferError::ReadinessFailed("readiness probe timed out".into())
    ));
    assert_eq!(
        QuicTransferError::Setup("udp proxy".into()).phase(),
        QuicTransferPhase::Setup
    );
    assert_eq!(
        QuicTransferError::ConnectTimedOut(Duration::from_secs(10)).phase(),
        QuicTransferPhase::Connect
    );
    assert_eq!(
        QuicTransferError::ReadinessFailed("probe".into()).phase(),
        QuicTransferPhase::Readiness
    );
    assert_eq!(
        QuicTransferError::TransferBudgetExceeded {
            phase: QuicTransferPhase::Transfer,
            budget: Duration::from_millis(25),
            elapsed_ms: 26,
        }
        .phase(),
        QuicTransferPhase::Transfer
    );
    assert!(!is_transfer_budget_exceeded(
        &QuicTransferError::TransferFailed {
            phase: QuicTransferPhase::Transfer,
            detail: "dl recv: connection timed out while reading".into(),
        }
    ));
    assert!(!is_transfer_budget_exceeded(
        &QuicTransferError::TransferFailed {
            phase: QuicTransferPhase::Transfer,
            detail: "idle timeout reached".into(),
        }
    ));
    assert!(!is_transfer_budget_exceeded(&QuicTransferError::Setup(
        "udp proxy: address in use".into()
    )));
    assert!(!is_transfer_budget_exceeded(
        &QuicTransferError::ConnectFailed("invalid cert".into())
    ));
}

#[derive(Debug)]
struct QuicTransferOutcome {
    mbps: f64,
    proxy_dropped: u64,
    cli_lost_packets: Option<u64>,
    srv_lost_packets: Option<u64>,
}

async fn run_quic_transfer(
    spec: QuicTransferSpec,
) -> Result<QuicTransferOutcome, QuicTransferError> {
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
    .map_err(|e| QuicTransferError::Setup(format!("server endpoint: {e}")))?;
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
    .map_err(|e| QuicTransferError::Setup(format!("udp proxy: {e}")))?;

    let connect_timeout = Duration::from_secs(10);
    let connect_res = tokio::time::timeout(
        connect_timeout,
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
            return Err(QuicTransferError::ConnectFailed(format!("{e}")));
        }
        Err(_) => {
            srv_ep.close(0u32.into(), b"connect-timeout");
            proxy.shutdown().await;
            srv_handle.abort();
            return Err(QuicTransferError::ConnectTimedOut(connect_timeout));
        }
    };

    let tunnel = QuicTunnel::from_conn(conn);
    let target_str = spec.target_addr.to_string();

    // Low-3: When verifying a tight transfer-phase budget, prove end-to-end QUIC + H3 + target
    // connection readiness BEFORE starting the transfer timer so connect latency can never
    // satisfy a transfer-budget assertion.
    if spec.verify_conn_ready_before_budget {
        let ready_res: Result<(), String> = tokio::time::timeout(Duration::from_secs(10), async {
            let probe = tunnel
                .open(&target_str)
                .await
                .map_err(|e| format!("open readiness stream: {e}"))?;
            let mut probe_hdr = [0u8; 10];
            probe_hdr[0] = b'D';
            probe_hdr[1] = 0;
            probe_hdr[2..10].copy_from_slice(&1u64.to_be_bytes());
            probe
                .send(Bytes::copy_from_slice(&probe_hdr))
                .await
                .map_err(|e| format!("send readiness hdr: {e}"))?;
            probe
                .shutdown_write()
                .await
                .map_err(|e| format!("readiness shutdown_write: {e}"))?;
            let mut ver = DeterministicPattern::new(0x10D0_0000).verifier();
            loop {
                let c = probe
                    .recv()
                    .await
                    .map_err(|e| format!("readiness recv: {e}"))?;
                if c.is_empty() {
                    break;
                }
                ver.feed(&c);
            }
            ver.finish(1)?;
            let _ = probe.close().await;
            Ok(())
        })
        .await
        .map_err(|_| "connection readiness probe timed out after 10s".to_string())
        .and_then(|inner| inner);

        if let Err(reason) = ready_res {
            drop(tunnel);
            srv_ep.close(0u32.into(), b"readiness-err");
            proxy.shutdown().await;
            srv_handle.abort();
            return Err(QuicTransferError::ReadinessFailed(reason));
        }
    }

    let cli_before = tunnel.conn().stats_snapshot();
    let t0 = Instant::now();

    let mut hdr = [0u8; 10];
    hdr[0] = spec.mode;
    hdr[1] = spec.seed_lo;
    hdr[2..10].copy_from_slice(&(spec.len as u64).to_be_bytes());

    let transfer_res: Result<(), QuicTransferError> =
        match tokio::time::timeout(spec.budget, async {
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
            Ok::<(), String>(())
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(detail)) => Err(QuicTransferError::TransferFailed {
                phase: QuicTransferPhase::Transfer,
                detail,
            }),
            Err(_) => Err(QuicTransferError::TransferBudgetExceeded {
                phase: QuicTransferPhase::Transfer,
                budget: spec.budget,
                elapsed_ms: t0.elapsed().as_millis().min(u64::MAX as u128) as u64,
            }),
        };

    let dur = t0.elapsed();
    let cli_after = tunnel.conn().stats_snapshot();
    let cli_lost_packets = cli_lost_packets_from_snapshots(&cli_before, &cli_after);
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
            verify_conn_ready_before_budget: false,
        })
        .await
        .unwrap_or_else(|e| panic!("{label}: bidirectional QUIC transfer failed: {e}"));
        assert_eq!(out.proxy_dropped, 0);
        assert_eq!(
            out.cli_lost_packets,
            Some(0),
            "{label}: expected client QUIC loss delta Some(0)"
        );
        println!(
            "[Phase 10 mixed {label}] bidi={len}B agg={:.2} Mbps cli_lost={:?} srv_lost={:?}",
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
            verify_conn_ready_before_budget: false,
        })
        .await
        .unwrap_or_else(|e| panic!("QUIC loss={loss_permille} permille failed: {e}"));

        if loss_permille == 0 {
            assert_eq!(out.proxy_dropped, 0);
            assert_eq!(out.cli_lost_packets, Some(0));
            assert_eq!(out.srv_lost_packets, Some(0));
        } else {
            assert!(
                out.proxy_dropped > 0,
                "loss_permille={loss_permille} must inject at least 1 real UDP drop"
            );
            assert!(
                out.cli_lost_packets.is_some(),
                "loss_permille={loss_permille} download must capture client QUIC loss delta (never None)"
            );
            assert!(
                out.srv_lost_packets.is_some(),
                "loss_permille={loss_permille} download must capture server QUIC loss telemetry"
            );
            if loss_permille >= 5 {
                assert!(
                    out.srv_lost_packets.unwrap_or(0) > 0,
                    "loss_permille={loss_permille} download must observe server-sent QUIC packet loss (proxy_dropped={}, cli_lost={:?}, srv_lost={:?})",
                    out.proxy_dropped,
                    out.cli_lost_packets,
                    out.srv_lost_packets
                );
            }
        }
        println!(
            "[Phase 10 UDP loss={:.1}%] DL={loss_len}B {:.2} Mbps | proxy_dropped={} | cli_lost={:?} | srv_lost={:?} | corruption=0",
            f64::from(loss_permille) / 10.0,
            out.mbps,
            out.proxy_dropped,
            out.cli_lost_packets,
            out.srv_lost_packets
        );
    }

    // Low-3: Wait for end-to-end connection readiness BEFORE starting the 25 ms transfer timer,
    // and assert the exact transfer-phase budget exhaustion error variant (never accepting a
    // connect-phase timeout or arbitrary timeout substring).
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
        verify_conn_ready_before_budget: true,
    })
    .await;
    let err = exhausted
        .expect_err("exceeded timeout budget must return explicit Err, never silent success");
    assert!(
        is_transfer_budget_exceeded(&err),
        "exceeded 25ms transfer budget after connection readiness must report QuicTransferError::TransferBudgetExceeded (Transfer phase), got: {err}"
    );
    assert!(
        matches!(
            err,
            QuicTransferError::TransferBudgetExceeded {
                phase: QuicTransferPhase::Transfer,
                budget,
                ..
            } if budget == Duration::from_millis(25)
        ),
        "expected exact 25ms TransferBudgetExceeded variant, got: {err:?}"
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
// TEST 6: REALITY/L2 HTTP Scenarios (POST 8 MiB, GET 16 MiB, 4 MiB Boundaries,
// Close / Keep-Alive / Write-FIN + Delayed Reply, Concurrent Probes & Failure
// Classification) (P2 & M15)
// ============================================================================

#[tokio::test]
async fn phase10_reality_l2_http_scenarios_boundaries_and_probes() {
    let metrics = Arc::new(ActiveStreamMetricsSink::default());
    let env = spawn_reality_env_with_metrics(metrics.clone()).await;
    let http = ControlledHttpServer::start(ControlledServerConfig::default())
        .await
        .unwrap();
    let proxy = PipelinedTcpProxy::start(
        env.server_addr,
        LinkEmulationConfig::with_rtt(Duration::from_millis(8)),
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

    // 1. Exact POST 8 MiB and GET 16 MiB smoke through REALITY/L2 with concurrent probes.
    {
        let probes = RealityTunnelProbeRunner::spawn(
            tunnel.clone(),
            http.local_addr(),
            Duration::from_millis(60),
            Duration::from_secs(10),
            "post8m".into(),
        );
        let (mbps_post8, lost, dup) = run_reality_http_post_verified(
            &tunnel,
            &http,
            "p10-smoke-post-8mib",
            8 * MIB,
            0x1090_0001,
        )
        .await;
        let probe_rep = probes.stop().await;
        let max_probe = probe_rep
            .ensure_healthy("POST 8 MiB concurrent probe")
            .unwrap();
        assert_eq!(lost, 0);
        assert_eq!(dup, 0);
        wait_active_streams_zero(&metrics, "smoke_post_8mib").await;
        println!(
            "[Phase 10 L2 HTTP smoke] POST 8MiB={mbps_post8:.2} Mbps | probes_ok={} max_probe={max_probe:.1}ms",
            probe_rep.ok
        );
    }
    {
        let probes = RealityTunnelProbeRunner::spawn(
            tunnel.clone(),
            http.local_addr(),
            Duration::from_millis(60),
            Duration::from_secs(10),
            "get16m".into(),
        );
        let (mbps_get16, lost, dup) = run_reality_http_get_verified(
            &tunnel,
            &http,
            "p10-smoke-get-16mib",
            16 * MIB,
            0x1090_0002,
        )
        .await;
        let probe_rep = probes.stop().await;
        let max_probe = probe_rep
            .ensure_healthy("GET 16 MiB concurrent probe")
            .unwrap();
        assert_eq!(lost, 0);
        assert_eq!(dup, 0);
        wait_active_streams_zero(&metrics, "smoke_get_16mib").await;
        println!(
            "[Phase 10 L2 HTTP smoke] GET 16MiB={mbps_get16:.2} Mbps | probes_ok={} max_probe={max_probe:.1}ms",
            probe_rep.ok
        );
    }

    // 2. Exact boundary sizes over REALITY/L2 HTTP (4 MiB - 128 KiB, 4 MiB - 1, 4 MiB, 4 MiB + 1)
    //    continuously checking chunk order, exact byte length, content pattern, and 0 lost/dup.
    let boundary_sizes = [
        ("4MiB-128KiB", 4 * MIB - 128 * KIB),
        ("4MiB-1", 4 * MIB - 1),
        ("4MiB", 4 * MIB),
        ("4MiB+1", 4 * MIB + 1),
    ];
    assert_eq!(boundary_sizes[0].1, 4_063_232);
    for (idx, (tag, size)) in boundary_sizes.into_iter().enumerate() {
        let seed_get = 0x1091_0000 + (idx as u64) * 2;
        let seed_post = seed_get + 1;
        let (_, lg, dg) = run_reality_http_get_verified(
            &tunnel,
            &http,
            &format!("p10-bnd-get-{idx}"),
            size,
            seed_get,
        )
        .await;
        assert_eq!(lg, 0, "GET boundary {tag} ({size}B) lost bytes");
        assert_eq!(dg, 0, "GET boundary {tag} ({size}B) dup bytes");
        wait_active_streams_zero(&metrics, &format!("bnd_get_{tag}")).await;

        let (_, lp, dp) = run_reality_http_post_verified(
            &tunnel,
            &http,
            &format!("p10-bnd-post-{idx}"),
            size,
            seed_post,
        )
        .await;
        assert_eq!(lp, 0, "POST boundary {tag} ({size}B) lost bytes");
        assert_eq!(dp, 0, "POST boundary {tag} ({size}B) dup bytes");
        wait_active_streams_zero(&metrics, &format!("bnd_post_{tag}")).await;
    }

    // 3. Normal Connection: close, Connection: keep-alive reuse (GET + POST + GET on ONE stream),
    //    and client write-FIN followed by delayed server response with concurrent probes.
    {
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, mut app) = tokio::io::duplex(128 * KIB);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });
        let mut carry = Vec::new();

        // Keep-alive request 1: GET
        let req1 = "GET /bytes?n=131072&mode=keepalive&seed=9101 HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p10-l2-ka-1\r\nConnection: keep-alive\r\n\r\n";
        app.write_all(req1.as_bytes()).await.unwrap();
        let (l1, d1) = read_http_response_exact(&mut app, &mut carry, 128 * KIB, 9101, false).await;
        assert_eq!((l1, d1), (0, 0));
        assert_eq!(metrics.active(), 1);

        // Keep-alive request 2: POST on the SAME reused stream
        let post_len = 96 * KIB + 17;
        let post_body = DeterministicPattern::new(9102).generate(0, post_len);
        let req2 = format!(
            "POST /verify?reply_bytes=4096&seed=9102 HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p10-l2-ka-2\r\nContent-Length: {post_len}\r\nConnection: keep-alive\r\n\r\n"
        );
        app.write_all(req2.as_bytes()).await.unwrap();
        app.write_all(&post_body).await.unwrap();
        let (l2, d2) =
            read_http_response_exact(&mut app, &mut carry, 4096, 9102 ^ 0x5555_AAAA, false).await;
        assert_eq!((l2, d2), (0, 0));
        let tr = http.trace_by_req_id("p10-l2-ka-2").unwrap();
        assert_eq!(tr.confirmed_post_bytes, post_len as u64);
        assert!(tr.post_pattern_ok);
        assert_eq!(metrics.active(), 1);

        // Keep-alive request 3: final Connection: close
        let req3 = "GET /bytes?n=65536&mode=close&seed=9103 HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p10-l2-ka-3\r\nConnection: close\r\n\r\n";
        app.write_all(req3.as_bytes()).await.unwrap();
        app.shutdown().await.unwrap();
        let (l3, d3) = read_http_response_exact(&mut app, &mut carry, 64 * KIB, 9103, true).await;
        assert_eq!((l3, d3), (0, 0));
        pump_task.await.unwrap().unwrap();
        wait_active_streams_zero(&metrics, "l2_keepalive_reuse_get_post_get").await;
    }

    // Client write-FIN followed by delayed large server response with concurrent probes.
    {
        let probes = RealityTunnelProbeRunner::spawn(
            tunnel.clone(),
            http.local_addr(),
            Duration::from_millis(40),
            Duration::from_secs(5),
            "write-fin-delayed".into(),
        );
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, mut app) = tokio::io::duplex(128 * KIB);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

        let post_len = 128 * KIB + 31;
        let reply_len = 256 * KIB + 19;
        let seed = 9104u64;
        let body = DeterministicPattern::new(seed).generate(0, post_len);
        let hdr = format!(
            "POST /verify?reply_bytes={reply_len}&delay_ms=140&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p10-l2-write-fin\r\nContent-Length: {post_len}\r\nConnection: close\r\n\r\n"
        );
        app.write_all(hdr.as_bytes()).await.unwrap();
        app.write_all(&body).await.unwrap();
        app.shutdown().await.unwrap();

        let mut carry = Vec::new();
        let (lost, dup) =
            read_http_response_exact(&mut app, &mut carry, reply_len, seed ^ 0x5555_AAAA, true)
                .await;
        assert_eq!((lost, dup), (0, 0));
        pump_task.await.unwrap().unwrap();
        let probe_rep = probes.stop().await;
        let max_probe = probe_rep
            .ensure_healthy("write-FIN delayed reply probe")
            .unwrap();
        assert!(
            probe_rep.ok >= 2,
            "probes must continue firing during delayed server reply, got ok={}",
            probe_rep.ok
        );
        let tr = http.trace_by_req_id("p10-l2-write-fin").unwrap();
        assert_eq!(tr.confirmed_post_bytes, post_len as u64);
        assert!(tr.post_pattern_ok);
        wait_active_streams_zero(&metrics, "l2_write_fin_delayed").await;
        println!(
            "[Phase 10 L2 write-FIN+delay] probes_ok={} max_probe={max_probe:.1}ms",
            probe_rep.ok
        );
    }

    // 4. Concurrent latency probes throughout a full transfer INCLUDING a mid-transfer & tail stall.
    {
        let probes = RealityTunnelProbeRunner::spawn(
            tunnel.clone(),
            http.local_addr(),
            Duration::from_millis(40),
            Duration::from_secs(5),
            "tail-stall".into(),
        );
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, app) = tokio::io::duplex(128 * KIB);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

        let t0 = Instant::now();
        let res = run_diagnostic_get_with_options(
            app,
            "p10-stall-tail-ok",
            "/bytes?n=262144&mode=close&seed=9105&stall_after=131072&stall_ms=220&tail_delay_ms=120",
            262_144,
            9105,
            ReadMode::PerChunk,
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(10),
            t0,
            DiagnosticGetOptions::default(),
        )
        .await;
        pump_task.await.unwrap().unwrap();
        let probe_rep = probes.stop().await;
        let max_probe = probe_rep
            .ensure_healthy("stall/tail concurrent probe")
            .unwrap();
        assert!(res.pattern_ok, "stall/tail transfer failed: {res:?}");
        assert_eq!(res.failure_kind, None);
        assert!(
            probe_rep.ok >= 3,
            "concurrent probes must continue throughout stall/tail interval (ok={})",
            probe_rep.ok
        );
        wait_active_streams_zero(&metrics, "l2_stall_tail_probes").await;
        println!(
            "[Phase 10 L2 stall+tail] bytes={} probes_ok={} max_probe={max_probe:.1}ms",
            res.actual_recv_bytes, probe_rep.ok
        );
    }

    // 5. Distinguish absolute deadline, idle-without-bytes, response-limit, and read-error
    //    through the REALITY/L2 path.
    let run_classified_get = |req_id: &'static str,
                              path: String,
                              expected: u64,
                              seed: u64,
                              op_timeout: Duration,
                              deadline_in: Duration,
                              opts: DiagnosticGetOptions| {
        let tunnel = tunnel.clone();
        let http_addr = http.local_addr();
        async move {
            let mut stream = tunnel.open(&http_addr.to_string()).await.unwrap();
            let (client_end, app) = tokio::io::duplex(64 * KIB);
            let counters = Arc::new(ByteCounters::new());
            let t0 = Instant::now();
            let mut get_task = tokio::spawn(async move {
                run_diagnostic_get_with_options(
                    app,
                    req_id,
                    &path,
                    expected,
                    seed,
                    ReadMode::PerChunk,
                    op_timeout,
                    Instant::now() + deadline_in,
                    t0,
                    opts,
                )
                .await
            });
            let res = tokio::select! {
                res = &mut get_task => {
                    let _ = stream.reset().await;
                    res.unwrap()
                }
                _ = pump(client_end, stream.as_mut(), counters) => {
                    let _ = stream.reset().await;
                    get_task.await.unwrap()
                }
            };
            drop(stream);
            res
        }
    };

    // 5a. IdleWithoutBytes
    let idle_res = run_classified_get(
        "p10-cls-idle",
        "/bytes?n=131072&seed=9201&stall_after=16384&stall_ms=600".into(),
        131_072,
        9201,
        Duration::from_millis(100),
        Duration::from_secs(5),
        DiagnosticGetOptions::default(),
    )
    .await;
    assert_eq!(
        idle_res.failure_kind,
        Some(TransferFailureKind::IdleWithoutBytes),
        "expected IdleWithoutBytes over L2, got {idle_res:?}"
    );
    wait_active_streams_zero(&metrics, "l2_cls_idle").await;

    // 5b. AbsoluteDeadline
    let deadline_res = run_classified_get(
        "p10-cls-deadline",
        "/bytes?n=131072&seed=9202&stall_after=16384&stall_ms=600".into(),
        131_072,
        9202,
        Duration::from_secs(5),
        Duration::from_millis(120),
        DiagnosticGetOptions::default(),
    )
    .await;
    assert_eq!(
        deadline_res.failure_kind,
        Some(TransferFailureKind::AbsoluteDeadline),
        "expected AbsoluteDeadline over L2, got {deadline_res:?}"
    );
    wait_active_streams_zero(&metrics, "l2_cls_deadline").await;

    // 5c. ResponseLimit (client max_response_bytes + server HTTP 429)
    let limit_res = run_classified_get(
        "p10-cls-limit",
        "/bytes?n=65536&seed=9203".into(),
        65_536,
        9203,
        Duration::from_secs(2),
        Duration::from_secs(5),
        DiagnosticGetOptions {
            max_response_bytes: Some(16_384),
            keep_alive: false,
        },
    )
    .await;
    assert_eq!(
        limit_res.failure_kind,
        Some(TransferFailureKind::ResponseLimit),
        "expected ResponseLimit over L2, got {limit_res:?}"
    );
    wait_active_streams_zero(&metrics, "l2_cls_limit").await;

    http.set_force_429(true);
    let r429 = run_classified_get(
        "p10-cls-429",
        "/bytes?n=1024&seed=9204".into(),
        1024,
        9204,
        Duration::from_secs(2),
        Duration::from_secs(5),
        DiagnosticGetOptions::default(),
    )
    .await;
    assert_eq!(r429.status_code, Some(429));
    assert_eq!(r429.failure_kind, Some(TransferFailureKind::ResponseLimit));
    http.set_force_429(false);
    wait_active_streams_zero(&metrics, "l2_cls_429").await;

    // 5d. ReadError (premature EOF after partial body)
    let read_err_res = run_classified_get(
        "p10-cls-read-err",
        "/bytes?n=65536&seed=9205&drop_after=16384".into(),
        65_536,
        9205,
        Duration::from_secs(2),
        Duration::from_secs(5),
        DiagnosticGetOptions::default(),
    )
    .await;
    assert_eq!(
        read_err_res.failure_kind,
        Some(TransferFailureKind::ReadError),
        "expected ReadError over L2, got {read_err_res:?}"
    );
    wait_active_streams_zero(&metrics, "l2_cls_read_err").await;

    // Tunnel remains healthy after all failure classification tests.
    run_reality_http_probe(&tunnel, &http, "p10-l2-post-cls-probe").await;
    wait_active_streams_zero(&metrics, "l2_post_cls_probe").await;

    drop(tunnel);
    proxy.shutdown().await;
    http.shutdown().await;
}

// ============================================================================
// TEST 7: Real Cross-Binary (OLD 1632a9c0 <-> NEW) 4-Combination Matrix (M15)
// ============================================================================

struct ChildProcessGuard {
    child: std::process::Child,
    stderr_path: std::path::PathBuf,
}

impl ChildProcessGuard {
    fn spawn(bin: &str, args: &[&str], stderr_path: std::path::PathBuf) -> Result<Self, String> {
        let stderr_file = std::fs::File::create(&stderr_path)
            .map_err(|e| format!("create stderr log {}: {e}", stderr_path.display()))?;
        let child = std::process::Command::new(bin)
            .args(args)
            .env("RUST_LOG", "info,leshiy_core=debug")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::from(stderr_file))
            .spawn()
            .map_err(|e| format!("spawn {bin} {args:?}: {e}"))?;
        Ok(Self { child, stderr_path })
    }

    fn stop_and_read_stderr(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn reserve_free_tcp_port() -> (std::net::TcpListener, u16) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

async fn spawn_tls_dest_for_cross_binary() -> (String, JoinHandle<()>) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["www.example.com".to_string()]).unwrap();
    let cert_der: CertificateDer<'static> = cert.into();
    let key_der: PrivateKeyDer<'static> =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let tls_cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acc = TlsAcceptor::from(Arc::new(tls_cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let a = acc.clone();
            tokio::spawn(async move {
                let _ = a.accept(s).await;
            });
        }
    });
    (addr, task)
}

fn enable_private_egress_in_toml(cfg_path: &std::path::Path) {
    let text = std::fs::read_to_string(cfg_path).expect("read generated server.toml");
    let patched = if text.contains("allow_private_egress") {
        text.replace(
            "allow_private_egress = false",
            "allow_private_egress = true",
        )
    } else {
        format!("{}\nallow_private_egress = true\n", text.trim_end())
    };
    std::fs::write(cfg_path, patched).expect("write patched server.toml");
}

async fn wait_tcp_ready(addr: &str, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!(
        "TCP listener {addr} did not become ready within {timeout:?}"
    ))
}

async fn socks5_connect_stream(socks_addr: &str, target: SocketAddr) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect(socks_addr)
        .await
        .map_err(|e| format!("socks connect {socks_addr}: {e}"))?;
    let _ = s.set_nodelay(true);
    s.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| format!("socks greeting: {e}"))?;
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel)
        .await
        .map_err(|e| format!("socks method reply: {e}"))?;
    if sel != [0x05, 0x00] {
        return Err(format!("unexpected socks method selection: {sel:?}"));
    }
    let target_str = target.to_string();
    let (h, p) = target_str.rsplit_once(':').unwrap();
    let hb = h.as_bytes();
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.extend_from_slice(&p.parse::<u16>().unwrap().to_be_bytes());
    s.write_all(&req)
        .await
        .map_err(|e| format!("socks CONNECT write: {e}"))?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)
        .await
        .map_err(|e| format!("socks CONNECT reply: {e}"))?;
    if rep[1] != 0 {
        return Err(format!("socks CONNECT failed with REP={}", rep[1]));
    }
    Ok(s)
}

async fn wait_socks5_ready(
    socks_addr: &str,
    http_addr: SocketAddr,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match socks5_connect_stream(socks_addr, http_addr).await {
            Ok(mut s) => {
                let req = b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
                if s.write_all(req).await.is_ok() {
                    let mut resp = Vec::new();
                    if tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
                        .await
                        .is_ok_and(|r| r.is_ok())
                        && String::from_utf8_lossy(&resp).ends_with("\r\n\r\nok")
                    {
                        return Ok(());
                    }
                }
            }
            Err(e) => last_err = e,
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!(
        "SOCKS5 proxy {socks_addr} did not become ready within {timeout:?} (last_err={last_err})"
    ))
}

async fn run_socks_http_get_verified(
    socks_addr: &str,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
    keep_alive: bool,
) -> f64 {
    let mut s = socks5_connect_stream(socks_addr, http.local_addr())
        .await
        .unwrap();
    let mode = if keep_alive { "keepalive" } else { "close" };
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let t0 = Instant::now();
    let req = format!(
        "GET /bytes?n={body_len}&mode={mode}&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nConnection: {conn_hdr}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut carry = Vec::new();
    let (lost, dup) =
        read_http_response_exact_io(&mut s, &mut carry, body_len, seed, !keep_alive).await;
    let dur = t0.elapsed();
    assert_eq!(
        (lost, dup),
        (0, 0),
        "SOCKS GET {req_id} (keep_alive={keep_alive}) lost={lost} dup={dup}"
    );
    let tr = http.trace_by_req_id(req_id).unwrap();
    assert_eq!(tr.status_code, 200);
    assert_eq!(tr.sent_body_bytes, body_len as u64);
    (body_len as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0)
}

#[allow(clippy::too_many_arguments)]
async fn run_socks_http_post_verified(
    socks_addr: &str,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
    shutdown_write_early: bool,
    keep_alive: bool,
    reply_bytes: usize,
    delay_ms: u64,
) {
    let mut s = socks5_connect_stream(socks_addr, http.local_addr())
        .await
        .unwrap();
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let hdr = format!(
        "POST /verify?reply_bytes={reply_bytes}&delay_ms={delay_ms}&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nContent-Length: {body_len}\r\nConnection: {conn_hdr}\r\n\r\n"
    );
    s.write_all(hdr.as_bytes()).await.unwrap();
    let pat = DeterministicPattern::new(seed);
    let mut buf = vec![0u8; STREAM_CHUNK];
    let mut sent = 0usize;
    while sent < body_len {
        let n = buf.len().min(body_len - sent);
        pat.fill(sent as u64, &mut buf[..n]);
        s.write_all(&buf[..n]).await.unwrap();
        sent += n;
    }
    if shutdown_write_early {
        s.shutdown().await.unwrap();
    }
    let mut carry = Vec::new();
    let (lost, dup) = read_http_response_exact_io(
        &mut s,
        &mut carry,
        reply_bytes,
        seed ^ 0x5555_AAAA,
        !keep_alive,
    )
    .await;
    assert_eq!(
        (lost, dup),
        (0, 0),
        "SOCKS POST {req_id} lost={lost} dup={dup}"
    );
    let tr = http.trace_by_req_id(req_id).unwrap();
    assert_eq!(tr.status_code, 200);
    assert_eq!(tr.confirmed_post_bytes, body_len as u64);
    assert!(
        tr.post_pattern_ok,
        "POST {req_id} server pattern check failed"
    );
}

fn assert_clean_binary_stderr(label: &str, role: &str, stderr: &str) {
    let lower = stderr.to_ascii_lowercase();
    for forbidden in [
        "panicked at",
        "unknown frame",
        "protocol error",
        "unsupported frame",
    ] {
        assert!(
            !lower.contains(forbidden),
            "{label} ({role}) stderr contained forbidden error pattern '{forbidden}':\n{stderr}"
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CrossBinaryIdentity {
    path: std::path::PathBuf,
    canonical_path: std::path::PathBuf,
    sha256_hex: String,
    sha256_prefix: String,
    version: String,
    commit_sha: Option<String>,
    expected_commit_sha: Option<String>,
    commit_sha_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct CrossBinaryRoleManifest {
    role: String,
    path: String,
    canonical_path: String,
    sha256_hex: String,
    version: String,
    commit_sha: Option<String>,
    expected_commit_sha: Option<String>,
    commit_sha_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct CrossBinaryPairManifest {
    pair: String,
    client_role: String,
    server_role: String,
    client_sha256_hex: String,
    server_sha256_hex: String,
    client_version: String,
    server_version: String,
    client_probe_half_close: bool,
    client_probe_init_window_bytes: usize,
    client_probe_flags_hex: String,
    client_probe_flags: Vec<String>,
    server_probe_half_close: bool,
    server_probe_init_window_bytes: usize,
    server_probe_flags_hex: String,
    server_probe_flags: Vec<String>,
    pair_negotiated_source: String,
    pair_effective_half_close: bool,
    pair_effective_init_window_bytes: usize,
    pair_effective_flags_hex: String,
    pair_effective_flags: Vec<String>,
    get_2mib_keepalive_mbps: f64,
    close_2mib_verdict: String,
    close_2mib_received_bytes: u64,
    close_2mib_lost_bytes: u64,
    close_2mib_dup_bytes: u64,
    close_2mib_mbps: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct CrossBinaryProvenanceManifest {
    schema_version: u32,
    transport_scope: String,
    old_binary: CrossBinaryRoleManifest,
    new_binary: CrossBinaryRoleManifest,
    pairs: Vec<CrossBinaryPairManifest>,
}

fn format_capability_names(mask: u64) -> Vec<String> {
    let mut names = Vec::new();
    for (bit, name) in [
        (CAP_DATAGRAM, "CAP_DATAGRAM"),
        (CAP_KEEPALIVE, "CAP_KEEPALIVE"),
        (CAP_FLOWCONTROL, "CAP_FLOWCONTROL"),
        (CAP_ICMP, "CAP_ICMP"),
        (CAP_IDLE_TOLERANCE, "CAP_IDLE_TOLERANCE"),
        (CAP_EARLY_PADDING, "CAP_EARLY_PADDING"),
        (CAP_QOS_VIP, "CAP_QOS_VIP"),
        (CAP_SESSION_RESUME, "CAP_SESSION_RESUME"),
        (CAP_MICRO_POOL, "CAP_MICRO_POOL"),
        (CAP_HALF_CLOSE, "CAP_HALF_CLOSE"),
        (CAP_EXTENDED_WINDOW, "CAP_EXTENDED_WINDOW"),
    ] {
        if mask & bit != 0 {
            names.push(name.to_string());
        }
    }
    names
}

fn negotiate_observed_pair(
    client_hello: &Hello,
    server_hello: &Hello,
) -> Result<(bool, usize, u64), String> {
    let negotiated = negotiate(client_hello, server_hello)
        .map_err(|e| format!("observed Hello negotiation failed: {e}"))?;
    let caps = negotiated.capabilities;
    let half_close = (caps & CAP_HALF_CLOSE) != 0;
    let init_window = if (caps & CAP_EXTENDED_WINDOW) != 0 {
        EXTENDED_INIT_WINDOW
    } else {
        LEGACY_INIT_WINDOW
    };
    Ok((half_close, init_window, caps))
}

async fn recv_hello_frame<R: FrameRead>(reader: &mut R) -> Result<Hello, String> {
    for _ in 0..8 {
        let frame = tokio::time::timeout(Duration::from_secs(10), reader.read_frame())
            .await
            .map_err(|_| "timed out waiting for peer Hello frame".to_string())?
            .map_err(|e| format!("failed reading peer Hello frame: {e}"))?;
        let bt = base_type(frame.ftype);
        if bt == FrameType::Hello as u8 {
            return Hello::decode(&frame.payload)
                .map_err(|e| format!("failed decoding peer Hello frame: {e}"));
        } else if bt == FrameType::Padding as u8 {
            continue;
        } else {
            return Err(format!(
                "expected Hello frame during wire probe, got base_type={bt} (raw=0x{:02x})",
                frame.ftype
            ));
        }
    }
    Err("exceeded maximum non-Hello frames before peer Hello".into())
}

async fn probe_server_wire_hello(
    srv_addr: &str,
    client_auth: &ClientAuthConfig,
) -> Result<Hello, String> {
    let sock = TcpStream::connect(srv_addr)
        .await
        .map_err(|e| format!("wire probe connect to {srv_addr}: {e}"))?;
    let _ = sock.set_nodelay(true);
    let (cr, mut cw) = sock.into_split();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let (ch, ephem, mlkem_dk) =
        build_authed_client_hello(&Profile::chrome_classic(), client_auth, now);
    let shared = Zeroizing::new(
        StaticSecret::from(*ephem)
            .diffie_hellman(&PublicKey::from(client_auth.server_public))
            .to_bytes(),
    );
    let random = extract_client_hello_fields(&ch)
        .map_err(|e| format!("extract probe ClientHello fields: {e}"))?
        .random;
    let auth_key = derive_auth_key(&shared, &random);
    write_client_hello_desync(&mut cw, &ch, &client_auth.sni, DesyncMode::Off)
        .await
        .map_err(|e| format!("write probe ClientHello: {e}"))?;
    let (session, r, w) = establish_client(cr, cw, &ch, &ephem, &auth_key, &mlkem_dk)
        .await
        .map_err(|e| format!("probe REALITY client handshake failed: {e}"))?;
    let (mut tr, mut tw) = into_transport(&session, Role::Client, r, w);
    let hello_frame = Frame {
        stream_id: 0,
        ftype: FrameType::Hello as u8,
        payload: Bytes::from(hello_extended().encode()),
    };
    tw.write_frame(&hello_frame)
        .await
        .map_err(|e| format!("send probe client Hello: {e}"))?;
    recv_hello_frame(&mut tr).await
}

async fn probe_client_wire_hello(
    cli_bin: &str,
    dest_addr: &str,
    probe_dir: &std::path::Path,
) -> Result<Hello, String> {
    let sni = "www.example.com";
    let server_static = [0x5Au8; 32];
    let server_public = PublicKey::from(&StaticSecret::from(server_static)).to_bytes();
    let short_id = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let scfg = ServerAuthConfig {
        static_secret: Zeroizing::new(server_static),
        server_names: HashSet::from([sni.to_string()]),
        short_ids: HashSet::from([short_id]),
        max_time_diff: Duration::from_secs(120),
        dest: dest_addr.to_string(),
        dest_by_sni: Default::default(),
        mtproxy: None,
    };
    let cert = ServerCert::generate();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind client-probe listener: {e}"))?;
    let listen_addr = listener.local_addr().unwrap().to_string();
    let probe_uri = format_reality_uri(&server_public, &listen_addr, sni, &short_id);
    let (socks_l, socks_port) = reserve_free_tcp_port();
    drop(socks_l);
    let socks_addr = format!("127.0.0.1:{socks_port}");

    let dest_addr_owned = dest_addr.to_string();
    let accept_task: JoinHandle<Result<Hello, String>> = tokio::spawn(async move {
        let (mut client, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
            .await
            .map_err(|_| {
                "timed out waiting for client binary to connect to wire probe".to_string()
            })?
            .map_err(|e| format!("client-probe accept: {e}"))?;
        let _ = client.set_nodelay(true);
        let (ch_payload, raw_wire) = tokio::time::timeout(
            Duration::from_secs(10),
            read_client_hello_message(&mut client),
        )
        .await
        .map_err(|_| "timed out reading ClientHello from client binary".to_string())?
        .map_err(|e| format!("read ClientHello from client binary: {e}"))?;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let auth_key = match classify_full(&ch_payload, &scfg, now_secs) {
            ClassificationFull::Authed { auth_key, .. } => auth_key,
            ClassificationFull::Unauthed => {
                return Err("client binary failed REALITY authentication on wire probe".into());
            }
        };
        let mut dest = TcpStream::connect(&dest_addr_owned)
            .await
            .map_err(|e| format!("connect probe dest {dest_addr_owned}: {e}"))?;
        dest.write_all(&raw_wire)
            .await
            .map_err(|e| format!("forward ClientHello to dest: {e}"))?;
        dest.flush()
            .await
            .map_err(|e| format!("flush dest ClientHello: {e}"))?;
        let dest_sh = tokio::time::timeout(Duration::from_secs(10), read_record(&mut dest))
            .await
            .map_err(|_| "timed out reading ServerHello from probe dest".to_string())?
            .map_err(|e| format!("read ServerHello from probe dest: {e}"))?;
        drop(dest);
        let (cr, cw) = tokio::io::split(client);
        let (session, r, w) =
            establish_server(cr, cw, &ch_payload, &dest_sh.payload, &auth_key, &cert)
                .await
                .map_err(|e| format!("probe REALITY server handshake failed: {e}"))?;
        let (mut tr, mut tw) = into_transport(&session, Role::Server, r, w);
        let _ = tw
            .send_new_session_ticket(DEFAULT_POST_HANDSHAKE_TICKETS)
            .await;
        let client_hello = recv_hello_frame(&mut tr).await?;
        let srv_reply = Frame {
            stream_id: 0,
            ftype: FrameType::Hello as u8,
            payload: Bytes::from(hello_extended().encode()),
        };
        let _ = tw.write_frame(&srv_reply).await;
        Ok(client_hello)
    });

    std::fs::create_dir_all(probe_dir)
        .map_err(|e| format!("create client probe dir {}: {e}", probe_dir.display()))?;
    let cli_proc = ChildProcessGuard::spawn(
        cli_bin,
        &[
            "client",
            "--uri",
            &probe_uri,
            "--socks",
            &socks_addr,
            "--transport",
            "tcp",
        ],
        probe_dir.join("client-wire-probe.stderr.log"),
    )?;
    let res = accept_task
        .await
        .map_err(|e| format!("client wire probe task join error: {e}"))?;
    let _ = cli_proc.stop_and_read_stderr();
    res
}

/// Extract a commit hex SHA (7..=40 hex chars) from a `--version` string such as
/// `leshiy 2.0.0-beta.1 (Leshiy-AEGIS (...), commit e3168a6a, built 2026-12-24)`.
/// Returns `None` for `"unknown"` or non-hex tokens.
fn extract_commit_sha_from_version(version: &str) -> Option<String> {
    let lower = version.to_ascii_lowercase();
    let idx = lower.find("commit ")?;
    let rest = &version[idx + "commit ".len()..];
    let token = rest
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ';' | ']'))
        .next()?
        .trim();
    if (7..=40).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn sha256_file_hex(path: &std::path::Path) -> Result<String, String> {
    use std::fmt::Write as _;
    use std::io::Read as _;

    let mut f = std::fs::File::open(path)
        .map_err(|e| format!("failed to open binary {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * KIB];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("failed to read binary {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn capture_binary_version(
    env_name: &str,
    canonical_path: &std::path::Path,
) -> Result<String, String> {
    let out = std::process::Command::new(canonical_path)
        .arg("--version")
        .output()
        .map_err(|e| {
            format!(
                "failed to execute {env_name} --version ({}): {e}",
                canonical_path.display()
            )
        })?;
    if !out.status.success() {
        return Err(format!(
            "{env_name} --version exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout_ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr_ver = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !stdout_ver.is_empty() {
        Ok(stdout_ver)
    } else if !stderr_ver.is_empty() {
        Ok(stderr_ver)
    } else {
        Err(format!("{env_name} --version produced empty output"))
    }
}

fn verify_expected_commit_sha(
    env_name: &str,
    role_label: &str,
    actual_commit: Option<&str>,
    expected_opt: Option<&str>,
) -> Result<(Option<String>, bool), String> {
    let Some(raw_expected) = expected_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, false));
    };
    if !(7..=40).contains(&raw_expected.len())
        || !raw_expected.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "{env_name} must be a 7..=40 char hex Git SHA, got {raw_expected:?}"
        ));
    }
    let exp_lc = raw_expected.to_ascii_lowercase();
    let Some(actual) = actual_commit else {
        return Err(format!(
            "{role_label} binary lacks an embedded commit SHA in --version, cannot verify {env_name}={exp_lc}"
        ));
    };
    let act_lc = actual.to_ascii_lowercase();
    if act_lc.starts_with(&exp_lc) || exp_lc.starts_with(&act_lc) {
        Ok((Some(exp_lc), true))
    } else {
        Err(format!(
            "{role_label} binary embedded commit SHA '{act_lc}' does not match {env_name}='{exp_lc}'"
        ))
    }
}

fn resolve_distinct_cross_binaries_with_expected(
    old_bin: Option<&str>,
    new_bin: Option<&str>,
    old_expected_sha: Option<&str>,
    new_expected_sha: Option<&str>,
) -> Result<(CrossBinaryIdentity, CrossBinaryIdentity), String> {
    let parse_existing_file = |env_name: &str,
                               raw_opt: Option<&str>|
     -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
        let raw = raw_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "{env_name} is missing or empty; set both LESHIY_OLD_BIN and LESHIY_NEW_BIN to distinct binaries"
                )
            })?;
        let path = std::path::PathBuf::from(raw);
        if !path.is_file() {
            return Err(format!("{env_name} does not exist or is not a file: {raw}"));
        }
        let canonical = std::fs::canonicalize(&path)
            .map_err(|e| format!("failed to canonicalize {env_name} ({raw}): {e}"))?;
        Ok((path, canonical))
    };

    let (old_path, old_canonical) = parse_existing_file("LESHIY_OLD_BIN", old_bin)?;
    let (new_path, new_canonical) = parse_existing_file("LESHIY_NEW_BIN", new_bin)?;

    if old_canonical == new_canonical {
        return Err(format!(
            "LESHIY_OLD_BIN and LESHIY_NEW_BIN point to the identical canonical path: {}",
            old_canonical.display()
        ));
    }

    let old_sha256 = sha256_file_hex(&old_canonical)?;
    let new_sha256 = sha256_file_hex(&new_canonical)?;
    if old_sha256 == new_sha256 {
        return Err(format!(
            "LESHIY_OLD_BIN ({}) and LESHIY_NEW_BIN ({}) have identical SHA-256 ({}); cross-binary test requires distinct OLD and NEW binaries",
            old_canonical.display(),
            new_canonical.display(),
            &old_sha256[..16]
        ));
    }

    let old_version = capture_binary_version("LESHIY_OLD_BIN", &old_canonical)?;
    let new_version = capture_binary_version("LESHIY_NEW_BIN", &new_canonical)?;
    let old_commit = extract_commit_sha_from_version(&old_version);
    let new_commit = extract_commit_sha_from_version(&new_version);
    if let (Some(oc), Some(nc)) = (&old_commit, &new_commit)
        && oc.eq_ignore_ascii_case(nc)
    {
        return Err(format!(
            "LESHIY_OLD_BIN and LESHIY_NEW_BIN report the identical commit SHA ({oc}); \
             cross-binary test requires two distinct git revisions (not debug/release builds of the same commit)"
        ));
    }

    let (old_expected_norm, old_verified) = verify_expected_commit_sha(
        "LESHIY_OLD_EXPECTED_SHA",
        "OLD",
        old_commit.as_deref(),
        old_expected_sha,
    )?;
    let (new_expected_norm, new_verified) = verify_expected_commit_sha(
        "LESHIY_NEW_EXPECTED_SHA",
        "NEW",
        new_commit.as_deref(),
        new_expected_sha,
    )?;

    Ok((
        CrossBinaryIdentity {
            path: old_path,
            canonical_path: old_canonical,
            sha256_prefix: old_sha256[..16].to_string(),
            sha256_hex: old_sha256,
            version: old_version,
            commit_sha: old_commit,
            expected_commit_sha: old_expected_norm,
            commit_sha_verified: old_verified,
        },
        CrossBinaryIdentity {
            path: new_path,
            canonical_path: new_canonical,
            sha256_prefix: new_sha256[..16].to_string(),
            sha256_hex: new_sha256,
            version: new_version,
            commit_sha: new_commit,
            expected_commit_sha: new_expected_norm,
            commit_sha_verified: new_verified,
        },
    ))
}

fn resolve_distinct_cross_binaries(
    old_bin: Option<&str>,
    new_bin: Option<&str>,
) -> Result<(CrossBinaryIdentity, CrossBinaryIdentity), String> {
    resolve_distinct_cross_binaries_with_expected(old_bin, new_bin, None, None)
}

#[derive(Clone, Debug, PartialEq)]
struct CloseGetObservation {
    expected_bytes: usize,
    received_bytes: u64,
    lost_bytes: u64,
    dup_bytes: u64,
    headers_ok: bool,
    prefix_pattern_ok: bool,
    exact_pattern_ok: bool,
    eof_clean: bool,
    mbps: f64,
    error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CloseGetVerdict {
    NewServerStrictZeroLoss,
    OldServerComplete,
    OldServerKnownTailTruncation {
        received_bytes: u64,
        lost_bytes: u64,
    },
}

impl CloseGetVerdict {
    fn as_str(&self) -> &'static str {
        match self {
            Self::NewServerStrictZeroLoss => "new_server_strict_zero_loss",
            Self::OldServerComplete => "old_server_complete",
            Self::OldServerKnownTailTruncation { .. } => "old_server_known_tail_truncation",
        }
    }
}

/// Strictly classify a `Connection: close` GET observation so:
/// 1. NEW servers (`srv_is_new == true`) ALWAYS require 0 lost bytes, 0 dup bytes, exact pattern,
///    clean EOF, and zero errors.
/// 2. OLD servers (`srv_is_new == false`) distinguish known pre-Phase-02 non-empty tail truncation
///    from genuine transport/header/EOF failures — NEVER allowing an empty-prefix EOF-before-headers
///    (0 received bytes) or read error/timeout to masquerade as a valid old-server prefix (M12).
fn classify_close_get_result(
    obs: &CloseGetObservation,
    srv_is_new: bool,
) -> Result<CloseGetVerdict, String> {
    if !obs.headers_ok {
        return Err(format!(
            "missing valid HTTP 200 response headers (must not masquerade as valid prefix): {obs:?}"
        ));
    }
    if obs.dup_bytes != 0 {
        return Err(format!(
            "duplicated bytes detected (dup={}): {obs:?}",
            obs.dup_bytes
        ));
    }
    if !obs.prefix_pattern_ok {
        return Err(format!("payload prefix invalid or corrupted: {obs:?}"));
    }
    if obs.expected_bytes > 0 && obs.received_bytes == 0 {
        return Err(format!(
            "empty body prefix (0/{} bytes received) rejected as transport failure: {obs:?}",
            obs.expected_bytes
        ));
    }
    if srv_is_new {
        if obs.error.is_none()
            && obs.exact_pattern_ok
            && obs.eof_clean
            && obs.lost_bytes == 0
            && obs.received_bytes == obs.expected_bytes as u64
        {
            Ok(CloseGetVerdict::NewServerStrictZeroLoss)
        } else {
            Err(format!(
                "NEW server must deliver 100% of Connection: close response cleanly with 0 loss: {obs:?}"
            ))
        }
    } else {
        if !obs.eof_clean {
            return Err(format!(
                "OLD server Connection: close did not terminate with clean EOF: {obs:?}"
            ));
        }
        if obs.lost_bytes == 0 && obs.exact_pattern_ok && obs.error.is_none() {
            Ok(CloseGetVerdict::OldServerComplete)
        } else if obs.lost_bytes > 0
            && obs.received_bytes > 0
            && obs.received_bytes.saturating_add(obs.lost_bytes) == obs.expected_bytes as u64
            && obs
                .error
                .as_deref()
                .is_some_and(|e| e.starts_with("truncated Connection: close body:"))
        {
            // M12: Cap allowed old-server known tail truncation so a 1-byte or severely
            // broken response can NEVER pass as "known old-server tail truncation".
            let min_required_received = (obs.expected_bytes as u64).div_ceil(2);
            let min_abs_floor = if obs.expected_bytes >= 2 * MIB {
                MIB as u64
            } else {
                0
            };
            let required_floor = min_required_received.max(min_abs_floor);
            if obs.received_bytes < required_floor {
                return Err(format!(
                    "OLD server truncation exceeded known tail-truncation envelope \
                     (received {}/{} bytes, minimum required {} bytes): {obs:?}",
                    obs.received_bytes, obs.expected_bytes, required_floor
                ));
            }
            Ok(CloseGetVerdict::OldServerKnownTailTruncation {
                received_bytes: obs.received_bytes,
                lost_bytes: obs.lost_bytes,
            })
        } else {
            Err(format!(
                "OLD server Connection: close failed outside known tail-truncation envelope: {obs:?}"
            ))
        }
    }
}

async fn observe_http_get_close_io<R>(
    app: &mut R,
    expected_body: usize,
    seed: u64,
    started_at: Instant,
) -> CloseGetObservation
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut tmp = vec![0u8; 32 * KIB];
    let mut carry = Vec::new();
    let hend = loop {
        if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match tokio::time::timeout(Duration::from_secs(30), app.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return CloseGetObservation {
                    expected_bytes: expected_body,
                    received_bytes: 0,
                    lost_bytes: expected_body as u64,
                    dup_bytes: 0,
                    headers_ok: false,
                    prefix_pattern_ok: false,
                    exact_pattern_ok: false,
                    eof_clean: false,
                    mbps: 0.0,
                    error: Some("unexpected EOF before HTTP response headers".into()),
                };
            }
            Ok(Ok(n)) => carry.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => {
                return CloseGetObservation {
                    expected_bytes: expected_body,
                    received_bytes: 0,
                    lost_bytes: expected_body as u64,
                    dup_bytes: 0,
                    headers_ok: false,
                    prefix_pattern_ok: false,
                    exact_pattern_ok: false,
                    eof_clean: false,
                    mbps: 0.0,
                    error: Some(format!("HTTP header read error: {e}")),
                };
            }
            Err(_) => {
                return CloseGetObservation {
                    expected_bytes: expected_body,
                    received_bytes: 0,
                    lost_bytes: expected_body as u64,
                    dup_bytes: 0,
                    headers_ok: false,
                    prefix_pattern_ok: false,
                    exact_pattern_ok: false,
                    eof_clean: false,
                    mbps: 0.0,
                    error: Some("HTTP header read timed out".into()),
                };
            }
        }
    };

    let header_str = String::from_utf8_lossy(&carry[..hend]).into_owned();
    if !header_str.starts_with("HTTP/1.1 200 OK") {
        return CloseGetObservation {
            expected_bytes: expected_body,
            received_bytes: 0,
            lost_bytes: expected_body as u64,
            dup_bytes: 0,
            headers_ok: false,
            prefix_pattern_ok: false,
            exact_pattern_ok: false,
            eof_clean: false,
            mbps: 0.0,
            error: Some(format!("unexpected HTTP status: {header_str}")),
        };
    }

    let rem = carry.split_off(hend);
    let mut ver = DeterministicPattern::new(seed).verifier();
    let mut remaining = expected_body;
    let mut extra_after_body = 0u64;
    if !rem.is_empty() {
        let take = rem.len().min(remaining);
        ver.feed(&rem[..take]);
        remaining -= take;
        extra_after_body += (rem.len() - take) as u64;
    }

    let mut read_err: Option<String> = None;
    let mut eof_clean = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(30), app.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                eof_clean = true;
                break;
            }
            Ok(Ok(n)) => {
                if remaining > 0 {
                    let take = n.min(remaining);
                    ver.feed(&tmp[..take]);
                    remaining -= take;
                    extra_after_body += (n - take) as u64;
                } else {
                    extra_after_body += n as u64;
                }
            }
            Ok(Err(e)) => {
                read_err = Some(format!("HTTP body read error: {e}"));
                break;
            }
            Err(_) => {
                read_err = Some("HTTP body read timed out".into());
                break;
            }
        }
    }

    let dur = started_at.elapsed();
    let received = ver.bytes_verified();
    let lost = (expected_body as u64).saturating_sub(received);
    let dup = received
        .saturating_sub(expected_body as u64)
        .saturating_add(extra_after_body);
    let prefix_pattern_ok = ver.first_mismatch().is_none() && (expected_body == 0 || received > 0);
    let exact_pattern_ok = ver.finish(expected_body as u64).is_ok() && dup == 0;
    let error = read_err.or_else(|| {
        if let Some((off, exp, got)) = ver.first_mismatch() {
            Some(format!(
                "pattern mismatch at offset {off}: expected 0x{exp:02x}, got 0x{got:02x}"
            ))
        } else if lost > 0 {
            Some(format!(
                "truncated Connection: close body: received {received}/{expected_body} bytes (lost {lost})"
            ))
        } else if dup > 0 {
            Some(format!("unexpected {dup} extra bytes after body"))
        } else {
            None
        }
    });
    let mbps = if dur.as_secs_f64() > 0.0 {
        (received as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0)
    } else {
        0.0
    };
    CloseGetObservation {
        expected_bytes: expected_body,
        received_bytes: received,
        lost_bytes: lost,
        dup_bytes: dup,
        headers_ok: true,
        prefix_pattern_ok,
        exact_pattern_ok,
        eof_clean,
        mbps,
        error,
    }
}

async fn observe_socks_http_get_close(
    socks_addr: &str,
    http: &ControlledHttpServer,
    req_id: &str,
    body_len: usize,
    seed: u64,
) -> CloseGetObservation {
    let mut s = match socks5_connect_stream(socks_addr, http.local_addr()).await {
        Ok(s) => s,
        Err(e) => {
            return CloseGetObservation {
                expected_bytes: body_len,
                received_bytes: 0,
                lost_bytes: body_len as u64,
                dup_bytes: 0,
                headers_ok: false,
                prefix_pattern_ok: false,
                exact_pattern_ok: false,
                eof_clean: false,
                mbps: 0.0,
                error: Some(e),
            };
        }
    };
    let t0 = Instant::now();
    let req = format!(
        "GET /bytes?n={body_len}&mode=close&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = s.write_all(req.as_bytes()).await {
        return CloseGetObservation {
            expected_bytes: body_len,
            received_bytes: 0,
            lost_bytes: body_len as u64,
            dup_bytes: 0,
            headers_ok: false,
            prefix_pattern_ok: false,
            exact_pattern_ok: false,
            eof_clean: false,
            mbps: 0.0,
            error: Some(format!("request write failed: {e}")),
        };
    }
    observe_http_get_close_io(&mut s, body_len, seed, t0).await
}

#[tokio::test]
async fn phase10_m15_cross_binary_identity_and_close_observer_verification() {
    let dir =
        std::env::temp_dir().join(format!("leshiy-phase10-m15-id-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Missing or empty env vars MUST fail explicitly (never silently skip/pass).
    assert!(resolve_distinct_cross_binaries(None, None).is_err());
    assert!(resolve_distinct_cross_binaries(Some(""), Some("/nonexistent")).is_err());
    assert!(resolve_distinct_cross_binaries(Some("/nonexistent/a"), None).is_err());

    let bin_a = dir.join("leshiy-old");
    let bin_a_copy = dir.join("leshiy-old-copy");
    let bin_b = dir.join("leshiy-new");
    std::fs::write(&bin_a, "#!/bin/sh\necho 'leshiy 1.9.0 (commit 1632a9c0)'\n").unwrap();
    std::fs::write(
        &bin_a_copy,
        "#!/bin/sh\necho 'leshiy 1.9.0 (commit 1632a9c0)'\n",
    )
    .unwrap();
    std::fs::write(&bin_b, "#!/bin/sh\necho 'leshiy 2.0.0 (commit f5fb2db)'\n").unwrap();

    // 2. Identical canonical path MUST be rejected.
    let same_path_err = resolve_distinct_cross_binaries(
        Some(bin_a.to_str().unwrap()),
        Some(bin_a.to_str().unwrap()),
    )
    .expect_err("identical canonical path must be rejected");
    assert!(
        same_path_err.contains("identical canonical path"),
        "unexpected error: {same_path_err}"
    );

    // 3. Distinct paths with identical bytes (same SHA-256) MUST be rejected.
    let same_hash_err = resolve_distinct_cross_binaries(
        Some(bin_a.to_str().unwrap()),
        Some(bin_a_copy.to_str().unwrap()),
    )
    .expect_err("identical SHA-256 binaries must be rejected");
    assert!(
        same_hash_err.contains("identical SHA-256"),
        "unexpected error: {same_hash_err}"
    );

    // 4. Distinct executable binaries capture --version + SHA-256 prefix cleanly on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in [&bin_a, &bin_b] {
            let mut perms = std::fs::metadata(p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(p, perms).unwrap();
        }
        let (old_id, new_id) = resolve_distinct_cross_binaries(
            Some(bin_a.to_str().unwrap()),
            Some(bin_b.to_str().unwrap()),
        )
        .expect("distinct executable binaries should verify cleanly");
        assert_eq!(old_id.version, "leshiy 1.9.0 (commit 1632a9c0)");
        assert_eq!(new_id.version, "leshiy 2.0.0 (commit f5fb2db)");
        assert_eq!(old_id.commit_sha.as_deref(), Some("1632a9c0"));
        assert_eq!(new_id.commit_sha.as_deref(), Some("f5fb2db"));
        assert_eq!(old_id.sha256_hex.len(), 64);
        assert_eq!(new_id.sha256_hex.len(), 64);
        assert_eq!(old_id.sha256_prefix.len(), 16);
        assert_eq!(new_id.sha256_prefix.len(), 16);
        assert_ne!(old_id.sha256_hex, new_id.sha256_hex);

        // Two distinct files built from the exact same commit SHA MUST be rejected (M12).
        let bin_same_commit = dir.join("leshiy-same-commit");
        std::fs::write(
            &bin_same_commit,
            "#!/bin/sh\n# different bytes\necho 'leshiy 2.0.0 (commit f5fb2db)'\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&bin_same_commit).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin_same_commit, perms).unwrap();
        let same_commit_err = resolve_distinct_cross_binaries(
            Some(bin_b.to_str().unwrap()),
            Some(bin_same_commit.to_str().unwrap()),
        )
        .expect_err("distinct binaries with identical commit SHA must be rejected");
        assert!(
            same_commit_err.contains("identical commit SHA"),
            "unexpected error: {same_commit_err}"
        );

        // M12: Optional LESHIY_OLD_EXPECTED_SHA / LESHIY_NEW_EXPECTED_SHA verification.
        let (v_old, v_new) = resolve_distinct_cross_binaries_with_expected(
            Some(bin_a.to_str().unwrap()),
            Some(bin_b.to_str().unwrap()),
            Some("1632a9c0deadbeefdeadbeefdeadbeefdeadbeef"),
            Some("f5fb2db"),
        )
        .expect("matching full/short expected SHAs must verify cleanly");
        assert!(v_old.commit_sha_verified);
        assert!(v_new.commit_sha_verified);

        assert!(
            resolve_distinct_cross_binaries_with_expected(
                Some(bin_a.to_str().unwrap()),
                Some(bin_b.to_str().unwrap()),
                Some("00000000"),
                None,
            )
            .is_err(),
            "mismatched LESHIY_OLD_EXPECTED_SHA must fail closed"
        );
        assert!(
            resolve_distinct_cross_binaries_with_expected(
                Some(bin_a.to_str().unwrap()),
                Some(bin_b.to_str().unwrap()),
                None,
                Some("not-hex!"),
            )
            .is_err(),
            "malformed LESHIY_NEW_EXPECTED_SHA must fail closed"
        );

        let bin_unknown_commit = dir.join("leshiy-unknown-commit");
        std::fs::write(
            &bin_unknown_commit,
            "#!/bin/sh\necho 'leshiy 2.0.0 (commit unknown)'\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&bin_unknown_commit)
            .unwrap()
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin_unknown_commit, perms).unwrap();
        assert!(
            resolve_distinct_cross_binaries_with_expected(
                Some(bin_unknown_commit.to_str().unwrap()),
                Some(bin_b.to_str().unwrap()),
                Some("1632a9c0"),
                None,
            )
            .is_err(),
            "commit unknown binary must fail closed when LESHIY_OLD_EXPECTED_SHA is explicitly supplied"
        );
    }

    assert_eq!(
        extract_commit_sha_from_version(
            "leshiy 2.0.0-beta.1 (Leshiy-AEGIS (nIzE-666/leshiy-aegis), commit e3168a6a, built 2026-12-24)"
        )
        .as_deref(),
        Some("e3168a6a")
    );
    assert_eq!(
        extract_commit_sha_from_version("leshiy 2.0.0 (commit unknown, built 2026-12-24)"),
        None
    );

    // 5. Connection: close observer distinguishes complete delivery, genuine non-empty old-server
    //    truncation baseline, empty-prefix EOF-before-headers (M12), and corrupted bytes.
    let seed = 0x5150u64;
    let body = DeterministicPattern::new(seed).generate(0, 8192);
    let mut full_resp =
        b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n".to_vec();
    full_resp.extend_from_slice(&body);
    let full_obs =
        observe_http_get_close_io(&mut full_resp.as_slice(), 8192, seed, Instant::now()).await;
    assert!(
        full_obs.headers_ok
            && full_obs.exact_pattern_ok
            && full_obs.eof_clean
            && full_obs.error.is_none()
    );
    assert_eq!(
        (
            full_obs.received_bytes,
            full_obs.lost_bytes,
            full_obs.dup_bytes
        ),
        (8192, 0, 0)
    );
    assert_eq!(
        classify_close_get_result(&full_obs, true),
        Ok(CloseGetVerdict::NewServerStrictZeroLoss)
    );
    assert_eq!(
        classify_close_get_result(&full_obs, false),
        Ok(CloseGetVerdict::OldServerComplete)
    );

    // Empty EOF before HTTP headers MUST NEVER set prefix_pattern_ok=true or pass old-server check!
    let eof_before_hdrs =
        observe_http_get_close_io(&mut [].as_slice(), 8192, seed, Instant::now()).await;
    assert!(!eof_before_hdrs.headers_ok);
    assert!(!eof_before_hdrs.prefix_pattern_ok);
    assert!(!eof_before_hdrs.eof_clean);
    assert!(classify_close_get_result(&eof_before_hdrs, false).is_err());
    assert!(classify_close_get_result(&eof_before_hdrs, true).is_err());

    // Empty body right after HTTP 200 OK MUST also be rejected as a valid old-server prefix!
    let empty_body_resp =
        b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n".to_vec();
    let empty_body_obs =
        observe_http_get_close_io(&mut empty_body_resp.as_slice(), 8192, seed, Instant::now())
            .await;
    assert!(empty_body_obs.headers_ok);
    assert!(!empty_body_obs.prefix_pattern_ok);
    assert!(classify_close_get_result(&empty_body_obs, false).is_err());
    assert!(classify_close_get_result(&empty_body_obs, true).is_err());

    let mut trunc_resp =
        b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n".to_vec();
    trunc_resp.extend_from_slice(&body[..6144]);
    let trunc_obs =
        observe_http_get_close_io(&mut trunc_resp.as_slice(), 8192, seed, Instant::now()).await;
    assert!(trunc_obs.headers_ok);
    assert!(trunc_obs.prefix_pattern_ok);
    assert!(!trunc_obs.exact_pattern_ok);
    assert_eq!(
        (
            trunc_obs.received_bytes,
            trunc_obs.lost_bytes,
            trunc_obs.dup_bytes
        ),
        (6144, 2048, 0)
    );
    assert!(
        trunc_obs
            .error
            .as_deref()
            .is_some_and(|e| e.contains("truncated"))
    );
    // Strict separation: NEW server rejects truncation; OLD server classifies it explicitly as
    // OldServerKnownTailTruncation (distinct from OldServerComplete / NewServerStrictZeroLoss).
    assert!(classify_close_get_result(&trunc_obs, true).is_err());
    assert_eq!(
        classify_close_get_result(&trunc_obs, false),
        Ok(CloseGetVerdict::OldServerKnownTailTruncation {
            received_bytes: 6144,
            lost_bytes: 2048,
        })
    );

    let mut bad_resp = full_resp.clone();
    let last = bad_resp.len() - 1;
    bad_resp[last] ^= 0xFF;
    let bad_obs =
        observe_http_get_close_io(&mut bad_resp.as_slice(), 8192, seed, Instant::now()).await;
    assert!(!bad_obs.prefix_pattern_ok);
    assert!(!bad_obs.exact_pattern_ok);
    assert!(
        bad_obs
            .error
            .as_deref()
            .is_some_and(|e| e.contains("pattern mismatch"))
    );
    assert!(classify_close_get_result(&bad_obs, false).is_err());
    assert!(classify_close_get_result(&bad_obs, true).is_err());

    // M12: 1-byte body and <50% / <1 MiB on 2 MiB MUST NEVER pass as known old-server truncation!
    let mut one_byte_resp =
        b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n".to_vec();
    one_byte_resp.extend_from_slice(&body[..1]);
    let one_byte_obs =
        observe_http_get_close_io(&mut one_byte_resp.as_slice(), 8192, seed, Instant::now()).await;
    assert_eq!(one_byte_obs.received_bytes, 1);
    assert!(
        classify_close_get_result(&one_byte_obs, false).is_err(),
        "1-byte truncated body must NEVER pass as known old-server truncation"
    );

    let sub_half_2mib_obs = CloseGetObservation {
        expected_bytes: 2 * MIB,
        received_bytes: (MIB - 1) as u64,
        lost_bytes: (MIB + 1) as u64,
        dup_bytes: 0,
        headers_ok: true,
        prefix_pattern_ok: true,
        exact_pattern_ok: false,
        eof_clean: true,
        mbps: 5.0,
        error: Some("truncated Connection: close body: received 1048575/2097152 bytes".into()),
    };
    assert!(
        classify_close_get_result(&sub_half_2mib_obs, false).is_err(),
        "<50% (<1 MiB of 2 MiB) must be rejected even for old server"
    );
    let valid_old_tail_2mib_obs = CloseGetObservation {
        expected_bytes: 2 * MIB,
        received_bytes: 1_949_018,
        lost_bytes: (2 * MIB) as u64 - 1_949_018,
        dup_bytes: 0,
        headers_ok: true,
        prefix_pattern_ok: true,
        exact_pattern_ok: false,
        eof_clean: true,
        mbps: 8.5,
        error: Some("truncated Connection: close body: received 1949018/2097152 bytes".into()),
    };
    assert_eq!(
        classify_close_get_result(&valid_old_tail_2mib_obs, false),
        Ok(CloseGetVerdict::OldServerKnownTailTruncation {
            received_bytes: 1_949_018,
            lost_bytes: (2 * MIB) as u64 - 1_949_018,
        })
    );

    // M12: Verify observed Hello negotiation helper and live wire server Hello probe.
    let legacy_h = hello_legacy();
    let ext_h = hello_extended();
    let (hc_oo, win_oo, caps_oo) = negotiate_observed_pair(&legacy_h, &legacy_h).unwrap();
    assert!(!hc_oo && win_oo == LEGACY_INIT_WINDOW && (caps_oo & CAP_HALF_CLOSE) == 0);
    let (hc_on, win_on, _) = negotiate_observed_pair(&legacy_h, &ext_h).unwrap();
    assert!(!hc_on && win_on == LEGACY_INIT_WINDOW);
    let (hc_no, win_no, _) = negotiate_observed_pair(&ext_h, &legacy_h).unwrap();
    assert!(!hc_no && win_no == LEGACY_INIT_WINDOW);
    let (hc_nn, win_nn, caps_nn) = negotiate_observed_pair(&ext_h, &ext_h).unwrap();
    assert!(
        hc_nn
            && win_nn == EXTENDED_INIT_WINDOW
            && (caps_nn & CAP_HALF_CLOSE) != 0
            && (caps_nn & CAP_EXTENDED_WINDOW) != 0
    );

    let live_env =
        spawn_reality_env_with_metrics(Arc::new(ActiveStreamMetricsSink::default())).await;
    let wire_srv_hello =
        probe_server_wire_hello(&live_env.server_addr.to_string(), &live_env.client_auth)
            .await
            .expect("live wire server Hello probe should succeed");
    assert_ne!(wire_srv_hello.capabilities & CAP_HALF_CLOSE, 0);
    assert_ne!(wire_srv_hello.capabilities & CAP_EXTENDED_WINDOW, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Real cross-binary (`OLD` `1632a9c0` <-> `NEW`) 4-combination compatibility test harness (M15).
///
/// Set `LESHIY_OLD_BIN` (binary built at `1632a9c0`) and `LESHIY_NEW_BIN` (binary built at HEAD)
/// to execute all four real-binary pairs (`old/old`, `old/new`, `new/old`, `new/new`), verify
/// distinct binary identities (`--version` + SHA-256), wire-level capability & effective window
/// negotiation, `Connection: close` across all 4 pairs, half-close verification, and clean
/// rollback on the same server config.
///
/// Explicitly `#[ignore]`d so default CI accurately reports it as `ignored` rather than silently
/// passing as `ok`.
#[tokio::test]
#[ignore = "requires LESHIY_OLD_BIN and LESHIY_NEW_BIN"]
async fn phase10_cross_binary_old_new_4way_compatibility() {
    let old_bin_env = std::env::var("LESHIY_OLD_BIN").ok();
    let new_bin_env = std::env::var("LESHIY_NEW_BIN").ok();
    let old_expected_sha = std::env::var("LESHIY_OLD_EXPECTED_SHA").ok();
    let new_expected_sha = std::env::var("LESHIY_NEW_EXPECTED_SHA").ok();
    let (old_id, new_id) = resolve_distinct_cross_binaries_with_expected(
        old_bin_env.as_deref(),
        new_bin_env.as_deref(),
        old_expected_sha.as_deref(),
        new_expected_sha.as_deref(),
    )
    .unwrap_or_else(|e| panic!("cross-binary identity check failed: {e}"));
    let old_bin = old_id.canonical_path.to_str().unwrap().to_string();
    let new_bin = new_id.canonical_path.to_str().unwrap().to_string();

    assert!(
        new_id.commit_sha.is_some(),
        "LESHIY_NEW_BIN --version must embed a real git commit SHA (never 'commit unknown'): {:?}",
        new_id.version
    );

    println!(
        "[Phase 10 cross-binary provenance] OLD: role=old version={:?} commit={:?} expected_commit={:?} commit_verified={} sha256={} canonical_path={} path={}",
        old_id.version,
        old_id.commit_sha,
        old_id.expected_commit_sha,
        old_id.commit_sha_verified,
        old_id.sha256_hex,
        old_id.canonical_path.display(),
        old_id.path.display()
    );
    println!(
        "[Phase 10 cross-binary provenance] NEW: role=new version={:?} commit={:?} expected_commit={:?} commit_verified={} sha256={} canonical_path={} path={}",
        new_id.version,
        new_id.commit_sha,
        new_id.expected_commit_sha,
        new_id.commit_sha_verified,
        new_id.sha256_hex,
        new_id.canonical_path.display(),
        new_id.path.display()
    );

    let mut provenance_manifest = CrossBinaryProvenanceManifest {
        schema_version: 2,
        transport_scope: "L2_REALITY".into(),
        old_binary: CrossBinaryRoleManifest {
            role: "old".into(),
            path: old_id.path.display().to_string(),
            canonical_path: old_id.canonical_path.display().to_string(),
            sha256_hex: old_id.sha256_hex.clone(),
            version: old_id.version.clone(),
            commit_sha: old_id.commit_sha.clone(),
            expected_commit_sha: old_id.expected_commit_sha.clone(),
            commit_sha_verified: old_id.commit_sha_verified,
        },
        new_binary: CrossBinaryRoleManifest {
            role: "new".into(),
            path: new_id.path.display().to_string(),
            canonical_path: new_id.canonical_path.display().to_string(),
            sha256_hex: new_id.sha256_hex.clone(),
            version: new_id.version.clone(),
            commit_sha: new_id.commit_sha.clone(),
            expected_commit_sha: new_id.expected_commit_sha.clone(),
            commit_sha_verified: new_id.commit_sha_verified,
        },
        pairs: Vec::new(),
    };

    let tmp_root = std::env::temp_dir().join(format!("leshiy-phase10-xbin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).unwrap();

    let (dest_addr, dest_task) = spawn_tls_dest_for_cross_binary().await;
    let http = ControlledHttpServer::start(ControlledServerConfig::default())
        .await
        .unwrap();

    // M12: Directly probe BOTH real client binaries over a local instrumented REALITY listener
    // so each pair's negotiated flags are computed from real wire-observed client & server Hellos
    // rather than derived solely from `cli_is_new && srv_is_new`.
    let old_client_hello =
        probe_client_wire_hello(&old_bin, &dest_addr, &tmp_root.join("probe_old_cli"))
            .await
            .unwrap_or_else(|e| panic!("OLD client wire Hello probe failed: {e}"));
    let new_client_hello =
        probe_client_wire_hello(&new_bin, &dest_addr, &tmp_root.join("probe_new_cli"))
            .await
            .unwrap_or_else(|e| panic!("NEW client wire Hello probe failed: {e}"));
    assert!(
        (old_client_hello.capabilities & CAP_HALF_CLOSE) == 0,
        "OLD client binary unexpectedly advertised CAP_HALF_CLOSE (0x{:04x})",
        old_client_hello.capabilities
    );
    assert!(
        (new_client_hello.capabilities & CAP_HALF_CLOSE) != 0,
        "NEW client binary did not advertise CAP_HALF_CLOSE (0x{:04x})",
        new_client_hello.capabilities
    );
    assert!(
        (new_client_hello.capabilities & CAP_EXTENDED_WINDOW) != 0,
        "NEW client binary did not advertise CAP_EXTENDED_WINDOW (0x{:04x})",
        new_client_hello.capabilities
    );

    let pairs = [
        ("old/old", old_bin.as_str(), old_bin.as_str(), false, false),
        ("old/new", old_bin.as_str(), new_bin.as_str(), false, true),
        ("new/old", new_bin.as_str(), old_bin.as_str(), true, false),
        ("new/new", new_bin.as_str(), new_bin.as_str(), true, true),
    ];

    let mut get_mbps_by_pair: Vec<(&str, f64)> = Vec::new();
    let mut new_server_cfg_for_rollback: Option<(std::path::PathBuf, String, u16)> = None;

    for (pair_idx, (label, cli_bin, srv_bin, cli_is_new, srv_is_new)) in
        pairs.into_iter().enumerate()
    {
        let pair_dir = tmp_root.join(label.replace('/', "_"));
        std::fs::create_dir_all(&pair_dir).unwrap();
        let cfg_path = pair_dir.join("server.toml");
        let (srv_l, srv_port) = reserve_free_tcp_port();
        let (socks_l, socks_port) = reserve_free_tcp_port();

        let init_out = std::process::Command::new(srv_bin)
            .args([
                "server-init",
                "--host",
                &format!("127.0.0.1:{srv_port}"),
                "--dest",
                &dest_addr,
                "--listen",
                &format!("127.0.0.1:{srv_port}"),
                "--out",
                cfg_path.to_str().unwrap(),
            ])
            .output()
            .unwrap_or_else(|e| panic!("{label}: failed to run server-init: {e}"));
        assert!(
            init_out.status.success(),
            "{label}: server-init failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );
        let init_stdout = String::from_utf8_lossy(&init_out.stdout);
        let raw_uri = init_stdout
            .lines()
            .find(|l| l.starts_with("leshiy://"))
            .unwrap_or_else(|| panic!("{label}: no leshiy:// URI in server-init output"))
            .to_string();
        enable_private_egress_in_toml(&cfg_path);

        drop(srv_l);
        let srv_proc = ChildProcessGuard::spawn(
            srv_bin,
            &["server", "--config", cfg_path.to_str().unwrap()],
            pair_dir.join("server.stderr.log"),
        )
        .unwrap();
        let srv_addr_str = format!("127.0.0.1:{srv_port}");
        wait_tcp_ready(&srv_addr_str, Duration::from_secs(10))
            .await
            .unwrap_or_else(|e| panic!("{label}: server startup failed: {e}"));

        // Direct protocol negotiation probe against the running server binary: reads the exact
        // wire server Hello bitmask AND opens a live stream to verify negotiated CAP_HALF_CLOSE
        // and effective init_window (256 KiB vs 1 MiB), then computes pair negotiated parameters
        // from the REAL wire-observed client & server Hellos (M12).
        let (server_wire_hello, server_probe_hc, server_probe_win, server_probe_mask) = {
            let parsed = RealityUri::parse(&raw_uri).expect("valid leshiy:// URI");
            let wire_srv_hello = probe_server_wire_hello(&srv_addr_str, &parsed.client)
                .await
                .unwrap_or_else(|e| panic!("{label}: direct wire Hello probe failed: {e}"));
            let probe_conn =
                connect_reality_with_options(&srv_addr_str, parsed.client, test_dial_opts())
                    .await
                    .unwrap_or_else(|e| {
                        panic!("{label}: direct capability probe connect failed: {e}")
                    });
            let probe_stream = probe_conn
                .open(&http.local_addr().to_string())
                .await
                .unwrap_or_else(|e| panic!("{label}: direct capability probe open failed: {e}"));
            let expected_hc = srv_is_new;
            let expected_win = if srv_is_new {
                EXTENDED_INIT_WINDOW
            } else {
                LEGACY_INIT_WINDOW
            };
            let observed_hc = probe_stream.supports_half_close();
            let observed_win = probe_stream.available_credit();
            assert_eq!(
                observed_hc, expected_hc,
                "{label}: server binary CAP_HALF_CLOSE negotiation mismatch"
            );
            assert_eq!(
                observed_win,
                Some(expected_win),
                "{label}: server binary effective init_window mismatch (expected {} KiB)",
                expected_win / KIB
            );
            assert_eq!(
                (wire_srv_hello.capabilities & CAP_HALF_CLOSE) != 0,
                observed_hc,
                "{label}: wire Hello CAP_HALF_CLOSE disagrees with live stream probe"
            );
            assert_eq!(
                (wire_srv_hello.capabilities & CAP_EXTENDED_WINDOW) != 0,
                expected_win == EXTENDED_INIT_WINDOW,
                "{label}: wire Hello CAP_EXTENDED_WINDOW disagrees with live stream credit"
            );
            let _ = probe_stream.close().await;
            drop(probe_stream);
            drop(probe_conn);
            let mask = wire_srv_hello.capabilities;
            (wire_srv_hello, observed_hc, expected_win, mask)
        };
        let cli_wire_hello = if cli_is_new {
            &new_client_hello
        } else {
            &old_client_hello
        };
        let client_probe_mask = cli_wire_hello.capabilities;
        let client_probe_hc = (client_probe_mask & CAP_HALF_CLOSE) != 0;
        let client_probe_win = if (client_probe_mask & CAP_EXTENDED_WINDOW) != 0 {
            EXTENDED_INIT_WINDOW
        } else {
            LEGACY_INIT_WINDOW
        };
        let (pair_effective_hc, pair_effective_win, pair_effective_mask) =
            negotiate_observed_pair(cli_wire_hello, &server_wire_hello)
                .unwrap_or_else(|e| panic!("{label}: observed pair negotiation failed: {e}"));
        assert_eq!(
            pair_effective_hc,
            cli_is_new && srv_is_new,
            "{label}: negotiated half-close did not match expected role matrix"
        );
        assert_eq!(
            pair_effective_win,
            if cli_is_new && srv_is_new {
                EXTENDED_INIT_WINDOW
            } else {
                LEGACY_INIT_WINDOW
            },
            "{label}: negotiated window did not match expected role matrix"
        );
        println!(
            "[Phase 10 cross-binary {label}] negotiated (wire Hello intersection): client_probe_flags=0x{client_probe_mask:04x} ({:?}) | server_probe_flags=0x{server_probe_mask:04x} ({:?}) server_probe_win={}B | pair_effective_flags=0x{pair_effective_mask:04x} ({:?}) pair_effective_win={}B half_close={pair_effective_hc}",
            format_capability_names(client_probe_mask),
            format_capability_names(server_probe_mask),
            server_probe_win,
            format_capability_names(pair_effective_mask),
            pair_effective_win,
        );

        // Route real client binary -> PipelinedTcpProxy (200 ms RTT) -> real server binary.
        let proxy = PipelinedTcpProxy::start(
            srv_addr_str.parse().unwrap(),
            LinkEmulationConfig::with_rtt(Duration::from_millis(200)),
        )
        .await
        .unwrap();
        let proxied_uri = raw_uri.replace(&srv_addr_str, &proxy.local_addr().to_string());

        drop(socks_l);
        let socks_addr = format!("127.0.0.1:{socks_port}");
        let cli_proc = ChildProcessGuard::spawn(
            cli_bin,
            &[
                "client",
                "--uri",
                &proxied_uri,
                "--socks",
                &socks_addr,
                "--transport",
                "tcp",
            ],
            pair_dir.join("client.stderr.log"),
        )
        .unwrap();
        wait_socks5_ready(&socks_addr, http.local_addr(), Duration::from_secs(15))
            .await
            .unwrap_or_else(|e| panic!("{label}: client SOCKS5 startup failed: {e}"));

        // 1. 2 MiB GET (Connection: keep-alive) across 200 ms RTT to exercise negotiated window
        //    across all 4 pairs (OLD commit 1632a9c0 predates the Phase 02 ordered-CLOSE fix and
        //    can drop ~128 KiB tail bytes when the origin closes immediately on large responses).
        let get_mbps = run_socks_http_get_verified(
            &socks_addr,
            &http,
            &format!("xbin-{pair_idx}-get2m-ka"),
            2 * MIB,
            0x2000_0000 + (pair_idx as u64) * 10,
            true,
        )
        .await;
        get_mbps_by_pair.push((label, get_mbps));

        // 1b. Run `Connection: close` 2 MiB verification on ALL 4 pairs:
        //     - `old/new` and `new/new` (srv_is_new == true): MUST complete with 0 lost/dup bytes
        //       and exact pattern integrity (proving the Phase 02 ordered-CLOSE fix protects both
        //       legacy and new clients).
        //     - `old/old` and `new/old` (srv_is_new == false): execute and record baseline
        //       behavior against OLD server (which predates Phase 02 ordered-CLOSE and may drop
        //       tail bytes), while still asserting 0 duplicated/corrupted bytes and tunnel health.
        let close_req_id = format!("xbin-{pair_idx}-get2m-close");
        let close_obs = observe_socks_http_get_close(
            &socks_addr,
            &http,
            &close_req_id,
            2 * MIB,
            0x2000_5000 + (pair_idx as u64) * 10,
        )
        .await;
        let close_verdict = classify_close_get_result(&close_obs, srv_is_new)
            .unwrap_or_else(|e| panic!("{label}: Connection: close verification failed: {e}"));
        println!(
            "[Phase 10 cross-binary {label}] Connection: close 2MiB@200ms: verdict={} recv={}/{} lost={} dup={} headers_ok={} prefix_ok={} exact_ok={} eof_clean={} mbps={:.2} err={:?}",
            close_verdict.as_str(),
            close_obs.received_bytes,
            close_obs.expected_bytes,
            close_obs.lost_bytes,
            close_obs.dup_bytes,
            close_obs.headers_ok,
            close_obs.prefix_pattern_ok,
            close_obs.exact_pattern_ok,
            close_obs.eof_clean,
            close_obs.mbps,
            close_obs.error
        );
        let close_trace = http.trace_by_req_id(&close_req_id).unwrap_or_else(|| {
            panic!("{label}: HTTP server did not record Connection: close trace")
        });
        assert_eq!(
            close_trace.status_code, 200,
            "{label}: Connection: close HTTP status mismatch"
        );
        if srv_is_new {
            assert_eq!(close_verdict, CloseGetVerdict::NewServerStrictZeroLoss);
            assert_eq!(close_trace.sent_body_bytes, (2 * MIB) as u64);
        }
        let cli_id = if cli_is_new { &new_id } else { &old_id };
        let srv_id = if srv_is_new { &new_id } else { &old_id };
        provenance_manifest.pairs.push(CrossBinaryPairManifest {
            pair: label.to_string(),
            client_role: if cli_is_new { "new" } else { "old" }.into(),
            server_role: if srv_is_new { "new" } else { "old" }.into(),
            client_sha256_hex: cli_id.sha256_hex.clone(),
            server_sha256_hex: srv_id.sha256_hex.clone(),
            client_version: cli_id.version.clone(),
            server_version: srv_id.version.clone(),
            client_probe_half_close: client_probe_hc,
            client_probe_init_window_bytes: client_probe_win,
            client_probe_flags_hex: format!("0x{client_probe_mask:04x}"),
            client_probe_flags: format_capability_names(client_probe_mask),
            server_probe_half_close: server_probe_hc,
            server_probe_init_window_bytes: server_probe_win,
            server_probe_flags_hex: format!("0x{server_probe_mask:04x}"),
            server_probe_flags: format_capability_names(server_probe_mask),
            pair_negotiated_source: "observed_wire_hello_intersection".into(),
            pair_effective_half_close: pair_effective_hc,
            pair_effective_init_window_bytes: pair_effective_win,
            pair_effective_flags_hex: format!("0x{pair_effective_mask:04x}"),
            pair_effective_flags: format_capability_names(pair_effective_mask),
            get_2mib_keepalive_mbps: (get_mbps * 100.0).round() / 100.0,
            close_2mib_verdict: close_verdict.as_str().to_string(),
            close_2mib_received_bytes: close_obs.received_bytes,
            close_2mib_lost_bytes: close_obs.lost_bytes,
            close_2mib_dup_bytes: close_obs.dup_bytes,
            close_2mib_mbps: (close_obs.mbps * 100.0).round() / 100.0,
        });

        // 2. Keep-alive reuse over one SOCKS5 TCP connection (followed by a small final close).
        {
            let mut s = socks5_connect_stream(&socks_addr, http.local_addr())
                .await
                .unwrap();
            let mut carry = Vec::new();
            let r1 = format!(
                "GET /bytes?n=65536&mode=keepalive&seed={} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: xbin-{pair_idx}-ka1\r\nConnection: keep-alive\r\n\r\n",
                0x2001_0000 + pair_idx as u64
            );
            s.write_all(r1.as_bytes()).await.unwrap();
            let (l1, d1) = read_http_response_exact_io(
                &mut s,
                &mut carry,
                64 * KIB,
                0x2001_0000 + pair_idx as u64,
                false,
            )
            .await;
            assert_eq!((l1, d1), (0, 0));

            let r2_mode = if srv_is_new { "close" } else { "keepalive" };
            let r2_conn = if srv_is_new { "close" } else { "keep-alive" };
            let r2 = format!(
                "GET /bytes?n=16384&mode={r2_mode}&seed={} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: xbin-{pair_idx}-ka2\r\nConnection: {r2_conn}\r\n\r\n",
                0x2002_0000 + pair_idx as u64
            );
            s.write_all(r2.as_bytes()).await.unwrap();
            let (l2, d2) = read_http_response_exact_io(
                &mut s,
                &mut carry,
                16 * KIB,
                0x2002_0000 + pair_idx as u64,
                srv_is_new,
            )
            .await;
            assert_eq!((l2, d2), (0, 0));
        }

        // 3. 1 MiB POST verified byte-for-byte on ControlledHttpServer (use keep-alive against
        //    OLD 1632a9c0 server so its pre-fix VIP-CLOSE race cannot overtake the 200 OK header,
        //    and Connection: close against NEW server).
        run_socks_http_post_verified(
            &socks_addr,
            &http,
            &format!("xbin-{pair_idx}-post1m"),
            MIB,
            0x2003_0000 + pair_idx as u64,
            false,
            !srv_is_new,
            0,
            0,
        )
        .await;

        // 4. For new/new, ALSO verify client write-FIN followed by delayed large server response!
        if cli_is_new && srv_is_new {
            run_socks_http_post_verified(
                &socks_addr,
                &http,
                "xbin-newnew-writefin",
                128 * KIB + 19,
                0x2004_0000,
                true,
                false,
                256 * KIB + 13,
                100,
            )
            .await;
            new_server_cfg_for_rollback = Some((cfg_path.clone(), raw_uri.clone(), srv_port));
        }

        let cli_stderr = cli_proc.stop_and_read_stderr();
        let srv_stderr = srv_proc.stop_and_read_stderr();
        proxy.shutdown().await;
        assert_clean_binary_stderr(label, "client", &cli_stderr);
        assert_clean_binary_stderr(label, "server", &srv_stderr);
        println!("[Phase 10 cross-binary {label}] GET_2MiB@200ms={get_mbps:.2} Mbps | ok=true");
    }

    // Verify new/new (1 MiB window + 64 KiB threshold) achieves clearly higher throughput than
    // legacy/mixed pairs (clamped to 256 KiB window) at 200 ms RTT.
    let new_new_mbps = get_mbps_by_pair
        .iter()
        .find(|(l, _)| *l == "new/new")
        .unwrap()
        .1;
    let max_non_new_new = get_mbps_by_pair
        .iter()
        .filter(|(l, _)| *l != "new/new")
        .map(|(_, m)| *m)
        .fold(0.0f64, f64::max);
    assert!(
        new_new_mbps > max_non_new_new * 1.25,
        "new/new ({new_new_mbps:.2} Mbps) must clearly exceed 256 KiB legacy/mixed ceiling ({max_non_new_new:.2} Mbps) at 200 ms RTT"
    );

    // 5. Clean rollback check: launch OLD server binary using the EXACT server.toml generated by
    //    NEW server-init, and verify both NEW client (new/old) and OLD client (old/old) work cleanly.
    let (rollback_cfg, rollback_uri, rollback_port) = new_server_cfg_for_rollback.unwrap();
    let rollback_dir = tmp_root.join("rollback");
    std::fs::create_dir_all(&rollback_dir).unwrap();
    let rollback_srv = ChildProcessGuard::spawn(
        &old_bin,
        &["server", "--config", rollback_cfg.to_str().unwrap()],
        rollback_dir.join("server.stderr.log"),
    )
    .unwrap();
    let rollback_srv_addr = format!("127.0.0.1:{rollback_port}");
    wait_tcp_ready(&rollback_srv_addr, Duration::from_secs(10))
        .await
        .expect("OLD server must start cleanly on NEW server.toml during rollback");

    for (rb_idx, (rb_label, cli_bin)) in [
        ("rollback_new_cli_to_old_srv", new_bin.as_str()),
        ("rollback_old_cli_to_old_srv", old_bin.as_str()),
    ]
    .into_iter()
    .enumerate()
    {
        let (socks_l, socks_port) = reserve_free_tcp_port();
        drop(socks_l);
        let socks_addr = format!("127.0.0.1:{socks_port}");
        let cli_proc = ChildProcessGuard::spawn(
            cli_bin,
            &[
                "client",
                "--uri",
                &rollback_uri,
                "--socks",
                &socks_addr,
                "--transport",
                "tcp",
            ],
            rollback_dir.join(format!("client-{rb_idx}.stderr.log")),
        )
        .unwrap();
        wait_socks5_ready(&socks_addr, http.local_addr(), Duration::from_secs(15))
            .await
            .unwrap_or_else(|e| panic!("{rb_label}: SOCKS5 startup failed: {e}"));
        let mbps = run_socks_http_get_verified(
            &socks_addr,
            &http,
            &format!("xbin-rb-get-{rb_idx}"),
            512 * KIB + 19,
            0x2010_0000 + rb_idx as u64,
            true,
        )
        .await;
        run_socks_http_post_verified(
            &socks_addr,
            &http,
            &format!("xbin-rb-post-{rb_idx}"),
            256 * KIB + 11,
            0x2011_0000 + rb_idx as u64,
            false,
            true,
            0,
            0,
        )
        .await;
        let cli_stderr = cli_proc.stop_and_read_stderr();
        assert_clean_binary_stderr(rb_label, "client", &cli_stderr);
        println!("[Phase 10 cross-binary {rb_label}] GET_512KiB={mbps:.2} Mbps | rollback_ok=true");
    }
    let rb_srv_stderr = rollback_srv.stop_and_read_stderr();
    assert_clean_binary_stderr("rollback_server", "server", &rb_srv_stderr);

    let manifest_json = serde_json::to_string_pretty(&provenance_manifest)
        .expect("serialize cross-binary provenance manifest");
    println!("[Phase 10 cross-binary provenance manifest]\n{manifest_json}");
    if let Ok(manifest_out) = std::env::var("PHASE10_CROSS_BINARY_MANIFEST_OUT")
        && !manifest_out.trim().is_empty()
    {
        write_cross_binary_manifest(std::path::Path::new(manifest_out.trim()), &manifest_json)
            .expect("write PHASE10_CROSS_BINARY_MANIFEST_OUT atomically");
    }

    dest_task.abort();
    http.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Phase10IterationRecord {
    iteration: usize,
    duration_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transfer_duration_ms: Option<f64>,
    mbps: f64,
    lost_bytes: u64,
    dup_bytes: u64,
    error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Phase10ScenarioSummary {
    label: String,
    method: String,
    payload_bytes: usize,
    repeats: usize,
    passed: usize,
    lost_bytes_total: u64,
    dup_bytes_total: u64,
    median_mbps: f64,
    min_mbps: f64,
    max_mbps: f64,
    probe: TunnelProbeReport,
    iterations: Vec<Phase10IterationRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Phase10LongBidiSummary {
    bytes_per_dir: usize,
    duration_ms: f64,
    agg_mbps: f64,
    per_dir_mbps: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Phase10StabilitySummary {
    cycles: usize,
    warmup_cycles: usize,
    rss_baseline_kib: Option<u64>,
    rss_end_kib: Option<u64>,
    rss_max_kib: u64,
    fd_baseline: Option<usize>,
    fd_end: Option<usize>,
    fd_max: usize,
    active_streams_end: usize,
    total_opens: usize,
    total_closes: usize,
}

const PHASE10_SUMMARY_SCHEMA_VERSION: u32 = 2;
const PHASE10_RELEASE_TEST_NAME: &str = "phase10_release_20x_l2_200ms_and_64mib_and_stability_soak";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Phase10ReleaseSummary {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    status: String,
    stage: String,
    git_sha: Option<String>,
    rtt_ms: u64,
    repeats_per_scenario: usize,
    scenarios: Vec<Phase10ScenarioSummary>,
    long_transfers_bidi: Vec<Phase10LongBidiSummary>,
    bounded_stability_loop: Option<Phase10StabilitySummary>,
    errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    validation_errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_kind: Option<String>,
}

const PHASE10_REQUIRED_SCENARIO_SPECS: [(&str, &str, usize); 6] = [
    ("L2_GET_4MiB_200ms", "GET", 4 * MIB),
    ("L2_POST_4MiB_200ms", "POST", 4 * MIB),
    ("L2_POST_8MiB_200ms", "POST", 8 * MIB),
    ("L2_GET_12MiB_200ms", "GET", 12 * MIB),
    ("L2_POST_12MiB_200ms", "POST", 12 * MIB),
    ("L2_GET_16MiB_200ms", "GET", 16 * MIB),
];

const PHASE10_EXPECTED_LONG_BIDI_SIZES: [usize; 3] =
    [16 * MIB + 137, 32 * MIB + 251, 64 * MIB + 509];

const PHASE10_STABILITY_WARMUP_CYCLES: usize = 3;
const PHASE10_STABILITY_MEASURED_CYCLES: usize = 20;
const PHASE10_STABILITY_STREAMS_PER_CYCLE: usize = 4;

fn is_valid_git_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_gitdir_path(base_dir: &std::path::Path, raw_gitdir: &str) -> std::path::PathBuf {
    let trimmed = raw_gitdir.trim();
    let candidate = std::path::PathBuf::from(trimmed);
    if candidate.is_absolute() && candidate.exists() {
        return candidate;
    }
    let joined = base_dir.join(trimmed);
    if joined.exists() {
        return joined;
    }
    // Translate Windows drive paths (`C:/...` or `C:\...`) for WSL2 worktrees when `git` is absent.
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
    {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = trimmed[3..].replace('\\', "/");
        let wsl_path = std::path::PathBuf::from(format!("/mnt/{drive}/{rest}"));
        if wsl_path.exists() {
            return wsl_path;
        }
    }
    joined
}

fn read_packed_ref(git_dir: &std::path::Path, ref_name: &str) -> Option<String> {
    let packed = std::fs::read_to_string(git_dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let sha = parts.next()?;
        let name = parts.next()?;
        if name == ref_name && is_valid_git_sha(sha) {
            return Some(sha.to_string());
        }
    }
    None
}

fn resolve_git_sha_from_dot_git(start_dir: &std::path::Path) -> Option<String> {
    for ancestor in start_dir.ancestors() {
        let dot_git = ancestor.join(".git");
        let git_dir = if dot_git.is_dir() {
            dot_git
        } else if dot_git.is_file() {
            let content = std::fs::read_to_string(&dot_git).ok()?;
            let raw = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("gitdir:"))?;
            resolve_gitdir_path(ancestor, raw)
        } else {
            continue;
        };

        let head = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
        let head = head.trim();
        if is_valid_git_sha(head) {
            return Some(head.to_string());
        }
        let ref_name = head.strip_prefix("ref:")?.trim();
        let direct_ref = git_dir.join(ref_name);
        if let Ok(sha) = std::fs::read_to_string(&direct_ref) {
            let sha = sha.trim();
            if is_valid_git_sha(sha) {
                return Some(sha.to_string());
            }
        }
        let common_dir = std::fs::read_to_string(git_dir.join("commondir"))
            .ok()
            .map(|c| resolve_gitdir_path(&git_dir, &c));
        if let Some(ref common) = common_dir {
            if let Ok(sha) = std::fs::read_to_string(common.join(ref_name)) {
                let sha = sha.trim();
                if is_valid_git_sha(sha) {
                    return Some(sha.to_string());
                }
            }
            if let Some(sha) = read_packed_ref(common, ref_name) {
                return Some(sha);
            }
        }
        if let Some(sha) = read_packed_ref(&git_dir, ref_name) {
            return Some(sha);
        }
        return None;
    }
    None
}

fn resolve_git_sha_with_env(
    phase10_env: Option<&str>,
    github_env: Option<&str>,
    repo_dir: &std::path::Path,
) -> Option<String> {
    if let Some(sha) = phase10_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(sha.to_string());
    }
    if let Some(sha) = github_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(sha.to_string());
    }
    if let Ok(output) = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_dir)
        .output()
        && output.status.success()
        && let Ok(stdout) = String::from_utf8(output.stdout)
    {
        let sha = stdout.trim();
        if is_valid_git_sha(sha) {
            return Some(sha.to_string());
        }
    }
    resolve_git_sha_from_dot_git(repo_dir)
}

fn resolve_git_sha() -> Option<String> {
    let phase10_env = std::env::var("PHASE10_GIT_SHA").ok();
    let github_env = std::env::var("GITHUB_SHA").ok();
    resolve_git_sha_with_env(
        phase10_env.as_deref(),
        github_env.as_deref(),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

fn expected_scenario_spec(label: &str) -> Option<(&'static str, usize)> {
    PHASE10_REQUIRED_SCENARIO_SPECS
        .iter()
        .find(|(l, _, _)| *l == label)
        .map(|(_, method, size)| (*method, *size))
}

fn is_valid_platform_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn write_file_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    static ATOMIC_WRITE_SEQ: AtomicUsize = AtomicUsize::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| {
        format!(
            "failed to create parent directory {}: {e}",
            parent.display()
        )
    })?;
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("phase10-artifact.json");
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp_path)
            .map_err(|e| format!("failed to create temp file {}: {e}", tmp_path.display()))?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to write temp file {}: {e}",
                tmp_path.display()
            ));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace {}: {e}",
            path.display()
        ));
    }
    Ok(())
}

fn write_cross_binary_manifest(path: &std::path::Path, manifest_json: &str) -> Result<(), String> {
    write_file_atomic(path, manifest_json.as_bytes())
}

/// Strict unified Phase 10 summary validator (M11/N7/R4-08), mirrored 1:1 across
/// `.github/workflows/{ci,release,desktop-release,android-release}.yml`.
fn validate_release_summary(
    summary: &Phase10ReleaseSummary,
    expected_git_sha: Option<&str>,
) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    if summary.schema_version != PHASE10_SUMMARY_SCHEMA_VERSION {
        errs.push(format!(
            "schema_version must be {PHASE10_SUMMARY_SCHEMA_VERSION}, got {}",
            summary.schema_version
        ));
    }
    let is_linux = match summary.platform.as_deref() {
        None => true,
        Some(p) if is_valid_platform_name(p) => p == "linux",
        Some(other) => {
            errs.push(format!(
                "platform must be a non-empty lowercase identifier (e.g. 'linux'), got {other:?}"
            ));
            true
        }
    };
    if summary.status != "pass" {
        errs.push(format!(
            "summary status must be 'pass', got '{}'",
            summary.status
        ));
    }
    if summary.stage != "complete" {
        errs.push(format!(
            "summary stage must be 'complete', got '{}'",
            summary.stage
        ));
    }
    match summary.git_sha.as_deref() {
        Some(sha) if is_valid_git_sha(sha) => {
            if let Some(exp) = expected_git_sha
                && !sha.eq_ignore_ascii_case(exp)
            {
                errs.push(format!("git_sha mismatch: expected {exp}, got {sha}"));
            }
        }
        other => errs.push(format!(
            "git_sha must be a valid 40-char hex SHA, got {other:?}"
        )),
    }
    if summary.rtt_ms != 200 {
        errs.push(format!("rtt_ms must be 200, got {}", summary.rtt_ms));
    }
    if summary.repeats_per_scenario != 20 {
        errs.push(format!(
            "repeats_per_scenario must be 20, got {}",
            summary.repeats_per_scenario
        ));
    }
    if !summary.errors.is_empty() {
        errs.push(format!(
            "passing summary must have empty errors, found {:?}",
            summary.errors
        ));
    }
    if let Some(ref val_errs) = summary.validation_errors
        && !val_errs.is_empty()
    {
        errs.push(format!(
            "passing summary must not carry non-empty validation_errors: {val_errs:?}"
        ));
    }
    if let Some(code) = summary.exit_code
        && code != 0
    {
        errs.push(format!(
            "passing summary must not carry non-zero exit_code: {code}"
        ));
    }
    if let Some(ref kind) = summary.failure_kind {
        errs.push(format!(
            "passing summary must not carry failure_kind: {kind:?}"
        ));
    }

    // Scenarios: require EXACTLY the 6 expected unique scenario labels (no duplicates, no 7th!).
    if summary.scenarios.len() != PHASE10_REQUIRED_SCENARIO_SPECS.len() {
        errs.push(format!(
            "scenarios must contain exactly {} entries, got {}",
            PHASE10_REQUIRED_SCENARIO_SPECS.len(),
            summary.scenarios.len()
        ));
    }
    let mut seen_labels: HashSet<&str> = HashSet::new();
    for sc in &summary.scenarios {
        if !seen_labels.insert(sc.label.as_str()) {
            errs.push(format!("duplicate scenario label '{}'", sc.label));
            continue;
        }
        let Some((exp_method, exp_payload)) = expected_scenario_spec(&sc.label) else {
            errs.push(format!("unexpected extra scenario label '{}'", sc.label));
            continue;
        };
        if sc.method != exp_method {
            errs.push(format!(
                "scenario '{}': expected method '{}', got '{}'",
                sc.label, exp_method, sc.method
            ));
        }
        if sc.payload_bytes != exp_payload {
            errs.push(format!(
                "scenario '{}': expected payload_bytes={}, got {}",
                sc.label, exp_payload, sc.payload_bytes
            ));
        }
        if sc.repeats != 20 || sc.passed != 20 {
            errs.push(format!(
                "scenario '{}' expected 20/20 passed, got {}/{}",
                sc.label, sc.passed, sc.repeats
            ));
        }
        if sc.lost_bytes_total != 0 || sc.dup_bytes_total != 0 {
            errs.push(format!(
                "scenario '{}' had lost={} dup={}",
                sc.label, sc.lost_bytes_total, sc.dup_bytes_total
            ));
        }
        if sc.iterations.len() != 20 {
            errs.push(format!(
                "scenario '{}' expected 20 iteration records, got {}",
                sc.label,
                sc.iterations.len()
            ));
        } else {
            let mut seen_iters: HashSet<usize> = HashSet::new();
            let mut iter_mbps: Vec<f64> = Vec::with_capacity(20);
            for (idx, it) in sc.iterations.iter().enumerate() {
                if !(1..=20).contains(&it.iteration) {
                    errs.push(format!(
                        "scenario '{}': iteration[{idx}] out-of-range index {}",
                        sc.label, it.iteration
                    ));
                } else if !seen_iters.insert(it.iteration) {
                    errs.push(format!(
                        "scenario '{}': duplicate iteration index {}",
                        sc.label, it.iteration
                    ));
                }
                let dur_ok = it.duration_ms.is_finite() && it.duration_ms > 0.0;
                if !dur_ok {
                    errs.push(format!(
                        "scenario '{}': iteration {} invalid duration_ms={}",
                        sc.label, it.iteration, it.duration_ms
                    ));
                }
                let xfer_ok = match it.transfer_duration_ms {
                    Some(t_ms) if t_ms.is_finite() && t_ms > 0.0 => true,
                    Some(t_ms) => {
                        errs.push(format!(
                            "scenario '{}': iteration {} invalid transfer_duration_ms={t_ms}",
                            sc.label, it.iteration
                        ));
                        false
                    }
                    None => {
                        errs.push(format!(
                            "scenario '{}': iteration {} missing required transfer_duration_ms",
                            sc.label, it.iteration
                        ));
                        false
                    }
                };
                let mbps_ok = it.mbps.is_finite() && it.mbps > 0.0;
                if !mbps_ok {
                    errs.push(format!(
                        "scenario '{}': iteration {} invalid mbps={}",
                        sc.label, it.iteration, it.mbps
                    ));
                } else {
                    iter_mbps.push(it.mbps);
                }
                if dur_ok && mbps_ok {
                    // N7/R4-08: Check internal consistency between outer duration_ms, payload_bytes,
                    // mbps, and mandatory inner transfer_duration_ms.
                    let implied_transfer_ms = (exp_payload as f64 * 8.0) / (it.mbps * 1000.0);
                    let dur_tol_ms = (implied_transfer_ms * 0.01).max(1.0);
                    if it.duration_ms + dur_tol_ms < implied_transfer_ms {
                        errs.push(format!(
                            "scenario '{}': iteration {} duration_ms={} is shorter than implied transfer time {:.2} ms for payload_bytes={} and mbps={}",
                            sc.label,
                            it.iteration,
                            it.duration_ms,
                            implied_transfer_ms,
                            exp_payload,
                            it.mbps
                        ));
                    }
                    let mbps_from_duration = (exp_payload as f64 * 8.0) / (it.duration_ms * 1000.0);
                    let min_allowed_mbps = (mbps_from_duration * 0.98 - 0.05).max(0.0);
                    let max_allowed_mbps = mbps_from_duration * 1.25 + 0.5;
                    if it.mbps < min_allowed_mbps || it.mbps > max_allowed_mbps {
                        errs.push(format!(
                            "scenario '{}': iteration {} mbps={} inconsistent with duration_ms={} (mbps_from_duration={:.3}, allowed [{:.3}, {:.3}])",
                            sc.label,
                            it.iteration,
                            it.mbps,
                            it.duration_ms,
                            mbps_from_duration,
                            min_allowed_mbps,
                            max_allowed_mbps
                        ));
                    }
                    if xfer_ok && let Some(t_ms) = it.transfer_duration_ms {
                        if it.duration_ms + 0.2 < t_ms {
                            errs.push(format!(
                                "scenario '{}': iteration {} duration_ms={} shorter than transfer_duration_ms={t_ms}",
                                sc.label, it.iteration, it.duration_ms
                            ));
                        }
                        let expected_mbps = (exp_payload as f64 * 8.0) / (t_ms * 1000.0);
                        let tol = (expected_mbps * (0.15 / t_ms + 0.005)).max(0.01);
                        if (it.mbps - expected_mbps).abs() > tol {
                            errs.push(format!(
                                "scenario '{}': iteration {} mbps={} disagrees with transfer_duration_ms={t_ms} (expected {:.3} +/- {:.3})",
                                sc.label, it.iteration, it.mbps, expected_mbps, tol
                            ));
                        }
                    }
                }
                if it.lost_bytes != 0 || it.dup_bytes != 0 || it.error.is_some() {
                    errs.push(format!(
                        "scenario '{}': iteration {} failed (lost={} dup={} err={:?})",
                        sc.label, it.iteration, it.lost_bytes, it.dup_bytes, it.error
                    ));
                }
            }
            for expected_i in 1..=20 {
                if !seen_iters.contains(&expected_i) {
                    errs.push(format!(
                        "scenario '{}': missing iteration index {expected_i}",
                        sc.label
                    ));
                }
            }
            if iter_mbps.len() == 20 {
                let recomp_med = median(&iter_mbps);
                let recomp_min = iter_mbps.iter().copied().fold(f64::INFINITY, f64::min);
                let recomp_max = iter_mbps.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                if !(sc.min_mbps.is_finite()
                    && sc.median_mbps.is_finite()
                    && sc.max_mbps.is_finite()
                    && sc.min_mbps > 0.0
                    && sc.median_mbps > 0.0
                    && sc.max_mbps > 0.0
                    && sc.min_mbps <= sc.median_mbps
                    && sc.median_mbps <= sc.max_mbps)
                {
                    errs.push(format!(
                        "scenario '{}': invalid summary speeds min={} median={} max={}",
                        sc.label, sc.min_mbps, sc.median_mbps, sc.max_mbps
                    ));
                } else {
                    if (sc.median_mbps - recomp_med).abs() > 0.002 {
                        errs.push(format!(
                            "scenario '{}': median_mbps={} disagrees with recomputed {:.4}",
                            sc.label, sc.median_mbps, recomp_med
                        ));
                    }
                    if (sc.min_mbps - recomp_min).abs() > 0.002 {
                        errs.push(format!(
                            "scenario '{}': min_mbps={} disagrees with recomputed {:.4}",
                            sc.label, sc.min_mbps, recomp_min
                        ));
                    }
                    if (sc.max_mbps - recomp_max).abs() > 0.002 {
                        errs.push(format!(
                            "scenario '{}': max_mbps={} disagrees with recomputed {:.4}",
                            sc.label, sc.max_mbps, recomp_max
                        ));
                    }
                }
            }
        }
        if let Err(pe) = sc
            .probe
            .ensure_healthy_with_min_interval_us(&sc.label, PHASE10_RELEASE_PROBE_MIN_INTERVAL_US)
        {
            errs.push(pe);
        }
    }
    for (req_label, _, _) in PHASE10_REQUIRED_SCENARIO_SPECS {
        if !seen_labels.contains(req_label) {
            errs.push(format!("missing required scenario '{req_label}'"));
        }
    }

    // Long bidirectional transfers: require EXACT 3 expected unique sizes and consistent positive rates.
    if summary.long_transfers_bidi.len() != PHASE10_EXPECTED_LONG_BIDI_SIZES.len() {
        errs.push(format!(
            "long_transfers_bidi must contain exactly {} entries, got {}",
            PHASE10_EXPECTED_LONG_BIDI_SIZES.len(),
            summary.long_transfers_bidi.len()
        ));
    }
    let mut seen_bidi_sizes: HashSet<usize> = HashSet::new();
    for b in &summary.long_transfers_bidi {
        if !seen_bidi_sizes.insert(b.bytes_per_dir) {
            errs.push(format!(
                "duplicate long_transfers_bidi bytes_per_dir={}",
                b.bytes_per_dir
            ));
            continue;
        }
        if !PHASE10_EXPECTED_LONG_BIDI_SIZES.contains(&b.bytes_per_dir) {
            errs.push(format!(
                "unexpected long_transfers_bidi bytes_per_dir={}",
                b.bytes_per_dir
            ));
            continue;
        }
        if !(b.duration_ms.is_finite()
            && b.duration_ms > 0.0
            && b.agg_mbps.is_finite()
            && b.agg_mbps > 0.0
            && b.per_dir_mbps.is_finite()
            && b.per_dir_mbps > 0.0)
        {
            errs.push(format!(
                "invalid long_transfers_bidi metrics for size={}: {b:?}",
                b.bytes_per_dir
            ));
        } else {
            if (b.agg_mbps - 2.0 * b.per_dir_mbps).abs() > 0.05 {
                errs.push(format!(
                    "long_transfers_bidi size={}: agg_mbps={} inconsistent with 2*per_dir_mbps={}",
                    b.bytes_per_dir,
                    b.agg_mbps,
                    2.0 * b.per_dir_mbps
                ));
            }
            let expected_agg = ((b.bytes_per_dir as f64 * 2.0) * 8.0) / (b.duration_ms * 1000.0);
            let tol = (expected_agg * (0.1 / b.duration_ms + 0.01)).max(0.05);
            if (b.agg_mbps - expected_agg).abs() > tol {
                errs.push(format!(
                    "long_transfers_bidi size={}: agg_mbps={} inconsistent with duration_ms={} (expected ~{:.2})",
                    b.bytes_per_dir, b.agg_mbps, b.duration_ms, expected_agg
                ));
            }
        }
    }
    for req_size in PHASE10_EXPECTED_LONG_BIDI_SIZES {
        if !seen_bidi_sizes.contains(&req_size) {
            errs.push(format!("missing long_transfers_bidi size={req_size}"));
        }
    }

    // Bounded stability loop: cycles, warmup, exact open/close accounting, and platform-aligned RSS/FD bounds.
    match &summary.bounded_stability_loop {
        None => errs.push("missing bounded_stability_loop summary".into()),
        Some(stab) => {
            if stab.cycles != PHASE10_STABILITY_MEASURED_CYCLES {
                errs.push(format!(
                    "bounded_stability_loop.cycles must be {PHASE10_STABILITY_MEASURED_CYCLES}, got {}",
                    stab.cycles
                ));
            }
            if stab.warmup_cycles != PHASE10_STABILITY_WARMUP_CYCLES {
                errs.push(format!(
                    "bounded_stability_loop.warmup_cycles must be {PHASE10_STABILITY_WARMUP_CYCLES}, got {}",
                    stab.warmup_cycles
                ));
            }
            if stab.active_streams_end != 0 {
                errs.push(format!(
                    "bounded_stability_loop.active_streams_end must be 0, got {}",
                    stab.active_streams_end
                ));
            }
            let expected_exact_opens = (PHASE10_STABILITY_WARMUP_CYCLES
                + PHASE10_STABILITY_MEASURED_CYCLES)
                * PHASE10_STABILITY_STREAMS_PER_CYCLE;
            if stab.total_opens != expected_exact_opens || stab.total_closes != expected_exact_opens
            {
                errs.push(format!(
                    "bounded_stability_loop stream open/close must equal exact {expected_exact_opens}: opens={}, closes={}",
                    stab.total_opens, stab.total_closes
                ));
            }
            match (stab.rss_baseline_kib, stab.rss_end_kib) {
                (Some(base), Some(end)) => {
                    if base == 0
                        || end == 0
                        || stab.rss_max_kib < base
                        || stab.rss_max_kib < end
                        || end > base.saturating_add(32 * KIB as u64)
                    {
                        errs.push(format!(
                            "bounded_stability_loop inconsistent RSS: baseline={base}, end={end}, max={}",
                            stab.rss_max_kib
                        ));
                    }
                }
                (None, None) => {
                    if is_linux || stab.rss_max_kib != 0 {
                        errs.push(format!(
                            "bounded_stability_loop missing RSS baseline/end (platform_linux={is_linux}, rss_max_kib={})",
                            stab.rss_max_kib
                        ));
                    }
                }
                other => errs.push(format!(
                    "bounded_stability_loop partially missing RSS metrics: {other:?}"
                )),
            }
            match (stab.fd_baseline, stab.fd_end) {
                (Some(base), Some(end)) => {
                    if base == 0
                        || end == 0
                        || stab.fd_max < base
                        || stab.fd_max < end
                        || end > base.saturating_add(8)
                    {
                        errs.push(format!(
                            "bounded_stability_loop inconsistent FD metrics: baseline={base}, end={end}, max={}",
                            stab.fd_max
                        ));
                    }
                }
                (None, None) => {
                    if is_linux || stab.fd_max != 0 {
                        errs.push(format!(
                            "bounded_stability_loop missing FD baseline/end (platform_linux={is_linux}, fd_max={})",
                            stab.fd_max
                        ));
                    }
                }
                other => errs.push(format!(
                    "bounded_stability_loop partially missing FD metrics: {other:?}"
                )),
            }
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Validate a raw serialized Phase 10 JSON document (catching missing keys including explicit
/// `"error"` and mandatory `"transfer_duration_ms"` on iterations, invalid `"platform"`, null
/// iteration items, contradictory pass metadata, u64 overflows, and type errors identically to
/// all four CI/release Python validators).
fn validate_release_summary_json(
    raw_json: &str,
    expected_git_sha: Option<&str>,
) -> Result<(), Vec<String>> {
    let val: serde_json::Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(e) => return Err(vec![format!("invalid summary JSON: {e}")]),
    };
    let Some(obj) = val.as_object() else {
        return Err(vec!["summary JSON root must be an object".into()]);
    };
    let mut raw_errs = Vec::new();
    for req_key in [
        "schema_version",
        "status",
        "stage",
        "git_sha",
        "rtt_ms",
        "repeats_per_scenario",
        "scenarios",
        "long_transfers_bidi",
        "bounded_stability_loop",
        "errors",
    ] {
        if !obj.contains_key(req_key) {
            raw_errs.push(format!("summary JSON missing required key '{req_key}'"));
        }
    }
    if let Some(plat) = obj.get("platform")
        && !plat.as_str().is_some_and(is_valid_platform_name)
    {
        raw_errs.push(format!(
            "platform must be a non-empty lowercase string when present, got {plat}"
        ));
    }
    if let Some(ve) = obj.get("validation_errors")
        && !ve.is_null()
        && !ve.as_array().is_some_and(|a| a.is_empty())
    {
        raw_errs.push(format!(
            "passing summary must not carry non-empty/invalid validation_errors: {ve}"
        ));
    }
    if let Some(ec) = obj.get("exit_code")
        && !ec.is_null()
        && ec.as_i64() != Some(0)
    {
        raw_errs.push(format!(
            "passing summary must not carry non-zero/invalid exit_code: {ec}"
        ));
    }
    if let Some(fk) = obj.get("failure_kind")
        && !fk.is_null()
    {
        raw_errs.push(format!("passing summary must not carry failure_kind: {fk}"));
    }
    if let Some(scenarios) = obj.get("scenarios").and_then(|s| s.as_array()) {
        for (sc_idx, sc) in scenarios.iter().enumerate() {
            let Some(sc_obj) = sc.as_object() else {
                raw_errs.push(format!("scenarios[{sc_idx}] must be an object"));
                continue;
            };
            if let Some(iters) = sc_obj.get("iterations").and_then(|i| i.as_array()) {
                for (it_idx, it) in iters.iter().enumerate() {
                    let Some(it_obj) = it.as_object() else {
                        raw_errs.push(format!(
                            "scenarios[{sc_idx}].iterations[{it_idx}] must be an object"
                        ));
                        continue;
                    };
                    // N7 / M11 / R4-08 parity: require explicit key presence including "error"
                    // and mandatory "transfer_duration_ms" for schema_version >= 2.
                    for req_it_key in [
                        "iteration",
                        "duration_ms",
                        "transfer_duration_ms",
                        "mbps",
                        "lost_bytes",
                        "dup_bytes",
                        "error",
                    ] {
                        if !it_obj.contains_key(req_it_key) {
                            raw_errs.push(format!(
                                "scenarios[{sc_idx}].iterations[{it_idx}] missing required key '{req_it_key}'"
                            ));
                        }
                    }
                    if let Some(td) = it_obj.get("transfer_duration_ms")
                        && !td.as_f64().is_some_and(|v| v.is_finite() && v > 0.0)
                    {
                        raw_errs.push(format!(
                            "scenarios[{sc_idx}].iterations[{it_idx}] invalid transfer_duration_ms={td}"
                        ));
                    }
                }
            }
            if let Some(probe_obj) = sc_obj.get("probe").and_then(|p| p.as_object()) {
                for req_p_key in [
                    "total",
                    "ok",
                    "failed",
                    "max_rtt_ms",
                    "first_sent_us",
                    "last_done_us",
                    "errors",
                ] {
                    if !probe_obj.contains_key(req_p_key) {
                        raw_errs.push(format!(
                            "scenarios[{sc_idx}].probe missing required key '{req_p_key}'"
                        ));
                    }
                }
            }
        }
    }
    if let Some(stab_obj) = obj
        .get("bounded_stability_loop")
        .and_then(|s| s.as_object())
    {
        for req_s_key in [
            "cycles",
            "warmup_cycles",
            "rss_baseline_kib",
            "rss_end_kib",
            "rss_max_kib",
            "fd_baseline",
            "fd_end",
            "fd_max",
            "active_streams_end",
            "total_opens",
            "total_closes",
        ] {
            if !stab_obj.contains_key(req_s_key) {
                raw_errs.push(format!(
                    "bounded_stability_loop missing required key '{req_s_key}'"
                ));
            }
        }
    }
    if !raw_errs.is_empty() {
        return Err(raw_errs);
    }
    let parsed: Phase10ReleaseSummary = match serde_json::from_value(val) {
        Ok(s) => s,
        Err(e) => return Err(vec![format!("summary JSON schema/type error: {e}")]),
    };
    validate_release_summary(&parsed, expected_git_sha)
}

#[derive(Clone, Debug)]
struct ParsedLogIter {
    dur_ms: f64,
    xfer_ms: f64,
    mbps: f64,
    lost: u64,
    dup: u64,
    err: String,
}

#[derive(Clone, Debug)]
struct ParsedLogScenarioSummary {
    passed: usize,
    repeats: usize,
    lost_bytes: u64,
    dup_bytes: u64,
    median_mbps: f64,
    min_mbps: f64,
    max_mbps: f64,
    probes_ok: usize,
    probe_max_ms: f64,
}

#[derive(Clone, Debug)]
struct ParsedLogBidiSummary {
    dur_ms: f64,
    agg_mbps: f64,
    per_dir_mbps: f64,
    corruption: u64,
}

#[derive(Clone, Debug)]
struct ParsedLogStabilitySummary {
    active_streams: usize,
    total_opens: usize,
    total_closes: usize,
}

fn contains_word_failed(text: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"FAILED";
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0;
    while let Some(pos) = text[start..].find("FAILED") {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_word(bytes[abs - 1]);
        let right_idx = abs + needle.len();
        let right_ok = right_idx >= bytes.len() || !is_word(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

fn parse_pos_f64(raw: &str) -> Option<f64> {
    let v: f64 = raw.trim().parse().ok()?;
    (v.is_finite() && v > 0.0).then_some(v)
}

fn parse_log_iter_line(trimmed: &str) -> Option<(String, usize, usize, ParsedLogIter)> {
    let rest = trimmed.strip_prefix('[')?;
    let (bracket, tail) = rest.split_once(']')?;
    let mut hdr_parts = bracket.split_whitespace();
    let label = hdr_parts.next()?.to_string();
    let iter_tok = hdr_parts.next()?;
    if hdr_parts.next().is_some() {
        return None;
    }
    let iter_vals = iter_tok.strip_prefix("iter=")?;
    let (it_s, rep_s) = iter_vals.split_once('/')?;
    let iter_num: usize = it_s.parse().ok()?;
    let total_reps: usize = rep_s.parse().ok()?;

    let cols: Vec<&str> = tail.split('|').map(str::trim).collect();
    if cols.len() != 6 {
        return None;
    }
    let dur_ms = parse_pos_f64(cols[0].strip_prefix("dur=")?.strip_suffix("ms")?)?;
    let xfer_ms = parse_pos_f64(cols[1].strip_prefix("xfer=")?.strip_suffix("ms")?)?;
    let mbps = parse_pos_f64(cols[2].strip_prefix("mbps=")?)?;
    let lost: u64 = cols[3].strip_prefix("lost=")?.parse().ok()?;
    let dup: u64 = cols[4].strip_prefix("dup=")?.parse().ok()?;
    let err = cols[5].strip_prefix("err=")?.to_string();
    Some((
        label,
        iter_num,
        total_reps,
        ParsedLogIter {
            dur_ms,
            xfer_ms,
            mbps,
            lost,
            dup,
            err,
        },
    ))
}

fn parse_log_scenario_summary_line(trimmed: &str) -> Option<(String, ParsedLogScenarioSummary)> {
    let rest = trimmed.strip_prefix("SUMMARY [20x ")?;
    let (label, tail) = rest.split_once("]: ")?;
    let cols: Vec<&str> = tail.split('|').map(str::trim).collect();
    if cols.len() < 7 {
        return None;
    }
    let (p_s, r_s) = cols[0].strip_prefix("passed=")?.split_once('/')?;
    let passed: usize = p_s.parse().ok()?;
    let repeats: usize = r_s.parse().ok()?;
    let lost_bytes: u64 = cols[1].strip_prefix("lost_bytes=")?.parse().ok()?;
    let dup_bytes: u64 = cols[2].strip_prefix("dup_bytes=")?.parse().ok()?;
    let median_mbps = parse_pos_f64(cols[3].strip_prefix("median=")?.strip_suffix(" Mbps")?)?;
    let min_mbps = parse_pos_f64(cols[4].strip_prefix("min=")?.strip_suffix(" Mbps")?)?;
    let max_mbps = parse_pos_f64(cols[5].strip_prefix("max=")?.strip_suffix(" Mbps")?)?;
    let mut probe_parts = cols[6].split_whitespace();
    let probes_ok: usize = probe_parts
        .next()?
        .strip_prefix("probes_ok=")?
        .parse()
        .ok()?;
    let probe_max_ms = parse_pos_f64(
        probe_parts
            .next()?
            .strip_prefix("probe_max=")?
            .strip_suffix("ms")?,
    )?;
    if probe_parts.next().is_some() {
        return None;
    }
    Some((
        label.to_string(),
        ParsedLogScenarioSummary {
            passed,
            repeats,
            lost_bytes,
            dup_bytes,
            median_mbps,
            min_mbps,
            max_mbps,
            probes_ok,
            probe_max_ms,
        },
    ))
}

fn parse_log_bidi_summary_line(trimmed: &str) -> Option<(usize, ParsedLogBidiSummary)> {
    let rest = trimmed.strip_prefix("SUMMARY [LONG_BIDI size=")?;
    let (size_s, tail) = rest.split_once("B]: ")?;
    let size: usize = size_s.parse().ok()?;
    let cols: Vec<&str> = tail.split('|').map(str::trim).collect();
    if cols.len() != 4 {
        return None;
    }
    let dur_ms = parse_pos_f64(cols[0].strip_prefix("dur=")?.strip_suffix("ms")?)?;
    let agg_mbps = parse_pos_f64(cols[1].strip_prefix("agg=")?.strip_suffix(" Mbps")?)?;
    let per_dir_mbps = parse_pos_f64(cols[2].strip_prefix("per_dir=")?.strip_suffix(" Mbps")?)?;
    let corruption: u64 = cols[3].strip_prefix("corruption=")?.parse().ok()?;
    Some((
        size,
        ParsedLogBidiSummary {
            dur_ms,
            agg_mbps,
            per_dir_mbps,
            corruption,
        },
    ))
}

fn parse_log_stability_summary_line(trimmed: &str) -> Option<ParsedLogStabilitySummary> {
    let tail = trimmed.strip_prefix("SUMMARY [BOUNDED_STABILITY_20_CYCLES]: ")?;
    let mut active_streams = None;
    let mut total_opens = None;
    let mut total_closes = None;
    for col in tail.split('|').map(str::trim) {
        if let Some(v) = col.strip_prefix("active_streams=") {
            active_streams = v.parse().ok();
        } else if let Some(v) = col.strip_prefix("total_opens=") {
            total_opens = v.parse().ok();
        } else if let Some(v) = col.strip_prefix("total_closes=") {
            total_closes = v.parse().ok();
        }
    }
    Some(ParsedLogStabilitySummary {
        active_streams: active_streams?,
        total_opens: total_opens?,
        total_closes: total_closes?,
    })
}

/// Strict Phase 10 release log validator + optional log-vs-JSON cross-check (R4-08 #35/#36),
/// mirrored 1:1 across `.github/workflows/{ci,release,desktop-release,android-release}.yml`.
fn validate_release_log_text(
    log_text: &str,
    summary: Option<&Phase10ReleaseSummary>,
) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    let mut pass_lines = 0usize;
    let mut result_lines: Vec<&str> = Vec::new();
    let mut has_failures_section = false;
    let mut parsed_iters: HashMap<(String, usize), ParsedLogIter> = HashMap::new();
    let mut parsed_summaries: HashMap<String, ParsedLogScenarioSummary> = HashMap::new();
    let mut parsed_bidis: HashMap<usize, ParsedLogBidiSummary> = HashMap::new();
    let mut parsed_stabilities: Vec<ParsedLogStabilitySummary> = Vec::new();

    for raw_line in log_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("test") {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.as_slice() == ["test", PHASE10_RELEASE_TEST_NAME, "...", "ok"] {
                pass_lines += 1;
            }
        }
        if line.starts_with("test result:") {
            result_lines.push(line);
        }
        if line.starts_with("failures:") && line.trim() == "failures:" {
            has_failures_section = true;
        }

        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.contains(" iter=") && trimmed.contains(']') {
            match parse_log_iter_line(trimmed) {
                Some((label, iter_num, total_reps, rec)) => {
                    if expected_scenario_spec(&label).is_none() {
                        errs.push(format!("log contains unexpected scenario label '{label}'"));
                    }
                    if total_reps != 20 || !(1..=20).contains(&iter_num) {
                        errs.push(format!(
                            "log iteration out of range for '{label}': iter={iter_num}/{total_reps}"
                        ));
                    }
                    if rec.lost != 0 || rec.dup != 0 || rec.err != "None" {
                        errs.push(format!(
                            "log iteration [{label} iter={iter_num:02}/20] reported failure (lost={}, dup={}, err={})",
                            rec.lost, rec.dup, rec.err
                        ));
                    }
                    if parsed_iters
                        .insert((label.clone(), iter_num), rec)
                        .is_some()
                    {
                        errs.push(format!(
                            "log contains duplicate iteration measurement for [{label} iter={iter_num:02}/20]"
                        ));
                    }
                }
                None => errs.push(format!(
                    "malformed Phase 10 iteration measurement log line: {trimmed:?}"
                )),
            }
        } else if trimmed.starts_with("SUMMARY [20x ") {
            match parse_log_scenario_summary_line(trimmed) {
                Some((label, sc_sum)) => {
                    if expected_scenario_spec(&label).is_none() {
                        errs.push(format!(
                            "log SUMMARY contains unexpected scenario label '{label}'"
                        ));
                    }
                    if sc_sum.passed != 20
                        || sc_sum.repeats != 20
                        || sc_sum.lost_bytes != 0
                        || sc_sum.dup_bytes != 0
                        || sc_sum.probes_ok == 0
                        || sc_sum.probes_ok > PHASE10_MAX_PROBE_TOTAL
                    {
                        errs.push(format!(
                            "log SUMMARY [20x {label}] reported unhealthy totals: {sc_sum:?}"
                        ));
                    }
                    if parsed_summaries.insert(label.clone(), sc_sum).is_some() {
                        errs.push(format!("log contains duplicate SUMMARY [20x {label}] line"));
                    }
                }
                None => errs.push(format!(
                    "malformed Phase 10 scenario SUMMARY log line: {trimmed:?}"
                )),
            }
        } else if trimmed.starts_with("SUMMARY [LONG_BIDI ") {
            match parse_log_bidi_summary_line(trimmed) {
                Some((size, bidi)) => {
                    if !PHASE10_EXPECTED_LONG_BIDI_SIZES.contains(&size) {
                        errs.push(format!("log LONG_BIDI contains unexpected size={size}"));
                    }
                    if bidi.corruption != 0 {
                        errs.push(format!(
                            "log LONG_BIDI size={size} reported corruption={}",
                            bidi.corruption
                        ));
                    }
                    if parsed_bidis.insert(size, bidi).is_some() {
                        errs.push(format!(
                            "log contains duplicate LONG_BIDI summary for size={size}"
                        ));
                    }
                }
                None => errs.push(format!(
                    "malformed Phase 10 LONG_BIDI log line: {trimmed:?}"
                )),
            }
        } else if trimmed.starts_with("SUMMARY [BOUNDED_STABILITY_20_CYCLES]:") {
            match parse_log_stability_summary_line(trimmed) {
                Some(stab) => parsed_stabilities.push(stab),
                None => errs.push(format!(
                    "malformed Phase 10 BOUNDED_STABILITY_20_CYCLES log line: {trimmed:?}"
                )),
            }
        }
    }

    if pass_lines != 1 {
        errs.push(format!(
            "log must contain exactly 1 passing test line for '{PHASE10_RELEASE_TEST_NAME}', found {pass_lines}"
        ));
    }
    if result_lines.len() != 1 {
        errs.push(format!(
            "log must contain exactly 1 'test result:' summary block, found {}",
            result_lines.len()
        ));
    } else {
        let toks: Vec<&str> = result_lines[0].split_whitespace().collect();
        let is_clean_pass = toks.len() >= 7
            && toks[0] == "test"
            && toks[1] == "result:"
            && toks[2] == "ok."
            && toks[3] == "1"
            && toks[4] == "passed;"
            && toks[5] == "0"
            && toks[6] == "failed;";
        if !is_clean_pass {
            let is_zero_pass = toks.len() >= 5
                && toks[0] == "test"
                && toks[1] == "result:"
                && toks[2] == "ok."
                && toks[3] == "0"
                && toks[4] == "passed;";
            if is_zero_pass {
                errs.push("cargo test matched 0 passed tests (never treated as pass)".into());
            } else {
                errs.push(format!(
                    "log test result line is not a clean single pass: {:?}",
                    result_lines[0]
                ));
            }
        }
    }
    if contains_word_failed(log_text) {
        errs.push("log contains FAILED token (rejected even when rc == 0)".into());
    }
    if has_failures_section {
        errs.push("log contains cargo test 'failures:' section".into());
    }

    // R4-08 #35: Require ALL 120 expected (scenario, 1..=20) measurement lines, 6 scenario
    // summaries, 3 long bidi summaries, and 1 bounded stability summary.
    let mut missing_iters: Vec<String> = Vec::new();
    for (label, _, _) in PHASE10_REQUIRED_SCENARIO_SPECS {
        for iter_i in 1..=20usize {
            if !parsed_iters.contains_key(&(label.to_string(), iter_i)) {
                missing_iters.push(format!("{label}#{iter_i:02}"));
            }
        }
        if !parsed_summaries.contains_key(label) {
            errs.push(format!("log missing SUMMARY [20x {label}] line"));
        }
    }
    if !missing_iters.is_empty() {
        let preview = missing_iters
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        errs.push(format!(
            "log missing {} of 120 expected iteration measurement line(s) (e.g. {preview})",
            missing_iters.len()
        ));
    }
    for req_sz in PHASE10_EXPECTED_LONG_BIDI_SIZES {
        if !parsed_bidis.contains_key(&req_sz) {
            errs.push(format!(
                "log missing SUMMARY [LONG_BIDI size={req_sz}B] line"
            ));
        }
    }
    let expected_exact_opens = (PHASE10_STABILITY_WARMUP_CYCLES
        + PHASE10_STABILITY_MEASURED_CYCLES)
        * PHASE10_STABILITY_STREAMS_PER_CYCLE;
    if parsed_stabilities.len() != 1 {
        errs.push(format!(
            "log must contain exactly 1 SUMMARY [BOUNDED_STABILITY_20_CYCLES] line, found {}",
            parsed_stabilities.len()
        ));
    } else {
        let st = &parsed_stabilities[0];
        if st.active_streams != 0
            || st.total_opens != expected_exact_opens
            || st.total_closes != expected_exact_opens
        {
            errs.push(format!(
                "log BOUNDED_STABILITY_20_CYCLES invalid: active_streams={} opens={} closes={} (expected 0/{expected_exact_opens}/{expected_exact_opens})",
                st.active_streams, st.total_opens, st.total_closes
            ));
        }
    }

    // R4-08 #36: Cross-check parsed log measurements against JSON summary when provided.
    if let Some(sum) = summary {
        for sc in &sum.scenarios {
            if let Some(log_sc) = parsed_summaries.get(&sc.label) {
                if log_sc.probes_ok != sc.probe.ok {
                    errs.push(format!(
                        "log-vs-JSON mismatch for {}: log probes_ok={} != json probe.ok={}",
                        sc.label, log_sc.probes_ok, sc.probe.ok
                    ));
                }
                if (log_sc.median_mbps - sc.median_mbps).abs() > 0.002
                    || (log_sc.min_mbps - sc.min_mbps).abs() > 0.002
                    || (log_sc.max_mbps - sc.max_mbps).abs() > 0.002
                {
                    errs.push(format!(
                        "log-vs-JSON speed summary mismatch for {}: log=({},{},{}) vs json=({},{},{})",
                        sc.label,
                        log_sc.min_mbps,
                        log_sc.median_mbps,
                        log_sc.max_mbps,
                        sc.min_mbps,
                        sc.median_mbps,
                        sc.max_mbps
                    ));
                }
                if let Some(json_pmax) = sc.probe.max_rtt_ms
                    && (log_sc.probe_max_ms - json_pmax).abs() > 0.15
                {
                    errs.push(format!(
                        "log-vs-JSON probe_max mismatch for {}: log={}ms vs json={json_pmax:.3}ms",
                        sc.label, log_sc.probe_max_ms
                    ));
                }
            }
            for it in &sc.iterations {
                if let Some(log_it) = parsed_iters.get(&(sc.label.clone(), it.iteration)) {
                    if log_it.lost != it.lost_bytes || log_it.dup != it.dup_bytes {
                        errs.push(format!(
                            "log-vs-JSON byte-accounting mismatch for {} iter={}: log(lost={}, dup={}) != json(lost={}, dup={})",
                            sc.label,
                            it.iteration,
                            log_it.lost,
                            log_it.dup,
                            it.lost_bytes,
                            it.dup_bytes
                        ));
                    }
                    if (log_it.err == "None") != it.error.is_none() {
                        errs.push(format!(
                            "log-vs-JSON error mismatch for {} iter={}: log err={} vs json error={:?}",
                            sc.label, it.iteration, log_it.err, it.error
                        ));
                    }
                    if (log_it.dur_ms - it.duration_ms).abs() > 0.15 {
                        errs.push(format!(
                            "log-vs-JSON duration mismatch for {} iter={}: log={}ms vs json={}ms",
                            sc.label, it.iteration, log_it.dur_ms, it.duration_ms
                        ));
                    }
                    if let Some(t_ms) = it.transfer_duration_ms
                        && (log_it.xfer_ms - t_ms).abs() > 0.15
                    {
                        errs.push(format!(
                            "log-vs-JSON transfer_duration mismatch for {} iter={}: log={}ms vs json={}ms",
                            sc.label, it.iteration, log_it.xfer_ms, t_ms
                        ));
                    }
                    if (log_it.mbps - it.mbps).abs() > 0.002 {
                        errs.push(format!(
                            "log-vs-JSON mbps mismatch for {} iter={}: log={} vs json={}",
                            sc.label, it.iteration, log_it.mbps, it.mbps
                        ));
                    }
                }
            }
        }
        for b in &sum.long_transfers_bidi {
            if let Some(log_b) = parsed_bidis.get(&b.bytes_per_dir)
                && ((log_b.agg_mbps - b.agg_mbps).abs() > 0.05
                    || (log_b.per_dir_mbps - b.per_dir_mbps).abs() > 0.05
                    || (log_b.dur_ms - b.duration_ms).abs() > 1.0)
            {
                errs.push(format!(
                    "log-vs-JSON LONG_BIDI mismatch for size={}: log={log_b:?} vs json={b:?}",
                    b.bytes_per_dir
                ));
            }
        }
        if let Some(stab) = &sum.bounded_stability_loop
            && let Some(log_st) = parsed_stabilities.first()
            && (log_st.active_streams != stab.active_streams_end
                || log_st.total_opens != stab.total_opens
                || log_st.total_closes != stab.total_closes)
        {
            errs.push(format!(
                "log-vs-JSON stability mismatch: log={log_st:?} vs json(active={}, opens={}, closes={})",
                stab.active_streams_end, stab.total_opens, stab.total_closes
            ));
        }
    }

    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

struct Phase10SummaryTracker {
    out_path: Option<std::path::PathBuf>,
    expected_git_sha: Option<String>,
    summary: Phase10ReleaseSummary,
    finalized: bool,
}

impl Phase10SummaryTracker {
    fn new(out_path: Option<String>, git_sha: Option<String>) -> Self {
        Self::new_with_expected_sha(out_path, git_sha.clone(), git_sha)
    }

    fn new_with_expected_sha(
        out_path: Option<String>,
        git_sha: Option<String>,
        expected_git_sha: Option<String>,
    ) -> Self {
        Self {
            out_path: out_path.map(std::path::PathBuf::from),
            expected_git_sha,
            summary: Phase10ReleaseSummary {
                schema_version: PHASE10_SUMMARY_SCHEMA_VERSION,
                platform: Some(std::env::consts::OS.to_string()),
                status: "running".into(),
                stage: "init".into(),
                git_sha,
                rtt_ms: 200,
                repeats_per_scenario: 20,
                scenarios: Vec::new(),
                long_transfers_bidi: Vec::new(),
                bounded_stability_loop: None,
                errors: Vec::new(),
                validation_errors: None,
                exit_code: None,
                failure_kind: None,
            },
            finalized: false,
        }
    }

    fn set_stage(&mut self, stage: impl Into<String>) {
        self.summary.stage = stage.into();
    }

    /// Low-1: Register an in-progress scenario immediately and flush so any crash at the start
    /// or middle of the scenario preserves progress on disk.
    fn begin_scenario(
        &mut self,
        label: &str,
        method: &str,
        payload_bytes: usize,
        repeats: usize,
    ) -> usize {
        self.set_stage(format!("part1:{label}"));
        self.summary.scenarios.push(Phase10ScenarioSummary {
            label: label.to_string(),
            method: method.to_string(),
            payload_bytes,
            repeats,
            passed: 0,
            lost_bytes_total: 0,
            dup_bytes_total: 0,
            median_mbps: 0.0,
            min_mbps: 0.0,
            max_mbps: 0.0,
            probe: TunnelProbeReport {
                total: 0,
                ok: 0,
                failed: 0,
                max_rtt_ms: None,
                first_sent_us: None,
                last_done_us: None,
                errors: Vec::new(),
            },
            iterations: Vec::with_capacity(repeats),
        });
        let idx = self.summary.scenarios.len() - 1;
        let _ = self.flush_to_disk();
        idx
    }

    /// Low-1: Persist each completed iteration incrementally to the in-progress scenario and disk
    /// so a panic on iteration N preserves iterations 1..N-1 in the crash diagnostic JSON.
    fn record_iteration(&mut self, sc_idx: usize, rec: Phase10IterationRecord) {
        let sc = &mut self.summary.scenarios[sc_idx];
        sc.lost_bytes_total = sc.lost_bytes_total.saturating_add(rec.lost_bytes);
        sc.dup_bytes_total = sc.dup_bytes_total.saturating_add(rec.dup_bytes);
        if rec.error.is_none() && rec.lost_bytes == 0 && rec.dup_bytes == 0 {
            sc.passed += 1;
        }
        sc.iterations.push(rec);
        let valid_mbps: Vec<f64> = sc
            .iterations
            .iter()
            .filter(|i| i.mbps.is_finite() && i.mbps > 0.0)
            .map(|i| i.mbps)
            .collect();
        if !valid_mbps.is_empty() {
            let med = median(&valid_mbps);
            let min = valid_mbps.iter().copied().fold(f64::INFINITY, f64::min);
            let max = valid_mbps.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            sc.median_mbps = (med * 1000.0).round() / 1000.0;
            sc.min_mbps = (min * 1000.0).round() / 1000.0;
            sc.max_mbps = (max * 1000.0).round() / 1000.0;
        }
        let _ = self.flush_to_disk();
    }

    /// Finalize an in-progress scenario with its completed probe report and exact summary statistics.
    fn complete_scenario(&mut self, sc_idx: usize, probe: TunnelProbeReport, mbps_runs: &[f64]) {
        let sc = &mut self.summary.scenarios[sc_idx];
        sc.probe = probe;
        if !mbps_runs.is_empty() {
            let med = median(mbps_runs);
            let min = mbps_runs.iter().copied().fold(f64::INFINITY, f64::min);
            let max = mbps_runs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            sc.median_mbps = (med * 1000.0).round() / 1000.0;
            sc.min_mbps = (min * 1000.0).round() / 1000.0;
            sc.max_mbps = (max * 1000.0).round() / 1000.0;
        }
        let _ = self.flush_to_disk();
    }

    fn flush_to_disk(&self) -> Result<(), String> {
        let Some(path) = &self.out_path else {
            return Ok(());
        };
        let json = serde_json::to_string_pretty(&self.summary)
            .map_err(|e| format!("failed to serialize Phase10ReleaseSummary JSON: {e}"))?;
        write_file_atomic(path, json.as_bytes())
    }

    fn fail_and_panic(&mut self, err: String) -> ! {
        self.summary.status = "failed".into();
        self.summary.errors.push(err.clone());
        self.finalized = true;
        if let Err(write_err) = self.flush_to_disk() {
            eprintln!("[Phase 10] WARNING: failed to flush partial summary on error: {write_err}");
        } else if let Some(path) = &self.out_path {
            println!(
                "[Phase 10] wrote partial/failure summary artifact to {} (stage={})",
                path.display(),
                self.summary.stage
            );
        }
        panic!("{err}");
    }

    fn finish_and_write(&mut self) {
        self.summary.stage = "complete".into();
        self.summary.status = "pass".into();
        if let Err(validation_errs) =
            validate_release_summary(&self.summary, self.expected_git_sha.as_deref())
        {
            self.fail_and_panic(format!(
                "Phase 10 release summary failed completeness validation: {}",
                validation_errs.join("; ")
            ));
        }
        self.finalized = true;
        self.flush_to_disk().unwrap_or_else(|e| panic!("{e}"));
        if let Some(path) = &self.out_path {
            println!(
                "[Phase 10] wrote release long-matrix summary artifact to {}",
                path.display()
            );
        }
    }
}

impl Drop for Phase10SummaryTracker {
    fn drop(&mut self) {
        if !self.finalized {
            self.summary.status = "failed".into();
            if self.summary.errors.is_empty() {
                self.summary.errors.push(format!(
                    "aborted/panicked during stage '{}'",
                    self.summary.stage
                ));
            }
            let _ = self.flush_to_disk();
        }
    }
}

#[test]
fn phase10_m14_git_sha_resolution_summary_validation_and_partial_flush() {
    // 1. resolve_git_sha() MUST return a valid 40-char hex SHA in a git checkout, even when
    //    PHASE10_GIT_SHA and GITHUB_SHA are absent (never null on local runs!).
    let local_sha =
        resolve_git_sha_with_env(None, None, std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("resolve_git_sha must resolve HEAD SHA in git checkout without env vars");
    assert!(
        is_valid_git_sha(&local_sha),
        "resolved local git_sha must be 40-char hex, got {local_sha:?}"
    );
    let current_sha = resolve_git_sha().expect("resolve_git_sha() must return Some in checkout");
    assert!(
        is_valid_git_sha(&current_sha),
        "resolve_git_sha() returned invalid SHA: {current_sha:?}"
    );

    // Env precedence: PHASE10_GIT_SHA > GITHUB_SHA > git HEAD.
    let fake_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let fake_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    assert_eq!(
        resolve_git_sha_with_env(
            Some(fake_a),
            Some(fake_b),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        )
        .as_deref(),
        Some(fake_a)
    );
    assert_eq!(
        resolve_git_sha_with_env(
            Some("  "),
            Some(fake_b),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        )
        .as_deref(),
        Some(fake_b)
    );

    // 2. Build a mathematically self-consistent valid summary and confirm validation passes, then
    //    test ALL negative cases (8 baseline + 9 Astra M11 bypass cases + null-item JSON case).
    let make_scenario = |label: &str| {
        let (method, payload_bytes) = expected_scenario_spec(label).unwrap_or(("GET", 4 * MIB));
        let iterations: Vec<Phase10IterationRecord> = (1..=20)
            .map(|i| {
                let mbps = 30.0 + (i as f64) * 0.1;
                let transfer_ms =
                    ((payload_bytes as f64 * 8.0) / (mbps * 1000.0) * 10.0).round() / 10.0;
                let duration_ms = ((transfer_ms + 0.4) * 10.0).round() / 10.0;
                Phase10IterationRecord {
                    iteration: i,
                    duration_ms,
                    transfer_duration_ms: Some(transfer_ms),
                    mbps: (mbps * 1000.0).round() / 1000.0,
                    lost_bytes: 0,
                    dup_bytes: 0,
                    error: None,
                }
            })
            .collect();
        let vals: Vec<f64> = iterations.iter().map(|it| it.mbps).collect();
        Phase10ScenarioSummary {
            label: label.to_string(),
            method: method.to_string(),
            payload_bytes,
            repeats: 20,
            passed: 20,
            lost_bytes_total: 0,
            dup_bytes_total: 0,
            median_mbps: (median(&vals) * 1000.0).round() / 1000.0,
            min_mbps: vals.iter().copied().fold(f64::INFINITY, f64::min),
            max_mbps: vals.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            probe: TunnelProbeReport {
                total: 4,
                ok: 4,
                failed: 0,
                max_rtt_ms: Some(212.5),
                first_sent_us: Some(100),
                last_done_us: Some(2_000_000),
                errors: Vec::new(),
            },
            iterations,
        }
    };

    let valid_summary = Phase10ReleaseSummary {
        schema_version: PHASE10_SUMMARY_SCHEMA_VERSION,
        platform: Some("linux".into()),
        status: "pass".into(),
        stage: "complete".into(),
        git_sha: Some(local_sha.clone()),
        rtt_ms: 200,
        repeats_per_scenario: 20,
        scenarios: PHASE10_REQUIRED_SCENARIO_SPECS
            .iter()
            .map(|(l, _, _)| make_scenario(l))
            .collect(),
        long_transfers_bidi: PHASE10_EXPECTED_LONG_BIDI_SIZES
            .iter()
            .map(|&sz| {
                let duration_ms = 250.0;
                let agg = ((sz as f64 * 2.0) * 8.0) / (duration_ms * 1000.0);
                let agg_mbps = (agg * 100.0).round() / 100.0;
                let per_dir_mbps = ((agg / 2.0) * 100.0).round() / 100.0;
                Phase10LongBidiSummary {
                    bytes_per_dir: sz,
                    duration_ms,
                    agg_mbps,
                    per_dir_mbps,
                }
            })
            .collect(),
        bounded_stability_loop: Some(Phase10StabilitySummary {
            cycles: 20,
            warmup_cycles: 3,
            rss_baseline_kib: Some(40_000),
            rss_end_kib: Some(41_000),
            rss_max_kib: 42_000,
            fd_baseline: Some(20),
            fd_end: Some(20),
            fd_max: 24,
            active_streams_end: 0,
            total_opens: 92,
            total_closes: 92,
        }),
        errors: Vec::new(),
        validation_errors: None,
        exit_code: None,
        failure_kind: None,
    };
    assert!(
        validate_release_summary(&valid_summary, Some(&local_sha)).is_ok(),
        "complete valid summary must pass validation: {:?}",
        validate_release_summary(&valid_summary, Some(&local_sha))
    );
    let valid_json_str = serde_json::to_string(&valid_summary).unwrap();
    assert!(
        validate_release_summary_json(&valid_json_str, Some(&local_sha)).is_ok(),
        "serialized valid summary JSON must pass raw JSON validation"
    );

    // Baseline negative cases:
    let mut empty_scenarios = valid_summary.clone();
    empty_scenarios.scenarios.clear();
    assert!(validate_release_summary(&empty_scenarios, None).is_err());

    let mut missing_one = valid_summary.clone();
    missing_one.scenarios.pop();
    let errs = validate_release_summary(&missing_one, None).unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("L2_GET_16MiB_200ms")),
        "expected missing scenario error, got {errs:?}"
    );

    let mut partial_rep = valid_summary.clone();
    partial_rep.scenarios[0].passed = 19;
    assert!(validate_release_summary(&partial_rep, None).is_err());

    let mut bad_probe = valid_summary.clone();
    bad_probe.scenarios[0].probe.failed = 1;
    assert!(validate_release_summary(&bad_probe, None).is_err());

    let mut null_sha = valid_summary.clone();
    null_sha.git_sha = None;
    assert!(validate_release_summary(&null_sha, None).is_err());

    let mut mismatched_sha = valid_summary.clone();
    mismatched_sha.git_sha = Some(fake_a.into());
    assert!(validate_release_summary(&mismatched_sha, Some(&local_sha)).is_err());

    let mut missing_bidi = valid_summary.clone();
    missing_bidi.long_transfers_bidi.pop();
    assert!(validate_release_summary(&missing_bidi, None).is_err());

    let mut missing_stab = valid_summary.clone();
    missing_stab.bounded_stability_loop = None;
    assert!(validate_release_summary(&missing_stab, None).is_err());

    // M11 Negative Case 1: 19 distinct iterations + 1 duplicate index.
    let mut dup_iter = valid_summary.clone();
    dup_iter.scenarios[0].iterations[19].iteration = 19;
    assert!(validate_release_summary(&dup_iter, None).is_err());

    // M11 Negative Case 2: 20 minimal iteration objects containing only lost_bytes/dup_bytes.
    {
        let mut v: serde_json::Value = serde_json::from_str(&valid_json_str).unwrap();
        v["scenarios"][0]["iterations"] = serde_json::Value::Array(
            (0..20)
                .map(|_| serde_json::json!({"lost_bytes": 0, "dup_bytes": 0}))
                .collect(),
        );
        assert!(validate_release_summary_json(&v.to_string(), Some(&local_sha)).is_err());
    }

    // M11 Negative Case 3: missing top-level stage and errors keys.
    {
        let mut v: serde_json::Value = serde_json::from_str(&valid_json_str).unwrap();
        v.as_object_mut().unwrap().remove("stage");
        v.as_object_mut().unwrap().remove("errors");
        assert!(validate_release_summary_json(&v.to_string(), Some(&local_sha)).is_err());
    }

    // M11 Negative Case 4: wrong method, wrong payload_bytes, negative/mismatched median.
    let mut wrong_method = valid_summary.clone();
    wrong_method.scenarios[0].method = "POST".into();
    assert!(validate_release_summary(&wrong_method, None).is_err());

    let mut wrong_payload = valid_summary.clone();
    wrong_payload.scenarios[0].payload_bytes = 8 * MIB;
    assert!(validate_release_summary(&wrong_payload, None).is_err());

    let mut neg_median = valid_summary.clone();
    neg_median.scenarios[0].median_mbps = -1.0;
    assert!(validate_release_summary(&neg_median, None).is_err());

    let mut mismatched_median = valid_summary.clone();
    mismatched_median.scenarios[0].median_mbps += 0.5;
    assert!(validate_release_summary(&mismatched_median, None).is_err());

    // M11 Negative Case 5: probe total=0 with ok>0 and missing failed key.
    {
        let mut bad_probe_total = valid_summary.clone();
        bad_probe_total.scenarios[0].probe.total = 0;
        assert!(validate_release_summary(&bad_probe_total, None).is_err());

        let mut v: serde_json::Value = serde_json::from_str(&valid_json_str).unwrap();
        v["scenarios"][0]["probe"]
            .as_object_mut()
            .unwrap()
            .remove("failed");
        v["scenarios"][0]["probe"]["total"] = serde_json::json!(0);
        assert!(validate_release_summary_json(&v.to_string(), Some(&local_sha)).is_err());
    }

    // M11 Negative Case 6: duplicate bad scenario inserted before good scenario.
    let mut dup_bad_before_good = valid_summary.clone();
    let mut bad_first = make_scenario("L2_GET_4MiB_200ms");
    bad_first.passed = 0;
    bad_first.lost_bytes_total = 1024;
    dup_bad_before_good.scenarios.insert(0, bad_first);
    assert!(validate_release_summary(&dup_bad_before_good, None).is_err());

    // M11 Negative Case 7: stability loop with only 1 open and 1 close (below expected 92).
    let mut one_open = valid_summary.clone();
    one_open
        .bounded_stability_loop
        .as_mut()
        .unwrap()
        .total_opens = 1;
    one_open
        .bounded_stability_loop
        .as_mut()
        .unwrap()
        .total_closes = 1;
    assert!(validate_release_summary(&one_open, None).is_err());

    // M11 Negative Case 8: extra 7th failing scenario appended.
    let mut seventh_scenario = valid_summary.clone();
    let mut extra = make_scenario("L2_GET_4MiB_200ms");
    extra.label = "L2_EXTRA_BAD_200ms".into();
    extra.passed = 0;
    extra.lost_bytes_total = 4096;
    seventh_scenario.scenarios.push(extra);
    assert!(validate_release_summary(&seventh_scenario, None).is_err());

    // M11 Negative Case 9: negative per_dir_mbps and inconsistent RSS/FD.
    let mut neg_per_dir = valid_summary.clone();
    neg_per_dir.long_transfers_bidi[0].per_dir_mbps = -10.0;
    assert!(validate_release_summary(&neg_per_dir, None).is_err());

    let mut bad_rss = valid_summary.clone();
    bad_rss.bounded_stability_loop.as_mut().unwrap().rss_max_kib = 1000;
    assert!(validate_release_summary(&bad_rss, None).is_err());

    // M11 Negative Case 10 (Python AttributeError case): null entry inside iterations array.
    {
        let mut v: serde_json::Value = serde_json::from_str(&valid_json_str).unwrap();
        v["scenarios"][0]["iterations"][3] = serde_json::Value::Null;
        assert!(validate_release_summary_json(&v.to_string(), Some(&local_sha)).is_err());
    }

    // M11 / N7 Parity: raw JSON missing explicit "error" key on an iteration MUST be rejected
    // identically to Python (even though Rust struct uses Option<String>).
    {
        let mut v: serde_json::Value = serde_json::from_str(&valid_json_str).unwrap();
        v["scenarios"][0]["iterations"][0]
            .as_object_mut()
            .unwrap()
            .remove("error");
        let errs = validate_release_summary_json(&v.to_string(), Some(&local_sha))
            .expect_err("missing explicit 'error' key on iteration must be rejected");
        assert!(
            errs.iter().any(|e| e.contains("error")),
            "expected missing error key message, got {errs:?}"
        );
    }

    // R4-08 #33: transfer_duration_ms is MANDATORY on schema_version >= 2 (omitting it on even
    // one iteration MUST be rejected in both struct and raw JSON validators).
    {
        let mut v: serde_json::Value = serde_json::from_str(&valid_json_str).unwrap();
        v["scenarios"][0]["iterations"][0]
            .as_object_mut()
            .unwrap()
            .remove("transfer_duration_ms");
        let errs = validate_release_summary_json(&v.to_string(), Some(&local_sha))
            .expect_err("R4-08 #33: omitting transfer_duration_ms on schema v2 must be rejected");
        assert!(
            errs.iter().any(|e| e.contains("transfer_duration_ms")),
            "expected missing transfer_duration_ms error, got {errs:?}"
        );

        let mut missing_td_struct = valid_summary.clone();
        missing_td_struct.scenarios[0].iterations[0].transfer_duration_ms = None;
        assert!(
            validate_release_summary(&missing_td_struct, Some(&local_sha)).is_err(),
            "R4-08 #33: None transfer_duration_ms must be rejected"
        );
    }

    // N7 Mutation 1: impossibly short duration_ms=0.001 with realistic mbps=32.7.
    {
        let mut short_dur = valid_summary.clone();
        short_dur.scenarios[0].iterations[0].duration_ms = 0.001;
        short_dur.scenarios[0].iterations[0].transfer_duration_ms = Some(0.001);
        assert!(
            validate_release_summary(&short_dur, Some(&local_sha)).is_err(),
            "N7-1: duration_ms=0.001 with mbps~30 must be rejected"
        );
    }

    // N7 Mutation 2: hardcoded mbps=1.0 across all 20 rows (and min/median/max=1.0) while
    // duration_ms remains ~1025ms, plus inflated mbps=100.0 and mismatched transfer_duration_ms.
    {
        let mut flat_mbps = valid_summary.clone();
        for it in &mut flat_mbps.scenarios[0].iterations {
            it.mbps = 1.0;
        }
        flat_mbps.scenarios[0].min_mbps = 1.0;
        flat_mbps.scenarios[0].median_mbps = 1.0;
        flat_mbps.scenarios[0].max_mbps = 1.0;
        assert!(
            validate_release_summary(&flat_mbps, Some(&local_sha)).is_err(),
            "N7-2a: hardcoded mbps=1.0 with ~1025ms duration must be rejected"
        );

        let mut inflated_mbps = valid_summary.clone();
        for it in &mut inflated_mbps.scenarios[0].iterations {
            it.mbps = 100.0;
        }
        inflated_mbps.scenarios[0].min_mbps = 100.0;
        inflated_mbps.scenarios[0].median_mbps = 100.0;
        inflated_mbps.scenarios[0].max_mbps = 100.0;
        assert!(
            validate_release_summary(&inflated_mbps, Some(&local_sha)).is_err(),
            "N7-2b: inflated mbps=100.0 with ~1025ms duration must be rejected"
        );

        let mut bad_inner_dur = valid_summary.clone();
        bad_inner_dur.scenarios[0].iterations[0].transfer_duration_ms = Some(500.0);
        assert!(
            validate_release_summary(&bad_inner_dur, Some(&local_sha)).is_err(),
            "N7-2c: transfer_duration_ms disagreeing with mbps formula must be rejected"
        );

        let mut inner_gt_outer = valid_summary.clone();
        let dur = inner_gt_outer.scenarios[0].iterations[0].duration_ms;
        inner_gt_outer.scenarios[0].iterations[0].transfer_duration_ms = Some(dur + 5.0);
        assert!(
            validate_release_summary(&inner_gt_outer, Some(&local_sha)).is_err(),
            "N7-2d: transfer_duration_ms exceeding duration_ms must be rejected"
        );

        let mut null_inner = serde_json::from_str::<serde_json::Value>(&valid_json_str).unwrap();
        null_inner["scenarios"][0]["iterations"][0]["transfer_duration_ms"] =
            serde_json::Value::Null;
        assert!(
            validate_release_summary_json(&null_inner.to_string(), Some(&local_sha)).is_err(),
            "N7-2e: explicit null transfer_duration_ms must be rejected"
        );
    }

    // N7 Mutation 3: probe timestamps first_sent_us == last_done_us == 1 (or span < max_rtt_ms).
    {
        let mut eq_probe_ts = valid_summary.clone();
        eq_probe_ts.scenarios[0].probe.first_sent_us = Some(1);
        eq_probe_ts.scenarios[0].probe.last_done_us = Some(1);
        assert!(
            validate_release_summary(&eq_probe_ts, Some(&local_sha)).is_err(),
            "N7-3a: first_sent_us == last_done_us == 1 must be rejected"
        );

        let mut short_probe_span = valid_summary.clone();
        short_probe_span.scenarios[0].probe.first_sent_us = Some(10);
        short_probe_span.scenarios[0].probe.last_done_us = Some(5_000); // 4.99ms < 212.5ms
        assert!(
            validate_release_summary(&short_probe_span, Some(&local_sha)).is_err(),
            "N7-3b: probe time span shorter than max_rtt_ms must be rejected"
        );
    }

    // N7 Mutation 4: stability loop total_opens == total_closes == 93 (expected exact 92).
    {
        let mut extra_open = valid_summary.clone();
        extra_open
            .bounded_stability_loop
            .as_mut()
            .unwrap()
            .total_opens = 93;
        extra_open
            .bounded_stability_loop
            .as_mut()
            .unwrap()
            .total_closes = 93;
        assert!(
            validate_release_summary(&extra_open, Some(&local_sha)).is_err(),
            "N7-4: stability loop opens/closes=93 (must be exact 92) must be rejected"
        );
    }

    // N7 Mutation 5: status == "pass" combined with non-empty validation_errors, exit_code=1, or failure_kind.
    {
        let mut pass_with_val_errs = valid_summary.clone();
        pass_with_val_errs.validation_errors = Some(vec!["stale error".into()]);
        assert!(
            validate_release_summary(&pass_with_val_errs, Some(&local_sha)).is_err(),
            "N7-5a: pass with non-empty validation_errors must be rejected"
        );

        let mut pass_with_rc = valid_summary.clone();
        pass_with_rc.exit_code = Some(1);
        assert!(
            validate_release_summary(&pass_with_rc, Some(&local_sha)).is_err(),
            "N7-5b: pass with exit_code=1 must be rejected"
        );

        let mut pass_with_fk = valid_summary.clone();
        pass_with_fk.failure_kind = Some("validation_failed".into());
        assert!(
            validate_release_summary(&pass_with_fk, Some(&local_sha)).is_err(),
            "N7-5c: pass with failure_kind must be rejected"
        );

        let mut raw_contradiction: serde_json::Value =
            serde_json::from_str(&valid_json_str).unwrap();
        raw_contradiction["validation_errors"] = serde_json::json!(["contradiction"]);
        raw_contradiction["exit_code"] = serde_json::json!(1);
        assert!(
            validate_release_summary_json(&raw_contradiction.to_string(), Some(&local_sha))
                .is_err()
        );
    }

    // 3. Low-1: Incremental partial scenario persistence on panic (start, iter 19, and probe/drain)
    //    plus expected_git_sha enforcement in finish_and_write().
    let out_file = std::env::temp_dir().join(format!(
        "leshiy-phase10-m14-partial-{}.json",
        std::process::id()
    ));

    // 3a. Mid-scenario panic on iteration 19 preserves iterations 1..=18 in crash JSON!
    let _ = std::fs::remove_file(&out_file);
    let out_str = out_file.to_str().unwrap().to_string();
    let panic_iter19 = std::panic::catch_unwind(|| {
        let mut tracker = Phase10SummaryTracker::new(Some(out_str), Some(local_sha.clone()));
        tracker
            .summary
            .scenarios
            .push(make_scenario("L2_GET_4MiB_200ms"));
        let sc_idx = tracker.begin_scenario("L2_POST_4MiB_200ms", "POST", 4 * MIB, 20);
        for iter_i in 1..=18usize {
            tracker.set_stage(format!("part1:L2_POST_4MiB_200ms:iter={iter_i}/20"));
            tracker.record_iteration(
                sc_idx,
                Phase10IterationRecord {
                    iteration: iter_i,
                    duration_ms: 1000.0,
                    transfer_duration_ms: Some(999.5),
                    mbps: 32.5,
                    lost_bytes: 0,
                    dup_bytes: 0,
                    error: None,
                },
            );
        }
        tracker.set_stage("part1:L2_POST_4MiB_200ms:iter=19/20");
        panic!("simulated panic during iteration 19");
    });
    assert!(panic_iter19.is_err());
    let flushed_raw =
        std::fs::read_to_string(&out_file).expect("crash diagnostic JSON must exist on disk");
    let flushed: Phase10ReleaseSummary =
        serde_json::from_str(&flushed_raw).expect("crash diagnostic JSON must parse");
    assert_eq!(flushed.status, "failed");
    assert_eq!(flushed.stage, "part1:L2_POST_4MiB_200ms:iter=19/20");
    assert_eq!(flushed.git_sha.as_deref(), Some(local_sha.as_str()));
    assert_eq!(flushed.scenarios.len(), 2);
    assert_eq!(flushed.scenarios[1].label, "L2_POST_4MiB_200ms");
    assert_eq!(
        flushed.scenarios[1].iterations.len(),
        18,
        "panic on iter 19 must preserve iterations 1..=18 incrementally"
    );
    assert_eq!(flushed.scenarios[1].iterations[0].iteration, 1);
    assert_eq!(flushed.scenarios[1].iterations[17].iteration, 18);
    assert_eq!(flushed.scenarios[1].passed, 18);
    assert!(validate_release_summary(&flushed, Some(&local_sha)).is_err());

    // 3b. Panic at start of scenario (before iter 1 completes) and panic at probe stop preserve state.
    let _ = std::fs::remove_file(&out_file);
    let out_str = out_file.to_str().unwrap().to_string();
    let panic_start = std::panic::catch_unwind(|| {
        let mut tracker = Phase10SummaryTracker::new(Some(out_str), Some(local_sha.clone()));
        let _sc_idx = tracker.begin_scenario("L2_GET_4MiB_200ms", "GET", 4 * MIB, 20);
        tracker.set_stage("part1:L2_GET_4MiB_200ms:iter=1/20");
        panic!("simulated panic before iter 1 finished");
    });
    assert!(panic_start.is_err());
    let start_flushed: Phase10ReleaseSummary =
        serde_json::from_str(&std::fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(start_flushed.status, "failed");
    assert_eq!(start_flushed.scenarios.len(), 1);
    assert!(start_flushed.scenarios[0].iterations.is_empty());

    let _ = std::fs::remove_file(&out_file);
    let out_str = out_file.to_str().unwrap().to_string();
    let panic_probe = std::panic::catch_unwind(|| {
        let mut tracker = Phase10SummaryTracker::new(Some(out_str), Some(local_sha.clone()));
        let sc_idx = tracker.begin_scenario("L2_GET_4MiB_200ms", "GET", 4 * MIB, 20);
        for iter_i in 1..=20usize {
            tracker.record_iteration(
                sc_idx,
                Phase10IterationRecord {
                    iteration: iter_i,
                    duration_ms: 1000.0,
                    transfer_duration_ms: Some(999.5),
                    mbps: 32.5,
                    lost_bytes: 0,
                    dup_bytes: 0,
                    error: None,
                },
            );
        }
        tracker.set_stage("part1:L2_GET_4MiB_200ms:probe_stop");
        panic!("simulated panic while stopping concurrent probe");
    });
    assert!(panic_probe.is_err());
    let probe_flushed: Phase10ReleaseSummary =
        serde_json::from_str(&std::fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(probe_flushed.status, "failed");
    assert_eq!(probe_flushed.stage, "part1:L2_GET_4MiB_200ms:probe_stop");
    assert_eq!(probe_flushed.scenarios[0].iterations.len(), 20);
    assert!(validate_release_summary(&probe_flushed, Some(&local_sha)).is_err());

    // 3c. Tracker finish_and_write enforces expected_git_sha (never passing None when SHA is known).
    let _ = std::fs::remove_file(&out_file);
    let out_str = out_file.to_str().unwrap().to_string();
    let mut bad_sha_summary = valid_summary.clone();
    bad_sha_summary.git_sha = Some(fake_a.into());
    let sha_mismatch_panic = std::panic::catch_unwind(move || {
        let mut tracker = Phase10SummaryTracker::new_with_expected_sha(
            Some(out_str),
            Some(fake_a.into()),
            Some(local_sha.clone()),
        );
        tracker.summary = bad_sha_summary;
        tracker.finish_and_write();
    });
    assert!(
        sha_mismatch_panic.is_err(),
        "finish_and_write must reject mismatched expected_git_sha"
    );
    let mismatch_flushed: Phase10ReleaseSummary =
        serde_json::from_str(&std::fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(mismatch_flushed.status, "failed");
    assert!(
        mismatch_flushed
            .errors
            .iter()
            .any(|e| e.contains("git_sha mismatch"))
    );
    let _ = std::fs::remove_file(&out_file);
}

#[test]
fn phase10_r4_08_validator_parity_probe_pacing_u64_platform_log_and_atomic_manifest() {
    let sha = "7bd7dfa739847b2ef2b296bf13c7297d4391f79c";
    let make_scenario = |label: &str, probe_count: usize, span_us: u64| {
        let (method, payload_bytes) = expected_scenario_spec(label).unwrap();
        let iterations: Vec<Phase10IterationRecord> = (1..=20)
            .map(|i| {
                let mbps = 32.5 + (i as f64) * 0.05;
                let transfer_ms =
                    ((payload_bytes as f64 * 8.0) / (mbps * 1000.0) * 10.0).round() / 10.0;
                let duration_ms = ((transfer_ms + 0.1) * 10.0).round() / 10.0;
                Phase10IterationRecord {
                    iteration: i,
                    duration_ms,
                    transfer_duration_ms: Some(transfer_ms),
                    mbps: (mbps * 1000.0).round() / 1000.0,
                    lost_bytes: 0,
                    dup_bytes: 0,
                    error: None,
                }
            })
            .collect();
        let vals: Vec<f64> = iterations.iter().map(|it| it.mbps).collect();
        Phase10ScenarioSummary {
            label: label.to_string(),
            method: method.to_string(),
            payload_bytes,
            repeats: 20,
            passed: 20,
            lost_bytes_total: 0,
            dup_bytes_total: 0,
            median_mbps: (median(&vals) * 1000.0).round() / 1000.0,
            min_mbps: vals.iter().copied().fold(f64::INFINITY, f64::min),
            max_mbps: vals.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            probe: TunnelProbeReport {
                total: probe_count,
                ok: probe_count,
                failed: 0,
                max_rtt_ms: Some(208.73),
                first_sent_us: Some(900),
                last_done_us: Some(900 + span_us),
                errors: Vec::new(),
            },
            iterations,
        }
    };

    let build_matching_log = |summary: &Phase10ReleaseSummary| -> String {
        let mut out = String::new();
        out.push_str("running 1 test\n");
        for sc in &summary.scenarios {
            for it in &sc.iterations {
                let xfer = it.transfer_duration_ms.unwrap_or(it.duration_ms);
                out.push_str(&format!(
                    "  [{} iter={:02}/20] dur={:.1}ms | xfer={:.1}ms | mbps={:.3} | lost={} | dup={} | err={:?}\n",
                    sc.label,
                    it.iteration,
                    it.duration_ms,
                    xfer,
                    it.mbps,
                    it.lost_bytes,
                    it.dup_bytes,
                    it.error
                ));
            }
            out.push_str(&format!(
                "SUMMARY [20x {}]: passed={}/{} | lost_bytes={} | dup_bytes={} | median={:.3} Mbps | min={:.3} Mbps | max={:.3} Mbps | probes_ok={} probe_max={:.1}ms | runs=[]\n",
                sc.label,
                sc.passed,
                sc.repeats,
                sc.lost_bytes_total,
                sc.dup_bytes_total,
                sc.median_mbps,
                sc.min_mbps,
                sc.max_mbps,
                sc.probe.ok,
                sc.probe.max_rtt_ms.unwrap_or(0.0)
            ));
        }
        for b in &summary.long_transfers_bidi {
            out.push_str(&format!(
                "SUMMARY [LONG_BIDI size={}B]: dur={:.0}ms | agg={:.2} Mbps | per_dir={:.2} Mbps | corruption=0\n",
                b.bytes_per_dir, b.duration_ms, b.agg_mbps, b.per_dir_mbps
            ));
        }
        if let Some(st) = &summary.bounded_stability_loop {
            out.push_str(&format!(
                "SUMMARY [BOUNDED_STABILITY_20_CYCLES]: rss_baseline_kib={:?} | rss_end_kib={:?} | rss_max_kib={} | fd_baseline={:?} | fd_end={:?} | fd_max={} | active_streams={} | total_opens={} | total_closes={}\n",
                st.rss_baseline_kib,
                st.rss_end_kib,
                st.rss_max_kib,
                st.fd_baseline,
                st.fd_end,
                st.fd_max,
                st.active_streams_end,
                st.total_opens,
                st.total_closes
            ));
        }
        out.push_str(&format!("test {PHASE10_RELEASE_TEST_NAME} ... ok\n\n"));
        out.push_str("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 11 filtered out; finished in 258.00s\n");
        out
    };

    let valid = Phase10ReleaseSummary {
        schema_version: PHASE10_SUMMARY_SCHEMA_VERSION,
        platform: Some("linux".into()),
        status: "pass".into(),
        stage: "complete".into(),
        git_sha: Some(sha.into()),
        rtt_ms: 200,
        repeats_per_scenario: 20,
        scenarios: PHASE10_REQUIRED_SCENARIO_SPECS
            .iter()
            .map(|(l, _, _)| make_scenario(l, 30, 20_682_005))
            .collect(),
        long_transfers_bidi: PHASE10_EXPECTED_LONG_BIDI_SIZES
            .iter()
            .map(|&sz| {
                let duration_ms = 250.0;
                let agg = ((sz as f64 * 2.0) * 8.0) / (duration_ms * 1000.0);
                Phase10LongBidiSummary {
                    bytes_per_dir: sz,
                    duration_ms,
                    agg_mbps: (agg * 100.0).round() / 100.0,
                    per_dir_mbps: ((agg / 2.0) * 100.0).round() / 100.0,
                }
            })
            .collect(),
        bounded_stability_loop: Some(Phase10StabilitySummary {
            cycles: 20,
            warmup_cycles: 3,
            rss_baseline_kib: Some(13_788),
            rss_end_kib: Some(13_788),
            rss_max_kib: 13_788,
            fd_baseline: Some(20),
            fd_end: Some(20),
            fd_max: 20,
            active_streams_end: 0,
            total_opens: 92,
            total_closes: 92,
        }),
        errors: Vec::new(),
        validation_errors: None,
        exit_code: None,
        failure_kind: None,
    };
    let valid_json = serde_json::to_string(&valid).unwrap();
    let valid_log = build_matching_log(&valid);
    assert!(validate_release_summary_json(&valid_json, Some(sha)).is_ok());
    assert!(validate_release_log_text(&valid_log, Some(&valid)).is_ok());
    assert!(validate_release_log_text(&valid_log, None).is_ok());

    // Case #31: 30 sequential probes finishing in 220_000 us (220 ms) MUST be rejected!
    {
        let mut fast_probes = valid.clone();
        fast_probes.scenarios[0].probe.total = 30;
        fast_probes.scenarios[0].probe.ok = 30;
        fast_probes.scenarios[0].probe.first_sent_us = Some(0);
        fast_probes.scenarios[0].probe.last_done_us = Some(220_000);
        let errs = validate_release_summary(&fast_probes, Some(sha))
            .expect_err("R4-08 #31: 30 sequential probes in 220ms must be rejected");
        assert!(
            errs.iter().any(|e| e.contains("sequential pacing")),
            "expected sequential pacing error, got {errs:?}"
        );
    }

    // Case #32: u64 overflow (total = ok = 2^64) and >1_000_000 sanity bound MUST be rejected!
    {
        let overflow_json = valid_json.replacen(
            r#""total":30,"ok":30"#,
            r#""total":18446744073709551616,"ok":18446744073709551616"#,
            1,
        );
        assert!(
            validate_release_summary_json(&overflow_json, Some(sha)).is_err(),
            "R4-08 #32: 2^64 probe counts must be rejected"
        );

        let mut huge_probes = valid.clone();
        huge_probes.scenarios[0].probe.total = PHASE10_MAX_PROBE_TOTAL + 1;
        huge_probes.scenarios[0].probe.ok = PHASE10_MAX_PROBE_TOTAL + 1;
        huge_probes.scenarios[0].probe.last_done_us = Some(u64::MAX);
        assert!(
            validate_release_summary(&huge_probes, Some(sha)).is_err(),
            "R4-08 #32: probe count above sanity cap must be rejected"
        );
    }

    // Case #33: omitting transfer_duration_ms on a single iteration MUST be rejected!
    {
        let mut v: serde_json::Value = serde_json::from_str(&valid_json).unwrap();
        v["scenarios"][0]["iterations"][0]
            .as_object_mut()
            .unwrap()
            .remove("transfer_duration_ms");
        assert!(
            validate_release_summary_json(&v.to_string(), Some(sha)).is_err(),
            "R4-08 #33: missing transfer_duration_ms must be rejected"
        );
    }

    // Case #34: explicit platform parity for empty RSS/FD with max=0.
    {
        let mut empty_res = valid.clone();
        let st = empty_res.bounded_stability_loop.as_mut().unwrap();
        st.rss_baseline_kib = None;
        st.rss_end_kib = None;
        st.rss_max_kib = 0;
        st.fd_baseline = None;
        st.fd_end = None;
        st.fd_max = 0;

        // Absent platform defaults to linux -> REJECTED.
        empty_res.platform = None;
        assert!(
            validate_release_summary(&empty_res, Some(sha)).is_err(),
            "R4-08 #34: absent platform (default linux) must reject empty RSS/FD"
        );
        // Explicit linux -> REJECTED.
        empty_res.platform = Some("linux".into());
        assert!(
            validate_release_summary(&empty_res, Some(sha)).is_err(),
            "R4-08 #34: linux platform must reject empty RSS/FD"
        );
        // Explicit non-linux -> ACCEPTED when max==0!
        empty_res.platform = Some("macos".into());
        assert!(
            validate_release_summary(&empty_res, Some(sha)).is_ok(),
            "R4-08 #34: explicit non-linux platform may omit RSS/FD when max==0: {:?}",
            validate_release_summary(&empty_res, Some(sha))
        );
        // Non-linux with non-zero max when baseline/end are None -> REJECTED.
        empty_res
            .bounded_stability_loop
            .as_mut()
            .unwrap()
            .rss_max_kib = 100;
        assert!(
            validate_release_summary(&empty_res, Some(sha)).is_err(),
            "R4-08 #34: non-linux with None baseline/end but non-zero rss_max_kib must be rejected"
        );
        // Invalid platform value in raw JSON -> REJECTED.
        let mut bad_plat: serde_json::Value = serde_json::from_str(&valid_json).unwrap();
        bad_plat["platform"] = serde_json::json!("");
        assert!(validate_release_summary_json(&bad_plat.to_string(), Some(sha)).is_err());
    }

    // Case #35: stripped log containing only pass + test result lines MUST be rejected!
    {
        let stripped_log = format!(
            "test {PHASE10_RELEASE_TEST_NAME} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 11 filtered out; finished in 0.01s\n"
        );
        let errs = validate_release_log_text(&stripped_log, Some(&valid))
            .expect_err("R4-08 #35: stripped log without 120 measurement lines must be rejected");
        assert!(
            errs.iter().any(|e| e.contains("120")),
            "expected missing 120 measurement lines error, got {errs:?}"
        );

        // Missing just 1 of 120 measurement lines -> REJECTED.
        let one_missing = valid_log
            .lines()
            .filter(|l| !l.contains("[L2_GET_4MiB_200ms iter=01/20]"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(validate_release_log_text(&one_missing, Some(&valid)).is_err());

        // Duplicate measurement line -> REJECTED.
        let first_iter_line = valid_log
            .lines()
            .find(|l| l.contains("[L2_GET_4MiB_200ms iter=01/20]"))
            .unwrap();
        let dup_log = format!("{first_iter_line}\n{valid_log}");
        assert!(validate_release_log_text(&dup_log, Some(&valid)).is_err());
    }

    // Case #36: log reporting lost=1 while JSON claims lost_bytes=0 MUST be rejected!
    {
        let mutated_log = valid_log.replacen("lost=0 | dup=0", "lost=1 | dup=0", 1);
        let errs = validate_release_log_text(&mutated_log, Some(&valid))
            .expect_err("R4-08 #36: log lost=1 vs JSON lost_bytes=0 must be rejected");
        assert!(
            errs.iter().any(|e| e.contains("lost=1")),
            "expected lost=1 error, got {errs:?}"
        );

        // Speed mismatch between log and JSON -> REJECTED.
        let mut mutated_json_sum = valid.clone();
        mutated_json_sum.scenarios[0].iterations[0].mbps += 1.0;
        assert!(
            validate_release_log_text(&valid_log, Some(&mutated_json_sum)).is_err(),
            "R4-08 #36: log-vs-JSON mbps contradiction must be rejected"
        );
    }

    // Atomic cross-binary manifest write leaves no leftover .tmp files and overwrites cleanly.
    {
        let dir = std::env::temp_dir().join(format!(
            "leshiy-phase10-atomic-manifest-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let manifest_path = dir.join("manifest.json");
        write_cross_binary_manifest(&manifest_path, r#"{"v":1}"#).unwrap();
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            r#"{"v":1}"#
        );
        write_cross_binary_manifest(&manifest_path, r#"{"v":2}"#).unwrap();
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            r#"{"v":2}"#
        );
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["manifest.json".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// TEST 8 (#[ignore], --release): 20x Consecutive L2 @200ms Repeats (4/8/12/16 MiB),
// 16/32/64 MiB Bidirectional Long Transfers, and Bounded Stability Loop
// ============================================================================

/// Release-targeted verification suite covering §11.1, §11.3 item 3, and P2/M15:
/// 1. 20 consecutive clean repeats at 200 ms RTT of L2 scenarios
///    (`4 MiB` GET/POST, `8 MiB` POST, `12 MiB` GET/POST, and `16 MiB` GET) over full REALITY +
///    `PipelinedTcpProxy` + `ControlledHttpServer` with concurrent latency probes, asserting
///    20/20 passed, 0 lost bytes, 0 duplicated bytes, and 0 probe failures.
/// 2. Full bidirectional long transfers: `16 MiB + 137`, `32 MiB + 251`, `64 MiB + 509` bytes.
/// 3. Bounded lab stability loop (3 warm-up + 20 mixed burst/pause cycles) checking `VmRSS` and
///    open FD count (explicitly a bounded lab loop, NOT a 30-60 min real-clock soak).
/// 4. Optionally writes a structured JSON summary artifact (SHA, parameters, per-iteration
///    durations/errors, probe stats, stability metrics) when `PHASE10_SUMMARY_OUT` is set.
///
/// Run with:
/// `cargo test --release --locked -p leshiy-tspu-lab --test phase10_regression_matrix phase10_release_20x_l2_200ms_and_64mib_and_stability_soak -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn phase10_release_20x_l2_200ms_and_64mib_and_stability_soak() {
    let git_sha = resolve_git_sha();
    let summary_out = std::env::var("PHASE10_SUMMARY_OUT")
        .ok()
        .filter(|s| !s.is_empty());
    let mut tracker = Phase10SummaryTracker::new(summary_out, git_sha);

    // --- Part 1: 20 consecutive clean repeats of 4/8/12/16 MiB GET/POST at 200 ms RTT ---
    println!(
        "\n=== PHASE 10 PART 1: 20x CONSECUTIVE L2 REPEATS @200ms RTT (4/8/12/16 MiB GET/POST) ==="
    );
    {
        tracker.set_stage("part1:setup");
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
        let tunnel = Arc::new(RealityTunnel::from_conn(conn, Some(proxy.local_addr())));

        let scenarios = [
            ("L2_GET_4MiB_200ms", false, 4 * MIB),
            ("L2_POST_4MiB_200ms", true, 4 * MIB),
            ("L2_POST_8MiB_200ms", true, 8 * MIB),
            ("L2_GET_12MiB_200ms", false, 12 * MIB),
            ("L2_POST_12MiB_200ms", true, 12 * MIB),
            ("L2_GET_16MiB_200ms", false, 16 * MIB),
        ];

        for (sc_idx, (label, is_post, size)) in scenarios.into_iter().enumerate() {
            let method = if is_post { "POST" } else { "GET" };
            let tracker_sc_idx = tracker.begin_scenario(label, method, size, 20);
            let mut mbps_runs = Vec::with_capacity(20);
            let mut passed = 0usize;
            let mut lost_total = 0u64;
            let mut dup_total = 0u64;

            let probes = RealityTunnelProbeRunner::spawn(
                tunnel.clone(),
                http.local_addr(),
                Duration::from_millis(500),
                Duration::from_secs(10),
                format!("rel-{sc_idx}"),
            );

            for rep in 0..20usize {
                tracker.set_stage(format!("part1:{label}:iter={}/20", rep + 1));
                let req_id = format!("p10-{sc_idx}-{rep}");
                let seed = 0x1060_0000 + (sc_idx as u64) * 1000 + rep as u64;
                let iter_t0 = Instant::now();
                let (mbps, transfer_ms, lost, dup) = if is_post {
                    run_reality_http_post_verified_timed(&tunnel, &http, &req_id, size, seed).await
                } else {
                    run_reality_http_get_verified_timed(&tunnel, &http, &req_id, size, seed).await
                };
                let iter_ms = iter_t0.elapsed().as_secs_f64() * 1000.0;
                lost_total += lost;
                dup_total += dup;
                let iter_err = if lost == 0 && dup == 0 {
                    passed += 1;
                    None
                } else {
                    Some(format!("lost={lost}, dup={dup}"))
                };
                println!(
                    "  [{label} iter={:02}/20] dur={iter_ms:.1}ms | xfer={transfer_ms:.1}ms | mbps={mbps:.3} | lost={lost} | dup={dup} | err={iter_err:?}",
                    rep + 1
                );
                tracker.record_iteration(
                    tracker_sc_idx,
                    Phase10IterationRecord {
                        iteration: rep + 1,
                        duration_ms: (iter_ms * 10.0).round() / 10.0,
                        transfer_duration_ms: Some((transfer_ms * 10.0).round() / 10.0),
                        mbps: (mbps * 1000.0).round() / 1000.0,
                        lost_bytes: lost,
                        dup_bytes: dup,
                        error: iter_err,
                    },
                );
                mbps_runs.push(mbps);
            }

            tracker.set_stage(format!("part1:{label}:probe_stop"));
            let probe_report = probes.stop().await;
            tracker.set_stage(format!("part1:{label}:wait_active_streams_zero"));
            wait_active_streams_zero(&metrics, label).await;

            let med = median(&mbps_runs);
            let min = mbps_runs.iter().copied().fold(f64::INFINITY, f64::min);
            let max = mbps_runs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let rounded: Vec<f64> = mbps_runs
                .iter()
                .map(|v| (v * 100.0).round() / 100.0)
                .collect();

            let probe_health = probe_report
                .ensure_healthy_with_min_interval_us(label, PHASE10_RELEASE_PROBE_MIN_INTERVAL_US);
            let probe_ok_count = probe_report.ok;
            tracker.complete_scenario(tracker_sc_idx, probe_report, &mbps_runs);

            let probe_max_ms = match probe_health {
                Ok(ms) => ms,
                Err(e) => tracker.fail_and_panic(e),
            };
            println!(
                "SUMMARY [20x {label}]: passed={passed}/20 | lost_bytes={lost_total} | dup_bytes={dup_total} | median={med:.3} Mbps | min={min:.3} Mbps | max={max:.3} Mbps | probes_ok={probe_ok_count} probe_max={probe_max_ms:.1}ms | runs={rounded:?}"
            );
            if passed != 20 {
                tracker.fail_and_panic(format!(
                    "{label}: all 20 consecutive runs must pass (passed={passed}/20)"
                ));
            }
            if lost_total != 0 {
                tracker.fail_and_panic(format!(
                    "{label}: 0 lost bytes required (lost_total={lost_total})"
                ));
            }
            if dup_total != 0 {
                tracker.fail_and_panic(format!(
                    "{label}: 0 duplicated bytes required (dup_total={dup_total})"
                ));
            }
        }

        drop(tunnel);
        proxy.shutdown().await;
        http.shutdown().await;
    }

    // --- Part 2: Full bidirectional long transfers (16, 32, 64 MiB + non-multiple tail) ---
    println!("\n=== PHASE 10 PART 2: LONG BIDIRECTIONAL TRANSFERS (16 / 32 / 64 MiB + TAIL) ===");
    {
        tracker.set_stage("part2:setup");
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

        for (idx, &size) in PHASE10_EXPECTED_LONG_BIDI_SIZES.iter().enumerate() {
            tracker.set_stage(format!("part2:long_bidi:{size}B"));
            let seed_ul = 0x1071_0000 + idx as u64;
            let seed_dl = 0x1072_0000 + idx as u64;
            let dur =
                run_mux_bidi_case(&mut cli, size, seed_ul, seed_dl, Duration::from_secs(120)).await;
            let dur_ms = dur.as_secs_f64() * 1000.0;
            let agg_mbps = ((size * 2) as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0);
            println!(
                "SUMMARY [LONG_BIDI size={size}B]: dur={dur_ms:.0}ms | agg={agg_mbps:.2} Mbps | per_dir={:.2} Mbps | corruption=0",
                agg_mbps / 2.0
            );
            tracker
                .summary
                .long_transfers_bidi
                .push(Phase10LongBidiSummary {
                    bytes_per_dir: size,
                    duration_ms: (dur_ms * 10.0).round() / 10.0,
                    agg_mbps: (agg_mbps * 100.0).round() / 100.0,
                    per_dir_mbps: ((agg_mbps / 2.0) * 100.0).round() / 100.0,
                });
            let _ = tracker.flush_to_disk();
        }

        let cs = cli_diag.snapshot();
        let ss = srv_diag.snapshot();
        if cs.late_data_after_close_dropped != 0
            || ss.late_data_after_close_dropped != 0
            || cs.rx_try_send_failed != 0
            || ss.rx_try_send_failed != 0
            || cs.rx_buffer_overflow_resets != 0
            || ss.rx_buffer_overflow_resets != 0
            || cli.session_buffered_bytes() != 0
        {
            tracker.fail_and_panic(format!(
                "part2 mux diagnostics non-zero: cli={cs:?} srv={ss:?} session_buffered_bytes={}",
                cli.session_buffered_bytes()
            ));
        }

        drop(cli);
        srv_task.await.unwrap();
        proxy.shutdown().await;
    }

    // --- Part 3: Bounded lab stability loop (3 warm-up + 20 mixed burst/pause cycles) ---
    println!(
        "\n=== PHASE 10 PART 3: BOUNDED LAB STABILITY LOOP (20 CYCLES; NOT A 30-60 MIN SOAK) ==="
    );
    {
        tracker.set_stage("part3:setup");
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
            tracker.set_stage(format!("part3:stability:cycle={cycle}/23"));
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
            if l1 + l2 + l3 != 0 || d1 + d2 + d3 != 0 {
                tracker.fail_and_panic(format!(
                    "stability cycle={cycle} byte error: lost={} dup={}",
                    l1 + l2 + l3,
                    d1 + d2 + d3
                ));
            }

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

        let summary = Phase10StabilitySummary {
            cycles: 20,
            warmup_cycles: 3,
            rss_baseline_kib: rss_baseline,
            rss_end_kib: rss_end,
            rss_max_kib: rss_max,
            fd_baseline,
            fd_end,
            fd_max,
            active_streams_end: metrics.active(),
            total_opens: metrics.opens(),
            total_closes: metrics.closes(),
        };
        tracker.summary.bounded_stability_loop = Some(summary);
        let _ = tracker.flush_to_disk();

        drop(tunnel);
        proxy.shutdown().await;
        if let Ok(h) = Arc::try_unwrap(http) {
            h.shutdown().await;
        }

        if let (Some(base), Some(end)) = (fd_baseline, fd_end)
            && end > base + 8
        {
            tracker.fail_and_panic(format!(
                "monotonic FD leak detected across 20 cycles: baseline={base}, end={end}, max={fd_max}"
            ));
        }
        if let (Some(base), Some(end)) = (rss_baseline, rss_end)
            && end > base + 32 * KIB as u64
        {
            tracker.fail_and_panic(format!(
                "monotonic VmRSS growth detected across 20 cycles: baseline={base} KiB, end={end} KiB, max={rss_max} KiB"
            ));
        }
    }

    tracker.finish_and_write();
}
