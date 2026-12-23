#![forbid(unsafe_code)]
//! Wave 4A — Live AEGIS Runtime Integration & Stabilization E2E Proof Suite.
//!
//! Closes Problems #1, #2, #4, #5, and #7 with 100% real loopback servers, real sockets,
//! real cryptographic handshakes, and zero mocks:
//!
//! 1. `real_transport_auto_races_via_connection_manager_under_udp_blackhole` (Problem #1):
//!    Proves `RealTransport` in `TransportPref::Auto` races QUICv2 and REALITY TCP via
//!    `ConnectionManager::race_transports()` (~600ms stagger) instead of waiting for a 3s+
//!    sequential QUIC timeout, populates `remote_addr()`, records `DecisionLog` events, and
//!    echoes live traffic cleanly.
//! 2. `endpoint_selector_auto_fails_over_from_dead_server_a_to_server_b` (Problems #2 & #4):
//!    Proves `ReconnectingTunnel::spawn_with_failover(...)` + `FailoverPool` + `EndpointSelector`
//!    automatically fails over from killed Server A (`"amsterdam"`) to healthy Server B (`"tokyo"`),
//!    updates `subscribe_server_ip()`, records failover decisions in `DecisionLog`, and resumes
//!    live bidirectional traffic end-to-end through Server B.
//! 3. `live_long_lived_ssh_stream_survives_10_real_carrier_roams` (Problem #5):
//!    Proves ONE single long-lived multiplexed stream over real `ContinuityTransport` +
//!    `SessionRegistry` (Qeli `SessionLifecycle` + `OrphanLimiter`) survives 10 consecutive hard
//!    TCP carrier kills (`SO_LINGER(0)` RST) with brand-new ephemeral client TCP ports, real
//!    HMAC-SHA256 `Resume`/`ResumeAck` handshakes, mid-flight transfers, idle gaps, and stale
//!    `ReapTicket` replay attacks — with 0 resets, 0 lost/duplicated/corrupt bytes, and 0 leaked
//!    orphans.
//! 4. `live_reality_metrics_sink_and_user_revocation_e2e` (Problem #7 & Qeli Revocation):
//!    Proves `run_reality_server_with_options(...)` fires real hot-path `MetricsSink` counters
//!    (balanced stream open/close, exact >= 32 KiB upload/download byte counts, connection and
//!    resume telemetry) and enforces instant sticky per-user revocation via
//!    `SessionRegistry::revoke_user(short_id)`.

use bytes::Bytes;
use leshiy_client::{
    DecisionLog, FailoverCandidate, FailoverPool, HandshakePacer, InterfaceType, IpFamily,
    NetworkFingerprint, NetworkProfileCache, RealTransport, ReconnectParams, ReconnectingTunnel,
    SelectorMode, Transport, TransportPref, Tunnel, UsageProfile,
};
use leshiy_core::ResourceProfile;
use leshiy_core::continuity::{
    ContinuityConfig, ContinuityState, ContinuityTransport, ResumeAckPayload, ResumeToken,
    SessionId,
};
use leshiy_core::frame::{Frame, FrameType, base_type};
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{Mux, MuxOptions, Role};
use leshiy_core::session::{Session, SessionReader, SessionWriter};
use leshiy_core::transport::{FrameRead, FrameWrite};
use leshiy_core::version::{CAP_FLOWCONTROL, CAP_KEEPALIVE, CAP_SESSION_RESUME, Hello};
use leshiy_reality::DirectEgress;
use leshiy_reality::client::ClientDialOptions;
use leshiy_reality::config::{
    AegisUriOptions, ClientAuthConfig, QuicEndpoint, ServerAuthConfig, format_reality_uri_aegis,
};
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::metrics::MetricsSink;
use leshiy_reality::micro_pool::{
    connect_reality_resumable, derive_resume_key, dial_reality_carrier,
};
use leshiy_reality::replay::ReplayGuard;
use leshiy_reality::server::{
    RealityServerOptions, run_reality_server_with_options, serve_connection_with_options,
};
use leshiy_reality::session_registry::{LifecycleError, ReapTicket, SessionRegistry, SessionState};
use leshiy_reality::user::InMemoryUserStore;
use leshiy_tls::desync::DesyncMode;
use leshiy_tls::fingerprint::Profile;
use leshiy_tspu_lab::{CensorRule, TspuUdpProxy};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use socket2::SockRef;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

// ============================================================================
// Shared Real-Server & Live Socket Helpers
// ============================================================================

async fn spawn_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_rustls_dest(sni: &str) -> (String, JoinHandle<()>) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![sni.to_string()]).unwrap();
    let cert_der: CertificateDer<'static> = cert.into();
    let key_der: PrivateKeyDer<'static> =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let server_cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(stream).await;
            });
        }
    });
    (addr, task)
}

#[derive(Default)]
struct KillSwitch {
    killed: std::sync::atomic::AtomicBool,
    wakers: Mutex<Vec<std::task::Waker>>,
}

impl KillSwitch {
    fn kill(&self) {
        self.killed.store(true, Ordering::Release);
        let wakers = std::mem::take(&mut *self.wakers.lock().unwrap());
        for w in wakers {
            w.wake();
        }
    }

    fn is_killed(&self) -> bool {
        self.killed.load(Ordering::Acquire)
    }

    fn register(&self, waker: &std::task::Waker) {
        self.wakers.lock().unwrap().push(waker.clone());
    }
}

/// Safe wrapper over a live `TcpStream` that simulates an immediate server process crash when
/// `KillSwitch::kill()` fires: wakes parked `Mux` reader/writer tasks, sets `SO_LINGER(0)` so
/// dropping emits a genuine kernel TCP RST, and returns `ConnectionReset`.
struct KillableTcpStream {
    inner: TcpStream,
    switch: Arc<KillSwitch>,
}

impl tokio::io::AsyncRead for KillableTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.switch.is_killed() {
            let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "server killed",
            )));
        }
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Pending => {
                self.switch.register(cx.waker());
                if self.switch.is_killed() {
                    let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "server killed",
                    )))
                } else {
                    std::task::Poll::Pending
                }
            }
            ready => ready,
        }
    }
}

impl tokio::io::AsyncWrite for KillableTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.switch.is_killed() {
            let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "server killed",
            )));
        }
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
            std::task::Poll::Pending => {
                self.switch.register(cx.waker());
                if self.switch.is_killed() {
                    let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "server killed",
                    )))
                } else {
                    std::task::Poll::Pending
                }
            }
            ready => ready,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.switch.is_killed() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "server killed",
            )));
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Live REALITY server whose listener AND active connection sockets/mux tasks can be killed
/// atomically (cleanly simulating a hard server crash with genuine TCP RST + closed listener).
struct AbortableReality {
    addr: SocketAddr,
    public_key: [u8; 32],
    short_id: [u8; 8],
    accepted: Arc<AtomicUsize>,
    kill_switch: Arc<KillSwitch>,
    shutdown_tx: watch::Sender<bool>,
    server_task: JoinHandle<()>,
    dest_task: JoinHandle<()>,
}

impl AbortableReality {
    fn accepted_count(&self) -> usize {
        self.accepted.load(Ordering::Relaxed)
    }

    async fn kill(self) {
        self.kill_switch.kill();
        let _ = self.shutdown_tx.send(true);
        let _ = self.server_task.await;
        self.dest_task.abort();
    }
}

async fn spawn_abortable_reality_on(
    bind_addr: SocketAddr,
    sni: &str,
    server_static: [u8; 32],
    short_id: [u8; 8],
    options: RealityServerOptions,
) -> AbortableReality {
    let (dest, dest_task) = spawn_rustls_dest(sni).await;
    let public_key = PublicKey::from(&StaticSecret::from(server_static)).to_bytes();

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(server_static),
        server_names: HashSet::from([sni.to_string()]),
        short_ids: HashSet::from([short_id]),
        max_time_diff: Duration::from_secs(120),
        dest,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });
    let cert = Arc::new(ServerCert::generate());
    let listener = TcpListener::bind(bind_addr).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    let kill_switch = Arc::new(KillSwitch::default());
    let kill_switch_srv = Arc::clone(&kill_switch);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let server_task = tokio::spawn(async move {
        let store: Arc<dyn leshiy_reality::user::UserStore> = Arc::new(
            InMemoryUserStore::from_short_ids(scfg.short_ids.iter().copied()),
        );
        let egress: Arc<dyn leshiy_reality::Egress> = Arc::new(DirectEgress::allowing_private());
        let replay = Arc::new(ReplayGuard::new(scfg.max_time_diff.saturating_mul(2)));
        let shutdown_template = shutdown_rx.clone();
        let mut conns = JoinSet::new();

        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(|&s| s) => break,
                res = listener.accept() => {
                    let Ok((sock, _)) = res else { break; };
                    let _ = sock.set_nodelay(true);
                    accepted_srv.fetch_add(1, Ordering::Relaxed);
                    let mut conn_shutdown = shutdown_template.clone();
                    let killable = KillableTcpStream {
                        inner: sock,
                        switch: Arc::clone(&kill_switch_srv),
                    };
                    let (c, st, eg, ce, rp, opt) = (
                        Arc::clone(&scfg),
                        Arc::clone(&store),
                        Arc::clone(&egress),
                        Arc::clone(&cert),
                        Arc::clone(&replay),
                        options.clone(),
                    );
                    conns.spawn(async move {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as u32)
                            .unwrap_or(0);
                        tokio::select! {
                            biased;
                            _ = conn_shutdown.wait_for(|&s| s) => {}
                            _ = serve_connection_with_options(killable, c, st, eg, ce, rp, now, opt) => {}
                        }
                    });
                }
            }
        }
        drop(listener);
        conns.shutdown().await;
    });

    AbortableReality {
        addr,
        public_key,
        short_id,
        accepted,
        kill_switch,
        shutdown_tx,
        server_task,
        dest_task,
    }
}

async fn assert_echo_sha256(tunnel: &dyn Tunnel, target: &str, payload: &[u8], timeout: Duration) {
    let expected_hash = Sha256::digest(payload);
    let stream = tunnel.open(target).await.expect("open proxied echo stream");
    let total = payload.len();

    let send_fut = async {
        for chunk in payload.chunks(4096) {
            stream
                .send(Bytes::copy_from_slice(chunk))
                .await
                .expect("stream send failed");
        }
    };

    let recv_fut = async {
        let mut got = Vec::with_capacity(total);
        while got.len() < total {
            let chunk = stream.recv().await.expect("stream recv failed");
            assert!(
                !chunk.is_empty(),
                "stream closed early after {}/{total} bytes",
                got.len()
            );
            got.extend_from_slice(&chunk);
        }
        got
    };

    let (_, got) = tokio::time::timeout(timeout, async { tokio::join!(send_fut, recv_fut) })
        .await
        .expect("bidirectional echo timed out");

    assert_eq!(got.len(), total, "echo byte length mismatch");
    assert_eq!(Sha256::digest(&got), expected_hash, "SHA-256 mismatch");
    assert_eq!(got, payload, "byte-for-byte echo integrity mismatch");
    let _ = stream.close().await;
}

/// Real loopback TCP carrier with an in-path `SO_LINGER(0)` kill handle so the test can
/// abruptly tear down an active carrier with a genuine kernel TCP RST on both peers.
struct LiveTcpCarrier {
    client_port: u16,
    kill_tx: watch::Sender<bool>,
    relay_task: JoinHandle<()>,
}

impl LiveTcpCarrier {
    async fn kill(self) {
        let _ = self.kill_tx.send(true);
        let _ = self.relay_task.await;
    }
}

type NoiseCarrierHalves = (
    SessionReader<TcpStream>,
    SessionWriter<TcpStream>,
    SessionReader<TcpStream>,
    SessionWriter<TcpStream>,
    LiveTcpCarrier,
);

/// Establish a brand-new real loopback TCP + Noise IK AEAD carrier with a fresh ephemeral client
/// source port and an independent `SO_LINGER(0)` RST kill switch.
async fn establish_live_tcp_noise_carrier(
    srv_listener: &TcpListener,
    server_pub: &[u8],
    server_priv: &[u8],
    client_priv: &[u8],
) -> NoiseCarrierHalves {
    let srv_addr = srv_listener.local_addr().unwrap();
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();

    let (kill_tx, mut kill_rx) = watch::channel(false);
    let relay_task = tokio::spawn(async move {
        let Ok((mut c_side, _)) = relay_listener.accept().await else {
            return;
        };
        drop(relay_listener);
        let Ok(mut s_side) = TcpStream::connect(srv_addr).await else {
            return;
        };
        let _ = c_side.set_nodelay(true);
        let _ = s_side.set_nodelay(true);
        // Configure SO_LINGER(0) so dropping on kill emits genuine kernel TCP RST to both peers.
        let _ = SockRef::from(&c_side).set_linger(Some(Duration::ZERO));
        let _ = SockRef::from(&s_side).set_linger(Some(Duration::ZERO));

        tokio::select! {
            biased;
            _ = kill_rx.wait_for(|&k| k) => {}
            _ = tokio::io::copy_bidirectional(&mut c_side, &mut s_side) => {}
        }
    });

    let (client_sock_res, server_accept_res) =
        tokio::join!(TcpStream::connect(relay_addr), srv_listener.accept());
    let client_sock = client_sock_res.expect("client TCP connect to carrier");
    let (server_sock, _) = server_accept_res.expect("server TCP accept carrier");
    let _ = client_sock.set_nodelay(true);
    let _ = server_sock.set_nodelay(true);
    let client_port = client_sock.local_addr().unwrap().port();

    let (c_sess, s_sess) = tokio::join!(
        Session::connect(client_sock, server_pub, client_priv, PROTOCOL_MAJOR),
        Session::accept(server_sock, server_priv, PROTOCOL_MAJOR),
    );
    let (c_r, c_w) = c_sess.expect("client Noise handshake").into_halves();
    let (s_r, s_w) = s_sess.expect("server Noise handshake").into_halves();

    (
        c_r,
        c_w,
        s_r,
        s_w,
        LiveTcpCarrier {
            client_port,
            kill_tx,
            relay_task,
        },
    )
}

async fn read_exact_mux_bytes(
    stream: &leshiy_core::mux::Stream,
    expected_len: usize,
    timeout: Duration,
) -> Vec<u8> {
    tokio::time::timeout(timeout, async {
        let mut buf = Vec::with_capacity(expected_len);
        while buf.len() < expected_len {
            let chunk = stream
                .recv()
                .await
                .expect("long-lived SSH stream must NEVER reset or close across carrier roams");
            assert!(
                !chunk.is_empty(),
                "long-lived SSH stream saw premature EOF after {}/{expected_len} bytes",
                buf.len()
            );
            buf.extend_from_slice(&chunk);
        }
        buf
    })
    .await
    .expect("timed out reading expected bytes on long-lived SSH stream")
}

// ============================================================================
// Test 1 (Problem #1): RealTransport::dial(Auto) races via ConnectionManager
// ============================================================================

#[tokio::test]
async fn real_transport_auto_races_via_connection_manager_under_udp_blackhole() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let reality = spawn_abortable_reality_on(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "race.example.com",
        [0x31u8; 32],
        [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
        RealityServerOptions::new(),
    )
    .await;

    // Bind a silent UDP blackhole proxy that drops 100% of QUIC packets.
    let sink_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_blackhole =
        TspuUdpProxy::start(sink_udp.local_addr().unwrap(), CensorRule::UdpBlackout)
            .await
            .expect("start UdpBlackout proxy");

    let qep = QuicEndpoint {
        addr: udp_blackhole.local_addr().to_string(),
        sni: "race.example.com".into(),
        cert_sha256: Some([0xABu8; 32]),
    };
    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &reality.addr.to_string(),
        "race.example.com",
        &reality.short_id,
        &AegisUriOptions {
            quic: Some(&qep),
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );

    let empty_cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::new());
    let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
    let transport = RealTransport::with_cache(Arc::clone(&empty_cache), pacer)
        .with_decision_log(Arc::clone(&decision_log));

    let started = Instant::now();
    let tunnel = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .expect("Auto dial must win staggered race via L2 REALITY under UDP blackhole");
    let elapsed = started.elapsed();

    // 1. Staggered ConnectionManager::race_transports() launches TCP at ~600ms instead of
    //    waiting for the full 3s+ sequential QUIC timeout.
    assert!(
        elapsed < Duration::from_secs(2),
        "expected staggered CM race to finish in < 2.0s (not 3s+ sequential QUIC timeout), took {elapsed:?}"
    );
    let udp_snap = udp_blackhole.stats().snapshot();
    assert!(
        udp_snap.total_udp_packets > 0,
        "QUICv2 candidate must have attempted UDP packets before TCP won the race"
    );
    assert_eq!(udp_snap.quicv2_passed, 0);

    // 2. Real data echoes through the returned tunnel cleanly.
    let payload: Vec<u8> = (0usize..(16 * 1024))
        .map(|i| ((i.wrapping_mul(29) ^ 0x5A) & 0xFF) as u8)
        .collect();
    assert_echo_sha256(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        &payload,
        Duration::from_secs(5),
    )
    .await;

    // 3. Returned tunnel reports the live REALITY TCP remote address.
    assert_eq!(
        tunnel.remote_addr(),
        Some(reality.addr),
        "tunnel.remote_addr() must report the winning live TCP REALITY address"
    );

    // 4. DecisionLog contains recorded decision events from ConnectionManager / race_auto_candidates.
    let events = decision_log.lock().unwrap().recent(20);
    assert!(
        !events.is_empty(),
        "decision_log must record transport race decision events"
    );
    assert!(
        events
            .iter()
            .any(|e| e.reason_code == "transport_selected" || e.reason_code == "udp_marked_dead"),
        "expected transport_selected / udp_marked_dead in decision_log, got {events:?}"
    );

    drop(tunnel);
    udp_blackhole.shutdown().await;
    reality.kill().await;
    echo_task.abort();
}

// ============================================================================
// Test 2 (Problems #2 & #4): Live EndpointSelector Auto-Failover A -> B
// ============================================================================

#[tokio::test]
async fn endpoint_selector_auto_fails_over_from_dead_server_a_to_server_b() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;

    // Bind Server A on 127.0.0.1 and Server B on a distinct loopback IP so
    // `subscribe_server_ip()` observes a genuine IP transition on failover.
    // Linux allows 127.0.0.2/8 out of the box; macOS lo0 only binds 127.0.0.1 and ::1.
    let server_b_bind = if TcpListener::bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0)))
        .await
        .is_ok()
    {
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
    };
    let server_a = spawn_abortable_reality_on(
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 0)),
        "ams.example.com",
        [0x41u8; 32],
        [0xA1; 8],
        RealityServerOptions::new(),
    )
    .await;
    let server_b = spawn_abortable_reality_on(
        server_b_bind,
        "tok.example.com",
        [0x42u8; 32],
        [0xB2; 8],
        RealityServerOptions::new(),
    )
    .await;
    assert_ne!(
        server_a.addr.ip(),
        server_b.addr.ip(),
        "Server A and Server B must bind distinct loopback IPs"
    );

    let uri_a = format_reality_uri_aegis(
        &server_a.public_key,
        &server_a.addr.to_string(),
        "ams.example.com",
        &server_a.short_id,
        &AegisUriOptions {
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );
    let uri_b = format_reality_uri_aegis(
        &server_b.public_key,
        &server_b.addr.to_string(),
        "tok.example.com",
        &server_b.short_id,
        &AegisUriOptions {
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(4, Duration::from_millis(10)));
    let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer)
        .with_decision_log(Arc::clone(&decision_log));

    let pool = Arc::new(
        FailoverPool::new(
            vec![
                FailoverCandidate::new("amsterdam", "Amsterdam", uri_a.clone()).with_country("NL"),
                FailoverCandidate::new("tokyo", "Tokyo", uri_b.clone()).with_country("JP"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        )
        .with_decision_log(Arc::clone(&decision_log)),
    );

    // Initial dial to Server A ("amsterdam") and wrap in ReconnectingTunnel::spawn_with_failover.
    let seed_a = transport
        .dial(&uri_a, TransportPref::Auto)
        .await
        .expect("initial dial to Server A must succeed");
    assert_eq!(seed_a.remote_addr(), Some(server_a.addr));

    let kick = Arc::new(Notify::new());
    let tunnel = ReconnectingTunnel::spawn_with_failover(
        transport,
        Arc::clone(&pool),
        TransportPref::Auto,
        "amsterdam",
        Arc::from(seed_a),
        ReconnectParams {
            base: Duration::from_millis(30),
            max: Duration::from_millis(120),
            hold: Duration::from_secs(8),
        },
        Arc::clone(&kick),
    );
    let mut server_ip_rx = tunnel.subscribe_server_ip();

    // Phase 1: Live traffic works via Server A.
    assert_eq!(tunnel.active_server_id().as_deref(), Some("amsterdam"));
    assert_eq!(
        *server_ip_rx.borrow(),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    let payload_a: Vec<u8> = (0usize..8192)
        .map(|i| ((i * 13 + 7) & 0xFF) as u8)
        .collect();
    assert_echo_sha256(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        &payload_a,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(server_a.accepted_count(), 1);
    assert_eq!(server_b.accepted_count(), 0);

    // Phase 2: Kill Server A (drops its listener AND active connection tasks!).
    server_a.kill().await;

    // Wait for pre-dial Server B IP announcement on server_ip_rx (unblocks Strict Kill Switch
    // routes before dial packets leave the host), then wait for the failover handshake to settle.
    tokio::time::timeout(
        Duration::from_secs(6),
        server_ip_rx.wait_for(|ip| *ip == Some(server_b.addr.ip())),
    )
    .await
    .expect("ReconnectingTunnel must announce Server B IP on server_ip_rx")
    .expect("server_ip watch channel must remain open");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tunnel.active_server_id().as_deref() != Some("tokyo")
        || tunnel.remote_addr() != Some(server_b.addr)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "active_server_id did not switch to 'tokyo' within 6s: id={:?}, remote={:?}",
            tunnel.active_server_id(),
            tunnel.remote_addr()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        tunnel.active_server_id().as_deref(),
        Some("tokyo"),
        "active_server_id must switch automatically to Server B ('tokyo')"
    );
    assert_eq!(tunnel.remote_addr(), Some(server_b.addr));

    // Verify FailoverPool DecisionLog recorded both the Server A failure and failover to Server B.
    let log_entries = pool.decision_log_snapshot(30);
    assert!(
        log_entries
            .iter()
            .any(|e| e.reason_code.starts_with("dial_failure_")
                && e.server_id.as_deref() == Some("amsterdam")),
        "decision log must record Server A failure, got {log_entries:?}"
    );
    assert!(
        log_entries
            .iter()
            .any(|e| e.reason_code == "failover_connected"
                && e.server_id.as_deref() == Some("tokyo")
                && e.previous_server_id.as_deref() == Some("amsterdam")),
        "decision log must record failover_connected amsterdam -> tokyo, got {log_entries:?}"
    );

    // Phase 3: Live bidirectional echo traffic succeeds end-to-end through Server B!
    let payload_b: Vec<u8> = (0usize..(16 * 1024))
        .map(|i| ((i * 31 + 19) & 0xFF) as u8)
        .collect();
    assert_echo_sha256(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        &payload_b,
        Duration::from_secs(6),
    )
    .await;
    assert!(
        server_b.accepted_count() >= 1,
        "Server B must have served the failed-over tunnel"
    );

    // Phase 4: Notify OS network change while Server A remains dead -> cleanly re-dials Server B
    // on the isolated new network fingerprint and records `network_changed`.
    let lte_fp =
        NetworkFingerprint::from_typed(InterfaceType::Cellular, "carrier-gw", IpFamily::Ipv4);
    tunnel.notify_network_change(lte_fp);
    assert_echo_sha256(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        b"post-network-change-server-b-ok",
        Duration::from_secs(6),
    )
    .await;
    assert_eq!(tunnel.active_server_id().as_deref(), Some("tokyo"));
    assert!(
        pool.decision_log_snapshot(30)
            .iter()
            .any(|e| e.reason_code == "network_changed"),
        "decision log must record network_changed event"
    );

    drop(tunnel);
    server_b.kill().await;
    echo_task.abort();
}

// ============================================================================
// Test 3 (Problem #5): Single Long-Lived SSH Stream Survives 10 Real Carrier Roams
// ============================================================================

#[tokio::test]
async fn live_long_lived_ssh_stream_survives_10_real_carrier_roams() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

    let server_kp = generate_keypair().unwrap();
    let client_kp = generate_keypair().unwrap();
    let session_id = SessionId::generate();
    let user_short_id = [0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC];
    let resume_key = derive_resume_key(&[0x73u8; 32], &user_short_id, session_id);

    // Server-side SessionRegistry backed by real Qeli SessionLifecycle + OrphanLimiter.
    let session_registry = Arc::new(SessionRegistry::from_resource_profile(
        ResourceProfile::SmallVps,
    ));

    // Carrier #0 (initial epoch 0) over a real loopback TCP socket + Noise IK AEAD.
    let (c_r0, c_w0, s_r0, s_w0, mut active_carrier) = establish_live_tcp_noise_carrier(
        &srv_listener,
        &server_kp.public,
        &server_kp.private,
        &client_kp.private,
    )
    .await;
    let mut distinct_client_ports = HashSet::new();
    distinct_client_ports.insert(active_carrier.client_port);

    let (cc_r, cc_w, c_ctrl) = ContinuityTransport::new(
        c_r0,
        c_w0,
        ContinuityConfig::new(session_id, resume_key, Role::Client),
    )
    .into_parts();
    let (sc_r, sc_w, s_ctrl) = ContinuityTransport::new(
        s_r0,
        s_w0,
        ContinuityConfig::new(session_id, resume_key, Role::Server),
    )
    .into_parts();

    session_registry
        .try_register(session_id, user_short_id, s_ctrl.clone())
        .expect("register initial continuity session");
    assert_eq!(
        session_registry.lifecycle_state(&session_id),
        Some(SessionState::Active)
    );
    assert_eq!(session_registry.active_orphans(), 0);

    let hello = Hello::new(
        PROTOCOL_MAJOR,
        1,
        CAP_FLOWCONTROL | CAP_KEEPALIVE | CAP_SESSION_RESUME,
    );
    let opts = MuxOptions::aegis_default();
    let (mut c_mux, mut s_mux) = tokio::try_join!(
        Mux::start_with_options(cc_r, cc_w, hello, Role::Client, opts),
        Mux::start_with_options(sc_r, sc_w, hello, Role::Server, opts),
    )
    .expect("start client/server Mux over ContinuityTransport");
    let c_closed = c_mux.closed_receiver();
    let s_closed = s_mux.closed_receiver();

    // Server relays the single accepted SSH Mux stream to the real TCP echo backend.
    let server_relay_task = tokio::spawn(async move {
        let mux_stream = s_mux.accept().await.expect("server mux accept SSH stream");
        let target_sock = TcpStream::connect(&mux_stream.target)
            .await
            .expect("connect to real TCP echo backend");
        let _ = target_sock.set_nodelay(true);
        let (mut tr, mut tw) = target_sock.into_split();

        let mux_stream = Arc::new(mux_stream);
        let up_stream = Arc::clone(&mux_stream);
        let down_stream = Arc::clone(&mux_stream);

        let upload = async move {
            while let Ok(chunk) = up_stream.recv().await {
                if chunk.is_empty() {
                    break;
                }
                if tw.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = tw.shutdown().await;
        };
        let download = async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match tr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if down_stream
                            .send(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        };
        let _ = tokio::join!(upload, download);
    });

    // Open ONE SINGLE TCP-like multiplexed stream (NEVER re-opened for the entire test!).
    let ssh_stream = c_mux
        .open(&echo_addr.to_string())
        .await
        .expect("open single long-lived SSH stream");

    let mut c_state_rx = c_ctrl.state_receiver();
    let mut s_state_rx = s_ctrl.state_receiver();
    let mut stale_tickets: Vec<ReapTicket> = Vec::with_capacity(10);
    let mut total_verified_bytes: usize = 0;

    for roam in 1..=10u32 {
        // 1. Send unique interactive SSH command payload and verify exact echo on the SAME stream.
        let cmd = format!(
            "cmd-{roam}:ssh-interactive-uptime-check-epoch-{}-ok\n",
            roam - 1
        );
        ssh_stream
            .send(Bytes::copy_from_slice(cmd.as_bytes()))
            .await
            .expect("send interactive SSH command");
        let echoed = read_exact_mux_bytes(&ssh_stream, cmd.len(), Duration::from_secs(5)).await;
        assert_eq!(
            echoed,
            cmd.as_bytes(),
            "roam {roam}: interactive SSH echo mismatch"
        );
        total_verified_bytes += echoed.len();

        // 2. On roams 3, 6, 9: push mid-flight bulk data RIGHT ACROSS the abrupt TCP carrier kill!
        let mid_flight_before: Option<Vec<u8>> = if roam % 3 == 0 {
            let bulk: Vec<u8> = (0usize..8192)
                .map(|j| ((roam as usize * 43 + j * 17) & 0xFF) as u8)
                .collect();
            for chunk in bulk.chunks(2048) {
                ssh_stream
                    .send(Bytes::copy_from_slice(chunk))
                    .await
                    .expect("send mid-flight bulk chunk before TCP carrier kill");
            }
            Some(bulk)
        } else {
            None
        };

        // 3. Abruptly KILL the underlying real TCP carrier socket (SO_LINGER(0) TCP RST).
        active_carrier.kill().await;

        // Both ContinuityControllers enter WaitingForCarrier without closing the Mux!
        tokio::time::timeout(
            Duration::from_secs(3),
            c_state_rx.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .expect("client must enter WaitingForCarrier after TCP RST")
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(3),
            s_state_rx.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .expect("server must enter WaitingForCarrier after TCP RST")
        .unwrap();
        assert!(
            !*c_closed.borrow(),
            "client mux must NEVER close on roam {roam}"
        );
        assert!(
            !*s_closed.borrow(),
            "server mux must NEVER close on roam {roam}"
        );

        // 4. Qeli lifecycle Active -> Detached via SessionRegistry::detach_session().
        let ticket = session_registry
            .detach_session(&session_id, s_ctrl.buffered_bytes())
            .expect("detach_session must admit orphan and mint ReapTicket");
        assert_eq!(
            session_registry.lifecycle_state(&session_id),
            Some(SessionState::Detached)
        );
        assert_eq!(session_registry.active_orphans(), 1);

        // Replaying earlier stale ReapTickets while Detached MUST return false!
        for &old in &stale_tickets {
            assert!(
                !session_registry.try_reap_session(old),
                "stale ReapTicket from earlier roam must NEVER reap current Detached session"
            );
        }

        // On roams 4 and 8: simulate a genuine carrier outage / idle gap while Detached.
        if roam == 4 || roam == 8 {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        // 5. Open a brand-new real TCP connection (new ephemeral client source port!).
        let (c_r_new, c_w_new, mut s_r_new, s_w_new, next_carrier) =
            establish_live_tcp_noise_carrier(
                &srv_listener,
                &server_kp.public,
                &server_kp.private,
                &client_kp.private,
            )
            .await;
        distinct_client_ports.insert(next_carrier.client_port);
        active_carrier = next_carrier;

        // 6. Execute real HMAC-SHA256 Resume / ResumeAck handshake + Qeli begin/commit_resume!
        let client_swap = tokio::spawn({
            let c_ctrl = c_ctrl.clone();
            async move { c_ctrl.swap_carrier(c_r_new, c_w_new).await }
        });

        let resume_frame = tokio::time::timeout(Duration::from_secs(3), s_r_new.read_frame())
            .await
            .expect("server timed out reading Resume frame")
            .expect("server failed reading Resume frame");
        assert_eq!(base_type(resume_frame.ftype), FrameType::Resume as u8);
        let token = ResumeToken::decode(&resume_frame.payload).expect("decode ResumeToken");
        assert!(
            token.verify(&resume_key),
            "ResumeToken HMAC-SHA256 must verify"
        );
        assert_eq!(token.epoch, roam);

        let (reservation, looked_up_ctrl) = session_registry
            .begin_resume_session(&token.session_id, &user_short_id, u64::from(token.epoch))
            .expect("begin_resume_session must acquire exclusive reservation");
        assert_eq!(
            session_registry.lifecycle_state(&session_id),
            Some(SessionState::Resuming)
        );
        // Active ReapTicket from this roam MUST NOT reap while Resuming!
        assert!(
            !session_registry.try_reap_session(ticket),
            "ReapTicket must NOT reap session while Resuming"
        );

        looked_up_ctrl
            .accept_resumed_carrier(s_r_new, s_w_new, token)
            .await
            .expect("accept_resumed_carrier must complete ResumeAck + retransmit");
        session_registry
            .commit_resume_session(reservation)
            .expect("commit_resume_session must promote Resuming -> Active and free orphan lease");

        client_swap
            .await
            .expect("client swap task panicked")
            .expect("client swap_carrier must succeed");

        // 7. Verify epoch, active state, zero leaked orphans, and stale ReapTicket rejection.
        assert_eq!(c_ctrl.epoch(), roam);
        assert_eq!(s_ctrl.epoch(), roam);
        assert_eq!(
            session_registry.lifecycle_state(&session_id),
            Some(SessionState::Active)
        );
        assert_eq!(
            session_registry.active_orphans(),
            0,
            "roam {roam}: orphan lease must be released immediately after commit_resume_session"
        );
        assert!(
            !session_registry.try_reap_session(ticket),
            "roam {roam}: stale ReapTicket replayed after commit MUST return false"
        );
        stale_tickets.push(ticket);

        // 8. Complete mid-flight verification if we injected pre-kill bulk data on this roam.
        if let Some(before_bytes) = mid_flight_before {
            let after_bytes: Vec<u8> = (0usize..8192)
                .map(|j| ((roam as usize * 71 + j * 19 + 3) & 0xFF) as u8)
                .collect();
            for chunk in after_bytes.chunks(2048) {
                ssh_stream
                    .send(Bytes::copy_from_slice(chunk))
                    .await
                    .expect("send post-roam bulk chunk on same stream");
            }
            let mut expected_mid = Vec::with_capacity(before_bytes.len() + after_bytes.len());
            expected_mid.extend_from_slice(&before_bytes);
            expected_mid.extend_from_slice(&after_bytes);

            let got_mid =
                read_exact_mux_bytes(&ssh_stream, expected_mid.len(), Duration::from_secs(6)).await;
            assert_eq!(
                got_mid, expected_mid,
                "roam {roam}: mid-flight bulk data must match bit-for-bit across carrier RST + resume"
            );
            total_verified_bytes += got_mid.len();
        }
    }

    // Final post-10-roams interactive command + 32 KiB bulk integrity check on the EXACT SAME stream.
    let final_cmd = b"cmd-final:survived-all-10-real-carrier-roams\n";
    ssh_stream
        .send(Bytes::from_static(final_cmd))
        .await
        .expect("send final SSH command");
    let final_echo =
        read_exact_mux_bytes(&ssh_stream, final_cmd.len(), Duration::from_secs(5)).await;
    assert_eq!(final_echo.as_slice(), final_cmd);
    total_verified_bytes += final_echo.len();

    let final_bulk: Vec<u8> = (0usize..(32 * 1024))
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
        .collect();
    let expected_hash = Sha256::digest(&final_bulk);
    let send_bulk = async {
        for chunk in final_bulk.chunks(4096) {
            ssh_stream
                .send(Bytes::copy_from_slice(chunk))
                .await
                .expect("send final bulk payload");
        }
    };
    let (_, got_bulk) = tokio::join!(
        send_bulk,
        read_exact_mux_bytes(&ssh_stream, final_bulk.len(), Duration::from_secs(6))
    );
    assert_eq!(Sha256::digest(&got_bulk), expected_hash);
    assert_eq!(got_bulk, final_bulk);
    total_verified_bytes += got_bulk.len();

    // Exhaustively replay ALL 10 historical ReapTickets -> every single one must return false.
    assert_eq!(stale_tickets.len(), 10);
    for ticket in stale_tickets {
        assert!(!session_registry.try_reap_session(ticket));
    }

    // Final invariants.
    assert!(c_ctrl.epoch() >= 10 && s_ctrl.epoch() >= 10);
    assert_eq!(session_registry.active_orphans(), 0);
    assert_eq!(session_registry.orphan_buffer_bytes(), 0);
    assert!(!*c_closed.borrow());
    assert!(!*s_closed.borrow());
    assert!(
        distinct_client_ports.len() >= 10,
        "expected >= 10 distinct ephemeral client TCP ports across 11 carriers, got {}",
        distinct_client_ports.len()
    );
    assert!(total_verified_bytes >= 80 * 1024);

    // Clean teardown.
    let _ = ssh_stream.close().await;
    drop(ssh_stream);
    drop(c_mux);
    c_ctrl.close().await;
    s_ctrl.close().await;
    active_carrier.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server_relay_task).await;
    echo_task.abort();
}

// ============================================================================
// Test 4 (Problem #7 & Qeli Revocation): Live MetricsSink + User Revocation E2E
// ============================================================================

#[derive(Default)]
struct CountingMetricsSink {
    connection_attempts: AtomicU64,
    successful_connections: AtomicU64,
    failed_connections: AtomicU64,
    streams_opened: AtomicU64,
    streams_closed: AtomicU64,
    bytes_uploaded: AtomicU64,
    bytes_downloaded: AtomicU64,
    reconnects: AtomicU64,
    resume_ok: AtomicU64,
    resume_err: AtomicU64,
}

impl MetricsSink for CountingMetricsSink {
    fn on_connection_attempt(&self) {
        self.connection_attempts.fetch_add(1, Ordering::Relaxed);
    }
    fn on_connection_success(&self) {
        self.successful_connections.fetch_add(1, Ordering::Relaxed);
    }
    fn on_connection_failure(&self) {
        self.failed_connections.fetch_add(1, Ordering::Relaxed);
    }
    fn on_stream_open(&self) {
        self.streams_opened.fetch_add(1, Ordering::Relaxed);
    }
    fn on_stream_close(&self) {
        self.streams_closed.fetch_add(1, Ordering::Relaxed);
    }
    fn on_bytes_transferred(&self, uploaded: u64, downloaded: u64) {
        self.bytes_uploaded.fetch_add(uploaded, Ordering::Relaxed);
        self.bytes_downloaded
            .fetch_add(downloaded, Ordering::Relaxed);
    }
    fn on_reconnect(&self) {
        self.reconnects.fetch_add(1, Ordering::Relaxed);
    }
    fn on_resume_attempt(&self, succeeded: bool) {
        if succeeded {
            self.resume_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.resume_err.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[tokio::test]
async fn live_reality_metrics_sink_and_user_revocation_e2e() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let sni = "metrics.example.com";
    let (dest, dest_task) = spawn_rustls_dest(sni).await;

    let server_static = [0x67u8; 32];
    let server_public = PublicKey::from(&StaticSecret::from(server_static)).to_bytes();
    let short_id = [0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8];

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(server_static),
        server_names: HashSet::from([sni.to_string()]),
        short_ids: HashSet::from([short_id]),
        max_time_diff: Duration::from_secs(120),
        dest,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });
    let cert = Arc::new(ServerCert::generate());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let sessions = Arc::new(SessionRegistry::from_resource_profile(
        ResourceProfile::SmallVps,
    ));
    let metrics = Arc::new(CountingMetricsSink::default());
    let options = RealityServerOptions::new()
        .with_sessions(Arc::clone(&sessions))
        .with_metrics(Arc::clone(&metrics) as Arc<dyn MetricsSink>);

    let server_task = tokio::spawn({
        let scfg = Arc::clone(&scfg);
        async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([short_id]));
            let egress = Arc::new(DirectEgress::allowing_private());
            let _ =
                run_reality_server_with_options(listener, scfg, store, egress, cert, options).await;
        }
    });

    let client_cfg = ClientAuthConfig {
        server_public,
        sni: sni.to_string(),
        short_id,
    };
    let dial_opts = ClientDialOptions {
        profile: Profile::chrome_classic(),
        desync: DesyncMode::Off,
        aegis_mux: true,
    };

    // Connect a real resumable REALITY client (registers session in SessionRegistry at epoch 0).
    let (conn, controller) = connect_reality_resumable(
        &server_addr.to_string(),
        client_cfg.clone(),
        dial_opts.clone(),
    )
    .await
    .expect("connect_reality_resumable must succeed");
    let session_id = controller.session_id();
    let resume_key = derive_resume_key(&server_public, &short_id, session_id);
    assert_eq!(
        sessions.lifecycle_state(&session_id),
        Some(SessionState::Active)
    );

    // Exchange 32 KiB of real echo traffic across 2 distinct streams (16 KiB each).
    for stream_idx in 0..2usize {
        let payload: Vec<u8> = (0usize..(16 * 1024))
            .map(|i| ((stream_idx * 97 + i * 23 + 5) & 0xFF) as u8)
            .collect();
        let stream = conn
            .open(&echo_addr.to_string())
            .await
            .expect("open echo stream");

        let send_fut = async {
            for chunk in payload.chunks(4096) {
                stream
                    .send(Bytes::copy_from_slice(chunk))
                    .await
                    .expect("stream send");
            }
        };
        let recv_fut = async {
            let mut got = Vec::with_capacity(payload.len());
            while got.len() < payload.len() {
                let c = stream.recv().await.expect("stream recv");
                assert!(!c.is_empty(), "premature EOF on echo stream {stream_idx}");
                got.extend_from_slice(&c);
            }
            got
        };
        let (_, got) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(send_fut, recv_fut)
        })
        .await
        .expect("echo stream timed out");
        assert_eq!(got, payload);
        let _ = stream.close().await;
    }

    // Wait briefly for server relay tasks to drop their RAII StreamMetricsGuard cleanly.
    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.streams_closed.load(Ordering::Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server must close both streams and fire balanced on_stream_close metrics");

    assert!(metrics.connection_attempts.load(Ordering::Relaxed) >= 1);
    assert!(metrics.successful_connections.load(Ordering::Relaxed) >= 1);
    let opened = metrics.streams_opened.load(Ordering::Relaxed);
    let closed = metrics.streams_closed.load(Ordering::Relaxed);
    assert!(opened >= 2, "expected streams_opened >= 2, got {opened}");
    assert!(closed >= 2, "expected streams_closed >= 2, got {closed}");
    assert_eq!(
        opened, closed,
        "streams_opened ({opened}) must balance streams_closed ({closed})"
    );
    assert!(
        metrics.bytes_uploaded.load(Ordering::Relaxed) >= 32_768,
        "expected bytes_uploaded >= 32768, got {}",
        metrics.bytes_uploaded.load(Ordering::Relaxed)
    );
    assert!(
        metrics.bytes_downloaded.load(Ordering::Relaxed) >= 32_768,
        "expected bytes_downloaded >= 32768, got {}",
        metrics.bytes_downloaded.load(Ordering::Relaxed)
    );

    // Exercise one live carrier resume BEFORE revocation -> proves on_reconnect & resume_ok fire.
    let (tr1, tw1) = dial_reality_carrier(&server_addr.to_string(), &client_cfg, &dial_opts)
        .await
        .expect("dial live resume carrier");
    controller
        .swap_carrier(tr1, tw1)
        .await
        .expect("pre-revocation live carrier resume must succeed");
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.resume_ok.load(Ordering::Relaxed) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("metrics must observe successful resume");
    assert!(metrics.reconnects.load(Ordering::Relaxed) >= 1);

    // Now revoke the user via SessionRegistry::revoke_user(short_id)!
    let revoked_count = sessions.revoke_user(short_id);
    assert_eq!(
        revoked_count, 1,
        "revoke_user must immediately evict the live session"
    );
    assert_eq!(sessions.active_orphans(), 0);
    assert_eq!(
        sessions.lifecycle_state(&session_id),
        Some(SessionState::Closed)
    );

    // 1. Direct SessionRegistry check: subsequent resume MUST be rejected with LifecycleError::Revoked.
    let direct_resume = sessions.begin_resume_session(&session_id, &short_id, 2);
    assert!(
        matches!(direct_resume, Err(LifecycleError::Revoked)),
        "revoked user session resume must fail with LifecycleError::Revoked, got {:?}",
        direct_resume.err()
    );

    // 2. Live wire-level check: dialing a fresh REALITY carrier and sending a validly signed
    //    ResumeToken (epoch = 2) for the revoked session MUST receive ResumeAck(accepted = false)
    //    and increment `on_resume_attempt(false)`!
    let (mut tr2, mut tw2) =
        dial_reality_carrier(&server_addr.to_string(), &client_cfg, &dial_opts)
            .await
            .expect("dial post-revocation carrier");
    let revoked_token = ResumeToken::sign(&resume_key, session_id, 2, 0);
    tw2.write_frame(&Frame {
        stream_id: 0,
        ftype: FrameType::Resume as u8,
        payload: Bytes::from(revoked_token.encode()),
    })
    .await
    .expect("send post-revocation Resume frame");

    let nack_frame = tokio::time::timeout(Duration::from_secs(3), tr2.read_frame())
        .await
        .expect("timed out awaiting post-revocation ResumeAck")
        .expect("read post-revocation ResumeAck");
    assert_eq!(base_type(nack_frame.ftype), FrameType::ResumeAck as u8);
    let nack = ResumeAckPayload::decode(&nack_frame.payload).expect("decode ResumeAck");
    assert_eq!(nack.session_id, session_id);
    assert_eq!(nack.epoch, 2);
    assert!(
        !nack.accepted,
        "server MUST reject live Resume for revoked user with accepted=false"
    );
    assert!(
        metrics.resume_err.load(Ordering::Relaxed) >= 1,
        "metrics sink must record rejected resume attempt"
    );

    drop(conn);
    server_task.abort();
    dest_task.abort();
    echo_task.abort();
}
