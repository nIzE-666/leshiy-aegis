//! Phase 03 mandatory end-to-end EOF, half-close, keep-alive, chunked, partial write,
//! revocation/quota, and mixed-version tests (`AEGIS-FIX-PLAN-RU.md` §5).
//!
//! Runs completely on `127.0.0.1:0` with synthetic deterministic payloads (no external hosts,
//! no real keys/IPs, no unsafe code).

#![forbid(unsafe_code)]

use bytes::Bytes;
use leshiy_client::adapter::reality::RealityTunnel;
use leshiy_client::pump::pump;
use leshiy_client::stats::ByteCounters;
use leshiy_client::transport::Tunnel;
use leshiy_core::ResourceProfile;
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{Mux, MuxOptions, Role};
use leshiy_core::session::Session;
use leshiy_core::version::{
    CAP_DATAGRAM, CAP_FLOWCONTROL, CAP_HALF_CLOSE, CAP_KEEPALIVE, CAP_QOS_VIP, Hello,
};
use leshiy_reality::DirectEgress;
use leshiy_reality::client::{ClientDialOptions, connect_reality_with_options};
use leshiy_reality::config::{ClientAuthConfig, ServerAuthConfig};
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::server::{RealityServerOptions, run_reality_server_with_options};
use leshiy_reality::session_registry::SessionRegistry;
use leshiy_reality::user::{InMemoryUserStore, UserLimits, UserStore};
use leshiy_tls::desync::DesyncMode;
use leshiy_tls::fingerprint::Profile;
use leshiy_tspu_lab::diag_harness::{
    BodyTermination, ControlledHttpServer, ControlledServerConfig, DeterministicPattern, ReadMode,
    run_diagnostic_get,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

struct RevocableUserStore {
    short_id: [u8; 8],
    allowed: AtomicBool,
    up_bytes: AtomicU64,
    down_bytes: AtomicU64,
}

impl RevocableUserStore {
    fn new(short_id: [u8; 8]) -> Self {
        Self {
            short_id,
            allowed: AtomicBool::new(true),
            up_bytes: AtomicU64::new(0),
            down_bytes: AtomicU64::new(0),
        }
    }
    fn revoke(&self) {
        self.allowed.store(false, Ordering::Release);
    }
    fn usage(&self) -> (u64, u64) {
        (
            self.up_bytes.load(Ordering::Acquire),
            self.down_bytes.load(Ordering::Acquire),
        )
    }
}

impl UserStore for RevocableUserStore {
    fn authorize(&self, short_id: &[u8; 8], _now_secs: u64) -> Option<UserLimits> {
        if *short_id == self.short_id && self.allowed.load(Ordering::Acquire) {
            Some(UserLimits {
                up: None,
                down: None,
            })
        } else {
            None
        }
    }
    fn add_usage(&self, short_id: &[u8; 8], up: u64, down: u64) {
        if *short_id == self.short_id {
            self.up_bytes.fetch_add(up, Ordering::AcqRel);
            self.down_bytes.fetch_add(down, Ordering::AcqRel);
        }
    }
    fn still_allowed(&self, short_id: &[u8; 8], _now_secs: u64) -> bool {
        *short_id == self.short_id && self.allowed.load(Ordering::Acquire)
    }
}

struct RealityTestEnv {
    server_addr: SocketAddr,
    client_auth: ClientAuthConfig,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for RealityTestEnv {
    fn drop(&mut self) {
        for h in &self._tasks {
            h.abort();
        }
    }
}

async fn spawn_reality_env(store: Arc<dyn UserStore>) -> RealityTestEnv {
    let sni = "localhost";
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![sni.to_string()]).unwrap();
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

    let sessions = Arc::new(SessionRegistry::from_resource_profile(
        ResourceProfile::SmallVps,
    ));
    let options = RealityServerOptions::new().with_sessions(sessions);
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

/// Scenario 1 (§5): Client writes POST body and closes only its write half (`shutdown`).
/// Server reads entire body, waits ~1-2 RTT, sends large delayed response -> client receives 100%.
#[tokio::test]
async fn scenario_1_client_half_close_receives_delayed_large_server_response() {
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let store = Arc::new(InMemoryUserStore::from_short_ids([short_id]));
    let env = spawn_reality_env(store).await;
    let http = ControlledHttpServer::start(ControlledServerConfig::default())
        .await
        .unwrap();

    let conn = connect_reality_with_options(
        &env.server_addr.to_string(),
        env.client_auth.clone(),
        test_dial_opts(),
    )
    .await
    .unwrap();
    let tunnel = RealityTunnel::from_conn(conn, Some(env.server_addr));
    let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
    assert!(
        stream.supports_half_close(),
        "new client + new server must negotiate CAP_HALF_CLOSE"
    );

    let (client_end, mut app) = tokio::io::duplex(32 * 1024);
    let counters = Arc::new(ByteCounters::new());
    let pump_task = tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

    const POST_LEN: usize = 64 * 1024 + 19;
    const REPLY_LEN: usize = 300 * 1024 + 17;
    let seed = ControlledServerConfig::default().seed;
    let body = DeterministicPattern::new(seed).generate(0, POST_LEN);

    let hdr = format!(
        "POST /verify?reply_bytes={REPLY_LEN}&delay_ms=40&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: hc-post-1\r\nContent-Length: {POST_LEN}\r\nConnection: close\r\n\r\n"
    );
    app.write_all(hdr.as_bytes()).await.unwrap();
    app.write_all(&body).await.unwrap();
    // Explicitly half-close client write half BEFORE reading the delayed large response!
    app.shutdown().await.unwrap();

    let mut raw_resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), app.read_to_end(&mut raw_resp))
        .await
        .expect("delayed server response after client write-FIN must not hang")
        .unwrap();
    pump_task.await.unwrap().unwrap();

    let hend = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP headers must be present")
        + 4;
    let header_str = String::from_utf8_lossy(&raw_resp[..hend]);
    assert!(header_str.starts_with("HTTP/1.1 200 OK"), "{header_str}");
    let reply_body = &raw_resp[hend..];
    let mut verifier = DeterministicPattern::new(seed ^ 0x5555_AAAA).verifier();
    verifier.feed(reply_body);
    verifier.finish(REPLY_LEN as u64).unwrap();

    let trace = http.trace_by_req_id("hc-post-1").unwrap();
    assert_eq!(trace.confirmed_post_bytes, POST_LEN as u64);
    assert!(trace.post_pattern_ok);

    http.shutdown().await;
}

/// Scenario 2 & 3 (§5):
/// - Server sends final block + immediately closes while local TUN/app reads slowly -> full tail + EOF.
/// - Keep-alive exact Content-Length AND chunked with 0\r\n\r\n complete without extra EOF.
#[tokio::test]
async fn scenarios_2_and_3_slow_reader_tail_eof_and_keepalive_and_chunked() {
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let store = Arc::new(InMemoryUserStore::from_short_ids([short_id]));
    let env = spawn_reality_env(store).await;
    let http = ControlledHttpServer::start(ControlledServerConfig::default())
        .await
        .unwrap();
    let seed = ControlledServerConfig::default().seed;

    let conn = connect_reality_with_options(
        &env.server_addr.to_string(),
        env.client_auth.clone(),
        test_dial_opts(),
    )
    .await
    .unwrap();
    let tunnel = RealityTunnel::from_conn(conn, Some(env.server_addr));

    // Scenario 2: Server sends 384 KiB + immediate close while app reads slowly in small chunks.
    {
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, mut app) = tokio::io::duplex(4096);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

        const TOTAL: u64 = 384 * 1024 + 13;
        let req = format!(
            "GET /bytes?n={TOTAL}&mode=close&seed={seed} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: slow-get\r\nConnection: close\r\n\r\n"
        );
        app.write_all(req.as_bytes()).await.unwrap();
        app.shutdown().await.unwrap();

        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(10), app.read(&mut buf))
                .await
                .expect("slow reader must finish with clean EOF")
                .unwrap();
            if n == 0 {
                break;
            }
            all.extend_from_slice(&buf[..n]);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        pump_task.await.unwrap().unwrap();

        let hend = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let mut v = DeterministicPattern::new(seed).verifier();
        v.feed(&all[hend..]);
        v.finish(TOTAL).unwrap();
    }

    // Scenario 3a: Keep-alive exact Content-Length completes WITHOUT waiting for server EOF!
    {
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, app) = tokio::io::duplex(32 * 1024);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

        let t0 = Instant::now();
        let res = run_diagnostic_get(
            app,
            "ka-exact",
            &format!("/bytes?n=131072&mode=keepalive&seed={seed}"),
            131_072,
            seed,
            ReadMode::PerChunk,
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(10),
            t0,
        )
        .await;
        assert!(res.pattern_ok, "err={:?}", res.error);
        assert_eq!(res.failure_kind, None);
        assert_eq!(res.termination, BodyTermination::ContentLength);
        pump_task.abort();
    }

    // Scenario 3b: Chunked response with 0\r\n\r\n completes cleanly without extra EOF!
    {
        let mut stream = tunnel.open(&http.local_addr().to_string()).await.unwrap();
        let (client_end, app) = tokio::io::duplex(32 * 1024);
        let counters = Arc::new(ByteCounters::new());
        let pump_task =
            tokio::spawn(async move { pump(client_end, stream.as_mut(), counters).await });

        let t0 = Instant::now();
        let res = run_diagnostic_get(
            app,
            "chunked-exact",
            &format!("/bytes?n=200000&mode=chunked&seed={seed}"),
            200_000,
            seed,
            ReadMode::PerChunk,
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(10),
            t0,
        )
        .await;
        assert!(res.pattern_ok, "err={:?}", res.error);
        assert_eq!(res.failure_kind, None);
        assert_eq!(res.termination, BodyTermination::Chunked);
        pump_task.abort();
    }

    http.shutdown().await;
}

/// Scenario 5 & 6 (§5):
/// - Revocation aborts active stream cleanly with bounded time and exact final byte accounting.
/// - Partial POST with lost response leaves indeterminate client outcome (never auto-retried).
#[tokio::test]
async fn scenarios_5_and_6_revocation_usage_flush_and_partial_post_indeterminate() {
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let store = Arc::new(RevocableUserStore::new(short_id));
    let env = spawn_reality_env(store.clone()).await;

    // A slow echo/sink target that holds the connection open until revoked.
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let sink_received = Arc::new(AtomicU64::new(0));
    let sink_received_t = sink_received.clone();
    let sink_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = sink_listener.accept().await {
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                sink_received_t.fetch_add(n as u64, Ordering::Relaxed);
                // Hold connection open (simulates partial POST awaiting response).
            }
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
    let stream = tunnel.open(&sink_addr.to_string()).await.unwrap();

    // Send 96 KiB (> 64 KiB flush threshold + 32 KiB remainder to prove final flush on revoke).
    let partial_post = Bytes::from(vec![0x42u8; 96 * 1024]);
    stream.send(partial_post).await.unwrap();

    // Wait until sink actually received all 96 KiB.
    tokio::time::timeout(Duration::from_secs(5), async {
        while sink_received.load(Ordering::Relaxed) < 96 * 1024 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sink must receive partial POST payload");

    // Revoke user while awaiting response -> server must terminate stream via reset within ~3s
    // and client recv MUST surface Err (indeterminate outcome, NOT clean EOF!).
    store.revoke();
    let recv_res = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("revocation must terminate waiting stream promptly");
    assert!(
        recv_res.is_err(),
        "revocation/reset while awaiting POST response must surface explicit error (indeterminate), got {recv_res:?}"
    );

    // Wait briefly for server final usage flush and verify exact 96 KiB accounting (no retry!).
    tokio::time::timeout(Duration::from_secs(2), async {
        while store.usage().0 < 96 * 1024 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("final usage accounting must flush all 96 KiB on revocation");
    assert_eq!(store.usage().0, 96 * 1024);
    assert_eq!(
        sink_received.load(Ordering::Relaxed),
        96 * 1024,
        "partial POST must never be automatically retried"
    );

    sink_task.abort();
}

/// Mixed-version compatibility: old peer (no CAP_HALF_CLOSE) <-> new peer (with CAP_HALF_CLOSE)
/// completes cleanly in both directions without hangs or unknown critical frames.
#[tokio::test]
async fn mixed_version_old_and_new_half_close_peers_interoperate_cleanly() {
    let old_hello = Hello::new(
        1,
        1,
        CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL | CAP_QOS_VIP,
    );
    let new_hello = Hello::new(
        1,
        1,
        CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL | CAP_QOS_VIP | CAP_HALF_CLOSE,
    );

    for (client_h, server_h) in [
        (old_hello, new_hello),
        (new_hello, old_hello),
        (new_hello, new_hello),
    ] {
        let srv_kp = generate_keypair().unwrap();
        let srv_pub = srv_kp.public.clone();
        let srv_priv = srv_kp.private.clone();
        let (c_io, s_io) = tokio::io::duplex(16 * 1024);

        const LEN: usize = 256 * 1024 + 19;
        let payload = DeterministicPattern::new(7).generate(0, LEN);
        let expected = payload.clone();

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &srv_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux =
                Mux::start_with_options(r, w, server_h, Role::Server, MuxOptions::aegis_default())
                    .await
                    .unwrap();
            let s = mux.accept().await.unwrap();
            let mut got = Vec::with_capacity(LEN);
            while let Some(c) = s.recv_chunk().await.unwrap() {
                got.extend_from_slice(&c);
            }
            assert_eq!(got, expected);
            if s.supports_half_close() {
                s.send(Bytes::from_static(b"ack-hc")).await.unwrap();
                s.shutdown_write().await.unwrap();
            }
            s.close().await.unwrap();
        });

        let cli_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &srv_pub, &cli_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux =
            Mux::start_with_options(r, w, client_h, Role::Client, MuxOptions::aegis_default())
                .await
                .unwrap();
        let s = mux.open("mixed.test:443").await.unwrap();
        let expect_hc = (client_h.capabilities & server_h.capabilities & CAP_HALF_CLOSE) != 0;
        assert_eq!(s.supports_half_close(), expect_hc);
        s.send(Bytes::from(payload)).await.unwrap();
        if expect_hc {
            s.shutdown_write().await.unwrap();
            let ack = s.recv_chunk().await.unwrap().unwrap();
            assert_eq!(ack.as_ref(), b"ack-hc");
            assert!(s.recv_chunk().await.unwrap().is_none());
        } else {
            s.close().await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("mixed version pair must finish without hang")
            .unwrap();
    }
}
