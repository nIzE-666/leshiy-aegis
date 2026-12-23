//! Loopback integration tests verifying Problem #5 (Qeli SessionLifecycle + OrphanLimiter
//! wired through live REALITY server) and Problem #7 (zero-alloc `MetricsSink` hooks across
//! real TCP echo traffic, session resume, failed resume, and connection failure).

use bytes::Bytes;
use leshiy_core::ResourceProfile;
use leshiy_core::continuity::{ContinuityState, ResumeAckPayload, ResumeToken, SessionId};
use leshiy_core::frame::{Frame, FrameType};
use leshiy_core::session_lifecycle::SessionState;
use leshiy_core::transport::{FrameRead, FrameWrite};
use leshiy_reality::MetricsSink;
use leshiy_reality::client::ClientDialOptions;
use leshiy_reality::config::{ClientAuthConfig, ServerAuthConfig};
use leshiy_reality::egress::DirectEgress;
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::micro_pool::{
    connect_reality_resumable, derive_resume_key, dial_reality_carrier,
};
use leshiy_reality::server::{RealityServerOptions, run_reality_server_with_options};
use leshiy_reality::session_registry::SessionRegistry;
use leshiy_reality::user::InMemoryUserStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const SERVER_SECRET: [u8; 32] = [0x67u8; 32];
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];

fn server_public() -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(SERVER_SECRET)).to_bytes()
}

#[derive(Default)]
struct CountingMetricsSink {
    connection_attempts: AtomicU64,
    successful_connections: AtomicU64,
    failed_connections: AtomicU64,
    stream_open: AtomicU64,
    stream_close: AtomicU64,
    bytes_uploaded: AtomicU64,
    bytes_downloaded: AtomicU64,
    reconnects: AtomicU64,
    resume_success: AtomicU64,
    resume_failed: AtomicU64,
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
        self.stream_open.fetch_add(1, Ordering::Relaxed);
    }

    fn on_stream_close(&self) {
        self.stream_close.fetch_add(1, Ordering::Relaxed);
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
            self.resume_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.resume_failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn spawn_rustls_dest(names: Vec<String>) -> String {
    let rcgen::CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed(names).unwrap();
    let cert_der: CertificateDer<'static> = cert.into();
    let key_der: PrivateKeyDer<'static> =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let server_cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .expect("bad protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("failed to build rustls ServerConfig");

    let acc = TlsAcceptor::from(Arc::new(server_cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            if let Ok((s, _)) = l.accept().await {
                let a = acc.clone();
                tokio::spawn(async move {
                    let _ = a.accept(s).await;
                });
            }
        }
    });
    addr
}

async fn spawn_echo() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = l.accept().await {
                s.set_nodelay(true).ok();
                tokio::spawn(async move {
                    let mut b = [0u8; 4096];
                    loop {
                        let n = s.read(&mut b).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    addr
}

#[tokio::test]
async fn loopback_echo_and_session_resume_increment_all_metrics_hooks() {
    let dest = spawn_rustls_dest(vec!["www.example.com".to_string()]).await;
    let echo = spawn_echo().await;

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(SERVER_SECRET),
        server_names: HashSet::from(["www.example.com".to_string()]),
        short_ids: HashSet::from([SHORT_ID]),
        max_time_diff: Duration::from_secs(120),
        dest,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });
    let cert = Arc::new(ServerCert::generate());
    let sessions = Arc::new(SessionRegistry::from_resource_profile(
        ResourceProfile::SmallVps,
    ));
    let metrics = Arc::new(CountingMetricsSink::default());

    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    {
        let sessions = sessions.clone();
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
            let options = RealityServerOptions::new()
                .with_sessions(sessions)
                .with_metrics(metrics);
            let _ = run_reality_server_with_options(
                sl,
                scfg,
                store,
                Arc::new(DirectEgress::allowing_private()),
                cert,
                options,
            )
            .await;
        });
    }

    let cfg = ClientAuthConfig {
        server_public: server_public(),
        short_id: SHORT_ID,
        sni: "www.example.com".into(),
    };
    let opts = ClientDialOptions::default();

    // 1. Connect resumable session (epoch 0) and send TCP echo payload.
    let (conn, controller) = connect_reality_resumable(&saddr, cfg.clone(), opts.clone())
        .await
        .expect("initial resumable connect");
    let session_id = controller.session_id();
    assert_eq!(
        sessions.lifecycle_state(&session_id),
        Some(SessionState::Active)
    );

    let stream = conn.open(&echo).await.expect("open echo stream");
    let msg1 = b"leshiy-aegis-wave3-before-resume";
    stream.send(Bytes::from_static(msg1)).await.unwrap();
    assert_eq!(stream.recv().await.unwrap().as_ref(), msg1);

    // 2. Dial fresh REALITY carrier and perform live session resume (epoch 0 -> 1).
    let (new_r, new_w) = dial_reality_carrier(&saddr, &cfg, &opts).await.unwrap();
    controller
        .swap_carrier(new_r, new_w)
        .await
        .expect("session resume must succeed");
    assert_eq!(controller.epoch(), 1);
    assert_eq!(
        sessions.lifecycle_state(&session_id),
        Some(SessionState::Active)
    );

    // 3. Echo more traffic on the SAME stream after resume, then close the stream cleanly.
    let msg2 = b"leshiy-aegis-wave3-after-resume-ok";
    stream.send(Bytes::from_static(msg2)).await.unwrap();
    assert_eq!(stream.recv().await.unwrap().as_ref(), msg2);
    stream.close().await.unwrap();

    // 4. Attempt a bogus resume against an unknown SessionId -> must record resume failure.
    let (mut bad_r, mut bad_w) = dial_reality_carrier(&saddr, &cfg, &opts).await.unwrap();
    let unknown_sid = SessionId::generate();
    let bad_key = derive_resume_key(&server_public(), &SHORT_ID, unknown_sid);
    let bad_token = ResumeToken::sign(&bad_key, unknown_sid, 1, 0);
    bad_w
        .write_frame(&Frame {
            stream_id: 0,
            ftype: FrameType::Resume as u8,
            payload: Bytes::from(bad_token.encode()),
        })
        .await
        .unwrap();
    let nack_frame = bad_r.read_frame().await.unwrap();
    let nack = ResumeAckPayload::decode(&nack_frame.payload).unwrap();
    assert!(!nack.accepted);

    // Wait briefly for server stream-close guard and bad-resume connection handler to finish.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if metrics.stream_close.load(Ordering::Relaxed) >= 1
            && metrics.failed_connections.load(Ordering::Relaxed) >= 1
            && metrics.resume_failed.load(Ordering::Relaxed) >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let expected_bytes = (msg1.len() + msg2.len()) as u64;
    assert!(
        metrics.connection_attempts.load(Ordering::Relaxed) >= 3,
        "expected >= 3 connection attempts (initial + resume + bad resume), got {}",
        metrics.connection_attempts.load(Ordering::Relaxed)
    );
    assert!(
        metrics.successful_connections.load(Ordering::Relaxed) >= 2,
        "expected >= 2 successful connections (initial + resume), got {}",
        metrics.successful_connections.load(Ordering::Relaxed)
    );
    assert!(
        metrics.failed_connections.load(Ordering::Relaxed) >= 1,
        "expected >= 1 failed connection (unknown session resume), got {}",
        metrics.failed_connections.load(Ordering::Relaxed)
    );
    assert!(
        metrics.stream_open.load(Ordering::Relaxed) >= 1,
        "expected stream_open >= 1"
    );
    assert!(
        metrics.stream_close.load(Ordering::Relaxed) >= 1,
        "expected stream_close >= 1"
    );
    assert_eq!(
        metrics.stream_open.load(Ordering::Relaxed),
        metrics.stream_close.load(Ordering::Relaxed),
        "stream_open and stream_close must balance"
    );
    assert!(
        metrics.bytes_uploaded.load(Ordering::Relaxed) >= expected_bytes,
        "expected bytes_uploaded >= {expected_bytes}, got {}",
        metrics.bytes_uploaded.load(Ordering::Relaxed)
    );
    assert!(
        metrics.bytes_downloaded.load(Ordering::Relaxed) >= expected_bytes,
        "expected bytes_downloaded >= {expected_bytes}, got {}",
        metrics.bytes_downloaded.load(Ordering::Relaxed)
    );
    assert!(
        metrics.reconnects.load(Ordering::Relaxed) >= 1,
        "expected reconnects >= 1"
    );
    assert!(
        metrics.resume_success.load(Ordering::Relaxed) >= 1,
        "expected resume_success >= 1"
    );
    assert!(
        metrics.resume_failed.load(Ordering::Relaxed) >= 1,
        "expected resume_failed >= 1"
    );

    // 5. Revoking the user closes the live server session and blocks any subsequent resume.
    assert_eq!(sessions.revoke_user(SHORT_ID), 1);
    assert_eq!(
        sessions.lifecycle_state(&session_id),
        Some(SessionState::Closed)
    );
    assert_eq!(sessions.active_orphans(), 0);

    let (revoked_r, revoked_w) = dial_reality_carrier(&saddr, &cfg, &opts).await.unwrap();
    let resume_after_revoke = controller.swap_carrier(revoked_r, revoked_w).await;
    assert!(
        resume_after_revoke.is_err(),
        "revoked session must never resume"
    );

    let mut st = controller.state_receiver();
    controller.close().await;
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        st.wait_for(|s| *s == ContinuityState::Closed),
    )
    .await;
}
