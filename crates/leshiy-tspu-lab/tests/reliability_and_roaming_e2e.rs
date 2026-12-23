#![forbid(unsafe_code)]
//! Reliability, network impairment, rapid roaming lifecycle, and RFC 1928 SOCKS5
//! end-to-end verification suite (Stages 15.1 & 4.2).
//!
//! 1. `rapid_roaming_100_cycles_session_lifecycle_and_endpoint_selector`:
//!    100 consecutive `Active -> Detached -> Resuming -> Active` cycles with stale
//!    `ReapTicket` attacks, `OrphanLimiter` accounting & cap checks, double-resume
//!    guards, abort+retry cycles, and `EndpointSelector` + `NetworkProfileCache`
//!    switching across `Wi-Fi <-> Mobile A <-> Mobile B`.
//! 2. `impaired_network_bidirectional_256kib_integrity`:
//!    256 KiB bidirectional streaming through latency + jitter impairment (REALITY TCP)
//!    and 64 KiB through latency + jitter + 5% loss (QUICv2 UDP), verifying 100%
//!    SHA-256 and byte-for-byte data integrity.
//! 3. `temporary_outage_and_server_restart_auto_recovery`:
//!    Live `ReconnectingTunnel` recovery across both a 1-second transient blackout and
//!    a full REALITY server restart with clean data flow resumption.
//! 4. `rfc1928_socks5_dead_destination_returns_nonzero_failure_reply`:
//!    SOCKS5 CONNECT to a dead/refused destination through both live QUICv2 and direct
//!    TCP-refusal tunnels, verifying genuine non-zero RFC 1928 failure replies (never
//!    premature `0x00`) while live targets succeed cleanly.

use async_trait::async_trait;
use bytes::Bytes;
use leshiy_client::{
    ByteCounters, ClientError, ConnectionFailure, EndpointCandidate, EndpointSelector,
    HandshakePacer, InterfaceType, IpFamily, NetworkFingerprint, NetworkProfileCache, ProbeSample,
    ProxyStream, RealTransport, ReconnectParams, ReconnectingTunnel, SOCKS5_REP_CONNECTION_REFUSED,
    SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_SUCCEEDED, SelectorConfig, SelectorMode, SocksAuth,
    Transport, TransportKind, TransportPref, Tunnel, UsageProfile, serve_metered_on,
    serve_socks5_on_with_auth,
};
use leshiy_core::continuity::SessionId;
use leshiy_core::session_lifecycle::{
    LifecycleError, OrphanLimiter, ReapTicket, SessionLifecycle, SessionState,
};
use leshiy_quic::endpoint::{cert_sha256, server_endpoint};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint;
use leshiy_reality::DirectEgress;
use leshiy_reality::config::{
    AegisUriOptions, QuicEndpoint, ServerAuthConfig, format_reality_uri_aegis,
};
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::server::run_reality_server;
use leshiy_reality::user::InMemoryUserStore;
use leshiy_tspu_lab::{ImpairmentProfile, ImpairmentTcpProxy, ImpairmentUdpProxy, OutageBehavior};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

// ============================================================================
// Shared Real-Server Helpers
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

async fn allocate_closed_tcp_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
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

struct SpawnedReality {
    addr: SocketAddr,
    public_key: [u8; 32],
    short_id: [u8; 8],
    server_task: JoinHandle<()>,
    dest_task: JoinHandle<()>,
}

impl SpawnedReality {
    fn abort(self) {
        self.server_task.abort();
        self.dest_task.abort();
    }
}

async fn spawn_reality_server_with_keys(
    sni: &str,
    server_static: [u8; 32],
    short_id: [u8; 8],
) -> SpawnedReality {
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let store = Arc::new(InMemoryUserStore::from_short_ids(
            scfg.short_ids.iter().copied(),
        ));
        let egress = Arc::new(DirectEgress::allowing_private());
        let _ = run_reality_server(listener, scfg, store, egress, cert).await;
    });

    SpawnedReality {
        addr,
        public_key,
        short_id,
        server_task,
        dest_task,
    }
}

struct SpawnedQuic {
    addr: SocketAddr,
    cert_pin: [u8; 32],
    endpoint: quinn::Endpoint,
    task: JoinHandle<()>,
}

impl SpawnedQuic {
    fn shutdown(self) {
        self.endpoint.close(0u32.into(), b"done");
        self.task.abort();
    }
}

async fn spawn_quic_server(sni: &str, short_id: [u8; 8]) -> SpawnedQuic {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![sni.to_string()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.der().to_vec());
    let cert_pin = cert_sha256(cert_der.as_ref());
    let key_der = rustls_pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

    let endpoint = server_endpoint("127.0.0.1:0".parse().unwrap(), vec![cert_der], key_der)
        .expect("bind QUICv2 server endpoint");
    let addr = endpoint.local_addr().unwrap();
    let ep_srv = endpoint.clone();
    let task = tokio::spawn(async move {
        let _ = serve_quic_on_endpoint(
            ep_srv,
            Arc::new(InMemoryUserStore::from_short_ids([short_id])),
            Masquerade::default(),
            Arc::new(DirectEgress::allowing_private()),
        )
        .await;
    });
    SpawnedQuic {
        addr,
        cert_pin,
        endpoint,
        task,
    }
}

async fn assert_echo_sha256(
    tunnel: &dyn Tunnel,
    target: &str,
    payload: &[u8],
    chunk_schedule: &[usize],
    timeout: Duration,
) {
    let expected_hash = Sha256::digest(payload);
    let stream = tunnel.open(target).await.expect("open echo stream");
    let total = payload.len();

    let send_fut = async {
        let mut offset = 0usize;
        let mut idx = 0usize;
        while offset < total {
            let step = chunk_schedule[idx % chunk_schedule.len()];
            idx += 1;
            let end = (offset + step).min(total);
            stream
                .send(Bytes::copy_from_slice(&payload[offset..end]))
                .await
                .expect("stream send failed");
            offset = end;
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
    let actual_hash = Sha256::digest(&got);
    assert_eq!(
        actual_hash, expected_hash,
        "SHA-256 digest mismatch across impaired network"
    );
    assert_eq!(got, payload, "byte-for-byte data integrity check failed");
    let _ = stream.close().await;
}

// ============================================================================
// 1. 100-Cycle Rapid Roaming & Session Lifecycle Stress
// ============================================================================

#[test]
fn rapid_roaming_100_cycles_session_lifecycle_and_endpoint_selector() {
    let session_id = SessionId([0x7Au8; 16]);
    let user_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let other_user = [0xAA; 8];

    let mut lifecycle = SessionLifecycle::new(session_id, user_id);
    assert_eq!(lifecycle.state(), SessionState::Connecting);
    lifecycle.activate(0).expect("initial session activation");
    assert_eq!(lifecycle.state(), SessionState::Active);

    // Bounded orphan limiter: max 3 total, 1 per user, 8 KiB aggregate buffer.
    let limiter = OrphanLimiter::new(3, 1, 8 * 1024, Duration::from_secs(30));

    // EndpointSelector with 3 servers across 3 distinct networks (Wi-Fi <-> Mobile A <-> Mobile B).
    let wifi = NetworkFingerprint::from_typed(InterfaceType::Wifi, "gw-home-wifi", IpFamily::Ipv4);
    let mobile_a =
        NetworkFingerprint::from_typed(InterfaceType::Cellular, "gw-carrier-a", IpFamily::Ipv4);
    let mobile_b =
        NetworkFingerprint::from_typed(InterfaceType::Cellular, "gw-carrier-b", IpFamily::Ipv6);

    let mut selector = EndpointSelector::new(
        SelectorMode::Auto,
        UsageProfile::Auto,
        SelectorConfig {
            min_hold_secs: 60,
            sustained_advantage_checks: 2,
            ..SelectorConfig::default()
        },
    );
    selector.set_candidates(vec![
        EndpointCandidate::new("fi-hel", "Finland")
            .with_country("FI")
            .with_priority(1),
        EndpointCandidate::new("de-fra", "Germany")
            .with_country("DE")
            .with_priority(2),
        EndpointCandidate::new("nl-ams", "Netherlands")
            .with_country("NL")
            .with_priority(3),
    ]);

    let cache = NetworkProfileCache::new();
    let route_addr = "198.51.100.42:443";

    let mut stale_tickets: Vec<ReapTicket> = Vec::with_capacity(100);
    let mut now_unix: u64 = 1_750_000_000;
    let mut double_resumes_succeeded = 0usize;
    let mut stale_reaps_succeeded = 0usize;

    for cycle in 1..=100u64 {
        let net_slot = cycle % 3;
        let active_net = match net_slot {
            1 => &wifi,
            2 => &mobile_a,
            _ => &mobile_b,
        };
        selector.set_network(active_net.clone());
        cache.on_network_changed(Some(active_net.as_str()));

        // (1) Active -> Detached
        let ticket = lifecycle
            .detach(Instant::now() + Duration::from_secs(15))
            .expect("detach active session");
        assert_eq!(lifecycle.state(), SessionState::Detached);

        // (2) Orphan admission + per-user / buffer cap verification
        let lease = limiter
            .try_admit(user_id, 4096)
            .expect("admit single orphan within limits");
        assert_eq!(limiter.active_orphans(), 1);
        assert_eq!(limiter.user_orphans(user_id), 1);
        assert_eq!(limiter.active_buffer_bytes(), 4096);

        // Second concurrent orphan for the same user must be rejected without leaking counters.
        assert!(matches!(
            limiter.try_admit(user_id, 1024),
            Err(LifecycleError::OrphanPerUserLimitExceeded { .. })
        ));
        // Another user requesting > remaining buffer budget (8192 - 4096 = 4096) must be rejected.
        assert!(matches!(
            limiter.try_admit(other_user, 5000),
            Err(LifecycleError::OrphanBufferLimitExceeded { .. })
        ));
        assert_eq!(limiter.active_orphans(), 1);
        assert_eq!(limiter.active_buffer_bytes(), 4096);

        // (3) Replay recent stale ReapTickets from earlier cycles while Detached -> all rejected!
        for &old_ticket in stale_tickets.iter().rev().take(5) {
            if lifecycle.try_reap(old_ticket) {
                stale_reaps_succeeded += 1;
            }
        }
        assert_eq!(lifecycle.state(), SessionState::Detached);

        // (4) Detached -> Resuming (with exclusive reservation & double-resume guard)
        let mut reservation = lifecycle
            .begin_resume(cycle)
            .expect("begin exclusive resume");
        assert_eq!(lifecycle.state(), SessionState::Resuming);
        assert!(lifecycle.has_pending_resume());

        // Concurrent second resume MUST be rejected with ResumeInProgress!
        match lifecycle.begin_resume(cycle + 1) {
            Err(LifecycleError::ResumeInProgress) => {}
            Ok(_) => {
                double_resumes_succeeded += 1;
            }
            Err(other) => {
                panic!("cycle {cycle}: expected ResumeInProgress, got {other:?}");
            }
        }

        // Current cycle's ReapTicket MUST NOT reap while Resuming!
        if lifecycle.try_reap(ticket) {
            stale_reaps_succeeded += 1;
        }
        assert_eq!(lifecycle.state(), SessionState::Resuming);

        // Every 5th cycle: exercise abort_resume + stale reservation rejection + fresh retry!
        if cycle % 5 == 0 {
            lifecycle
                .abort_resume(reservation)
                .expect("abort first resume attempt");
            assert_eq!(lifecycle.state(), SessionState::Detached);
            assert_eq!(
                lifecycle.abort_resume(reservation),
                Err(LifecycleError::StaleReservation),
                "double-abort must fail with StaleReservation"
            );
            assert_eq!(
                lifecycle.commit_resume(reservation),
                Err(LifecycleError::StaleReservation),
                "committing aborted reservation must fail with StaleReservation"
            );
            reservation = lifecycle
                .begin_resume(cycle)
                .expect("retry resume after clean abort");
            assert_eq!(lifecycle.state(), SessionState::Resuming);
        }

        // (5) Resuming -> Active + release orphan lease
        lifecycle
            .commit_resume(reservation)
            .expect("commit resume to Active");
        assert_eq!(lifecycle.state(), SessionState::Active);
        assert_eq!(lifecycle.active_epoch(), cycle);
        assert!(!lifecycle.has_pending_resume());

        // Double-commit of already-consumed reservation must fail cleanly.
        assert_eq!(
            lifecycle.commit_resume(reservation),
            Err(LifecycleError::StaleReservation)
        );

        limiter.release(lease);
        assert_eq!(limiter.active_orphans(), 0, "cycle {cycle}: orphan leaked");
        assert_eq!(limiter.user_orphans(user_id), 0);
        assert_eq!(limiter.active_buffer_bytes(), 0);

        // Stale ReapTicket from this cycle cannot reap after commit!
        if lifecycle.try_reap(ticket) {
            stale_reaps_succeeded += 1;
        }
        assert_eq!(lifecycle.state(), SessionState::Active);
        stale_tickets.push(ticket);

        // (6) Update per-network EndpointSelector telemetry and NetworkProfileCache observations
        now_unix += 100;
        match net_slot {
            1 => {
                // Wi-Fi: fi-hel is fast & clean; UDP works!
                selector.report_probe(
                    "fi-hel",
                    TransportKind::Udp,
                    ProbeSample {
                        rtt_ms: Some(22.0),
                        jitter_ms: Some(2.0),
                        packet_loss_pct: Some(0.0),
                        goodput_kbps: Some(45_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                selector.report_session_useful(
                    "fi-hel",
                    TransportKind::Udp,
                    120.0,
                    Some(45_000.0),
                    now_unix,
                );
                selector.report_probe(
                    "de-fra",
                    TransportKind::Udp,
                    ProbeSample {
                        rtt_ms: Some(135.0),
                        jitter_ms: Some(14.0),
                        packet_loss_pct: Some(1.5),
                        goodput_kbps: Some(15_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                selector.report_probe(
                    "nl-ams",
                    TransportKind::Udp,
                    ProbeSample {
                        rtt_ms: Some(150.0),
                        jitter_ms: Some(16.0),
                        packet_loss_pct: Some(2.0),
                        goodput_kbps: Some(12_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                // Local NetworkUnavailable must NEVER penalize fi-hel!
                selector.report_failure(
                    "fi-hel",
                    TransportKind::Udp,
                    ConnectionFailure::NetworkUnavailable,
                    now_unix,
                );
                assert!(!cache.is_udp_dead(route_addr));
            }
            2 => {
                // Mobile A: UDP blackholed + fi-hel times out -> de-fra wins on Mobile A ONLY!
                cache.mark_udp_dead(route_addr);
                selector.report_failure(
                    "fi-hel",
                    TransportKind::Udp,
                    ConnectionFailure::Timeout,
                    now_unix,
                );
                selector.report_failure(
                    "fi-hel",
                    TransportKind::Tcp,
                    ConnectionFailure::Timeout,
                    now_unix,
                );
                selector.report_probe(
                    "de-fra",
                    TransportKind::Tcp,
                    ProbeSample {
                        rtt_ms: Some(38.0),
                        jitter_ms: Some(4.0),
                        packet_loss_pct: Some(0.0),
                        goodput_kbps: Some(28_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                selector.report_probe(
                    "nl-ams",
                    TransportKind::Tcp,
                    ProbeSample {
                        rtt_ms: Some(160.0),
                        jitter_ms: Some(18.0),
                        packet_loss_pct: Some(3.0),
                        goodput_kbps: Some(10_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                assert!(cache.is_udp_dead(route_addr));
            }
            _ => {
                // Mobile B: nl-ams is fastest; UDP is NOT poisoned by Mobile A!
                selector.report_probe(
                    "nl-ams",
                    TransportKind::Udp,
                    ProbeSample {
                        rtt_ms: Some(28.0),
                        jitter_ms: Some(3.0),
                        packet_loss_pct: Some(0.0),
                        goodput_kbps: Some(38_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                selector.report_probe(
                    "de-fra",
                    TransportKind::Udp,
                    ProbeSample {
                        rtt_ms: Some(260.0),
                        jitter_ms: Some(28.0),
                        packet_loss_pct: Some(8.0),
                        goodput_kbps: Some(8_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                selector.report_probe(
                    "fi-hel",
                    TransportKind::Udp,
                    ProbeSample {
                        rtt_ms: Some(280.0),
                        jitter_ms: Some(32.0),
                        packet_loss_pct: Some(9.0),
                        goodput_kbps: Some(6_000.0),
                        ..Default::default()
                    },
                    now_unix,
                );
                assert!(!cache.is_udp_dead(route_addr));
            }
        }

        // Run 2 sustained reconsider ticks per network stay to respect hysteresis cleanly.
        let _ = selector.reconsider(now_unix);
        now_unix += 5;
        let _ = selector.reconsider(now_unix);
    }

    // Final stress invariants after 100 full cycles:
    assert_eq!(
        stale_reaps_succeeded, 0,
        "stale ReapTicket must NEVER succeed"
    );
    assert_eq!(double_resumes_succeeded, 0, "0 double-resumes allowed");
    assert_eq!(lifecycle.state(), SessionState::Active);
    assert_eq!(lifecycle.active_epoch(), 100);
    assert!(lifecycle.generation() >= 201);
    assert_eq!(limiter.active_orphans(), 0, "0 leaked orphans allowed");
    assert_eq!(limiter.active_buffer_bytes(), 0);
    assert_eq!(limiter.user_orphans(user_id), 0);

    // Exhaustively replay ALL 100 historical ReapTickets -> every single one must be rejected!
    for ticket in stale_tickets {
        assert!(!lifecycle.try_reap(ticket));
    }
    assert_eq!(lifecycle.state(), SessionState::Active);

    // Verify per-network preference preservation across all 3 networks!
    now_unix += 200;

    // (A) Wi-Fi prefers fi-hel and fi-hel is NOT in cooldown despite Mobile A timeouts!
    selector.set_network(wifi.clone());
    let _ = selector.reconsider(now_unix);
    now_unix += 5;
    let wifi_dec = selector.reconsider(now_unix).unwrap();
    assert_eq!(
        wifi_dec.selected_server_id, "fi-hel",
        "Wi-Fi must preserve preference for fi-hel (decision={wifi_dec:?})"
    );
    let wifi_fi = selector
        .candidate_states(now_unix)
        .into_iter()
        .find(|c| c.server_id == "fi-hel")
        .unwrap();
    assert!(
        !wifi_fi.in_cooldown,
        "Mobile A cooldown must NOT leak onto Wi-Fi"
    );
    cache.set_network(Some(wifi.as_str()));
    assert!(!cache.is_udp_dead(route_addr));

    // (B) Mobile A prefers de-fra and still remembers Mobile A's udp_dead!
    now_unix += 150;
    selector.set_network(mobile_a.clone());
    selector.report_failure(
        "fi-hel",
        TransportKind::Udp,
        ConnectionFailure::Timeout,
        now_unix,
    );
    selector.report_failure(
        "fi-hel",
        TransportKind::Tcp,
        ConnectionFailure::Timeout,
        now_unix,
    );
    let mob_a_dec = selector.reconsider(now_unix).unwrap();
    assert_eq!(
        mob_a_dec.selected_server_id, "de-fra",
        "Mobile A must preserve preference for de-fra (decision={mob_a_dec:?})"
    );
    cache.set_network(Some(mobile_a.as_str()));
    assert!(cache.is_udp_dead(route_addr));

    // (C) Mobile B prefers nl-ams and has clean UDP!
    now_unix += 150;
    selector.set_network(mobile_b.clone());
    let _ = selector.reconsider(now_unix);
    now_unix += 5;
    let mob_b_dec = selector.reconsider(now_unix).unwrap();
    assert_eq!(
        mob_b_dec.selected_server_id, "nl-ams",
        "Mobile B must preserve preference for nl-ams (decision={mob_b_dec:?})"
    );
    cache.set_network(Some(mobile_b.as_str()));
    assert!(!cache.is_udp_dead(route_addr));

    // (D) Sticky revocation closes session permanently.
    lifecycle.revoke();
    assert!(lifecycle.is_revoked());
    assert_eq!(lifecycle.state(), SessionState::Closed);
    assert_eq!(lifecycle.begin_resume(101), Err(LifecycleError::Revoked));
}

// ============================================================================
// 2. Impaired Network Bidirectional Integrity (256 KiB Latency + Jitter + SHA-256)
// ============================================================================

#[tokio::test]
async fn impaired_network_bidirectional_256kib_integrity() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;

    // Part A: 256 KiB bidirectional over REALITY TCP through latency (6ms) + jitter (±4ms).
    {
        let reality =
            spawn_reality_server_with_keys("impair-tcp.example.com", [0x42u8; 32], [0x12u8; 8])
                .await;
        let tcp_proxy = ImpairmentTcpProxy::start(
            reality.addr,
            ImpairmentProfile::clean()
                .with_delay_ms(6)
                .with_jitter_ms(4),
        )
        .await
        .expect("start ImpairmentTcpProxy");

        let proxy_addr_str = tcp_proxy.local_addr().to_string();
        let uri = format_reality_uri_aegis(
            &reality.public_key,
            &proxy_addr_str,
            "impair-tcp.example.com",
            &reality.short_id,
            &AegisUriOptions {
                fingerprint: Some("chrome_classic"),
                desync: Some("off"),
                ..Default::default()
            },
        );

        let cache = Arc::new(NetworkProfileCache::new());
        let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
        let transport = RealTransport::with_cache(cache, pacer);
        let tunnel = transport
            .dial(&uri, TransportPref::Auto)
            .await
            .expect("dial REALITY over latency+jitter TCP proxy");

        const PAYLOAD_BYTES: usize = 256 * 1024;
        let payload: Vec<u8> = (0..PAYLOAD_BYTES)
            .map(|i| {
                let x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                ((x ^ (x >> 24) ^ (x >> 48)) & 0xFF) as u8
            })
            .collect();

        // Varied chunk sizes exercise TLS record and Mux framing boundaries under jitter.
        assert_echo_sha256(
            tunnel.as_ref(),
            &echo_addr.to_string(),
            &payload,
            &[1373, 3072, 4096, 8192],
            Duration::from_secs(20),
        )
        .await;

        let stats = tcp_proxy.stats().snapshot();
        assert!(
            stats.total_delay_ms_applied > 0,
            "latency+jitter impairment must have been applied (stats={stats:?})"
        );
        assert!(
            stats.c2s_bytes_forwarded >= PAYLOAD_BYTES as u64
                && stats.s2c_bytes_forwarded >= PAYLOAD_BYTES as u64,
            "expected >= 256 KiB forwarded in both directions (stats={stats:?})"
        );
        assert_eq!(stats.loss_dropped, 0);

        drop(tunnel);
        tcp_proxy.shutdown().await;
        reality.abort();
    }

    // Part B: 64 KiB bidirectional over QUICv2 UDP through latency (5ms) + jitter (±3ms) + 5% loss.
    {
        let sid = [0x34u8; 8];
        let quic = spawn_quic_server("impair-quic.example.test", sid).await;
        let udp_proxy = ImpairmentUdpProxy::start(
            quic.addr,
            ImpairmentProfile::clean()
                .with_delay_ms(5)
                .with_jitter_ms(3)
                .with_loss_pct(5),
        )
        .await
        .expect("start ImpairmentUdpProxy");

        let closed_tcp = allocate_closed_tcp_addr().await.to_string();
        let qep = QuicEndpoint {
            addr: udp_proxy.local_addr().to_string(),
            sni: "impair-quic.example.test".into(),
            cert_sha256: Some(quic.cert_pin),
        };
        let uri = format_reality_uri_aegis(
            &[0x77u8; 32],
            &closed_tcp,
            "impair-quic.example.test",
            &sid,
            &AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );

        let transport = RealTransport::with_cache(
            Arc::new(NetworkProfileCache::new()),
            Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
        );
        let tunnel = transport
            .dial(&uri, TransportPref::Quic)
            .await
            .expect("dial QUICv2 over latency+jitter+5% loss UDP proxy");

        const QUIC_BYTES: usize = 64 * 1024;
        let payload: Vec<u8> = (0..QUIC_BYTES)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 3)) & 0xFF) as u8)
            .collect();

        assert_echo_sha256(
            tunnel.as_ref(),
            &echo_addr.to_string(),
            &payload,
            &[1500, 4096, 2048],
            Duration::from_secs(15),
        )
        .await;

        let stats = udp_proxy.stats().snapshot();
        assert!(
            stats.loss_dropped > 0,
            "5% deterministic UDP loss must have dropped packets (stats={stats:?})"
        );
        assert!(
            stats.total_delay_ms_applied > 0,
            "UDP latency+jitter must have been applied (stats={stats:?})"
        );

        drop(tunnel);
        udp_proxy.shutdown().await;
        quic.shutdown();
    }

    echo_task.abort();
}

// ============================================================================
// 3. Temporary Outage & Live Server Restart Auto-Recovery
// ============================================================================

#[tokio::test]
async fn temporary_outage_and_server_restart_auto_recovery() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let server_key = [0x55u8; 32];
    let short_id = [0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98];
    let sni = "recover.example.com";

    let reality_v1 = spawn_reality_server_with_keys(sni, server_key, short_id).await;
    let proxy = ImpairmentTcpProxy::start(
        reality_v1.addr,
        ImpairmentProfile::clean().with_outage_behavior(OutageBehavior::Disconnect),
    )
    .await
    .expect("start ImpairmentTcpProxy");

    let proxy_addr_str = proxy.local_addr().to_string();
    let uri = format_reality_uri_aegis(
        &reality_v1.public_key,
        &proxy_addr_str,
        sni,
        &short_id,
        &AegisUriOptions {
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(15)));
    let transport = RealTransport::with_cache(cache, pacer);

    let seed = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .expect("initial Auto dial must succeed");
    let reconnecting = ReconnectingTunnel::spawn_with_kick(
        transport.clone(),
        uri.clone(),
        TransportPref::Auto,
        Arc::from(seed),
        ReconnectParams {
            base: Duration::from_millis(40),
            max: Duration::from_millis(120),
            hold: Duration::from_secs(8),
        },
        Arc::new(tokio::sync::Notify::new()),
    );

    // Phase 1: Baseline traffic flows cleanly before outage.
    let p1: Vec<u8> = (0..(16 * 1024))
        .map(|i| ((i * 19 + 3) & 0xFF) as u8)
        .collect();
    assert_echo_sha256(
        reconnecting.as_ref(),
        &echo_addr.to_string(),
        &p1,
        &[4096],
        Duration::from_secs(5),
    )
    .await;

    // Phase 2: 1-second transient network blackout -> active tunnel disconnects,
    // ReconnectingTunnel enters reconnecting state, retries through the blackout, and resumes!
    proxy.trigger_outage(Duration::from_secs(1));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !reconnecting.is_reconnecting() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ReconnectingTunnel must observe 1s blackout and enter reconnecting state");
    assert!(proxy.is_in_outage(), "1-second blackout must be active");

    let p2: Vec<u8> = (0..(32 * 1024))
        .map(|i| ((i * 23 + 11) & 0xFF) as u8)
        .collect();
    assert_echo_sha256(
        reconnecting.as_ref(),
        &echo_addr.to_string(),
        &p2,
        &[4096],
        Duration::from_secs(10),
    )
    .await;
    assert!(
        proxy.stats().snapshot().outage_disconnects >= 1,
        "transient blackout must have disconnected the previous carrier"
    );

    // Phase 3: Full live server restart! Kill reality_v1, hold a 450ms restart blackout,
    // bring up reality_v2 with the exact same key/short_id, and hot-swap proxy upstream.
    reality_v1.abort();
    proxy.trigger_outage(Duration::from_millis(450));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !reconnecting.is_reconnecting() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ReconnectingTunnel must observe server restart disconnect");
    let reality_v2 = spawn_reality_server_with_keys(sni, server_key, short_id).await;
    proxy.set_upstream(reality_v2.addr);

    let p3: Vec<u8> = (0..(32 * 1024))
        .map(|i| ((i * 31 + 17) & 0xFF) as u8)
        .collect();
    assert_echo_sha256(
        reconnecting.as_ref(),
        &echo_addr.to_string(),
        &p3,
        &[4096],
        Duration::from_secs(10),
    )
    .await;

    let final_stats = proxy.stats().snapshot();
    assert!(
        final_stats.outage_disconnects >= 2,
        "expected >= 2 disconnects across outage + server restart (stats={final_stats:?})"
    );
    assert!(
        final_stats.total_conns >= 3,
        "expected >= 3 TCP connections across initial + outage recovery + restart (stats={final_stats:?})"
    );

    drop(reconnecting);
    proxy.shutdown().await;
    reality_v2.abort();
    echo_task.abort();
}

// ============================================================================
// 4. RFC 1928 SOCKS5 Failure Code E2E (Never Premature 0x00!)
// ============================================================================

fn build_socks5_ipv4_connect(addr: SocketAddr) -> Vec<u8> {
    let ip = match addr.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&addr.port().to_be_bytes());
    req
}

async fn socks5_connect_raw(
    socks_addr: SocketAddr,
    auth: Option<&SocksAuth>,
    target: SocketAddr,
) -> (u8, TcpStream) {
    let mut cli = TcpStream::connect(socks_addr)
        .await
        .expect("connect to local SOCKS5 listener");
    let _ = cli.set_nodelay(true);

    match auth {
        Some(creds) => {
            cli.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut sel = [0u8; 2];
            cli.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0x02]);

            let mut frame = vec![0x01, creds.username.len() as u8];
            frame.extend_from_slice(creds.username.as_bytes());
            frame.push(creds.password.len() as u8);
            frame.extend_from_slice(creds.password.as_bytes());
            cli.write_all(&frame).await.unwrap();

            let mut auth_rep = [0u8; 2];
            cli.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x01, 0x00]);
        }
        None => {
            cli.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut sel = [0u8; 2];
            cli.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0x00]);
        }
    }

    cli.write_all(&build_socks5_ipv4_connect(target))
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut rep))
        .await
        .expect("SOCKS5 reply timed out")
        .expect("read 10-byte RFC 1928 reply");
    assert_eq!(rep[0], 0x05, "RFC 1928 reply must have VER=0x05");
    (rep[1], cli)
}

/// Direct loopback TCP `Tunnel` forwarding genuine OS `std::io::Error` (e.g. `ECONNREFUSED`)
/// into `ClientError::Io` so we also verify exact `SOCKS5_REP_CONNECTION_REFUSED` (`0x05`).
struct DirectTcpStream {
    reader: AsyncMutex<tokio::net::tcp::OwnedReadHalf>,
    writer: AsyncMutex<tokio::net::tcp::OwnedWriteHalf>,
}

#[async_trait]
impl ProxyStream for DirectTcpStream {
    async fn send(&self, data: Bytes) -> leshiy_client::Result<()> {
        self.writer.lock().await.write_all(&data).await?;
        Ok(())
    }
    async fn recv(&self) -> leshiy_client::Result<Bytes> {
        let mut buf = vec![0u8; 4096];
        let n = self.reader.lock().await.read(&mut buf).await?;
        buf.truncate(n);
        Ok(Bytes::from(buf))
    }
    async fn close(&self) -> leshiy_client::Result<()> {
        let _ = self.writer.lock().await.shutdown().await;
        Ok(())
    }
}

struct DirectOsErrorTunnel;

#[async_trait]
impl Tunnel for DirectOsErrorTunnel {
    async fn open(&self, target: &str) -> leshiy_client::Result<Box<dyn ProxyStream>> {
        let stream = TcpStream::connect(target).await.map_err(ClientError::Io)?;
        let (r, w) = stream.into_split();
        Ok(Box::new(DirectTcpStream {
            reader: AsyncMutex::new(r),
            writer: AsyncMutex::new(w),
        }))
    }
    async fn closed(&self) {
        std::future::pending::<()>().await;
    }
}

#[tokio::test]
async fn rfc1928_socks5_dead_destination_returns_nonzero_failure_reply() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let dead_addr = allocate_closed_tcp_addr().await;

    // Part A: Full live QUICv2 stack (`serve_socks5_on_with_auth` -> `RealTransport` L1QuicV2
    // -> real `leshiy-quic` server -> dead/refused loopback port).
    {
        let sid = [0x61u8; 8];
        let quic = spawn_quic_server("socks5-e2e.example.test", sid).await;
        let closed_tcp = allocate_closed_tcp_addr().await.to_string();
        let qep = QuicEndpoint {
            addr: quic.addr.to_string(),
            sni: "socks5-e2e.example.test".into(),
            cert_sha256: Some(quic.cert_pin),
        };
        let uri = format_reality_uri_aegis(
            &[0x88u8; 32],
            &closed_tcp,
            "socks5-e2e.example.test",
            &sid,
            &AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );

        let transport = RealTransport::with_cache(
            Arc::new(NetworkProfileCache::new()),
            Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
        );
        let tunnel: Arc<dyn Tunnel> = Arc::from(
            transport
                .dial(&uri, TransportPref::Quic)
                .await
                .expect("dial live QUICv2 tunnel"),
        );

        let auth = SocksAuth::generate_session();
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let counters = Arc::new(ByteCounters::new());
        let socks_task = tokio::spawn(serve_socks5_on_with_auth(
            Arc::clone(&tunnel),
            socks_listener,
            Arc::clone(&counters),
            Some(auth.clone()),
        ));

        // 1. Dead/refused destination MUST return a real non-zero RFC 1928 reply (never 0x00!).
        let (rep_dead, mut cli_dead) = socks5_connect_raw(socks_addr, Some(&auth), dead_addr).await;
        assert_ne!(
            rep_dead, SOCKS5_REP_SUCCEEDED,
            "SOCKS5 MUST NEVER send premature 0x00 for a refused destination"
        );
        assert_eq!(
            rep_dead, SOCKS5_REP_GENERAL_FAILURE,
            "QUIC HTTP/3 502 on refused egress must map to non-zero RFC 1928 failure reply"
        );
        let mut eof = [0u8; 1];
        assert_eq!(
            cli_dead.read(&mut eof).await.unwrap(),
            0,
            "SOCKS5 listener must close client socket after sending failure reply"
        );

        // 2. Live destination through the exact same SOCKS5 + QUICv2 tunnel returns 0x00 and echoes!
        let (rep_live, mut cli_live) = socks5_connect_raw(socks_addr, Some(&auth), echo_addr).await;
        assert_eq!(
            rep_live, SOCKS5_REP_SUCCEEDED,
            "live reachable destination must receive 0x00 Succeeded"
        );
        let msg = b"rfc1928-socks5-live-target-ok";
        cli_live.write_all(msg).await.unwrap();
        let mut echoed = vec![0u8; msg.len()];
        cli_live.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, msg);

        socks_task.abort();
        drop(tunnel);
        quic.shutdown();
    }

    // Part B: Direct OS `ECONNREFUSED` propagated via `ClientError::Io` -> exact RFC 1928 `0x05`!
    {
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_task = tokio::spawn(serve_metered_on(
            Arc::new(DirectOsErrorTunnel),
            socks_listener,
            Arc::new(ByteCounters::new()),
        ));

        let (rep_refused, mut cli_refused) = socks5_connect_raw(socks_addr, None, dead_addr).await;
        assert_ne!(
            rep_refused, SOCKS5_REP_SUCCEEDED,
            "dead loopback destination must NEVER return 0x00"
        );
        assert_eq!(
            rep_refused, SOCKS5_REP_CONNECTION_REFUSED,
            "OS ECONNREFUSED must map to exact RFC 1928 Connection Refused (0x05)"
        );
        let mut eof = [0u8; 1];
        assert_eq!(cli_refused.read(&mut eof).await.unwrap(), 0);

        socks_task.abort();
    }

    echo_task.abort();
}
