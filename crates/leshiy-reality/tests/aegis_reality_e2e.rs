//! End-to-end integration tests for Leshiy-AEGIS hardening in `leshiy-reality`:
//! 1. `aparecium_hardening_sends_realistic_cert_and_nst`
//! 2. `desync_combined_client_connects_to_reality_server`
//! 3. `micro_pool_streams_100kb_across_rotated_12kb_connections`
//! 4. `blackhole_egress_refuses_direct_exit`
//! 5. `resumable_session_survives_manual_carrier_swap`
//! 6. `continuity_1mib_bidirectional_integrity_across_migration`
//! 7. `continuity_ten_concurrent_streams_survive_carrier_swap`
//! 8. `micro_pool_realistic_default_pacing_throughput_measurement`

use bytes::Bytes;
use leshiy_reality::client::{
    ClientDialOptions, build_authed_client_hello, connect_reality, connect_reality_with_options,
};
use leshiy_reality::config::{ClientAuthConfig, ServerAuthConfig};
use leshiy_reality::egress::{BlackholeEgress, DirectEgress, Egress};
use leshiy_reality::handshake::{ServerCert, extract_ed25519_pubkey};
use leshiy_reality::micro_pool::{
    MicroPoolConfig, SessionRegistry, connect_reality_micro_pool, connect_reality_resumable,
    dial_reality_carrier,
};
use leshiy_reality::server::{run_reality_server, run_reality_server_with_sessions};
use leshiy_reality::tunnel::establish_client;
use leshiy_reality::user::InMemoryUserStore;
use leshiy_tls::desync::{DesyncMode, write_client_hello_desync};
use leshiy_tls::fingerprint::Profile;
use leshiy_tls::record::{HANDSHAKE, read_record};
use leshiy_tls::tls13::record::open_record_parts;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const SERVER_SECRET: [u8; 32] = [0x55u8; 32];
const SHORT_ID: [u8; 8] = [1, 2, 3, 4, 0, 0, 0, 0];

fn server_public() -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(SERVER_SECRET)).to_bytes()
}

/// Spawn a local in-process rustls TLS 1.3 "dest" server (self-signed cert, PQ-enabled).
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

/// Spawn a plain TCP echo server. Returns "127.0.0.1:<port>".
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

/// Spawn a TSPU-simulating TCP proxy that silently freezes (drops traffic without FIN/RST)
/// any TCP connection once `freeze_after_bytes` total bidirectional bytes have crossed it.
async fn spawn_freezing_proxy(
    upstream: String,
    freeze_after_bytes: usize,
) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let accepted = Arc::new(AtomicUsize::new(0));
    let frozen = Arc::new(AtomicUsize::new(0));
    let acc = accepted.clone();
    let frz = frozen.clone();

    tokio::spawn(async move {
        loop {
            let Ok((cli, _)) = listener.accept().await else {
                break;
            };
            cli.set_nodelay(true).ok();
            acc.fetch_add(1, Ordering::Relaxed);
            let up_addr = upstream.clone();
            let frz = frz.clone();
            tokio::spawn(async move {
                let Ok(srv) = TcpStream::connect(&up_addr).await else {
                    return;
                };
                srv.set_nodelay(true).ok();
                let (cr, cw) = cli.into_split();
                let (sr, sw) = srv.into_split();
                let total = Arc::new(AtomicUsize::new(0));
                let is_frozen = Arc::new(AtomicBool::new(false));

                let copy_dir = |mut r: tokio::net::tcp::OwnedReadHalf,
                                mut w: tokio::net::tcp::OwnedWriteHalf,
                                total: Arc<AtomicUsize>,
                                is_frozen: Arc<AtomicBool>,
                                frz: Arc<AtomicUsize>| async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = match r.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let prev = total.fetch_add(n, Ordering::AcqRel);
                        if prev >= freeze_after_bytes {
                            if !is_frozen.swap(true, Ordering::AcqRel) {
                                frz.fetch_add(1, Ordering::Relaxed);
                            }
                            while r.read(&mut buf).await.unwrap_or(0) > 0 {}
                            break;
                        }
                        let allow = n.min(freeze_after_bytes - prev);
                        if w.write_all(&buf[..allow]).await.is_err() {
                            break;
                        }
                        if allow < n {
                            if !is_frozen.swap(true, Ordering::AcqRel) {
                                frz.fetch_add(1, Ordering::Relaxed);
                            }
                            while r.read(&mut buf).await.unwrap_or(0) > 0 {}
                            break;
                        }
                    }
                };

                let t1 = tokio::spawn(copy_dir(
                    cr,
                    sw,
                    total.clone(),
                    is_frozen.clone(),
                    frz.clone(),
                ));
                let t2 = tokio::spawn(copy_dir(sr, cw, total, is_frozen, frz));
                let _ = tokio::join!(t1, t2);
            });
        }
    });

    (addr, accepted, frozen)
}

#[tokio::test]
async fn aparecium_hardening_sends_realistic_cert_and_nst() {
    let dest = spawn_rustls_dest(vec!["www.example.com".to_string()]).await;
    let echo = spawn_echo().await;

    let cert = Arc::new(ServerCert::generate());
    let cert_der = cert.signed_for(&[0x42u8; 32]);
    assert!(
        cert_der.len() >= 1800 && cert_der.len() <= 2600,
        "ServerCert DER must be in realistic 1800..=2600 byte range, got {}",
        cert_der.len()
    );
    assert_eq!(
        extract_ed25519_pubkey(&cert_der),
        Some(cert.public_key_bytes())
    );

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(SERVER_SECRET),
        server_names: HashSet::from(["www.example.com".to_string()]),
        short_ids: HashSet::from([SHORT_ID]),
        max_time_diff: Duration::from_secs(120),
        dest,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });

    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    {
        let scfg = scfg.clone();
        let cert = cert.clone();
        tokio::spawn(async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
            let _ = run_reality_server(
                sl,
                scfg,
                store,
                Arc::new(DirectEgress::allowing_private()),
                cert,
            )
            .await;
        });
    }

    // 1. Low-level inspection: complete REALITY handshake and directly verify that
    //    the server emits 2 encrypted TLS 1.3 NewSessionTicket records (~220-280B each)
    //    before any application data.
    let sock = TcpStream::connect(&saddr).await.unwrap();
    sock.set_nodelay(true).ok();
    let cfg = ClientAuthConfig {
        server_public: server_public(),
        short_id: SHORT_ID,
        sni: "www.example.com".into(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let (ch, ephem, mlkem_dk) = build_authed_client_hello(&Profile::yandex(), &cfg, now);
    let shared = Zeroizing::new(
        StaticSecret::from(*ephem)
            .diffie_hellman(&PublicKey::from(cfg.server_public))
            .to_bytes(),
    );
    let random = leshiy_tls::ja::extract_client_hello_fields(&ch)
        .unwrap()
        .random;
    let auth_key = leshiy_reality::auth::derive_auth_key(&shared, &random);

    let (cr, mut cw) = sock.into_split();
    write_client_hello_desync(&mut cw, &ch, &cfg.sni, DesyncMode::Off)
        .await
        .unwrap();
    let (session, mut r, _w) = establish_client(cr, cw, &ch, &ephem, &auth_key, &mlkem_dk)
        .await
        .unwrap();

    for seq in 0..2u64 {
        let rec = tokio::time::timeout(Duration::from_secs(5), read_record(&mut r))
            .await
            .expect("timed out waiting for post-handshake NST")
            .expect("failed to read post-handshake NST record");
        let wire_len = 5 + rec.payload.len();
        assert!(
            (220..=280).contains(&wire_len),
            "NST #{seq} wire length {wire_len} outside 220..=280 range"
        );
        let len = rec.payload.len() as u16;
        let header = [rec.content_type, 0x03, 0x03, (len >> 8) as u8, len as u8];
        let (inner_type, pt) = open_record_parts(
            session.suite,
            &session.server_key,
            &session.server_iv,
            seq,
            &header,
            &rec.payload,
        )
        .expect("decrypt post-handshake NST");
        assert_eq!(inner_type, HANDSHAKE, "NST inner content type must be 0x16");
        assert_eq!(pt[0], 0x04, "NST handshake message type must be 0x04");
    }

    // 2. High-level client transparently consumes those NSTs and completes echo.
    let conn = connect_reality(&saddr, cfg).await.unwrap();
    let stream = conn.open(&echo).await.unwrap();
    stream
        .send(Bytes::from_static(b"aparecium-hardened-ok"))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("echo recv timeout")
        .unwrap();
    assert_eq!(got.as_ref(), b"aparecium-hardened-ok");
}

#[tokio::test]
async fn desync_combined_client_connects_to_reality_server() {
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

    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
        let _ = run_reality_server(
            sl,
            scfg,
            store,
            Arc::new(DirectEgress::allowing_private()),
            cert,
        )
        .await;
    });

    let cfg = ClientAuthConfig {
        server_public: server_public(),
        short_id: SHORT_ID,
        sni: "www.example.com".into(),
    };
    let opts = ClientDialOptions {
        profile: Profile::firefox_pq(),
        desync: DesyncMode::Combined,
        aegis_mux: true,
    };

    let conn = connect_reality_with_options(&saddr, cfg, opts)
        .await
        .expect("DesyncMode::Combined + Profile::firefox_pq() must connect cleanly");
    let stream = conn.open(&echo).await.unwrap();
    let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    stream.send(Bytes::from(payload.clone())).await.unwrap();

    let mut received = Vec::with_capacity(payload.len());
    while received.len() < payload.len() {
        let chunk = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("echo recv timeout")
            .unwrap();
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, payload);

    // Also verify an unauthed prober sending a Combined-desync fragmented ClientHello is
    // relayed verbatim to rustls dest and receives a genuine TLS 1.3 ServerHello back.
    let mut probe = TcpStream::connect(&saddr).await.unwrap();
    probe.set_nodelay(true).ok();
    let plain_ch = leshiy_tls::client_hello::build_client_hello(
        &Profile::firefox_pq(),
        "www.example.com",
        &[3u8; 32],
        &[0u8; 1184],
        [4u8; 32],
    );
    write_client_hello_desync(
        &mut probe,
        &plain_ch,
        "www.example.com",
        DesyncMode::Combined,
    )
    .await
    .unwrap();
    let rec = tokio::time::timeout(Duration::from_secs(5), read_record(&mut probe))
        .await
        .expect("prober dest ServerHello timeout")
        .expect("prober read_record");
    leshiy_tls::server_hello::check_not_alert(rec.content_type, &rec.payload)
        .expect("unauthed fragmented ClientHello must receive genuine dest ServerHello");
    leshiy_tls::server_hello::parse_server_hello(&rec.payload).expect("parse dest ServerHello");
}

#[tokio::test]
async fn micro_pool_streams_100kb_across_rotated_12kb_connections() {
    let dest = spawn_rustls_dest(vec![
        "www.example.com".to_string(),
        "cdn.example.com".to_string(),
    ])
    .await;
    let echo = spawn_echo().await;

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(SERVER_SECRET),
        server_names: HashSet::from(["www.example.com".to_string(), "cdn.example.com".to_string()]),
        short_ids: HashSet::from([SHORT_ID]),
        max_time_diff: Duration::from_secs(120),
        dest,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });
    let cert = Arc::new(ServerCert::generate());
    let sessions = Arc::new(SessionRegistry::new());

    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    {
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
            let _ = run_reality_server_with_sessions(
                sl,
                scfg,
                store,
                Arc::new(DirectEgress::allowing_private()),
                cert,
                sessions,
            )
            .await;
        });
    }

    // Strict TSPU 16 KiB freeze proxy: any TCP connection exceeding 16,384 bidirectional
    // bytes is silently frozen forever (no FIN/RST).
    let (proxy_addr, accepted_conns, frozen_conns) = spawn_freezing_proxy(saddr, 16 * 1024).await;

    let cfg = ClientAuthConfig {
        server_public: server_public(),
        short_id: SHORT_ID,
        sni: "www.example.com".into(),
    };
    let opts = ClientDialOptions {
        profile: Profile::yandex(),
        desync: DesyncMode::Off,
        aegis_mux: true,
    };
    let pool = MicroPoolConfig {
        max_bytes_per_conn: 10 * 1024,
        max_records_per_conn: 16,
        min_dial_pacing: Duration::from_millis(15),
        sni_pool: vec!["www.example.com".into(), "cdn.example.com".into()],
    };

    let conn = connect_reality_micro_pool(&proxy_addr, cfg, opts, pool)
        .await
        .expect("micro-pool initial connect");
    let stream = conn.open(&echo).await.expect("open single echo stream");

    // Stream 100 KiB continuously in a single send() over ONE Mux Stream (200 KiB
    // bidirectional echoed through the 16 KiB-freezing proxy!).
    const TOTAL_BYTES: usize = 100 * 1024;
    let expected: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xff) as u8)
        .collect();

    let send_data = expected.clone();
    let send_fut = async {
        stream
            .send(Bytes::from(send_data))
            .await
            .expect("100 KiB stream send must never break across rotations");
    };

    let recv_fut = async {
        let mut got = Vec::with_capacity(TOTAL_BYTES);
        while got.len() < TOTAL_BYTES {
            let chunk = stream
                .recv()
                .await
                .expect("stream recv must never break across rotations");
            got.extend_from_slice(&chunk);
        }
        got
    };

    let (_, got) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(send_fut, recv_fut)
    })
    .await
    .expect("100 KiB micro-pool stream timed out");

    assert_eq!(got.len(), expected.len());
    assert_eq!(
        got, expected,
        "100 KiB stream must match 100% byte-for-byte"
    );

    let conns_used = accepted_conns.load(Ordering::Relaxed);
    let frozen = frozen_conns.load(Ordering::Relaxed);
    assert!(
        conns_used >= 15,
        "expected many rotated micro-session connections for 100 KiB echo, got {conns_used}"
    );
    assert_eq!(
        frozen, 0,
        "micro-pool must rotate before TSPU 16 KiB freeze threshold (got {frozen} frozen conns out of {conns_used})"
    );
}

#[tokio::test]
async fn blackhole_egress_refuses_direct_exit() {
    // 1. Direct trait verification for TCP, UDP, and ICMP.
    let expected_msg = "strict entry-only mode: direct egress forbidden (Ingress != Egress)";
    let bh = BlackholeEgress;
    let tcp_err = bh.open("127.0.0.1:80").await.err().unwrap().to_string();
    let udp_err = bh.open_udp("127.0.0.1:53").await.err().unwrap().to_string();
    let icmp_err = bh.open_icmp("127.0.0.1").await.err().unwrap().to_string();
    assert!(tcp_err.contains(expected_msg));
    assert!(udp_err.contains(expected_msg));
    assert!(icmp_err.contains(expected_msg));

    // 2. End-to-end verification: an Entry REALITY server configured with BlackholeEgress
    //    never opens a direct connection to a reachable echo target.
    let dest = spawn_rustls_dest(vec!["www.example.com".to_string()]).await;
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap().to_string();
    {
        let hits = echo_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                hits.fetch_add(1, Ordering::Relaxed);
                let _ = s.shutdown().await;
            }
        });
    }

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
    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
        let _ = run_reality_server(sl, scfg, store, Arc::new(BlackholeEgress), cert).await;
    });

    let conn = connect_reality(
        &saddr,
        ClientAuthConfig {
            server_public: server_public(),
            short_id: SHORT_ID,
            sni: "www.example.com".into(),
        },
    )
    .await
    .unwrap();
    let stream = conn.open(&echo_addr).await.unwrap();
    let _ = stream.send(Bytes::from_static(b"must-not-leak")).await;
    let recv_res = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("stream should close promptly when BlackholeEgress refuses target");
    assert!(
        recv_res.is_err(),
        "stream to direct target must fail under BlackholeEgress"
    );
    assert_eq!(
        echo_hits.load(Ordering::Relaxed),
        0,
        "BlackholeEgress must never dial the target directly"
    );
}

#[tokio::test]
async fn resumable_session_survives_manual_carrier_swap() {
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
    let sessions = Arc::new(SessionRegistry::new());
    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    {
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
            let _ = run_reality_server_with_sessions(
                sl,
                scfg,
                store,
                Arc::new(DirectEgress::allowing_private()),
                cert,
                sessions,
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

    let (conn, controller) = connect_reality_resumable(&saddr, cfg.clone(), opts.clone())
        .await
        .expect("connect_reality_resumable");
    assert_eq!(controller.epoch(), 0);

    let stream = conn.open(&echo).await.unwrap();
    stream
        .send(Bytes::from_static(b"before-handover"))
        .await
        .unwrap();
    assert_eq!(stream.recv().await.unwrap().as_ref(), b"before-handover");

    // Simulate Wi-Fi -> 4G handover by dialing a fresh REALITY carrier and hot-swapping it.
    let (new_r, new_w) = dial_reality_carrier(&saddr, &cfg, &opts).await.unwrap();
    controller
        .swap_carrier(new_r, new_w)
        .await
        .expect("manual carrier swap must succeed");
    assert_eq!(controller.epoch(), 1);

    // Existing stream keeps working seamlessly without reconnect.
    stream
        .send(Bytes::from_static(b"after-handover"))
        .await
        .unwrap();
    assert_eq!(stream.recv().await.unwrap().as_ref(), b"after-handover");
}

#[tokio::test]
async fn continuity_1mib_bidirectional_integrity_across_migration() {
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
    let sessions = Arc::new(SessionRegistry::new());
    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    {
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
            let _ = run_reality_server_with_sessions(
                sl,
                scfg,
                store,
                Arc::new(DirectEgress::allowing_private()),
                cert,
                sessions,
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

    let (conn, controller) = connect_reality_resumable(&saddr, cfg.clone(), opts.clone())
        .await
        .expect("connect_reality_resumable");
    let stream = Arc::new(conn.open(&echo).await.expect("open 1 MiB echo stream"));

    const TOTAL_BYTES: usize = 1024 * 1024; // 1 MiB TX + 1 MiB RX = 2 MiB bidirectional
    const QUARTER: usize = TOTAL_BYTES / 4;
    const CHUNK: usize = 8 * 1024;

    // Non-repeating deterministic 1 MiB payload (SplitMix-derived byte stream).
    let expected: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| {
            let mut x = (i as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (x ^ (x >> 31)) as u8
        })
        .collect();

    let received_bytes = Arc::new(AtomicUsize::new(0));
    let rx_notify = Arc::new(tokio::sync::Notify::new());

    // Reader drains all 1 MiB continuously across all carrier migrations.
    let recv_stream = stream.clone();
    let recv_counter = received_bytes.clone();
    let recv_notify = rx_notify.clone();
    let reader_task = tokio::spawn(async move {
        let mut got = Vec::with_capacity(TOTAL_BYTES);
        while got.len() < TOTAL_BYTES {
            let chunk = recv_stream
                .recv()
                .await
                .expect("1 MiB stream recv must survive carrier migrations");
            got.extend_from_slice(&chunk);
            recv_counter.store(got.len(), Ordering::Release);
            recv_notify.notify_waiters();
        }
        got
    });

    // Helper to send one 256 KiB quarter in 8 KiB chunks.
    let send_quarter = |s: Arc<leshiy_core::mux::Stream>, data: Vec<u8>| async move {
        for piece in data.chunks(CHUNK) {
            s.send(Bytes::copy_from_slice(piece))
                .await
                .expect("1 MiB stream send must survive carrier migrations");
        }
    };

    // Wait until `received_bytes >= target`.
    let wait_rx = |target: usize, counter: Arc<AtomicUsize>, notify: Arc<tokio::sync::Notify>| async move {
        loop {
            let notified = notify.notified();
            if counter.load(Ordering::Acquire) >= target {
                break;
            }
            notified.await;
        }
    };

    tokio::time::timeout(Duration::from_secs(30), async {
        // Quarter 0 on epoch 0.
        send_quarter(stream.clone(), expected[0..QUARTER].to_vec()).await;
        wait_rx(QUARTER / 2, received_bytes.clone(), rx_notify.clone()).await;

        // Quarters 1, 2, 3 each execute concurrently with a live carrier handover!
        for q in 1..4 {
            let start = q * QUARTER;
            let end = start + QUARTER;
            let send_fut = send_quarter(stream.clone(), expected[start..end].to_vec());
            let swap_fut = async {
                let (new_r, new_w) = dial_reality_carrier(&saddr, &cfg, &opts)
                    .await
                    .expect("dial replacement carrier");
                controller
                    .swap_carrier(new_r, new_w)
                    .await
                    .expect("mid-transfer carrier swap must succeed");
            };
            tokio::join!(send_fut, swap_fut);
            wait_rx(
                start + QUARTER / 2,
                received_bytes.clone(),
                rx_notify.clone(),
            )
            .await;
        }

        let got = reader_task.await.expect("reader task clean join");
        assert_eq!(got.len(), expected.len());
        assert_eq!(
            got, expected,
            "1 MiB bidirectional echo across 3 migrations must have zero corrupted bytes"
        );
        assert_eq!(controller.epoch(), 3);
    })
    .await
    .expect("1 MiB bidirectional continuity migration timed out");
}

#[tokio::test]
async fn continuity_ten_concurrent_streams_survive_carrier_swap() {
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
    let sessions = Arc::new(SessionRegistry::new());
    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    {
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
            let _ = run_reality_server_with_sessions(
                sl,
                scfg,
                store,
                Arc::new(DirectEgress::allowing_private()),
                cert,
                sessions,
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

    let (conn, controller) = connect_reality_resumable(&saddr, cfg.clone(), opts.clone())
        .await
        .expect("connect_reality_resumable");

    const NUM_STREAMS: usize = 10;
    const PHASE1_BYTES: usize = 8 * 1024;
    const PHASE2_BYTES: usize = 24 * 1024;
    const TOTAL_PER_STREAM: usize = PHASE1_BYTES + PHASE2_BYTES;

    let mut streams = Vec::with_capacity(NUM_STREAMS);
    for _ in 0..NUM_STREAMS {
        streams.push(Arc::new(
            conn.open(&echo)
                .await
                .expect("open multiplexed stream before migration"),
        ));
    }

    let barrier_before_swap = Arc::new(tokio::sync::Barrier::new(NUM_STREAMS + 1));
    let barrier_after_swap1 = Arc::new(tokio::sync::Barrier::new(NUM_STREAMS + 1));

    let mut handles = Vec::with_capacity(NUM_STREAMS);
    for (idx, stream) in streams.into_iter().enumerate() {
        let b1 = barrier_before_swap.clone();
        let b2 = barrier_after_swap1.clone();
        handles.push(tokio::spawn(async move {
            let expected: Vec<u8> = (0..TOTAL_PER_STREAM)
                .map(|j| ((j.wrapping_mul(37) ^ (idx.wrapping_mul(97)) ^ (j >> 4)) & 0xff) as u8)
                .collect();

            // Phase 1: prove stream is live on epoch 0.
            let p1 = expected[..PHASE1_BYTES].to_vec();
            let s_send = stream.clone();
            let send1 = async move {
                s_send.send(Bytes::from(p1)).await.expect("phase 1 send");
            };
            let recv1 = async {
                let mut got = Vec::with_capacity(PHASE1_BYTES);
                while got.len() < PHASE1_BYTES {
                    let chunk = stream.recv().await.expect("phase 1 recv");
                    got.extend_from_slice(&chunk);
                }
                got
            };
            let (_, got1) = tokio::join!(send1, recv1);
            assert_eq!(
                got1,
                expected[..PHASE1_BYTES],
                "stream {idx} phase 1 mismatch"
            );

            // Synchronize all 10 streams so swap 1 executes with all 10 streams open.
            b1.wait().await;
            b2.wait().await;

            // Phase 2: stream remaining 24 KiB in 2 KiB chunks concurrently across swap 2.
            let p2 = expected[PHASE1_BYTES..].to_vec();
            let s_send2 = stream.clone();
            let send2 = async move {
                for chunk in p2.chunks(2048) {
                    s_send2
                        .send(Bytes::copy_from_slice(chunk))
                        .await
                        .expect("phase 2 send must survive carrier swap");
                }
            };
            let recv2 = async {
                let mut got = Vec::with_capacity(PHASE2_BYTES);
                while got.len() < PHASE2_BYTES {
                    let chunk = stream
                        .recv()
                        .await
                        .expect("phase 2 recv must survive carrier swap");
                    got.extend_from_slice(&chunk);
                }
                got
            };
            let (_, got2) = tokio::join!(send2, recv2);
            assert_eq!(
                got2,
                expected[PHASE1_BYTES..],
                "stream {idx} phase 2 mismatch after carrier swaps"
            );
        }));
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        // Wait until all 10 streams completed Phase 1, then execute Swap 1 cleanly.
        barrier_before_swap.wait().await;
        let (r1, w1) = dial_reality_carrier(&saddr, &cfg, &opts).await.unwrap();
        controller
            .swap_carrier(r1, w1)
            .await
            .expect("swap 1 across 10 open streams must succeed");
        assert_eq!(controller.epoch(), 1);
        barrier_after_swap1.wait().await;

        // Execute Swap 2 live while all 10 streams are actively transferring Phase 2 concurrently!
        let (r2, w2) = dial_reality_carrier(&saddr, &cfg, &opts).await.unwrap();
        controller
            .swap_carrier(r2, w2)
            .await
            .expect("swap 2 during active 10-stream burst must succeed");
        assert_eq!(controller.epoch(), 2);

        for (idx, h) in handles.into_iter().enumerate() {
            h.await
                .unwrap_or_else(|e| panic!("stream {idx} task failed: {e}"));
        }
    })
    .await
    .expect("10 concurrent streams carrier swap test timed out");
}

#[tokio::test]
async fn micro_pool_realistic_default_pacing_throughput_measurement() {
    let dest = spawn_rustls_dest(vec![
        "www.example.com".to_string(),
        "cdn.example.com".to_string(),
    ])
    .await;
    let echo = spawn_echo().await;

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(SERVER_SECRET),
        server_names: HashSet::from(["www.example.com".to_string(), "cdn.example.com".to_string()]),
        short_ids: HashSet::from([SHORT_ID]),
        max_time_diff: Duration::from_secs(120),
        dest,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });
    let cert = Arc::new(ServerCert::generate());
    let sessions = Arc::new(SessionRegistry::new());

    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap().to_string();
    {
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let store = Arc::new(InMemoryUserStore::from_short_ids([SHORT_ID]));
            let _ = run_reality_server_with_sessions(
                sl,
                scfg,
                store,
                Arc::new(DirectEgress::allowing_private()),
                cert,
                sessions,
            )
            .await;
        });
    }

    // Counting TCP proxy to observe exact rotated connection count and total wire bytes
    // under realistic MicroPoolConfig::default() (12 KiB per connection, 16 records, 450ms pacing).
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap().to_string();
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let wire_bytes = Arc::new(AtomicUsize::new(0));
    {
        let accepted = accepted_conns.clone();
        let wire = wire_bytes.clone();
        tokio::spawn(async move {
            while let Ok((mut cli, _)) = proxy_listener.accept().await {
                cli.set_nodelay(true).ok();
                accepted.fetch_add(1, Ordering::Relaxed);
                let up = saddr.clone();
                let wire = wire.clone();
                tokio::spawn(async move {
                    if let Ok(mut srv) = TcpStream::connect(&up).await {
                        srv.set_nodelay(true).ok();
                        if let Ok((a, b)) = tokio::io::copy_bidirectional(&mut cli, &mut srv).await
                        {
                            wire.fetch_add((a + b) as usize, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
    }

    let cfg = ClientAuthConfig {
        server_public: server_public(),
        short_id: SHORT_ID,
        sni: "www.example.com".into(),
    };
    let opts = ClientDialOptions {
        profile: Profile::yandex(),
        desync: DesyncMode::Off,
        aegis_mux: true,
    };
    let pool = MicroPoolConfig {
        sni_pool: vec!["www.example.com".into(), "cdn.example.com".into()],
        ..MicroPoolConfig::default()
    };
    assert_eq!(pool.max_bytes_per_conn, 12 * 1024);
    assert_eq!(pool.max_records_per_conn, 16);
    assert_eq!(pool.min_dial_pacing, Duration::from_millis(450));

    let conn = connect_reality_micro_pool(&proxy_addr, cfg, opts, pool)
        .await
        .expect("micro-pool connect with realistic default pacing");
    let stream = conn.open(&echo).await.expect("open echo stream");

    // 32 KiB echoed (64 KiB bidirectional application payload) triggers multiple 450ms-paced
    // 12 KiB carrier rotations in ~3-5 seconds on loopback.
    const TOTAL_BYTES: usize = 32 * 1024;
    let expected: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 3)) & 0xff) as u8)
        .collect();

    let started = std::time::Instant::now();
    let send_data = expected.clone();
    let send_fut = async {
        stream
            .send(Bytes::from(send_data))
            .await
            .expect("default-pacing micro-pool send");
    };
    let recv_fut = async {
        let mut got = Vec::with_capacity(TOTAL_BYTES);
        while got.len() < TOTAL_BYTES {
            let chunk = stream.recv().await.expect("default-pacing micro-pool recv");
            got.extend_from_slice(&chunk);
        }
        got
    };

    let (_, got) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(send_fut, recv_fut)
    })
    .await
    .expect("default-pacing micro-pool throughput test timed out");
    let elapsed = started.elapsed();

    assert_eq!(
        got, expected,
        "32 KiB echo payload must match byte-for-byte"
    );

    let conns_used = accepted_conns.load(Ordering::Relaxed);
    let total_wire = wire_bytes.load(Ordering::Relaxed);
    assert!(
        conns_used >= 4,
        "expected multiple rotated connections under 12 KiB default cap, got {conns_used}"
    );
    assert!(
        elapsed >= Duration::from_millis(450),
        "450ms dial pacing must be enforced across rotations (elapsed={elapsed:?})"
    );

    let secs = elapsed.as_secs_f64().max(1e-6);
    let one_way_kbps = ((TOTAL_BYTES as f64) * 8.0) / (secs * 1000.0);
    let bidir_kbps = ((TOTAL_BYTES as f64) * 2.0 * 8.0) / (secs * 1000.0);
    let bidir_mbps = bidir_kbps / 1000.0;
    assert!(bidir_kbps.is_finite() && bidir_kbps > 0.0);

    eprintln!(
        "[MicroPool default 450ms/12KiB benchmark] payload={} KiB one-way ({} KiB bidir) \
         rotations={} wire_bytes={} elapsed={:.2}s one_way={:.1} kbps bidir={:.1} kbps ({:.3} Mbps)",
        TOTAL_BYTES / 1024,
        (TOTAL_BYTES * 2) / 1024,
        conns_used,
        total_wire,
        secs,
        one_way_kbps,
        bidir_kbps,
        bidir_mbps
    );
}
