#![forbid(unsafe_code)]
//! Deterministic end-to-end tests proving all 7 combat 2026 TSPU blocking modes
//! plus `Aparecium` active TLS probing in `leshiy-tspu-lab`.

use bytes::{Buf, Bytes};
use ed25519_dalek::SigningKey;
use leshiy_core::mux::{Mux, Role};
use leshiy_core::version::{CAP_FLOWCONTROL, CAP_KEEPALIVE, Hello};
use leshiy_dns::{
    BootstrapClientConfig, BootstrapZone, DEFAULT_FOUNTAIN_BLOCK_SIZE, DnsClientConfig,
    DnsServerConfig, DnsTransportMode, DnsTunnelClient, DnsTunnelServer, FountainEncoder,
    ManifestEntry, ServerManifest, fetch_bootstrap_manifest,
};
use leshiy_quic::client::{connect_quic, open_connect};
use leshiy_quic::endpoint::{
    CertVerification, QUIC_VERSION_V1, QUIC_VERSION_V2, QuicTransportProfile, cert_sha256,
    client_config_with_version, client_endpoint, server_endpoint,
};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint;
use leshiy_reality::egress::DirectEgress;
use leshiy_reality::user::InMemoryUserStore;
use leshiy_tls::client_hello::build_client_hello;
use leshiy_tls::desync::{DesyncMode, write_client_hello_desync};
use leshiy_tls::fingerprint::Profile;
use leshiy_tls::ja::extract_client_hello_fields;
use leshiy_tls::record::{APPLICATION_DATA, HANDSHAKE, Record, read_client_hello_message};
use leshiy_tspu_lab::{
    ActiveProbeCheck, CensorRule, TspuDnsProxy, TspuTcpProxy, TspuUdpProxy,
    inspect_server_flight_bytes, probe_tls_server_flight,
};
use rand::rngs::OsRng;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

fn test_hello() -> Hello {
    Hello::new(1, 1, CAP_KEEPALIVE | CAP_FLOWCONTROL)
}

fn self_signed_cert() -> (
    Vec<rustls_pki_types::CertificateDer<'static>>,
    rustls_pki_types::PrivateKeyDer<'static>,
) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
    (vec![cert_der], key_der)
}

async fn spawn_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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

async fn spawn_client_hello_acceptor() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                if let Ok((ch, _raw)) = read_client_hello_message(&mut sock).await {
                    let sni = extract_client_hello_fields(&ch)
                        .ok()
                        .and_then(|f| f.sni)
                        .unwrap_or_else(|| "none".into());
                    let reply = format!("PASS:{sni}:{}", ch.len());
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    (addr, handle)
}

// ============================================================================
// 1. QUICv1 SNI Block (FOCI 2026 residual ban) vs RFC 9369 QUICv2 (0x6b3343cf)
// ============================================================================

#[tokio::test]
async fn quicv1_is_blocked_but_quicv2_passes_through_tspu_proxy() {
    let sid = [0xA1u8; 8];
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let (certs, key) = self_signed_cert();
    let pin = cert_sha256(certs[0].as_ref());

    let srv_ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();
    let srv_task = tokio::spawn(serve_quic_on_endpoint(
        srv_ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
    ));

    let proxy = TspuUdpProxy::start(
        srv_addr,
        CensorRule::QuicV1SniBlock {
            residual_ban: Duration::from_secs(5),
        },
    )
    .await
    .unwrap();
    let proxy_addr = proxy.local_addr();

    // (A) Real leshiy-quic client forced to QUICv1 (0x0000_0001) must fail through QuicV1SniBlock.
    let v1_ep = client_endpoint(CertVerification::Pinned(pin), proxy_addr).unwrap();
    let v1_cfg = client_config_with_version(
        CertVerification::Pinned(pin),
        QuicTransportProfile::Balanced,
        QUIC_VERSION_V1,
    )
    .unwrap();
    let v1_connecting = v1_ep
        .connect_with(v1_cfg, proxy_addr, "example.test")
        .unwrap();
    let v1_res = tokio::time::timeout(Duration::from_millis(600), v1_connecting).await;
    assert!(
        v1_res.is_err(),
        "QUICv1 client must be blocked by TSPU QuicV1SniBlock"
    );
    assert!(proxy.stats().snapshot().quicv1_dropped >= 1);
    assert!(
        proxy.active_quic_bans() >= 1,
        "QUICv1 attempt must install a 4-tuple residual ban"
    );

    // (B) Real leshiy-quic client using default QUICv2 (0x6b33_43cf) on a fresh 4-tuple succeeds
    // and tunnels HTTP/3 CONNECT traffic end-to-end!
    let conn = tokio::time::timeout(
        Duration::from_secs(4),
        connect_quic(
            proxy_addr,
            "example.test",
            sid,
            CertVerification::Pinned(pin),
        ),
    )
    .await
    .expect("QUICv2 handshake must not time out")
    .expect("QUICv2 must bypass QuicV1SniBlock");
    assert_eq!(
        conn.quic_version(),
        QUIC_VERSION_V2,
        "must negotiate RFC 9369 QUICv2 (0x6b3343cf)"
    );

    let (mut send, mut recv) = open_connect(&conn, &echo_addr.to_string())
        .await
        .expect("HTTP/3 CONNECT over QUICv2");
    let msg = b"quicv2-0x6b3343cf-bypasses-tspu-2026";
    send.send_data(Bytes::from_static(msg)).await.unwrap();
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let got = chunk.copy_to_bytes(chunk.remaining());
    assert_eq!(got.as_ref(), msg);

    let snap = proxy.stats().snapshot();
    assert!(snap.quicv1_dropped >= 1);
    assert!(snap.quicv2_passed >= 1);

    srv_ep.close(0u32.into(), b"done");
    v1_ep.close(0u32.into(), b"done");
    proxy.shutdown().await;
    srv_task.abort();
    echo_task.abort();

    // (C) Verify FOCI 2026 4-tuple residual ban timer refresh on retries (short 240ms ban).
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    let udp_echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, from)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], from).await;
        }
    });
    let ban_proxy = TspuUdpProxy::start(
        udp_echo_addr,
        CensorRule::QuicV1SniBlock {
            residual_ban: Duration::from_millis(240),
        },
    )
    .await
    .unwrap();
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let quic_v1_pkt = [0xc0u8, 0x00, 0x00, 0x00, 0x01, 0xAA, 0xBB];
    let quic_v2_pkt = [0xd0u8, 0x6b, 0x33, 0x43, 0xcf, 0xCC, 0xDD];
    let mut rbuf = [0u8; 64];

    // Trigger initial 240ms ban on this 4-tuple.
    cli.send_to(&quic_v1_pkt, ban_proxy.local_addr())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), cli.recv_from(&mut rbuf))
            .await
            .is_err()
    );
    // Retry at t=140ms refreshes the 240ms timer to t=380ms.
    tokio::time::sleep(Duration::from_millis(60)).await;
    cli.send_to(&quic_v1_pkt, ban_proxy.local_addr())
        .await
        .unwrap();
    // At t=260ms (past original 240ms ban, inside refreshed window), even QUICv2 on the SAME
    // banned 4-tuple must still be dropped!
    tokio::time::sleep(Duration::from_millis(120)).await;
    cli.send_to(&quic_v2_pkt, ban_proxy.local_addr())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), cli.recv_from(&mut rbuf))
            .await
            .is_err(),
        "retry must refresh 4-tuple residual ban timer (FOCI 2026)"
    );
    // Stay silent for > 240ms so ban expires, then QUICv2 on same socket passes!
    tokio::time::sleep(Duration::from_millis(280)).await;
    cli.send_to(&quic_v2_pkt, ban_proxy.local_addr())
        .await
        .unwrap();
    let (rn, _) = tokio::time::timeout(Duration::from_millis(300), cli.recv_from(&mut rbuf))
        .await
        .expect("after quiet expiry, QUICv2 must pass")
        .unwrap();
    assert_eq!(&rbuf[..rn], &quic_v2_pkt);

    ban_proxy.shutdown().await;
    udp_echo_task.abort();
}

// ============================================================================
// 2. Mobile UDP Blackout (100% UDP drop + stats + runtime rule hot-switch)
// ============================================================================

#[tokio::test]
async fn udp_blackout_drops_all_packets_and_counts_stats() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let received_upstream = Arc::new(AtomicUsize::new(0));
    let rx_srv = Arc::clone(&received_upstream);
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            rx_srv.fetch_add(1, Ordering::Relaxed);
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });

    let proxy = TspuUdpProxy::start(echo_addr, CensorRule::UdpBlackout)
        .await
        .unwrap();
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for i in 0..20u8 {
        let pkt = if i % 2 == 0 {
            vec![0xd0, 0x6b, 0x33, 0x43, 0xcf, i]
        } else {
            vec![0xc0, 0x00, 0x00, 0x00, 0x01, i]
        };
        cli.send_to(&pkt, proxy.local_addr()).await.unwrap();
    }

    let mut rbuf = [0u8; 256];
    assert!(
        tokio::time::timeout(Duration::from_millis(180), cli.recv_from(&mut rbuf))
            .await
            .is_err(),
        "UdpBlackout must drop 100% of UDP packets"
    );
    assert_eq!(received_upstream.load(Ordering::Relaxed), 0);

    let snap = proxy.stats().snapshot();
    assert_eq!(snap.total_udp_packets, 20);
    assert_eq!(snap.quicv2_passed, 0);

    // Hot-switch rule to Passthrough at runtime and confirm immediate recovery.
    proxy.set_rule(CensorRule::Passthrough);
    cli.send_to(b"recovered-after-switch", proxy.local_addr())
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_millis(300), cli.recv_from(&mut rbuf))
        .await
        .expect("Passthrough switch must immediately allow UDP")
        .unwrap();
    assert_eq!(&rbuf[..n], b"recovered-after-switch");
    assert_eq!(proxy.stats().snapshot().total_udp_packets, 21);

    proxy.shutdown().await;
    echo_task.abort();
}

// ============================================================================
// 3. TSPU L4-25 TCP 16 KiB Silent Freeze (no RST, no FIN) + hot rule switch
// ============================================================================

#[tokio::test]
async fn tcp_16kb_silent_freeze_freezes_long_stream_but_short_12kb_connections_succeed() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let proxy = TspuTcpProxy::start(
        echo_addr,
        CensorRule::Tcp16KbSilentFreeze {
            byte_limit: 16_384,
            packet_limit: 25,
        },
    )
    .await
    .unwrap();

    // (A) Multiple short 12 KiB connections succeed completely without freezing.
    for round in 0..3u8 {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let _ = s.set_nodelay(true);
        let payload = vec![0x30u8.wrapping_add(round); 12 * 1024];
        s.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut echoed))
            .await
            .expect("12 KiB connection must complete")
            .unwrap();
        assert_eq!(echoed, payload);
    }
    assert_eq!(proxy.stats().snapshot().frozen_16kb_conns, 0);

    // (B) A long 32 KiB stream freezes silently at <= 16 KiB with NO RST and NO FIN.
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let _ = s.set_nodelay(true);
        let payload = vec![0xABu8; 32 * 1024];
        s.write_all(&payload).await.unwrap();

        let mut received = 0usize;
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(250), s.read(&mut buf)).await {
                Ok(Ok(0)) => panic!("TSPU 16KB freeze must NOT send FIN"),
                Ok(Ok(n)) => {
                    received += n;
                    assert!(
                        received <= 16_384,
                        "proxy forwarded {received} bytes (> 16384 byte limit)"
                    );
                }
                Ok(Err(err)) => panic!("TSPU 16KB freeze must NOT send RST (got {err})"),
                Err(_) => break,
            }
        }
        assert!(received <= 16_384);
    }

    let snap = proxy.stats().snapshot();
    assert_eq!(snap.total_tcp_conns, 4);
    assert_eq!(snap.frozen_16kb_conns, 1);

    // (C) Verify live runtime hot-switch from Passthrough -> Tcp16KbSilentFreeze mid-connection!
    proxy.set_rule(CensorRule::Passthrough);
    let mut live = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let _ = live.set_nodelay(true);
    let first_20k = vec![0x11u8; 20 * 1024];
    live.write_all(&first_20k).await.unwrap();
    let mut first_echo = vec![0u8; first_20k.len()];
    tokio::time::timeout(Duration::from_secs(2), live.read_exact(&mut first_echo))
        .await
        .expect("20 KiB under Passthrough must succeed")
        .unwrap();
    assert_eq!(first_echo, first_20k);

    // Switch censor ON mid-stream! Connection already transferred 20 KiB > 16 KiB, so next chunk freezes!
    proxy.set_rule(CensorRule::Tcp16KbSilentFreeze {
        byte_limit: 16_384,
        packet_limit: 25,
    });
    live.write_all(&[0x22u8; 1024]).await.unwrap();
    let mut probe_buf = [0u8; 1024];
    let after_switch =
        tokio::time::timeout(Duration::from_millis(200), live.read(&mut probe_buf)).await;
    assert!(
        after_switch.is_err(),
        "hot-switching to Tcp16KbSilentFreeze mid-connection must freeze immediately"
    );
    assert_eq!(proxy.stats().snapshot().frozen_16kb_conns, 2);

    proxy.shutdown().await;
    echo_task.abort();
}

// ============================================================================
// 4. Siberian Burst-Freeze (>3 parallel ClientHellos in 400ms) + JA4 Flap Escalation
// ============================================================================

#[tokio::test]
async fn siberian_burst_freezes_on_4th_parallel_hello_and_escalates_on_ja4_flap() {
    let (up_addr, up_task) = spawn_client_hello_acceptor().await;
    let proxy = TspuTcpProxy::start(
        up_addr,
        CensorRule::SiberianBurstFreeze {
            max_hellos: 3,
            window: Duration::from_millis(400),
            freeze_duration: Duration::from_millis(250),
            penalty_duration: Duration::from_millis(850),
        },
    )
    .await
    .unwrap();

    async fn try_hello(addr: SocketAddr, profile: &Profile) -> bool {
        let ch = build_client_hello(
            profile,
            "siberian.example.ru",
            &[0x11; 32],
            &[0x22; 1184],
            [0x33; 32],
        );
        let mut s = TcpStream::connect(addr).await.unwrap();
        let _ = s.set_nodelay(true);
        write_client_hello_desync(&mut s, &ch, "siberian.example.ru", DesyncMode::Off)
            .await
            .unwrap();
        let mut buf = [0u8; 128];
        match tokio::time::timeout(Duration::from_millis(140), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => true,
            Ok(Ok(_)) => panic!("expected silent freeze, got FIN"),
            Ok(Err(e)) => panic!("expected silent freeze, got error: {e}"),
            Err(_) => false, // silently frozen
        }
    }

    let yandex = Profile::yandex();
    let firefox = Profile::firefox_pq();

    // Hellos 1, 2, 3 within 400ms pass cleanly.
    for i in 1..=3 {
        assert!(
            try_hello(proxy.local_addr(), &yandex).await,
            "ClientHello #{i} must pass under max_hellos=3"
        );
    }
    assert_eq!(proxy.stats().snapshot().burst_freezes, 0);

    // 4th ClientHello within 400ms trips burst freeze (250ms).
    assert!(
        !try_hello(proxy.local_addr(), &yandex).await,
        "4th parallel ClientHello must trigger silent burst freeze"
    );
    assert_eq!(proxy.stats().snapshot().burst_freezes, 1);
    assert_eq!(proxy.stats().snapshot().penalty_escalations, 0);

    // 5th ClientHello during freeze switches JA4 (Yandex -> Firefox PQ) -> escalates ban to 850ms!
    assert!(
        !try_hello(proxy.local_addr(), &firefox).await,
        "5th ClientHello with different JA4 must remain frozen and escalate ban"
    );
    assert_eq!(proxy.stats().snapshot().penalty_escalations, 1);

    // Sleep 320ms: past the original 250ms freeze_duration, still inside 850ms penalty_duration!
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert!(
        !try_hello(proxy.local_addr(), &firefox).await,
        "connection must STILL be frozen past original freeze_duration due to JA4 flap escalation"
    );

    // Sleep another 650ms: past the escalated 850ms penalty_duration -> fresh window succeeds!
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(
        try_hello(proxy.local_addr(), &yandex).await,
        "connection must succeed once escalated penalty_duration expires"
    );

    proxy.shutdown().await;
    up_task.abort();
}

// ============================================================================
// 5. Stateless SNI RST vs Rootless Userspace Desync (`TlsRecordSplit` / `Combined`)
// ============================================================================

#[tokio::test]
async fn sni_rst_blocks_single_record_but_rootless_tlsrec_split_bypasses() {
    let (up_addr, up_task) = spawn_client_hello_acceptor().await;
    let blocked_sni = "blocked.ru.example";
    let proxy = TspuTcpProxy::start(
        up_addr,
        CensorRule::SniUnfragmentedRst {
            blocked_sni: blocked_sni.into(),
        },
    )
    .await
    .unwrap();

    let ch = build_client_hello(
        &Profile::yandex(),
        blocked_sni,
        &[0x44; 32],
        &[0x55; 1184],
        [0x66; 32],
    );

    // (A) Single-record unfragmented ClientHello (DesyncMode::Off) gets immediate TCP RST!
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let _ = s.set_nodelay(true);
        let _ = write_client_hello_desync(&mut s, &ch, blocked_sni, DesyncMode::Off).await;
        let mut buf = [0u8; 128];
        let res = tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf))
            .await
            .expect("RST must arrive immediately, not hang");
        match res {
            Ok(0) | Err(_) => {} // expected RST (ConnectionReset) or immediate tear-down
            Ok(n) => panic!("unfragmented SNI unexpectedly received {n} bytes from upstream"),
        }
    }
    assert_eq!(proxy.stats().snapshot().sni_rst_injected, 1);
    assert_eq!(proxy.stats().snapshot().blocked_tcp_conns, 1);

    // (B) DesyncMode::TlsRecordSplit, TcpWriteSplit, and Combined all bypass cleanly!
    for mode in [
        DesyncMode::TlsRecordSplit,
        DesyncMode::TcpWriteSplit,
        DesyncMode::Combined,
    ] {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let _ = s.set_nodelay(true);
        write_client_hello_desync(&mut s, &ch, blocked_sni, mode)
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .unwrap_or_else(|_| panic!("{mode:?} timed out"))
            .unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert_eq!(
            text,
            format!("PASS:{blocked_sni}:{}", ch.len()),
            "{mode:?} must bypass SniUnfragmentedRst and reassemble intact upstream"
        );
    }

    assert_eq!(
        proxy.stats().snapshot().sni_rst_injected,
        1,
        "desynced ClientHellos must not trigger any additional SNI RSTs"
    );

    proxy.shutdown().await;
    up_task.abort();
}

// ============================================================================
// 6. Post-Quantum 2-Segment ClientHello Dropper vs Coherent Classic Fallback
// ============================================================================

#[tokio::test]
async fn pq_dropper_blocks_mlkem_but_firefox_classic_passes() {
    let (up_addr, up_task) = spawn_client_hello_acceptor().await;
    let proxy = TspuTcpProxy::start(
        up_addr,
        CensorRule::PqTwoSegmentDrop {
            max_client_hello_bytes: 1400,
        },
    )
    .await
    .unwrap();

    let ff_pq = Profile::firefox_pq();
    let ff_classic = ff_pq.non_pq_fallback();
    assert_eq!(ff_classic.name, "firefox_classic");
    assert!(ff_pq.supports_mlkem());
    assert!(!ff_classic.supports_mlkem());

    let ch_pq = build_client_hello(
        &ff_pq,
        "pq-test.example.ru",
        &[0x12; 32],
        &[0x34; 1184],
        [0x56; 32],
    );
    let ch_classic = build_client_hello(
        &ff_classic,
        "pq-test.example.ru",
        &[0x12; 32],
        &[0x34; 1184],
        [0x56; 32],
    );
    assert!(ch_pq.len() > 1400, "PQ hello must exceed 1400 B");
    assert!(
        ch_classic.len() < 1400,
        "classic hello must fit in 1 segment"
    );

    // (A) ML-KEM PQ ClientHello (> 1400 B) silently hangs without RST/FIN.
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        write_client_hello_desync(&mut s, &ch_pq, "pq-test.example.ru", DesyncMode::Off)
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf))
                .await
                .is_err(),
            "oversized ML-KEM ClientHello must silently hang under PqTwoSegmentDrop"
        );
    }
    assert_eq!(proxy.stats().snapshot().pq_oversize_dropped, 1);

    // (B) Coherent firefox_classic fallback passes cleanly!
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        write_client_hello_desync(&mut s, &ch_classic, "pq-test.example.ru", DesyncMode::Off)
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("firefox_classic must pass")
            .unwrap();
        assert_eq!(
            String::from_utf8(resp).unwrap(),
            format!("PASS:pq-test.example.ru:{}", ch_classic.len())
        );
    }

    // (C) Coherent chrome_classic fallback also passes cleanly!
    let ch_chrome_classic = build_client_hello(
        &Profile::chrome_pq().non_pq_fallback(),
        "pq-test.example.ru",
        &[0x12; 32],
        &[0x34; 1184],
        [0x56; 32],
    );
    {
        let mut s = TcpStream::connect(proxy.local_addr()).await.unwrap();
        write_client_hello_desync(
            &mut s,
            &ch_chrome_classic,
            "pq-test.example.ru",
            DesyncMode::Off,
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("chrome_classic must pass")
            .unwrap();
        assert_eq!(
            String::from_utf8(resp).unwrap(),
            format!("PASS:pq-test.example.ru:{}", ch_chrome_classic.len())
        );
    }

    assert_eq!(proxy.stats().snapshot().pq_oversize_dropped, 1);

    proxy.shutdown().await;
    up_task.abort();
}

// ============================================================================
// 7. Mobile Whitelist (DNS Only): Direct VPN Dropped, DNS Tunnel + Fountain
//    Bootstrap Survive 50% Deterministic UDP Loss + Forced TC=1 -> TCP/53
// ============================================================================

#[tokio::test]
async fn mobile_whitelist_dns_tunnel_and_fountain_bootstrap_survive_50pct_loss() {
    // Prepare authoritative leshiy-dns server with UDP + TCP + Fountain BootstrapZone.
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let manifest = ServerManifest {
        seq: 2026,
        expires_at: 2_500_000_000,
        entries: (0..8)
            .map(|i| ManifestEntry {
                transport: "dns-tcp".into(),
                endpoint: format!("203.0.113.{}:53", i + 10),
                sni: Some(format!("wl-{i}.leshiy.example")),
                public_key: Some(format!("{:064x}", i + 500)),
                priority: i as u16,
            })
            .collect(),
    };
    let signed = manifest.sign(&signing_key).unwrap();
    let encoder = Arc::new(
        FountainEncoder::from_signed_manifest(&signed, DEFAULT_FOUNTAIN_BLOCK_SIZE).unwrap(),
    );

    let psk = b"mobile-whitelist-e2e-secret-2026".to_vec();
    let domain = "wl.leshiy.test";
    let mut srv_cfg = DnsServerConfig::new(
        domain,
        psk.clone(),
        Some("127.0.0.1:0".parse().unwrap()),
        Some("127.0.0.1:0".parse().unwrap()),
    );
    srv_cfg.bootstrap_zone = Some(BootstrapZone {
        domain: "boot.leshiy.test".into(),
        encoder,
    });
    let mut server = DnsTunnelServer::bind(srv_cfg).await.unwrap();
    let backend_udp = server.udp_local_addr().unwrap();
    let backend_tcp = server.tcp_local_addr().unwrap();

    // (A) Direct VPN TCP and UDP flows are 100% blocked by MobileWhitelistDnsOnly.
    let (vpn_tcp_echo, vpn_tcp_task) = spawn_tcp_echo().await;
    let vpn_udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let vpn_udp_addr = vpn_udp_echo.local_addr().unwrap();
    let wl_rule = CensorRule::MobileWhitelistDnsOnly {
        allowed_dns_udp: Some(backend_udp),
        allowed_dns_tcp: Some(backend_tcp),
        udp_loss_pct: 50,
        force_udp_tc1: false,
    };
    let blocked_tcp = TspuTcpProxy::start(vpn_tcp_echo, wl_rule.clone())
        .await
        .unwrap();
    let blocked_udp = TspuUdpProxy::start(vpn_udp_addr, wl_rule).await.unwrap();

    {
        let mut s = TcpStream::connect(blocked_tcp.local_addr()).await.unwrap();
        s.write_all(b"direct-vpn-tcp").await.unwrap();
        let mut b = [0u8; 32];
        assert!(
            tokio::time::timeout(Duration::from_millis(120), s.read(&mut b))
                .await
                .is_err(),
            "direct VPN TCP must be blocked under MobileWhitelistDnsOnly"
        );
        assert_eq!(blocked_tcp.stats().snapshot().blocked_tcp_conns, 1);
    }
    {
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        u.send_to(b"direct-vpn-udp", blocked_udp.local_addr())
            .await
            .unwrap();
        let mut b = [0u8; 32];
        assert!(
            tokio::time::timeout(Duration::from_millis(120), vpn_udp_echo.recv_from(&mut b))
                .await
                .is_err(),
            "direct VPN UDP must be dropped under MobileWhitelistDnsOnly"
        );
    }
    blocked_tcp.shutdown().await;
    blocked_udp.shutdown().await;
    vpn_tcp_task.abort();

    // (B) Start TspuDnsProxy with 50% deterministic UDP packet loss!
    let dns_proxy = TspuDnsProxy::start(Some(backend_udp), Some(backend_tcp), 50, false)
        .await
        .unwrap();
    let proxy_udp = dns_proxy.udp_local_addr().unwrap();
    let proxy_tcp = dns_proxy.tcp_local_addr().unwrap();

    // (B.1) Ed25519-signed Fountain Bootstrap survives 50% deterministic UDP loss.
    let boot_cfg = BootstrapClientConfig {
        bootstrap_domain: "boot.leshiy.test".into(),
        mode: DnsTransportMode::Udp(proxy_udp),
        verifying_key,
        min_seq: 2000,
        now_secs: 2_000_000_000,
        query_timeout: Duration::from_millis(70),
        max_queries: 400,
        auto_tcp_on_truncation: false,
    };
    let fetched = fetch_bootstrap_manifest(&boot_cfg)
        .await
        .expect("Fountain bootstrap must survive 50% DNS UDP loss");
    assert_eq!(fetched, manifest);
    let boot_stats = dns_proxy.stats().snapshot();
    assert!(boot_stats.dns_queries_dropped > 0);
    assert!(boot_stats.dns_queries_forwarded > 0);

    // (B.2) Full DnsTunnelClient + Mux roundtrip over 50% UDP packet loss!
    let payload_50pct: Vec<u8> = (0..2048).map(|i| ((i * 37 + 5) & 0xFF) as u8).collect();
    let payload_len_1 = payload_50pct.len();
    let srv_task = tokio::spawn(async move {
        // Session 1: 50% loss UDP tunnel
        let stream1 = server.accept().await.expect("server accept #1");
        let (r1, w1) = stream1.split();
        let mut mux1 = Mux::start(r1, w1, test_hello(), Role::Server)
            .await
            .expect("server mux #1");
        let inc1 = mux1.accept().await.expect("server stream #1");
        let mut rx1 = Vec::with_capacity(payload_len_1);
        while rx1.len() < payload_len_1 {
            rx1.extend_from_slice(&inc1.recv().await.expect("srv recv #1"));
        }
        inc1.send(Bytes::from(rx1)).await.expect("srv echo #1");
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(inc1);
        drop(mux1);

        // Session 2: TC=1 -> RFC 7766 TCP/53 auto-escalated tunnel
        let stream2 = server.accept().await.expect("server accept #2");
        let (r2, w2) = stream2.split();
        let mut mux2 = Mux::start(r2, w2, test_hello(), Role::Server)
            .await
            .expect("server mux #2");
        let inc2 = mux2.accept().await.expect("server stream #2");
        let chunk2 = inc2.recv().await.expect("srv recv #2");
        inc2.send(chunk2).await.expect("srv echo #2");
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    {
        let mut cfg = DnsClientConfig::new(domain, psk.clone(), DnsTransportMode::Udp(proxy_udp));
        cfg.auto_tcp_on_truncation = false;
        cfg.query_timeout = Duration::from_millis(100);
        cfg.rto_min = Duration::from_millis(60);
        cfg.unhealthy_threshold = 20;

        let stream = DnsTunnelClient::connect(cfg)
            .await
            .expect("DNS tunnel must connect despite 50% UDP loss");
        let (r, w) = stream.split();
        let mut mux = Mux::start(r, w, test_hello(), Role::Client).await.unwrap();
        let st = mux.open("echo50.internal:443").await.unwrap();
        st.send(Bytes::from(payload_50pct.clone())).await.unwrap();

        let mut got = Vec::with_capacity(payload_50pct.len());
        while got.len() < payload_50pct.len() {
            let chunk = tokio::time::timeout(Duration::from_secs(6), st.recv())
                .await
                .expect("50% loss recv timeout")
                .unwrap();
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, payload_50pct);
        drop(st);
        drop(mux);
    }

    // (C) Switch TspuDnsProxy to forced TC=1 -> verifies RFC 7766 TCP/53 auto-escalation!
    dns_proxy.set_loss_pct(0);
    dns_proxy.set_force_tc1(true);
    {
        let mut cfg = DnsClientConfig::new(domain, psk, DnsTransportMode::Udp(proxy_udp));
        cfg.tcp_fallback_addr = Some(proxy_tcp);
        cfg.auto_tcp_on_truncation = true;
        cfg.query_timeout = Duration::from_millis(250);

        let stream = DnsTunnelClient::connect(cfg)
            .await
            .expect("TC=1 must auto-escalate to TCP/53");
        let tstats = stream.stats().unwrap();
        let (r, w) = stream.split();
        let mut mux = Mux::start(r, w, test_hello(), Role::Client).await.unwrap();
        let st = mux.open("tc1.internal:443").await.unwrap();
        st.send(Bytes::from_static(b"escalated-to-rfc7766-tcp53"))
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), st.recv())
            .await
            .expect("TCP/53 recv timeout")
            .unwrap();
        assert_eq!(got.as_ref(), b"escalated-to-rfc7766-tcp53");

        let tsnap = tstats.snapshot();
        assert!(
            tsnap.tcp_fallbacks >= 1,
            "expected >= 1 TC=1 -> TCP/53 fallback, got {tsnap:?}"
        );
        assert!(tsnap.resolvers[0].using_tcp);
        drop(st);
        drop(mux);
    }

    srv_task.await.unwrap();
    let final_stats = dns_proxy.stats().snapshot();
    assert!(final_stats.dns_queries_forwarded > 30);
    assert!(final_stats.dns_queries_dropped > 10);
    dns_proxy.shutdown().await;
}

// ============================================================================
// 8. Aparecium Active TLS Prober (Live Flight vs 0-Byte & Replay Oracles)
// ============================================================================

#[tokio::test]
async fn aparecium_active_probe_validates_live_tls_and_flags_oracles() {
    // Build a realistic TLS 1.3 ServerHello + encrypted flight (~1500 B).
    let mut sh_body = vec![0x03, 0x03];
    sh_body.extend_from_slice(&[0x99u8; 32]);
    sh_body.push(32);
    sh_body.extend_from_slice(&[0x88u8; 32]);
    sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
    sh_body.push(0x00);
    sh_body.extend_from_slice(&0u16.to_be_bytes());
    let mut sh_msg = vec![0x02];
    let l = sh_body.len() as u32;
    sh_msg.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
    sh_msg.extend_from_slice(&sh_body);

    let mut live_flight = Record {
        content_type: HANDSHAKE,
        payload: sh_msg,
    }
    .encode();
    live_flight.extend_from_slice(
        &Record {
            content_type: APPLICATION_DATA,
            payload: vec![0xEE; 1500],
        }
        .encode(),
    );

    let metrics = inspect_server_flight_bytes(&live_flight);
    assert!(metrics.server_hello_len >= 70);
    assert_eq!(metrics.encrypted_flight_len, 1500);
    assert!(metrics.has_realistic_cert_size);

    // Server 1: Realistic indistinguishable server.
    let good_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_addr = good_l.local_addr().unwrap();
    let f1 = live_flight.clone();
    let t1 = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = good_l.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&f1).await;
            let _ = s.flush().await;
        }
    });

    let ch = build_client_hello(
        &Profile::chrome_classic(),
        "real-site.example",
        &[0x01; 32],
        &[0x02; 1184],
        [0x03; 32],
    );
    let good_report = probe_tls_server_flight(good_addr, "real-site.example", &ch).await;
    assert!(
        good_report.passed,
        "live TLS flight must pass: {good_report:?}"
    );
    assert!(good_report.valid_server_hello);
    assert!(!good_report.zero_byte_disconnect);
    assert!(good_report.replay_consistent);
    t1.await.unwrap();

    // Server 2: Instant 0-byte disconnect server (naive VPN auth rejection oracle).
    let zero_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let zero_addr = zero_l.local_addr().unwrap();
    let t2 = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = zero_l.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            // Immediately close with 0 bytes!
        }
    });
    let zero_report = ActiveProbeCheck::with_random_client_hello("zero.example")
        .run(zero_addr)
        .await;
    assert!(!zero_report.passed);
    assert!(!zero_report.valid_server_hello);
    assert!(zero_report.zero_byte_disconnect);
    t2.await.unwrap();
}
