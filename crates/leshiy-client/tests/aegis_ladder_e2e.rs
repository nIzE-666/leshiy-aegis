//! End-to-end integration tests for the Leshiy-AEGIS 4-tier adaptive fallback ladder:
//! - L1 QUICv2 (`Tunnel::rtt_micros()` forwarding + `udp_dead` caching on failure)
//! - L2 REALITY adaptive escalation:
//!   * SNI-RST DPI -> automatic `DesyncMode::Combined` + `sni_rst` caching
//!   * PQ 2-segment drop DPI -> automatic coherent `non_pq_fallback()` + `pq_dropped` caching
//!   * 120s Anti-Flap Shield (`FreezeCooldownGuard`) blocking fingerprint mutation during cooldown
//! - L3 `<14 KiB` Micro-Session Pool (`TransportPref::MicroPool`) transferring >28 KiB across
//!   multiple rotated REALITY TCP connections with zero stream drops
//! - L4 Multipath DNS (`TransportPref::Dns`)

use bytes::Bytes;
use leshiy_client::{
    AegisTier, HandshakePacer, NetworkProfileCache, RealTransport, Transport, TransportPref,
};
use leshiy_core::handshake::PROTOCOL_MAJOR;
use leshiy_core::mux::{Mux, Role};
use leshiy_core::version::{CAP_DATAGRAM, CAP_FLOWCONTROL, CAP_KEEPALIVE, Hello};
use leshiy_dns::{DnsServerConfig, DnsTunnelServer};
use leshiy_quic::endpoint::{cert_sha256, server_endpoint};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint;
use leshiy_reality::config::{
    AegisUriOptions, DnsEndpoint, QuicEndpoint, ServerAuthConfig, format_reality_uri_aegis,
};
use leshiy_reality::egress::DirectEgress;
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::server::run_reality_server;
use leshiy_reality::user::InMemoryUserStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

async fn spawn_rustls_dest(sni: &str) -> String {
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

async fn spawn_reality_server(snis: &[&str]) -> (String, [u8; 32], [u8; 8]) {
    let dest = spawn_rustls_dest(snis[0]).await;
    let server_static = [0x61u8; 32];
    let server_public = PublicKey::from(&StaticSecret::from(server_static)).to_bytes();
    let short_id = [9, 8, 7, 6, 5, 4, 3, 2];

    let scfg = Arc::new(ServerAuthConfig {
        static_secret: Zeroizing::new(server_static),
        server_names: snis.iter().map(|s| (*s).to_string()).collect(),
        short_ids: HashSet::from([short_id]),
        max_time_diff: Duration::from_secs(120),
        dest,
        dest_by_sni: Default::default(),
        mtproxy: None,
    });
    let cert = Arc::new(ServerCert::generate());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    tokio::spawn(async move {
        let store = Arc::new(InMemoryUserStore::from_short_ids(
            scfg.short_ids.iter().copied(),
        ));
        let _ = run_reality_server(
            listener,
            scfg,
            store,
            Arc::new(DirectEgress::allowing_private()),
            cert,
        )
        .await;
    });
    (addr, server_public, short_id)
}

/// Inspect the first TLS record arriving on a TCP proxy and either drop/reset or forward
/// transparently to `upstream`.
#[derive(Clone, Copy)]
enum DpiRule {
    /// Reset the socket if the first TLS record contains the complete `blocked_sni` string
    /// (defeated by `DesyncMode::Combined` which splits the SNI across TLS records).
    SniRst(&'static [u8]),
    /// Reset the socket if the assembled initial ClientHello exceeds 900 bytes
    /// (defeated by coherent `non_pq_fallback()` classic profiles ~510 B).
    DropPqClientHello,
}

async fn spawn_dpi_proxy(upstream: String, rule: DpiRule) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut cli, _)) = listener.accept().await {
            let upstream = upstream.clone();
            tokio::spawn(async move {
                // Read the first TLS record header [type(1), ver(2), len(2)].
                let mut hdr = [0u8; 5];
                if cli.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut rec_body = vec![0u8; rec_len];
                if cli.read_exact(&mut rec_body).await.is_err() {
                    return;
                }

                let mut first_wire = Vec::with_capacity(5 + rec_len);
                first_wire.extend_from_slice(&hdr);
                first_wire.extend_from_slice(&rec_body);

                let should_drop = match rule {
                    DpiRule::SniRst(sni) => rec_body.windows(sni.len()).any(|w| w == sni),
                    DpiRule::DropPqClientHello => {
                        // Look at handshake ClientHello u24 length in bytes 1..4 of first record.
                        if rec_body.len() >= 4 && rec_body[0] == 0x01 {
                            let hs_len = ((rec_body[1] as usize) << 16)
                                | ((rec_body[2] as usize) << 8)
                                | (rec_body[3] as usize);
                            hs_len > 900
                        } else {
                            false
                        }
                    }
                };

                if should_drop {
                    // Close immediately without replying (simulating DPI RST/drop).
                    drop(cli);
                    return;
                }

                let Ok(mut srv) = TcpStream::connect(&upstream).await else {
                    return;
                };
                if srv.write_all(&first_wire).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut cli, &mut srv).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn auto_ladder_defeats_sni_rst_with_combined_desync_and_caches_it() {
    let echo = spawn_echo().await;
    let (real_srv, pk, sid) = spawn_reality_server(&["www.example.com"]).await;
    let dpi_addr = spawn_dpi_proxy(real_srv, DpiRule::SniRst(b"www.example.com")).await;

    let uri = format_reality_uri_aegis(
        &pk,
        &dpi_addr,
        "www.example.com",
        &sid,
        &AegisUriOptions {
            fingerprint: Some("firefox_pq"),
            desync: Some("off"),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    let tunnel = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .expect("Auto ladder must recover from SNI RST via DesyncMode::Combined");
    assert_eq!(
        tunnel.remote_addr(),
        Some(dpi_addr.parse().unwrap()),
        "L2 FreezeDetectingTunnel/RealityTunnel must report connected peer SocketAddr"
    );
    assert!(
        cache.is_sni_rst(&dpi_addr),
        "cache must remember sni_rst for 2 hours after successful Combined escalation"
    );

    let stream = tunnel.open(&echo).await.unwrap();
    stream
        .send(Bytes::from_static(b"sni-rst-bypassed"))
        .await
        .unwrap();
    let got = stream.recv().await.unwrap();
    assert_eq!(got.as_ref(), b"sni-rst-bypassed");
}

#[tokio::test]
async fn auto_ladder_defeats_pq_drop_with_coherent_classic_profile_and_respects_anti_flap_shield() {
    let echo = spawn_echo().await;
    let (real_srv, pk, sid) = spawn_reality_server(&["www.example.com"]).await;
    let dpi_addr = spawn_dpi_proxy(real_srv, DpiRule::DropPqClientHello).await;

    let uri = format_reality_uri_aegis(
        &pk,
        &dpi_addr,
        "www.example.com",
        &sid,
        &AegisUriOptions {
            fingerprint: Some("firefox_pq"),
            desync: Some("off"),
            ..Default::default()
        },
    );

    // 1. With 120s Anti-Flap Shield active, Auto MUST NOT flip TLS fingerprint to classic.
    let shielded_cache = Arc::new(NetworkProfileCache::new());
    shielded_cache.lock_profile(&dpi_addr, "firefox_pq");
    shielded_cache.mark_behavioral_freeze(&dpi_addr);
    let shielded_transport = RealTransport::with_cache(
        Arc::clone(&shielded_cache),
        Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
    );
    assert!(
        shielded_transport
            .dial(&uri, TransportPref::Auto)
            .await
            .is_err(),
        "while 120s behavioral freeze cooldown is active, TLS fingerprint must NOT be flipped"
    );
    assert!(!shielded_cache.is_pq_dropped(&dpi_addr));

    // 2. Without freeze cooldown, Auto falls back coherently to firefox_classic and succeeds!
    let cache = Arc::new(NetworkProfileCache::new());
    let transport = RealTransport::with_cache(
        Arc::clone(&cache),
        Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
    );
    let tunnel = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .expect("Auto ladder must defeat PQ drop via coherent firefox_classic fallback");
    assert!(cache.is_pq_dropped(&dpi_addr));

    let parsed = leshiy_reality::config::RealityUri::parse(&uri).unwrap();
    assert_eq!(
        cache.effective_profile(&dpi_addr, &parsed).name,
        "firefox_classic"
    );

    let stream = tunnel.open(&echo).await.unwrap();
    stream
        .send(Bytes::from_static(b"pq-fallback-ok"))
        .await
        .unwrap();
    let got = stream.recv().await.unwrap();
    assert_eq!(got.as_ref(), b"pq-fallback-ok");
}

#[tokio::test]
async fn micropool_pref_transfers_over_28kb_across_rotated_carriers() {
    let echo = spawn_echo().await;
    let snis = ["a.example.com", "b.example.com"];
    let (real_srv, pk, sid) = spawn_reality_server(&snis).await;
    let sni_pool: Vec<String> = snis.iter().map(|s| (*s).to_string()).collect();

    let uri = format_reality_uri_aegis(
        &pk,
        &real_srv,
        "a.example.com",
        &sid,
        &AegisUriOptions {
            sni_pool: &sni_pool,
            fingerprint: Some("chrome_classic"),
            ..Default::default()
        },
    );

    let transport = RealTransport::with_cache(
        Arc::new(NetworkProfileCache::new()),
        Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
    );
    let tunnel = transport
        .dial(&uri, TransportPref::MicroPool)
        .await
        .expect("TransportPref::MicroPool must establish a micro-session tunnel");
    assert_eq!(
        tunnel.remote_addr(),
        Some(real_srv.parse().unwrap()),
        "MicroPoolTunnel::remote_addr() must expose current server SocketAddr"
    );

    let stream = tunnel.open(&echo).await.unwrap();
    // Send 28 KiB (> 2x the 12 KiB per-carrier cap) to exercise live carrier rotation.
    let payload: Vec<u8> = (0..28 * 1024)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    for chunk in payload.chunks(2048) {
        stream.send(Bytes::copy_from_slice(chunk)).await.unwrap();
    }
    let mut got = Vec::with_capacity(payload.len());
    while got.len() < payload.len() {
        let chunk = tokio::time::timeout(Duration::from_secs(10), stream.recv())
            .await
            .expect("micropool recv must not stall")
            .unwrap();
        assert!(!chunk.is_empty());
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, payload);
}

#[tokio::test]
async fn quic_pref_forwards_rtt_and_dead_udp_caches_udp_dead_in_auto() {
    let echo = spawn_echo().await;
    let sid = [1, 2, 3, 4, 5, 6, 7, 8];
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["quic.example.test".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let pin = cert_sha256(cert_der.as_ref());
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), vec![cert_der], key_der).unwrap();
    let quic_addr = ep.local_addr().unwrap();
    let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
    let quic_task = tokio::spawn(async move {
        let _ = serve_quic_on_endpoint(
            ep,
            store,
            Masquerade::default(),
            Arc::new(DirectEgress::allowing_private()),
        )
        .await;
    });

    let qep = QuicEndpoint {
        addr: quic_addr.to_string(),
        sni: "quic.example.test".into(),
        cert_sha256: Some(pin),
    };
    let uri = format_reality_uri_aegis(
        &[0x44u8; 32],
        "127.0.0.1:1",
        "quic.example.test",
        &sid,
        &AegisUriOptions {
            quic: Some(&qep),
            ..Default::default()
        },
    );

    let transport = RealTransport::with_cache(
        Arc::new(NetworkProfileCache::new()),
        Arc::new(HandshakePacer::new()),
    );
    let tunnel = transport
        .dial(&uri, TransportPref::Quic)
        .await
        .expect("TransportPref::Quic must connect to QUICv2 server");
    assert_eq!(
        tunnel.remote_addr(),
        Some(quic_addr),
        "QuicTunnel::remote_addr() must expose connected QUIC SocketAddr"
    );
    assert!(
        tunnel.rtt_micros().is_some(),
        "QuicTunnel::rtt_micros() must expose QuicConn smoothed RTT"
    );

    let stream = tunnel.open(&echo).await.unwrap();
    stream
        .send(Bytes::from_static(b"quicv2-rtt-ok"))
        .await
        .unwrap();
    let got = stream.recv().await.unwrap();
    assert_eq!(got.as_ref(), b"quicv2-rtt-ok");
    drop(stream);
    drop(tunnel);
    quic_task.abort();

    // Now test Auto marking udp_dead when QUIC fails and falling back to L4 DNS.
    let psk = [0x88u8; 32];
    let domain = "udpdead.leshiy.test";
    let mut dns_server = DnsTunnelServer::bind(DnsServerConfig::new(
        domain,
        psk.to_vec(),
        Some("127.0.0.1:0".parse().unwrap()),
        None,
    ))
    .await
    .unwrap();
    let dns_addr = dns_server.udp_local_addr().unwrap();
    let dns_task = tokio::spawn(async move {
        while let Ok(stream) = dns_server.accept().await {
            tokio::spawn(async move {
                let (r, w) = stream.split();
                if let Ok(mut mux) = Mux::start(
                    r,
                    w,
                    Hello::new(
                        PROTOCOL_MAJOR,
                        1,
                        CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL,
                    ),
                    Role::Server,
                )
                .await
                {
                    let _ = mux.accept().await;
                }
            });
        }
    });

    // Dead QUIC port + dead TCP port + live DNS server.
    let closed_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_quic_addr = closed_udp.local_addr().unwrap();
    drop(closed_udp);
    let closed_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_tcp_addr = closed_tcp.local_addr().unwrap().to_string();
    drop(closed_tcp);

    let dead_q = QuicEndpoint {
        addr: dead_quic_addr.to_string(),
        sni: "quic.example.test".into(),
        cert_sha256: Some(pin),
    };
    let dns_ep = DnsEndpoint {
        domain: domain.into(),
        resolvers: vec![dns_addr.to_string()],
        psk,
    };
    let fallback_uri = format_reality_uri_aegis(
        &[0x44u8; 32],
        &dead_tcp_addr,
        "quic.example.test",
        &sid,
        &AegisUriOptions {
            quic: Some(&dead_q),
            dns: Some(&dns_ep),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let transport2 = RealTransport::with_cache(
        Arc::clone(&cache),
        Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
    );
    let _dns_tunnel = transport2
        .dial(&fallback_uri, TransportPref::Auto)
        .await
        .expect("Auto must reach L4 DNS via staggered race");
    // Fast staggered fallback cancels L1 before its 3s UDP timeout: must record short soft
    // uncertainty (45s), NOT a 10-minute udp_dead ban!
    assert!(
        cache.is_udp_uncertain(&dead_tcp_addr),
        "early fallback win must mark soft udp_uncertain"
    );
    assert!(
        !cache.is_udp_dead(&dead_tcp_addr),
        "early fallback win (CancelledByWinner) must NOT mark 10-minute udp_dead"
    );
    let parsed_fb = leshiy_reality::config::RealityUri::parse(&fallback_uri).unwrap();
    assert_eq!(
        cache.recommended_plan(&dead_tcp_addr, &parsed_fb)[0],
        AegisTier::L1QuicV2,
        "soft udp_uncertain must keep L1QuicV2 eligible for safe re-probing"
    );

    // When L1 actually reaches its confirmed 3s UDP timeout (stagger > QUIC_AUTO_TIMEOUT),
    // cache MUST record confirmed 10-minute udp_dead and skip L1 on subsequent plans.
    let confirmed_cache = Arc::new(NetworkProfileCache::new());
    let confirmed_transport = RealTransport::with_cache(
        Arc::clone(&confirmed_cache),
        Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
    )
    .with_dial_budget(leshiy_client::DialBudget {
        total: Duration::from_secs(8),
        stagger_delay: Duration::from_millis(3500),
        max_concurrent: 2,
    });
    let _dns_tunnel2 = confirmed_transport
        .dial(&fallback_uri, TransportPref::Auto)
        .await
        .expect("confirmed L1 timeout must fall back to L4 DNS");
    assert!(
        confirmed_cache.is_udp_dead(&dead_tcp_addr),
        "confirmed L1 UDP timeout must mark 10-minute udp_dead"
    );
    assert_eq!(
        confirmed_cache.recommended_plan(&dead_tcp_addr, &parsed_fb),
        vec![
            AegisTier::L2Reality,
            AegisTier::L3MicroPool,
            AegisTier::L4DnsEmergency
        ],
        "subsequent plan must skip L1QuicV2 while confirmed udp_dead TTL is active"
    );

    dns_task.abort();
}

#[tokio::test]
async fn dns_pref_dials_tier4_directly_and_rejects_missing_dns_endpoint() {
    let psk = [0x31u8; 32];
    let domain = "direct.leshiy.test";
    let mut dns_server = DnsTunnelServer::bind(DnsServerConfig::new(
        domain,
        psk.to_vec(),
        Some("127.0.0.1:0".parse().unwrap()),
        None,
    ))
    .await
    .unwrap();
    let dns_addr = dns_server.udp_local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let stream = dns_server.accept().await.unwrap();
        let (r, w) = stream.split();
        let mut mux = Mux::start(
            r,
            w,
            Hello::new(
                PROTOCOL_MAJOR,
                1,
                CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL,
            ),
            Role::Server,
        )
        .await
        .unwrap();
        let incoming = mux.accept().await.unwrap();
        let d = incoming.recv().await.unwrap();
        incoming.send(d).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let dns_ep = DnsEndpoint {
        domain: domain.into(),
        resolvers: vec![dns_addr.to_string()],
        psk,
    };
    let uri = format_reality_uri_aegis(
        &[0x12u8; 32],
        "127.0.0.1:1",
        "www.example.com",
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &AegisUriOptions {
            dns: Some(&dns_ep),
            ..Default::default()
        },
    );

    let tunnel = RealTransport::default()
        .dial(&uri, TransportPref::Dns)
        .await
        .expect("TransportPref::Dns must dial DnsTunnel directly");
    let s = tunnel.open("echo.test:443").await.unwrap();
    s.send(Bytes::from_static(b"direct-dns")).await.unwrap();
    assert_eq!(s.recv().await.unwrap().as_ref(), b"direct-dns");

    // URI without dns= must fail cleanly on TransportPref::Dns.
    let no_dns_uri = format_reality_uri_aegis(
        &[0x12u8; 32],
        "127.0.0.1:1",
        "www.example.com",
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &AegisUriOptions::default(),
    );
    assert!(
        RealTransport::default()
            .dial(&no_dns_uri, TransportPref::Dns)
            .await
            .is_err()
    );

    srv.abort();
}
