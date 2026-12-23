#![forbid(unsafe_code)]
//! Full-stack Leshiy-AEGIS 4-tier adaptive ladder E2E verification against
//! adversarial TSPU 2026 censor proxies (`TspuTcpProxy`, `TspuUdpProxy`, `TspuDnsProxy`).
//!
//! Exercises the real production [`leshiy_client::RealTransport`] end-to-end against real
//! servers (`leshiy-quic`, `leshiy-reality` with `SessionRegistry` / `BlackholeEgress`,
//! and `leshiy-dns`) through hostile in-process DPI proxies:
//! 1. `full_ladder_beats_udp_blackout_via_auto_l2`
//! 2. `full_ladder_beats_quicv1_block_using_quicv2_l1`
//! 3. `full_ladder_organically_detects_16kb_freeze_and_promotes_to_l3` (EMPTY initial cache!)
//! 4. `cached_16kb_freeze_promotes_immediately_to_l3` (pre-cached fast path)
//! 5. `full_ladder_beats_sni_rst_and_pq_drop_automatically`
//! 6. `full_ladder_beats_mobile_whitelist_via_l4_dns_and_tcp53`
//! 7. `full_ladder_respects_siberian_burst_limit_and_entry_blackhole`
//! 8. `negative_control_idle_ssh_websocket_does_not_false_trigger_freeze`
//! 9. `negative_control_slow_legitimate_server_does_not_false_trigger_freeze`
//! 10. `negative_control_network_isolation_prevents_udp_dead_poisoning`

use bytes::Bytes;
use leshiy_client::{
    AegisTier, ClientError, DialBudget, HandshakePacer, NetworkProfileCache, RealTransport,
    ReconnectParams, ReconnectingTunnel, Transport, TransportPref, Tunnel,
};
use leshiy_core::handshake::PROTOCOL_MAJOR;
use leshiy_core::mux::{Mux, Role};
use leshiy_core::version::{
    CAP_DATAGRAM, CAP_FLOWCONTROL, CAP_ICMP, CAP_KEEPALIVE, CAP_QOS_VIP, Hello,
};
use leshiy_dns::{DnsServerConfig, DnsTunnelServer};
use leshiy_quic::endpoint::{cert_sha256, server_endpoint};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint;
use leshiy_reality::config::{
    AegisUriOptions, DnsEndpoint, QuicEndpoint, RealityUri, ServerAuthConfig,
    format_reality_uri_aegis,
};
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::micro_pool::SessionRegistry;
use leshiy_reality::server::{run_reality_server, run_reality_server_with_sessions};
use leshiy_reality::user::InMemoryUserStore;
use leshiy_reality::{BlackholeEgress, DirectEgress, Egress};
use leshiy_tls::desync::DesyncMode;
use leshiy_tspu_lab::{CensorRule, TspuDnsProxy, TspuTcpProxy, TspuUdpProxy};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

// ============================================================================
// Shared Real-Server & Adversarial Lab Helpers
// ============================================================================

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

async fn spawn_counting_echo() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::Relaxed);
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
    (addr, hits, handle)
}

async fn allocate_closed_tcp_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

async fn spawn_rustls_dest(snis: &[&str]) -> (String, JoinHandle<()>) {
    let names: Vec<String> = snis.iter().map(|s| (*s).to_string()).collect();
    let rcgen::CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed(names).unwrap();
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

async fn spawn_reality_server(
    snis: &[&str],
    egress: Arc<dyn Egress>,
    sessions: Option<Arc<SessionRegistry>>,
) -> SpawnedReality {
    let (dest, dest_task) = spawn_rustls_dest(snis).await;
    let server_static = [0x63u8; 32];
    let public_key = PublicKey::from(&StaticSecret::from(server_static)).to_bytes();
    let short_id = [0xA1, 0xB2, 0xC3, 0xD4, 0x05, 0x06, 0x07, 0x08];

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
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let store = Arc::new(InMemoryUserStore::from_short_ids(
            scfg.short_ids.iter().copied(),
        ));
        if let Some(reg) = sessions {
            let _ =
                run_reality_server_with_sessions(listener, scfg, store, egress, cert, reg).await;
        } else {
            let _ = run_reality_server(listener, scfg, store, egress, cert).await;
        }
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

async fn spawn_echo_dns_server(
    domain: &str,
    psk: [u8; 32],
) -> (SocketAddr, SocketAddr, JoinHandle<()>) {
    let srv_cfg = DnsServerConfig::new(
        domain,
        psk.to_vec(),
        Some("127.0.0.1:0".parse().unwrap()),
        Some("127.0.0.1:0".parse().unwrap()),
    );
    let mut server = DnsTunnelServer::bind(srv_cfg)
        .await
        .expect("bind DnsTunnelServer");
    let udp_addr = server.udp_local_addr().expect("dns server udp addr");
    let tcp_addr = server.tcp_local_addr().expect("dns server tcp addr");

    let task = tokio::spawn(async move {
        while let Ok(stream) = server.accept().await {
            tokio::spawn(async move {
                let (r, w) = stream.split();
                let hello = Hello::new(
                    PROTOCOL_MAJOR,
                    1,
                    CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL | CAP_ICMP | CAP_QOS_VIP,
                );
                let Ok(mut mux) = Mux::start(r, w, hello, Role::Server).await else {
                    return;
                };
                while let Ok(incoming) = mux.accept().await {
                    tokio::spawn(async move {
                        while let Ok(chunk) = incoming.recv().await {
                            if chunk.is_empty() {
                                break;
                            }
                            if incoming.send(chunk).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
        }
    });

    (udp_addr, tcp_addr, task)
}

/// Bind a `TspuDnsProxy` on a matched `(UDP + TCP)` loopback port so
/// `ResolverEndpoint::auto(proxy_addr)` escalates UDP -> RFC 7766 TCP/53 seamlessly on the
/// exact same `SocketAddr`.
async fn start_matched_dns_proxy(
    backend_udp: SocketAddr,
    backend_tcp: SocketAddr,
    loss_pct: u8,
    force_tc1: bool,
) -> (SocketAddr, TspuDnsProxy) {
    for _ in 0..32 {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        if let Ok(proxy) = TspuDnsProxy::start_on(
            Some(addr),
            Some(backend_udp),
            Some(addr),
            Some(backend_tcp),
            loss_pct,
            force_tc1,
        )
        .await
        {
            return (addr, proxy);
        }
    }
    panic!("failed to bind matched UDP+TCP loopback port for TspuDnsProxy");
}

/// Open a single proxied stream on `tunnel` to `target`, write `payload` continuously,
/// read the echoed bytes concurrently, and verify 100% byte-for-byte equality.
async fn assert_stream_echo(tunnel: &dyn Tunnel, target: &str, payload: &[u8], timeout: Duration) {
    let stream = tunnel.open(target).await.expect("open proxied echo stream");
    let expected = payload.to_vec();
    let total = expected.len();

    let send_fut = async {
        for chunk in expected.chunks(2048) {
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
        .expect("echo roundtrip timed out");

    assert_eq!(got.len(), expected.len(), "echo byte length mismatch");
    assert_eq!(got, expected, "echo payload must match 100% byte-for-byte");
    let _ = stream.close().await;
}

// ============================================================================
// 1. Mobile UDP Blackout -> Auto L1 -> L2 REALITY Fallback + udp_dead Cache
// ============================================================================

#[tokio::test]
async fn full_ladder_beats_udp_blackout_via_auto_l2() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let reality = spawn_reality_server(
        &["www.example.com"],
        Arc::new(DirectEgress::allowing_private()),
        None,
    )
    .await;
    let quic = spawn_quic_server("quic.example.test", reality.short_id).await;
    let udp_proxy = TspuUdpProxy::start(quic.addr, CensorRule::UdpBlackout)
        .await
        .expect("start UdpBlackout proxy");

    let reality_addr_str = reality.addr.to_string();
    let qep = QuicEndpoint {
        addr: udp_proxy.local_addr().to_string(),
        sni: "quic.example.test".into(),
        cert_sha256: Some(quic.cert_pin),
    };
    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &reality_addr_str,
        "www.example.com",
        &reality.short_id,
        &AegisUriOptions {
            quic: Some(&qep),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    let tunnel = tokio::time::timeout(
        Duration::from_secs(12),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("Auto dial under UdpBlackout timed out")
    .expect("Auto ladder must fall back from blackholed L1 QUIC to L2 REALITY");

    let udp_stats = udp_proxy.stats().snapshot();
    assert!(
        udp_stats.total_udp_packets > 0,
        "L1 QUICv2 must have sent UDP packets into UdpBlackout proxy"
    );
    assert_eq!(
        udp_stats.quicv2_passed, 0,
        "UdpBlackout must drop 100% of QUIC packets"
    );
    // Phase 09: single staggered L2 win cancels L1 in-flight (CancelledByWinner) ->
    // records only short 45s udp_uncertain (NOT 10-min udp_dead) so L1 stays eligible.
    assert!(
        cache.is_udp_uncertain(&reality_addr_str),
        "staggered L2 win while L1 is in-flight must mark short udp_uncertain"
    );
    assert!(
        !cache.is_udp_dead(&reality_addr_str),
        "staggered L2 win must NOT lock out UDP for 10 minutes before confirmed L1 timeout"
    );
    let parsed = RealityUri::parse(&uri).unwrap();
    assert_eq!(
        cache.recommended_plan(&reality_addr_str, &parsed),
        vec![
            AegisTier::L1QuicV2,
            AegisTier::L2Reality,
            AegisTier::L3MicroPool,
        ],
        "udp_uncertain must keep L1QuicV2 eligible for the next connection"
    );

    let payload = b"aegis-udp-blackout-auto-l2-reality-echo-ok";
    assert_stream_echo(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        payload,
        Duration::from_secs(5),
    )
    .await;
    drop(tunnel);

    // Confirmed L1 timeout (stagger_delay > QUIC_AUTO_TIMEOUT = 3s) MUST mark 10-min udp_dead
    // and skip L1QuicV2 on subsequent recommended_plan calls.
    let confirmed_transport = transport.with_dial_budget(DialBudget {
        total: Duration::from_secs(8),
        stagger_delay: Duration::from_secs(4),
        max_concurrent: 2,
    });
    let confirmed_tunnel = tokio::time::timeout(
        Duration::from_secs(12),
        confirmed_transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("confirmed timeout Auto dial timed out")
    .expect("Auto ladder must fall back to L2 REALITY after confirmed L1 timeout");
    assert!(
        cache.is_udp_dead(&reality_addr_str),
        "cache must mark route udp_dead after confirmed L1 QUIC blackout timeout"
    );
    assert_eq!(
        cache.recommended_plan(&reality_addr_str, &parsed),
        vec![AegisTier::L2Reality, AegisTier::L3MicroPool],
        "subsequent plan must skip L1QuicV2 while confirmed udp_dead TTL is active"
    );

    drop(confirmed_tunnel);
    udp_proxy.shutdown().await;
    quic.shutdown();
    reality.abort();
    echo_task.abort();
}

// ============================================================================
// 2. QUICv1 SNI Block (FOCI 2026) -> Auto Connects Straight on L1 QUICv2
// ============================================================================

#[tokio::test]
async fn full_ladder_beats_quicv1_block_using_quicv2_l1() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let sid = [0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
    let quic = spawn_quic_server("quic.example.test", sid).await;
    let udp_proxy = TspuUdpProxy::start(
        quic.addr,
        CensorRule::QuicV1SniBlock {
            residual_ban: Duration::from_secs(30),
        },
    )
    .await
    .expect("start QuicV1SniBlock proxy");

    // Closed TCP port guarantees Auto cannot silently fall back to L2/L3.
    let closed_tcp = allocate_closed_tcp_addr().await.to_string();
    let qep = QuicEndpoint {
        addr: udp_proxy.local_addr().to_string(),
        sni: "quic.example.test".into(),
        cert_sha256: Some(quic.cert_pin),
    };
    let uri = format_reality_uri_aegis(
        &[0x44u8; 32],
        &closed_tcp,
        "quic.example.test",
        &sid,
        &AegisUriOptions {
            quic: Some(&qep),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    let tunnel = tokio::time::timeout(
        Duration::from_secs(6),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("Auto L1 QUICv2 dial timed out")
    .expect("Auto must establish L1 QUICv2 (0x6b3343cf) through QuicV1SniBlock");

    let udp_stats = udp_proxy.stats().snapshot();
    assert!(
        udp_stats.quicv2_passed > 0,
        "expected QUICv2 (0x6b3343cf) packets to pass, got {udp_stats:?}"
    );
    assert_eq!(
        udp_stats.quicv1_dropped, 0,
        "L1 QUICv2 must never emit QUICv1 packets or trigger 4-tuple residual ban"
    );
    assert_eq!(udp_proxy.active_quic_bans(), 0);
    assert!(!cache.is_udp_dead(&closed_tcp));
    assert!(
        tunnel.rtt_micros().is_some(),
        "L1 QUICv2 tunnel must expose smoothed RTT"
    );

    let payload = b"aegis-l1-quicv2-0x6b3343cf-h3-connect-echo-ok";
    assert_stream_echo(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        payload,
        Duration::from_secs(5),
    )
    .await;

    drop(tunnel);
    udp_proxy.shutdown().await;
    quic.shutdown();
    echo_task.abort();
}

// ============================================================================
// 3a. TSPU 16 KiB Silent Freeze -> Organic Detection + Auto-Promotion to L3
//     (EMPTY initial NetworkProfileCache, ZERO manual mark_16kb_freeze calls!)
// ============================================================================

#[tokio::test]
async fn full_ladder_organically_detects_16kb_freeze_and_promotes_to_l3() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let snis = ["a.example.com", "b.example.com"];
    let sessions = Arc::new(SessionRegistry::new());
    let reality = spawn_reality_server(
        &snis,
        Arc::new(DirectEgress::allowing_private()),
        Some(Arc::clone(&sessions)),
    )
    .await;

    let tcp_proxy = TspuTcpProxy::start(
        reality.addr,
        CensorRule::Tcp16KbSilentFreeze {
            byte_limit: 16_384,
            packet_limit: 25,
        },
    )
    .await
    .expect("start Tcp16KbSilentFreeze proxy");

    let proxy_addr_str = tcp_proxy.local_addr().to_string();
    let sni_pool: Vec<String> = snis.iter().map(|s| (*s).to_string()).collect();
    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &proxy_addr_str,
        "a.example.com",
        &reality.short_id,
        &AegisUriOptions {
            sni_pool: &sni_pool,
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );
    let parsed = RealityUri::parse(&uri).unwrap();

    // Brand-new EMPTY cache: NO manual mark_16kb_freeze() anywhere!
    let cache = Arc::new(NetworkProfileCache::new());
    assert!(
        !cache.is_16kb_cut(&proxy_addr_str),
        "cache must start completely empty"
    );
    assert_eq!(
        cache.recommended_plan(&proxy_addr_str, &parsed),
        vec![AegisTier::L2Reality, AegisTier::L3MicroPool],
        "empty cache must start on L2Reality before any freeze is observed"
    );

    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(15)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    // Step 1: Initial Auto dial lands on L2 REALITY wrapped in FreezeDetectingTunnel.
    let seed = tokio::time::timeout(
        Duration::from_secs(6),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("initial Auto L2 dial timed out")
    .expect("initial Auto L2 dial must succeed through 16 KiB proxy handshake");
    assert!(
        !cache.is_16kb_cut(&proxy_addr_str),
        "handshake alone must NOT mark 16 KiB freeze"
    );

    // Wrap in ReconnectingTunnel so organic FreezeDetectingTunnel::closed() wakes auto-promotion.
    let reconnecting = ReconnectingTunnel::spawn(
        transport.clone(),
        uri.clone(),
        TransportPref::Auto,
        Arc::from(seed),
        ReconnectParams {
            base: Duration::from_millis(25),
            max: Duration::from_millis(100),
            hold: Duration::from_secs(12),
        },
    );

    // Step 2: Transfer >32 KiB (40 KiB) over the live L2 stream to organically hit the
    // 16 KiB silent freeze. FreezeDetectingTunnel must detect the stall, auto-populate
    // cache.is_16kb_cut, and trigger ReconnectingTunnel promotion to L3 MicroPool!
    let trigger_payload: Vec<u8> = (0usize..(40 * 1024))
        .map(|i| ((i.wrapping_mul(17) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let probe_stream = reconnecting
        .open(&echo_addr.to_string())
        .await
        .expect("open initial L2 stream");

    let send_trigger = async {
        for chunk in trigger_payload.chunks(2048) {
            if probe_stream
                .send(Bytes::copy_from_slice(chunk))
                .await
                .is_err()
            {
                break;
            }
        }
    };
    let recv_trigger = async {
        let mut received = 0usize;
        loop {
            match probe_stream.recv().await {
                Ok(chunk) if chunk.is_empty() => {
                    return Err(ClientError::Io(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "unexpected EOF before organic freeze detection",
                    )));
                }
                Ok(chunk) => {
                    received += chunk.len();
                    if received >= trigger_payload.len() {
                        return Ok(received);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    };

    let (_, recv_outcome) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(send_trigger, recv_trigger)
    })
    .await
    .expect("organic 16 KiB freeze detection timed out");

    let freeze_err = recv_outcome.expect_err("L2 stream must organically detect 16 KiB freeze");
    match freeze_err {
        ClientError::Io(ref io)
            if matches!(io.kind(), ErrorKind::TimedOut | ErrorKind::BrokenPipe) => {}
        other => panic!("expected organic freeze Io(TimedOut|BrokenPipe), got {other:?}"),
    }

    let stats_after_freeze = tcp_proxy.stats().snapshot();
    assert_eq!(
        stats_after_freeze.frozen_16kb_conns, 1,
        "proxy must have genuinely frozen the initial L2 TCP carrier (stats={stats_after_freeze:?})"
    );
    assert!(
        cache.is_16kb_cut(&proxy_addr_str),
        "FreezeDetectingTunnel must ORGANICALLY populate cache.is_16kb_cut with zero manual flags"
    );
    assert_eq!(
        cache.recommended_plan(&proxy_addr_str, &parsed),
        vec![AegisTier::L3MicroPool],
        "organic freeze detection must promote Auto ladder plan directly to L3MicroPool"
    );

    // Step 3: ReconnectingTunnel automatically reconnects via Auto -> L3MicroPool and delivers
    // 64 KiB continuously (128 KiB bidirectional) with zero corruption and zero further freezes!
    const STREAM_BYTES: usize = 64 * 1024;
    let payload: Vec<u8> = (0..STREAM_BYTES)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 4)) & 0xFF) as u8)
        .collect();

    assert_stream_echo(
        reconnecting.as_ref(),
        &echo_addr.to_string(),
        &payload,
        Duration::from_secs(25),
    )
    .await;

    let final_stats = tcp_proxy.stats().snapshot();
    assert_eq!(
        final_stats.frozen_16kb_conns, 1,
        "promoted L3 MicroPool must suffer 0 additional freezes during 64 KiB stream (stats={final_stats:?})"
    );
    assert!(
        final_stats.total_tcp_conns >= 7,
        "expected 1 frozen L2 + >= 6 rotated L3 MicroPool carriers, got {}",
        final_stats.total_tcp_conns
    );

    drop(reconnecting);
    tcp_proxy.shutdown().await;
    reality.abort();
    echo_task.abort();
}

// ============================================================================
// 3b. Cached 16 KiB Freeze Reaction -> Immediate Promotion to L3 MicroPool
// ============================================================================

#[tokio::test]
async fn cached_16kb_freeze_promotes_immediately_to_l3() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let snis = ["a.example.com", "b.example.com"];
    let sessions = Arc::new(SessionRegistry::new());
    let reality = spawn_reality_server(
        &snis,
        Arc::new(DirectEgress::allowing_private()),
        Some(Arc::clone(&sessions)),
    )
    .await;

    let tcp_proxy = TspuTcpProxy::start(
        reality.addr,
        CensorRule::Tcp16KbSilentFreeze {
            byte_limit: 16_384,
            packet_limit: 25,
        },
    )
    .await
    .expect("start Tcp16KbSilentFreeze proxy");

    let proxy_addr_str = tcp_proxy.local_addr().to_string();
    let sni_pool: Vec<String> = snis.iter().map(|s| (*s).to_string()).collect();
    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &proxy_addr_str,
        "a.example.com",
        &reality.short_id,
        &AegisUriOptions {
            sni_pool: &sni_pool,
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(15)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    // Pre-populate cached 16 KiB freeze observation (explicitly testing cached fast-path reaction).
    cache.mark_16kb_freeze(&proxy_addr_str);
    assert!(cache.is_16kb_cut(&proxy_addr_str));
    let parsed = RealityUri::parse(&uri).unwrap();
    assert_eq!(
        cache.recommended_plan(&proxy_addr_str, &parsed),
        vec![AegisTier::L3MicroPool],
        "cached 16 KiB freeze must steer Auto straight to L3MicroPool"
    );

    const STREAM_BYTES: usize = 64 * 1024;
    let payload: Vec<u8> = (0..STREAM_BYTES)
        .map(|i| ((i.wrapping_mul(41) ^ (i >> 3)) & 0xFF) as u8)
        .collect();

    let auto_tunnel = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .expect("Auto with cached 16 KiB freeze must select L3MicroPool immediately");

    assert_stream_echo(
        auto_tunnel.as_ref(),
        &echo_addr.to_string(),
        &payload,
        Duration::from_secs(25),
    )
    .await;

    let stats = tcp_proxy.stats().snapshot();
    assert_eq!(
        stats.frozen_16kb_conns, 0,
        "cached Auto -> L3MicroPool must jump straight to L3 without re-suffering any freeze (stats={stats:?})"
    );
    assert!(
        stats.total_tcp_conns >= 6,
        "Auto -> L3MicroPool must rotate >= 6 TCP carriers for 64 KiB echo, got {}",
        stats.total_tcp_conns
    );

    drop(auto_tunnel);
    tcp_proxy.shutdown().await;
    reality.abort();
    echo_task.abort();
}

// ============================================================================
// 4. Stateless SNI RST -> Combined Desync AND PQ 2-Segment Drop -> Classic
// ============================================================================

#[tokio::test]
async fn full_ladder_beats_sni_rst_and_pq_drop_automatically() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;

    // --- Part A: SniUnfragmentedRst -> automatic DesyncMode::Combined + cache.is_sni_rst ---
    {
        let blocked_sni = "blocked.example.ru";
        let reality = spawn_reality_server(
            &[blocked_sni],
            Arc::new(DirectEgress::allowing_private()),
            None,
        )
        .await;
        let tcp_proxy = TspuTcpProxy::start(
            reality.addr,
            CensorRule::SniUnfragmentedRst {
                blocked_sni: blocked_sni.into(),
            },
        )
        .await
        .expect("start SniUnfragmentedRst proxy");

        let proxy_addr_str = tcp_proxy.local_addr().to_string();
        let uri = format_reality_uri_aegis(
            &reality.public_key,
            &proxy_addr_str,
            blocked_sni,
            &reality.short_id,
            &AegisUriOptions {
                fingerprint: Some("chrome_classic"),
                desync: Some("off"),
                ..Default::default()
            },
        );

        let cache = Arc::new(NetworkProfileCache::new());
        let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
        let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

        let tunnel = tokio::time::timeout(
            Duration::from_secs(10),
            transport.dial(&uri, TransportPref::Auto),
        )
        .await
        .expect("SNI RST Auto dial timed out")
        .expect("Auto must automatically escalate to DesyncMode::Combined on SNI RST");

        let stats = tcp_proxy.stats().snapshot();
        assert!(
            stats.sni_rst_injected >= 1,
            "initial unfragmented ClientHello must have triggered TCP RST (stats={stats:?})"
        );
        assert!(
            cache.is_sni_rst(&proxy_addr_str),
            "cache must record sni_rst after automatic Combined escalation"
        );
        let parsed = RealityUri::parse(&uri).unwrap();
        assert_eq!(
            cache.effective_desync(&proxy_addr_str, &parsed),
            DesyncMode::Combined
        );

        assert_stream_echo(
            tunnel.as_ref(),
            &echo_addr.to_string(),
            b"aegis-sni-rst-defeated-by-combined-desync",
            Duration::from_secs(5),
        )
        .await;

        drop(tunnel);
        tcp_proxy.shutdown().await;
        reality.abort();
    }

    // --- Part B: PqTwoSegmentDrop (>1400 B) -> automatic coherent non-PQ classic fallback ---
    {
        let pq_sni = "pq.example.ru";
        let reality =
            spawn_reality_server(&[pq_sni], Arc::new(DirectEgress::allowing_private()), None).await;
        let tcp_proxy = TspuTcpProxy::start(
            reality.addr,
            CensorRule::PqTwoSegmentDrop {
                max_client_hello_bytes: 1400,
            },
        )
        .await
        .expect("start PqTwoSegmentDrop proxy");

        let proxy_addr_str = tcp_proxy.local_addr().to_string();
        let uri = format_reality_uri_aegis(
            &reality.public_key,
            &proxy_addr_str,
            pq_sni,
            &reality.short_id,
            &AegisUriOptions {
                fingerprint: Some("firefox_pq"),
                desync: Some("off"),
                ..Default::default()
            },
        );

        let cache = Arc::new(NetworkProfileCache::new());
        let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
        let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

        // Silent drop on attempt #1 waits for REALITY_CONNECT_TIMEOUT (10s), then attempt #2
        // coherently switches to firefox_classic (<1400 B) and succeeds immediately.
        let tunnel = tokio::time::timeout(
            Duration::from_secs(20),
            transport.dial(&uri, TransportPref::Auto),
        )
        .await
        .expect("PQ drop Auto dial timed out")
        .expect("Auto must coherently fall back to non-PQ classic profile on PqTwoSegmentDrop");

        let stats = tcp_proxy.stats().snapshot();
        assert!(
            stats.pq_oversize_dropped >= 1,
            "initial ML-KEM PQ ClientHello must have been dropped by PqTwoSegmentDrop (stats={stats:?})"
        );
        assert!(
            cache.is_pq_dropped(&proxy_addr_str),
            "cache must record pq_dropped after coherent classic fallback"
        );
        let parsed = RealityUri::parse(&uri).unwrap();
        let eff_profile = cache.effective_profile(&proxy_addr_str, &parsed);
        assert_eq!(eff_profile.name, "firefox_classic");
        assert!(
            !eff_profile.supports_mlkem(),
            "coherent fallback profile must disable ML-KEM"
        );

        assert_stream_echo(
            tunnel.as_ref(),
            &echo_addr.to_string(),
            b"aegis-pq-2seg-drop-defeated-by-firefox-classic",
            Duration::from_secs(5),
        )
        .await;

        drop(tunnel);
        tcp_proxy.shutdown().await;
        reality.abort();
    }

    echo_task.abort();
}

// ============================================================================
// 5. Mobile Whitelist -> Full Descent to L4 DNS + TC=1 -> RFC 7766 TCP/53
// ============================================================================

#[tokio::test]
async fn full_ladder_beats_mobile_whitelist_via_l4_dns_and_tcp53() {
    let psk = [0x5Cu8; 32];
    let domain = "wl.leshiy.test";
    let (dns_backend_udp, dns_backend_tcp, dns_srv_task) = spawn_echo_dns_server(domain, psk).await;

    // Adversarial DNS proxy with 20% deterministic UDP loss + forced TC=1 truncation,
    // bound on a matched UDP+TCP port so ResolverEndpoint::auto escalates to RFC 7766 TCP/53.
    let (dns_proxy_addr, dns_proxy) =
        start_matched_dns_proxy(dns_backend_udp, dns_backend_tcp, 20, true).await;

    // Simulate mobile base station whitelist: direct UDP is blackholed and direct TCP is dead.
    let dummy_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dummy_udp_addr = dummy_udp.local_addr().unwrap();
    let udp_blackout = TspuUdpProxy::start(dummy_udp_addr, CensorRule::UdpBlackout)
        .await
        .expect("start mobile UdpBlackout proxy");
    let dead_tcp_addr = allocate_closed_tcp_addr().await.to_string();

    let qep = QuicEndpoint {
        addr: udp_blackout.local_addr().to_string(),
        sni: "quic.example.test".into(),
        cert_sha256: Some([0x77u8; 32]),
    };
    let dns_ep = DnsEndpoint {
        domain: domain.into(),
        resolvers: vec![dns_proxy_addr.to_string()],
        psk,
    };
    let uri = format_reality_uri_aegis(
        &[0x19u8; 32],
        &dead_tcp_addr,
        "www.example.com",
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &AegisUriOptions {
            quic: Some(&qep),
            dns: Some(&dns_ep),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    let dial_started = Instant::now();
    let tunnel = tokio::time::timeout(
        Duration::from_secs(15),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("Auto descent to Tier-4 DNS timed out")
    .expect("Auto must descend L1 -> L2 -> L3 -> L4 DNS and escalate TC=1 -> TCP/53");
    let dial_elapsed = dial_started.elapsed();

    assert!(
        udp_blackout.stats().snapshot().total_udp_packets > 0,
        "L1 QUIC must have been attempted before descending"
    );
    assert!(
        cache.udp_mark_remaining(&dead_tcp_addr).is_some(),
        "cache must record a UDP mark (uncertain or dead) during full ladder descent"
    );
    if dial_elapsed < Duration::from_millis(2500) {
        assert!(
            cache.is_udp_uncertain(&dead_tcp_addr) && !cache.is_udp_dead(&dead_tcp_addr),
            "fast L4 fallback before QUIC_AUTO_TIMEOUT must record short udp_uncertain, not 10-min udp_dead"
        );
    }
    assert!(
        tunnel.rtt_micros().is_some(),
        "L4 DnsTunnel must report measured RTT after handshake"
    );

    let payload = b"aegis-tier4-mobile-whitelist-tc1-rfc7766-tcp53-echo-ok";
    assert_stream_echo(
        tunnel.as_ref(),
        "whitelist-echo.internal:443",
        payload,
        Duration::from_secs(8),
    )
    .await;

    let dns_stats = dns_proxy.stats().snapshot();
    assert!(
        dns_stats.total_udp_packets >= 1,
        "initial DNS probe must arrive on UDP before TC=1 escalation (stats={dns_stats:?})"
    );
    assert!(
        dns_stats.dns_queries_dropped >= 1,
        "forced TC=1 truncation (and/or UDP loss) must be observed (stats={dns_stats:?})"
    );
    assert!(
        dns_stats.total_tcp_conns >= 1,
        "TC=1 must trigger RFC 7766 TCP/53 connection through TspuDnsProxy (stats={dns_stats:?})"
    );
    assert!(
        dns_stats.dns_queries_forwarded >= 1,
        "TCP/53 queries must be forwarded to DnsTunnelServer (stats={dns_stats:?})"
    );

    drop(tunnel);
    udp_blackout.shutdown().await;
    dns_proxy.shutdown().await;
    dns_srv_task.abort();
}

// ============================================================================
// 6. Siberian Burst Limit (HandshakePacer) + Entry-Only BlackholeEgress
// ============================================================================

#[tokio::test]
async fn full_ladder_respects_siberian_burst_limit_and_entry_blackhole() {
    // --- Part A: SiberianBurstFreeze (max_hellos=3 in 400ms) + 4 concurrent dials via shared HandshakePacer ---
    {
        let (echo_addr, echo_task) = spawn_tcp_echo().await;
        let reality = spawn_reality_server(
            &["siberian.example.ru"],
            Arc::new(DirectEgress::allowing_private()),
            None,
        )
        .await;
        let tcp_proxy = TspuTcpProxy::start(
            reality.addr,
            CensorRule::SiberianBurstFreeze {
                max_hellos: 3,
                window: Duration::from_millis(400),
                freeze_duration: Duration::from_secs(5),
                penalty_duration: Duration::from_secs(15),
            },
        )
        .await
        .expect("start SiberianBurstFreeze proxy");

        let proxy_addr_str = tcp_proxy.local_addr().to_string();
        let uri = format_reality_uri_aegis(
            &reality.public_key,
            &proxy_addr_str,
            "siberian.example.ru",
            &reality.short_id,
            &AegisUriOptions {
                fingerprint: Some("yandex"),
                desync: Some("off"),
                ..Default::default()
            },
        );

        let cache = Arc::new(NetworkProfileCache::new());
        // Production AEGIS defaults: max_concurrent = 2, min_spacing = 450ms (> 400ms Siberian window).
        let pacer = Arc::new(HandshakePacer::new());
        let transport = RealTransport::with_cache(cache, pacer);

        let started = Instant::now();
        let mut tasks = Vec::with_capacity(4);
        for i in 0..4usize {
            let t = transport.clone();
            let u = uri.clone();
            let echo = echo_addr.to_string();
            tasks.push(tokio::spawn(async move {
                let tunnel = t
                    .dial(&u, TransportPref::Auto)
                    .await
                    .unwrap_or_else(|e| panic!("paced dial #{i} failed: {e:?}"));
                let msg = format!("siberian-paced-dial-{i}-ok");
                assert_stream_echo(
                    tunnel.as_ref(),
                    &echo,
                    msg.as_bytes(),
                    Duration::from_secs(5),
                )
                .await;
            }));
        }

        for (i, handle) in tasks.into_iter().enumerate() {
            tokio::time::timeout(Duration::from_secs(15), handle)
                .await
                .unwrap_or_else(|_| panic!("paced dial task #{i} timed out"))
                .unwrap_or_else(|e| panic!("paced dial task #{i} panicked: {e}"));
        }

        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(1200),
            "4 concurrent dials through 450ms HandshakePacer must be spaced across >= 1.2s, got {elapsed:?}"
        );

        let stats = tcp_proxy.stats().snapshot();
        assert_eq!(
            stats.burst_freezes, 0,
            "shared HandshakePacer must prevent Siberian burst freezes (stats={stats:?})"
        );
        assert_eq!(stats.penalty_escalations, 0);
        assert_eq!(stats.blocked_tcp_conns, 0);
        assert_eq!(stats.total_tcp_conns, 4);

        tcp_proxy.shutdown().await;
        reality.abort();
        echo_task.abort();
    }

    // --- Part B: Entry-Only REALITY Server with BlackholeEgress (Ingress != Egress) ---
    {
        let (echo_addr, echo_hits, echo_task) = spawn_counting_echo().await;
        let echo_str = echo_addr.to_string();

        // Sanity-check BlackholeEgress refusal reason directly.
        let direct_err = BlackholeEgress
            .open(&echo_str)
            .await
            .err()
            .expect("BlackholeEgress must refuse direct TCP open");
        assert!(
            direct_err.to_string().contains("Ingress != Egress"),
            "unexpected BlackholeEgress error: {direct_err}"
        );

        let entry_reality =
            spawn_reality_server(&["entry.example.ru"], Arc::new(BlackholeEgress), None).await;
        let entry_addr_str = entry_reality.addr.to_string();
        let uri = format_reality_uri_aegis(
            &entry_reality.public_key,
            &entry_addr_str,
            "entry.example.ru",
            &entry_reality.short_id,
            &AegisUriOptions::default(),
        );

        let cache = Arc::new(NetworkProfileCache::new());
        let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
        let transport = RealTransport::with_cache(cache, pacer);

        let tunnel = tokio::time::timeout(
            Duration::from_secs(5),
            transport.dial(&uri, TransportPref::Auto),
        )
        .await
        .expect("Entry REALITY dial timed out")
        .expect("client must authenticate to Entry REALITY server");

        // Every attempt to open a direct egress stream must be refused without crashing the
        // tunnel or leaking a single TCP connection to the reachable echo target.
        for attempt in 0..2 {
            match tunnel.open(&echo_str).await {
                Err(_) => {}
                Ok(stream) => {
                    let _ = stream
                        .send(Bytes::from_static(b"must-not-leak-direct-egress"))
                        .await;
                    let recv = tokio::time::timeout(Duration::from_secs(5), stream.recv())
                        .await
                        .unwrap_or_else(|_| {
                            panic!(
                                "attempt #{attempt}: stream must close promptly on BlackholeEgress"
                            )
                        });
                    match recv {
                        Err(_) => {}
                        Ok(bytes) if bytes.is_empty() => {}
                        Ok(bytes) => panic!(
                            "attempt #{attempt}: BlackholeEgress leaked {} bytes from direct target!",
                            bytes.len()
                        ),
                    }
                }
            }
        }

        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            0,
            "BlackholeEgress must NEVER dial the target directly (Ingress != Egress)"
        );

        drop(tunnel);
        entry_reality.abort();
        echo_task.abort();
    }
}

// ============================================================================
// 7. Negative Control: Idle SSH / WebSocket Stream Must NOT False-Trigger Freeze
// ============================================================================

#[tokio::test]
async fn negative_control_idle_ssh_websocket_does_not_false_trigger_freeze() {
    // SSH / WebSocket-style backend: waits 2.0s completely silent before sending banner,
    // reads a tiny <1 KiB keepalive burst, waits 4.3s (> DEFAULT_FREEZE_STALL_TIMEOUT = 4s),
    // sends keepalive ack, then echoes a 4 KiB payload on the exact same long-lived stream.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = listener.local_addr().unwrap();
    let ssh_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let _ = sock.set_nodelay(true);

        // Phase 1: 2.0s complete silence (0 bytes from client), then send SSH banner.
        tokio::time::sleep(Duration::from_millis(2000)).await;
        if sock
            .write_all(b"SSH-2.0-LeshiyIdleControl\n")
            .await
            .is_err()
        {
            return;
        }
        let _ = sock.flush().await;

        // Phase 2: Read <1 KiB (256 B) keepalive burst, stay idle 4.3s (> 4s stall timeout),
        // then reply cleanly.
        let mut keepalive = [0u8; 256];
        if sock.read_exact(&mut keepalive).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(4300)).await;
        if sock.write_all(b"KEEPALIVE-ACK-OK\n").await.is_err() {
            return;
        }
        let _ = sock.flush().await;

        // Phase 3: Echo 4 KiB application burst to prove the stream stayed completely healthy.
        let mut body = vec![0u8; 4096];
        if sock.read_exact(&mut body).await.is_err() {
            return;
        }
        let _ = sock.write_all(&body).await;
        let _ = sock.flush().await;
        // Wait for the client to close the stream before tearing down the socket.
        let mut drain = [0u8; 16];
        while matches!(sock.read(&mut drain).await, Ok(n) if n > 0) {}
    });

    let reality = spawn_reality_server(
        &["ssh-idle.example.com"],
        Arc::new(DirectEgress::allowing_private()),
        None,
    )
    .await;
    let tcp_proxy = TspuTcpProxy::start(reality.addr, CensorRule::Passthrough)
        .await
        .expect("start Passthrough proxy");
    let proxy_addr_str = tcp_proxy.local_addr().to_string();

    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &proxy_addr_str,
        "ssh-idle.example.com",
        &reality.short_id,
        &AegisUriOptions {
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );
    let parsed = RealityUri::parse(&uri).unwrap();

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    let tunnel = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .expect("Auto L2 REALITY dial must succeed");

    let stream = tunnel
        .open(&ssh_addr.to_string())
        .await
        .expect("open idle SSH stream");

    // Helper to read exact byte count from ProxyStream.
    async fn read_exact_stream(
        stream: &dyn leshiy_client::ProxyStream,
        len: usize,
        timeout: Duration,
    ) -> Vec<u8> {
        tokio::time::timeout(timeout, async {
            let mut out = Vec::with_capacity(len);
            while out.len() < len {
                let chunk = stream
                    .recv()
                    .await
                    .expect("idle stream must NOT fail or false-trigger freeze");
                assert!(
                    !chunk.is_empty(),
                    "idle stream closed unexpectedly after {}/{len} bytes",
                    out.len()
                );
                out.extend_from_slice(&chunk);
            }
            out
        })
        .await
        .expect("idle stream read timed out")
    }

    // Phase 1: Wait across 2.0s complete silence for server banner.
    let banner = read_exact_stream(stream.as_ref(), 26, Duration::from_secs(6)).await;
    assert_eq!(&banner, b"SSH-2.0-LeshiyIdleControl\n");
    assert!(
        !cache.is_16kb_cut(&proxy_addr_str),
        "2.0s completely idle stream must NOT mark 16 KiB freeze"
    );

    // Phase 2: Send tiny <1 KiB keepalive and wait 4.3s (> 4s stall timeout!) for reply.
    stream
        .send(Bytes::from(vec![0x2Au8; 256]))
        .await
        .expect("send 256B keepalive");
    let ack = read_exact_stream(stream.as_ref(), 17, Duration::from_secs(8)).await;
    assert_eq!(&ack, b"KEEPALIVE-ACK-OK\n");
    assert!(
        !cache.is_16kb_cut(&proxy_addr_str),
        "4.3s idle wait after <1 KiB keepalive must NOT false-trigger FreezeDetectingTunnel"
    );

    // Phase 3: Exchange 4 KiB payload on the exact same long-lived stream.
    let payload: Vec<u8> = (0..4096).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    stream
        .send(Bytes::from(payload.clone()))
        .await
        .expect("send post-idle 4 KiB payload");
    let echoed = read_exact_stream(stream.as_ref(), payload.len(), Duration::from_secs(5)).await;
    assert_eq!(echoed, payload);

    assert!(
        !cache.is_16kb_cut(&proxy_addr_str),
        "idle SSH/WebSocket negative control must never poison cache with cut_16kb"
    );
    assert_eq!(
        cache.recommended_plan(&proxy_addr_str, &parsed),
        vec![AegisTier::L2Reality, AegisTier::L3MicroPool]
    );

    let _ = stream.close().await;
    drop(tunnel);
    tcp_proxy.shutdown().await;
    reality.abort();
    ssh_task.abort();
}

// ============================================================================
// 8. Negative Control: Slow Legitimate Server (48 KiB Trickle) Must NOT Trigger
// ============================================================================

#[tokio::test]
async fn negative_control_slow_legitimate_server_does_not_false_trigger_freeze() {
    const REQ_BYTES: usize = 16 * 1024;
    const RESP_BYTES: usize = 48 * 1024;
    const CHUNK_SIZE: usize = 2048;

    let expected_resp: Vec<u8> = (0..RESP_BYTES)
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let srv_resp = expected_resp.clone();

    // Slow legitimate server: reads 16 KiB client upload (crossing min_bytes=10 KiB to arm
    // the freeze corridor), then streams 48 KiB back in 24 x 2 KiB chunks every 200ms (~4.8s
    // total duration > 4s stall timeout, moving steadily through and past the 10..32 KiB band).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = listener.local_addr().unwrap();
    let slow_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let _ = sock.set_nodelay(true);
        let mut req_buf = vec![0u8; REQ_BYTES];
        if sock.read_exact(&mut req_buf).await.is_err() {
            return;
        }
        for chunk in srv_resp.chunks(CHUNK_SIZE) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if sock.write_all(chunk).await.is_err() {
                return;
            }
            let _ = sock.flush().await;
        }
        // Keep socket open until the client finishes reading all 48 KiB and closes cleanly.
        let mut drain = [0u8; 16];
        while matches!(sock.read(&mut drain).await, Ok(n) if n > 0) {}
    });

    let reality = spawn_reality_server(
        &["slow-srv.example.com"],
        Arc::new(DirectEgress::allowing_private()),
        None,
    )
    .await;
    let tcp_proxy = TspuTcpProxy::start(reality.addr, CensorRule::Passthrough)
        .await
        .expect("start Passthrough proxy");
    let proxy_addr_str = tcp_proxy.local_addr().to_string();

    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &proxy_addr_str,
        "slow-srv.example.com",
        &reality.short_id,
        &AegisUriOptions {
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );
    let parsed = RealityUri::parse(&uri).unwrap();

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    let tunnel = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .expect("Auto L2 REALITY dial must succeed");
    let stream = tunnel
        .open(&slow_addr.to_string())
        .await
        .expect("open slow-server stream");

    // Upload 16 KiB so FreezeDetectingTunnel's corridor is armed (>= 10 KiB sent).
    for chunk in vec![0x7Cu8; REQ_BYTES].chunks(2048) {
        stream
            .send(Bytes::copy_from_slice(chunk))
            .await
            .expect("upload 16 KiB request");
    }

    // Receive all 48 KiB at a slow steady trickle (~4.8s total).
    let got = tokio::time::timeout(Duration::from_secs(15), async {
        let mut out = Vec::with_capacity(RESP_BYTES);
        while out.len() < RESP_BYTES {
            let chunk = stream
                .recv()
                .await
                .expect("slow steady server must NOT trigger FreezeDetectingTunnel");
            assert!(
                !chunk.is_empty(),
                "slow server stream closed early after {}/{RESP_BYTES} bytes",
                out.len()
            );
            out.extend_from_slice(&chunk);
        }
        out
    })
    .await
    .expect("slow server 48 KiB trickle timed out");

    assert_eq!(got.len(), expected_resp.len());
    assert_eq!(
        got, expected_resp,
        "48 KiB slow trickle must be 100% intact"
    );
    assert!(
        !cache.is_16kb_cut(&proxy_addr_str),
        "slow steady legitimate server must NOT falsely mark cut_16kb"
    );
    assert_eq!(
        cache.recommended_plan(&proxy_addr_str, &parsed),
        vec![AegisTier::L2Reality, AegisTier::L3MicroPool]
    );

    let _ = stream.close().await;
    drop(tunnel);
    tcp_proxy.shutdown().await;
    reality.abort();
    slow_task.abort();
}

// ============================================================================
// 9. Negative Control: Network Isolation Prevents Mobile udp_dead Poisoning Wi-Fi
// ============================================================================

#[tokio::test]
async fn negative_control_network_isolation_prevents_udp_dead_poisoning() {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let reality = spawn_reality_server(
        &["roam.example.com"],
        Arc::new(DirectEgress::allowing_private()),
        None,
    )
    .await;
    let tcp_proxy = TspuTcpProxy::start(reality.addr, CensorRule::Passthrough)
        .await
        .expect("start TCP Passthrough proxy");
    let quic = spawn_quic_server("quic.roam.test", reality.short_id).await;
    let udp_proxy = TspuUdpProxy::start(quic.addr, CensorRule::UdpBlackout)
        .await
        .expect("start UDP blackout proxy");

    let tcp_proxy_addr_str = tcp_proxy.local_addr().to_string();
    let qep = QuicEndpoint {
        addr: udp_proxy.local_addr().to_string(),
        sni: "quic.roam.test".into(),
        cert_sha256: Some(quic.cert_pin),
    };
    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &tcp_proxy_addr_str,
        "roam.example.com",
        &reality.short_id,
        &AegisUriOptions {
            quic: Some(&qep),
            ..Default::default()
        },
    );
    let parsed = RealityUri::parse(&uri).unwrap();

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    // Step 1a: Network A (Mobile LTE) suffers 100% UDP blackout -> single staggered L2 win
    // marks short udp_uncertain (NOT 10-min udp_dead) and falls back cleanly to L2 REALITY.
    cache.set_network(Some("mobile-lte-a"));
    let mobile_tunnel = tokio::time::timeout(
        Duration::from_secs(12),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("Network A Auto dial timed out")
    .expect("Network A must fall back to L2 REALITY during mobile UDP blackout");

    assert!(
        cache.is_udp_uncertain(&tcp_proxy_addr_str),
        "Network A (mobile) single staggered win must record udp_uncertain"
    );
    assert!(
        !cache.is_udp_dead(&tcp_proxy_addr_str),
        "Network A single staggered win must NOT lock out UDP for 10 min before confirmed timeout"
    );
    assert!(
        udp_proxy.stats().snapshot().total_udp_packets > 0,
        "Network A must have probed UDP before blackhole fallback"
    );
    assert_eq!(
        tcp_proxy.stats().snapshot().total_tcp_conns,
        1,
        "Network A must have fallen back to L2 REALITY over TCP"
    );
    assert_stream_echo(
        mobile_tunnel.as_ref(),
        &echo_addr.to_string(),
        b"network-a-mobile-l2-ok",
        Duration::from_secs(5),
    )
    .await;
    drop(mobile_tunnel);

    // Step 1b: Confirmed L1 timeout on Network A (stagger_delay > 3s QUIC_AUTO_TIMEOUT) marks
    // 10-min udp_dead on Network A.
    let confirmed_transport = transport.clone().with_dial_budget(DialBudget {
        total: Duration::from_secs(8),
        stagger_delay: Duration::from_secs(4),
        max_concurrent: 2,
    });
    let confirmed_mobile = tokio::time::timeout(
        Duration::from_secs(12),
        confirmed_transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("Network A confirmed timeout dial timed out")
    .expect("Network A must fall back to L2 REALITY after confirmed L1 timeout");
    assert!(
        cache.is_udp_dead(&tcp_proxy_addr_str),
        "Network A (mobile) must record udp_dead after confirmed L1 timeout"
    );
    drop(confirmed_mobile);

    // Step 2: Roam to Network B (Home Wi-Fi) where UDP is open!
    udp_proxy.set_rule(CensorRule::Passthrough);
    udp_proxy.stats().reset();
    tcp_proxy.stats().reset();

    cache.on_network_changed(Some("wifi-home-b"));
    assert!(
        !cache.is_udp_dead(&tcp_proxy_addr_str),
        "Network B (Wi-Fi) MUST NOT be poisoned by Network A's udp_dead entry"
    );
    assert!(
        !cache.is_udp_uncertain(&tcp_proxy_addr_str),
        "Network B (Wi-Fi) MUST NOT inherit Network A's udp_uncertain entry"
    );
    assert_eq!(
        cache.recommended_plan(&tcp_proxy_addr_str, &parsed)[0],
        AegisTier::L1QuicV2,
        "Network B must attempt L1QuicV2 first"
    );

    let wifi_tunnel = tokio::time::timeout(
        Duration::from_secs(6),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .expect("Network B Auto L1 QUIC dial timed out")
    .expect("Network B (Wi-Fi) must connect via L1 QUICv2 without poisoning");

    assert!(
        udp_proxy.stats().snapshot().total_udp_packets > 0,
        "Network B must send QUICv2 traffic over UDP"
    );
    assert_eq!(
        tcp_proxy.stats().snapshot().total_tcp_conns,
        0,
        "Network B must stay on L1 QUICv2 and NEVER fall back to TCP"
    );
    assert_stream_echo(
        wifi_tunnel.as_ref(),
        &echo_addr.to_string(),
        b"network-b-wifi-l1-quicv2-ok",
        Duration::from_secs(5),
    )
    .await;
    drop(wifi_tunnel);

    // Step 3: Verify Network A's udp_dead state is still isolated and preserved when switching back.
    cache.set_network(Some("mobile-lte-a"));
    assert!(
        cache.is_udp_dead(&tcp_proxy_addr_str),
        "Network A must retain its own udp_dead state independently of Network B"
    );
    cache.set_network(Some("wifi-home-b"));
    assert!(
        !cache.is_udp_dead(&tcp_proxy_addr_str),
        "Network B must remain clean"
    );
    assert!(
        !cache.is_udp_uncertain(&tcp_proxy_addr_str),
        "Network B must remain free of udp_uncertain"
    );

    udp_proxy.shutdown().await;
    tcp_proxy.shutdown().await;
    quic.shutdown();
    reality.abort();
    echo_task.abort();
}
