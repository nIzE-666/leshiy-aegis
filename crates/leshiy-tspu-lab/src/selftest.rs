//! Built-in end-to-end self-test suite exercising all 7 adversarial TSPU 2026
//! censorship modes, `Aparecium` active TLS probing, organic 16 KiB freeze
//! auto-promotion (from an empty cache), idle-stream negative control,
//! per-network isolation, live ConnectionManager staggered racing + multi-server
//! failover, and live 10x single-stream Session Continuity roaming on loopback sockets.

use crate::probe::probe_tls_server_flight;
use crate::proxy::{TspuDnsProxy, TspuTcpProxy, TspuUdpProxy};
use crate::rules::{CensorRule, TspuStatsSnapshot};
use bytes::{Buf, Bytes};
use ed25519_dalek::SigningKey;
use leshiy_client::{
    AegisTier, ClientError, DecisionLog, DialBudget, FailoverCandidate, FailoverPool,
    HandshakePacer, NetworkProfileCache, RealTransport, ReconnectParams, ReconnectingTunnel,
    SelectorMode, Transport, TransportPref, Tunnel, UsageProfile,
};
use leshiy_core::ResourceProfile;
use leshiy_core::continuity::{
    ContinuityConfig, ContinuityState, ContinuityTransport, ResumeToken, SessionId,
};
use leshiy_core::frame::{FrameType, base_type};
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{Mux, MuxOptions, Role};
use leshiy_core::session::{Session, SessionReader, SessionWriter};
use leshiy_core::transport::FrameRead;
use leshiy_core::version::{CAP_FLOWCONTROL, CAP_KEEPALIVE, CAP_SESSION_RESUME, Hello};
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
use leshiy_reality::config::{
    AegisUriOptions, QuicEndpoint, RealityUri, ServerAuthConfig, format_reality_uri_aegis,
};
use leshiy_reality::egress::DirectEgress;
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::micro_pool::{SessionRegistry, derive_resume_key};
use leshiy_reality::replay::ReplayGuard;
use leshiy_reality::server::{
    RealityServerOptions, run_reality_server, run_reality_server_with_sessions,
    serve_connection_with_options,
};
use leshiy_reality::session_registry::{ReapTicket, SessionState};
use leshiy_reality::user::InMemoryUserStore;
use leshiy_tls::client_hello::build_client_hello;
use leshiy_tls::desync::{DesyncMode, write_client_hello_desync};
use leshiy_tls::fingerprint::Profile;
use leshiy_tls::ja::extract_client_hello_fields;
use leshiy_tls::record::{APPLICATION_DATA, HANDSHAKE, Record, read_client_hello_message};
use rand::rngs::OsRng;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use socket2::SockRef;
use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Structured outcome for one self-test scenario.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub id: &'static str,
    pub mode: &'static str,
    pub passed: bool,
    pub elapsed_ms: u64,
    pub summary: String,
    pub stats: TspuStatsSnapshot,
}

/// Run all 13 live AEGIS self-test scenarios: 7 TSPU 2026 modes, `Aparecium` active TLS probe,
/// organic 16 KiB freeze auto-promotion (empty initial cache), idle-stream negative control,
/// per-network isolation check, live ConnectionManager race + multi-server failover, and live
/// 10x single-stream Session Continuity roaming.
pub async fn run_all_scenarios() -> Vec<ScenarioResult> {
    vec![
        run_scenario(
            "1. QUICv1 Block vs QUICv2",
            "quicv1-block",
            scenario_quicv1_vs_quicv2(),
        )
        .await,
        run_scenario(
            "2. Mobile UDP Blackout",
            "udp-blackout",
            scenario_udp_blackout(),
        )
        .await,
        run_scenario(
            "3. TCP 16 KiB Silent Freeze",
            "tcp-16kb-freeze",
            scenario_tcp_16kb_freeze(),
        )
        .await,
        run_scenario(
            "4. Siberian Burst + JA4 Flap",
            "siberian-burst",
            scenario_siberian_burst(),
        )
        .await,
        run_scenario(
            "5. SNI RST vs TlsRecordSplit",
            "sni-unfrag-rst",
            scenario_sni_rst_vs_desync(),
        )
        .await,
        run_scenario(
            "6. PQ 2-Seg Drop vs Classic",
            "pq-2seg-drop",
            scenario_pq_drop_vs_classic(),
        )
        .await,
        run_scenario(
            "7. Whitelist DNS 50% + TC=1",
            "mobile-whitelist-dns",
            scenario_mobile_whitelist_dns(),
        )
        .await,
        run_scenario(
            "8. Aparecium Active Probe",
            "aparecium-probe",
            scenario_aparecium_probe(),
        )
        .await,
        run_scenario(
            "9. Organic 16 KiB -> L3 Auto",
            "organic-16kb-l3",
            scenario_organic_16kb_auto_promotion(),
        )
        .await,
        run_scenario(
            "10. Idle Stream Neg-Control",
            "neg-idle-stream",
            scenario_idle_stream_negative_control(),
        )
        .await,
        run_scenario(
            "11. Network Isolation Check",
            "net-isolation",
            scenario_network_isolation_control(),
        )
        .await,
        run_scenario(
            "12. CM Race + Server Failover",
            "live-cm-race-failover",
            scenario_live_cm_race_failover(),
        )
        .await,
        run_scenario(
            "13. Live 10x Stream Roaming",
            "live-10x-stream-roam",
            scenario_live_10x_stream_roam(),
        )
        .await,
    ]
}

async fn run_scenario<F>(id: &'static str, mode: &'static str, fut: F) -> ScenarioResult
where
    F: std::future::Future<Output = Result<(String, TspuStatsSnapshot), String>>,
{
    let started = Instant::now();
    match fut.await {
        Ok((summary, stats)) => ScenarioResult {
            id,
            mode,
            passed: true,
            elapsed_ms: started.elapsed().as_millis() as u64,
            summary,
            stats,
        },
        Err(err) => ScenarioResult {
            id,
            mode,
            passed: false,
            elapsed_ms: started.elapsed().as_millis() as u64,
            summary: format!("FAIL: {err}"),
            stats: TspuStatsSnapshot::default(),
        },
    }
}

/// Format self-test results as a clean terminal table.
pub fn format_results_table(results: &[ScenarioResult]) -> String {
    let mut out = String::new();
    out.push_str("┌───────────────────────────────┬────────────────────────┬────────┬─────────┬───────────────────────────────────────────────────┐\n");
    out.push_str("│ Scenario                      │ TSPU Mode              │ Status │ Time    │ Details                                           │\n");
    out.push_str("├───────────────────────────────┼────────────────────────┼────────┼─────────┼───────────────────────────────────────────────────┤\n");
    for r in results {
        let status = if r.passed { "PASS" } else { "FAIL" };
        let time = format!("{}ms", r.elapsed_ms);
        let details = truncate_display(&r.summary, 49);
        out.push_str(&format!(
            "│ {:<29} │ {:<22} │ {:<6} │ {:>7} │ {:<49} │\n",
            truncate_display(r.id, 29),
            truncate_display(r.mode, 22),
            status,
            time,
            details
        ));
    }
    out.push_str("└───────────────────────────────┴────────────────────────┴────────┴─────────┴───────────────────────────────────────────────────┘\n");
    let passed = results.iter().filter(|r| r.passed).count();
    let total = results.len();
    out.push_str(&format!("Summary: {passed}/{total} scenarios passed.\n"));
    out
}

fn truncate_display(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    let mut clipped: String = chars[..max_chars.saturating_sub(1)].iter().collect();
    clipped.push('…');
    clipped
}

fn self_signed_cert() -> (
    Vec<rustls_pki_types::CertificateDer<'static>>,
    rustls_pki_types::PrivateKeyDer<'static>,
) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["example.test".into()])
            .expect("generate self-signed cert");
    let cert_der = rustls_pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::try_from(key_pair.serialize_der())
        .expect("serialize private key");
    (vec![cert_der], key_der)
}

async fn spawn_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp echo");
    let addr = listener.local_addr().expect("tcp echo local addr");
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
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ch acceptor");
    let addr = listener.local_addr().expect("ch acceptor addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                if let Ok((ch, _raw)) = read_client_hello_message(&mut sock).await {
                    let sni = extract_client_hello_fields(&ch)
                        .ok()
                        .and_then(|f| f.sni)
                        .unwrap_or_else(|| "none".into());
                    let reply = format!("OK:{sni}:{}\n", ch.len());
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    (addr, handle)
}

async fn scenario_quicv1_vs_quicv2() -> Result<(String, TspuStatsSnapshot), String> {
    let sid = [0x42u8; 8];
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let (certs, key) = self_signed_cert();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().expect("addr"), certs, key)
        .map_err(|e| format!("server_endpoint: {e}"))?;
    let server_addr = ep.local_addr().map_err(|e| e.to_string())?;
    let srv_task = tokio::spawn(serve_quic_on_endpoint(
        ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
    ));

    let proxy = TspuUdpProxy::start(
        server_addr,
        CensorRule::QuicV1SniBlock {
            residual_ban: Duration::from_secs(5),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let proxy_addr = proxy.local_addr();

    // 1. QUICv1 client must fail through QuicV1SniBlock.
    let v1_ep = client_endpoint(CertVerification::Pinned(pin), proxy_addr)
        .map_err(|e| format!("client_endpoint: {e}"))?;
    let v1_cfg = client_config_with_version(
        CertVerification::Pinned(pin),
        QuicTransportProfile::Balanced,
        QUIC_VERSION_V1,
    )
    .map_err(|e| format!("v1_cfg: {e}"))?;
    let v1_connecting = v1_ep
        .connect_with(v1_cfg, proxy_addr, "example.test")
        .map_err(|e| e.to_string())?;
    if tokio::time::timeout(Duration::from_millis(450), v1_connecting)
        .await
        .is_ok()
    {
        return Err("QUICv1 unexpectedly succeeded through QuicV1SniBlock".into());
    }

    // 2. QUICv2 client on a fresh 4-tuple must succeed and tunnel HTTP/3 CONNECT.
    let conn = tokio::time::timeout(
        Duration::from_secs(3),
        connect_quic(
            proxy_addr,
            "example.test",
            sid,
            CertVerification::Pinned(pin),
        ),
    )
    .await
    .map_err(|_| "QUICv2 connect timed out".to_string())?
    .map_err(|e| format!("QUICv2 connect failed: {e}"))?;
    if conn.quic_version() != QUIC_VERSION_V2 {
        return Err(format!("expected QUICv2, got {:#x}", conn.quic_version()));
    }

    let (mut send, mut recv) = open_connect(&conn, &echo_addr.to_string())
        .await
        .map_err(|e| format!("open_connect: {e}"))?;
    send.send_data(Bytes::from_static(b"quicv2-tspu-ok"))
        .await
        .map_err(|e| e.to_string())?;
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .map_err(|_| "h3 recv timeout".to_string())?
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "h3 stream closed early".to_string())?;
    let got = chunk.copy_to_bytes(chunk.remaining());
    if got.as_ref() != b"quicv2-tspu-ok" {
        return Err("h3 echo mismatch".into());
    }

    let snap = proxy.stats().snapshot();
    ep.close(0u32.into(), b"done");
    v1_ep.close(0u32.into(), b"done");
    proxy.shutdown().await;
    srv_task.abort();
    echo_task.abort();

    if snap.quicv1_dropped == 0 || snap.quicv2_passed == 0 {
        return Err(format!(
            "unexpected stats: v1_dropped={} v2_passed={}",
            snap.quicv1_dropped, snap.quicv2_passed
        ));
    }
    Ok((
        format!(
            "v1 blocked ({} drops), v2 H3 passed ({} pkts)",
            snap.quicv1_dropped, snap.quicv2_passed
        ),
        snap,
    ))
}

async fn scenario_udp_blackout() -> Result<(String, TspuStatsSnapshot), String> {
    let echo = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let echo_addr = echo.local_addr().map_err(|e| e.to_string())?;
    let rx_count = Arc::new(AtomicUsize::new(0));
    let rx_cnt_srv = Arc::clone(&rx_count);
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            rx_cnt_srv.fetch_add(1, Ordering::Relaxed);
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });

    let proxy = TspuUdpProxy::start(echo_addr, CensorRule::UdpBlackout)
        .await
        .map_err(|e| e.to_string())?;
    let cli = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    for i in 0..10u8 {
        cli.send_to(&[0xD0, 0x6b, 0x33, 0x43, 0xcf, i], proxy.local_addr())
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut rbuf = [0u8; 128];
    if tokio::time::timeout(Duration::from_millis(120), cli.recv_from(&mut rbuf))
        .await
        .is_ok()
    {
        return Err("packet leaked through UdpBlackout".into());
    }
    if rx_count.load(Ordering::Relaxed) != 0 {
        return Err("upstream received packet during UdpBlackout".into());
    }

    let snap = proxy.stats().snapshot();
    proxy.shutdown().await;
    echo_task.abort();

    if snap.total_udp_packets != 10 {
        return Err(format!(
            "expected 10 udp packets, got {}",
            snap.total_udp_packets
        ));
    }
    Ok((
        format!(
            "100% dropped ({}/10 pkts, 0 leaked)",
            snap.total_udp_packets
        ),
        snap,
    ))
}

async fn scenario_tcp_16kb_freeze() -> Result<(String, TspuStatsSnapshot), String> {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let proxy = TspuTcpProxy::start(echo_addr, CensorRule::tcp_16kb_broadband())
        .await
        .map_err(|e| e.to_string())?;

    // Short 12 KiB connection must succeed.
    {
        let mut s = TcpStream::connect(proxy.local_addr())
            .await
            .map_err(|e| e.to_string())?;
        let payload = vec![0x5Au8; 12 * 1024];
        s.write_all(&payload).await.map_err(|e| e.to_string())?;
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut got))
            .await
            .map_err(|_| "12KB short conn timed out".to_string())?
            .map_err(|e| e.to_string())?;
        if got != payload {
            return Err("12KB echo mismatch".into());
        }
    }

    // Long 32 KiB stream must silently freeze (timeout, no FIN/RST).
    {
        let mut s = TcpStream::connect(proxy.local_addr())
            .await
            .map_err(|e| e.to_string())?;
        let payload = vec![0xA5u8; 32 * 1024];
        s.write_all(&payload).await.map_err(|e| e.to_string())?;
        let mut total = 0usize;
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await {
                Ok(Ok(0)) => return Err("received FIN instead of silent freeze".into()),
                Ok(Ok(n)) => {
                    total += n;
                    if total >= payload.len() {
                        return Err("32KB stream was not frozen".into());
                    }
                }
                Ok(Err(e)) => {
                    return Err(format!(
                        "received socket error instead of silent freeze: {e}"
                    ));
                }
                Err(_) => break,
            }
        }
        if total > 16_384 {
            return Err(format!("invalid freeze state: total={total}"));
        }
    }

    let snap = proxy.stats().snapshot();
    proxy.shutdown().await;
    echo_task.abort();

    if snap.frozen_16kb_conns != 1 {
        return Err(format!(
            "expected 1 frozen conn, got {}",
            snap.frozen_16kb_conns
        ));
    }
    Ok((
        format!(
            "12KB passed, 32KB frozen silently ({} frozen)",
            snap.frozen_16kb_conns
        ),
        snap,
    ))
}

async fn scenario_siberian_burst() -> Result<(String, TspuStatsSnapshot), String> {
    let (up_addr, up_task) = spawn_client_hello_acceptor().await;
    let proxy = TspuTcpProxy::start(
        up_addr,
        CensorRule::SiberianBurstFreeze {
            max_hellos: 3,
            window: Duration::from_millis(400),
            freeze_duration: Duration::from_millis(200),
            penalty_duration: Duration::from_millis(700),
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    let send_hello = |addr: SocketAddr, profile: Profile| async move {
        let ch = build_client_hello(
            &profile,
            "burst.example.ru",
            &[0x11; 32],
            &[0x22; 1184],
            [0x33; 32],
        );
        let mut s = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        write_client_hello_desync(&mut s, &ch, "burst.example.ru", DesyncMode::Off)
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 128];
        match tokio::time::timeout(Duration::from_millis(120), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => Ok(true),
            Ok(Ok(_)) => Err("unexpected EOF".into()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Ok(false), // silently frozen
        }
    };

    for i in 0..3 {
        if !send_hello(proxy.local_addr(), Profile::yandex()).await? {
            return Err(format!("hello #{} should have passed", i + 1));
        }
    }
    // 4th hello triggers burst freeze.
    if send_hello(proxy.local_addr(), Profile::yandex()).await? {
        return Err("4th parallel hello was not frozen".into());
    }
    // 5th hello flaps JA4 -> escalates ban to penalty_duration.
    if send_hello(proxy.local_addr(), Profile::firefox_pq()).await? {
        return Err("5th hello (JA4 flap) should remain frozen".into());
    }

    let snap = proxy.stats().snapshot();
    proxy.shutdown().await;
    up_task.abort();

    if snap.burst_freezes < 1 || snap.penalty_escalations < 1 {
        return Err(format!(
            "expected burst_freezes>=1 and penalty_escalations>=1, got {:?}",
            snap
        ));
    }
    Ok((
        format!(
            "4th froze ({} freeze, {} JA4 escalation)",
            snap.burst_freezes, snap.penalty_escalations
        ),
        snap,
    ))
}

async fn scenario_sni_rst_vs_desync() -> Result<(String, TspuStatsSnapshot), String> {
    let (up_addr, up_task) = spawn_client_hello_acceptor().await;
    let blocked = "blocked.ru.example";
    let proxy = TspuTcpProxy::start(
        up_addr,
        CensorRule::SniUnfragmentedRst {
            blocked_sni: blocked.into(),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let ch = build_client_hello(
        &Profile::yandex(),
        blocked,
        &[0x11; 32],
        &[0x22; 1184],
        [0x33; 32],
    );

    // Single-record ClientHello must be RST-terminated.
    {
        let mut s = TcpStream::connect(proxy.local_addr())
            .await
            .map_err(|e| e.to_string())?;
        let _ = write_client_hello_desync(&mut s, &ch, blocked, DesyncMode::Off).await;
        let mut buf = [0u8; 64];
        match tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(_)) => return Err("unfragmented SNI unexpectedly passed".into()),
            Err(_) => return Err("expected immediate RST, got timeout".into()),
        }
    }

    // TlsRecordSplit must bypass cleanly.
    {
        let mut s = TcpStream::connect(proxy.local_addr())
            .await
            .map_err(|e| e.to_string())?;
        write_client_hello_desync(&mut s, &ch, blocked, DesyncMode::TlsRecordSplit)
            .await
            .map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .map_err(|_| "TlsRecordSplit read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&resp);
        if !text.starts_with(&format!("OK:{blocked}:")) {
            return Err(format!("unexpected TlsRecordSplit reply: {text}"));
        }
    }

    let snap = proxy.stats().snapshot();
    proxy.shutdown().await;
    up_task.abort();

    if snap.sni_rst_injected != 1 {
        return Err(format!("expected 1 RST, got {}", snap.sni_rst_injected));
    }
    Ok((
        format!(
            "unfrag RST ({} injected), TlsRecordSplit bypassed",
            snap.sni_rst_injected
        ),
        snap,
    ))
}

async fn scenario_pq_drop_vs_classic() -> Result<(String, TspuStatsSnapshot), String> {
    let (up_addr, up_task) = spawn_client_hello_acceptor().await;
    let proxy = TspuTcpProxy::start(up_addr, CensorRule::pq_drop_default())
        .await
        .map_err(|e| e.to_string())?;

    let pq = Profile::firefox_pq();
    let classic = pq.non_pq_fallback();
    let ch_pq = build_client_hello(&pq, "pq.example.ru", &[0x11; 32], &[0x22; 1184], [0x33; 32]);
    let ch_classic = build_client_hello(
        &classic,
        "pq.example.ru",
        &[0x11; 32],
        &[0x22; 1184],
        [0x33; 32],
    );

    // PQ ClientHello (>1400 B) silently dropped.
    {
        let mut s = TcpStream::connect(proxy.local_addr())
            .await
            .map_err(|e| e.to_string())?;
        write_client_hello_desync(&mut s, &ch_pq, "pq.example.ru", DesyncMode::Off)
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        if tokio::time::timeout(Duration::from_millis(180), s.read(&mut buf))
            .await
            .is_ok()
        {
            return Err("PQ ML-KEM ClientHello was not dropped".into());
        }
    }

    // Coherent firefox_classic fallback (<650 B) passes cleanly.
    {
        let mut s = TcpStream::connect(proxy.local_addr())
            .await
            .map_err(|e| e.to_string())?;
        write_client_hello_desync(&mut s, &ch_classic, "pq.example.ru", DesyncMode::Off)
            .await
            .map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .map_err(|_| "firefox_classic timed out".to_string())?
            .map_err(|e| e.to_string())?;
        if !String::from_utf8_lossy(&resp).starts_with("OK:pq.example.ru:") {
            return Err("firefox_classic reply mismatch".into());
        }
    }

    let snap = proxy.stats().snapshot();
    proxy.shutdown().await;
    up_task.abort();

    if snap.pq_oversize_dropped != 1 {
        return Err(format!(
            "expected 1 pq drop, got {}",
            snap.pq_oversize_dropped
        ));
    }
    Ok((
        format!(
            "ML-KEM {}B dropped, {} {}B passed",
            ch_pq.len(),
            classic.name,
            ch_classic.len()
        ),
        snap,
    ))
}

async fn scenario_mobile_whitelist_dns() -> Result<(String, TspuStatsSnapshot), String> {
    tokio::task::spawn_blocking(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("build isolated dns runtime: {e}"))?;
        let res = rt.block_on(scenario_mobile_whitelist_dns_inner());
        rt.shutdown_timeout(Duration::from_millis(50));
        res
    })
    .await
    .map_err(|e| format!("dns scenario task join error: {e}"))?
}

async fn scenario_mobile_whitelist_dns_inner() -> Result<(String, TspuStatsSnapshot), String> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let manifest = ServerManifest {
        seq: 101,
        expires_at: 2_500_000_000,
        entries: (0..6)
            .map(|i| ManifestEntry {
                transport: "dns-tcp".into(),
                endpoint: format!("198.51.100.{}:53", i + 1),
                sni: Some(format!("node-{i}.leshiy.test")),
                public_key: Some(format!("{:064x}", i + 1)),
                priority: i as u16,
            })
            .collect(),
    };
    let signed = manifest.sign(&signing_key).map_err(|e| e.to_string())?;
    let encoder = Arc::new(
        FountainEncoder::from_signed_manifest(&signed, DEFAULT_FOUNTAIN_BLOCK_SIZE)
            .map_err(|e| e.to_string())?,
    );

    let psk = b"tspu-lab-mobile-whitelist-psk".to_vec();
    let mut srv_cfg = DnsServerConfig::new(
        "tun.leshiy.test",
        psk.clone(),
        Some("127.0.0.1:0".parse().expect("addr")),
        Some("127.0.0.1:0".parse().expect("addr")),
    );
    srv_cfg.bootstrap_zone = Some(BootstrapZone {
        domain: "boot.leshiy.test".into(),
        encoder,
    });
    let mut dns_server = DnsTunnelServer::bind(srv_cfg)
        .await
        .map_err(|e| e.to_string())?;
    let backend_udp = dns_server.udp_local_addr().ok_or("no dns udp addr")?;
    let backend_tcp = dns_server.tcp_local_addr().ok_or("no dns tcp addr")?;

    let dns_proxy = TspuDnsProxy::start(Some(backend_udp), Some(backend_tcp), 50, false)
        .await
        .map_err(|e| e.to_string())?;
    let proxy_udp = dns_proxy.udp_local_addr().ok_or("no proxy udp")?;
    let proxy_tcp = dns_proxy.tcp_local_addr().ok_or("no proxy tcp")?;

    // 1. Fountain bootstrap survives 50% deterministic UDP loss.
    let boot_cfg = BootstrapClientConfig {
        bootstrap_domain: "boot.leshiy.test".into(),
        mode: DnsTransportMode::Udp(proxy_udp),
        verifying_key,
        min_seq: 100,
        now_secs: 2_000_000_000,
        query_timeout: Duration::from_millis(80),
        max_queries: 300,
        auto_tcp_on_truncation: false,
    };
    let fetched = fetch_bootstrap_manifest(&boot_cfg)
        .await
        .map_err(|e| format!("fountain bootstrap failed: {e}"))?;
    if fetched != manifest {
        return Err("reconstructed manifest mismatch".into());
    }

    // 2. Flip to forced TC=1 and verify RFC 7766 TCP/53 auto-escalation with real Mux stream.
    dns_proxy.set_loss_pct(0);
    dns_proxy.set_force_tc1(true);

    let srv_task = tokio::spawn(async move {
        let stream = dns_server.accept().await.expect("dns server accept");
        let (r, w) = stream.split();
        let hello = Hello::new(1, 1, CAP_KEEPALIVE | CAP_FLOWCONTROL);
        let mut mux = Mux::start(r, w, hello, Role::Server)
            .await
            .expect("server mux");
        let incoming = mux.accept().await.expect("server mux accept");
        let chunk = incoming.recv().await.expect("server recv");
        incoming.send(chunk).await.expect("server echo");
        tokio::time::sleep(Duration::from_millis(120)).await;
    });

    let mut cli_cfg =
        DnsClientConfig::new("tun.leshiy.test", psk, DnsTransportMode::Udp(proxy_udp));
    cli_cfg.tcp_fallback_addr = Some(proxy_tcp);
    cli_cfg.auto_tcp_on_truncation = true;
    cli_cfg.query_timeout = Duration::from_millis(300);

    let client_stream = DnsTunnelClient::connect(cli_cfg)
        .await
        .map_err(|e| format!("dns tunnel connect: {e}"))?;
    let tstats = client_stream.stats().ok_or("missing tunnel stats")?;
    let (r, w) = client_stream.split();
    let hello = Hello::new(1, 1, CAP_KEEPALIVE | CAP_FLOWCONTROL);
    let mut mux = Mux::start(r, w, hello, Role::Client)
        .await
        .map_err(|e| e.to_string())?;
    let st = mux
        .open("whitelist.internal:443")
        .await
        .map_err(|e| e.to_string())?;
    st.send(Bytes::from_static(b"whitelist-dns-tcp53-survived"))
        .await
        .map_err(|e| e.to_string())?;
    let got = tokio::time::timeout(Duration::from_secs(3), st.recv())
        .await
        .map_err(|_| "mux recv timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if got.as_ref() != b"whitelist-dns-tcp53-survived" {
        return Err("dns tunnel echo mismatch".into());
    }
    let tsnap = tstats.snapshot();
    drop(st);
    drop(mux);
    let _ = srv_task.await;

    let snap = dns_proxy.stats().snapshot();
    dns_proxy.shutdown().await;

    if tsnap.tcp_fallbacks < 1 || snap.dns_queries_dropped == 0 || snap.dns_queries_forwarded == 0 {
        return Err(format!(
            "expected TC=1 escalation + loss telemetry: tcp_fallbacks={} stats={snap:?}",
            tsnap.tcp_fallbacks
        ));
    }
    Ok((
        format!(
            "Fountain 50% OK, TC=1->TCP/53 ({} fwd, {} drop)",
            snap.dns_queries_forwarded, snap.dns_queries_dropped
        ),
        snap,
    ))
}

async fn scenario_aparecium_probe() -> Result<(String, TspuStatsSnapshot), String> {
    let mut sh_body = vec![0x03, 0x03];
    sh_body.extend_from_slice(&[0x77u8; 32]);
    sh_body.push(32);
    sh_body.extend_from_slice(&[0x88u8; 32]);
    sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
    sh_body.push(0x00);
    sh_body.extend_from_slice(&0u16.to_be_bytes());
    let mut sh_msg = vec![0x02];
    let l = sh_body.len() as u32;
    sh_msg.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
    sh_msg.extend_from_slice(&sh_body);

    let mut flight = Record {
        content_type: HANDSHAKE,
        payload: sh_msg,
    }
    .encode();
    flight.extend_from_slice(
        &Record {
            content_type: APPLICATION_DATA,
            payload: vec![0xCC; 1400],
        }
        .encode(),
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(&flight).await;
                let _ = s.flush().await;
            }
        }
    });

    let ch = build_client_hello(
        &Profile::chrome_classic(),
        "probe.example.ru",
        &[0x11; 32],
        &[0x22; 1184],
        [0x33; 32],
    );
    let report = probe_tls_server_flight(addr, "probe.example.ru", &ch).await;
    let _ = srv.await;

    if !report.passed || !report.initial_flight.has_realistic_cert_size {
        return Err(format!("probe failed unexpectedly: {report:?}"));
    }
    Ok((
        format!(
            "SH={}B enc={}B replay_consistent=true",
            report.initial_flight.server_hello_len, report.initial_flight.encrypted_flight_len
        ),
        TspuStatsSnapshot::default(),
    ))
}

async fn spawn_selftest_rustls_dest(snis: &[&str]) -> Result<(String, JoinHandle<()>), String> {
    let names: Vec<String> = snis.iter().map(|s| (*s).to_string()).collect();
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(names).map_err(|e| e.to_string())?;
    let cert_der: CertificateDer<'static> = cert.into();
    let key_der: PrivateKeyDer<'static> =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let server_cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .map_err(|e| e.to_string())?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(stream).await;
            });
        }
    });
    Ok((addr, task))
}

struct SelftestReality {
    addr: SocketAddr,
    public_key: [u8; 32],
    short_id: [u8; 8],
    server_task: JoinHandle<()>,
    dest_task: JoinHandle<()>,
}

impl SelftestReality {
    fn abort(self) {
        self.server_task.abort();
        self.dest_task.abort();
    }
}

async fn spawn_selftest_reality(
    snis: &[&str],
    sessions: Option<Arc<SessionRegistry>>,
) -> Result<SelftestReality, String> {
    let (dest, dest_task) = spawn_selftest_rustls_dest(snis).await?;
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
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let server_task = tokio::spawn(async move {
        let store = Arc::new(InMemoryUserStore::from_short_ids(
            scfg.short_ids.iter().copied(),
        ));
        let egress = Arc::new(DirectEgress::allowing_private());
        if let Some(reg) = sessions {
            let _ =
                run_reality_server_with_sessions(listener, scfg, store, egress, cert, reg).await;
        } else {
            let _ = run_reality_server(listener, scfg, store, egress, cert).await;
        }
    });
    Ok(SelftestReality {
        addr,
        public_key,
        short_id,
        server_task,
        dest_task,
    })
}

async fn tunnel_echo_check(
    tunnel: &dyn Tunnel,
    target: &str,
    payload: &[u8],
    timeout: Duration,
) -> Result<(), String> {
    let stream = tunnel
        .open(target)
        .await
        .map_err(|e| format!("tunnel.open failed: {e}"))?;
    let total = payload.len();

    let send_fut = async {
        for chunk in payload.chunks(2048) {
            stream
                .send(Bytes::copy_from_slice(chunk))
                .await
                .map_err(|e| format!("stream.send failed: {e}"))?;
        }
        Ok::<(), String>(())
    };
    let recv_fut = async {
        let mut got = Vec::with_capacity(total);
        while got.len() < total {
            let chunk = stream
                .recv()
                .await
                .map_err(|e| format!("stream.recv failed: {e}"))?;
            if chunk.is_empty() {
                return Err(format!("stream EOF after {}/{total} bytes", got.len()));
            }
            got.extend_from_slice(&chunk);
        }
        Ok::<Vec<u8>, String>(got)
    };

    let (send_res, recv_res) =
        tokio::time::timeout(timeout, async { tokio::join!(send_fut, recv_fut) })
            .await
            .map_err(|_| "echo roundtrip timed out".to_string())?;
    send_res?;
    let got = recv_res?;
    let _ = stream.close().await;
    if got != payload {
        return Err(format!(
            "echo integrity mismatch ({} vs {} bytes)",
            got.len(),
            payload.len()
        ));
    }
    Ok(())
}

async fn scenario_organic_16kb_auto_promotion() -> Result<(String, TspuStatsSnapshot), String> {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let snis = ["a.example.com", "b.example.com"];
    let sessions = Arc::new(SessionRegistry::new());
    let reality = spawn_selftest_reality(&snis, Some(Arc::clone(&sessions))).await?;
    let tcp_proxy = TspuTcpProxy::start(reality.addr, CensorRule::tcp_16kb_broadband())
        .await
        .map_err(|e| e.to_string())?;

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
    let parsed = RealityUri::parse(&uri).map_err(|e| e.to_string())?;

    // Brand-new EMPTY cache — NO manual mark_16kb_freeze!
    let cache = Arc::new(NetworkProfileCache::new());
    if cache.is_16kb_cut(&proxy_addr_str) {
        return Err("cache did not start empty".into());
    }
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(15)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    let seed = tokio::time::timeout(
        Duration::from_secs(6),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .map_err(|_| "initial L2 dial timed out".to_string())?
    .map_err(|e| format!("initial L2 dial failed: {e}"))?;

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

    // Send 40 KiB over L2 to organically trigger FreezeDetectingTunnel.
    let trigger_payload = vec![0x5Au8; 40 * 1024];
    let probe_stream = reconnecting
        .open(&echo_addr.to_string())
        .await
        .map_err(|e| format!("open initial stream: {e}"))?;
    let send_fut = async {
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
    let recv_fut = async {
        let mut received = 0usize;
        loop {
            match probe_stream.recv().await {
                Ok(c) if c.is_empty() => return Err(ClientError::ConnectFailed),
                Ok(c) => {
                    received += c.len();
                    if received >= trigger_payload.len() {
                        return Ok(received);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    };
    let (_, recv_outcome) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(send_fut, recv_fut)
    })
    .await
    .map_err(|_| "organic freeze detection timed out".to_string())?;

    match recv_outcome {
        Err(ClientError::Io(io))
            if matches!(io.kind(), ErrorKind::TimedOut | ErrorKind::BrokenPipe) => {}
        other => return Err(format!("expected organic freeze timeout, got {other:?}")),
    }

    let stats_after_freeze = tcp_proxy.stats().snapshot();
    if stats_after_freeze.frozen_16kb_conns != 1 {
        return Err(format!(
            "expected exactly 1 organic L2 freeze before promotion, got {stats_after_freeze:?}"
        ));
    }
    if !cache.is_16kb_cut(&proxy_addr_str) {
        return Err("FreezeDetectingTunnel did not auto-populate cut_16kb".into());
    }
    if cache.recommended_plan(&proxy_addr_str, &parsed) != vec![AegisTier::L3MicroPool] {
        return Err("cache did not promote plan to L3MicroPool".into());
    }

    // ReconnectingTunnel auto-promotes to L3MicroPool and streams 64 KiB cleanly!
    let payload: Vec<u8> = (0usize..(64 * 1024))
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 4)) & 0xFF) as u8)
        .collect();
    tunnel_echo_check(
        reconnecting.as_ref(),
        &echo_addr.to_string(),
        &payload,
        Duration::from_secs(25),
    )
    .await?;

    let snap = tcp_proxy.stats().snapshot();
    drop(reconnecting);
    tcp_proxy.shutdown().await;
    reality.abort();
    echo_task.abort();

    if snap.total_tcp_conns < 7 {
        return Err(format!(
            "expected >= 7 rotated TCP carriers after L3 promotion, got {snap:?}"
        ));
    }
    Ok((
        format!(
            "empty->L3 auto, 64KB intact ({} rotated conns)",
            snap.total_tcp_conns
        ),
        snap,
    ))
}

async fn scenario_idle_stream_negative_control() -> Result<(String, TspuStatsSnapshot), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let idle_srv_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let idle_srv_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let _ = sock.set_nodelay(true);
        tokio::time::sleep(Duration::from_millis(1600)).await;
        if sock.write_all(b"SSH-IDLE-OK\n").await.is_err() {
            return;
        }
        let mut ping = [0u8; 256];
        if sock.read_exact(&mut ping).await.is_err() {
            return;
        }
        // Exceed DEFAULT_FREEZE_STALL_TIMEOUT (4s) while traffic stays <1 KiB.
        tokio::time::sleep(Duration::from_millis(4200)).await;
        if sock.write_all(b"PONG-AFTER-4S\n").await.is_err() {
            return;
        }
        let mut body = vec![0u8; 2048];
        if sock.read_exact(&mut body).await.is_err() {
            return;
        }
        let _ = sock.write_all(&body).await;
        let _ = sock.flush().await;
        let mut drain = [0u8; 16];
        while matches!(sock.read(&mut drain).await, Ok(n) if n > 0) {}
    });

    let reality = spawn_selftest_reality(&["idle.example.com"], None).await?;
    let tcp_proxy = TspuTcpProxy::start(reality.addr, CensorRule::Passthrough)
        .await
        .map_err(|e| e.to_string())?;
    let proxy_addr_str = tcp_proxy.local_addr().to_string();
    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &proxy_addr_str,
        "idle.example.com",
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

    let tunnel = transport
        .dial(&uri, TransportPref::Auto)
        .await
        .map_err(|e| format!("Auto L2 dial: {e}"))?;
    let stream = tunnel
        .open(&idle_srv_addr.to_string())
        .await
        .map_err(|e| format!("open idle stream: {e}"))?;

    async fn read_n(
        stream: &dyn leshiy_client::ProxyStream,
        n: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        tokio::time::timeout(timeout, async {
            let mut out = Vec::with_capacity(n);
            while out.len() < n {
                let c = stream
                    .recv()
                    .await
                    .map_err(|e| format!("idle stream falsely errored: {e}"))?;
                if c.is_empty() {
                    return Err("idle stream closed prematurely".into());
                }
                out.extend_from_slice(&c);
            }
            Ok(out)
        })
        .await
        .map_err(|_| "idle stream read timed out".to_string())?
    }

    let banner = read_n(stream.as_ref(), 12, Duration::from_secs(5)).await?;
    if banner != b"SSH-IDLE-OK\n" {
        return Err("banner mismatch".into());
    }
    stream
        .send(Bytes::from(vec![0x11u8; 256]))
        .await
        .map_err(|e| format!("send keepalive: {e}"))?;
    let pong = read_n(stream.as_ref(), 14, Duration::from_secs(7)).await?;
    if pong != b"PONG-AFTER-4S\n" {
        return Err("keepalive pong mismatch".into());
    }
    let payload = vec![0x33u8; 2048];
    stream
        .send(Bytes::from(payload.clone()))
        .await
        .map_err(|e| format!("send post-idle data: {e}"))?;
    let echoed = read_n(stream.as_ref(), payload.len(), Duration::from_secs(5)).await?;
    if echoed != payload {
        return Err("post-idle echo mismatch".into());
    }

    let false_triggered = cache.is_16kb_cut(&proxy_addr_str);
    let snap = tcp_proxy.stats().snapshot();
    drop(stream);
    drop(tunnel);
    tcp_proxy.shutdown().await;
    reality.abort();
    idle_srv_task.abort();

    if false_triggered {
        return Err("FreezeDetectingTunnel falsely triggered on idle stream".into());
    }
    Ok((
        "idle 1.6s+4.2s + 2KB echo OK, 0 false triggers".into(),
        snap,
    ))
}

async fn scenario_network_isolation_control() -> Result<(String, TspuStatsSnapshot), String> {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let reality = spawn_selftest_reality(&["iso.example.com"], None).await?;
    let tcp_proxy = TspuTcpProxy::start(reality.addr, CensorRule::Passthrough)
        .await
        .map_err(|e| e.to_string())?;

    let (certs, key) = self_signed_cert();
    let pin = cert_sha256(certs[0].as_ref());
    let q_ep = server_endpoint("127.0.0.1:0".parse().expect("addr"), certs, key)
        .map_err(|e| format!("quic server_endpoint: {e}"))?;
    let q_addr = q_ep.local_addr().map_err(|e| e.to_string())?;
    let q_task = tokio::spawn(serve_quic_on_endpoint(
        q_ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([reality.short_id])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
    ));
    let udp_proxy = TspuUdpProxy::start(q_addr, CensorRule::UdpBlackout)
        .await
        .map_err(|e| e.to_string())?;

    let tcp_addr_str = tcp_proxy.local_addr().to_string();
    let qep = QuicEndpoint {
        addr: udp_proxy.local_addr().to_string(),
        sni: "example.test".into(),
        cert_sha256: Some(pin),
    };
    let uri = format_reality_uri_aegis(
        &reality.public_key,
        &tcp_addr_str,
        "iso.example.com",
        &reality.short_id,
        &AegisUriOptions {
            quic: Some(&qep),
            ..Default::default()
        },
    );

    let cache = Arc::new(NetworkProfileCache::new());
    let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10)));
    let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

    // Network A (mobile): UDP blackholed -> single staggered L2 win sets short udp_uncertain
    // (NOT 10-min udp_dead) and falls back cleanly to L2 TCP.
    cache.set_network(Some("selftest-mobile-a"));
    let mob_tun = tokio::time::timeout(
        Duration::from_secs(10),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .map_err(|_| "mobile Auto dial timed out".to_string())?
    .map_err(|e| format!("mobile Auto dial failed: {e}"))?;
    if !cache.is_udp_uncertain(&tcp_addr_str) || cache.is_udp_dead(&tcp_addr_str) {
        return Err(
            "Network A single staggered win should mark udp_uncertain (not 10-min udp_dead)".into(),
        );
    }
    tunnel_echo_check(
        mob_tun.as_ref(),
        &echo_addr.to_string(),
        b"net-a-l2-ok",
        Duration::from_secs(5),
    )
    .await?;
    drop(mob_tun);

    // Confirmed L1 timeout on Network A (stagger_delay > 3s QUIC_AUTO_TIMEOUT) marks 10-min udp_dead.
    let confirmed_transport = transport.clone().with_dial_budget(DialBudget {
        total: Duration::from_secs(8),
        stagger_delay: Duration::from_secs(4),
        max_concurrent: 2,
    });
    let confirmed_mob = tokio::time::timeout(
        Duration::from_secs(10),
        confirmed_transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .map_err(|_| "mobile confirmed timeout dial timed out".to_string())?
    .map_err(|e| format!("mobile confirmed timeout dial failed: {e}"))?;
    if !cache.is_udp_dead(&tcp_addr_str) {
        return Err("Network A did not mark udp_dead after confirmed L1 timeout".into());
    }
    drop(confirmed_mob);

    // Switch to Network B (Wi-Fi) with open UDP -> must connect on L1 QUICv2 (0 TCP conns!).
    udp_proxy.set_rule(CensorRule::Passthrough);
    udp_proxy.stats().reset();
    tcp_proxy.stats().reset();
    cache.on_network_changed(Some("selftest-wifi-b"));
    if cache.is_udp_dead(&tcp_addr_str) || cache.is_udp_uncertain(&tcp_addr_str) {
        return Err("Network B was poisoned by Network A UDP mark".into());
    }

    let wifi_tun = tokio::time::timeout(
        Duration::from_secs(6),
        transport.dial(&uri, TransportPref::Auto),
    )
    .await
    .map_err(|_| "Wi-Fi Auto dial timed out".to_string())?
    .map_err(|e| format!("Wi-Fi Auto L1 QUIC dial failed: {e}"))?;
    tunnel_echo_check(
        wifi_tun.as_ref(),
        &echo_addr.to_string(),
        b"net-b-l1-quic-ok",
        Duration::from_secs(5),
    )
    .await?;
    drop(wifi_tun);

    let wifi_tcp_conns = tcp_proxy.stats().snapshot().total_tcp_conns;
    let wifi_udp_snap = udp_proxy.stats().snapshot();

    cache.set_network(Some("selftest-mobile-a"));
    let mob_still_dead = cache.is_udp_dead(&tcp_addr_str);

    q_ep.close(0u32.into(), b"done");
    q_task.abort();
    udp_proxy.shutdown().await;
    tcp_proxy.shutdown().await;
    reality.abort();
    echo_task.abort();

    if wifi_tcp_conns != 0 || wifi_udp_snap.total_udp_packets == 0 || !mob_still_dead {
        return Err(format!(
            "isolation violated: wifi_tcp={wifi_tcp_conns}, wifi_udp={}, mob_still_dead={mob_still_dead}",
            wifi_udp_snap.total_udp_packets
        ));
    }
    Ok((
        format!(
            "NetA udp_uncertain/dead, NetB L1 QUIC ({} UDP, 0 TCP)",
            wifi_udp_snap.total_udp_packets
        ),
        wifi_udp_snap,
    ))
}

#[derive(Default)]
struct SelftestKillSwitch {
    killed: AtomicBool,
    wakers: Mutex<Vec<std::task::Waker>>,
}

impl SelftestKillSwitch {
    fn kill(&self) {
        self.killed.store(true, Ordering::Release);
        let wakers = std::mem::take(&mut *self.wakers.lock().unwrap_or_else(|e| e.into_inner()));
        for w in wakers {
            w.wake();
        }
    }

    fn is_killed(&self) -> bool {
        self.killed.load(Ordering::Acquire)
    }

    fn register(&self, waker: &std::task::Waker) {
        self.wakers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(waker.clone());
    }
}

struct SelftestKillableTcp {
    inner: TcpStream,
    switch: Arc<SelftestKillSwitch>,
}

impl tokio::io::AsyncRead for SelftestKillableTcp {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.switch.is_killed() {
            let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
            return std::task::Poll::Ready(Err(std::io::Error::new(
                ErrorKind::ConnectionReset,
                "server killed",
            )));
        }
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Pending => {
                self.switch.register(cx.waker());
                if self.switch.is_killed() {
                    let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        ErrorKind::ConnectionReset,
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

impl tokio::io::AsyncWrite for SelftestKillableTcp {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.switch.is_killed() {
            let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
            return std::task::Poll::Ready(Err(std::io::Error::new(
                ErrorKind::ConnectionReset,
                "server killed",
            )));
        }
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
            std::task::Poll::Pending => {
                self.switch.register(cx.waker());
                if self.switch.is_killed() {
                    let _ = SockRef::from(&self.inner).set_linger(Some(Duration::ZERO));
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        ErrorKind::ConnectionReset,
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
                ErrorKind::ConnectionReset,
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

struct AbortableSelftestReality {
    addr: SocketAddr,
    public_key: [u8; 32],
    short_id: [u8; 8],
    accepted: Arc<AtomicUsize>,
    kill_switch: Arc<SelftestKillSwitch>,
    shutdown_tx: watch::Sender<bool>,
    server_task: JoinHandle<()>,
    dest_task: JoinHandle<()>,
}

impl AbortableSelftestReality {
    async fn kill(self) {
        self.kill_switch.kill();
        let _ = self.shutdown_tx.send(true);
        let _ = self.server_task.await;
        self.dest_task.abort();
    }
}

async fn spawn_abortable_selftest_reality(
    bind_addr: SocketAddr,
    sni: &str,
    server_static: [u8; 32],
    short_id: [u8; 8],
) -> Result<AbortableSelftestReality, String> {
    let (dest, dest_task) = spawn_selftest_rustls_dest(&[sni]).await?;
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
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("bind reality listener {bind_addr}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    let kill_switch = Arc::new(SelftestKillSwitch::default());
    let kill_switch_srv = Arc::clone(&kill_switch);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let server_task = tokio::spawn(async move {
        let store: Arc<dyn leshiy_reality::user::UserStore> = Arc::new(
            InMemoryUserStore::from_short_ids(scfg.short_ids.iter().copied()),
        );
        let egress: Arc<dyn leshiy_reality::Egress> = Arc::new(DirectEgress::allowing_private());
        let replay = Arc::new(ReplayGuard::new(scfg.max_time_diff.saturating_mul(2)));
        let options = RealityServerOptions::new();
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
                    let killable = SelftestKillableTcp {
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

    Ok(AbortableSelftestReality {
        addr,
        public_key,
        short_id,
        accepted,
        kill_switch,
        shutdown_tx,
        server_task,
        dest_task,
    })
}

async fn scenario_live_cm_race_failover() -> Result<(String, TspuStatsSnapshot), String> {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;

    let server_a = spawn_abortable_selftest_reality(
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 0)),
        "cm-a.example.com",
        [0x51u8; 32],
        [0xC1; 8],
    )
    .await?;
    let server_b = spawn_abortable_selftest_reality(
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0)),
        "cm-b.example.com",
        [0x52u8; 32],
        [0xC2; 8],
    )
    .await?;

    let udp_sink = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let udp_blackhole = TspuUdpProxy::start(
        udp_sink.local_addr().map_err(|e| e.to_string())?,
        CensorRule::UdpBlackout,
    )
    .await
    .map_err(|e| e.to_string())?;

    let qep_a = QuicEndpoint {
        addr: udp_blackhole.local_addr().to_string(),
        sni: "cm-a.example.com".into(),
        cert_sha256: Some([0xCDu8; 32]),
    };
    let uri_a = format_reality_uri_aegis(
        &server_a.public_key,
        &server_a.addr.to_string(),
        "cm-a.example.com",
        &server_a.short_id,
        &AegisUriOptions {
            quic: Some(&qep_a),
            fingerprint: Some("chrome_classic"),
            desync: Some("off"),
            ..Default::default()
        },
    );
    let uri_b = format_reality_uri_aegis(
        &server_b.public_key,
        &server_b.addr.to_string(),
        "cm-b.example.com",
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

    // Phase 1: ConnectionManager staggered race beats UDP blackhole in < 2.0s.
    let race_start = Instant::now();
    let seed_a = transport
        .dial(&uri_a, TransportPref::Auto)
        .await
        .map_err(|e| format!("Auto CM race dial failed: {e}"))?;
    let race_ms = race_start.elapsed().as_millis();
    if race_start.elapsed() >= Duration::from_secs(2) {
        return Err(format!(
            "CM race took {race_ms}ms (>= 2000ms sequential threshold)"
        ));
    }
    if seed_a.remote_addr() != Some(server_a.addr) {
        return Err(format!(
            "expected remote_addr {}, got {:?}",
            server_a.addr,
            seed_a.remote_addr()
        ));
    }

    // Phase 2: Wrap in FailoverPool + ReconnectingTunnel, verify Server A echo, then kill A.
    let pool = Arc::new(
        FailoverPool::new(
            vec![
                FailoverCandidate::new("amsterdam", "Amsterdam", uri_a).with_country("NL"),
                FailoverCandidate::new("tokyo", "Tokyo", uri_b).with_country("JP"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        )
        .with_decision_log(Arc::clone(&decision_log)),
    );
    let tunnel = ReconnectingTunnel::spawn_with_failover(
        transport,
        Arc::clone(&pool),
        TransportPref::Auto,
        "amsterdam",
        Arc::from(seed_a),
        ReconnectParams {
            base: Duration::from_millis(30),
            max: Duration::from_millis(120),
            hold: Duration::from_secs(6),
        },
        Arc::new(Notify::new()),
    );
    let mut server_ip_rx = tunnel.subscribe_server_ip();
    tunnel_echo_check(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        b"selftest-server-a-live-ok",
        Duration::from_secs(4),
    )
    .await?;

    // Kill Server A -> ReconnectingTunnel + EndpointSelector auto-fails over to Server B!
    // server_ip_rx announces Server B pre-dial to unblock Strict Kill Switch routes first.
    server_a.kill().await;
    tokio::time::timeout(
        Duration::from_secs(6),
        server_ip_rx.wait_for(|ip| *ip == Some(server_b.addr.ip())),
    )
    .await
    .map_err(|_| "timed out awaiting failover IP update to Server B".to_string())?
    .map_err(|_| "server_ip watch channel closed unexpectedly".to_string())?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tunnel.active_server_id().as_deref() != Some("tokyo")
        || tunnel.remote_addr() != Some(server_b.addr)
    {
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "expected active_server_id='tokyo' (remote={}), got {:?} ({:?})",
                server_b.addr,
                tunnel.active_server_id(),
                tunnel.remote_addr()
            ));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    tunnel_echo_check(
        tunnel.as_ref(),
        &echo_addr.to_string(),
        b"selftest-server-b-failover-ok",
        Duration::from_secs(5),
    )
    .await?;

    let log_events = pool.decision_log_snapshot(30);
    let has_failover = log_events.iter().any(|e| {
        e.reason_code == "failover_connected"
            && e.server_id.as_deref() == Some("tokyo")
            && e.previous_server_id.as_deref() == Some("amsterdam")
    });
    let server_b_hits = server_b.accepted.load(Ordering::Relaxed);
    let udp_snap = udp_blackhole.stats().snapshot();

    drop(tunnel);
    udp_blackhole.shutdown().await;
    server_b.kill().await;
    echo_task.abort();

    if !has_failover || server_b_hits < 1 || udp_snap.total_udp_packets == 0 {
        return Err(format!(
            "missing failover proof: has_failover={has_failover}, server_b_hits={server_b_hits}, udp_pkts={}",
            udp_snap.total_udp_packets
        ));
    }

    Ok((
        format!(
            "CM race {race_ms}ms + A->B failover ({} log evs)",
            log_events.len()
        ),
        udp_snap,
    ))
}

struct SelftestLiveCarrier {
    client_port: u16,
    kill_tx: watch::Sender<bool>,
    relay_task: JoinHandle<()>,
}

impl SelftestLiveCarrier {
    async fn kill(self) {
        let _ = self.kill_tx.send(true);
        let _ = self.relay_task.await;
    }
}

type SelftestNoiseCarrier = (
    SessionReader<TcpStream>,
    SessionWriter<TcpStream>,
    SessionReader<TcpStream>,
    SessionWriter<TcpStream>,
    SelftestLiveCarrier,
);

async fn open_selftest_tcp_noise_carrier(
    srv_listener: &TcpListener,
    server_pub: &[u8],
    server_priv: &[u8],
    client_priv: &[u8],
) -> Result<SelftestNoiseCarrier, String> {
    let srv_addr = srv_listener.local_addr().map_err(|e| e.to_string())?;
    let relay_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let relay_addr = relay_listener.local_addr().map_err(|e| e.to_string())?;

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
        let _ = SockRef::from(&c_side).set_linger(Some(Duration::ZERO));
        let _ = SockRef::from(&s_side).set_linger(Some(Duration::ZERO));
        tokio::select! {
            biased;
            _ = kill_rx.wait_for(|&k| k) => {}
            _ = tokio::io::copy_bidirectional(&mut c_side, &mut s_side) => {}
        }
    });

    let (c_res, s_res) = tokio::join!(TcpStream::connect(relay_addr), srv_listener.accept());
    let client_sock = c_res.map_err(|e| format!("carrier connect: {e}"))?;
    let (server_sock, _) = s_res.map_err(|e| format!("carrier accept: {e}"))?;
    let _ = client_sock.set_nodelay(true);
    let _ = server_sock.set_nodelay(true);
    let client_port = client_sock.local_addr().map_err(|e| e.to_string())?.port();

    let (c_sess, s_sess) = tokio::join!(
        Session::connect(client_sock, server_pub, client_priv, PROTOCOL_MAJOR),
        Session::accept(server_sock, server_priv, PROTOCOL_MAJOR),
    );
    let (c_r, c_w) = c_sess
        .map_err(|e| format!("client Noise: {e}"))?
        .into_halves();
    let (s_r, s_w) = s_sess
        .map_err(|e| format!("server Noise: {e}"))?
        .into_halves();
    Ok((
        c_r,
        c_w,
        s_r,
        s_w,
        SelftestLiveCarrier {
            client_port,
            kill_tx,
            relay_task,
        },
    ))
}

async fn read_exact_selftest_mux(
    stream: &leshiy_core::mux::Stream,
    expected_len: usize,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    tokio::time::timeout(timeout, async {
        let mut buf = Vec::with_capacity(expected_len);
        while buf.len() < expected_len {
            let chunk = stream
                .recv()
                .await
                .map_err(|e| format!("stream broke across carrier roam: {e}"))?;
            if chunk.is_empty() {
                return Err(format!(
                    "premature stream EOF after {}/{expected_len} bytes",
                    buf.len()
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    })
    .await
    .map_err(|_| "timed out reading from long-lived stream".to_string())?
}

async fn scenario_live_10x_stream_roam() -> Result<(String, TspuStatsSnapshot), String> {
    let (echo_addr, echo_task) = spawn_tcp_echo().await;
    let srv_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;

    let server_kp = generate_keypair().map_err(|e| e.to_string())?;
    let client_kp = generate_keypair().map_err(|e| e.to_string())?;
    let session_id = SessionId::generate();
    let user_short_id = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
    let resume_key = derive_resume_key(&[0x7Au8; 32], &user_short_id, session_id);

    let registry = Arc::new(SessionRegistry::from_resource_profile(
        ResourceProfile::SmallVps,
    ));

    let (c_r0, c_w0, s_r0, s_w0, mut active_carrier) = open_selftest_tcp_noise_carrier(
        &srv_listener,
        &server_kp.public,
        &server_kp.private,
        &client_kp.private,
    )
    .await?;
    let mut distinct_ports = HashSet::new();
    distinct_ports.insert(active_carrier.client_port);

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

    registry
        .try_register(session_id, user_short_id, s_ctrl.clone())
        .map_err(|e| format!("register session: {e}"))?;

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
    .map_err(|e| format!("start Mux: {e}"))?;
    let c_closed = c_mux.closed_receiver();
    let s_closed = s_mux.closed_receiver();

    let server_relay = tokio::spawn(async move {
        let Ok(mux_stream) = s_mux.accept().await else {
            return;
        };
        let Ok(target_sock) = TcpStream::connect(&mux_stream.target).await else {
            return;
        };
        let _ = target_sock.set_nodelay(true);
        let (mut tr, mut tw) = target_sock.into_split();
        let mux_stream = Arc::new(mux_stream);
        let up = Arc::clone(&mux_stream);
        let down = Arc::clone(&mux_stream);
        let upload = async move {
            while let Ok(chunk) = up.recv().await {
                if chunk.is_empty() || tw.write_all(&chunk).await.is_err() {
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
                        if down.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            break;
                        }
                    }
                }
            }
        };
        let _ = tokio::join!(upload, download);
    });

    // Single long-lived SSH stream — NEVER re-opened across all 10 real carrier roams.
    let ssh_stream = c_mux
        .open(&echo_addr.to_string())
        .await
        .map_err(|e| format!("open single stream: {e}"))?;

    let mut c_state_rx = c_ctrl.state_receiver();
    let mut s_state_rx = s_ctrl.state_receiver();
    let mut stale_tickets: Vec<ReapTicket> = Vec::with_capacity(10);
    let mut total_bytes: usize = 0;

    for roam in 1..=10u32 {
        let cmd = format!("cmd-{roam}:ssh-live-roam-epoch-{}\n", roam - 1);
        ssh_stream
            .send(Bytes::copy_from_slice(cmd.as_bytes()))
            .await
            .map_err(|e| format!("roam {roam} send: {e}"))?;
        let got = read_exact_selftest_mux(&ssh_stream, cmd.len(), Duration::from_secs(4)).await?;
        if got != cmd.as_bytes() {
            return Err(format!("roam {roam} interactive echo mismatch"));
        }
        total_bytes += got.len();

        // Mid-flight transfer right across carrier RST on roams 3, 6, 9.
        let mid_before: Option<Vec<u8>> = if roam % 3 == 0 {
            let bulk: Vec<u8> = (0usize..4096)
                .map(|j| ((roam as usize * 37 + j * 13) & 0xFF) as u8)
                .collect();
            for chunk in bulk.chunks(2048) {
                ssh_stream
                    .send(Bytes::copy_from_slice(chunk))
                    .await
                    .map_err(|e| format!("roam {roam} mid-flight send: {e}"))?;
            }
            Some(bulk)
        } else {
            None
        };

        // Hard TCP RST kill of active carrier.
        active_carrier.kill().await;
        tokio::time::timeout(
            Duration::from_secs(3),
            c_state_rx.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .map_err(|_| format!("roam {roam}: client did not enter WaitingForCarrier"))?
        .map_err(|_| "client state channel closed".to_string())?;
        tokio::time::timeout(
            Duration::from_secs(3),
            s_state_rx.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .map_err(|_| format!("roam {roam}: server did not enter WaitingForCarrier"))?
        .map_err(|_| "server state channel closed".to_string())?;

        if *c_closed.borrow() || *s_closed.borrow() {
            return Err(format!("roam {roam}: Mux closed during carrier drop"));
        }

        // Qeli Active -> Detached + OrphanLimiter admission + ReapTicket minting.
        let ticket = registry
            .detach_session(&session_id, s_ctrl.buffered_bytes())
            .map_err(|e| format!("roam {roam} detach_session: {e}"))?;

        // Brand-new real TCP carrier with fresh ephemeral source port.
        let (c_r_new, c_w_new, mut s_r_new, s_w_new, next_carrier) =
            open_selftest_tcp_noise_carrier(
                &srv_listener,
                &server_kp.public,
                &server_kp.private,
                &client_kp.private,
            )
            .await?;
        distinct_ports.insert(next_carrier.client_port);
        active_carrier = next_carrier;

        let client_swap = tokio::spawn({
            let c_ctrl = c_ctrl.clone();
            async move { c_ctrl.swap_carrier(c_r_new, c_w_new).await }
        });
        let resume_frame = tokio::time::timeout(Duration::from_secs(3), s_r_new.read_frame())
            .await
            .map_err(|_| format!("roam {roam}: timed out reading Resume frame"))?
            .map_err(|e| format!("roam {roam}: read Resume frame: {e}"))?;
        if base_type(resume_frame.ftype) != FrameType::Resume as u8 {
            return Err(format!("roam {roam}: expected Resume frame"));
        }
        let token = ResumeToken::decode(&resume_frame.payload).map_err(|e| e.to_string())?;
        if !token.verify(&resume_key) {
            return Err(format!("roam {roam}: ResumeToken HMAC failed"));
        }

        let (reservation, ctrl) = registry
            .begin_resume_session(&token.session_id, &user_short_id, u64::from(token.epoch))
            .map_err(|e| format!("roam {roam} begin_resume_session: {e}"))?;
        ctrl.accept_resumed_carrier(s_r_new, s_w_new, token)
            .await
            .map_err(|e| format!("roam {roam} accept_resumed_carrier: {e}"))?;
        registry
            .commit_resume_session(reservation)
            .map_err(|e| format!("roam {roam} commit_resume_session: {e}"))?;
        client_swap
            .await
            .map_err(|e| format!("roam {roam} swap join: {e}"))?
            .map_err(|e| format!("roam {roam} swap_carrier: {e}"))?;

        if registry.try_reap_session(ticket) {
            return Err(format!("roam {roam}: stale ReapTicket reaped live session"));
        }
        if registry.active_orphans() != 0 {
            return Err(format!(
                "roam {roam}: orphan leaked ({})",
                registry.active_orphans()
            ));
        }
        stale_tickets.push(ticket);

        if let Some(before) = mid_before {
            let after: Vec<u8> = (0usize..4096)
                .map(|j| ((roam as usize * 53 + j * 11) & 0xFF) as u8)
                .collect();
            for chunk in after.chunks(2048) {
                ssh_stream
                    .send(Bytes::copy_from_slice(chunk))
                    .await
                    .map_err(|e| format!("roam {roam} post-swap send: {e}"))?;
            }
            let mut expected = Vec::with_capacity(before.len() + after.len());
            expected.extend_from_slice(&before);
            expected.extend_from_slice(&after);
            let got_mid =
                read_exact_selftest_mux(&ssh_stream, expected.len(), Duration::from_secs(5))
                    .await?;
            if got_mid != expected {
                return Err(format!("roam {roam}: mid-flight bulk integrity mismatch"));
            }
            total_bytes += got_mid.len();
        }
    }

    // Final echo on the EXACT SAME single stream + replay all 10 stale tickets.
    let final_msg = b"cmd-final:10x-roam-intact\n";
    ssh_stream
        .send(Bytes::from_static(final_msg))
        .await
        .map_err(|e| format!("final send: {e}"))?;
    let final_got =
        read_exact_selftest_mux(&ssh_stream, final_msg.len(), Duration::from_secs(4)).await?;
    if final_got.as_slice() != final_msg {
        return Err("final post-10x-roam echo mismatch".into());
    }
    total_bytes += final_got.len();

    for ticket in stale_tickets {
        if registry.try_reap_session(ticket) {
            return Err("historical stale ReapTicket unexpectedly reaped session".into());
        }
    }

    let final_epoch = c_ctrl.epoch();
    let final_orphans = registry.active_orphans();
    let final_state = registry.lifecycle_state(&session_id);

    let _ = ssh_stream.close().await;
    drop(ssh_stream);
    drop(c_mux);
    c_ctrl.close().await;
    s_ctrl.close().await;
    active_carrier.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server_relay).await;
    echo_task.abort();

    if final_epoch < 10 || final_orphans != 0 || final_state != Some(SessionState::Active) {
        return Err(format!(
            "unexpected final roam state: epoch={final_epoch}, orphans={final_orphans}, state={final_state:?}"
        ));
    }
    if distinct_ports.len() < 10 {
        return Err(format!(
            "expected >= 10 distinct TCP source ports, got {}",
            distinct_ports.len()
        ));
    }

    Ok((
        format!("1 stream, 10 roams (epoch {final_epoch}, 0 orphans, {total_bytes}B)"),
        TspuStatsSnapshot::default(),
    ))
}
