//! Built-in end-to-end self-test suite exercising all 7 adversarial TSPU 2026
//! censorship modes plus `Aparecium` active TLS probing on loopback sockets.

use crate::probe::probe_tls_server_flight;
use crate::proxy::{TspuDnsProxy, TspuTcpProxy, TspuUdpProxy};
use crate::rules::{CensorRule, TspuStatsSnapshot};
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
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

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

/// Run all 7 TSPU 2026 scenarios plus the `Aparecium` active TLS probe check.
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
    out.push_str("┌───────────────────────────────┬──────────────────────┬────────┬─────────┬───────────────────────────────────────────────────┐\n");
    out.push_str("│ Scenario                      │ TSPU Mode            │ Status │ Time    │ Details                                           │\n");
    out.push_str("├───────────────────────────────┼──────────────────────┼────────┼─────────┼───────────────────────────────────────────────────┤\n");
    for r in results {
        let status = if r.passed { "PASS" } else { "FAIL" };
        let time = format!("{}ms", r.elapsed_ms);
        let details = truncate_display(&r.summary, 49);
        out.push_str(&format!(
            "│ {:<29} │ {:<20} │ {:<6} │ {:>7} │ {:<49} │\n",
            truncate_display(r.id, 29),
            truncate_display(r.mode, 20),
            status,
            time,
            details
        ));
    }
    out.push_str("└───────────────────────────────┴──────────────────────┴────────┴─────────┴───────────────────────────────────────────────────┘\n");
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
