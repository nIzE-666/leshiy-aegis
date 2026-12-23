#![forbid(unsafe_code)]
//! Phase 07: Quinn `Connection::stats()` snapshots/deltas, server tunnel wait timings,
//! pre/post-wrap `SO_RCVBUF`/`SO_SNDBUF` readback, and controlled UDP error audit
//! (`AEGIS-FIX-PLAN-RU.md` §7.2 & §8).

use bytes::Bytes;
use leshiy_client::Tunnel as _;
use leshiy_client::adapter::quic::QuicTunnel;
use leshiy_core::handshake::{PROTOCOL_MAJOR, generate_keypair};
use leshiy_core::mux::{Mux, MuxOptions, Role};
use leshiy_core::session::Session;
use leshiy_core::version::{
    CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, CAP_QOS_VIP, Hello,
};
use leshiy_quic::client::connect_quic_with_tuning;
use leshiy_quic::endpoint::{
    CertVerification, QuicTransportProfile, QuicTuningConfig, cert_sha256,
    server_endpoint_with_tuning,
};
use leshiy_quic::masquerade::Masquerade;
use leshiy_quic::server::serve_quic_on_endpoint_with_telemetry;
use leshiy_quic::stats::QuicServerTelemetry;
use leshiy_reality::egress::{DirectEgress, Egress};
use leshiy_reality::user::{InMemoryUserStore, User, UserStore};
use leshiy_tspu_lab::diag_harness::{
    DeterministicPattern, LinkEmulationConfig, PipelinedTcpProxy, PipelinedUdpProxy,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn self_signed_cert() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    [u8; 32],
) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["quic-audit.test".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let pin = cert_sha256(cert_der.as_ref());
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
    (vec![cert_der], key_der, pin)
}

fn read_sysctl(path: &str) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

#[derive(Clone, Copy, Debug, Default)]
struct UdpSnmpCounters {
    in_datagrams: u64,
    no_ports: u64,
    in_errors: u64,
    out_datagrams: u64,
    rcvbuf_errors: u64,
    sndbuf_errors: u64,
}

impl UdpSnmpCounters {
    fn delta_since(self, earlier: Self) -> Self {
        Self {
            in_datagrams: self.in_datagrams.saturating_sub(earlier.in_datagrams),
            no_ports: self.no_ports.saturating_sub(earlier.no_ports),
            in_errors: self.in_errors.saturating_sub(earlier.in_errors),
            out_datagrams: self.out_datagrams.saturating_sub(earlier.out_datagrams),
            rcvbuf_errors: self.rcvbuf_errors.saturating_sub(earlier.rcvbuf_errors),
            sndbuf_errors: self.sndbuf_errors.saturating_sub(earlier.sndbuf_errors),
        }
    }
}

fn read_udp_snmp() -> Option<UdpSnmpCounters> {
    let content = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut lines = content.lines().filter(|l| l.starts_with("Udp:"));
    let header: Vec<&str> = lines.next()?.split_whitespace().collect();
    let values: Vec<&str> = lines.next()?.split_whitespace().collect();
    if header.len() != values.len() {
        return None;
    }
    let map: HashMap<&str, u64> = header
        .into_iter()
        .zip(values)
        .skip(1)
        .filter_map(|(k, v)| Some((k, v.parse::<u64>().ok()?)))
        .collect();
    Some(UdpSnmpCounters {
        in_datagrams: *map.get("InDatagrams").unwrap_or(&0),
        no_ports: *map.get("NoPorts").unwrap_or(&0),
        in_errors: *map.get("InErrors").unwrap_or(&0),
        out_datagrams: *map.get("OutDatagrams").unwrap_or(&0),
        rcvbuf_errors: *map.get("RcvbufErrors").unwrap_or(&0),
        sndbuf_errors: *map.get("SndbufErrors").unwrap_or(&0),
    })
}

/// Inspect local loopback UDP socket drop counter (`skmem` last field `d<N>`) via `ss -u -a -n -m`
/// filtered locally to the given `port` (never logs raw host IP tables or unrelated processes).
fn inspect_ss_udp_drops_for_port(port: u16) -> Option<u64> {
    let out = std::process::Command::new("ss")
        .args(["-u", "-a", "-n", "-m"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let needle = format!(":{port}");
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains(&needle) {
            // `skmem:(r...,rb...,t...,tb...,f...,w...,o...,bl...,d<N>)` is typically on the next line.
            let check = lines
                .get(i + 1)
                .filter(|next| next.contains("skmem:"))
                .copied()
                .unwrap_or(line);
            if let Some(pos) = check.find(",d") {
                let tail = &check[pos + 2..];
                let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(drops) = digits.parse::<u64>() {
                    return Some(drops);
                }
            }
        }
    }
    None
}

async fn spawn_byte_stream_target(download_bytes: usize, upload_expect_bytes: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut mode = [0u8; 1];
                if sock.read_exact(&mut mode).await.is_err() {
                    return;
                }
                if mode[0] == b'D' {
                    let pat = DeterministicPattern::new(0x0707_D001);
                    let mut sent = 0usize;
                    while sent < download_bytes {
                        let n = (64 * 1024).min(download_bytes - sent);
                        let buf = pat.generate(sent as u64, n);
                        if sock.write_all(&buf).await.is_err() {
                            return;
                        }
                        sent += n;
                    }
                    let _ = sock.shutdown().await;
                } else if mode[0] == b'U' {
                    let mut verifier = DeterministicPattern::new(0x0707_0002).verifier();
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => verifier.feed(&buf[..n]),
                            Err(_) => return,
                        }
                    }
                    let ok = verifier.finish(upload_expect_bytes as u64).is_ok();
                    let _ = sock.write_all(if ok { b"OK" } else { b"ER" }).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    addr
}

static AUDIT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn phase07_quic_stats_deltas_wait_timings_and_socket_buffer_audit() {
    let _guard = AUDIT_LOCK.lock().await;
    let (certs, key, pin) = self_signed_cert();
    let sid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: sid,
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let egress: Arc<dyn Egress> = Arc::new(DirectEgress::allowing_private());
    let telemetry = Arc::new(QuicServerTelemetry::new());

    // 1. Default Q0 tuning: verify pre/post-wrap SO_RCVBUF / SO_SNDBUF readback.
    let (srv_ep, srv_bufs) = server_endpoint_with_tuning(
        "127.0.0.1:0".parse().unwrap(),
        certs.clone(),
        key.clone_key(),
        QuicTransportProfile::Balanced,
        QuicTuningConfig::default(),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();
    println!(
        "[Phase 07] Q0 server UDP buffers: family_v6={} rcv={:?}->{:?} snd={:?}->{:?}",
        srv_bufs.is_ipv6,
        srv_bufs.effective_recv_before_wrap,
        srv_bufs.effective_recv_after_wrap,
        srv_bufs.effective_send_before_wrap,
        srv_bufs.effective_send_after_wrap,
    );
    assert!(srv_bufs.effective_recv_before_wrap.is_some());
    assert!(srv_bufs.effective_recv_after_wrap.is_some());
    assert!(srv_bufs.effective_send_before_wrap.is_some());
    assert!(srv_bufs.effective_send_after_wrap.is_some());
    assert_eq!(srv_bufs.recv_set_err, None);
    assert_eq!(srv_bufs.send_set_err, None);

    // Also verify requesting 1 MiB, 2 MiB, 4 MiB buffers works and logs real kernel clamping/doubling.
    for req_mb in [1usize, 2, 4] {
        let req_bytes = req_mb * 1024 * 1024;
        let tuning = QuicTuningConfig {
            udp_recv_buffer_size: Some(req_bytes),
            udp_send_buffer_size: Some(req_bytes),
            ..QuicTuningConfig::default()
        };
        let (ep_probe, audit) = server_endpoint_with_tuning(
            "127.0.0.1:0".parse().unwrap(),
            certs.clone(),
            key.clone_key(),
            QuicTransportProfile::Balanced,
            tuning,
        )
        .unwrap();
        println!(
            "[Phase 07] req={}MiB -> before_wrap(r={:?}, s={:?}) after_wrap(r={:?}, s={:?}) errs=({:?}, {:?})",
            req_mb,
            audit.effective_recv_before_wrap,
            audit.effective_send_before_wrap,
            audit.effective_recv_after_wrap,
            audit.effective_send_after_wrap,
            audit.recv_set_err,
            audit.send_set_err,
        );
        assert!(audit.effective_recv_after_wrap.unwrap() > 0);
        assert!(audit.effective_send_after_wrap.unwrap() > 0);
        ep_probe.close(0u32.into(), b"done");
    }

    let srv_ep_task = srv_ep.clone();
    let tel_srv = telemetry.clone();
    let srv_handle = tokio::spawn(async move {
        let _ = serve_quic_on_endpoint_with_telemetry(
            srv_ep_task,
            store,
            Masquerade::Page("ok".into()),
            egress,
            Some(tel_srv),
        )
        .await;
    });

    // 2. Route QUIC over PipelinedUdpProxy at 210 ms RTT (matches §7.1 baseline RTT).
    let udp_proxy = PipelinedUdpProxy::start(
        srv_addr,
        LinkEmulationConfig::with_rtt(Duration::from_millis(210)),
    )
    .await
    .unwrap();

    let payload = 3 * 1024 * 1024usize; // 3 MiB > default 1.25 MB stream_receive_window
    let target_addr = spawn_byte_stream_target(payload, payload).await;

    let conn = connect_quic_with_tuning(
        udp_proxy.local_addr(),
        "quic-audit.test",
        sid,
        CertVerification::Pinned(pin),
        QuicTransportProfile::Balanced,
        QuicTuningConfig::default(),
    )
    .await
    .unwrap();
    let cli_bufs = conn.socket_buffers().clone();
    println!(
        "[Phase 07] Q0 client UDP buffers: rcv={:?}->{:?} snd={:?}->{:?}",
        cli_bufs.effective_recv_before_wrap,
        cli_bufs.effective_recv_after_wrap,
        cli_bufs.effective_send_before_wrap,
        cli_bufs.effective_send_after_wrap,
    );
    assert!(cli_bufs.effective_recv_after_wrap.is_some());
    assert!(cli_bufs.effective_send_after_wrap.is_some());

    let tunnel = QuicTunnel::from_conn(conn);

    // Download 3 MiB: server sends -> client receives (client owns stream_receive_window).
    let cli_before_dl = tunnel.conn().stats_snapshot();
    let t0 = Instant::now();
    let s_dl = tunnel.open(&target_addr.to_string()).await.unwrap();
    s_dl.send(Bytes::from_static(b"D")).await.unwrap();
    s_dl.shutdown_write().await.unwrap();
    let mut dl_ver = DeterministicPattern::new(0x0707_D001).verifier();
    loop {
        let chunk = s_dl.recv().await.unwrap();
        if chunk.is_empty() {
            break;
        }
        dl_ver.feed(&chunk);
    }
    dl_ver.finish(payload as u64).unwrap();
    let dl_dur = t0.elapsed();
    let cli_after_dl = tunnel.conn().stats_snapshot();
    let cli_dl_delta = cli_after_dl.delta_since(&cli_before_dl).unwrap();

    // Give server tunnel a moment to flush telemetry after FIN.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let srv_dl_delta = telemetry
        .last_stream_delta()
        .expect("server must record stream ConnectionStats delta");
    let wait_after_dl = telemetry.wait_snapshot();

    let dl_mbps = (payload as f64 * 8.0) / (dl_dur.as_secs_f64() * 1_000_000.0);
    println!(
        "[Phase 07] Q0 DL 3MiB @210ms: {:.2} Mbps | cli_rx_stream_blocked={} srv_tx_stream_blocked={} cli_tx_max_stream_data={} srv_cwnd={} rtt={}ms mtu={} lost={} | srv_send_data_wait={}ms egress_rd={}ms",
        dl_mbps,
        cli_dl_delta.rx_stream_data_blocked,
        srv_dl_delta.tx_stream_data_blocked,
        cli_dl_delta.tx_max_stream_data,
        srv_dl_delta.end_cwnd,
        srv_dl_delta.end_rtt_us / 1000,
        srv_dl_delta.end_current_mtu,
        srv_dl_delta.lost_packets,
        wait_after_dl.send_data_wait_us / 1000,
        wait_after_dl.egress_read_wait_us / 1000,
    );

    assert!(cli_dl_delta.udp_rx_bytes >= payload as u64);
    assert!(cli_dl_delta.tx_max_stream_data > 0);
    assert!(srv_dl_delta.sent_packets > 0);
    assert!(srv_dl_delta.end_current_mtu >= 1200);
    assert_eq!(wait_after_dl.down_bytes, payload as u64);
    assert_eq!(wait_after_dl.completed_streams, 1);

    // Upload 3 MiB: client sends -> server receives (server owns stream_receive_window).
    let cli_before_ul = tunnel.conn().stats_snapshot();
    let t1 = Instant::now();
    let s_ul = tunnel.open(&target_addr.to_string()).await.unwrap();
    s_ul.send(Bytes::from_static(b"U")).await.unwrap();
    let up_pat = DeterministicPattern::new(0x0707_0002);
    let mut sent = 0usize;
    while sent < payload {
        let n = (32 * 1024).min(payload - sent);
        s_ul.send(Bytes::from(up_pat.generate(sent as u64, n)))
            .await
            .unwrap();
        sent += n;
    }
    s_ul.shutdown_write().await.unwrap();
    let mut resp = Vec::new();
    loop {
        let c = s_ul.recv().await.unwrap();
        if c.is_empty() {
            break;
        }
        resp.extend_from_slice(&c);
    }
    assert_eq!(&resp, b"OK", "server must confirm intact 3 MiB upload");
    let ul_dur = t1.elapsed();
    let cli_after_ul = tunnel.conn().stats_snapshot();
    let cli_ul_delta = cli_after_ul.delta_since(&cli_before_ul).unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let srv_ul_delta = telemetry.last_stream_delta().unwrap();
    let wait_after_ul = telemetry.wait_snapshot();

    let ul_mbps = (payload as f64 * 8.0) / (ul_dur.as_secs_f64() * 1_000_000.0);
    println!(
        "[Phase 07] Q0 UL 3MiB @210ms: {:.2} Mbps | cli_tx_stream_blocked={} srv_rx_stream_blocked={} srv_tx_max_stream_data={} cli_cwnd={} rtt={}ms lost={} | srv_recv_data_wait={}ms egress_wr={}ms",
        ul_mbps,
        cli_ul_delta.tx_stream_data_blocked,
        srv_ul_delta.rx_stream_data_blocked,
        srv_ul_delta.tx_max_stream_data,
        cli_ul_delta.end_cwnd,
        cli_ul_delta.end_rtt_us / 1000,
        cli_ul_delta.lost_packets,
        wait_after_ul.recv_data_wait_us / 1000,
        wait_after_ul.egress_write_wait_us / 1000,
    );
    // Cumulative up_bytes across both streams: 1-byte "D" trigger + 1-byte "U" trigger + payload.
    assert_eq!(wait_after_ul.up_bytes, (payload + 2) as u64);

    // 3. Reconnect (second connection) MUST produce a different stable_id -> delta_since returns None.
    let conn2 = connect_quic_with_tuning(
        udp_proxy.local_addr(),
        "quic-audit.test",
        sid,
        CertVerification::Pinned(pin),
        QuicTransportProfile::Balanced,
        QuicTuningConfig::default(),
    )
    .await
    .unwrap();
    let snap2 = conn2.stats_snapshot();
    assert_ne!(snap2.stable_id, cli_after_ul.stable_id);
    assert!(
        snap2.delta_since(&cli_after_ul).is_none(),
        "delta across different Quinn connections must return None"
    );

    drop(conn2);
    drop(tunnel);
    srv_ep.close(0u32.into(), b"done");
    udp_proxy.shutdown().await;
    srv_handle.abort();
}

/// Phase 07 §8: Controlled local Linux VM audit of `/proc/net/snmp` UDP counters, kernel
/// `rmem/wmem` limits, and per-socket `ss -u -a -n -m` drop counters across both interval orders:
/// `Idle -> L2 -> Idle -> L1` and reversed `L1 -> Idle -> L2 -> Idle`.
#[tokio::test]
async fn phase07_udp_snmp_and_socket_drops_controlled_audit() {
    let _guard = AUDIT_LOCK.lock().await;
    let rmem_def = read_sysctl("/proc/sys/net/core/rmem_default");
    let rmem_max = read_sysctl("/proc/sys/net/core/rmem_max");
    let wmem_def = read_sysctl("/proc/sys/net/core/wmem_default");
    let wmem_max = read_sysctl("/proc/sys/net/core/wmem_max");
    println!(
        "[Phase 07 UDP Audit] kernel limits: rmem_default={rmem_def:?} rmem_max={rmem_max:?} wmem_default={wmem_def:?} wmem_max={wmem_max:?}"
    );

    let (certs, key, pin) = self_signed_cert();
    let sid = [0xAA; 8];
    let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: sid,
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let egress: Arc<dyn Egress> = Arc::new(DirectEgress::allowing_private());
    let (srv_ep, srv_bufs) = server_endpoint_with_tuning(
        "127.0.0.1:0".parse().unwrap(),
        certs,
        key,
        QuicTransportProfile::Balanced,
        QuicTuningConfig::default(),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();
    let srv_port = srv_addr.port();
    let srv_ep_clone = srv_ep.clone();
    let srv_task = tokio::spawn(async move {
        let _ = serve_quic_on_endpoint_with_telemetry(
            srv_ep_clone,
            store,
            Masquerade::Page("ok".into()),
            egress,
            None,
        )
        .await;
    });
    let target_addr = spawn_byte_stream_target(2 * 1024 * 1024, 1).await;

    let run_l1_burst = || async {
        let conn = connect_quic_with_tuning(
            srv_addr,
            "quic-audit.test",
            sid,
            CertVerification::Pinned(pin),
            QuicTransportProfile::Balanced,
            QuicTuningConfig::default(),
        )
        .await
        .unwrap();
        let tunnel = QuicTunnel::from_conn(conn);
        let s = tunnel.open(&target_addr.to_string()).await.unwrap();
        s.send(Bytes::from_static(b"D")).await.unwrap();
        s.shutdown_write().await.unwrap();
        let mut got = 0usize;
        loop {
            let c = s.recv().await.unwrap();
            if c.is_empty() {
                break;
            }
            got += c.len();
        }
        assert_eq!(got, 2 * 1024 * 1024);
        let snap = tunnel.conn().stats_snapshot();
        let ss_drops = inspect_ss_udp_drops_for_port(srv_port);
        drop(tunnel);
        (snap, ss_drops)
    };

    let run_l2_burst = || async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = PipelinedTcpProxy::start(
            addr,
            LinkEmulationConfig::with_rtt(Duration::from_millis(2)),
        )
        .await
        .unwrap();
        let srv_kp = generate_keypair().unwrap();
        let cli_kp = generate_keypair().unwrap();
        let srv_pub = srv_kp.public.clone();
        let hello = Hello::new(
            PROTOCOL_MAJOR,
            PROTOCOL_MAJOR,
            CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_QOS_VIP | CAP_EXTENDED_WINDOW,
        );
        let st = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let sess = Session::accept(tcp, &srv_kp.private, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux =
                Mux::start_with_options(r, w, hello, Role::Server, MuxOptions::aegis_default())
                    .await
                    .unwrap();
            let s = mux.accept().await.unwrap();
            let buf = Bytes::from(vec![0x5Au8; 2 * 1024 * 1024]);
            s.send(buf).await.unwrap();
            s.shutdown_write().await.unwrap();
            let _ = s.close().await;
            drop(s);
            mux
        });
        let tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let sess = Session::connect(tcp, &srv_pub, &cli_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut cmux =
            Mux::start_with_options(r, w, hello, Role::Client, MuxOptions::aegis_default())
                .await
                .unwrap();
        let cs = cmux.open("l2-audit.test:443").await.unwrap();
        let mut got = 0usize;
        while let Some(c) = cs.recv_chunk().await.unwrap() {
            got += c.len();
        }
        assert_eq!(got, 2 * 1024 * 1024);
        drop(cs);
        drop(cmux);
        proxy.shutdown().await;
        let _ = st.await;
    };

    for (order_label, phases) in [
        ("forward", ["idle1", "l2", "idle2", "l1"]),
        ("reverse", ["l1", "idle1", "l2", "idle2"]),
    ] {
        for phase in phases {
            let before = read_udp_snmp().unwrap_or_default();
            let mut ss_drops = None;
            let mut quic_lost = 0u64;
            match phase {
                "idle1" | "idle2" => tokio::time::sleep(Duration::from_millis(200)).await,
                "l2" => run_l2_burst().await,
                "l1" => {
                    let (snap, d) = run_l1_burst().await;
                    quic_lost = snap.lost_packets;
                    ss_drops = d;
                }
                _ => {}
            }
            let after = read_udp_snmp().unwrap_or_default();
            let delta = after.delta_since(before);
            println!(
                "[Phase 07 UDP Audit {order_label}:{phase:5}] snmp_delta(in={} out={} in_err={} rcvbuf_err={} sndbuf_err={}) ss_sock_drops={ss_drops:?} quic_lost={quic_lost}",
                delta.in_datagrams,
                delta.out_datagrams,
                delta.in_errors,
                delta.rcvbuf_errors,
                delta.sndbuf_errors,
            );
            if phase != "l1" {
                assert_eq!(
                    delta.rcvbuf_errors, 0,
                    "idle/L2 interval {order_label}:{phase} must not accumulate UDP RcvbufErrors"
                );
            }
            assert_eq!(
                delta.sndbuf_errors, 0,
                "local loopback {order_label}:{phase} must not fail UDP sends in SndbufErrors"
            );
        }
    }

    assert!(srv_bufs.effective_recv_after_wrap.unwrap() > 0);
    srv_ep.close(0u32.into(), b"done");
    srv_task.abort();
}
