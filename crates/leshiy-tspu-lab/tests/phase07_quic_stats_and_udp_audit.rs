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
use leshiy_quic::stats::{QuicServerTelemetry, UdpSocketBuffers};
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UdpSnmpCounters {
    in_datagrams: Option<u64>,
    no_ports: Option<u64>,
    in_errors: Option<u64>,
    out_datagrams: Option<u64>,
    rcvbuf_errors: Option<u64>,
    sndbuf_errors: Option<u64>,
}

fn sub_opt(after: Option<u64>, before: Option<u64>) -> Option<u64> {
    match (after, before) {
        (Some(a), Some(b)) => Some(a.saturating_sub(b)),
        _ => None,
    }
}

impl UdpSnmpCounters {
    fn delta_since(self, earlier: Self) -> Self {
        Self {
            in_datagrams: sub_opt(self.in_datagrams, earlier.in_datagrams),
            no_ports: sub_opt(self.no_ports, earlier.no_ports),
            in_errors: sub_opt(self.in_errors, earlier.in_errors),
            out_datagrams: sub_opt(self.out_datagrams, earlier.out_datagrams),
            rcvbuf_errors: sub_opt(self.rcvbuf_errors, earlier.rcvbuf_errors),
            sndbuf_errors: sub_opt(self.sndbuf_errors, earlier.sndbuf_errors),
        }
    }
}

fn parse_udp_snmp(content: &str) -> Option<UdpSnmpCounters> {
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
        in_datagrams: map.get("InDatagrams").copied(),
        no_ports: map.get("NoPorts").copied(),
        in_errors: map.get("InErrors").copied(),
        out_datagrams: map.get("OutDatagrams").copied(),
        rcvbuf_errors: map.get("RcvbufErrors").copied(),
        sndbuf_errors: map.get("SndbufErrors").copied(),
    })
}

fn read_udp_snmp() -> Option<UdpSnmpCounters> {
    let content = std::fs::read_to_string("/proc/net/snmp").ok()?;
    parse_udp_snmp(&content)
}

fn extract_skmem_drops(line: &str) -> Option<u64> {
    let start = line.find("skmem:(")?;
    let rest = &line[start + "skmem:(".len()..];
    let end = rest.find(')')?;
    for token in rest[..end].split(',') {
        if let Some(digits) = token.trim().strip_prefix('d')
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            return digits.parse::<u64>().ok();
        }
    }
    None
}

fn parse_ss_udp_drops_for_port(text: &str, port: u16) -> Option<u64> {
    let lines: Vec<&str> = text.lines().collect();
    // `ss -u -a -n -m` normally prints `State Recv-Q Send-Q Local Peer` (local at index 3),
    // while combined modes include a leading `Netid` column (local at index 4).
    let has_netid = lines
        .iter()
        .find(|l| !l.trim().is_empty())
        .is_some_and(|hdr| hdr.trim_start().starts_with("Netid"));
    let local_col_idx = if has_netid { 4 } else { 3 };

    for (i, line) in lines.iter().enumerate() {
        if line.is_empty()
            || line.starts_with(char::is_whitespace)
            || line.starts_with("State")
            || line.starts_with("Netid")
        {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(local_endpoint) = cols.get(local_col_idx) else {
            continue;
        };
        let Some((_local_ip, local_port_str)) = local_endpoint.rsplit_once(':') else {
            continue;
        };
        if local_port_str.parse::<u16>().ok() != Some(port) {
            continue;
        }
        // `skmem:(r...,rb...,t...,tb...,f...,w...,o...,bl...,d<N>)` is typically on the next line.
        let check = lines
            .get(i + 1)
            .filter(|next| next.contains("skmem:("))
            .copied()
            .unwrap_or(line);
        if let Some(drops) = extract_skmem_drops(check) {
            return Some(drops);
        }
    }
    None
}

/// Inspect local loopback UDP socket drop counter (`skmem` last field `d<N>`) via `ss -u -a -n -m`
/// filtered locally to the exact local `port` boundary (never substring or peer column).
fn inspect_ss_udp_drops_for_port(port: u16) -> Option<u64> {
    let out = std::process::Command::new("ss")
        .args(["-u", "-a", "-n", "-m"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ss_udp_drops_for_port(&text, port)
}

/// Verify pre/post-wrap `SO_RCVBUF`/`SO_SNDBUF` `getsockopt` readback consistency (M16).
fn verify_socket_buffer_wrap_consistency(
    audit: &UdpSocketBuffers,
    rmem_max: Option<u64>,
    wmem_max: Option<u64>,
    label: &str,
) -> Result<(), String> {
    if let Some(ref err) = audit.recv_set_err {
        return Err(format!("{label}: SO_RCVBUF set failed: {err}"));
    }
    if let Some(ref err) = audit.send_set_err {
        return Err(format!("{label}: SO_SNDBUF set failed: {err}"));
    }
    let before_r = audit
        .effective_recv_before_wrap
        .ok_or_else(|| format!("{label}: missing effective_recv_before_wrap"))?;
    let after_r = audit
        .effective_recv_after_wrap
        .ok_or_else(|| format!("{label}: missing effective_recv_after_wrap"))?;
    let before_s = audit
        .effective_send_before_wrap
        .ok_or_else(|| format!("{label}: missing effective_send_before_wrap"))?;
    let after_s = audit
        .effective_send_after_wrap
        .ok_or_else(|| format!("{label}: missing effective_send_after_wrap"))?;
    if before_r == 0 || after_r != before_r {
        return Err(format!(
            "{label}: SO_RCVBUF wrap mismatch before={before_r} after={after_r}"
        ));
    }
    if before_s == 0 || after_s != before_s {
        return Err(format!(
            "{label}: SO_SNDBUF wrap mismatch before={before_s} after={after_s}"
        ));
    }
    if let (Some(req_r), Some(max_r)) = (audit.requested_recv, rmem_max) {
        let clamped = req_r.min(max_r as usize);
        let max_doubled = (max_r as usize).saturating_mul(2);
        if after_r < clamped || after_r > max_doubled {
            return Err(format!(
                "{label}: SO_RCVBUF readback {after_r} outside Linux bounds [{clamped}, {max_doubled}] for req={req_r} rmem_max={max_r}"
            ));
        }
    }
    if let (Some(req_s), Some(max_s)) = (audit.requested_send, wmem_max) {
        let clamped = req_s.min(max_s as usize);
        let max_doubled = (max_s as usize).saturating_mul(2);
        if after_s < clamped || after_s > max_doubled {
            return Err(format!(
                "{label}: SO_SNDBUF readback {after_s} outside Linux bounds [{clamped}, {max_doubled}] for req={req_s} wmem_max={max_s}"
            ));
        }
    }
    Ok(())
}

#[test]
fn m16_repro_ss_port_boundary_must_not_match_substring_or_peer_port() {
    let sample = "\
State  Recv-Q Send-Q  Local Address:Port Peer Address:PortProcess
UNCONN 0      0       127.0.0.1:12345    0.0.0.0:*
\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d77)
ESTAB  0      0       127.0.0.1:55555    127.0.0.1:1234
\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d88)
UNCONN 0      0       127.0.0.1:1234     0.0.0.0:*
\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d3)
UNCONN 0      0       [::1]:4321         [::]:*
\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d9)
UNCONN 0      0       127.0.0.1:9999     0.0.0.0:*
\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0)
";
    assert_eq!(
        parse_ss_udp_drops_for_port(sample, 1234),
        Some(3),
        "must match exact local port 1234 (d=3), not :12345 (d=77) or peer :1234 (d=88)"
    );
    assert_eq!(
        parse_ss_udp_drops_for_port(sample, 123),
        None,
        "prefix port 123 must not match :1234 or :12345"
    );
    assert_eq!(parse_ss_udp_drops_for_port(sample, 4321), Some(9));
    assert_eq!(
        parse_ss_udp_drops_for_port(sample, 9999),
        None,
        "missing d<N> field in skmem must return None, not 0"
    );

    // Also verify Netid column layout (`ss -u -a -n -m` with Netid header).
    let with_netid = "\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
udp   UNCONN 0      0      127.0.0.1:7777     0.0.0.0:*
\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d12)
";
    assert_eq!(parse_ss_udp_drops_for_port(with_netid, 7777), Some(12));
}

#[test]
fn m16_missing_proc_snmp_fields_remain_none_not_zero() {
    let partial = "\
Udp: InDatagrams NoPorts InErrors OutDatagrams
Udp: 100 1 2 200
";
    let parsed = parse_udp_snmp(partial).expect("valid header/values pair");
    assert_eq!(parsed.in_datagrams, Some(100));
    assert_eq!(parsed.out_datagrams, Some(200));
    assert_eq!(
        parsed.rcvbuf_errors, None,
        "missing RcvbufErrors must be None, never silently coerced to 0"
    );
    assert_eq!(
        parsed.sndbuf_errors, None,
        "missing SndbufErrors must be None, never silently coerced to 0"
    );
    let delta = parsed.delta_since(parsed);
    assert_eq!(delta.in_datagrams, Some(0));
    assert_eq!(delta.rcvbuf_errors, None);
    assert_eq!(delta.sndbuf_errors, None);
}

#[test]
fn m16_ss_drops_delta_and_getsockopt_wrap_consistency_reject_regressions() {
    assert_eq!(sub_opt(Some(7), Some(5)), Some(2));
    assert_eq!(sub_opt(Some(7), None), None);
    assert_eq!(sub_opt(None, Some(5)), None);

    let ok_audit = UdpSocketBuffers {
        is_ipv6: false,
        requested_recv: Some(2 * 1024 * 1024),
        effective_recv_before_wrap: Some(4 * 1024 * 1024),
        effective_recv_after_wrap: Some(4 * 1024 * 1024),
        requested_send: Some(1024 * 1024),
        effective_send_before_wrap: Some(2 * 1024 * 1024),
        effective_send_after_wrap: Some(2 * 1024 * 1024),
        recv_set_err: None,
        send_set_err: None,
    };
    verify_socket_buffer_wrap_consistency(
        &ok_audit,
        Some(4 * 1024 * 1024),
        Some(4 * 1024 * 1024),
        "ok",
    )
    .unwrap();

    // Post-wrap drift (e.g., runtime resetting SO_RCVBUF) MUST fail verification even if > 0.
    let mut drifted = ok_audit.clone();
    drifted.effective_recv_after_wrap = Some(212_992);
    assert!(
        verify_socket_buffer_wrap_consistency(
            &drifted,
            Some(4 * 1024 * 1024),
            Some(4 * 1024 * 1024),
            "drifted",
        )
        .is_err(),
        "pre/post-wrap mismatch must be rejected even though after_wrap > 0"
    );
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
    let rmem_max = read_sysctl("/proc/sys/net/core/rmem_max");
    let wmem_max = read_sysctl("/proc/sys/net/core/wmem_max");
    verify_socket_buffer_wrap_consistency(&srv_bufs, rmem_max, wmem_max, "Q0 server")
        .expect("Q0 server UDP buffers must match pre/post-wrap");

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
        verify_socket_buffer_wrap_consistency(
            &audit,
            rmem_max,
            wmem_max,
            &format!("req={req_mb}MiB"),
        )
        .expect("requested UDP buffers must preserve pre/post-wrap getsockopt readback");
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
    verify_socket_buffer_wrap_consistency(&cli_bufs, rmem_max, wmem_max, "Q0 client")
        .expect("Q0 client UDP buffers must match pre/post-wrap");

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
    let srv_telemetry = Arc::new(QuicServerTelemetry::new());
    let srv_ep_clone = srv_ep.clone();
    let srv_tel_clone = srv_telemetry.clone();
    let srv_task = tokio::spawn(async move {
        let _ = serve_quic_on_endpoint_with_telemetry(
            srv_ep_clone,
            store,
            Masquerade::Page("ok".into()),
            egress,
            Some(srv_tel_clone),
        )
        .await;
    });
    let target_addr = spawn_byte_stream_target(2 * 1024 * 1024, 1).await;

    let run_l1_burst = || async {
        let prev_streams = srv_telemetry.wait_snapshot().completed_streams;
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
        let cli_before = tunnel.conn().stats_snapshot();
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
        let cli_after = tunnel.conn().stats_snapshot();
        let cli_lost = cli_after.delta_since(&cli_before).map(|d| d.lost_packets);
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while srv_telemetry.wait_snapshot().completed_streams <= prev_streams {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let srv_lost = srv_telemetry.last_stream_delta().map(|d| d.lost_packets);
        drop(tunnel);
        (cli_lost, srv_lost)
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
            let before = read_udp_snmp();
            let ss_drops_before = inspect_ss_udp_drops_for_port(srv_port);
            let mut cli_lost = None;
            let mut srv_lost = None;
            match phase {
                "idle1" | "idle2" => tokio::time::sleep(Duration::from_millis(200)).await,
                "l2" => run_l2_burst().await,
                "l1" => {
                    let (cl, sl) = run_l1_burst().await;
                    cli_lost = cl;
                    srv_lost = sl;
                }
                _ => {}
            }
            let after = read_udp_snmp();
            let ss_drops_after = inspect_ss_udp_drops_for_port(srv_port);
            let ss_drops_delta = sub_opt(ss_drops_after, ss_drops_before);
            let delta = match (before, after) {
                (Some(b), Some(a)) => Some(a.delta_since(b)),
                _ => None,
            };
            println!(
                "[Phase 07 UDP Audit {order_label}:{phase:5}] snmp_delta={delta:?} ss_sock_drops_delta={ss_drops_delta:?} (before={ss_drops_before:?}, after={ss_drops_after:?}) quic_cli_lost={cli_lost:?} quic_srv_lost={srv_lost:?}",
            );
            if let Some(d) = delta {
                if phase != "l1" {
                    assert_eq!(
                        d.rcvbuf_errors,
                        Some(0),
                        "idle/L2 interval {order_label}:{phase} must report RcvbufErrors delta Some(0)"
                    );
                }
                assert_eq!(
                    d.sndbuf_errors,
                    Some(0),
                    "local loopback {order_label}:{phase} must report SndbufErrors delta Some(0)"
                );
            } else {
                #[cfg(target_os = "linux")]
                panic!("/proc/net/snmp must be readable on Linux for {order_label}:{phase}");
            }
            if phase != "l1"
                && let Some(drop_delta) = ss_drops_delta
            {
                assert_eq!(
                    drop_delta, 0,
                    "idle/L2 interval {order_label}:{phase} must have 0 socket drop delta"
                );
            }
        }
    }

    verify_socket_buffer_wrap_consistency(&srv_bufs, rmem_max, wmem_max, "UDP audit server")
        .expect("UDP audit server socket buffers must match pre/post-wrap");
    srv_ep.close(0u32.into(), b"done");
    srv_task.abort();
}
