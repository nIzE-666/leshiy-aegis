use bytes::{Buf, Bytes};
use leshiy_quic::{
    client::{connect_quic, run_quic_client},
    endpoint::{CertVerification, cert_sha256, server_endpoint},
    masquerade::Masquerade,
    server::serve_quic_on_endpoint,
};
use leshiy_reality::{
    egress::DirectEgress,
    user::{InMemoryUserStore, User, UserStore},
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[tokio::test]
async fn audit_udp_connection_close_wakes_receiver() {
    let sid = [73; 8];
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let endpoint = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let address = endpoint.local_addr().unwrap();
    let server = tokio::spawn(serve_quic_on_endpoint(
        endpoint.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
    ));
    let conn = connect_quic(address, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let flow = conn
        .open_datagram(&udp.local_addr().unwrap().to_string())
        .await
        .unwrap();
    endpoint.close(0u32.into(), b"test complete");
    assert!(
        tokio::time::timeout(Duration::from_secs(2), flow.recv())
            .await
            .unwrap()
            .is_none()
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn audit_idle_tcp_and_udp_revocation_close_receivers() {
    use leshiy_reality::user::UserAdmin;
    let sid = [71; 8];
    let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
    let (server, pin) = start_server(store.clone()).await;
    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let target = spawn_echo().await;
    let (_send, mut recv) = leshiy_quic::client::open_connect(&conn, &target)
        .await
        .unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let flow = conn
        .open_datagram(&udp.local_addr().unwrap().to_string())
        .await
        .unwrap();
    store.set_enabled(&sid, false);
    tokio::time::timeout(Duration::from_secs(5), async {
        assert!(!matches!(recv.recv_data().await, Ok(Some(_))));
        assert!(flow.recv().await.is_none());
        assert!(flow.recv().await.is_none());
    })
    .await
    .expect("idle revocation must close both protocols");
}

#[tokio::test]
async fn audit_tcp_reset_flushes_subthreshold_usage() {
    use leshiy_reality::user::UserAdmin;
    let sid = [72; 8];
    let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
    let (server, pin) = start_server(store.clone()).await;
    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let target = spawn_echo().await;
    for _ in 0..3 {
        let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn, &target)
            .await
            .unwrap();
        send.send_data(Bytes::from_static(b"small-tail"))
            .await
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(response.remaining(), 10);
        send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        drop(recv);
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = store.snapshot();
            if snapshot[0].used_up == 30 && snapshot[0].used_down == 30 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reset must flush each successfully relayed tail");
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Spawn a simple TCP echo server; returns its "host:port" address string.
async fn spawn_echo() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().to_string();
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
    a
}

/// Generate a self-signed certificate for "example.test" using rcgen 0.13.
fn self_signed() -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
    (vec![cert_der], key_der)
}

/// Bind a free TCP port, drop the listener, return the address.
fn free_tcp_addr() -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    a
}

/// Start a QUIC server on an ephemeral port and return its address plus the SHA-256 pin of
/// the server's end-entity certificate. RACE-FREE: `server_endpoint` binds and the returned
/// endpoint OWNS the socket through `serve_quic_on_endpoint`, so the port is never released —
/// avoiding the bind/drop/rebind window that let a parallel test steal the port (which showed
/// up as a flaky "certificate pin mismatch").
async fn start_server(store: Arc<dyn UserStore>) -> (std::net::SocketAddr, [u8; 32]) {
    start_server_masq(store, Masquerade::default()).await
}

/// Like [`start_server`] but with a caller-chosen masquerade (e.g. a reverse-proxy origin).
async fn start_server_masq(
    store: Arc<dyn UserStore>,
    masq: Masquerade,
) -> (std::net::SocketAddr, [u8; 32]) {
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep =
        server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).expect("bind quic endpoint");
    let bound = ep.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = serve_quic_on_endpoint(ep, store, masq, Arc::new(DirectEgress::allowing_private()))
            .await;
    });
    (bound, pin)
}

/// Spawn a minimal HTTP/1.1 origin that answers every request with `body` (200 OK, Connection:
/// close). Returns its "127.0.0.1:<port>".
async fn spawn_http_origin(body: &'static str) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Read the request head (until CRLFCRLF), then reply and close.
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

/// Drive a full SOCKS5 CONNECT over the given SOCKS proxy to the echo address,
/// send `payload`, read exactly `payload.len()` bytes back.
async fn socks_connect_echo(
    socks: std::net::SocketAddr,
    echo: &str,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut c = TcpStream::connect(socks).await.map_err(|e| e.to_string())?;

    // SOCKS5 greeting: VER=5, NMETHODS=1, NO_AUTH=0
    c.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| e.to_string())?;
    let mut sel = [0u8; 2];
    c.read_exact(&mut sel).await.map_err(|e| e.to_string())?;

    // SOCKS5 CONNECT: domain ATYP (0x03)
    let (h, p) = echo.rsplit_once(':').unwrap();
    let host = h.as_bytes();
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&p.parse::<u16>().unwrap().to_be_bytes());
    c.write_all(&req).await.map_err(|e| e.to_string())?;

    // SOCKS5 reply (10-byte fixed header for IPv4 reply)
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.map_err(|e| e.to_string())?;
    if rep[1] != 0 {
        return Err(format!("socks reply {}", rep[1]));
    }

    // Send payload and read it back
    c.write_all(payload).await.map_err(|e| e.to_string())?;
    let mut got = vec![0u8; payload.len()];
    c.read_exact(&mut got).await.map_err(|e| e.to_string())?;
    Ok(got)
}

// ---------------------------------------------------------------------------
// Test 1: happy path — SOCKS5 → QUIC → echo
// ---------------------------------------------------------------------------

#[tokio::test]
async fn socks5_over_quic_echo() {
    let echo = spawn_echo().await;
    let store = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: [1; 8],
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let (server, pin) = start_server(store).await;
    let socks = free_tcp_addr();

    {
        let echo2 = echo.clone();
        let _ = echo2; // suppress unused warning
        tokio::spawn(async move {
            let _ = run_quic_client(
                server,
                "example.test",
                socks,
                [1; 8],
                CertVerification::Pinned(pin),
            )
            .await;
        });
    }

    let payload = b"hello-over-quic".to_vec();
    let mut last = String::from("(no attempt yet)");
    for _ in 0..50 {
        match socks_connect_echo(socks, &echo, &payload).await {
            Ok(g) if g == payload => return, // PASS
            Ok(_) => last = "payload mismatch".into(),
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socks5_over_quic_echo failed after 50 retries: {last}");
}

// ---------------------------------------------------------------------------
// Test 2: unknown short_id is refused
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_short_id_refused() {
    let echo = spawn_echo().await;
    let store = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: [1; 8],
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let (server, pin) = start_server(store).await;
    let socks = free_tcp_addr();

    // Client uses short_id [9;8] which is NOT in the store.
    tokio::spawn(async move {
        let _ = run_quic_client(
            server,
            "example.test",
            socks,
            [9; 8],
            CertVerification::Pinned(pin),
        )
        .await;
    });

    // First confirm the client's SOCKS listener is actually up (TCP-connectable) — so a
    // failure below means "tunnel refused", NOT "client never started" (non-vacuous test).
    let mut client_up = false;
    for _ in 0..30 {
        if tokio::net::TcpStream::connect(socks).await.is_ok() {
            client_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(client_up, "client SOCKS listener never came up");

    // The client is up, but the server closed its unauthorized QUIC connection, so every
    // SOCKS5→echo round-trip must FAIL (the tunnel can't carry data).
    let mut ok = false;
    for _ in 0..15 {
        if socks_connect_echo(socks, &echo, b"x").await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !ok,
        "unauthorized short_id should not be able to tunnel data"
    );
}

// ---------------------------------------------------------------------------
// Test 3: per-user data cap is enforced over QUIC
// ---------------------------------------------------------------------------

/// Stream `total` bytes through the SOCKS proxy to the echo in `chunk_size` chunks;
/// returns how many bytes were successfully echoed back before the connection was cut.
async fn stream_through_socks_echo(
    socks: std::net::SocketAddr,
    echo: &str,
    total: usize,
    chunk_size: usize,
) -> usize {
    let mut c = match TcpStream::connect(socks).await {
        Ok(s) => s,
        Err(_) => return 0,
    };

    // SOCKS5 greeting
    if c.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
        return 0;
    }
    let mut sel = [0u8; 2];
    if c.read_exact(&mut sel).await.is_err() {
        return 0;
    }

    // SOCKS5 CONNECT
    let (h, p) = echo.rsplit_once(':').unwrap();
    let host = h.as_bytes();
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&p.parse::<u16>().unwrap().to_be_bytes());
    if c.write_all(&req).await.is_err() {
        return 0;
    }
    let mut rep = [0u8; 10];
    if c.read_exact(&mut rep).await.is_err() {
        return 0;
    }
    if rep[1] != 0 {
        return 0;
    }

    let chunk = vec![0u8; chunk_size];
    let mut echoed = 0usize;
    let mut sent = 0usize;

    while sent < total {
        let n = chunk_size.min(total - sent);
        if c.write_all(&chunk[..n]).await.is_err() {
            break;
        }
        sent += n;

        // Read back what we can within a short timeout.
        let mut buf = vec![0u8; n];
        let mut read = 0usize;
        while read < n {
            match tokio::time::timeout(Duration::from_millis(500), c.read(&mut buf[read..])).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                    // Connection cut or timeout — cap hit
                    return echoed + read;
                }
                Ok(Ok(k)) => read += k,
            }
        }
        echoed += read;
    }
    echoed
}

#[tokio::test]
async fn data_cap_enforced_over_quic() {
    const CAP: u64 = 100 * 1024; // 100 KB
    const PAYLOAD: usize = 512 * 1024; // 512 KB >> cap

    let echo = spawn_echo().await;
    let store = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: [2; 8],
        enabled: true,
        expires_at: None,
        data_cap: Some(CAP),
        rate_up: None,
        rate_down: None,
    }]));
    let (server, pin) = start_server(store).await;
    let socks = free_tcp_addr();

    tokio::spawn(async move {
        let _ = run_quic_client(
            server,
            "example.test",
            socks,
            [2; 8],
            CertVerification::Pinned(pin),
        )
        .await;
    });

    // Wait for client to come up.
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(socks).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "SOCKS port never became available for data_cap test");

    // Stream 512 KB through echo — the relay must cut the transfer before all of
    // it gets through.  Up+down are both counted, so the effective per-byte budget
    // is ~50 KB of echoed data before the server closes the stream.
    let echoed = stream_through_socks_echo(socks, &echo, PAYLOAD, 8 * 1024).await;

    assert!(
        echoed < PAYLOAD,
        "data cap should have cut the transfer (echoed {echoed} bytes, payload was {PAYLOAD})"
    );

    println!("data_cap_enforced_over_quic: echoed {echoed} bytes (cap={CAP}, payload={PAYLOAD})");
}

// ---------------------------------------------------------------------------
// Test 3b: data cap is enforced on the UPLOAD (UP) direction specifically
// ---------------------------------------------------------------------------

/// Spawn a TCP sink that reads and discards all incoming bytes (never echoes).
/// Returns its "host:port" address string.
async fn spawn_sink() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            if let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 4096];
                    loop {
                        match s.read(&mut b).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {} // discard
                        }
                    }
                });
            }
        }
    });
    a
}

#[tokio::test]
async fn data_cap_enforced_upload() {
    // Cap is intentionally small so we exhaust it quickly.
    const CAP: u64 = 80 * 1024; // 80 KB
    const CHUNK: usize = 8 * 1024; // 8 KB per write
    const TOTAL: usize = 512 * 1024; // 512 KB >> cap

    // Use a sink so UP bytes are NOT echoed back — this is a pure upload test.
    let sink = spawn_sink().await;
    let store = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: [3; 8],
        enabled: true,
        expires_at: None,
        data_cap: Some(CAP),
        rate_up: None,
        rate_down: None,
    }]));
    let (server, pin) = start_server(store).await;
    let socks = free_tcp_addr();

    tokio::spawn(async move {
        let _ = run_quic_client(
            server,
            "example.test",
            socks,
            [3; 8],
            CertVerification::Pinned(pin),
        )
        .await;
    });

    // Wait for client to come up.
    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(socks).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        ready,
        "SOCKS port never became available for data_cap_upload test"
    );

    // Connect via SOCKS5.
    let mut c = TcpStream::connect(socks).await.unwrap();
    c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut sel = [0u8; 2];
    c.read_exact(&mut sel).await.unwrap();

    let (h, p) = sink.rsplit_once(':').unwrap();
    let host = h.as_bytes();
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&p.parse::<u16>().unwrap().to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "SOCKS CONNECT failed");

    // Push data in small chunks.  After the cap is hit the server will close
    // the QUIC stream, propagating back through the client relay to close our
    // SOCKS TCP.  We detect the cut by watching for a write OR read error.
    //
    // We interleave a small-timeout read after every chunk to detect EOF
    // quickly, without blocking indefinitely.
    let chunk = vec![0xABu8; CHUNK];
    let mut sent = 0usize;
    let mut connection_cut = false;

    'outer: while sent < TOTAL {
        let n = CHUNK.min(TOTAL - sent);
        match tokio::time::timeout(Duration::from_secs(5), c.write_all(&chunk[..n])).await {
            Ok(Ok(_)) => sent += n,
            _ => {
                connection_cut = true;
                break 'outer;
            }
        }
        // After every write, peek to see if the server has closed our end.
        let mut probe = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(10), c.read(&mut probe)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                connection_cut = true;
                break 'outer;
            }
            _ => {} // timeout or data (shouldn't arrive from sink)
        }
    }

    // If all writes succeeded (no write error), wait a bit for propagation then
    // try a final read — the server must have closed the stream by now.
    if !connection_cut {
        let mut probe = [0u8; 1];
        match tokio::time::timeout(Duration::from_secs(3), c.read(&mut probe)).await {
            Ok(Ok(0)) | Ok(Err(_)) => connection_cut = true,
            _ => {}
        }
    }

    assert!(
        connection_cut,
        "upload cap should have closed the connection before all {TOTAL} bytes were accepted \
         (sent {sent} bytes, cap={CAP})"
    );

    println!("data_cap_enforced_upload: sent {sent} bytes before cut (cap={CAP}, total={TOTAL})");
}

// ---------------------------------------------------------------------------
// Test 4: prober GET gets masquerade page
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prober_get_gets_masquerade() {
    let store = Arc::new(InMemoryUserStore::new(vec![])); // no users
    let (server, pin) = start_server(store).await;

    // Wait briefly for the server to start listening.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Raw h3 client: connect, GET "/", expect 200 + body containing "It works".
    let ep = leshiy_quic::endpoint::client_endpoint(CertVerification::Pinned(pin), server).unwrap();
    let conn = ep.connect(server, "example.test").unwrap().await.unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("https://example.test/")
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(
        resp.status(),
        200,
        "prober GET / should receive 200 masquerade"
    );

    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let c = chunk.chunk();
            body.extend_from_slice(c);
            let n = c.len();
            chunk.advance(n);
        }
    }
    assert!(
        String::from_utf8_lossy(&body).contains("It works"),
        "prober should get the masquerade page, got: {:?}",
        String::from_utf8_lossy(&body)
    );
}

// ---------------------------------------------------------------------------
// Test 4b: prober GET is reverse-proxied to a real origin (not a stub page)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prober_get_reverse_proxied_to_origin() {
    let origin = spawn_http_origin("<html><body>REAL ORIGIN PAGE</body></html>").await;
    let store = Arc::new(InMemoryUserStore::new(vec![])); // no users → prober path
    let (server, pin) = start_server_masq(store, Masquerade::Reverse(origin)).await;

    tokio::time::sleep(Duration::from_millis(50)).await;

    let ep = leshiy_quic::endpoint::client_endpoint(CertVerification::Pinned(pin), server).unwrap();
    let conn = ep.connect(server, "example.test").unwrap().await.unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = http::Request::builder()
        .method("GET")
        .uri("https://example.test/")
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(
        resp.status(),
        200,
        "reverse-proxied GET should relay the origin's 200"
    );

    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let c = chunk.chunk();
            body.extend_from_slice(c);
            let n = c.len();
            chunk.advance(n);
        }
    }
    assert!(
        String::from_utf8_lossy(&body).contains("REAL ORIGIN PAGE"),
        "prober should get the real origin's page, got: {:?}",
        String::from_utf8_lossy(&body)
    );
}

// ---------------------------------------------------------------------------
// Test 4c: CONNECT-UDP carries UDP datagrams end-to-end (RFC 9298)
// ---------------------------------------------------------------------------

/// Spawn a UDP echo server; returns "127.0.0.1:<port>".
async fn spawn_udp_echo() -> String {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut b = [0u8; 2048];
        loop {
            if let Ok((n, from)) = s.recv_from(&mut b).await {
                let _ = s.send_to(&b[..n], from).await;
            }
        }
    });
    addr
}

#[tokio::test]
async fn connect_udp_datagram_echo() {
    let udp_echo = spawn_udp_echo().await;
    let store = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: [1; 8],
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let (server, pin) = start_server(store).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let conn = connect_quic(
        server,
        "example.test",
        [1; 8],
        CertVerification::Pinned(pin),
    )
    .await
    .expect("connect quic");
    let flow = conn
        .open_datagram(&udp_echo)
        .await
        .expect("open CONNECT-UDP association");

    // Send a datagram to the echo through the QUIC tunnel; expect it back. Retry a couple of
    // times: the very first HTTP datagram can race the server-side association setup.
    for attempt in 0..5 {
        flow.send(Bytes::from_static(b"quic-udp-e2e"))
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_millis(500), flow.recv()).await {
            Ok(Some(got)) => {
                assert_eq!(got.as_ref(), b"quic-udp-e2e");
                return;
            }
            _ if attempt < 4 => continue,
            other => panic!("no datagram echo: {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Test 5: unauthorized CONNECT does not get a tunnel (gets masquerade, not 200)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unauthorized_connect_no_tunnel() {
    let store = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: [1; 8],
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let (server, pin) = start_server(store).await;

    // Wait briefly for the server to start listening.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let ep = leshiy_quic::endpoint::client_endpoint(CertVerification::Pinned(pin), server).unwrap();
    let conn = ep.connect(server, "example.test").unwrap().await.unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // CONNECT with a short_id NOT in the store → masquerade, not a tunnel.
    let req = http::Request::builder()
        .method("CONNECT")
        .uri("example.com:80")
        .header("leshiy-auth", hex::encode([9u8; 8]))
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_ne!(
        resp.status(),
        200,
        "unauthorized CONNECT must NOT get a 200 tunnel (got {})",
        resp.status()
    );
}

// ---------------------------------------------------------------------------
// Test 6: wrong cert pin is rejected (no tunnel established)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wrong_pin_rejected() {
    let echo = spawn_echo().await;
    let store = Arc::new(InMemoryUserStore::new(vec![User {
        short_id: [1; 8],
        enabled: true,
        expires_at: None,
        data_cap: None,
        rate_up: None,
        rate_down: None,
    }]));
    let (server, _pin) = start_server(store).await;
    let socks = free_tcp_addr();
    tokio::spawn(async move {
        let _ = run_quic_client(
            server,
            "example.test",
            socks,
            [1; 8],
            CertVerification::Pinned([0xAB; 32]),
        )
        .await;
    });
    // wrong pin → QUIC handshake fails → SOCKS never tunnels
    let mut client_up = false;
    for _ in 0..15 {
        if tokio::net::TcpStream::connect(socks).await.is_ok() {
            client_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // client may not even bind SOCKS (connect fails first); either way no tunnel:
    let mut ok = false;
    for _ in 0..10 {
        if socks_connect_echo(socks, &echo, b"x").await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!ok, "wrong cert pin must not tunnel");
    let _ = client_up;
}

// ---------------------------------------------------------------------------
// Test 7: QUICv2 default negotiation + RTT telemetry
// ---------------------------------------------------------------------------

#[tokio::test]
async fn quicv2_default_negotiation_and_rtt_telemetry() {
    let sid = [77; 8];
    let echo = spawn_echo().await;
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let server = ep.local_addr().unwrap();
    let srv_task = tokio::spawn(serve_quic_on_endpoint(
        ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
    ));

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("QUICv2 connect");
    assert_eq!(
        conn.quic_version(),
        leshiy_quic::endpoint::QUIC_VERSION_V2,
        "client must negotiate QUICv2 (0x6b3343cf) by default"
    );
    let rtt = conn
        .rtt_micros()
        .expect("live QUIC connection must report RTT in microseconds");
    assert!(
        rtt < 5_000_000,
        "loopback RTT should be bounded, got {rtt}us"
    );

    let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn, &echo)
        .await
        .expect("H3 CONNECT with Authorization Bearer header");
    send.send_data(Bytes::from_static(b"quicv2-bearer-e2e"))
        .await
        .unwrap();
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let got = chunk.copy_to_bytes(chunk.remaining());
    assert_eq!(got.as_ref(), b"quicv2-bearer-e2e");

    // Closing the server endpoint makes rtt_micros() transition to None once closed.
    ep.close(0u32.into(), b"done");
    tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .expect("connection should observe close");
    assert_eq!(conn.rtt_micros(), None);
    srv_task.abort();
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// Test 8: transparent QUICv2 -> QUICv1 fallback against a legacy QUICv1-only server
// ---------------------------------------------------------------------------

#[tokio::test]
async fn connect_quic_transparent_fallback_to_quicv1_against_legacy_server() {
    let sid = [78; 8];
    let echo = spawn_echo().await;
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());

    // Build a stock quinn QUICv1-only server endpoint (rejects 0x6b3343cf with Version Negotiation).
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let mut tls = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let legacy_ep = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server = legacy_ep.local_addr().unwrap();

    let srv_task = tokio::spawn(serve_quic_on_endpoint(
        legacy_ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
    ));

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect_quic must transparently fall back to QUICv1");
    assert_eq!(
        conn.quic_version(),
        leshiy_quic::endpoint::QUIC_VERSION_V1,
        "fallback connection must report QUICv1 (0x00000001)"
    );

    let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn, &echo)
        .await
        .expect("H3 CONNECT over fallback QUICv1");
    send.send_data(Bytes::from_static(b"v1-fallback-echo"))
        .await
        .unwrap();
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let got = chunk.copy_to_bytes(chunk.remaining());
    assert_eq!(got.as_ref(), b"v1-fallback-echo");

    legacy_ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// Test 9: legacy `leshiy-auth` header over QUICv1 stays backwards-compatible
// ---------------------------------------------------------------------------

#[tokio::test]
async fn legacy_leshiy_auth_header_and_quicv1_remain_compatible() {
    let sid = [79; 8];
    let echo = spawn_echo().await;
    let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
    let (server, pin) = start_server(store).await;

    let ep = leshiy_quic::endpoint::client_endpoint(CertVerification::Pinned(pin), server).unwrap();
    let v1_cfg = leshiy_quic::endpoint::client_config_with_version(
        CertVerification::Pinned(pin),
        leshiy_quic::endpoint::QuicTransportProfile::Balanced,
        leshiy_quic::endpoint::QUIC_VERSION_V1,
    )
    .unwrap();
    let conn = ep
        .connect_with(v1_cfg, server, "example.test")
        .unwrap()
        .await
        .expect("QUICv1 client connects to dual-version server");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = http::Request::builder()
        .method("CONNECT")
        .uri(&echo)
        .header("leshiy-auth", hex::encode(sid))
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(
        resp.status(),
        200,
        "legacy leshiy-auth header must still work"
    );
    stream
        .send_data(Bytes::from_static(b"legacy-ok"))
        .await
        .unwrap();
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), stream.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        chunk.copy_to_bytes(chunk.remaining()).as_ref(),
        b"legacy-ok"
    );
}

// ---------------------------------------------------------------------------
// Test 10: Happy Eyeballs multi-candidate dialing, cache promotion & remote_addr()
// ---------------------------------------------------------------------------

#[tokio::test]
async fn connect_quic_multi_happy_eyeballs_bypasses_blackhole_and_exposes_remote_addr() {
    let sid = [80; 8];
    let echo = spawn_echo().await;
    let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
    let (server, pin) = start_server(store).await;

    // Bind a local UDP socket that silently drops/ignores all packets (no ICMP Port Unreachable),
    // simulating a blackholed leading DNS/port-hop candidate.
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();

    // First dial: blackhole is index 0, live server is index 1. Happy Eyeballs must stagger to the
    // live server after 250ms instead of stalling on the blackholed candidate's QUIC timeout.
    let t1 = std::time::Instant::now();
    let conn1 = leshiy_quic::client::connect_quic_multi(
        &[blackhole_addr, server],
        "example.test",
        sid,
        CertVerification::Pinned(pin),
    )
    .await
    .expect("Happy Eyeballs must connect via live candidate 1");
    let first_elapsed = t1.elapsed();
    assert!(
        first_elapsed < Duration::from_millis(1500),
        "first dial should stagger past blackhole quickly, took {first_elapsed:?}"
    );
    assert_eq!(
        conn1.remote_addr(),
        server,
        "remote_addr() must expose the actually connected server SocketAddr"
    );

    // Confirm real H3 CONNECT traffic works over the winning connection.
    let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn1, &echo)
        .await
        .expect("H3 CONNECT over Happy Eyeballs winner");
    send.send_data(Bytes::from_static(b"happy-eyeballs-e2e"))
        .await
        .unwrap();
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        chunk.copy_to_bytes(chunk.remaining()).as_ref(),
        b"happy-eyeballs-e2e"
    );

    // Second dial with the same candidate slice: LastGoodAddrCache promotes `server` ahead of
    // `blackhole_addr`, so this connects immediately without waiting for the 250ms stagger delay.
    let t2 = std::time::Instant::now();
    let conn2 = leshiy_quic::client::connect_quic_multi(
        &[blackhole_addr, server],
        "example.test",
        sid,
        CertVerification::Pinned(pin),
    )
    .await
    .expect("second dial should reuse cached winning address");
    let second_elapsed = t2.elapsed();
    assert_eq!(conn2.remote_addr(), server);
    assert!(
        second_elapsed < Duration::from_millis(200),
        "cached preferred address should connect before 250ms stagger, took {second_elapsed:?}"
    );

    // Direct single-address connect_quic also exposes remote_addr().
    let direct = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("direct connect_quic");
    assert_eq!(direct.remote_addr(), server);

    // When all candidates are blackholed, connect_quic_multi_with_budget fails within the budget.
    let blackhole2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let t3 = std::time::Instant::now();
    let err = leshiy_quic::client::connect_quic_multi_with_budget(
        &[blackhole_addr, blackhole2.local_addr().unwrap()],
        "example.test",
        sid,
        CertVerification::Pinned(pin),
        leshiy_quic::endpoint::QuicTransportProfile::default(),
        Duration::from_millis(350),
    )
    .await;
    assert!(err.is_err(), "all-blackholed candidates must fail");
    assert!(
        t3.elapsed() < Duration::from_millis(900),
        "total budget must bound all-blackholed dial, took {:?}",
        t3.elapsed()
    );

    // Keep the blackhole sockets bound for the entire test so no ICMP unreachable is generated.
    drop(blackhole);
    drop(blackhole2);
}

// ---------------------------------------------------------------------------
// Test 11+: P0.0 Commit C — Multi-association CONNECT-UDP, varint boundary,
// deterministic first-datagram delivery, diagnostics, and lifecycle cleanup.
// ---------------------------------------------------------------------------

/// Spawn a UDP responder that records every received datagram and replies with `prefix || payload`.
async fn spawn_prefixed_udp_responder(
    prefix: &'static [u8],
) -> (String, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap().to_string();
    let receipts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let receipts_clone = receipts.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else {
                break;
            };
            receipts_clone.lock().unwrap().push(buf[..n].to_vec());
            let mut reply = Vec::with_capacity(prefix.len() + n);
            reply.extend_from_slice(prefix);
            reply.extend_from_slice(&buf[..n]);
            let _ = s.send_to(&reply, from).await;
        }
    });
    (addr, receipts)
}

async fn start_server_with_options(
    store: Arc<dyn UserStore>,
    options: leshiy_quic::server::QuicServerOptions,
) -> (
    std::net::SocketAddr,
    [u8; 32],
    quinn::Endpoint,
    tokio::task::JoinHandle<leshiy_quic::Result<()>>,
) {
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).expect("bind quic");
    let bound = ep.local_addr().expect("local_addr");
    let ep_task = ep.clone();
    let handle = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep_task,
        store,
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
        options,
    ));
    (bound, pin, ep, handle)
}

#[tokio::test]
async fn connect_udp_deterministic_first_datagram_without_retries() {
    let sid = [91; 8];
    let (udp_a, receipts_a) = spawn_prefixed_udp_responder(b"A:").await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let options = leshiy_quic::server::QuicServerOptions::new()
        .with_telemetry(telemetry.clone())
        .with_udp_post_response_delay(Duration::from_millis(50));
    let (server, pin, ep, srv_task) =
        start_server_with_options(Arc::new(InMemoryUserStore::from_short_ids([sid])), options)
            .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");

    for idx in 0u8..5 {
        let flow = conn
            .open_datagram(&udp_a)
            .await
            .expect("open CONNECT-UDP association");
        let payload = vec![0xA0 + idx, 0x00, idx, 0xFF];
        // ZERO retries: immediately send after receiving HTTP 200 OK.
        flow.send(Bytes::from(payload.clone())).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), flow.recv())
            .await
            .expect("first datagram must not be dropped by post-200 registration race")
            .expect("association must stay open");
        let mut expected = b"A:".to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(got.as_ref(), expected.as_slice());
        drop(flow);
    }

    assert_eq!(receipts_a.lock().unwrap().len(), 5);
    let snap = telemetry.datagram_snapshot();
    assert_eq!(
        snap.unknown_stream, 0,
        "pre-200 registration must prevent unknown_stream drops, got {snap:?}"
    );
    assert_eq!(snap.decode_error, 0);

    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn connect_udp_multi_association_routing_and_close_between_bursts() {
    let sid = [92; 8];
    let (udp_a, receipts_a) = spawn_prefixed_udp_responder(b"A:").await;
    let (udp_b, receipts_b) = spawn_prefixed_udp_responder(b"B:").await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (server, pin, ep, srv_task) = start_server_with_options(
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    )
    .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");

    // Open three concurrent associations on ONE QuicConn: A -> responder A, B -> responder B,
    // C -> responder A (proving demux separates sibling streams even to the same UDP target).
    let assoc_a = conn.open_datagram(&udp_a).await.unwrap();
    let assoc_b = conn.open_datagram(&udp_b).await.unwrap();
    let assoc_c = conn.open_datagram(&udp_a).await.unwrap();

    // Burst 1: interleaved A1, B1, C1, B2, A2 with zero retries.
    assoc_a.send(Bytes::from_static(b"A1")).await.unwrap();
    assoc_b.send(Bytes::from_static(b"B1")).await.unwrap();
    assoc_c.send(Bytes::from_static(b"C1")).await.unwrap();
    assoc_b.send(Bytes::from_static(b"B2")).await.unwrap();
    assoc_a.send(Bytes::from_static(b"A2")).await.unwrap();

    let mut got_a = Vec::new();
    for _ in 0..2 {
        got_a.push(
            tokio::time::timeout(Duration::from_secs(2), assoc_a.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        );
    }
    got_a.sort();
    assert_eq!(got_a, vec![b"A:A1".to_vec(), b"A:A2".to_vec()]);

    let mut got_b = Vec::new();
    for _ in 0..2 {
        got_b.push(
            tokio::time::timeout(Duration::from_secs(2), assoc_b.recv())
                .await
                .unwrap()
                .unwrap()
                .to_vec(),
        );
    }
    got_b.sort();
    assert_eq!(got_b, vec![b"B:B1".to_vec(), b"B:B2".to_vec()]);

    let got_c = tokio::time::timeout(Duration::from_secs(2), assoc_c.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_c.as_ref(), b"A:C1");

    // Verify zero cross-stream delivery: no stray datagrams queued on any association.
    assert!(
        tokio::time::timeout(Duration::from_millis(80), assoc_a.recv())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(80), assoc_b.recv())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(80), assoc_c.recv())
            .await
            .is_err()
    );

    // Assert exact UDP responder receipts for Burst 1.
    let mut rec_a = receipts_a.lock().unwrap().clone();
    rec_a.sort();
    assert_eq!(rec_a, vec![b"A1".to_vec(), b"A2".to_vec(), b"C1".to_vec()]);
    let mut rec_b = receipts_b.lock().unwrap().clone();
    rec_b.sort();
    assert_eq!(rec_b, vec![b"B1".to_vec(), b"B2".to_vec()]);

    // Close first association between bursts and confirm remaining associations keep working.
    drop(assoc_a);
    tokio::time::timeout(Duration::from_secs(2), async {
        while telemetry.datagram_snapshot().active_associations != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closing assoc_a must deregister it on the server");

    // Burst 2 on remaining associations B and C.
    assoc_b.send(Bytes::from_static(b"B3")).await.unwrap();
    assoc_c.send(Bytes::from_static(b"C2")).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), assoc_b.recv())
            .await
            .unwrap()
            .unwrap()
            .as_ref(),
        b"B:B3"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), assoc_c.recv())
            .await
            .unwrap()
            .unwrap()
            .as_ref(),
        b"A:C2"
    );

    drop(assoc_b);
    drop(assoc_c);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all associations and UDP tasks must drain to 0 after drop without endpoint shutdown");

    let snap = telemetry.datagram_snapshot();
    assert_eq!(snap.decode_error, 0);
    assert_eq!(snap.unknown_stream, 0);
    assert_eq!(snap.queue_full, 0);
    assert_eq!(snap.queue_closed, 0);

    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn connect_udp_after_tcp_connect_and_reopen_same_target() {
    let sid = [93; 8];
    let tcp_echo = spawn_echo().await;
    let (udp_a, _receipts_a) = spawn_prefixed_udp_responder(b"A:").await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (server, pin, ep, srv_task) = start_server_with_options(
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    )
    .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");

    // Open a normal HTTP/3 TCP CONNECT first so StreamId 0 is claimed by TCP, NOT UDP.
    let (mut tcp_send, mut tcp_recv) = leshiy_quic::client::open_connect(&conn, &tcp_echo)
        .await
        .expect("open TCP CONNECT before first UDP");
    tcp_send
        .send_data(Bytes::from_static(b"tcp-first"))
        .await
        .unwrap();
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), tcp_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        chunk.copy_to_bytes(chunk.remaining()).as_ref(),
        b"tcp-first"
    );

    // First UDP association is guaranteed NOT to be StreamId 0.
    let udp1 = conn.open_datagram(&udp_a).await.unwrap();
    udp1.send(Bytes::from_static(b"non-zero-stream-id"))
        .await
        .unwrap();
    let got1 = tokio::time::timeout(Duration::from_secs(2), udp1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got1.as_ref(), b"A:non-zero-stream-id");

    // Close and reopen the SAME target with a fresh stream ID.
    drop(udp1);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let udp2 = conn.open_datagram(&udp_a).await.unwrap();
    udp2.send(Bytes::from_static(b"reopened-target"))
        .await
        .unwrap();
    let got2 = tokio::time::timeout(Duration::from_secs(2), udp2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got2.as_ref(), b"A:reopened-target");

    // Confirm the original TCP stream is still unaffected.
    tcp_send
        .send_data(Bytes::from_static(b"tcp-still-alive"))
        .await
        .unwrap();
    let mut chunk2 = tokio::time::timeout(Duration::from_secs(2), tcp_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        chunk2.copy_to_bytes(chunk2.remaining()).as_ref(),
        b"tcp-still-alive"
    );

    drop(udp2);
    drop(tcp_send);
    drop(tcp_recv);
    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn connect_udp_varint_boundary_65_plus_and_zero_bytes() {
    let sid = [94; 8];
    let udp_echo = spawn_udp_echo().await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (server, pin, ep, srv_task) = start_server_with_options(
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    )
    .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");

    // 70 sequential client-initiated bidi streams: StreamId 0, 4, ..., 252 (1-byte quarter-id),
    // 256 (2-byte quarter-id), ..., 276. Crosses the 252 -> 256 multi-byte varint boundary.
    for idx in 0u8..70 {
        let flow = conn.open_datagram(&udp_echo).await.unwrap();
        // Non-zero first byte with embedded 0x00 bytes.
        let payload_nz = vec![0xA5, 0x00, idx, 0x00, 0x5A];
        flow.send(Bytes::from(payload_nz.clone())).await.unwrap();
        let got_nz = tokio::time::timeout(Duration::from_secs(2), flow.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got_nz.as_ref(),
            payload_nz.as_slice(),
            "varint boundary mismatch at association #{idx}"
        );

        // Leading 0x00 byte payload (verifies bilateral no-Context-ID framing never strips 0x00).
        let payload_z = vec![0x00, 0xFE, idx, 0x00];
        flow.send(Bytes::from(payload_z.clone())).await.unwrap();
        let got_z = tokio::time::timeout(Duration::from_secs(2), flow.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got_z.as_ref(),
            payload_z.as_slice(),
            "leading-zero payload mismatch at association #{idx}"
        );
        drop(flow);
    }

    let snap = telemetry.datagram_snapshot();
    assert_eq!(snap.decode_error, 0);
    assert_eq!(snap.unknown_stream, 0);

    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn connect_udp_100_sequential_and_8_concurrent_zero_leaks() {
    let sid = [95; 8];
    let udp_echo = spawn_udp_echo().await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (server, pin, ep, srv_task) = start_server_with_options(
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    )
    .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");

    // 100 sequential open/send/recv/close cycles on ONE QuicConn.
    for i in 0u16..100 {
        let flow = conn.open_datagram(&udp_echo).await.unwrap();
        let msg = format!("seq-{i}");
        flow.send(Bytes::from(msg.clone())).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), flow.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.as_ref(), msg.as_bytes());
        drop(flow);
    }

    // 8 concurrent associations on the same QuicConn.
    let mut flows = Vec::with_capacity(8);
    for i in 0..8 {
        flows.push((i, conn.open_datagram(&udp_echo).await.unwrap()));
    }
    for (i, flow) in &flows {
        flow.send(Bytes::from(format!("conc-{i}"))).await.unwrap();
    }
    for (i, flow) in &flows {
        let got = tokio::time::timeout(Duration::from_secs(2), flow.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.as_ref(), format!("conc-{i}").as_bytes());
    }
    let active_peak = telemetry.datagram_snapshot();
    assert_eq!(active_peak.active_associations, 8);
    assert_eq!(active_peak.active_udp_tasks, 8);

    // Drop all 8 associations and verify server DatagramRegistry and UDP tasks drain to 0.
    drop(flows);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("DatagramRegistry and UDP relay tasks must drain to 0 after close");

    // Close the connection and verify the connection's demux_loop task also exits cleanly.
    drop(conn);
    ep.close(0u32.into(), b"done");
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_demux_tasks == 0 && s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("demux_loop task must exit cleanly on connection close");

    let final_snap = telemetry.datagram_snapshot();
    assert_eq!(final_snap.active_associations, 0);
    assert_eq!(final_snap.active_udp_tasks, 0);
    assert_eq!(final_snap.active_demux_tasks, 0);
    assert_eq!(final_snap.decode_error, 0);
    assert_eq!(final_snap.unknown_stream, 0);

    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn connect_udp_too_large_diagnostic_counter_and_hook() {
    let sid = [96; 8];
    // Responder that sends an oversized 4096-byte UDP reply (> QUIC path MTU) for b"BIG",
    // and echoes normal small payloads.
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let responder_addr = s.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else {
                break;
            };
            if &buf[..n] == b"BIG" {
                let big = vec![0x42u8; 4096];
                let _ = s.send_to(&big, from).await;
            } else {
                let _ = s.send_to(&buf[..n], from).await;
            }
        }
    });

    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let ev_sink = events.clone();
    let options = leshiy_quic::server::QuicServerOptions::new()
        .with_telemetry(telemetry.clone())
        .with_datagram_hook(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        }));
    let (server, pin, ep, srv_task) =
        start_server_with_options(Arc::new(InMemoryUserStore::from_short_ids([sid])), options)
            .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");
    let flow = conn.open_datagram(&responder_addr).await.unwrap();

    // Trigger oversized reply -> server must count TooLarge and NOT kill the association.
    flow.send(Bytes::from_static(b"BIG")).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while telemetry.datagram_snapshot().too_large == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server must increment too_large counter on oversized outbound UDP datagram");

    // Second oversized reply on the same connection must carry the same ephemeral conn_id.
    flow.send(Bytes::from_static(b"BIG")).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while telemetry.datagram_snapshot().too_large < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("second oversized datagram must increment too_large");

    // Subsequent normal-sized datagram on the same association must still succeed.
    flow.send(Bytes::from_static(b"small-ok")).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), flow.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.as_ref(), b"small-ok");

    // A second QUIC connection triggering TooLarge must carry a distinct ephemeral conn_id.
    let conn2 = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect second quic");
    let flow2 = conn2.open_datagram(&responder_addr).await.unwrap();
    flow2.send(Bytes::from_static(b"BIG")).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while telemetry.datagram_snapshot().too_large < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("second connection oversized datagram must increment too_large");

    let recorded: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|ev| ev.kind == leshiy_quic::stats::DatagramDropKind::TooLarge)
        .collect();
    assert!(
        recorded.len() >= 3,
        "expected >=3 TooLarge outbound diagnostic events, got {recorded:?}"
    );
    assert_eq!(
        recorded[0].direction,
        leshiy_quic::stats::DatagramDirection::Outbound
    );
    assert!(recorded[0].stream_id.is_some());
    assert_eq!(
        recorded[0].conn_id, recorded[1].conn_id,
        "same QUIC connection must emit consistent ephemeral conn_id: {recorded:?}"
    );
    assert_ne!(
        recorded[0].conn_id, recorded[2].conn_id,
        "distinct QUIC connections must emit distinct ephemeral conn_ids: {recorded:?}"
    );

    drop(flow2);
    drop(conn2);
    drop(flow);
    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn connect_udp_deregisters_on_send_response_error_and_revocation() {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite, UdpEgress};
    use leshiy_reality::user::UserAdmin;

    struct GatedOpenUdpEgress {
        inner: DirectEgress,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl Egress for GatedOpenUdpEgress {
        async fn open(
            &self,
            target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            self.inner.open(target).await
        }

        async fn open_udp(&self, target: &str) -> leshiy_reality::Result<Box<dyn UdpEgress>> {
            self.entered.notify_one();
            self.release.notified().await;
            self.inner.open_udp(target).await
        }
    }

    let sid = [97; 8];
    let udp_echo = spawn_udp_echo().await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let egress = Arc::new(GatedOpenUdpEgress {
        inner: DirectEgress::allowing_private(),
        entered: entered.clone(),
        release: release.clone(),
    });
    let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());

    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let ep_task = ep.clone();
    let srv_task = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep_task,
        store.clone(),
        Masquerade::default(),
        egress,
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    ));

    // Part A: close the connection while `open_udp` is in flight so `register_guarded` runs and
    // `send_response(200)` fails -> RAII guard must immediately deregister without leaking.
    let conn1 = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let open_fut = tokio::spawn({
        let target = udp_echo.clone();
        async move {
            let _ = conn1.open_datagram(&target).await;
        }
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("server must enter open_udp");
    open_fut.abort();
    let _ = open_fut.await;
    // Give QUIC a moment to observe client stream/connection teardown, then release open_udp.
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.notify_one();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("send_response error must deregister association and exit task");

    // Part B: live association revoked via UserStore -> must deregister cleanly.
    let conn2 = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    release.notify_one();
    let flow = conn2.open_datagram(&udp_echo).await.unwrap();
    assert_eq!(telemetry.datagram_snapshot().active_associations, 1);
    store.set_enabled(&sid, false);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("revocation must deregister association and exit task");
    drop(flow);
    drop(conn2);

    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn p0_2_repro_errored_write_must_not_increment_completed_streams() {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite};

    struct FailingWriteReadPendingEgress;
    struct PendingRead;
    struct FailingWrite;

    #[async_trait::async_trait]
    impl EgressRead for PendingRead {
        async fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl EgressWrite for FailingWrite {
        async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "injected egress write error",
            ))
        }

        async fn shutdown(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl Egress for FailingWriteReadPendingEgress {
        async fn open(
            &self,
            _target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            Ok((Box::new(PendingRead), Box::new(FailingWrite)))
        }
    }

    let sid = [98; 8];
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let ep_task = ep.clone();
    let srv_task = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep_task,
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(FailingWriteReadPendingEgress),
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    ));

    let conn = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn, "example.com:443")
        .await
        .unwrap();
    send.send_data(Bytes::from_static(b"trigger-write-err"))
        .await
        .unwrap();

    // Server must immediately cancel down and terminate the stream cleanly.
    let recv_res = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .expect("egress write error must wake client without hanging");
    assert!(!matches!(recv_res, Ok(Some(_))));

    tokio::time::sleep(Duration::from_millis(50)).await;
    let snap = telemetry.wait_snapshot();
    assert_eq!(
        snap.completed_streams, 0,
        "errored stream must NOT be counted as cleanly completed: {snap:?}"
    );
    assert_eq!(
        snap.errored_streams, 1,
        "egress write error must increment errored_streams: {snap:?}"
    );

    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// Test 12+: P0.2 (half-close bounds + shutdown error propagation) & H4 (connection caps)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn quic_half_close_bounds_silent_egress_after_client_fin() {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite};

    struct SilentAfterFinEgress;
    struct PendingRead;
    struct SinkWrite;

    #[async_trait::async_trait]
    impl EgressRead for PendingRead {
        async fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl EgressWrite for SinkWrite {
        async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl Egress for SilentAfterFinEgress {
        async fn open(
            &self,
            _target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            Ok((Box::new(PendingRead), Box::new(SinkWrite)))
        }
    }

    let sid = [99; 8];
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let ep_task = ep.clone();
    let srv_task = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep_task,
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(SilentAfterFinEgress),
        leshiy_quic::server::QuicServerOptions::new()
            .with_telemetry(telemetry.clone())
            .with_half_close_timeouts(Duration::from_millis(120), Duration::from_secs(2)),
    ));

    let conn = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn, "example.com:443")
        .await
        .unwrap();
    send.send_data(Bytes::from_static(b"req-then-fin"))
        .await
        .unwrap();
    send.finish().await.unwrap();

    // Egress stays silent forever after FIN -> server must enforce half-close idle timeout (~120ms)
    // and reset the send stream so the client wakes up cleanly without hanging.
    let t0 = std::time::Instant::now();
    let recv_res = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .expect("server must bound half-close wait when egress stays silent");
    assert!(!matches!(recv_res, Ok(Some(_))));
    assert!(
        t0.elapsed() >= Duration::from_millis(80),
        "should wait roughly idle timeout before cutting off, took {:?}",
        t0.elapsed()
    );

    tokio::time::timeout(Duration::from_secs(1), async {
        while telemetry.wait_snapshot().errored_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("half-close timeout must record errored_streams");
    let snap = telemetry.wait_snapshot();
    assert_eq!(snap.completed_streams, 0);
    assert_eq!(snap.errored_streams, 1);

    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn quic_half_close_bounds_silent_client_after_egress_eof() {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite};

    struct ImmediateEofEgress;
    struct OneChunkRead(Option<Vec<u8>>);
    struct SinkWrite;

    #[async_trait::async_trait]
    impl EgressRead for OneChunkRead {
        async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some(data) = self.0.take() {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            } else {
                Ok(0)
            }
        }
    }

    #[async_trait::async_trait]
    impl EgressWrite for SinkWrite {
        async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl Egress for ImmediateEofEgress {
        async fn open(
            &self,
            _target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            Ok((
                Box::new(OneChunkRead(Some(b"egress-eof".to_vec()))),
                Box::new(SinkWrite),
            ))
        }
    }

    let sid = [100; 8];
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let ep_task = ep.clone();
    let srv_task = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep_task,
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(ImmediateEofEgress),
        leshiy_quic::server::QuicServerOptions::new()
            .with_telemetry(telemetry.clone())
            .with_half_close_timeouts(Duration::from_millis(120), Duration::from_secs(2)),
    ));

    let conn = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let (_send_held_open, mut recv) = leshiy_quic::client::open_connect(&conn, "example.com:443")
        .await
        .unwrap();

    // Read full response + clean server FIN, intentionally keeping `_send_held_open` open without FIN.
    let mut got = Vec::new();
    while let Some(mut chunk) = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap()
    {
        got.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(got, b"egress-eof");

    // Server's upload half must time out after ~120ms instead of hanging forever.
    tokio::time::timeout(Duration::from_secs(2), async {
        while telemetry.wait_snapshot().errored_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server must bound half-close wait when client never sends FIN");
    let snap = telemetry.wait_snapshot();
    assert_eq!(snap.completed_streams, 0);
    assert_eq!(snap.errored_streams, 1);

    drop(_send_held_open);
    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn quic_half_close_preserves_delayed_response_and_propagates_shutdown_error() {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite};

    struct DelayedOrFailShutdownEgress {
        fail_shutdown: bool,
    }
    struct DelayedRead {
        fin_rx: Option<tokio::sync::oneshot::Receiver<()>>,
        payload: Option<Vec<u8>>,
        fail_shutdown: bool,
    }
    struct NotifyWrite {
        fin_tx: Option<tokio::sync::oneshot::Sender<()>>,
        fail_shutdown: bool,
    }

    #[async_trait::async_trait]
    impl EgressRead for DelayedRead {
        async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_shutdown {
                std::future::pending().await
            } else {
                if let Some(rx) = self.fin_rx.take() {
                    let _ = rx.await;
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                if let Some(data) = self.payload.take() {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok(n)
                } else {
                    Ok(0)
                }
            }
        }
    }

    #[async_trait::async_trait]
    impl EgressWrite for NotifyWrite {
        async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> std::io::Result<()> {
            if self.fail_shutdown {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "injected egress shutdown error",
                ));
            }
            if let Some(tx) = self.fin_tx.take() {
                let _ = tx.send(());
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl Egress for DelayedOrFailShutdownEgress {
        async fn open(
            &self,
            _target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            let (tx, rx) = tokio::sync::oneshot::channel();
            Ok((
                Box::new(DelayedRead {
                    fin_rx: Some(rx),
                    payload: Some(b"delayed-half-close-ok".to_vec()),
                    fail_shutdown: self.fail_shutdown,
                }),
                Box::new(NotifyWrite {
                    fin_tx: Some(tx),
                    fail_shutdown: self.fail_shutdown,
                }),
            ))
        }
    }

    // Part A: clean delayed response within half-close idle budget completes cleanly.
    let sid = [101; 8];
    let tel_ok = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep1 = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr1 = ep1.local_addr().unwrap();
    let srv1 = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep1.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DelayedOrFailShutdownEgress {
            fail_shutdown: false,
        }),
        leshiy_quic::server::QuicServerOptions::new()
            .with_telemetry(tel_ok.clone())
            .with_half_close_timeouts(Duration::from_millis(500), Duration::from_secs(2)),
    ));

    let conn1 = connect_quic(addr1, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let (mut send1, mut recv1) = leshiy_quic::client::open_connect(&conn1, "example.com:443")
        .await
        .unwrap();
    send1.send_data(Bytes::from_static(b"req")).await.unwrap();
    send1.finish().await.unwrap();
    let mut got = Vec::new();
    while let Some(mut chunk) = tokio::time::timeout(Duration::from_secs(2), recv1.recv_data())
        .await
        .unwrap()
        .unwrap()
    {
        got.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(got, b"delayed-half-close-ok");
    tokio::time::timeout(Duration::from_secs(1), async {
        while tel_ok.wait_snapshot().completed_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(tel_ok.wait_snapshot().completed_streams, 1);
    assert_eq!(tel_ok.wait_snapshot().errored_streams, 0);
    ep1.close(0u32.into(), b"done");
    srv1.abort();
    let _ = srv1.await;

    // Part B: egress shutdown() error propagates immediately (does NOT wait 5s idle timeout!).
    let tel_err = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs2, key2) = self_signed();
    let pin2 = cert_sha256(certs2[0].as_ref());
    let ep2 = server_endpoint("127.0.0.1:0".parse().unwrap(), certs2, key2).unwrap();
    let addr2 = ep2.local_addr().unwrap();
    let srv2 = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep2.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DelayedOrFailShutdownEgress {
            fail_shutdown: true,
        }),
        leshiy_quic::server::QuicServerOptions::new()
            .with_telemetry(tel_err.clone())
            .with_half_close_timeouts(Duration::from_secs(5), Duration::from_secs(10)),
    ));

    let conn2 = connect_quic(addr2, "example.test", sid, CertVerification::Pinned(pin2))
        .await
        .unwrap();
    let (mut send2, mut recv2) = leshiy_quic::client::open_connect(&conn2, "example.com:443")
        .await
        .unwrap();
    send2.send_data(Bytes::from_static(b"req")).await.unwrap();
    let t0 = std::time::Instant::now();
    send2.finish().await.unwrap();
    let recv_res = tokio::time::timeout(Duration::from_secs(2), recv2.recv_data())
        .await
        .expect(
            "egress shutdown error must cancel down immediately without waiting for idle timeout",
        );
    assert!(!matches!(recv_res, Ok(Some(_))));
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "shutdown error must propagate immediately, took {:?}",
        t0.elapsed()
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while tel_err.wait_snapshot().errored_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(tel_err.wait_snapshot().completed_streams, 0);
    assert_eq!(tel_err.wait_snapshot().errored_streams, 1);

    ep2.close(0u32.into(), b"done");
    srv2.abort();
    let _ = srv2.await;
}

#[tokio::test]
async fn quic_half_close_bounds_trickle_total_limit() {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite};

    struct TrickleEgress;
    struct TrickleRead(Option<tokio::sync::oneshot::Receiver<()>>);
    struct NotifyWrite(Option<tokio::sync::oneshot::Sender<()>>);

    #[async_trait::async_trait]
    impl EgressRead for TrickleRead {
        async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some(rx) = self.0.take() {
                let _ = rx.await;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
            buf[0] = b'x';
            Ok(1)
        }
    }

    #[async_trait::async_trait]
    impl EgressWrite for NotifyWrite {
        async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> std::io::Result<()> {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl Egress for TrickleEgress {
        async fn open(
            &self,
            _target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            let (tx, rx) = tokio::sync::oneshot::channel();
            Ok((
                Box::new(TrickleRead(Some(rx))),
                Box::new(NotifyWrite(Some(tx))),
            ))
        }
    }

    let sid = [102; 8];
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(TrickleEgress),
        leshiy_quic::server::QuicServerOptions::new()
            .with_telemetry(telemetry.clone())
            .with_half_close_timeouts(Duration::from_millis(200), Duration::from_millis(260)),
    ));

    let conn = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn, "example.com:443")
        .await
        .unwrap();
    send.finish().await.unwrap();

    // Drain trickled bytes until server enforces total half-close drain limit (~260ms).
    let t0 = std::time::Instant::now();
    let mut trickled = 0usize;
    let drain_res = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(Some(chunk)) = recv.recv_data().await {
            trickled += chunk.remaining();
        }
    })
    .await;
    assert!(drain_res.is_ok(), "total limit must stop endless trickle");
    assert!(
        trickled > 0,
        "expected some trickled bytes before total cap"
    );
    assert!(
        t0.elapsed() >= Duration::from_millis(200),
        "expected trickle to hit total limit, elapsed {:?}",
        t0.elapsed()
    );

    tokio::time::timeout(Duration::from_secs(1), async {
        while telemetry.wait_snapshot().errored_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(telemetry.wait_snapshot().completed_streams, 0);
    assert_eq!(telemetry.wait_snapshot().errored_streams, 1);

    ep.close(0u32.into(), b"done");
    srv.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn quic_server_enforces_bounded_connection_limits_and_releases_on_close() {
    let sid = [103; 8];
    let echo = spawn_echo().await;
    let limits = leshiy_quic::server::QuicConnectionLimits {
        max_conns: 2,
        max_conns_per_ip: 2,
        max_pending_handshakes: 2,
    };
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let (ep, _audit) = leshiy_quic::endpoint::server_endpoint_with_limits(
        "127.0.0.1:0".parse().unwrap(),
        certs,
        key,
        leshiy_quic::endpoint::QuicTransportProfile::Balanced,
        leshiy_quic::endpoint::QuicTuningConfig::aegis_default(),
        Some(limits.max_pending_handshakes),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
        leshiy_quic::server::QuicServerOptions::new().with_connection_limits(limits),
    ));

    // Connections 1 & 2 succeed up to max_conns=2. Use raw quinn::Connection for conn1 so we
    // can send an immediate QUIC CONNECTION_CLOSE frame when testing slot release.
    let cli_ep1 = leshiy_quic::endpoint::client_endpoint(CertVerification::Pinned(pin), addr)
        .expect("client endpoint 1");
    let raw_conn1 = cli_ep1
        .connect(addr, "example.test")
        .unwrap()
        .await
        .expect("conn1 within limit");
    let conn2 = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("conn2 within limit");

    // Verify conn2 carries traffic while both slots are occupied.
    let (mut s2, mut r2) = leshiy_quic::client::open_connect(&conn2, &echo)
        .await
        .unwrap();
    s2.send_data(Bytes::from_static(b"c2")).await.unwrap();
    let mut c = tokio::time::timeout(Duration::from_secs(2), r2.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(c.copy_to_bytes(c.remaining()).as_ref(), b"c2");

    // Connection 3 exceeds max_conns=2 -> server silently ignores it so handshake times out.
    let conn3_attempt = tokio::time::timeout(
        Duration::from_millis(350),
        connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin)),
    )
    .await;
    assert!(
        conn3_attempt.is_err(),
        "3rd concurrent QUIC connection must be silently ignored when cap=2"
    );

    // Close conn1 explicitly to free a slot; confirm a new connection now succeeds.
    raw_conn1.close(0u32.into(), b"release slot");
    drop(raw_conn1);
    drop(cli_ep1);
    let mut conn3 = None;
    for _ in 0..20 {
        if let Ok(Ok(c)) = tokio::time::timeout(
            Duration::from_millis(400),
            connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin)),
        )
        .await
        {
            conn3 = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let conn3 = conn3.expect("releasing a connection slot must allow a new QUIC connection");
    let (mut s3, mut r3) = leshiy_quic::client::open_connect(&conn3, &echo)
        .await
        .unwrap();
    s3.send_data(Bytes::from_static(b"c3")).await.unwrap();
    let mut c = tokio::time::timeout(Duration::from_secs(2), r3.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(c.copy_to_bytes(c.remaining()).as_ref(), b"c3");

    drop(s2);
    drop(r2);
    drop(conn2);
    drop(conn3);
    ep.close(0u32.into(), b"done");
    srv.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn quic_half_close_bounds_hanging_first_egress_shutdown_and_keeps_sibling_healthy() {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite};

    struct RoutingHangShutdownEgress {
        direct: DirectEgress,
    }
    struct PendingRead;
    struct PendingShutdownWrite;

    #[async_trait::async_trait]
    impl EgressRead for PendingRead {
        async fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl EgressWrite for PendingShutdownWrite {
        async fn write_all(&mut self, _buf: &[u8]) -> std::io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> std::io::Result<()> {
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl Egress for RoutingHangShutdownEgress {
        async fn open(
            &self,
            target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            if target == "hang-shutdown:443" {
                Ok((Box::new(PendingRead), Box::new(PendingShutdownWrite)))
            } else {
                self.direct.open(target).await
            }
        }
    }

    let sid = [104; 8];
    let echo = spawn_echo().await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(RoutingHangShutdownEgress {
            direct: DirectEgress::allowing_private(),
        }),
        leshiy_quic::server::QuicServerOptions::new()
            .with_telemetry(telemetry.clone())
            .with_half_close_timeouts(Duration::from_millis(120), Duration::from_secs(2)),
    ));

    let conn = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();

    // Open a healthy sibling stream on the same QUIC connection first.
    let (mut sib_send, mut sib_recv) = leshiy_quic::client::open_connect(&conn, &echo)
        .await
        .unwrap();
    sib_send
        .send_data(Bytes::from_static(b"sibling-before"))
        .await
        .unwrap();
    let mut c = tokio::time::timeout(Duration::from_secs(2), sib_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(c.copy_to_bytes(c.remaining()).as_ref(), b"sibling-before");

    // Open a second stream whose egress `shutdown()` stays Pending forever and `read()` is silent.
    let (mut hang_send, mut hang_recv) =
        leshiy_quic::client::open_connect(&conn, "hang-shutdown:443")
            .await
            .unwrap();
    hang_send
        .send_data(Bytes::from_static(b"first-fin-payload"))
        .await
        .unwrap();
    let t0 = std::time::Instant::now();
    hang_send.finish().await.unwrap();

    // High #1: first client FIN must mark half-close BEFORE `ew.shutdown().await` so an
    // infinitely pending first shutdown times out within `half_close_idle_timeout`.
    let recv_res = tokio::time::timeout(Duration::from_secs(1), hang_recv.recv_data())
        .await
        .expect("infinitely pending first egress shutdown must time out within half_close_idle");
    assert!(!matches!(recv_res, Ok(Some(_))));
    assert!(
        t0.elapsed() >= Duration::from_millis(80),
        "should enforce half_close_idle_timeout (~120ms), took {:?}",
        t0.elapsed()
    );

    tokio::time::timeout(Duration::from_secs(1), async {
        while telemetry.wait_snapshot().errored_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed-out first shutdown must increment errored_streams");
    let snap_mid = telemetry.wait_snapshot();
    assert_eq!(snap_mid.completed_streams, 0);
    assert_eq!(snap_mid.errored_streams, 1);

    // Sibling stream on the same QUIC connection must remain unaffected and finish cleanly.
    sib_send
        .send_data(Bytes::from_static(b"sibling-after"))
        .await
        .unwrap();
    let mut c2 = tokio::time::timeout(Duration::from_secs(2), sib_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(c2.copy_to_bytes(c2.remaining()).as_ref(), b"sibling-after");
    sib_send.finish().await.unwrap();
    let eof = tokio::time::timeout(Duration::from_secs(2), sib_recv.recv_data())
        .await
        .unwrap()
        .unwrap();
    assert!(eof.is_none());

    tokio::time::timeout(Duration::from_secs(1), async {
        while telemetry.wait_snapshot().completed_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("healthy sibling stream must record completed_streams == 1");
    let snap_end = telemetry.wait_snapshot();
    assert_eq!(snap_end.completed_streams, 1);
    assert_eq!(snap_end.errored_streams, 1);

    drop(conn);
    ep.close(0u32.into(), b"done");
    srv.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn quic_live_bidirectional_idle_exceeding_half_close_timeout_succeeds() {
    let sid = [105; 8];
    let echo = spawn_echo().await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(DirectEgress::allowing_private()),
        leshiy_quic::server::QuicServerOptions::new()
            .with_telemetry(telemetry.clone())
            .with_half_close_timeouts(Duration::from_millis(100), Duration::from_millis(500)),
    ));

    let conn = connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .unwrap();
    let (mut send, mut recv) = leshiy_quic::client::open_connect(&conn, &echo)
        .await
        .unwrap();

    send.send_data(Bytes::from_static(b"before-idle"))
        .await
        .unwrap();
    let mut c1 = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(c1.copy_to_bytes(c1.remaining()).as_ref(), b"before-idle");

    // Stay completely idle for > 2.5x half_close_idle_timeout BEFORE either side sends FIN.
    tokio::time::sleep(Duration::from_millis(260)).await;

    send.send_data(Bytes::from_static(b"after-idle"))
        .await
        .unwrap();
    let mut c2 = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(c2.copy_to_bytes(c2.remaining()).as_ref(), b"after-idle");

    // Cleanly close both halves.
    send.finish().await.unwrap();
    let eof = tokio::time::timeout(Duration::from_secs(2), recv.recv_data())
        .await
        .unwrap()
        .unwrap();
    assert!(eof.is_none());

    tokio::time::timeout(Duration::from_secs(1), async {
        while telemetry.wait_snapshot().completed_streams == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let snap = telemetry.wait_snapshot();
    assert_eq!(snap.completed_streams, 1);
    assert_eq!(snap.errored_streams, 0);

    drop(conn);
    ep.close(0u32.into(), b"done");
    srv.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn quic_server_enforces_shared_session_and_egress_semaphores_and_releases_on_close_or_error()
{
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite, UdpEgress};

    struct RoutingFailOpenEgress {
        direct: DirectEgress,
    }

    #[async_trait::async_trait]
    impl Egress for RoutingFailOpenEgress {
        async fn open(
            &self,
            target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            if target == "fail-open:443" {
                return Err(leshiy_reality::RealityError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "injected egress open failure",
                )));
            }
            self.direct.open(target).await
        }

        async fn open_udp(&self, target: &str) -> leshiy_reality::Result<Box<dyn UdpEgress>> {
            if target == "fail-udp:53" {
                return Err(leshiy_reality::RealityError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "injected udp egress open failure",
                )));
            }
            self.direct.open_udp(target).await
        }
    }

    let sid = [106; 8];
    let echo = spawn_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let shared_session_sem = Arc::new(tokio::sync::Semaphore::new(2));
    let shared_egress_sem = Arc::new(tokio::sync::Semaphore::new(2));
    let limits = leshiy_quic::server::QuicConnectionLimits {
        max_conns: 16,
        max_conns_per_ip: 16,
        max_pending_handshakes: 16,
    };

    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr = ep.local_addr().unwrap();
    let srv = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep.clone(),
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        Masquerade::default(),
        Arc::new(RoutingFailOpenEgress {
            direct: DirectEgress::allowing_private(),
        }),
        leshiy_quic::server::QuicServerOptions::new()
            .with_connection_limits(limits)
            .with_shared_session_semaphore(shared_session_sem.clone())
            .with_shared_egress_semaphore(shared_egress_sem.clone()),
    ));

    // Part A: Shared L1+L2 session semaphore (simulate L2 REALITY holding 1 of 2 permits).
    let l2_session_permit = shared_session_sem
        .clone()
        .try_acquire_owned()
        .expect("acquire simulated L2 session permit");
    assert_eq!(shared_session_sem.available_permits(), 1);

    // 1st QUIC connection takes the remaining shared session permit.
    let cli_ep1 = leshiy_quic::endpoint::client_endpoint(CertVerification::Pinned(pin), addr)
        .expect("client endpoint 1");
    let raw_conn1 = cli_ep1
        .connect(addr, "example.test")
        .unwrap()
        .await
        .expect("conn1 within shared session budget");
    assert_eq!(shared_session_sem.available_permits(), 0);

    // 2nd QUIC connection exceeds shared session budget (even though local max_conns=16) -> ignored.
    let blocked_conn = tokio::time::timeout(
        Duration::from_millis(300),
        connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin)),
    )
    .await;
    assert!(
        blocked_conn.is_err(),
        "QUIC connection must be silently ignored when shared L1+L2 session semaphore is exhausted"
    );

    // Releasing L2's permit immediately allows a new QUIC connection to succeed.
    drop(l2_session_permit);
    assert_eq!(shared_session_sem.available_permits(), 1);
    let conn2 = tokio::time::timeout(
        Duration::from_secs(2),
        connect_quic(addr, "example.test", sid, CertVerification::Pinned(pin)),
    )
    .await
    .expect("releasing L2 permit must allow QUIC connection")
    .expect("conn2 should connect");
    assert_eq!(shared_session_sem.available_permits(), 0);

    // Closing conn1 synchronously releases its shared session permit back to 1.
    raw_conn1.close(0u32.into(), b"release shared permit");
    drop(raw_conn1);
    drop(cli_ep1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while shared_session_sem.available_permits() != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closing QUIC connection must release its shared session permit");

    // Part B: Shared egress semaphore bounds concurrent TCP + UDP tunnels and releases on close/error.
    assert_eq!(shared_egress_sem.available_permits(), 2);

    // 1st egress tunnel: TCP CONNECT.
    let (mut tcp_send, mut tcp_recv) = leshiy_quic::client::open_connect(&conn2, &echo)
        .await
        .expect("first TCP CONNECT within egress cap");
    assert_eq!(shared_egress_sem.available_permits(), 1);

    // 2nd egress tunnel: CONNECT-UDP.
    let udp_flow = conn2
        .open_datagram(&udp_echo)
        .await
        .expect("second egress (UDP) within egress cap");
    assert_eq!(shared_egress_sem.available_permits(), 0);

    // 3rd TCP CONNECT must be rejected cleanly with HTTP 503 without killing the QUIC connection.
    let tcp_over = leshiy_quic::client::open_connect(&conn2, &echo).await;
    assert!(
        matches!(tcp_over, Err(leshiy_quic::QuicError::ConnectStatus(503))),
        "expected HTTP 503 when shared egress cap exhausted, got {}",
        match tcp_over {
            Ok(_) => "Ok(stream)".to_string(),
            Err(e) => format!("Err({e:?})"),
        }
    );

    // 3rd CONNECT-UDP must also be rejected cleanly with HTTP 503.
    let udp_over = conn2.open_datagram(&udp_echo).await;
    assert!(
        matches!(udp_over, Err(leshiy_quic::QuicError::ConnectStatus(503))),
        "expected HTTP 503 for CONNECT-UDP when shared egress cap exhausted, got {}",
        match udp_over {
            Ok(_) => "Ok(flow)".to_string(),
            Err(e) => format!("Err({e:?})"),
        }
    );

    // Closing the UDP association immediately releases 1 egress permit.
    drop(udp_flow);
    tokio::time::timeout(Duration::from_secs(2), async {
        while shared_egress_sem.available_permits() != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dropping UDP association must release egress permit");

    // Egress open failures (TCP 502 and UDP 502) must NOT leak egress permits!
    let tcp_err = leshiy_quic::client::open_connect(&conn2, "fail-open:443").await;
    assert!(
        matches!(tcp_err, Err(leshiy_quic::QuicError::ConnectStatus(502))),
        "expected 502 on TCP egress failure, got {}",
        match tcp_err {
            Ok(_) => "Ok(stream)".to_string(),
            Err(e) => format!("Err({e:?})"),
        }
    );
    let udp_err = conn2.open_datagram("fail-udp:53").await;
    assert!(
        matches!(udp_err, Err(leshiy_quic::QuicError::ConnectStatus(502))),
        "expected 502 on UDP egress failure"
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while shared_egress_sem.available_permits() != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("failed TCP/UDP egress opens must immediately release egress permits");

    // Existing TCP stream still works, and closing it releases the final egress permit back to 2.
    tcp_send
        .send_data(Bytes::from_static(b"still-healthy"))
        .await
        .unwrap();
    let mut got = tokio::time::timeout(Duration::from_secs(2), tcp_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        got.copy_to_bytes(got.remaining()).as_ref(),
        b"still-healthy"
    );
    tcp_send.finish().await.unwrap();
    let eof = tokio::time::timeout(Duration::from_secs(2), tcp_recv.recv_data())
        .await
        .unwrap()
        .unwrap();
    assert!(eof.is_none());

    tokio::time::timeout(Duration::from_secs(2), async {
        while shared_egress_sem.available_permits() != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closing all TCP/UDP tunnels must restore full shared egress permit count");

    drop(conn2);
    ep.close(0u32.into(), b"done");
    tokio::time::timeout(Duration::from_secs(2), async {
        while shared_session_sem.available_permits() != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closing all QUIC connections must restore full shared session permit count");

    srv.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn connect_udp_dns_like_burst_after_tcp_connect_drains_tasks_without_endpoint_shutdown() {
    let sid = [107; 8];
    let tcp_echo = spawn_echo().await;
    let (udp_dns_a, receipts_a) = spawn_prefixed_udp_responder(b"DNSA:").await;
    let (udp_dns_b, receipts_b) = spawn_prefixed_udp_responder(b"DNSB:").await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (server, pin, ep, srv_task) = start_server_with_options(
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    )
    .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");

    // 1. Open an HTTP/3 TCP CONNECT stream first on the same QuicConn so StreamId 0 is TCP.
    let (mut tcp_send, mut tcp_recv) = leshiy_quic::client::open_connect(&conn, &tcp_echo)
        .await
        .expect("open HTTP/3 TCP CONNECT stream before UDP burst");
    tcp_send
        .send_data(Bytes::from_static(b"tcp-before-dns-burst"))
        .await
        .unwrap();
    let mut tcp_chunk = tokio::time::timeout(Duration::from_secs(2), tcp_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        tcp_chunk.copy_to_bytes(tcp_chunk.remaining()).as_ref(),
        b"tcp-before-dns-burst"
    );

    // 2. Immediately open 2 concurrent CONNECT-UDP associations on the same QuicConn.
    let assoc_a = conn
        .open_datagram(&udp_dns_a)
        .await
        .expect("open DNS association A");
    let assoc_b = conn
        .open_datagram(&udp_dns_b)
        .await
        .expect("open DNS association B");

    let live = telemetry.datagram_snapshot();
    assert_eq!(live.active_associations, 2);
    assert_eq!(live.active_udp_tasks, 2);
    assert_eq!(live.active_demux_tasks, 1);

    // 3. Drive 20 rapid small bidirectional DNS-like UDP packets (10 per association), interleaved.
    const PER_ASSOC: usize = 10;
    let make_dns_query = |assoc_tag: u8, seq: u8| -> Vec<u8> {
        // Minimal DNS header (12 bytes: txid, RD flag, QDCOUNT=1) + QNAME label + QTYPE/QCLASS.
        // seq=0 intentionally begins with 0x00 to exercise leading-zero payload framing too.
        vec![
            seq, assoc_tag, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x04, b't', b'e', b's', b't', 0x00, 0x00, 0x01,
            0x00, 0x01,
        ]
    };

    let mut expected_a = Vec::with_capacity(PER_ASSOC);
    let mut expected_b = Vec::with_capacity(PER_ASSOC);
    for seq in 0..(PER_ASSOC as u8) {
        let qa = make_dns_query(0x0A, seq);
        let qb = make_dns_query(0x0B, seq);
        let mut ra = b"DNSA:".to_vec();
        ra.extend_from_slice(&qa);
        expected_a.push(ra);
        let mut rb = b"DNSB:".to_vec();
        rb.extend_from_slice(&qb);
        expected_b.push(rb);

        assoc_a.send(Bytes::from(qa)).await.unwrap();
        assoc_b.send(Bytes::from(qb)).await.unwrap();
    }

    let recv_a = async {
        let mut out = Vec::with_capacity(PER_ASSOC);
        for _ in 0..PER_ASSOC {
            let pkt = tokio::time::timeout(Duration::from_secs(3), assoc_a.recv())
                .await
                .expect("DNS burst reply A timed out")
                .expect("association A unexpectedly closed");
            out.push(pkt.to_vec());
        }
        out
    };
    let recv_b = async {
        let mut out = Vec::with_capacity(PER_ASSOC);
        for _ in 0..PER_ASSOC {
            let pkt = tokio::time::timeout(Duration::from_secs(3), assoc_b.recv())
                .await
                .expect("DNS burst reply B timed out")
                .expect("association B unexpectedly closed");
            out.push(pkt.to_vec());
        }
        out
    };
    let (mut got_a, mut got_b) = tokio::join!(recv_a, recv_b);
    got_a.sort();
    expected_a.sort();
    got_b.sort();
    expected_b.sort();
    assert_eq!(
        got_a, expected_a,
        "association A must receive all 10 DNS-like replies intact"
    );
    assert_eq!(
        got_b, expected_b,
        "association B must receive all 10 DNS-like replies intact"
    );
    assert_eq!(receipts_a.lock().unwrap().len(), PER_ASSOC);
    assert_eq!(receipts_b.lock().unwrap().len(), PER_ASSOC);

    // Confirm the TCP CONNECT stream on the same QuicConn is still healthy after the burst.
    tcp_send
        .send_data(Bytes::from_static(b"tcp-after-dns-burst"))
        .await
        .unwrap();
    let mut tcp_chunk2 = tokio::time::timeout(Duration::from_secs(2), tcp_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        tcp_chunk2.copy_to_bytes(tcp_chunk2.remaining()).as_ref(),
        b"tcp-after-dns-burst"
    );

    // 4. Close BOTH UDP associations WITHOUT shutting down the server endpoint or QuicConn first!
    drop(assoc_a);
    drop(assoc_b);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("active_associations and active_udp_tasks must reach 0 without endpoint shutdown");

    let snap_alive = telemetry.datagram_snapshot();
    assert_eq!(snap_alive.active_associations, 0);
    assert_eq!(snap_alive.active_udp_tasks, 0);
    assert_eq!(
        snap_alive.active_demux_tasks, 1,
        "QUIC connection and server endpoint must still be live when UDP gauges hit 0"
    );
    assert_eq!(snap_alive.decode_error, 0);
    assert_eq!(snap_alive.unknown_stream, 0);
    assert_eq!(snap_alive.queue_full, 0);
    assert_eq!(snap_alive.queue_closed, 0);
    assert_eq!(snap_alive.too_large, 0);

    // Clean teardown at the very end.
    drop(tcp_send);
    drop(tcp_recv);
    drop(conn);
    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

/// Parsed RFC 1035 DNS wire message used to strictly validate both queries and responses (M13).
#[derive(Debug, PartialEq, Eq)]
struct ParsedDnsMessage {
    txid: u16,
    qr: bool,
    rd: bool,
    ra: bool,
    rcode: u8,
    qdcount: u16,
    ancount: u16,
    qname: String,
    qtype: u16,
    qclass: u16,
    answers_a: Vec<[u8; 4]>,
}

/// Encode a valid RFC 1035 DNS wire query for `labels` with QTYPE=A (1) and QCLASS=IN (1),
/// placing the discriminator in the 16-bit transaction ID (bytes 0..2) and preserving the `0x00`
/// root label terminator (M13).
fn encode_dns_a_query(txid: u16, labels: &[&str]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[
        0x01, 0x00, // flags: QR=0 (query), OPCODE=0, RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    ]);
    for label in labels {
        let b = label.as_bytes();
        assert!(!b.is_empty() && b.len() <= 63, "invalid DNS label length");
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0x00); // root label terminator
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    pkt
}

/// Decode a DNS domain name starting at `offset` with RFC 1035 bounds checks and optional
/// compression-pointer resolution (`allow_pointers`), returning `(fqdn, next_offset)`.
fn parse_dns_name(
    pkt: &[u8],
    start: usize,
    allow_pointers: bool,
) -> std::result::Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut next_after_name = start;
    let mut total_wire_len = 0usize;
    let mut hops = 0usize;

    loop {
        if pos >= pkt.len() {
            return Err(format!("truncated DNS name at offset {pos}"));
        }
        let len_byte = pkt[pos];
        if len_byte == 0 {
            if !jumped {
                next_after_name = pos + 1;
            }
            break;
        }
        if (len_byte & 0xC0) == 0xC0 {
            if !allow_pointers {
                return Err(format!("unexpected compression pointer at offset {pos}"));
            }
            if pos + 1 >= pkt.len() {
                return Err(format!("truncated compression pointer at offset {pos}"));
            }
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return Err(format!("compression pointer {ptr} out of bounds"));
            }
            if !jumped {
                next_after_name = pos + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 16 {
                return Err("DNS compression pointer loop".into());
            }
            pos = ptr;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return Err(format!("invalid DNS label tag 0x{len_byte:02x} at {pos}"));
        }
        let label_len = len_byte as usize;
        pos += 1;
        if pos + label_len > pkt.len() {
            return Err(format!(
                "DNS label length {label_len} at offset {} exceeds packet length {}",
                pos - 1,
                pkt.len()
            ));
        }
        total_wire_len += 1 + label_len;
        if total_wire_len > 255 {
            return Err("DNS name exceeds 255 bytes".into());
        }
        let label = std::str::from_utf8(&pkt[pos..pos + label_len])
            .map_err(|_| format!("non-UTF8 DNS label at offset {pos}"))?;
        labels.push(label.to_string());
        pos += label_len;
    }

    Ok((labels.join("."), next_after_name))
}

/// Parse and strictly validate an RFC 1035 DNS wire query or A-record response (M13).
fn parse_dns_wire_message(pkt: &[u8]) -> std::result::Result<ParsedDnsMessage, String> {
    if pkt.len() < 12 {
        return Err(format!("DNS packet too short: {} bytes", pkt.len()));
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    if qdcount != 1 || nscount != 0 || arcount != 0 {
        return Err(format!(
            "unexpected section counts qd={qdcount} ns={nscount} ar={arcount}"
        ));
    }

    let (qname, mut offset) = parse_dns_name(pkt, 12, false)?;
    if offset + 4 > pkt.len() {
        return Err(format!(
            "truncated DNS question tail at offset {offset} (len={})",
            pkt.len()
        ));
    }
    let qtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
    let qclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
    offset += 4;

    let mut answers_a = Vec::with_capacity(ancount as usize);
    for _ in 0..ancount {
        let (aname, next_off) = parse_dns_name(pkt, offset, true)?;
        if aname != qname {
            return Err(format!("answer name {aname:?} != question {qname:?}"));
        }
        offset = next_off;
        if offset + 10 > pkt.len() {
            return Err(format!("truncated DNS answer header at offset {offset}"));
        }
        let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let rclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
        let _ttl = u32::from_be_bytes([
            pkt[offset + 4],
            pkt[offset + 5],
            pkt[offset + 6],
            pkt[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > pkt.len() {
            return Err(format!(
                "truncated DNS answer RDATA ({rdlength} bytes at offset {offset})"
            ));
        }
        if rtype == 1 && rclass == 1 {
            if rdlength != 4 {
                return Err(format!("invalid A-record RDLENGTH {rdlength}"));
            }
            answers_a.push([
                pkt[offset],
                pkt[offset + 1],
                pkt[offset + 2],
                pkt[offset + 3],
            ]);
        }
        offset += rdlength;
    }

    if offset != pkt.len() {
        return Err(format!(
            "trailing garbage in DNS packet: consumed {offset} of {} bytes",
            pkt.len()
        ));
    }

    Ok(ParsedDnsMessage {
        txid,
        qr: (flags & 0x8000) != 0,
        rd: (flags & 0x0100) != 0,
        ra: (flags & 0x0080) != 0,
        rcode: (flags & 0x000F) as u8,
        qdcount,
        ancount,
        qname,
        qtype,
        qclass,
        answers_a,
    })
}

/// Spawn a real RFC 1035 DNS wire responder that validates every incoming query with
/// [`parse_dns_wire_message`] and replies with a valid DNS A-record response carrying `answer_ip`
/// (RFC 5737 TEST-NET-2). Records `(valid_queries, invalid_queries)` for assertions (M13).
async fn spawn_dns_wire_responder(
    answer_ip: [u8; 4],
) -> (
    String,
    Arc<std::sync::Mutex<Vec<u16>>>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap().to_string();
    let valid_txids = Arc::new(std::sync::Mutex::new(Vec::new()));
    let invalid_errors = Arc::new(std::sync::Mutex::new(Vec::new()));
    let valid_c = valid_txids.clone();
    let invalid_c = invalid_errors.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else {
                break;
            };
            let query = &buf[..n];
            match parse_dns_wire_message(query) {
                Ok(parsed)
                    if !parsed.qr
                        && parsed.qdcount == 1
                        && parsed.ancount == 0
                        && parsed.qtype == 1
                        && parsed.qclass == 1
                        && parsed.qname == "example.test" =>
                {
                    valid_c.lock().unwrap().push(parsed.txid);
                    // Build a valid RFC 1035 DNS A response echoing the question section and
                    // appending an A-record answer with compression pointer 0xC00C -> offset 12.
                    let mut reply = Vec::with_capacity(query.len() + 16);
                    reply.extend_from_slice(&parsed.txid.to_be_bytes());
                    reply.extend_from_slice(&[
                        0x81, 0x80, // QR=1 (response), RD=1, RA=1, RCODE=0 (NOERROR)
                        0x00, 0x01, // QDCOUNT=1
                        0x00, 0x01, // ANCOUNT=1
                        0x00, 0x00, // NSCOUNT=0
                        0x00, 0x00, // ARCOUNT=0
                    ]);
                    reply.extend_from_slice(&query[12..]); // exact question section
                    reply.extend_from_slice(&[
                        0xC0, 0x0C, // NAME pointer to QNAME at offset 12
                        0x00, 0x01, // TYPE = A
                        0x00, 0x01, // CLASS = IN
                        0x00, 0x00, 0x00, 0x3C, // TTL = 60s
                        0x00, 0x04, // RDLENGTH = 4
                    ]);
                    reply.extend_from_slice(&answer_ip);
                    let _ = s.send_to(&reply, from).await;
                }
                Ok(parsed) => {
                    invalid_c
                        .lock()
                        .unwrap()
                        .push(format!("unexpected DNS query content: {parsed:?}"));
                }
                Err(err) => {
                    invalid_c.lock().unwrap().push(err);
                }
            }
        }
    });
    (addr, valid_txids, invalid_errors)
}

#[tokio::test]
async fn connect_udp_1000_dns_queries_records_zero_errors_and_drains_cleanly() {
    // Regression sanity check for M13: prove our DNS wire validator rejects the old malformed
    // packet where `assoc_tag` (0x0A) overwrote the `0x00` root label terminator at offset 25.
    let old_malformed = vec![
        0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x04, b't', b'e', b's', b't', 0x0A, 0x00, 0x01, 0x00, 0x01,
    ];
    assert!(
        parse_dns_wire_message(&old_malformed).is_err(),
        "DNS wire validator must reject packets missing the 0x00 root label terminator"
    );

    // RFC 5737 TEST-NET-2 A-record answers distinguishing Association A vs Association B with zero
    // cross-talk.
    const IP_A: [u8; 4] = [198, 51, 100, 10];
    const IP_B: [u8; 4] = [198, 51, 100, 20];

    let sid = [108; 8];
    let tcp_echo = spawn_echo().await;
    let (udp_dns_a, valid_a, invalid_a) = spawn_dns_wire_responder(IP_A).await;
    let (udp_dns_b, valid_b, invalid_b) = spawn_dns_wire_responder(IP_B).await;
    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let (server, pin, ep, srv_task) = start_server_with_options(
        Arc::new(InMemoryUserStore::from_short_ids([sid])),
        leshiy_quic::server::QuicServerOptions::new().with_telemetry(telemetry.clone()),
    )
    .await;

    let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");

    // Open an active TCP CONNECT stream alongside two concurrent CONNECT-UDP associations.
    let (mut tcp_send, mut tcp_recv) = leshiy_quic::client::open_connect(&conn, &tcp_echo)
        .await
        .expect("open HTTP/3 TCP CONNECT stream before 1000-DNS burst");
    let assoc_a = conn
        .open_datagram(&udp_dns_a)
        .await
        .expect("open DNS association A");
    let assoc_b = conn
        .open_datagram(&udp_dns_b)
        .await
        .expect("open DNS association B");

    // Disjoint transaction-ID spaces carry the association discriminator inside bytes 0..2:
    //   assoc A: 0x0000..0x01F4 (seq=0 starts with leading 0x00 0x00!)
    //   assoc B: 0x8000..0x81F4
    const TOTAL_QUERIES: usize = 1000;
    const PER_ASSOC: usize = TOTAL_QUERIES / 2;
    const BATCH_SIZE: usize = 20;
    let txid_a = |seq: usize| -> u16 { seq as u16 };
    let txid_b = |seq: usize| -> u16 { 0x8000u16 | (seq as u16) };

    let validate_reply = |raw: &[u8], expected_ip: [u8; 4]| -> u16 {
        let msg = parse_dns_wire_message(raw)
            .unwrap_or_else(|e| panic!("malformed DNS wire reply: {e} ({raw:02x?})"));
        assert!(msg.qr, "DNS reply must set QR=1");
        assert!(msg.rd && msg.ra, "DNS reply must set RD=1 and RA=1");
        assert_eq!(msg.rcode, 0, "DNS reply must have RCODE=NOERROR");
        assert_eq!(msg.qdcount, 1);
        assert_eq!(msg.ancount, 1);
        assert_eq!(msg.qname, "example.test");
        assert_eq!(msg.qtype, 1, "QTYPE must be A (1)");
        assert_eq!(msg.qclass, 1, "QCLASS must be IN (1)");
        assert_eq!(
            msg.answers_a,
            vec![expected_ip],
            "DNS reply must come from the matching association with zero cross-talk"
        );
        msg.txid
    };

    // 1. First-datagram check immediately after open_datagram() WITHOUT any retransmission
    //    (seq=0 on both associations; assoc A starts with txid=0x0000 exercising leading zero byte).
    let first_qa = encode_dns_a_query(txid_a(0), &["example", "test"]);
    let first_qb = encode_dns_a_query(txid_b(0), &["example", "test"]);
    assert_eq!(first_qa.len(), 30);
    assert_eq!(first_qa[25], 0x00, "offset 25 must be DNS root terminator");
    assert_eq!(
        &first_qa[26..30],
        &[0x00, 0x01, 0x00, 0x01],
        "QTYPE=A, QCLASS=IN"
    );
    assert!(parse_dns_wire_message(&first_qa).is_ok());
    assert!(parse_dns_wire_message(&first_qb).is_ok());

    assoc_a.send(Bytes::from(first_qa)).await.unwrap();
    assoc_b.send(Bytes::from(first_qb)).await.unwrap();
    let (first_ra, first_rb) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(3), assoc_a.recv())
                .await
                .expect("first datagram reply A must arrive without retransmission")
                .expect("assoc A open")
        },
        async {
            tokio::time::timeout(Duration::from_secs(3), assoc_b.recv())
                .await
                .expect("first datagram reply B must arrive without retransmission")
                .expect("assoc B open")
        }
    );
    assert_eq!(validate_reply(&first_ra, IP_A), txid_a(0));
    assert_eq!(validate_reply(&first_rb, IP_B), txid_b(0));

    // 2. Drive the remaining 499 + 499 = 998 valid wire DNS queries (1000 total) concurrently
    //    alongside an active parallel TCP CONNECT echo loop on the exact same QuicConn.
    let tcp_parallel = tokio::spawn(async move {
        for round in 0..25usize {
            let payload = format!("parallel-tcp-round-{round:02}");
            tcp_send
                .send_data(Bytes::from(payload.clone()))
                .await
                .expect("parallel TCP send_data");
            let mut got = Vec::new();
            while got.len() < payload.len() {
                let mut chunk = tokio::time::timeout(Duration::from_secs(3), tcp_recv.recv_data())
                    .await
                    .expect("parallel TCP recv_data timeout")
                    .expect("parallel TCP recv_data err")
                    .expect("parallel TCP stream unexpectedly closed");
                got.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            assert_eq!(got, payload.as_bytes());
        }
        (tcp_send, tcp_recv)
    });

    let mut ok_count = 2usize;
    for batch_start in (1..PER_ASSOC).step_by(BATCH_SIZE) {
        let batch_end = (batch_start + BATCH_SIZE).min(PER_ASSOC);
        let count = batch_end - batch_start;

        let mut expected_txids_a = Vec::with_capacity(count);
        let mut expected_txids_b = Vec::with_capacity(count);
        for seq in batch_start..batch_end {
            let ta = txid_a(seq);
            let tb = txid_b(seq);
            let qa = encode_dns_a_query(ta, &["example", "test"]);
            let qb = encode_dns_a_query(tb, &["example", "test"]);
            expected_txids_a.push(ta);
            expected_txids_b.push(tb);

            assoc_a.send(Bytes::from(qa)).await.unwrap();
            assoc_b.send(Bytes::from(qb)).await.unwrap();
        }

        let recv_a = async {
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let pkt = tokio::time::timeout(Duration::from_secs(3), assoc_a.recv())
                    .await
                    .expect("DNS query reply A timed out")
                    .expect("association A unexpectedly closed");
                out.push(validate_reply(&pkt, IP_A));
            }
            out
        };
        let recv_b = async {
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let pkt = tokio::time::timeout(Duration::from_secs(3), assoc_b.recv())
                    .await
                    .expect("DNS query reply B timed out")
                    .expect("association B unexpectedly closed");
                out.push(validate_reply(&pkt, IP_B));
            }
            out
        };
        let (mut got_a, mut got_b) = tokio::join!(recv_a, recv_b);
        got_a.sort();
        expected_txids_a.sort();
        got_b.sort();
        expected_txids_b.sort();
        assert_eq!(
            got_a, expected_txids_a,
            "DNS batch A txid mismatch at {batch_start}"
        );
        assert_eq!(
            got_b, expected_txids_b,
            "DNS batch B txid mismatch at {batch_start}"
        );
        ok_count += got_a.len() + got_b.len();
    }

    let (mut tcp_send, mut tcp_recv) = tcp_parallel.await.expect("parallel TCP task succeeded");

    assert_eq!(ok_count, TOTAL_QUERIES);
    assert_eq!(valid_a.lock().unwrap().len(), PER_ASSOC);
    assert_eq!(valid_b.lock().unwrap().len(), PER_ASSOC);
    assert!(
        invalid_a.lock().unwrap().is_empty(),
        "responder A observed malformed DNS wire queries: {:?}",
        invalid_a.lock().unwrap()
    );
    assert!(
        invalid_b.lock().unwrap().is_empty(),
        "responder B observed malformed DNS wire queries: {:?}",
        invalid_b.lock().unwrap()
    );

    // Verify TCP stream over the same QUIC connection stays responsive after 1000 DNS queries.
    tcp_send
        .send_data(Bytes::from_static(b"tcp-after-1000-dns"))
        .await
        .unwrap();
    let mut tcp_chunk = tokio::time::timeout(Duration::from_secs(2), tcp_recv.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        tcp_chunk.copy_to_bytes(tcp_chunk.remaining()).as_ref(),
        b"tcp-after-1000-dns"
    );

    drop(assoc_a);
    drop(assoc_b);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let s = telemetry.datagram_snapshot();
            if s.active_associations == 0 && s.active_udp_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("1000-DNS associations and tasks must drain to 0");

    let snap = telemetry.datagram_snapshot();
    assert_eq!(snap.active_associations, 0);
    assert_eq!(snap.active_udp_tasks, 0);
    assert_eq!(snap.decode_error, 0);
    assert_eq!(snap.unknown_stream, 0);
    assert_eq!(snap.queue_full, 0);
    assert_eq!(snap.queue_closed, 0);
    assert_eq!(snap.too_large, 0);
    assert_eq!(snap.send_unsupported_by_peer, 0);
    assert_eq!(snap.send_disabled, 0);
    assert_eq!(snap.send_connection_lost, 0);

    drop(tcp_send);
    drop(tcp_recv);
    drop(conn);
    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn datagram_diagnostics_conn_id_is_monotonic_across_dropped_sequential_connections() {
    let sid = [109; 8];
    // Responder sending an oversized UDP reply so outbound `TooLarge` fires cleanly.
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let responder_addr = s.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((_n, from)) = s.recv_from(&mut buf).await else {
                break;
            };
            let _ = s.send_to(&vec![0x55u8; 4096], from).await;
        }
    });

    let telemetry = Arc::new(leshiy_quic::stats::QuicServerTelemetry::new());
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let ev_sink = events.clone();
    let options = leshiy_quic::server::QuicServerOptions::new()
        .with_telemetry(telemetry.clone())
        .with_datagram_hook(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        }));
    let (server, pin, ep, srv_task) =
        start_server_with_options(Arc::new(InMemoryUserStore::from_short_ids([sid])), options)
            .await;

    // Open 4 SEQUENTIAL connections — dropping each connection completely before creating the next
    // (the exact case where pointer-derived `conn.stable_id()` could reuse an address and collide).
    let mut observed_conn_ids = Vec::new();
    for idx in 1..=4u64 {
        let conn = connect_quic(server, "example.test", sid, CertVerification::Pinned(pin))
            .await
            .expect("connect sequential quic");
        let flow = conn.open_datagram(&responder_addr).await.unwrap();
        flow.send(Bytes::from_static(b"BIG")).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while telemetry.datagram_snapshot().too_large < idx {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("TooLarge diagnostic event must fire");

        let last = *events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|ev| ev.kind == leshiy_quic::stats::DatagramDropKind::TooLarge)
            .expect("recorded TooLarge event");
        observed_conn_ids.push(last.conn_id);

        drop(flow);
        drop(conn);
        // Wait for server demux task to drain so the server-side `quinn::Connection` drops fully.
        tokio::time::timeout(Duration::from_secs(2), async {
            while telemetry.datagram_snapshot().active_demux_tasks > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server demux task must exit when client drops connection");
    }

    assert!(
        observed_conn_ids.iter().all(|&id| id >= 1),
        "all live monotonic conn_ids must be >= 1, got {observed_conn_ids:?}"
    );
    for pair in observed_conn_ids.windows(2) {
        assert!(
            pair[1] > pair[0],
            "sequential connections after drop must have strictly increasing opaque conn_ids: {observed_conn_ids:?}"
        );
    }

    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let _ = srv_task.await;
}

#[tokio::test]
async fn quic_hung_tcp_and_udp_egress_open_releases_permits_on_cancel_disconnect_revocation_timeout_and_reload()
 {
    use leshiy_reality::egress::{Egress, EgressRead, EgressWrite, UdpEgress};
    use leshiy_reality::user::UserAdmin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct HungOrDirectEgress {
        direct: DirectEgress,
        entered: Arc<tokio::sync::Notify>,
        entered_count: Arc<AtomicUsize>,
        dropped_count: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Egress for HungOrDirectEgress {
        async fn open(
            &self,
            target: &str,
        ) -> leshiy_reality::Result<(Box<dyn EgressRead>, Box<dyn EgressWrite>)> {
            if target.starts_with("hung-tcp") {
                let _drop_guard = DropCounter(self.dropped_count.clone());
                self.entered_count.fetch_add(1, Ordering::SeqCst);
                self.entered.notify_waiters();
                std::future::pending::<()>().await;
                unreachable!()
            }
            self.direct.open(target).await
        }

        async fn open_udp(&self, target: &str) -> leshiy_reality::Result<Box<dyn UdpEgress>> {
            if target.starts_with("hung-udp") {
                let _drop_guard = DropCounter(self.dropped_count.clone());
                self.entered_count.fetch_add(1, Ordering::SeqCst);
                self.entered.notify_waiters();
                std::future::pending::<()>().await;
                unreachable!()
            }
            self.direct.open_udp(target).await
        }
    }

    let sid = [110; 8];
    let echo = spawn_echo().await;
    let store = Arc::new(InMemoryUserStore::from_short_ids([sid]));
    let shared_session_sem = Arc::new(tokio::sync::Semaphore::new(2));
    let shared_egress_sem = Arc::new(tokio::sync::Semaphore::new(2));
    let entered = Arc::new(tokio::sync::Notify::new());
    let entered_count = Arc::new(AtomicUsize::new(0));
    let dropped_count = Arc::new(AtomicUsize::new(0));
    let egress: Arc<dyn Egress> = Arc::new(HungOrDirectEgress {
        direct: DirectEgress::allowing_private(),
        entered: entered.clone(),
        entered_count: entered_count.clone(),
        dropped_count: dropped_count.clone(),
    });

    let wait_entered = |target_n: usize| {
        let entered = entered.clone();
        let entered_count = entered_count.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(2), async {
                while entered_count.load(Ordering::SeqCst) < target_n {
                    let notified = entered.notified();
                    if entered_count.load(Ordering::SeqCst) >= target_n {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .expect("hung egress open must be entered");
        }
    };

    let wait_permits = |sem: &Arc<tokio::sync::Semaphore>, expected: usize, ctx: &str| {
        let sem = sem.clone();
        let msg = ctx.to_string();
        async move {
            tokio::time::timeout(Duration::from_secs(3), async {
                while sem.available_permits() != expected {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{msg}: expected {expected} permits, stuck at {}",
                    sem.available_permits()
                )
            });
        }
    };

    let (certs, key) = self_signed();
    let pin = cert_sha256(certs[0].as_ref());
    let ep1 = server_endpoint("127.0.0.1:0".parse().unwrap(), certs, key).unwrap();
    let addr1 = ep1.local_addr().unwrap();
    let srv1 = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep1.clone(),
        store.clone(),
        Masquerade::default(),
        egress.clone(),
        leshiy_quic::server::QuicServerOptions::new()
            .with_shared_session_semaphore(shared_session_sem.clone())
            .with_shared_egress_semaphore(shared_egress_sem.clone())
            .with_egress_open_timeout(Duration::from_secs(30)),
    ));

    // --- Case 1: Client cancels hung TCP + UDP opens (drops futures while QUIC conn stays live) ---
    let conn = connect_quic(addr1, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect quic");
    assert_eq!(shared_session_sem.available_permits(), 1);
    assert_eq!(shared_egress_sem.available_permits(), 2);

    // Drive BOTH hung TCP and hung UDP opens concurrently, then drop BOTH futures!
    {
        let tcp_fut = leshiy_quic::client::open_connect(&conn, "hung-tcp-1:443");
        let udp_fut = conn.open_datagram("hung-udp-1:53");
        tokio::pin!(tcp_fut);
        tokio::pin!(udp_fut);
        tokio::select! {
            _ = &mut tcp_fut => panic!("hung TCP open unexpectedly completed"),
            _ = &mut udp_fut => panic!("hung UDP open unexpectedly completed"),
            _ = wait_entered(2) => {}
        }
        assert_eq!(shared_egress_sem.available_permits(), 0);
        // Dropping `tcp_fut` and `udp_fut` cancels both client H3 request streams!
    }
    wait_permits(
        &shared_egress_sem,
        2,
        "cancelling hung TCP + UDP opens must release both shared egress permits",
    )
    .await;
    assert_eq!(dropped_count.load(Ordering::SeqCst), 2);
    assert_eq!(shared_session_sem.available_permits(), 1);

    // --- Case 2: User revocation mid-open cancels BOTH hung TCP and hung UDP opens ---
    {
        let tcp_fut = leshiy_quic::client::open_connect(&conn, "hung-tcp-2:443");
        let udp_fut = conn.open_datagram("hung-udp-2:53");
        tokio::pin!(tcp_fut);
        tokio::pin!(udp_fut);
        let mut revoked = false;
        let mut tcp_done = false;
        let mut udp_done = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !(tcp_done && udp_done) {
                tokio::select! {
                    _ = wait_entered(4), if !revoked => {
                        assert_eq!(shared_egress_sem.available_permits(), 0);
                        assert!(store.set_enabled(&sid, false));
                        revoked = true;
                    }
                    r = &mut tcp_fut, if !tcp_done => {
                        assert!(r.is_err(), "revoked hung TCP open must fail");
                        tcp_done = true;
                    }
                    r = &mut udp_fut, if !udp_done => {
                        assert!(r.is_err(), "revoked hung UDP open must fail");
                        udp_done = true;
                    }
                }
            }
        })
        .await
        .expect("revocation must terminate both hung TCP and UDP opens promptly");
    }
    wait_permits(
        &shared_egress_sem,
        2,
        "revoking user during hung TCP + UDP opens must release both shared egress permits",
    )
    .await;
    assert_eq!(dropped_count.load(Ordering::SeqCst), 4);
    assert!(store.set_enabled(&sid, true));

    // --- Case 3: Client disconnect mid-open releases BOTH session AND egress permits ---
    let conn_drop = connect_quic(addr1, "example.test", sid, CertVerification::Pinned(pin))
        .await
        .expect("connect second quic");
    assert_eq!(shared_session_sem.available_permits(), 0);
    {
        let tcp_fut = leshiy_quic::client::open_connect(&conn_drop, "hung-tcp-3:443");
        let udp_fut = conn_drop.open_datagram("hung-udp-3:53");
        tokio::pin!(tcp_fut);
        tokio::pin!(udp_fut);
        tokio::select! {
            _ = &mut tcp_fut => panic!("hung TCP unexpectedly completed"),
            _ = &mut udp_fut => panic!("hung UDP unexpectedly completed"),
            _ = wait_entered(6) => {}
        }
        assert_eq!(shared_egress_sem.available_permits(), 0);
    }
    drop(conn_drop);
    wait_permits(
        &shared_egress_sem,
        2,
        "client disconnect must release egress permits",
    )
    .await;
    wait_permits(
        &shared_session_sem,
        1,
        "client disconnect must release session permit",
    )
    .await;

    // --- Case 4: QUIC server reload while hung TCP + UDP opens are in flight ---
    {
        let tcp_fut = leshiy_quic::client::open_connect(&conn, "hung-tcp-reload:443");
        let udp_fut = conn.open_datagram("hung-udp-reload:53");
        tokio::pin!(tcp_fut);
        tokio::pin!(udp_fut);
        tokio::select! {
            _ = &mut tcp_fut => panic!("hung TCP unexpectedly completed"),
            _ = &mut udp_fut => panic!("hung UDP unexpectedly completed"),
            _ = wait_entered(8) => {}
        }
        assert_eq!(shared_egress_sem.available_permits(), 0);
        assert_eq!(shared_session_sem.available_permits(), 1);

        // Reload/abort server 1 WITHOUT calling `ep1.close()` first — `ServerShutdownGuard` must
        // tear down all hung opens and connections so BOTH shared pools return to full baseline!
        srv1.abort();
        let _ = srv1.await;

        wait_permits(
            &shared_egress_sem,
            2,
            "QUIC server reload must immediately release all hung egress permits",
        )
        .await;
        wait_permits(
            &shared_session_sem,
            2,
            "QUIC server reload must immediately release all session permits",
        )
        .await;
    }
    drop(conn);
    drop(ep1);

    // --- Case 5: Reloaded QUIC server instance 2 with short dial timeout enforces overall deadline ---
    let (certs2, key2) = self_signed();
    let pin2 = cert_sha256(certs2[0].as_ref());
    let ep2 = server_endpoint("127.0.0.1:0".parse().unwrap(), certs2, key2).unwrap();
    let addr2 = ep2.local_addr().unwrap();
    let srv2 = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
        ep2.clone(),
        store.clone(),
        Masquerade::default(),
        egress.clone(),
        leshiy_quic::server::QuicServerOptions::new()
            .with_shared_session_semaphore(shared_session_sem.clone())
            .with_shared_egress_semaphore(shared_egress_sem.clone())
            .with_egress_open_timeout(Duration::from_millis(120)),
    ));

    let conn2 = connect_quic(addr2, "example.test", sid, CertVerification::Pinned(pin2))
        .await
        .expect("connect reloaded QUIC server 2");
    assert_eq!(shared_session_sem.available_permits(), 1);

    let (tcp_to, udp_to) = tokio::join!(
        leshiy_quic::client::open_connect(&conn2, "hung-tcp-deadline:443"),
        conn2.open_datagram("hung-udp-deadline:53")
    );
    assert!(
        matches!(tcp_to, Err(leshiy_quic::QuicError::ConnectStatus(504))),
        "hung TCP open exceeding egress_open_timeout must return HTTP 504"
    );
    assert!(
        matches!(udp_to, Err(leshiy_quic::QuicError::ConnectStatus(504))),
        "hung UDP open exceeding egress_open_timeout must return HTTP 504"
    );
    wait_permits(
        &shared_egress_sem,
        2,
        "dial deadline expiry must return all egress permits",
    )
    .await;

    // Reloaded server 2 immediately serves normal traffic using the recovered budget.
    let (mut s, mut r) = leshiy_quic::client::open_connect(&conn2, &echo)
        .await
        .expect("normal echo on reloaded QUIC server");
    s.send_data(Bytes::from_static(b"after-reload-ok"))
        .await
        .unwrap();
    let mut chunk = tokio::time::timeout(Duration::from_secs(2), r.recv_data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        chunk.copy_to_bytes(chunk.remaining()).as_ref(),
        b"after-reload-ok"
    );
    s.finish().await.unwrap();
    let _ = r.recv_data().await;
    drop((s, r, conn2));
    srv2.abort();
    let _ = srv2.await;

    wait_permits(&shared_egress_sem, 2, "final egress baseline").await;
    wait_permits(&shared_session_sem, 2, "final session baseline").await;
}
