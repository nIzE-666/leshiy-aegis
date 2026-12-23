//! Local SOCKS5 listener that forwards each CONNECT over a `Tunnel`, metering bytes,
//! with optional RFC 1929 Username/Password authentication (constant-time verification)
//! to block unauthorized loopback scanners on `127.0.0.1`.

use crate::error::{ClientError, Result};
use crate::pump::pump;
use crate::settings::SocksAuth;
use crate::stats::ByteCounters;
use crate::transport::Tunnel;
use leshiy_reality::client::socks5_accept;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

const SOCKS5_VER: u8 = 0x05;
const SOCKS5_METHOD_USERPASS: u8 = 0x02;
const SOCKS5_METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const RFC1929_VER: u8 = 0x01;
const RFC1929_STATUS_OK: u8 = 0x00;
const RFC1929_STATUS_FAIL: u8 = 0x01;

/// Verify username and password in constant time without short-circuiting so neither
/// field acts as a timing oracle.
fn verify_credentials(username: &[u8], password: &[u8], expected: &SocksAuth) -> bool {
    let user_ok = username.ct_eq(expected.username.as_bytes());
    let pass_ok = password.ct_eq(expected.password.as_bytes());
    bool::from(user_ok & pass_ok)
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn read_socks_addr<S: AsyncRead + Unpin>(io: &mut S, atyp: u8) -> Result<String> {
    match atyp {
        0x01 => {
            let mut a = [0u8; 4];
            io.read_exact(&mut a).await?;
            Ok(Ipv4Addr::from(a).to_string())
        }
        0x03 => {
            let mut l = [0u8; 1];
            io.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            io.read_exact(&mut d).await?;
            Ok(String::from_utf8_lossy(&d).to_string())
        }
        0x04 => {
            let mut a = [0u8; 16];
            io.read_exact(&mut a).await?;
            Ok(Ipv6Addr::from(a).to_string())
        }
        _ => Err(ClientError::ConnectFailed),
    }
}

/// Perform the SOCKS5 handshake on `io`, requiring RFC 1929 Username/Password
/// authentication (`0x02`) verified in constant time when `auth` is `Some(_)`, or
/// preserving legacy no-auth SOCKS5 when `auth` is `None`.
pub async fn socks5_accept_with_auth<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    auth: Option<&SocksAuth>,
) -> Result<(String, S)> {
    let Some(expected) = auth else {
        return socks5_accept(io)
            .await
            .map_err(|_| ClientError::ConnectFailed);
    };

    // 1. Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
    let mut head = [0u8; 2];
    io.read_exact(&mut head).await?;
    if head[0] != SOCKS5_VER {
        return Err(ClientError::ConnectFailed);
    }
    let mut methods = vec![0u8; head[1] as usize];
    io.read_exact(&mut methods).await?;

    if !methods.contains(&SOCKS5_METHOD_USERPASS) {
        let _ = io
            .write_all(&[SOCKS5_VER, SOCKS5_METHOD_NO_ACCEPTABLE])
            .await;
        let _ = io.flush().await;
        return Err(ClientError::ConnectFailed);
    }
    io.write_all(&[SOCKS5_VER, SOCKS5_METHOD_USERPASS]).await?;

    // 2. RFC 1929 subnegotiation: VER(1)=0x01 ULEN(1) UNAME(ULEN) PLEN(1) PASSWD(PLEN)
    let mut auth_head = [0u8; 2];
    io.read_exact(&mut auth_head).await?;
    if auth_head[0] != RFC1929_VER {
        let _ = io.write_all(&[RFC1929_VER, RFC1929_STATUS_FAIL]).await;
        let _ = io.flush().await;
        return Err(ClientError::ConnectFailed);
    }
    let mut uname = vec![0u8; auth_head[1] as usize];
    io.read_exact(&mut uname).await?;

    let mut plen = [0u8; 1];
    io.read_exact(&mut plen).await?;
    let mut passwd = vec![0u8; plen[0] as usize];
    io.read_exact(&mut passwd).await?;

    if !verify_credentials(&uname, &passwd, expected) {
        let _ = io.write_all(&[RFC1929_VER, RFC1929_STATUS_FAIL]).await;
        let _ = io.flush().await;
        return Err(ClientError::ConnectFailed);
    }
    io.write_all(&[RFC1929_VER, RFC1929_STATUS_OK]).await?;

    // 3. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
    let mut req = [0u8; 4];
    io.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VER {
        return Err(ClientError::ConnectFailed);
    }
    if req[1] != 0x01 {
        let _ = io
            .write_all(&[SOCKS5_VER, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(ClientError::ConnectFailed);
    }
    let host = match read_socks_addr(&mut io, req[3]).await {
        Ok(h) => h,
        Err(e) => {
            let _ = io
                .write_all(&[SOCKS5_VER, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };
    let mut port_bytes = [0u8; 2];
    io.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    // Success reply: VER=5, REP=0, RSV=0, ATYP=1 (IPv4), BND=0.0.0.0:0
    io.write_all(&[SOCKS5_VER, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok((format_host_port(&host, port), io))
}

/// Bind a SOCKS5 listener on `socks_addr` and forward every CONNECT over `tunnel`,
/// tallying bytes both directions into `counters`. Runs until the listener errors
/// (or the task is aborted by the supervisor on disconnect).
pub async fn serve_metered(
    tunnel: Arc<dyn Tunnel>,
    socks_addr: SocketAddr,
    counters: Arc<ByteCounters>,
) -> Result<()> {
    serve_socks5_with_auth(tunnel, socks_addr, counters, None).await
}

/// As [`serve_metered`], but on a listener the caller already bound.
///
/// The combined TUN+SOCKS mode needs this ordering: binding must fail *before* the TUN
/// device, routes and DNS are mutated, so an `EADDRINUSE` cannot leave the host
/// half-reconfigured.
pub async fn serve_metered_on(
    tunnel: Arc<dyn Tunnel>,
    listener: TcpListener,
    counters: Arc<ByteCounters>,
) -> Result<()> {
    serve_socks5_on_with_auth(tunnel, listener, counters, None).await
}

/// Bind a local SOCKS5 listener on `socks_addr` with optional RFC 1929 authentication
/// (`auth`) and forward every authorized CONNECT over `tunnel`, metering bytes into
/// `counters`.
pub async fn serve_socks5_with_auth(
    tunnel: Arc<dyn Tunnel>,
    socks_addr: SocketAddr,
    counters: Arc<ByteCounters>,
    auth: Option<SocksAuth>,
) -> Result<()> {
    let listener = TcpListener::bind(socks_addr).await?;
    serve_socks5_on_with_auth(tunnel, listener, counters, auth).await
}

/// As [`serve_socks5_with_auth`], on a pre-bound [`TcpListener`].
pub async fn serve_socks5_on_with_auth(
    tunnel: Arc<dyn Tunnel>,
    listener: TcpListener,
    counters: Arc<ByteCounters>,
    auth: Option<SocksAuth>,
) -> Result<()> {
    let auth = auth.map(Arc::new);
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        let (cli, _) = tokio::select! {
            accepted = listener.accept() => accepted?,
            _ = sessions.join_next(), if !sessions.is_empty() => continue,
        };
        cli.set_nodelay(true).ok();
        let tunnel = tunnel.clone();
        let counters = counters.clone();
        let auth = auth.clone();
        sessions.spawn(async move {
            if let Ok((target, cli)) = socks5_accept_with_auth(cli, auth.as_deref()).await
                && let Ok(mut stream) = tunnel.open(&target).await
            {
                let _ = pump(cli, &mut *stream, counters).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::ProxyStream;
    use async_trait::async_trait;
    use bytes::Bytes;
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;

    /// In-memory echo ProxyStream for testing the SOCKS5 listener end-to-end.
    struct EchoStream {
        tx: mpsc::Sender<Bytes>,
        rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    }

    #[async_trait]
    impl ProxyStream for EchoStream {
        async fn send(&self, data: Bytes) -> Result<()> {
            self.tx
                .send(data)
                .await
                .map_err(|_| ClientError::ConnectFailed)
        }
        async fn recv(&self) -> Result<Bytes> {
            match self.rx.lock().await.recv().await {
                Some(b) => Ok(b),
                None => Ok(Bytes::new()),
            }
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct EchoTunnel;

    #[async_trait]
    impl Tunnel for EchoTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            let (tx, rx) = mpsc::channel(16);
            Ok(Box::new(EchoStream {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
        async fn closed(&self) {
            std::future::pending::<()>().await;
        }
    }

    fn build_rfc1929_frame(user: &str, pass: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(RFC1929_VER);
        out.push(user.len() as u8);
        out.extend_from_slice(user.as_bytes());
        out.push(pass.len() as u8);
        out.extend_from_slice(pass.as_bytes());
        out
    }

    #[tokio::test]
    async fn rfc1929_socks5_accepts_valid_credentials_and_meters_traffic() {
        let auth = SocksAuth::generate_session();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counters = Arc::new(ByteCounters::new());

        let server = tokio::spawn(serve_socks5_on_with_auth(
            Arc::new(EchoTunnel),
            listener,
            counters.clone(),
            Some(auth.clone()),
        ));

        let mut cli = TcpStream::connect(addr).await.unwrap();
        // Offer no-auth (0x00) AND username/password (0x02); server must pick 0x02.
        cli.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
        let mut method_sel = [0u8; 2];
        cli.read_exact(&mut method_sel).await.unwrap();
        assert_eq!(method_sel, [0x05, 0x02]);

        // Send valid RFC 1929 credentials.
        cli.write_all(&build_rfc1929_frame(&auth.username, &auth.password))
            .await
            .unwrap();
        let mut auth_rep = [0u8; 2];
        cli.read_exact(&mut auth_rep).await.unwrap();
        assert_eq!(auth_rep, [0x01, 0x00]);

        // Issue CONNECT example.com:443.
        let host = b"example.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&443u16.to_be_bytes());
        cli.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        cli.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        // Relay payload through tunnel.
        cli.write_all(b"authorized-socks5-ping").await.unwrap();
        let mut echoed = [0u8; 22];
        cli.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"authorized-socks5-ping");

        let (up, down) = counters.totals();
        assert!(up >= 22 && down >= 22);
        server.abort();
    }

    #[tokio::test]
    async fn rfc1929_socks5_rejects_unauthenticated_scanner_and_bad_credentials() {
        let auth = SocksAuth {
            username: "leshiy-user".into(),
            password: "super-secret-password".into(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counters = Arc::new(ByteCounters::new());

        let server = tokio::spawn(serve_socks5_on_with_auth(
            Arc::new(EchoTunnel),
            listener,
            counters,
            Some(auth.clone()),
        ));

        // 1. Scanner offering only no-auth (0x00) -> server replies [0x05, 0xFF] and closes.
        {
            let mut scanner = TcpStream::connect(addr).await.unwrap();
            scanner.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut sel = [0u8; 2];
            scanner.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0xFF]);
            let mut eof = [0u8; 1];
            assert_eq!(scanner.read(&mut eof).await.unwrap(), 0);
        }

        // 2. Wrong password -> server replies [0x01, 0x01] and closes.
        {
            let mut bad_pass = TcpStream::connect(addr).await.unwrap();
            bad_pass.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut sel = [0u8; 2];
            bad_pass.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0x02]);

            bad_pass
                .write_all(&build_rfc1929_frame(
                    &auth.username,
                    "wrong-password-123456",
                ))
                .await
                .unwrap();
            let mut auth_rep = [0u8; 2];
            bad_pass.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x01, 0x01]);
            let mut eof = [0u8; 1];
            assert_eq!(bad_pass.read(&mut eof).await.unwrap(), 0);
        }

        // 3. Wrong username -> server replies [0x01, 0x01] and closes.
        {
            let mut bad_user = TcpStream::connect(addr).await.unwrap();
            bad_user.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut sel = [0u8; 2];
            bad_user.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0x02]);

            bad_user
                .write_all(&build_rfc1929_frame("other-user!", &auth.password))
                .await
                .unwrap();
            let mut auth_rep = [0u8; 2];
            bad_user.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x01, 0x01]);
            let mut eof = [0u8; 1];
            assert_eq!(bad_user.read(&mut eof).await.unwrap(), 0);
        }

        // 4. Invalid RFC 1929 subnegotiation version (0x02 != 0x01) -> [0x01, 0x01] and closes.
        {
            let mut bad_ver = TcpStream::connect(addr).await.unwrap();
            bad_ver.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut sel = [0u8; 2];
            bad_ver.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0x02]);

            bad_ver.write_all(&[0x02, 0x01, b'a']).await.unwrap();
            let mut auth_rep = [0u8; 2];
            bad_ver.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x01, 0x01]);
            let mut eof = [0u8; 1];
            assert!(matches!(bad_ver.read(&mut eof).await, Ok(0) | Err(_)));
        }

        server.abort();
    }

    #[tokio::test]
    async fn socks5_accept_with_auth_supports_ipv4_ipv6_and_rejects_bind() {
        let auth = SocksAuth {
            username: "u".into(),
            password: "p".into(),
        };

        // IPv6 ATYP=0x04 target formats with brackets.
        let (mut cli, srv) = tokio::io::duplex(256);
        let auth_clone = auth.clone();
        let srv_task =
            tokio::spawn(async move { socks5_accept_with_auth(srv, Some(&auth_clone)).await });

        cli.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut sel = [0u8; 2];
        cli.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0x02]);
        cli.write_all(&build_rfc1929_frame("u", "p")).await.unwrap();
        let mut rep = [0u8; 2];
        cli.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x01, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x04];
        req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&8443u16.to_be_bytes());
        cli.write_all(&req).await.unwrap();
        let mut conn_rep = [0u8; 10];
        cli.read_exact(&mut conn_rep).await.unwrap();
        assert_eq!(conn_rep[1], 0x00);

        let (target, _) = srv_task.await.unwrap().unwrap();
        assert_eq!(target, "[::1]:8443");

        // Unsupported BIND command (0x02) gets REP=0x07.
        let (mut cli2, srv2) = tokio::io::duplex(256);
        let auth_clone2 = auth.clone();
        let srv_task2 =
            tokio::spawn(async move { socks5_accept_with_auth(srv2, Some(&auth_clone2)).await });
        cli2.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        cli2.read_exact(&mut sel).await.unwrap();
        cli2.write_all(&build_rfc1929_frame("u", "p"))
            .await
            .unwrap();
        cli2.read_exact(&mut rep).await.unwrap();
        cli2.write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        cli2.read_exact(&mut conn_rep).await.unwrap();
        assert_eq!(conn_rep[1], 0x07);
        assert!(srv_task2.await.unwrap().is_err());
    }
}
