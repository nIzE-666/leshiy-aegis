#![forbid(unsafe_code)]
//! Privacy-safe aggregate server metrics & readiness telemetry (Stage 2.6).
//!
//! Tracks ONLY aggregate operational counters and gauges — NEVER per-user labels,
//! visited domains, client IP addresses, URIs, or cryptographic secrets.
//!
//! Optional Prometheus HTTP exposition (`--metrics-listen`) is disabled by default
//! and strictly restricted to loopback addresses (`127.0.0.1` / `::1`).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Server lifecycle readiness state (Stage 7.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServerReadiness {
    #[default]
    Starting,
    Ready,
    Degraded,
    Unavailable,
    Recovering,
    Stopping,
}

impl ServerReadiness {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Starting => 0,
            Self::Ready => 1,
            Self::Degraded => 2,
            Self::Unavailable => 3,
            Self::Recovering => 4,
            Self::Stopping => 5,
        }
    }

    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Starting,
            1 => Self::Ready,
            2 => Self::Degraded,
            3 => Self::Unavailable,
            4 => Self::Recovering,
            5 => Self::Stopping,
            _ => Self::Unavailable,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
            Self::Recovering => "recovering",
            Self::Stopping => "stopping",
        }
    }
}

impl fmt::Display for ServerReadiness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Point-in-time snapshot of [`ServerMetrics`] (pure aggregate numbers, zero PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub active_sessions: u64,
    pub active_streams: u64,
    pub connection_attempts: u64,
    pub successful_connections: u64,
    pub failed_connections: u64,
    pub reconnect_total: u64,
    pub resume_success_total: u64,
    pub resume_failed_total: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub buffer_memory_bytes: u64,
    pub readiness_state: ServerReadiness,
}

/// Lightweight, lock-free, privacy-safe aggregate server metrics.
#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub active_sessions: AtomicU64,
    pub active_streams: AtomicU64,
    pub connection_attempts: AtomicU64,
    pub successful_connections: AtomicU64,
    pub failed_connections: AtomicU64,
    pub reconnect_total: AtomicU64,
    pub resume_success_total: AtomicU64,
    pub resume_failed_total: AtomicU64,
    pub bytes_uploaded: AtomicU64,
    pub bytes_downloaded: AtomicU64,
    pub buffer_memory_bytes: AtomicU64,
    pub readiness_state: AtomicU8,
}

#[allow(dead_code)]
impl ServerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_active_sessions(&self) {
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_sessions(&self) {
        let _ = self
            .active_sessions
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn set_active_sessions(&self, count: u64) {
        self.active_sessions.store(count, Ordering::Relaxed);
    }

    pub fn inc_active_streams(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_streams(&self) {
        let _ = self
            .active_streams
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn set_active_streams(&self, count: u64) {
        self.active_streams.store(count, Ordering::Relaxed);
    }

    pub fn record_connection_attempt(&self) {
        self.connection_attempts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_connection_success(&self) {
        self.successful_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_connection_failure(&self) {
        self.failed_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_reconnect(&self) {
        self.reconnect_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_resume_success(&self) {
        self.resume_success_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_resume_failure(&self) {
        self.resume_failed_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_bytes_uploaded(&self, bytes: u64) {
        self.bytes_uploaded.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_bytes_downloaded(&self, bytes: u64) {
        self.bytes_downloaded.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn set_buffer_memory_bytes(&self, bytes: u64) {
        self.buffer_memory_bytes.store(bytes, Ordering::Relaxed);
    }

    pub fn set_readiness(&self, state: ServerReadiness) {
        self.readiness_state.store(state.as_u8(), Ordering::Release);
    }

    pub fn readiness(&self) -> ServerReadiness {
        ServerReadiness::from_u8(self.readiness_state.load(Ordering::Acquire))
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            connection_attempts: self.connection_attempts.load(Ordering::Relaxed),
            successful_connections: self.successful_connections.load(Ordering::Relaxed),
            failed_connections: self.failed_connections.load(Ordering::Relaxed),
            reconnect_total: self.reconnect_total.load(Ordering::Relaxed),
            resume_success_total: self.resume_success_total.load(Ordering::Relaxed),
            resume_failed_total: self.resume_failed_total.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            buffer_memory_bytes: self.buffer_memory_bytes.load(Ordering::Relaxed),
            readiness_state: self.readiness(),
        }
    }

    /// Render aggregate server metrics in Prometheus text exposition format (version 0.0.4).
    ///
    /// Contains zero per-user identifiers, client IPs, visited domains, URIs, or secrets.
    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(1024);

        let _ = writeln!(
            out,
            "# HELP leshiy_active_sessions Current number of active logical sessions."
        );
        let _ = writeln!(out, "# TYPE leshiy_active_sessions gauge");
        let _ = writeln!(out, "leshiy_active_sessions {}", s.active_sessions);

        let _ = writeln!(
            out,
            "# HELP leshiy_active_streams Current number of active multiplexed streams."
        );
        let _ = writeln!(out, "# TYPE leshiy_active_streams gauge");
        let _ = writeln!(out, "leshiy_active_streams {}", s.active_streams);

        let _ = writeln!(
            out,
            "# HELP leshiy_connection_attempts_total Total incoming tunnel connection attempts."
        );
        let _ = writeln!(out, "# TYPE leshiy_connection_attempts_total counter");
        let _ = writeln!(
            out,
            "leshiy_connection_attempts_total {}",
            s.connection_attempts
        );

        let _ = writeln!(
            out,
            "# HELP leshiy_successful_connections_total Total successfully established tunnel connections."
        );
        let _ = writeln!(out, "# TYPE leshiy_successful_connections_total counter");
        let _ = writeln!(
            out,
            "leshiy_successful_connections_total {}",
            s.successful_connections
        );

        let _ = writeln!(
            out,
            "# HELP leshiy_failed_connections_total Total failed tunnel connection attempts."
        );
        let _ = writeln!(out, "# TYPE leshiy_failed_connections_total counter");
        let _ = writeln!(
            out,
            "leshiy_failed_connections_total {}",
            s.failed_connections
        );

        let _ = writeln!(
            out,
            "# HELP leshiy_reconnect_total Total tunnel reconnect events."
        );
        let _ = writeln!(out, "# TYPE leshiy_reconnect_total counter");
        let _ = writeln!(out, "leshiy_reconnect_total {}", s.reconnect_total);

        let _ = writeln!(
            out,
            "# HELP leshiy_resume_success_total Total successful session continuity resumes."
        );
        let _ = writeln!(out, "# TYPE leshiy_resume_success_total counter");
        let _ = writeln!(
            out,
            "leshiy_resume_success_total {}",
            s.resume_success_total
        );

        let _ = writeln!(
            out,
            "# HELP leshiy_resume_failed_total Total failed session continuity resume attempts."
        );
        let _ = writeln!(out, "# TYPE leshiy_resume_failed_total counter");
        let _ = writeln!(out, "leshiy_resume_failed_total {}", s.resume_failed_total);

        let _ = writeln!(
            out,
            "# HELP leshiy_bytes_uploaded_total Aggregate bytes uploaded through the server."
        );
        let _ = writeln!(out, "# TYPE leshiy_bytes_uploaded_total counter");
        let _ = writeln!(out, "leshiy_bytes_uploaded_total {}", s.bytes_uploaded);

        let _ = writeln!(
            out,
            "# HELP leshiy_bytes_downloaded_total Aggregate bytes downloaded through the server."
        );
        let _ = writeln!(out, "# TYPE leshiy_bytes_downloaded_total counter");
        let _ = writeln!(out, "leshiy_bytes_downloaded_total {}", s.bytes_downloaded);

        let _ = writeln!(
            out,
            "# HELP leshiy_buffer_memory_bytes Current reserved session buffer memory in bytes."
        );
        let _ = writeln!(out, "# TYPE leshiy_buffer_memory_bytes gauge");
        let _ = writeln!(out, "leshiy_buffer_memory_bytes {}", s.buffer_memory_bytes);

        let _ = writeln!(
            out,
            "# HELP leshiy_readiness_state Server readiness state (0=starting, 1=ready, 2=degraded, 3=unavailable, 4=recovering, 5=stopping)."
        );
        let _ = writeln!(out, "# TYPE leshiy_readiness_state gauge");
        let _ = writeln!(out, "leshiy_readiness_state {}", s.readiness_state.as_u8());

        let (udp_rcvbuf_errors, udp_sndbuf_errors) = read_linux_udp_snmp_errors();
        if let Some(rcv) = udp_rcvbuf_errors {
            let _ = writeln!(
                out,
                "# HELP leshiy_host_udp_rcvbuf_errors_total Host kernel /proc/net/snmp Udp RcvbufErrors counter (Linux only; aggregate across network namespace)."
            );
            let _ = writeln!(out, "# TYPE leshiy_host_udp_rcvbuf_errors_total counter");
            let _ = writeln!(out, "leshiy_host_udp_rcvbuf_errors_total {rcv}");
        }
        if let Some(snd) = udp_sndbuf_errors {
            let _ = writeln!(
                out,
                "# HELP leshiy_host_udp_sndbuf_errors_total Host kernel /proc/net/snmp Udp SndbufErrors counter (Linux only; aggregate across network namespace)."
            );
            let _ = writeln!(out, "# TYPE leshiy_host_udp_sndbuf_errors_total counter");
            let _ = writeln!(out, "leshiy_host_udp_sndbuf_errors_total {snd}");
        }

        out
    }
}

/// Parse Linux `/proc/net/snmp` `Udp:` header/value lines for `RcvbufErrors` and `SndbufErrors`.
///
/// Missing or unparseable fields strictly remain `None` (never silently coerced to `0`).
#[cfg(any(target_os = "linux", test))]
pub fn parse_linux_udp_snmp_errors(content: &str) -> (Option<u64>, Option<u64>) {
    let mut header: Option<Vec<&str>> = None;
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("Udp:") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let Some(hdr) = header.take() {
            let mut rcv = None;
            let mut snd = None;
            for (k, v) in hdr.iter().zip(tokens.iter()) {
                match *k {
                    "RcvbufErrors" => rcv = v.parse::<u64>().ok(),
                    "SndbufErrors" => snd = v.parse::<u64>().ok(),
                    _ => {}
                }
            }
            return (rcv, snd);
        } else {
            header = Some(tokens);
        }
    }
    (None, None)
}

#[cfg(target_os = "linux")]
fn read_linux_udp_snmp_errors() -> (Option<u64>, Option<u64>) {
    let Ok(content) = std::fs::read_to_string("/proc/net/snmp") else {
        return (None, None);
    };
    parse_linux_udp_snmp_errors(&content)
}

#[cfg(not(target_os = "linux"))]
fn read_linux_udp_snmp_errors() -> (Option<u64>, Option<u64>) {
    (None, None)
}

impl leshiy_reality::MetricsSink for ServerMetrics {
    #[inline]
    fn on_connection_attempt(&self) {
        self.record_connection_attempt();
    }

    #[inline]
    fn on_connection_success(&self) {
        self.record_connection_success();
    }

    #[inline]
    fn on_connection_failure(&self) {
        self.record_connection_failure();
    }

    #[inline]
    fn on_stream_open(&self) {
        self.inc_active_streams();
    }

    #[inline]
    fn on_stream_close(&self) {
        self.dec_active_streams();
    }

    #[inline]
    fn on_bytes_transferred(&self, uploaded: u64, downloaded: u64) {
        if uploaded > 0 {
            self.add_bytes_uploaded(uploaded);
        }
        if downloaded > 0 {
            self.add_bytes_downloaded(downloaded);
        }
    }

    #[inline]
    fn on_reconnect(&self) {
        self.record_reconnect();
    }

    #[inline]
    fn on_resume_attempt(&self, succeeded: bool) {
        if succeeded {
            self.record_resume_success();
        } else {
            self.record_resume_failure();
        }
    }
}

/// Validate `--metrics-listen` address: MUST be a loopback literal (`127.0.0.1` or `::1`)
/// so metrics are never accidentally exposed to public internet scanners.
pub fn validate_metrics_listen_addr(raw: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .with_context(|| format!("parse --metrics-listen {raw:?} (expected loopback IP:port)"))?;
    if !addr.ip().is_loopback() {
        anyhow::bail!(
            "--metrics-listen {addr} must bind a loopback address (127.0.0.1 or [::1]) \
             to avoid exposing operational metrics publicly"
        );
    }
    Ok(addr)
}

/// Serve Prometheus `/metrics` and `/readyz` / `/healthz` over a loopback HTTP/1.1 listener.
///
/// Confirms actual socket bind over `ready_tx` before entering the accept loop.
pub async fn serve_metrics(
    addr: SocketAddr,
    metrics: Arc<ServerMetrics>,
    ready_tx: oneshot::Sender<std::result::Result<SocketAddr, String>>,
) {
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("bind metrics listener on {addr}: {e}")));
            return;
        }
    };
    let local = listener.local_addr().unwrap_or(addr);
    let _ = ready_tx.send(Ok(local));

    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let metrics = Arc::clone(&metrics);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await
            else {
                return;
            };
            if n == 0 {
                return;
            }
            let first_line = std::str::from_utf8(&buf[..n])
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            let (status_line, content_type, body) = if method != "GET" && method != "HEAD" {
                (
                    "HTTP/1.1 405 Method Not Allowed",
                    "text/plain; charset=utf-8",
                    "method not allowed\n".to_string(),
                )
            } else {
                match path {
                    "/metrics" => (
                        "HTTP/1.1 200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        metrics.render_prometheus(),
                    ),
                    "/healthz" | "/readyz" => {
                        let state = metrics.readiness();
                        let code = if state == ServerReadiness::Ready {
                            "HTTP/1.1 200 OK"
                        } else {
                            "HTTP/1.1 503 Service Unavailable"
                        };
                        (
                            code,
                            "text/plain; charset=utf-8",
                            format!("{}\n", state.as_str()),
                        )
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "text/plain; charset=utf-8",
                        "not found\n".to_string(),
                    ),
                }
            };

            let header = format!(
                "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            if method != "HEAD" {
                let _ = sock.write_all(body.as_bytes()).await;
            }
            let _ = sock.shutdown().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_render_prometheus_are_accurate_and_privacy_safe() {
        let m = ServerMetrics::new();
        assert_eq!(m.readiness(), ServerReadiness::Starting);

        // Decrementing from zero saturates cleanly without underflow.
        m.dec_active_sessions();
        m.dec_active_streams();
        assert_eq!(m.snapshot().active_sessions, 0);
        assert_eq!(m.snapshot().active_streams, 0);

        m.inc_active_sessions();
        m.inc_active_sessions();
        m.dec_active_sessions();
        m.inc_active_streams();
        m.inc_active_streams();
        m.inc_active_streams();
        m.record_connection_attempt();
        m.record_connection_attempt();
        m.record_connection_attempt();
        m.record_connection_success();
        m.record_connection_success();
        m.record_connection_failure();
        m.record_reconnect();
        m.record_resume_success();
        m.record_resume_success();
        m.record_resume_failure();
        m.add_bytes_uploaded(12_345);
        m.add_bytes_downloaded(67_890);
        m.set_buffer_memory_bytes(2 * 1024 * 1024);
        m.set_readiness(ServerReadiness::Ready);

        let prom = m.render_prometheus();
        for expected in [
            "# TYPE leshiy_active_sessions gauge\nleshiy_active_sessions 1\n",
            "# TYPE leshiy_active_streams gauge\nleshiy_active_streams 3\n",
            "# TYPE leshiy_connection_attempts_total counter\nleshiy_connection_attempts_total 3\n",
            "# TYPE leshiy_successful_connections_total counter\nleshiy_successful_connections_total 2\n",
            "# TYPE leshiy_failed_connections_total counter\nleshiy_failed_connections_total 1\n",
            "# TYPE leshiy_reconnect_total counter\nleshiy_reconnect_total 1\n",
            "# TYPE leshiy_resume_success_total counter\nleshiy_resume_success_total 2\n",
            "# TYPE leshiy_resume_failed_total counter\nleshiy_resume_failed_total 1\n",
            "# TYPE leshiy_bytes_uploaded_total counter\nleshiy_bytes_uploaded_total 12345\n",
            "# TYPE leshiy_bytes_downloaded_total counter\nleshiy_bytes_downloaded_total 67890\n",
            "# TYPE leshiy_buffer_memory_bytes gauge\nleshiy_buffer_memory_bytes 2097152\n",
            "# TYPE leshiy_readiness_state gauge\nleshiy_readiness_state 1\n",
        ] {
            assert!(
                prom.contains(expected),
                "missing expected Prometheus line:\n{expected}\nin:\n{prom}"
            );
        }

        // Privacy check: no label brackets (no per-user/IP/domain labels), no URI schemes.
        assert!(
            !prom.contains('{'),
            "must not emit per-entity labels: {prom}"
        );
        assert!(!prom.contains("leshiy://"));
    }

    #[test]
    fn validate_metrics_listen_addr_enforces_loopback_only() {
        assert!(validate_metrics_listen_addr("127.0.0.1:9100").is_ok());
        assert!(validate_metrics_listen_addr("[::1]:9100").is_ok());

        assert!(validate_metrics_listen_addr("0.0.0.0:9100").is_err());
        assert!(validate_metrics_listen_addr("[::]:9100").is_err());
        assert!(validate_metrics_listen_addr("203.0.113.5:9100").is_err());
        assert!(validate_metrics_listen_addr("not-an-addr").is_err());
    }

    #[tokio::test]
    async fn serve_metrics_exposes_prometheus_and_readyz_on_loopback() {
        let metrics = Arc::new(ServerMetrics::new());
        metrics.record_connection_attempt();
        metrics.set_readiness(ServerReadiness::Degraded);

        let (tx, rx) = oneshot::channel();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let task = tokio::spawn(serve_metrics(addr, metrics.clone(), tx));
        let bound = rx.await.unwrap().expect("metrics server bound");

        // GET /metrics -> 200 OK with Prometheus payload
        let mut s = tokio::net::TcpStream::connect(bound).await.unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains("leshiy_connection_attempts_total 1"));
        assert!(resp.contains("leshiy_readiness_state 2"));

        // GET /readyz while Degraded -> 503
        let mut s2 = tokio::net::TcpStream::connect(bound).await.unwrap();
        s2.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(
            resp2.starts_with("HTTP/1.1 503 Service Unavailable"),
            "got: {resp2}"
        );
        assert!(resp2.ends_with("\r\n\r\ndegraded\n"));

        // Transition to Ready -> /readyz returns 200 OK
        metrics.set_readiness(ServerReadiness::Ready);
        let mut s3 = tokio::net::TcpStream::connect(bound).await.unwrap();
        s3.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).await.unwrap();
        assert!(resp3.starts_with("HTTP/1.1 200 OK"), "got: {resp3}");
        assert!(resp3.ends_with("\r\n\r\nready\n"));

        task.abort();
    }

    #[test]
    fn metrics_sink_trait_updates_all_counters_and_saturates_streams() {
        use leshiy_reality::MetricsSink;

        let metrics = Arc::new(ServerMetrics::new());
        let sink: Arc<dyn MetricsSink> = metrics.clone();

        // Closing before opening saturates cleanly at 0 (no underflow).
        sink.on_stream_close();
        assert_eq!(metrics.snapshot().active_streams, 0);

        sink.on_connection_attempt();
        sink.on_connection_attempt();
        sink.on_connection_success();
        sink.on_connection_failure();
        sink.on_stream_open();
        sink.on_stream_open();
        sink.on_bytes_transferred(1024, 2048);
        sink.on_bytes_transferred(0, 512);
        sink.on_stream_close();
        sink.on_reconnect();
        sink.on_resume_attempt(true);
        sink.on_resume_attempt(false);

        let snap = metrics.snapshot();
        assert_eq!(snap.connection_attempts, 2);
        assert_eq!(snap.successful_connections, 1);
        assert_eq!(snap.failed_connections, 1);
        assert_eq!(snap.active_streams, 1);
        assert_eq!(snap.bytes_uploaded, 1024);
        assert_eq!(snap.bytes_downloaded, 2560);
        assert_eq!(snap.reconnect_total, 1);
        assert_eq!(snap.resume_success_total, 1);
        assert_eq!(snap.resume_failed_total, 1);

        sink.on_stream_close();
        sink.on_stream_close(); // extra close saturates at 0
        assert_eq!(metrics.snapshot().active_streams, 0);

        let prom = metrics.render_prometheus();
        assert!(prom.contains("leshiy_connection_attempts_total 2\n"));
        assert!(prom.contains("leshiy_successful_connections_total 1\n"));
        assert!(prom.contains("leshiy_failed_connections_total 1\n"));
        assert!(prom.contains("leshiy_active_streams 0\n"));
        assert!(prom.contains("leshiy_bytes_uploaded_total 1024\n"));
        assert!(prom.contains("leshiy_bytes_downloaded_total 2560\n"));
        assert!(prom.contains("leshiy_reconnect_total 1\n"));
        assert!(prom.contains("leshiy_resume_success_total 1\n"));
        assert!(prom.contains("leshiy_resume_failed_total 1\n"));
    }

    #[test]
    fn parse_linux_udp_snmp_errors_extracts_counts_and_never_coerces_missing_to_zero() {
        let sample = "\
Ip: Forwarding DefaultTTL
Ip: 1 64
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors
Udp: 2249618 652 1034 1456885 42 7 0
";
        assert_eq!(parse_linux_udp_snmp_errors(sample), (Some(42), Some(7)));

        // Partial table missing RcvbufErrors / SndbufErrors must return None, never 0.
        let partial = "\
Udp: InDatagrams NoPorts InErrors OutDatagrams
Udp: 100 0 0 100
";
        assert_eq!(parse_linux_udp_snmp_errors(partial), (None, None));
        assert_eq!(parse_linux_udp_snmp_errors(""), (None, None));
    }
}
