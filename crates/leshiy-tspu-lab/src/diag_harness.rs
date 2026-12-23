//! Controlled local loopback diagnostic harness for Phase 01+ integrity, latency, and
//! throughput experiments (`AEGIS-FIX-PLAN-RU.md` §2, §3.2, §6, §7, §8, §11).
//!
//! All components bind strictly to `127.0.0.1:0` (never exposed externally), contain zero
//! `unsafe` code, use monotonic clocks relative to run start, and produce anonymized synthetic
//! traces free of real IPs, keys, URIs, or external domains.

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

// ============================================================================
// Deterministic Byte Pattern & Streaming Verifier (O(1) memory for 64+ MiB)
// ============================================================================

/// Deterministic, non-periodic byte generator and streaming verifier.
///
/// Allows verifying arbitrarily large transfers (e.g., 64 MiB + non-multiple tail) with O(1)
/// memory while catching any dropped tail, duplicated chunk, or shifted byte with exact offset.
#[derive(Clone, Copy, Debug)]
pub struct DeterministicPattern {
    seed: u64,
}

impl DeterministicPattern {
    /// Construct a pattern generator from a synthetic stream seed.
    pub const fn new(seed: u64) -> Self {
        Self { seed }
    }

    /// Deterministic byte value at `offset`.
    #[inline]
    pub const fn byte_at(&self, offset: u64) -> u8 {
        // SplitMix64 finalizer — fast, injective over blocks, catches 128 KiB shifts immediately.
        let mut z = offset
            .wrapping_add(self.seed)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) as u8
    }

    /// Fill `buf` with deterministic bytes starting at `start_offset`.
    pub fn fill(&self, start_offset: u64, buf: &mut [u8]) {
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = self.byte_at(start_offset + i as u64);
        }
    }

    /// Allocate a `Vec<u8>` of length `len` starting at `start_offset`.
    pub fn generate(&self, start_offset: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(start_offset, &mut out);
        out
    }

    /// Start a streaming verifier expecting bytes beginning at offset `0`.
    pub const fn verifier(self) -> PatternVerifier {
        PatternVerifier {
            pattern: self,
            offset: 0,
            first_mismatch: None,
        }
    }
}

/// Streaming byte-by-byte verifier for [`DeterministicPattern`].
#[derive(Clone, Copy, Debug)]
pub struct PatternVerifier {
    pattern: DeterministicPattern,
    offset: u64,
    first_mismatch: Option<(u64, u8, u8)>,
}

impl PatternVerifier {
    /// Feed the next received chunk. Records the first mismatch `(offset, expected, actual)`.
    pub fn feed(&mut self, data: &[u8]) {
        if self.first_mismatch.is_some() {
            self.offset += data.len() as u64;
            return;
        }
        for (i, &got) in data.iter().enumerate() {
            let off = self.offset + i as u64;
            let expected = self.pattern.byte_at(off);
            if got != expected {
                self.first_mismatch = Some((off, expected, got));
                break;
            }
        }
        self.offset += data.len() as u64;
    }

    /// Total bytes fed so far.
    pub const fn bytes_verified(&self) -> u64 {
        self.offset
    }

    /// `None` if every byte matched, else `Some((offset, expected, actual))`.
    pub const fn first_mismatch(&self) -> Option<(u64, u8, u8)> {
        self.first_mismatch
    }

    /// Returns `Ok(())` iff exact length `expected_len` matched with zero corrupted bytes.
    pub fn finish(&self, expected_len: u64) -> Result<(), String> {
        if let Some((off, exp, got)) = self.first_mismatch {
            return Err(format!(
                "pattern mismatch at offset {off}: expected 0x{exp:02x}, got 0x{got:02x} (total fed={})",
                self.offset
            ));
        }
        if self.offset != expected_len {
            return Err(format!(
                "length mismatch: expected {expected_len} bytes, got {} bytes (diff={})",
                self.offset,
                expected_len as i64 - self.offset as i64
            ));
        }
        Ok(())
    }
}

// ============================================================================
// Pipelined Propagation-Delay Proxies (TCP & UDP) for realistic RTT + BDP
// ============================================================================

/// Configuration for [`PipelinedTcpProxy`] and [`PipelinedUdpProxy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkEmulationConfig {
    /// One-way propagation delay (RTT = `2 * one_way_delay`).
    pub one_way_delay: Duration,
    /// Deterministic drop rate in per-mille (`0` = 0%, `1` = 0.1%, `5` = 0.5%, `10` = 1.0%).
    pub loss_permille: u16,
    /// Bounded queue capacity in chunks/datagrams per direction.
    pub queue_slots: usize,
}

impl Default for LinkEmulationConfig {
    fn default() -> Self {
        Self {
            one_way_delay: Duration::ZERO,
            loss_permille: 0,
            queue_slots: 4096,
        }
    }
}

impl LinkEmulationConfig {
    /// Construct a clean propagation-delay link with target `rtt` and zero loss.
    pub fn with_rtt(rtt: Duration) -> Self {
        Self {
            one_way_delay: rtt / 2,
            ..Self::default()
        }
    }

    /// Set deterministic loss rate in per-mille (e.g. `1` = 0.1%, `5` = 0.5%, `10` = 1%).
    pub fn with_loss_permille(mut self, permille: u16) -> Self {
        self.loss_permille = permille.min(1000);
        self
    }
}

/// Deterministic Bresenham error-diffusion drop predicate in per-mille (`0..=1000`).
#[inline]
pub fn should_drop_permille(seq_1based: u64, loss_permille: u16) -> bool {
    if loss_permille == 0 {
        return false;
    }
    if loss_permille >= 1000 {
        return true;
    }
    let rate = u64::from(loss_permille);
    let prev = (seq_1based.saturating_sub(1) * rate) / 1000;
    let curr = (seq_1based * rate) / 1000;
    curr > prev
}

/// Pipelined TCP propagation-delay loopback proxy.
///
/// Unlike stop-and-wait chunk sleepers, chunks are read continuously into a bounded FIFO delay
/// queue stamped with `Instant::now() + one_way_delay` and flushed by a separate writer task,
/// allowing realistic high-BDP transfers at 20–300 ms RTT.
pub struct PipelinedTcpProxy {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    pub bytes_c2s: Arc<AtomicU64>,
    pub bytes_s2c: Arc<AtomicU64>,
}

impl PipelinedTcpProxy {
    /// Start a pipelined delay TCP proxy forwarding `127.0.0.1:0 -> upstream`.
    pub async fn start(upstream: SocketAddr, cfg: LinkEmulationConfig) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let bytes_c2s = Arc::new(AtomicU64::new(0));
        let bytes_s2c = Arc::new(AtomicU64::new(0));
        let c2s = bytes_c2s.clone();
        let s2c = bytes_s2c.clone();

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };
                let Ok((client, _)) = accepted else {
                    break;
                };
                let _ = client.set_nodelay(true);
                let c2s_c = c2s.clone();
                let s2c_c = s2c.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let _ = server.set_nodelay(true);
                    let (cr, cw) = client.into_split();
                    let (sr, sw) = server.into_split();
                    let d1 = pipe_tcp_delayed(cr, sw, cfg, c2s_c);
                    let d2 = pipe_tcp_delayed(sr, cw, cfg, s2c_c);
                    tokio::select! {
                        _ = conn_shutdown.wait_for(|v| *v) => {}
                        _ = async { tokio::join!(d1, d2) } => {}
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            accept_task: Some(accept_task),
            bytes_c2s,
            bytes_s2c,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.accept_task.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for PipelinedTcpProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.accept_task.take() {
            h.abort();
        }
    }
}

async fn pipe_tcp_delayed<R, W>(
    mut reader: R,
    mut writer: W,
    cfg: LinkEmulationConfig,
    counter: Arc<AtomicU64>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    if cfg.one_way_delay.is_zero() {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => {
                    let _ = writer.shutdown().await;
                    return;
                }
                Ok(n) => {
                    if writer.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                    counter.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => return,
            }
        }
    }

    let (tx, mut rx) = mpsc::channel::<(Instant, Bytes)>(cfg.queue_slots.max(64));
    let delay = cfg.one_way_delay;

    let prod = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let deliver_at = Instant::now() + delay;
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    if tx.send((deliver_at, chunk)).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    while let Some((deliver_at, chunk)) = rx.recv().await {
        let now = Instant::now();
        if deliver_at > now {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deliver_at)).await;
        }
        if writer.write_all(&chunk).await.is_err() {
            prod.abort();
            return;
        }
        counter.fetch_add(chunk.len() as u64, Ordering::Relaxed);
    }
    let _ = writer.shutdown().await;
    let _ = prod.await;
}

/// Pipelined UDP propagation-delay + per-mille deterministic loss loopback proxy for QUIC lab
/// benchmarking at realistic 20–300 ms RTT and 0%–1% packet loss.
pub struct PipelinedUdpProxy {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    pub packets_c2s: Arc<AtomicU64>,
    pub packets_s2c: Arc<AtomicU64>,
    pub dropped_packets: Arc<AtomicU64>,
}

impl PipelinedUdpProxy {
    /// Start a pipelined UDP delay/loss proxy forwarding `127.0.0.1:0 <-> upstream`.
    pub async fn start(upstream: SocketAddr, cfg: LinkEmulationConfig) -> io::Result<Self> {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let local_addr = front.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let packets_c2s = Arc::new(AtomicU64::new(0));
        let packets_s2c = Arc::new(AtomicU64::new(0));
        let dropped_packets = Arc::new(AtomicU64::new(0));

        let c2s_cnt = packets_c2s.clone();
        let s2c_cnt = packets_s2c.clone();
        let drop_cnt = dropped_packets.clone();

        let task = tokio::spawn(async move {
            let mut peers: HashMap<SocketAddr, mpsc::Sender<(Instant, Bytes)>> = HashMap::new();
            let mut buf = vec![0u8; 65_535];
            let c2s_seq = Arc::new(AtomicU64::new(0));
            let s2c_seq = Arc::new(AtomicU64::new(0));

            loop {
                let recv = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = front.recv_from(&mut buf) => res,
                };
                let Ok((n, peer)) = recv else {
                    break;
                };

                let tx = match peers.get(&peer) {
                    Some(tx) => tx.clone(),
                    None => {
                        let Ok(back) = UdpSocket::bind("127.0.0.1:0").await else {
                            continue;
                        };
                        if back.connect(upstream).await.is_err() {
                            continue;
                        }
                        let back = Arc::new(back);
                        let (c2s_tx, mut c2s_rx) =
                            mpsc::channel::<(Instant, Bytes)>(cfg.queue_slots.max(256));
                        let (s2c_tx, mut s2c_rx) =
                            mpsc::channel::<(Instant, Bytes)>(cfg.queue_slots.max(256));

                        // c2s delayed writer
                        let back_w = back.clone();
                        let c2s_cnt_w = c2s_cnt.clone();
                        let mut sd1 = shutdown_rx.clone();
                        tokio::spawn(async move {
                            loop {
                                let item = tokio::select! {
                                    biased;
                                    _ = sd1.wait_for(|v| *v) => break,
                                    item = c2s_rx.recv() => item,
                                };
                                let Some((deliver_at, pkt)) = item else {
                                    break;
                                };
                                let now = Instant::now();
                                if deliver_at > now {
                                    tokio::time::sleep_until(tokio::time::Instant::from_std(
                                        deliver_at,
                                    ))
                                    .await;
                                }
                                if back_w.send(&pkt).await.is_ok() {
                                    c2s_cnt_w.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        });

                        // s2c reader -> delay queue
                        let back_r = back.clone();
                        let s2c_seq_r = s2c_seq.clone();
                        let drop_r = drop_cnt.clone();
                        let mut sd2 = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65_535];
                            loop {
                                let res = tokio::select! {
                                    biased;
                                    _ = sd2.wait_for(|v| *v) => break,
                                    res = back_r.recv(&mut rbuf) => res,
                                };
                                let Ok(m) = res else {
                                    break;
                                };
                                let seq = s2c_seq_r.fetch_add(1, Ordering::Relaxed) + 1;
                                if should_drop_permille(seq, cfg.loss_permille) {
                                    drop_r.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                let deliver_at = Instant::now() + cfg.one_way_delay;
                                if s2c_tx
                                    .try_send((deliver_at, Bytes::copy_from_slice(&rbuf[..m])))
                                    .is_err()
                                {
                                    drop_r.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        });

                        // s2c delayed writer -> front socket
                        let front_w = front.clone();
                        let s2c_cnt_w = s2c_cnt.clone();
                        let mut sd3 = shutdown_rx.clone();
                        tokio::spawn(async move {
                            loop {
                                let item = tokio::select! {
                                    biased;
                                    _ = sd3.wait_for(|v| *v) => break,
                                    item = s2c_rx.recv() => item,
                                };
                                let Some((deliver_at, pkt)) = item else {
                                    break;
                                };
                                let now = Instant::now();
                                if deliver_at > now {
                                    tokio::time::sleep_until(tokio::time::Instant::from_std(
                                        deliver_at,
                                    ))
                                    .await;
                                }
                                if front_w.send_to(&pkt, peer).await.is_ok() {
                                    s2c_cnt_w.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        });

                        peers.insert(peer, c2s_tx.clone());
                        c2s_tx
                    }
                };

                let seq = c2s_seq.fetch_add(1, Ordering::Relaxed) + 1;
                if should_drop_permille(seq, cfg.loss_permille) {
                    drop_cnt.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let deliver_at = Instant::now() + cfg.one_way_delay;
                if tx
                    .try_send((deliver_at, Bytes::copy_from_slice(&buf[..n])))
                    .is_err()
                {
                    drop_cnt.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            task: Some(task),
            packets_c2s,
            packets_s2c,
            dropped_packets,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.task.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for PipelinedUdpProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.task.take() {
            h.abort();
        }
    }
}

// ============================================================================
// Controlled Local HTTP/1.1 Source & Sink Server
// ============================================================================

/// Server-side trace record for one handled request, using monotonic offsets from server start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRequestTrace {
    pub req_id: String,
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub confirmed_post_bytes: u64,
    pub post_pattern_ok: bool,
    pub sent_body_bytes: u64,
    pub started_us: u64,
    pub finished_us: u64,
}

/// Configuration for [`ControlledHttpServer`].
#[derive(Clone, Debug)]
pub struct ControlledServerConfig {
    /// Reject `POST /verify` with HTTP 413 if `Content-Length > max_post_bytes`.
    pub max_post_bytes: Option<u64>,
    /// Return HTTP 429 on `/verify` or `/bytes` when enabled (simulates rate-limiting).
    pub force_429: bool,
    /// Deterministic byte seed for GET payloads and POST verification.
    pub seed: u64,
}

impl Default for ControlledServerConfig {
    fn default() -> Self {
        Self {
            max_post_bytes: None,
            force_429: false,
            seed: 0xAE61_5001,
        }
    }
}

/// Localhost-only controllable HTTP/1.1 source and sink for integrity, EOF, keep-alive, chunked,
/// 413/429, and POST-confirmation testing.
pub struct ControlledHttpServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    traces: Arc<Mutex<Vec<ServerRequestTrace>>>,
    force_429: Arc<AtomicBool>,
}

impl ControlledHttpServer {
    pub async fn start(cfg: ControlledServerConfig) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let traces = Arc::new(Mutex::new(Vec::new()));
        let force_429 = Arc::new(AtomicBool::new(cfg.force_429));
        let started_at = Instant::now();

        let traces_t = traces.clone();
        let force_429_t = force_429.clone();

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let traces_c = traces_t.clone();
                let f429_c = force_429_t.clone();
                let max_post = cfg.max_post_bytes;
                let seed = cfg.seed;
                tokio::spawn(async move {
                    let _ = handle_http_conn(stream, started_at, traces_c, f429_c, max_post, seed)
                        .await;
                });
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            accept_task: Some(accept_task),
            traces,
            force_429,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn set_force_429(&self, enabled: bool) {
        self.force_429.store(enabled, Ordering::Relaxed);
    }

    pub fn traces(&self) -> Vec<ServerRequestTrace> {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn trace_by_req_id(&self, req_id: &str) -> Option<ServerRequestTrace> {
        self.traces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|t| t.req_id == req_id)
            .cloned()
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.accept_task.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for ControlledHttpServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.accept_task.take() {
            h.abort();
        }
    }
}

fn parse_query_params(path: &str) -> (&str, HashMap<String, String>) {
    let mut map = HashMap::new();
    let Some((base, query)) = path.split_once('?') else {
        return (path, map);
    };
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    (base, map)
}

async fn handle_http_conn(
    mut stream: TcpStream,
    started_at: Instant,
    traces: Arc<Mutex<Vec<ServerRequestTrace>>>,
    force_429: Arc<AtomicBool>,
    default_max_post: Option<u64>,
    default_seed: u64,
) -> io::Result<()> {
    let mut carry = Vec::<u8>::new();
    loop {
        let req_start_us = started_at.elapsed().as_micros().min(u64::MAX as u128) as u64;
        // Read until \r\n\r\n
        let mut tmp = [0u8; 4096];
        let hend = loop {
            if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if carry.len() > 64 * 1024 {
                return Ok(());
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            carry.extend_from_slice(&tmp[..n]);
        };
        let header_str = String::from_utf8_lossy(&carry[..hend]).into_owned();
        let mut remaining = carry.split_off(hend);
        carry.clear();

        let mut lines = header_str.split("\r\n");
        let Some(req_line) = lines.next() else {
            return Ok(());
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let full_path = parts.next().unwrap_or("/").to_string();
        let mut content_length: u64 = 0;
        let mut req_id = String::new();
        let mut conn_hdr = String::new();

        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim();
                match kl.as_str() {
                    "content-length" => {
                        content_length = vt.parse::<u64>().unwrap_or(0);
                    }
                    "x-req-id" => req_id = vt.to_string(),
                    "connection" => conn_hdr = vt.to_ascii_lowercase(),
                    _ => {}
                }
            }
        }

        let (base_path, params) = parse_query_params(&full_path);
        let seed = params
            .get("seed")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(default_seed);
        let delay_ms = params
            .get("delay_ms")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let keep_alive =
            params.get("mode").map(String::as_str) == Some("keepalive") || conn_hdr == "keep-alive";

        if force_429.load(Ordering::Relaxed) && base_path != "/probe" {
            let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            traces
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ServerRequestTrace {
                    req_id,
                    method,
                    path: full_path,
                    status_code: 429,
                    confirmed_post_bytes: 0,
                    post_pattern_ok: false,
                    sent_body_bytes: 0,
                    started_us: req_start_us,
                    finished_us: started_at.elapsed().as_micros().min(u64::MAX as u128) as u64,
                });
            return Ok(());
        }

        match (method.as_str(), base_path) {
            ("GET", "/probe") => {
                let conn_val = if keep_alive { "keep-alive" } else { "close" };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: {conn_val}\r\n\r\nok"
                );
                stream.write_all(resp.as_bytes()).await?;
                traces
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(ServerRequestTrace {
                        req_id,
                        method,
                        path: full_path,
                        status_code: 200,
                        confirmed_post_bytes: 0,
                        post_pattern_ok: true,
                        sent_body_bytes: 2,
                        started_us: req_start_us,
                        finished_us: started_at.elapsed().as_micros().min(u64::MAX as u128) as u64,
                    });
                if !keep_alive {
                    let _ = stream.shutdown().await;
                    return Ok(());
                }
                carry = remaining;
            }
            ("GET", "/bytes") => {
                let total = params
                    .get("n")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let chunk_sz = params
                    .get("chunk")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(16_384)
                    .clamp(1, 256 * 1024);
                let mode = params.get("mode").map(String::as_str).unwrap_or("close");
                let stall_after = params
                    .get("stall_after")
                    .and_then(|s| s.parse::<u64>().ok());
                let stall_ms = params
                    .get("stall_ms")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let tail_delay_ms = params
                    .get("tail_delay_ms")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let drop_after = params.get("drop_after").and_then(|s| s.parse::<u64>().ok());
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let pat = DeterministicPattern::new(seed);
                let mut sent = 0u64;
                let mut buf = vec![0u8; chunk_sz];
                let mut stalled = false;
                let mut tail_delayed = false;

                if mode == "chunked" {
                    let conn_val = if keep_alive { "keep-alive" } else { "close" };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: {conn_val}\r\n\r\n"
                    );
                    stream.write_all(hdr.as_bytes()).await?;
                    while sent < total {
                        let mut step = ((total - sent) as usize).min(chunk_sz);
                        if let Some(limit) = drop_after {
                            if sent >= limit {
                                let _ = stream.flush().await;
                                return Ok(());
                            }
                            step = step.min((limit - sent) as usize);
                        }
                        if let Some(sa) = stall_after
                            && !stalled
                            && stall_ms > 0
                        {
                            if sent >= sa {
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_millis(stall_ms)).await;
                                stalled = true;
                            } else {
                                step = step.min((sa - sent) as usize);
                            }
                        }
                        if tail_delay_ms > 0 && !tail_delayed && sent + step as u64 >= total {
                            let _ = stream.flush().await;
                            tokio::time::sleep(Duration::from_millis(tail_delay_ms)).await;
                            tail_delayed = true;
                        }
                        pat.fill(sent, &mut buf[..step]);
                        let prefix = format!("{step:x}\r\n");
                        stream.write_all(prefix.as_bytes()).await?;
                        stream.write_all(&buf[..step]).await?;
                        stream.write_all(b"\r\n").await?;
                        sent += step as u64;
                    }
                    stream.write_all(b"0\r\n\r\n").await?;
                } else {
                    let conn_val = if mode == "keepalive" {
                        "keep-alive"
                    } else {
                        "close"
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: {conn_val}\r\n\r\n"
                    );
                    stream.write_all(hdr.as_bytes()).await?;
                    while sent < total {
                        let mut step = ((total - sent) as usize).min(chunk_sz);
                        if let Some(limit) = drop_after {
                            if sent >= limit {
                                let _ = stream.flush().await;
                                return Ok(());
                            }
                            step = step.min((limit - sent) as usize);
                        }
                        if let Some(sa) = stall_after
                            && !stalled
                            && stall_ms > 0
                        {
                            if sent >= sa {
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_millis(stall_ms)).await;
                                stalled = true;
                            } else {
                                step = step.min((sa - sent) as usize);
                            }
                        }
                        if tail_delay_ms > 0 && !tail_delayed && sent + step as u64 >= total {
                            let _ = stream.flush().await;
                            tokio::time::sleep(Duration::from_millis(tail_delay_ms)).await;
                            tail_delayed = true;
                        }
                        pat.fill(sent, &mut buf[..step]);
                        stream.write_all(&buf[..step]).await?;
                        sent += step as u64;
                    }
                }
                stream.flush().await?;
                traces
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(ServerRequestTrace {
                        req_id,
                        method,
                        path: full_path,
                        status_code: 200,
                        confirmed_post_bytes: 0,
                        post_pattern_ok: true,
                        sent_body_bytes: sent,
                        started_us: req_start_us,
                        finished_us: started_at.elapsed().as_micros().min(u64::MAX as u128) as u64,
                    });
                if mode != "keepalive" {
                    let _ = stream.shutdown().await;
                    return Ok(());
                }
                carry = remaining;
            }
            ("POST", "/verify") => {
                let max_post = params
                    .get("max_bytes")
                    .and_then(|s| s.parse::<u64>().ok())
                    .or(default_max_post);
                if let Some(limit) = max_post
                    && content_length > limit
                {
                    let resp = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    stream.write_all(resp.as_bytes()).await?;
                    let _ = stream.shutdown().await;
                    traces
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(ServerRequestTrace {
                            req_id,
                            method,
                            path: full_path,
                            status_code: 413,
                            confirmed_post_bytes: 0,
                            post_pattern_ok: false,
                            sent_body_bytes: 0,
                            started_us: req_start_us,
                            finished_us: started_at.elapsed().as_micros().min(u64::MAX as u128)
                                as u64,
                        });
                    return Ok(());
                }

                let pat = DeterministicPattern::new(seed);
                let mut verifier = pat.verifier();
                let mut to_read = content_length;
                if !remaining.is_empty() {
                    let take = (remaining.len() as u64).min(to_read) as usize;
                    verifier.feed(&remaining[..take]);
                    remaining.drain(..take);
                    to_read -= take as u64;
                }
                let mut rbuf = vec![0u8; 32 * 1024];
                while to_read > 0 {
                    let want = (to_read as usize).min(rbuf.len());
                    let n = stream.read(&mut rbuf[..want]).await?;
                    if n == 0 {
                        break;
                    }
                    verifier.feed(&rbuf[..n]);
                    to_read -= n as u64;
                }
                let confirmed = verifier.bytes_verified();
                let ok = verifier.finish(content_length).is_ok();

                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }

                let reply_bytes = params
                    .get("reply_bytes")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let status = if ok { 200 } else { 400 };
                let reason = if ok { "OK" } else { "Bad Request" };
                let conn_val = if keep_alive { "keep-alive" } else { "close" };
                let hdr = format!(
                    "HTTP/1.1 {status} {reason}\r\nX-Confirmed-Bytes: {confirmed}\r\nX-Pattern-Ok: {ok}\r\nContent-Length: {reply_bytes}\r\nConnection: {conn_val}\r\n\r\n"
                );
                stream.write_all(hdr.as_bytes()).await?;
                let mut sent = 0u64;
                let mut wbuf = vec![0u8; 16_384];
                let reply_pat = DeterministicPattern::new(seed ^ 0x5555_AAAA);
                while sent < reply_bytes {
                    let step = ((reply_bytes - sent) as usize).min(wbuf.len());
                    reply_pat.fill(sent, &mut wbuf[..step]);
                    stream.write_all(&wbuf[..step]).await?;
                    sent += step as u64;
                }
                stream.flush().await?;
                traces
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(ServerRequestTrace {
                        req_id,
                        method,
                        path: full_path,
                        status_code: status,
                        confirmed_post_bytes: confirmed,
                        post_pattern_ok: ok,
                        sent_body_bytes: sent,
                        started_us: req_start_us,
                        finished_us: started_at.elapsed().as_micros().min(u64::MAX as u128) as u64,
                    });
                if !keep_alive {
                    let _ = stream.shutdown().await;
                    return Ok(());
                }
                carry = remaining;
            }
            _ => {
                let resp =
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
                return Ok(());
            }
        }
    }
}

// ============================================================================
// Diagnostic HTTP Client (PerChunk vs FullBlock, Phase Tracking, Deadlines)
// ============================================================================

/// How the diagnostic client reads response bodies (§3.1 / §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadMode {
    /// Account every received fragment immediately (equivalent to Python `read1`).
    PerChunk,
    /// Accumulate full fixed blocks before updating the completed-bytes counter (emulates
    /// SpeedLab 1.0's 65 536-byte block accounting to show measurement lag on mid-block stalls).
    FullBlock(usize),
}

/// Phase reached by one diagnostic HTTP connection (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientPhase {
    Connect,
    RequestHeaders,
    SendBody,
    WaitResponse,
    RecvBody,
    Drain,
    Close,
}

/// How the HTTP response body terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyTermination {
    ContentLength,
    Chunked,
    Eof,
    Incomplete,
}

/// Explicit failure classification for diagnostic HTTP transfers (P2/M15).
///
/// Separates overall group deadline expiry, per-op idle-without-bytes stalls,
/// response/payload size or rate limits, transport read/write errors, protocol errors,
/// and payload integrity mismatches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferFailureKind {
    AbsoluteDeadline,
    IdleWithoutBytes,
    ResponseLimit,
    ReadError,
    WriteError,
    ProtocolError,
    IntegrityMismatch,
}

/// Optional controls for [`run_diagnostic_get_with_options`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticGetOptions {
    /// Enforce a hard client-side response body limit in bytes (classified as `ResponseLimit`).
    pub max_response_bytes: Option<u64>,
    /// Send `Connection: keep-alive` and leave the stream open on clean completion.
    pub keep_alive: bool,
}

/// Detailed diagnostic outcome of a single HTTP request over any `AsyncRead + AsyncWrite` stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticTransferResult {
    pub req_id: String,
    pub last_phase: ClientPhase,
    pub status_code: Option<u16>,
    pub termination: BodyTermination,
    /// Bytes accepted by the local socket/stream during POST.
    pub socket_sent_body_bytes: u64,
    /// Bytes explicitly confirmed by the test server (`X-Confirmed-Bytes` header).
    pub server_confirmed_post_bytes: Option<u64>,
    /// Bytes accounted according to [`ReadMode`] (lags in `FullBlock` mode on partial block).
    pub accounted_recv_bytes: u64,
    /// True wire-delivered body bytes received across all fragments.
    pub actual_recv_bytes: u64,
    pub pattern_ok: bool,
    pub elapsed_us: u64,
    pub last_progress_us: u64,
    pub failure_kind: Option<TransferFailureKind>,
    pub error: Option<String>,
}

fn step_budget(
    op_timeout: Duration,
    group_deadline: Instant,
) -> Result<(Duration, bool), TransferFailureKind> {
    let rem = group_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(TransferFailureKind::AbsoluteDeadline);
    }
    if rem <= op_timeout {
        Ok((rem, true))
    } else {
        Ok((op_timeout, false))
    }
}

fn classify_timeout(
    is_deadline: bool,
    group_deadline: Instant,
    phase: &str,
    op_timeout: Duration,
) -> (TransferFailureKind, String) {
    if is_deadline || Instant::now() >= group_deadline {
        (
            TransferFailureKind::AbsoluteDeadline,
            format!("{phase}: absolute deadline exceeded"),
        )
    } else {
        (
            TransferFailureKind::IdleWithoutBytes,
            format!("{phase}: idle without bytes for {op_timeout:?}"),
        )
    }
}

/// Execute a diagnostic GET request over `io` with bounded per-op timeout and overall deadline.
#[allow(clippy::too_many_arguments)]
pub async fn run_diagnostic_get<S>(
    io: S,
    req_id: &str,
    path: &str,
    expected_bytes: u64,
    seed: u64,
    read_mode: ReadMode,
    op_timeout: Duration,
    group_deadline: Instant,
    run_start: Instant,
) -> DiagnosticTransferResult
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    run_diagnostic_get_with_options(
        io,
        req_id,
        path,
        expected_bytes,
        seed,
        read_mode,
        op_timeout,
        group_deadline,
        run_start,
        DiagnosticGetOptions::default(),
    )
    .await
}

/// Execute a diagnostic GET request with explicit failure classification and response-limit controls.
#[allow(clippy::too_many_arguments)]
pub async fn run_diagnostic_get_with_options<S>(
    mut io: S,
    req_id: &str,
    path: &str,
    expected_bytes: u64,
    seed: u64,
    read_mode: ReadMode,
    op_timeout: Duration,
    group_deadline: Instant,
    run_start: Instant,
    opts: DiagnosticGetOptions,
) -> DiagnosticTransferResult
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut res = DiagnosticTransferResult {
        req_id: req_id.to_string(),
        last_phase: ClientPhase::RequestHeaders,
        status_code: None,
        termination: BodyTermination::Incomplete,
        socket_sent_body_bytes: 0,
        server_confirmed_post_bytes: None,
        accounted_recv_bytes: 0,
        actual_recv_bytes: 0,
        pattern_ok: false,
        elapsed_us: 0,
        last_progress_us: run_start.elapsed().as_micros().min(u64::MAX as u128) as u64,
        failure_kind: None,
        error: None,
    };

    let conn_hdr = if opts.keep_alive {
        "keep-alive"
    } else {
        "close"
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: {req_id}\r\nConnection: {conn_hdr}\r\n\r\n"
    );

    let (write_budget, write_is_deadline) = match step_budget(op_timeout, group_deadline) {
        Ok(b) => b,
        Err(kind) => {
            res.failure_kind = Some(kind);
            res.error = Some("request_headers: absolute deadline exceeded".into());
            res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            return res;
        }
    };
    match tokio::time::timeout(write_budget, io.write_all(req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            res.failure_kind = Some(TransferFailureKind::WriteError);
            res.error = Some(format!("request_headers io: {e}"));
            res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            return res;
        }
        Err(_) => {
            let (kind, msg) = classify_timeout(
                write_is_deadline,
                group_deadline,
                "request_headers",
                op_timeout,
            );
            res.failure_kind = Some(kind);
            res.error = Some(msg);
            res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            return res;
        }
    }
    res.last_progress_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    res.last_phase = ClientPhase::WaitResponse;

    let mut raw = Vec::<u8>::new();
    let mut tmp = vec![0u8; 32 * 1024];
    let hend = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 64 * 1024 {
            res.failure_kind = Some(TransferFailureKind::ResponseLimit);
            res.error = Some("response header exceeds 64 KiB".into());
            res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            return res;
        }
        let (budget, is_deadline) = match step_budget(op_timeout, group_deadline) {
            Ok(b) => b,
            Err(kind) => {
                res.failure_kind = Some(kind);
                res.error = Some("wait_response: absolute deadline exceeded".into());
                res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                return res;
            }
        };
        match tokio::time::timeout(budget, io.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                res.failure_kind = Some(TransferFailureKind::ReadError);
                res.error = Some("eof before response headers".into());
                res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                return res;
            }
            Ok(Ok(n)) => {
                raw.extend_from_slice(&tmp[..n]);
                res.last_progress_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            }
            Ok(Err(e)) => {
                res.failure_kind = Some(TransferFailureKind::ReadError);
                res.error = Some(format!("wait_response io: {e}"));
                res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                return res;
            }
            Err(_) => {
                let (kind, msg) =
                    classify_timeout(is_deadline, group_deadline, "wait_response", op_timeout);
                res.failure_kind = Some(kind);
                res.error = Some(msg);
                res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                return res;
            }
        }
    };

    let header_str = String::from_utf8_lossy(&raw[..hend]).into_owned();
    let initial_body = &raw[hend..];
    let mut lines = header_str.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok());
    res.status_code = status;

    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = v.trim().parse::<u64>().ok(),
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                _ => {}
            }
        }
    }

    if status != Some(200) {
        res.failure_kind = Some(match status {
            Some(413) | Some(429) => TransferFailureKind::ResponseLimit,
            _ => TransferFailureKind::ProtocolError,
        });
        res.error = Some(format!("unexpected HTTP status: {status:?}"));
        res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        return res;
    }

    if let (Some(limit), Some(cl)) = (opts.max_response_bytes, content_length)
        && cl > limit
    {
        res.failure_kind = Some(TransferFailureKind::ResponseLimit);
        res.error = Some(format!(
            "response Content-Length {cl} exceeds configured limit {limit}"
        ));
        res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        return res;
    }

    res.last_phase = ClientPhase::RecvBody;
    let mut verifier = DeterministicPattern::new(seed).verifier();
    let mut block_acc = 0usize;

    let mut account_slice = |slice: &[u8], res: &mut DiagnosticTransferResult| -> bool {
        if let Some(limit) = opts.max_response_bytes
            && res.actual_recv_bytes.saturating_add(slice.len() as u64) > limit
        {
            res.failure_kind = Some(TransferFailureKind::ResponseLimit);
            res.error = Some(format!(
                "response body {} exceeds configured limit {limit}",
                res.actual_recv_bytes.saturating_add(slice.len() as u64)
            ));
            return false;
        }
        verifier.feed(slice);
        res.actual_recv_bytes += slice.len() as u64;
        match read_mode {
            ReadMode::PerChunk => {
                res.accounted_recv_bytes += slice.len() as u64;
            }
            ReadMode::FullBlock(bsz) => {
                block_acc += slice.len();
                while block_acc >= bsz {
                    res.accounted_recv_bytes += bsz as u64;
                    block_acc -= bsz;
                }
            }
        }
        true
    };

    if chunked {
        let mut wire = initial_body.to_vec();
        let mut complete = false;
        'chunk_loop: loop {
            while let Some(crlf) = wire.windows(2).position(|w| w == b"\r\n") {
                let size_str = String::from_utf8_lossy(&wire[..crlf]);
                let Ok(sz) = usize::from_str_radix(size_str.trim(), 16) else {
                    res.failure_kind = Some(TransferFailureKind::ProtocolError);
                    res.error = Some("invalid chunk size".into());
                    break 'chunk_loop;
                };
                if sz == 0 {
                    if wire.len() >= crlf + 4 && &wire[crlf + 2..crlf + 4] == b"\r\n" {
                        complete = true;
                        break 'chunk_loop;
                    }
                    break;
                }
                let needed = crlf + 2 + sz + 2;
                if wire.len() < needed {
                    break;
                }
                if !account_slice(&wire[crlf + 2..crlf + 2 + sz], &mut res) {
                    break 'chunk_loop;
                }
                wire.drain(..needed);
            }
            let (budget, is_deadline) = match step_budget(op_timeout, group_deadline) {
                Ok(b) => b,
                Err(kind) => {
                    res.failure_kind = Some(kind);
                    res.error = Some("recv_body: absolute deadline exceeded".into());
                    break;
                }
            };
            match tokio::time::timeout(budget, io.read(&mut tmp)).await {
                Ok(Ok(0)) => {
                    res.failure_kind = Some(TransferFailureKind::ReadError);
                    res.error = Some("eof mid-chunked body".into());
                    break;
                }
                Ok(Ok(n)) => {
                    wire.extend_from_slice(&tmp[..n]);
                    res.last_progress_us =
                        run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                }
                Ok(Err(e)) => {
                    res.failure_kind = Some(TransferFailureKind::ReadError);
                    res.error = Some(format!("recv_body io: {e}"));
                    break;
                }
                Err(_) => {
                    let (kind, msg) =
                        classify_timeout(is_deadline, group_deadline, "recv_body", op_timeout);
                    res.failure_kind = Some(kind);
                    res.error = Some(msg);
                    break;
                }
            }
        }
        if complete {
            if let ReadMode::FullBlock(_) = read_mode {
                res.accounted_recv_bytes += block_acc as u64;
            }
            res.termination = BodyTermination::Chunked;
        }
    } else {
        let mut limit_exceeded = false;
        if !initial_body.is_empty() && !account_slice(initial_body, &mut res) {
            limit_exceeded = true;
        }
        if !limit_exceeded {
            loop {
                if let Some(cl) = content_length
                    && res.actual_recv_bytes >= cl
                {
                    if let ReadMode::FullBlock(_) = read_mode {
                        res.accounted_recv_bytes += block_acc as u64;
                    }
                    res.termination = BodyTermination::ContentLength;
                    break;
                }
                let (budget, is_deadline) = match step_budget(op_timeout, group_deadline) {
                    Ok(b) => b,
                    Err(kind) => {
                        res.failure_kind = Some(kind);
                        res.error = Some("recv_body: absolute deadline exceeded".into());
                        break;
                    }
                };
                match tokio::time::timeout(budget, io.read(&mut tmp)).await {
                    Ok(Ok(0)) => {
                        if let ReadMode::FullBlock(_) = read_mode {
                            res.accounted_recv_bytes += block_acc as u64;
                        }
                        if content_length.is_none() || content_length == Some(res.actual_recv_bytes)
                        {
                            res.termination = BodyTermination::Eof;
                        } else {
                            res.failure_kind = Some(TransferFailureKind::ReadError);
                            res.error = Some(format!(
                                "premature EOF: got {}/{} bytes",
                                res.actual_recv_bytes,
                                content_length.unwrap_or(0)
                            ));
                        }
                        break;
                    }
                    Ok(Ok(n)) => {
                        if !account_slice(&tmp[..n], &mut res) {
                            break;
                        }
                        res.last_progress_us =
                            run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                    }
                    Ok(Err(e)) => {
                        res.failure_kind = Some(TransferFailureKind::ReadError);
                        res.error = Some(format!("recv_body io: {e}"));
                        break;
                    }
                    Err(_) => {
                        let (kind, msg) =
                            classify_timeout(is_deadline, group_deadline, "recv_body", op_timeout);
                        res.failure_kind = Some(kind);
                        res.error = Some(msg);
                        break;
                    }
                }
            }
        }
    }

    res.last_phase = ClientPhase::Close;
    if !opts.keep_alive || res.error.is_some() {
        let _ = io.shutdown().await;
    }
    if res.error.is_none() {
        match verifier.finish(expected_bytes) {
            Ok(()) => res.pattern_ok = true,
            Err(msg) => {
                res.failure_kind = Some(TransferFailureKind::IntegrityMismatch);
                res.error = Some(msg);
            }
        }
    }
    res.elapsed_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
    res
}

// ============================================================================
// Continuous Bounded Loaded-Latency Probe Runner (§3.2)
// ============================================================================

/// One probe sample taken while a transfer group is active (including post-last-byte pause).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSample {
    pub seq: u64,
    pub sent_offset_us: u64,
    pub done_offset_us: u64,
    pub rtt_us: Option<u64>,
    pub timed_out: bool,
    pub reconnected: bool,
}

/// Handle to a bounded continuous background probe runner.
pub struct ContinuousProbeRunner {
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<Vec<ProbeSample>>,
}

impl ContinuousProbeRunner {
    /// Spawn a bounded probe loop issuing `GET /probe` to `target` every `interval` until
    /// [`Self::stop`] is called or `overall_deadline` elapses.
    pub fn spawn(
        target: SocketAddr,
        interval: Duration,
        probe_timeout: Duration,
        overall_deadline: Instant,
        run_start: Instant,
    ) -> Self {
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut samples = Vec::new();
            let mut seq = 0u64;
            let mut conn: Option<TcpStream> = None;

            loop {
                if *stop_rx.borrow() || Instant::now() >= overall_deadline {
                    break;
                }
                seq += 1;
                let sent_offset_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                let t0 = Instant::now();
                let mut reconnected = false;
                let budget =
                    probe_timeout.min(overall_deadline.saturating_duration_since(Instant::now()));
                if budget.is_zero() {
                    break;
                }

                let probe_res = tokio::time::timeout(budget, async {
                    if conn.is_none() {
                        reconnected = true;
                        let s = TcpStream::connect(target).await?;
                        let _ = s.set_nodelay(true);
                        conn = Some(s);
                    }
                    let s = conn.as_mut().unwrap();
                    let req =
                        b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
                    if s.write_all(req).await.is_err() {
                        reconnected = true;
                        let fresh = TcpStream::connect(target).await?;
                        let _ = fresh.set_nodelay(true);
                        *s = fresh;
                        s.write_all(req).await?;
                    }
                    let mut buf = [0u8; 256];
                    let mut got = 0usize;
                    while got < buf.len() {
                        let n = s.read(&mut buf[got..]).await?;
                        if n == 0 {
                            conn = None;
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "probe eof"));
                        }
                        got += n;
                        if buf[..got].ends_with(b"\r\n\r\nok") {
                            return Ok(());
                        }
                    }
                    Ok(())
                })
                .await;

                let done_offset_us = run_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                match probe_res {
                    Ok(Ok(())) => {
                        samples.push(ProbeSample {
                            seq,
                            sent_offset_us,
                            done_offset_us,
                            rtt_us: Some(t0.elapsed().as_micros().min(u64::MAX as u128) as u64),
                            timed_out: false,
                            reconnected,
                        });
                    }
                    Ok(Err(_)) => {
                        conn = None;
                        samples.push(ProbeSample {
                            seq,
                            sent_offset_us,
                            done_offset_us,
                            rtt_us: None,
                            timed_out: false,
                            reconnected,
                        });
                    }
                    Err(_) => {
                        conn = None;
                        samples.push(ProbeSample {
                            seq,
                            sent_offset_us,
                            done_offset_us,
                            rtt_us: None,
                            timed_out: true,
                            reconnected,
                        });
                    }
                }

                let sleep_for =
                    interval.min(overall_deadline.saturating_duration_since(Instant::now()));
                if sleep_for.is_zero() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stop_rx.wait_for(|v| *v) => break,
                    () = tokio::time::sleep(sleep_for) => {}
                }
            }
            samples
        });

        Self { stop_tx, task }
    }

    /// Stop the probe runner cleanly and return all collected samples.
    ///
    /// Propagates any background task panic explicitly instead of masking it as an empty sample list.
    pub async fn stop(self) -> Vec<ProbeSample> {
        self.stop_checked()
            .await
            .expect("continuous probe runner task panicked")
    }

    /// Stop the probe runner and surface any task join failure explicitly as `Err`.
    pub async fn stop_checked(self) -> Result<Vec<ProbeSample>, String> {
        let _ = self.stop_tx.send(true);
        self.task
            .await
            .map_err(|e| format!("continuous probe task join failed: {e}"))
    }
}

/// Summary of continuous probe samples without coercing failed/empty runs to `0.0` ms (M16).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeSummary {
    pub total: usize,
    pub ok: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub max_rtt_ms: Option<f64>,
    pub first_sent_us: Option<u64>,
    pub last_done_us: Option<u64>,
}

impl ProbeSummary {
    /// Summarize collected [`ProbeSample`]s while keeping failed/empty runs distinct from `0.0` ms.
    pub fn from_samples(samples: &[ProbeSample]) -> Self {
        let mut ok = 0usize;
        let mut failed = 0usize;
        let mut timed_out = 0usize;
        let mut max_rtt_us: Option<u64> = None;
        for s in samples {
            if let Some(rtt) = s.rtt_us {
                ok += 1;
                max_rtt_us = Some(max_rtt_us.map_or(rtt, |cur| cur.max(rtt)));
            } else {
                failed += 1;
                if s.timed_out {
                    timed_out += 1;
                }
            }
        }
        Self {
            total: samples.len(),
            ok,
            failed,
            timed_out,
            max_rtt_ms: max_rtt_us.map(|u| u as f64 / 1000.0),
            first_sent_us: samples.first().map(|s| s.sent_offset_us),
            last_done_us: samples.last().map(|s| s.done_offset_us),
        }
    }

    /// True iff at least one probe succeeded and zero probes failed or timed out.
    pub fn is_healthy(&self) -> bool {
        self.ok > 0 && self.failed == 0 && self.timed_out == 0 && self.max_rtt_ms.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_pattern_catches_single_byte_and_128kib_truncation() {
        let pat = DeterministicPattern::new(42);
        let data = pat.generate(0, 262_144);
        let mut v = pat.verifier();
        v.feed(&data);
        assert!(v.finish(262_144).is_ok());

        // Missing trailing 128 KiB must fail with exact byte difference.
        let mut v_trunc = pat.verifier();
        v_trunc.feed(&data[..131_072]);
        let err = v_trunc.finish(262_144).unwrap_err();
        assert!(err.contains("131072"), "unexpected err: {err}");

        // Single flipped byte must report exact offset.
        let mut bad = data.clone();
        bad[12345] ^= 0x01;
        let mut v_bad = pat.verifier();
        v_bad.feed(&bad);
        assert_eq!(v_bad.first_mismatch().unwrap().0, 12345);
    }

    #[tokio::test]
    async fn controlled_server_get_post_413_429_and_continuous_probes() {
        let srv = ControlledHttpServer::start(ControlledServerConfig {
            max_post_bytes: Some(1024),
            force_429: false,
            seed: 99,
        })
        .await
        .unwrap();

        let run_start = Instant::now();
        let probes = ContinuousProbeRunner::spawn(
            srv.local_addr(),
            Duration::from_millis(25),
            Duration::from_millis(500),
            Instant::now() + Duration::from_secs(5),
            run_start,
        );

        // 1. Exact GET (Content-Length) and chunked GET with PerChunk mode
        let io = TcpStream::connect(srv.local_addr()).await.unwrap();
        let get_res = run_diagnostic_get(
            io,
            "g1",
            "/bytes?n=200000&mode=close&seed=99",
            200_000,
            99,
            ReadMode::PerChunk,
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
            run_start,
        )
        .await;
        assert!(get_res.pattern_ok, "err={:?}", get_res.error);
        assert_eq!(get_res.actual_recv_bytes, 200_000);
        assert_eq!(get_res.accounted_recv_bytes, 200_000);

        let io_chunked = TcpStream::connect(srv.local_addr()).await.unwrap();
        let chunked_res = run_diagnostic_get(
            io_chunked,
            "g2",
            "/bytes?n=70000&mode=chunked&seed=99",
            70_000,
            99,
            ReadMode::FullBlock(65_536),
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
            run_start,
        )
        .await;
        assert!(chunked_res.pattern_ok, "err={:?}", chunked_res.error);
        assert_eq!(chunked_res.termination, BodyTermination::Chunked);
        assert_eq!(chunked_res.accounted_recv_bytes, 70_000);

        // 2. POST exceeding max_post_bytes returns 413
        let mut s413 = TcpStream::connect(srv.local_addr()).await.unwrap();
        s413.write_all(
            b"POST /verify HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p413\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp413 = String::new();
        s413.read_to_string(&mut resp413).await.unwrap();
        assert!(resp413.starts_with("HTTP/1.1 413"));
        assert_eq!(srv.trace_by_req_id("p413").unwrap().status_code, 413);

        // 3. Valid POST confirms exact bytes & pattern
        let body = DeterministicPattern::new(99).generate(0, 512);
        let mut s200 = TcpStream::connect(srv.local_addr()).await.unwrap();
        s200.write_all(
            b"POST /verify HTTP/1.1\r\nHost: localhost\r\nX-Req-Id: p200\r\nContent-Length: 512\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        s200.write_all(&body).await.unwrap();
        let mut resp200 = String::new();
        s200.read_to_string(&mut resp200).await.unwrap();
        assert!(resp200.starts_with("HTTP/1.1 200"));
        let tr = srv.trace_by_req_id("p200").unwrap();
        assert_eq!(tr.confirmed_post_bytes, 512);
        assert!(tr.post_pattern_ok);

        // 4. 429 toggle
        srv.set_force_429(true);
        let io429 = TcpStream::connect(srv.local_addr()).await.unwrap();
        let res429 = run_diagnostic_get(
            io429,
            "g429",
            "/bytes?n=64",
            64,
            99,
            ReadMode::PerChunk,
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
            run_start,
        )
        .await;
        assert_eq!(res429.status_code, Some(429));

        tokio::time::sleep(Duration::from_millis(60)).await;
        let probe_samples = probes.stop().await;
        assert!(
            !probe_samples.is_empty(),
            "continuous probe runner must collect samples during group"
        );
        assert!(
            probe_samples
                .iter()
                .all(|p| !p.timed_out && p.rtt_us.is_some())
        );

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn pipelined_tcp_proxy_preserves_rtt_and_high_throughput() {
        let srv = ControlledHttpServer::start(ControlledServerConfig::default())
            .await
            .unwrap();
        let proxy = PipelinedTcpProxy::start(
            srv.local_addr(),
            LinkEmulationConfig::with_rtt(Duration::from_millis(60)),
        )
        .await
        .unwrap();

        let t0 = Instant::now();
        let io = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let res = run_diagnostic_get(
            io,
            "pipe1",
            "/bytes?n=524288&mode=close",
            524_288,
            ControlledServerConfig::default().seed,
            ReadMode::PerChunk,
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(5),
            t0,
        )
        .await;
        let elapsed = t0.elapsed();
        assert!(res.pattern_ok, "err={:?}", res.error);
        // Must take at least one RTT (60ms) yet complete far faster than stop-and-wait
        // (16 chunks * 30ms = 480ms).
        assert!(
            elapsed >= Duration::from_millis(50) && elapsed < Duration::from_millis(350),
            "expected pipelined RTT ~60-150ms, got {elapsed:?}"
        );
        proxy.shutdown().await;
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn diagnostic_get_distinguishes_deadline_idle_limit_and_read_error() {
        let srv = ControlledHttpServer::start(ControlledServerConfig::default())
            .await
            .unwrap();
        let seed = ControlledServerConfig::default().seed;

        // 1. Idle-without-bytes: stall_ms (500 ms) > op_timeout (80 ms), while absolute deadline is +5 s.
        let t0 = Instant::now();
        let io = TcpStream::connect(srv.local_addr()).await.unwrap();
        let idle_res = run_diagnostic_get_with_options(
            io,
            "cls-idle",
            &format!("/bytes?n=131072&stall_after=16384&stall_ms=500&seed={seed}"),
            131_072,
            seed,
            ReadMode::PerChunk,
            Duration::from_millis(80),
            Instant::now() + Duration::from_secs(5),
            t0,
            DiagnosticGetOptions::default(),
        )
        .await;
        assert_eq!(
            idle_res.failure_kind,
            Some(TransferFailureKind::IdleWithoutBytes),
            "expected IdleWithoutBytes, got {idle_res:?}"
        );
        assert!(idle_res.actual_recv_bytes >= 16_384);

        // 2. Absolute deadline: group_deadline (+100 ms) expires before op_timeout (5 s).
        let io = TcpStream::connect(srv.local_addr()).await.unwrap();
        let deadline_res = run_diagnostic_get_with_options(
            io,
            "cls-deadline",
            &format!("/bytes?n=131072&stall_after=16384&stall_ms=500&seed={seed}"),
            131_072,
            seed,
            ReadMode::PerChunk,
            Duration::from_secs(5),
            Instant::now() + Duration::from_millis(100),
            t0,
            DiagnosticGetOptions::default(),
        )
        .await;
        assert_eq!(
            deadline_res.failure_kind,
            Some(TransferFailureKind::AbsoluteDeadline),
            "expected AbsoluteDeadline, got {deadline_res:?}"
        );

        // 3. Response-limit (client max_response_bytes AND server HTTP 429).
        let io = TcpStream::connect(srv.local_addr()).await.unwrap();
        let limit_res = run_diagnostic_get_with_options(
            io,
            "cls-limit",
            &format!("/bytes?n=65536&seed={seed}"),
            65_536,
            seed,
            ReadMode::PerChunk,
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
            t0,
            DiagnosticGetOptions {
                max_response_bytes: Some(16_384),
                keep_alive: false,
            },
        )
        .await;
        assert_eq!(
            limit_res.failure_kind,
            Some(TransferFailureKind::ResponseLimit),
            "expected ResponseLimit, got {limit_res:?}"
        );

        srv.set_force_429(true);
        let io = TcpStream::connect(srv.local_addr()).await.unwrap();
        let res_429 = run_diagnostic_get(
            io,
            "cls-429",
            &format!("/bytes?n=64&seed={seed}"),
            64,
            seed,
            ReadMode::PerChunk,
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
            t0,
        )
        .await;
        assert_eq!(res_429.status_code, Some(429));
        assert_eq!(
            res_429.failure_kind,
            Some(TransferFailureKind::ResponseLimit)
        );
        srv.set_force_429(false);

        // 4. Read-error (premature EOF after partial body).
        let io = TcpStream::connect(srv.local_addr()).await.unwrap();
        let read_err_res = run_diagnostic_get(
            io,
            "cls-read-err",
            &format!("/bytes?n=65536&drop_after=16384&seed={seed}"),
            65_536,
            seed,
            ReadMode::PerChunk,
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
            t0,
        )
        .await;
        assert_eq!(
            read_err_res.failure_kind,
            Some(TransferFailureKind::ReadError),
            "expected ReadError on mid-body drop, got {read_err_res:?}"
        );

        // 5. ProbeSummary never coerces failed/empty runs to 0.0 ms.
        let empty = ProbeSummary::from_samples(&[]);
        assert!(!empty.is_healthy());
        assert_eq!(empty.max_rtt_ms, None);
        let all_failed = ProbeSummary::from_samples(&[ProbeSample {
            seq: 1,
            sent_offset_us: 100,
            done_offset_us: 600,
            rtt_us: None,
            timed_out: true,
            reconnected: false,
        }]);
        assert!(!all_failed.is_healthy());
        assert_eq!(all_failed.max_rtt_ms, None);
        assert_eq!(all_failed.failed, 1);
        assert_eq!(all_failed.timed_out, 1);

        srv.shutdown().await;
    }
}
