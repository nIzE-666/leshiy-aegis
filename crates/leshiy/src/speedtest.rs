#![forbid(unsafe_code)]
//! `leshiy speedtest`: trustworthy end-to-end tunnel benchmark measuring handshake latency,
//! RTT/jitter, server-confirmed upload & download goodput (Mbps), and protocol framing overhead.
//!
//! Hardened per Phase 04 (`AEGIS-FIX-PLAN-RU.md` §9):
//! - Public HTTP/S measurements use TLS-verified HTTPS (`https://speed.cloudflare.com:443`) by
//!   default (no plaintext port 80 mismatch, no hardcoded tokens).
//! - Explicit `--target https://host[:port]`, `http://host[:port]` (local/managed lab endpoints),
//!   or bare `host:port` (raw TCP echo target).
//! - Strict HTTP/1.1 response parser verifying status code (2xx only), `Content-Length`,
//!   `Transfer-Encoding: chunked`, and exact body length; failures yield explicit structured
//!   outcomes and `None` Mbps (never bogus speed on redirects/413/429/5xx/truncated bodies).
//! - POST awaits and verifies the server's HTTP response, separating local transport send speed
//!   from server-confirmed goodput.
//! - Echo mode measures honest full round-trip duration (no zero-time single-chunk illusion) and
//!   aborts + awaits BOTH spawned tasks and closes/resets the stream on every exit or timeout.
//! - Separates `requested_transport` from actual negotiated `transport` (`"unknown"` if unproven)
//!   and sanitizes errors so URIs, keys, and tokens never leak into reports or logs.

use crate::cli::SpeedtestTransport;
use anyhow::{Context, Result, anyhow};
use leshiy_client::health::TransportKind;
use leshiy_client::profile::redact_uri;
use leshiy_client::stream::Bytes;
use leshiy_client::{ProxyStream, RealTransport, Transport as _, Tunnel};
use leshiy_reality::config::RealityUri;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

const DEFAULT_PUBLIC_HOST: &str = "speed.cloudflare.com";
const DEFAULT_PUBLIC_PORT: u16 = 443;
const CHUNK_SIZE: usize = 16 * 1024;
const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HTTP_CHUNK_BYTES: usize = 16 * 1024 * 1024;

pub struct SpeedtestOpts<'a> {
    pub uri: &'a str,
    pub bytes: usize,
    pub transport: SpeedtestTransport,
    pub target: Option<&'a str>,
    pub rtt_probes: usize,
    pub json: bool,
}

/// Overall execution status of a measurement run (§9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Complete,
    CompletedWithErrors,
    Stopped,
    Cancelled,
}

/// Explicit outcome of one measurement direction (download or upload) (§9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirectionOutcome {
    Ok,
    HttpStatus {
        code: u16,
        retry_after_secs: Option<u64>,
        #[serde(default)]
        payload_rejected: bool,
    },
    TruncatedBody {
        received: u64,
        expected: u64,
    },
    ExcessBody {
        received: u64,
        expected: u64,
    },
    CloseWithoutLength {
        received: u64,
        expected: u64,
    },
    MalformedHttp {
        reason: String,
    },
    TlsError {
        reason: String,
    },
    Timeout {
        phase: String,
    },
    Cancelled,
    IoError {
        reason: String,
    },
}

impl DirectionOutcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedtestReport {
    pub schema_version: u32,
    pub status: RunStatus,
    pub target_uri_redacted: String,
    pub requested_transport: String,
    /// Actual negotiated transport (`"quic"`, `"tcp"`, `"micropool"`, or `"unknown"` when unproven).
    pub transport: String,
    /// `"negotiated"` | `"requested"` | `"unknown"`.
    pub transport_source: String,
    pub payload_bytes: usize,
    pub handshake_ms: f64,
    pub rtt_min_ms: f64,
    pub rtt_avg_ms: f64,
    pub rtt_max_ms: f64,
    pub jitter_ms: f64,
    /// Server-confirmed upload goodput in Mbps (`None` when upload failed or was not confirmed).
    pub upload_mbps: Option<f64>,
    /// Local transport-submission estimate in Mbps (never substituted for server confirmation).
    pub upload_transport_mbps: Option<f64>,
    /// Verified download goodput in Mbps (`None` when download failed or was truncated).
    pub download_mbps: Option<f64>,
    pub upload_duration_ms: Option<f64>,
    pub download_duration_ms: Option<f64>,
    pub confirmed_upload_bytes: Option<u64>,
    pub confirmed_download_bytes: u64,
    pub upload_outcome: DirectionOutcome,
    pub download_outcome: DirectionOutcome,
    pub estimated_wire_bytes: u64,
    pub overhead_percent: f64,
}

// ============================================================================
// Structured Series Report v2 + SpeedLab 1.0 Reader Compatibility (§9.2)
// ============================================================================

/// How multi-connection group sizes are scheduled (§9.2).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupVolumeMode {
    /// Fixed total payload split across 1 / 2 / 4 connections.
    SameTotalVolume,
    /// Fixed payload per connection regardless of concurrency.
    SamePerConnectionVolume,
    /// Fixed active duration (e.g. 30s / 60s) after warmup.
    FixedDurationSecs(u64),
}

/// Source of the recorded transport label (§9.2).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportLabelSource {
    Negotiated,
    ManualInput,
    Unknown,
}

/// Per-connection outcome inside a multi-stream measurement group (§9.2).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionMeasurement {
    pub conn_index: usize,
    pub confirmed_bytes: u64,
    pub duration_ms: f64,
    pub mbps: Option<f64>,
    pub outcome: DirectionOutcome,
}

/// One measurement group in [`MeasurementReportV2`].
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementGroupV2 {
    pub name: String,
    pub direction: String,
    pub volume_mode: GroupVolumeMode,
    pub planned_connections: usize,
    pub started_connections: usize,
    pub succeeded_connections: usize,
    pub group_duration_ms: f64,
    pub aggregate_mbps: Option<f64>,
    pub confirmed_total_bytes: u64,
    pub probe_started_ms: Option<f64>,
    pub probe_finished_ms: Option<f64>,
    pub connections: Vec<ConnectionMeasurement>,
}

/// Schema v2 report format supporting honest status classification (`complete` vs
/// `completed_with_errors` vs `stopped` vs `cancelled`), 413/429 tracking, build/MTU/route
/// metadata, and full compatibility with SpeedLab 1.0 readers (§9.2).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementReportV2 {
    pub schema_version: u32,
    pub status: RunStatus,
    pub build_version: String,
    pub mode: String,
    pub node_label: String,
    pub network_label: String,
    pub transport_label: String,
    pub transport_source: TransportLabelSource,
    pub applied_mtu: u16,
    pub reconnect_count: u32,
    pub route_changed: bool,
    pub groups: Vec<MeasurementGroupV2>,
}

#[allow(dead_code)]
impl MeasurementReportV2 {
    /// Derive honest [`RunStatus`] from planned vs succeeded group outcomes.
    pub fn classify_status(
        groups: &[MeasurementGroupV2],
        cancelled: bool,
        stopped: bool,
    ) -> RunStatus {
        if cancelled {
            return RunStatus::Cancelled;
        }
        if stopped {
            return RunStatus::Stopped;
        }
        if groups.is_empty() {
            return RunStatus::CompletedWithErrors;
        }
        let all_clean = groups.iter().all(|g| {
            g.planned_connections > 0
                && g.succeeded_connections == g.planned_connections
                && g.connections.iter().all(|c| c.outcome.is_ok())
        });
        if all_clean {
            RunStatus::Complete
        } else {
            RunStatus::CompletedWithErrors
        }
    }
}

/// Backward-compatible reader for SpeedLab 1.0 JSON reports (§9.2).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementReportV1Compat {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub groups: Vec<serde_json::Value>,
}

/// Parse either a v2 [`MeasurementReportV2`] or a legacy SpeedLab 1.0 JSON document.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedMeasurementReport {
    V2(MeasurementReportV2),
    V1(MeasurementReportV1Compat),
}

#[allow(dead_code)]
pub fn parse_measurement_report(json_str: &str) -> Result<ParsedMeasurementReport> {
    let raw: serde_json::Value = serde_json::from_str(json_str).context("invalid report JSON")?;
    if raw.get("schema_version").and_then(|v| v.as_u64()) == Some(2) {
        let v2: MeasurementReportV2 = serde_json::from_value(raw)?;
        return Ok(ParsedMeasurementReport::V2(v2));
    }
    let v1: MeasurementReportV1Compat = serde_json::from_value(raw)?;
    Ok(ParsedMeasurementReport::V1(v1))
}

// ============================================================================
// Target Parsing, Sanitization & Transport Resolution
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BenchmarkTarget {
    Https { host: String, port: u16 },
    Http { host: String, port: u16 },
    Echo { addr: String },
}

pub(crate) fn parse_benchmark_target(raw: Option<&str>) -> Result<BenchmarkTarget> {
    let Some(t) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(BenchmarkTarget::Https {
            host: DEFAULT_PUBLIC_HOST.to_string(),
            port: DEFAULT_PUBLIC_PORT,
        });
    };
    if let Some(rest) = t.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("").trim();
        let (host, port) = split_host_port(authority, 443)?;
        return Ok(BenchmarkTarget::Https { host, port });
    }
    if let Some(rest) = t.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("").trim();
        let (host, port) = split_host_port(authority, 80)?;
        return Ok(BenchmarkTarget::Http { host, port });
    }
    anyhow::ensure!(
        t.contains(':'),
        "invalid --target (expected host:port, http://host:port, or https://host[:port])"
    );
    Ok(BenchmarkTarget::Echo {
        addr: t.to_string(),
    })
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    anyhow::ensure!(!authority.is_empty(), "empty target host");
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 bracket in target"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().context("invalid port in target")?
        } else if tail.is_empty() {
            default_port
        } else {
            anyhow::bail!("unexpected suffix after IPv6 host in target");
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':') {
        anyhow::ensure!(!host.is_empty(), "empty host in target");
        let port = p.parse::<u16>().context("invalid port in target")?;
        return Ok((host.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}

/// Resolve `(actual_transport_label, transport_source, overhead_transport)` without guessing
/// when `Auto` did not report a concrete transport kind (§9.1).
pub(crate) fn resolve_actual_transport(
    requested: SpeedtestTransport,
    negotiated_kind: Option<TransportKind>,
) -> (String, String, SpeedtestTransport) {
    match requested {
        SpeedtestTransport::Quic => (
            "quic".to_string(),
            "requested".to_string(),
            SpeedtestTransport::Quic,
        ),
        SpeedtestTransport::Tcp => (
            "tcp".to_string(),
            "requested".to_string(),
            SpeedtestTransport::Tcp,
        ),
        SpeedtestTransport::MicroPool => (
            "micropool".to_string(),
            "requested".to_string(),
            SpeedtestTransport::MicroPool,
        ),
        SpeedtestTransport::Auto => match negotiated_kind {
            Some(TransportKind::Udp) => (
                "quic".to_string(),
                "negotiated".to_string(),
                SpeedtestTransport::Quic,
            ),
            Some(TransportKind::Tcp) => (
                "tcp".to_string(),
                "negotiated".to_string(),
                SpeedtestTransport::Tcp,
            ),
            None => (
                "unknown".to_string(),
                "unknown".to_string(),
                SpeedtestTransport::Auto,
            ),
        },
    }
}

/// Sanitize diagnostic errors so URIs, query secrets, keys, or tokens never appear in output.
pub(crate) fn sanitize_error_text(raw: &str) -> String {
    let mut s = raw.to_string();
    for marker in ["leshiy://", "pbk=", "sid=", "qcert=", "dnsk=", "Bearer "] {
        if let Some(pos) = s.find(marker) {
            s.truncate(pos);
            s.push_str("<redacted>");
        }
    }
    if s.len() > 160 {
        s.truncate(160);
    }
    s.trim().to_string()
}

/// Compute `(min, avg, max, jitter)` in milliseconds from RTT samples.
/// Jitter is the RFC 3550-style mean absolute difference between consecutive samples.
pub(crate) fn summarize_rtt(samples_ms: &[f64]) -> (f64, f64, f64, f64) {
    if samples_ms.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let min = samples_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max = samples_ms.iter().copied().fold(0.0_f64, f64::max);
    let avg = samples_ms.iter().sum::<f64>() / samples_ms.len() as f64;
    let jitter = if samples_ms.len() > 1 {
        let sum: f64 = samples_ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        sum / (samples_ms.len() - 1) as f64
    } else {
        0.0
    };
    (min, avg, max, jitter)
}

/// Convert payload bytes and elapsed duration into goodput in megabits per second (SI Mbps).
pub(crate) fn compute_mbps(bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64().max(1e-6);
    (bytes as f64 * 8.0) / (secs * 1_000_000.0)
}

/// Estimate total wire bytes (including mux + TLS/QUIC + IP/transport framing) and
/// protocol overhead percentage for transferring `payload_bytes` in one direction.
pub(crate) fn estimate_protocol_overhead(
    payload_bytes: usize,
    transport: SpeedtestTransport,
) -> (u64, f64) {
    if payload_bytes == 0 {
        return (0, 0.0);
    }
    const MUX_FRAME_HEADER_BYTES: u64 = 9; // 4B length prefix + 4B stream_id + 1B frame type
    let payload = payload_bytes as u64;
    let (chunk_cap, per_chunk_overhead, session_overhead) = match transport {
        SpeedtestTransport::Tcp => (
            leshiy_core::frame::MAX_FRAME_PAYLOAD as u64,
            MUX_FRAME_HEADER_BYTES + 22 + 54,
            512u64,
        ),
        SpeedtestTransport::MicroPool => (
            2048u64,
            MUX_FRAME_HEADER_BYTES + 22 + 54,
            (payload / 14_336 + 1).saturating_mul(600),
        ),
        SpeedtestTransport::Quic | SpeedtestTransport::Auto => (1200u64, 64u64, 1200u64),
    };
    let chunks = payload.div_ceil(chunk_cap);
    let wire = payload
        .saturating_add(chunks.saturating_mul(per_chunk_overhead))
        .saturating_add(session_overhead);
    let overhead_pct = ((wire - payload) as f64 / payload as f64) * 100.0;
    (wire, overhead_pct)
}

// ============================================================================
// Strict HTTP/1.1 Response Parser & Validator (§9.1)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body_bytes: u64,
    pub outcome: DirectionOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpectedBodyLen {
    /// Exact payload size must match (e.g. GET `/__down?bytes=N`).
    Exact(u64),
    /// Any valid complete body is accepted (e.g. POST confirmation response), optionally requiring
    /// an exact `X-Confirmed-Bytes` header when present.
    AnyComplete,
}

/// Read and strictly validate an HTTP/1.1 response from any `AsyncRead` stream with bounded
/// header/chunk limits, per-op timeout, and cooperative cancellation.
pub(crate) async fn read_strict_http_response<R>(
    reader: &mut R,
    expected: ExpectedBodyLen,
    io_timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> ParsedHttpResponse
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::<u8>::new();
    let mut tmp = vec![0u8; 32 * 1024];

    // 1. Read response headers up to MAX_HTTP_HEADER_BYTES.
    let hend = loop {
        if *cancel.borrow() {
            return ParsedHttpResponse {
                status_code: 0,
                headers: HashMap::new(),
                body_bytes: 0,
                outcome: DirectionOutcome::Cancelled,
            };
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return ParsedHttpResponse {
                status_code: 0,
                headers: HashMap::new(),
                body_bytes: 0,
                outcome: DirectionOutcome::MalformedHttp {
                    reason: "HTTP response header exceeded 64 KiB".into(),
                },
            };
        }
        let step = tokio::select! {
            biased;
            _ = cancel.wait_for(|v| *v) => {
                return ParsedHttpResponse {
                    status_code: 0,
                    headers: HashMap::new(),
                    body_bytes: 0,
                    outcome: DirectionOutcome::Cancelled,
                };
            }
            r = tokio::time::timeout(io_timeout, reader.read(&mut tmp)) => r,
        };
        match step {
            Ok(Ok(0)) => {
                return ParsedHttpResponse {
                    status_code: 0,
                    headers: HashMap::new(),
                    body_bytes: 0,
                    outcome: DirectionOutcome::MalformedHttp {
                        reason: "unexpected EOF before HTTP header terminator".into(),
                    },
                };
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => {
                return ParsedHttpResponse {
                    status_code: 0,
                    headers: HashMap::new(),
                    body_bytes: 0,
                    outcome: DirectionOutcome::IoError {
                        reason: sanitize_error_text(&e.to_string()),
                    },
                };
            }
            Err(_) => {
                return ParsedHttpResponse {
                    status_code: 0,
                    headers: HashMap::new(),
                    body_bytes: 0,
                    outcome: DirectionOutcome::Timeout {
                        phase: "response_headers".into(),
                    },
                };
            }
        }
    };

    // 2. Parse status line & headers strictly.
    let header_bytes = &buf[..hend - 4];
    let Ok(header_str) = std::str::from_utf8(header_bytes) else {
        return ParsedHttpResponse {
            status_code: 0,
            headers: HashMap::new(),
            body_bytes: 0,
            outcome: DirectionOutcome::MalformedHttp {
                reason: "non-UTF8 HTTP response headers".into(),
            },
        };
    };
    let mut lines = header_str.split("\r\n");
    let Some(status_line) = lines.next() else {
        return ParsedHttpResponse {
            status_code: 0,
            headers: HashMap::new(),
            body_bytes: 0,
            outcome: DirectionOutcome::MalformedHttp {
                reason: "empty HTTP status line".into(),
            },
        };
    };
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    let code_str = status_parts.next().unwrap_or("");
    let Ok(status_code) = code_str.parse::<u16>() else {
        return ParsedHttpResponse {
            status_code: 0,
            headers: HashMap::new(),
            body_bytes: 0,
            outcome: DirectionOutcome::MalformedHttp {
                reason: "invalid HTTP status code".into(),
            },
        };
    };
    if !proto.starts_with("HTTP/1.") {
        return ParsedHttpResponse {
            status_code: 0,
            headers: HashMap::new(),
            body_bytes: 0,
            outcome: DirectionOutcome::MalformedHttp {
                reason: "unsupported HTTP version".into(),
            },
        };
    }

    let mut headers = HashMap::new();
    let mut header_count = 0usize;
    let mut content_length: Option<u64> = None;
    let mut saw_conflicting_cl = false;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return ParsedHttpResponse {
                status_code,
                headers,
                body_bytes: 0,
                outcome: DirectionOutcome::MalformedHttp {
                    reason: "too many HTTP response headers".into(),
                },
            };
        }
        let Some((k, v)) = line.split_once(':') else {
            return ParsedHttpResponse {
                status_code,
                headers,
                body_bytes: 0,
                outcome: DirectionOutcome::MalformedHttp {
                    reason: "malformed HTTP header line".into(),
                },
            };
        };
        let kl = k.trim().to_ascii_lowercase();
        let vt = v.trim().to_string();
        if kl == "content-length" {
            match vt.parse::<u64>() {
                Ok(cl) => {
                    if let Some(prev) = content_length
                        && prev != cl
                    {
                        saw_conflicting_cl = true;
                    }
                    content_length = Some(cl);
                }
                Err(_) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: 0,
                        outcome: DirectionOutcome::MalformedHttp {
                            reason: "invalid Content-Length header".into(),
                        },
                    };
                }
            }
        } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        }
        headers.insert(kl, vt);
    }

    if saw_conflicting_cl {
        return ParsedHttpResponse {
            status_code,
            headers,
            body_bytes: 0,
            outcome: DirectionOutcome::MalformedHttp {
                reason: "conflicting Content-Length headers".into(),
            },
        };
    }

    // 3. Reject non-2xx responses with explicit structured status (301, 403, 413, 429, 5xx, ...).
    if !(200..=299).contains(&status_code) {
        let retry_after_secs = headers
            .get("retry-after")
            .and_then(|v| v.parse::<u64>().ok());
        return ParsedHttpResponse {
            status_code,
            headers,
            body_bytes: 0,
            outcome: DirectionOutcome::HttpStatus {
                code: status_code,
                retry_after_secs,
                payload_rejected: status_code == 413,
            },
        };
    }

    let initial_body = buf.split_off(hend);

    // 4. Decode body according to Transfer-Encoding: chunked, Content-Length, or close-delimited.
    if is_chunked {
        let mut wire = initial_body;
        let mut decoded_bytes = 0u64;
        loop {
            let mut finished_chunks = false;
            while let Some(crlf) = wire.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&wire[..crlf]);
                // Strip optional chunk extensions (`;ext=val`).
                let size_hex = line.split(';').next().unwrap_or("").trim();
                let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::MalformedHttp {
                            reason: "invalid chunked hex length".into(),
                        },
                    };
                };
                if chunk_len > MAX_HTTP_CHUNK_BYTES {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::MalformedHttp {
                            reason: "chunk size exceeds limit".into(),
                        },
                    };
                }
                if chunk_len == 0 {
                    // Require terminating CRLF after zero-size chunk (or trailers ending in CRLFCRLF).
                    let rest = &wire[crlf + 2..];
                    if rest.starts_with(b"\r\n") || rest.windows(4).any(|w| w == b"\r\n\r\n") {
                        finished_chunks = true;
                        break;
                    }
                    break;
                }
                let needed = crlf + 2 + chunk_len + 2;
                if wire.len() < needed {
                    break;
                }
                if &wire[crlf + 2 + chunk_len..needed] != b"\r\n" {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::MalformedHttp {
                            reason: "missing CRLF after chunk payload".into(),
                        },
                    };
                }
                decoded_bytes = decoded_bytes.saturating_add(chunk_len as u64);
                wire.drain(..needed);
                if let ExpectedBodyLen::Exact(exp) = expected
                    && decoded_bytes > exp
                {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::ExcessBody {
                            received: decoded_bytes,
                            expected: exp,
                        },
                    };
                }
            }
            if finished_chunks {
                return finalize_body_length(status_code, headers, decoded_bytes, expected, false);
            }
            if wire.len() > MAX_HTTP_CHUNK_BYTES + 1024 {
                return ParsedHttpResponse {
                    status_code,
                    headers,
                    body_bytes: decoded_bytes,
                    outcome: DirectionOutcome::MalformedHttp {
                        reason: "chunked buffer overflow".into(),
                    },
                };
            }
            let step = tokio::select! {
                biased;
                _ = cancel.wait_for(|v| *v) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::Cancelled,
                    };
                }
                r = tokio::time::timeout(io_timeout, reader.read(&mut tmp)) => r,
            };
            match step {
                Ok(Ok(0)) => {
                    let exp = match expected {
                        ExpectedBodyLen::Exact(e) => e,
                        ExpectedBodyLen::AnyComplete => decoded_bytes + 1,
                    };
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::TruncatedBody {
                            received: decoded_bytes,
                            expected: exp,
                        },
                    };
                }
                Ok(Ok(n)) => wire.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::IoError {
                            reason: sanitize_error_text(&e.to_string()),
                        },
                    };
                }
                Err(_) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: decoded_bytes,
                        outcome: DirectionOutcome::Timeout {
                            phase: "chunked_body".into(),
                        },
                    };
                }
            }
        }
    } else if let Some(cl) = content_length {
        if let ExpectedBodyLen::Exact(exp) = expected {
            if cl < exp {
                return ParsedHttpResponse {
                    status_code,
                    headers,
                    body_bytes: initial_body.len() as u64,
                    outcome: DirectionOutcome::TruncatedBody {
                        received: cl,
                        expected: exp,
                    },
                };
            }
            if cl > exp {
                return ParsedHttpResponse {
                    status_code,
                    headers,
                    body_bytes: initial_body.len() as u64,
                    outcome: DirectionOutcome::ExcessBody {
                        received: cl,
                        expected: exp,
                    },
                };
            }
        }
        let mut received = initial_body.len() as u64;
        if received > cl {
            return ParsedHttpResponse {
                status_code,
                headers,
                body_bytes: received,
                outcome: DirectionOutcome::ExcessBody {
                    received,
                    expected: cl,
                },
            };
        }
        while received < cl {
            let step = tokio::select! {
                biased;
                _ = cancel.wait_for(|v| *v) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: received,
                        outcome: DirectionOutcome::Cancelled,
                    };
                }
                r = tokio::time::timeout(io_timeout, reader.read(&mut tmp)) => r,
            };
            match step {
                Ok(Ok(0)) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: received,
                        outcome: DirectionOutcome::TruncatedBody {
                            received,
                            expected: cl,
                        },
                    };
                }
                Ok(Ok(n)) => {
                    received = received.saturating_add(n as u64);
                    if received > cl {
                        return ParsedHttpResponse {
                            status_code,
                            headers,
                            body_bytes: received,
                            outcome: DirectionOutcome::ExcessBody {
                                received,
                                expected: cl,
                            },
                        };
                    }
                }
                Ok(Err(e)) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: received,
                        outcome: DirectionOutcome::IoError {
                            reason: sanitize_error_text(&e.to_string()),
                        },
                    };
                }
                Err(_) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: received,
                        outcome: DirectionOutcome::Timeout {
                            phase: "recv_body".into(),
                        },
                    };
                }
            }
        }
        finalize_body_length(status_code, headers, received, expected, false)
    } else {
        // Close-delimited response (no Content-Length and no Transfer-Encoding: chunked).
        let mut received = initial_body.len() as u64;
        loop {
            if let ExpectedBodyLen::Exact(exp) = expected
                && received > exp
            {
                return ParsedHttpResponse {
                    status_code,
                    headers,
                    body_bytes: received,
                    outcome: DirectionOutcome::ExcessBody {
                        received,
                        expected: exp,
                    },
                };
            }
            let step = tokio::select! {
                biased;
                _ = cancel.wait_for(|v| *v) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: received,
                        outcome: DirectionOutcome::Cancelled,
                    };
                }
                r = tokio::time::timeout(io_timeout, reader.read(&mut tmp)) => r,
            };
            match step {
                Ok(Ok(0)) => {
                    return finalize_body_length(status_code, headers, received, expected, true);
                }
                Ok(Ok(n)) => received = received.saturating_add(n as u64),
                Ok(Err(e)) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: received,
                        outcome: DirectionOutcome::IoError {
                            reason: sanitize_error_text(&e.to_string()),
                        },
                    };
                }
                Err(_) => {
                    return ParsedHttpResponse {
                        status_code,
                        headers,
                        body_bytes: received,
                        outcome: DirectionOutcome::Timeout {
                            phase: "close_delimited_body".into(),
                        },
                    };
                }
            }
        }
    }
}

fn finalize_body_length(
    status_code: u16,
    headers: HashMap<String, String>,
    received: u64,
    expected: ExpectedBodyLen,
    close_delimited: bool,
) -> ParsedHttpResponse {
    match expected {
        ExpectedBodyLen::Exact(exp) => {
            if close_delimited {
                // Close without Content-Length/chunked cannot prove truncation didn't occur on
                // wire; explicitly report CloseWithoutLength per §9.1!
                return ParsedHttpResponse {
                    status_code,
                    headers,
                    body_bytes: received,
                    outcome: DirectionOutcome::CloseWithoutLength {
                        received,
                        expected: exp,
                    },
                };
            }
            if received < exp {
                return ParsedHttpResponse {
                    status_code,
                    headers,
                    body_bytes: received,
                    outcome: DirectionOutcome::TruncatedBody {
                        received,
                        expected: exp,
                    },
                };
            }
            if received > exp {
                return ParsedHttpResponse {
                    status_code,
                    headers,
                    body_bytes: received,
                    outcome: DirectionOutcome::ExcessBody {
                        received,
                        expected: exp,
                    },
                };
            }
            ParsedHttpResponse {
                status_code,
                headers,
                body_bytes: received,
                outcome: DirectionOutcome::Ok,
            }
        }
        ExpectedBodyLen::AnyComplete => ParsedHttpResponse {
            status_code,
            headers,
            body_bytes: received,
            outcome: DirectionOutcome::Ok,
        },
    }
}

// ============================================================================
// AsyncRead/AsyncWrite Bridge Over ProxyStream (Enables Real TLS Verification)
// ============================================================================

struct TunneledIo {
    duplex: tokio::io::DuplexStream,
    pump_task: tokio::task::JoinHandle<()>,
    stream: Arc<Box<dyn ProxyStream>>,
}

impl TunneledIo {
    fn new(stream: Box<dyn ProxyStream>) -> Self {
        let stream = Arc::new(stream);
        let (local, remote) = tokio::io::duplex(64 * 1024);
        let s_up = Arc::clone(&stream);
        let s_down = Arc::clone(&stream);
        let (mut rr, mut rw) = tokio::io::split(remote);
        let pump_task = tokio::spawn(async move {
            let up = async {
                let mut buf = vec![0u8; CHUNK_SIZE];
                loop {
                    match rr.read(&mut buf).await {
                        Ok(0) => {
                            let _ = s_up.shutdown_write().await;
                            break;
                        }
                        Ok(n) => {
                            if s_up.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            };
            let down = async {
                loop {
                    match s_down.recv().await {
                        Ok(b) if !b.is_empty() => {
                            if rw.write_all(&b).await.is_err() {
                                break;
                            }
                        }
                        _ => {
                            let _ = rw.shutdown().await;
                            break;
                        }
                    }
                }
            };
            let _ = tokio::join!(up, down);
        });
        Self {
            duplex: local,
            pump_task,
            stream,
        }
    }

    async fn close_clean(mut self) {
        let _ = self.duplex.shutdown().await;
        self.pump_task.abort();
        let _ = self.pump_task.await;
        let _ = self.stream.close().await;
    }

    async fn abort_and_reset(self) {
        self.pump_task.abort();
        let _ = self.pump_task.await;
        let _ = self.stream.reset().await;
    }
}

fn default_tls_client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

enum SpeedtestStream {
    Plain(TunneledIo),
    Tls {
        tls: Box<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>,
        pump_task: tokio::task::JoinHandle<()>,
        stream: Arc<Box<dyn ProxyStream>>,
    },
}

impl SpeedtestStream {
    async fn open(
        tunnel: &dyn Tunnel,
        host: &str,
        port: u16,
        use_tls: bool,
        tls_cfg: Option<Arc<rustls::ClientConfig>>,
        io_timeout: Duration,
    ) -> std::result::Result<Self, DirectionOutcome> {
        let target_addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let raw_stream = tokio::time::timeout(io_timeout, tunnel.open(&target_addr))
            .await
            .map_err(|_| DirectionOutcome::Timeout {
                phase: "tunnel_open".into(),
            })?
            .map_err(|e| DirectionOutcome::IoError {
                reason: sanitize_error_text(&e.to_string()),
            })?;
        let tun_io = TunneledIo::new(raw_stream);
        if !use_tls {
            return Ok(Self::Plain(tun_io));
        }
        let server_name =
            ServerName::try_from(host.to_string()).map_err(|_| DirectionOutcome::TlsError {
                reason: "invalid TLS server name".into(),
            })?;
        let cfg = tls_cfg.unwrap_or_else(default_tls_client_config);
        let connector = TlsConnector::from(cfg);
        let TunneledIo {
            duplex,
            pump_task,
            stream,
        } = tun_io;
        match tokio::time::timeout(io_timeout, connector.connect(server_name, duplex)).await {
            Ok(Ok(tls)) => Ok(Self::Tls {
                tls: Box::new(tls),
                pump_task,
                stream,
            }),
            Ok(Err(e)) => {
                pump_task.abort();
                let _ = pump_task.await;
                let _ = stream.reset().await;
                Err(DirectionOutcome::TlsError {
                    reason: sanitize_error_text(&e.to_string()),
                })
            }
            Err(_) => {
                pump_task.abort();
                let _ = pump_task.await;
                let _ = stream.reset().await;
                Err(DirectionOutcome::Timeout {
                    phase: "tls_handshake".into(),
                })
            }
        }
    }

    async fn write_all_bounded(
        &mut self,
        data: &[u8],
        io_timeout: Duration,
        cancel: &mut watch::Receiver<bool>,
    ) -> std::result::Result<(), DirectionOutcome> {
        if *cancel.borrow() {
            return Err(DirectionOutcome::Cancelled);
        }
        let step = tokio::select! {
            biased;
            _ = cancel.wait_for(|v| *v) => return Err(DirectionOutcome::Cancelled),
            r = tokio::time::timeout(io_timeout, async {
                match self {
                    Self::Plain(t) => t.duplex.write_all(data).await,
                    Self::Tls { tls, .. } => tls.write_all(data).await,
                }
            }) => r,
        };
        match step {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(DirectionOutcome::IoError {
                reason: sanitize_error_text(&e.to_string()),
            }),
            Err(_) => Err(DirectionOutcome::Timeout {
                phase: "send".into(),
            }),
        }
    }

    async fn flush_bounded(
        &mut self,
        io_timeout: Duration,
        cancel: &mut watch::Receiver<bool>,
    ) -> std::result::Result<(), DirectionOutcome> {
        let step = tokio::select! {
            biased;
            _ = cancel.wait_for(|v| *v) => return Err(DirectionOutcome::Cancelled),
            r = tokio::time::timeout(io_timeout, async {
                match self {
                    Self::Plain(t) => t.duplex.flush().await,
                    Self::Tls { tls, .. } => tls.flush().await,
                }
            }) => r,
        };
        match step {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(DirectionOutcome::IoError {
                reason: sanitize_error_text(&e.to_string()),
            }),
            Err(_) => Err(DirectionOutcome::Timeout {
                phase: "flush".into(),
            }),
        }
    }

    async fn read_http(
        &mut self,
        expected: ExpectedBodyLen,
        io_timeout: Duration,
        cancel: &mut watch::Receiver<bool>,
    ) -> ParsedHttpResponse {
        match self {
            Self::Plain(t) => {
                read_strict_http_response(&mut t.duplex, expected, io_timeout, cancel).await
            }
            Self::Tls { tls, .. } => {
                read_strict_http_response(tls.as_mut(), expected, io_timeout, cancel).await
            }
        }
    }

    async fn finish(self, clean: bool) {
        match self {
            Self::Plain(t) => {
                if clean {
                    t.close_clean().await;
                } else {
                    t.abort_and_reset().await;
                }
            }
            Self::Tls {
                mut tls,
                pump_task,
                stream,
            } => {
                if clean {
                    let _ = tls.shutdown().await;
                }
                pump_task.abort();
                let _ = pump_task.await;
                if clean {
                    let _ = stream.close().await;
                } else {
                    let _ = stream.reset().await;
                }
            }
        }
    }
}

// ============================================================================
// Echo Benchmark (Honest Timing + Guaranteed Task Abort/Await Cleanup)
// ============================================================================

/// Benchmark an established [`Tunnel`] against a raw TCP echo server (`echo_target`).
///
/// Measures honest round-trip duration from start of send through final confirmed echo byte
/// (preventing the single-chunk zero-duration bug) and guarantees BOTH background tasks are
/// aborted & awaited and the stream is closed/reset on any timeout, error, or cancellation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn benchmark_over_echo_with_options(
    tunnel: &dyn Tunnel,
    echo_target: &str,
    bytes: usize,
    rtt_probes: usize,
    handshake_ms: f64,
    requested_transport: SpeedtestTransport,
    uri_redacted: &str,
    io_timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<SpeedtestReport> {
    anyhow::ensure!(bytes > 0, "--bytes must be greater than 0");
    let probes = rtt_probes.max(1);
    let (actual_transport, transport_source, overhead_transport) =
        resolve_actual_transport(requested_transport, tunnel.transport_kind());

    // 1. RTT & jitter via 32-byte echo pings over one tunneled stream.
    let mut rtt_samples = Vec::with_capacity(probes);
    {
        let stream = tokio::time::timeout(io_timeout, tunnel.open(echo_target))
            .await
            .context("open RTT stream timed out")?
            .map_err(|e| anyhow!("open RTT stream: {}", sanitize_error_text(&e.to_string())))?;
        let probe_res: Result<()> = async {
            for i in 0..probes {
                if *cancel.borrow() {
                    anyhow::bail!("cancelled");
                }
                let mut pkt = [0u8; 32];
                pkt[..8].copy_from_slice(&(i as u64).to_be_bytes());
                let t0 = Instant::now();
                tokio::time::timeout(io_timeout, stream.send(pkt.to_vec().into()))
                    .await
                    .context("RTT ping send timed out")?
                    .map_err(|e| {
                        anyhow!("RTT ping send: {}", sanitize_error_text(&e.to_string()))
                    })?;
                let mut echoed = Vec::with_capacity(32);
                while echoed.len() < pkt.len() {
                    let chunk = tokio::time::timeout(io_timeout, stream.recv())
                        .await
                        .context("RTT ping recv timed out")?
                        .map_err(|e| {
                            anyhow!("RTT ping recv: {}", sanitize_error_text(&e.to_string()))
                        })?;
                    if chunk.is_empty() {
                        anyhow::bail!("unexpected EOF during RTT probe");
                    }
                    echoed.extend_from_slice(&chunk);
                }
                anyhow::ensure!(echoed[..32] == pkt, "RTT echo payload mismatch");
                rtt_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            Ok(())
        }
        .await;
        if probe_res.is_err() {
            let _ = stream.reset().await;
            probe_res?;
        }
        let _ = stream.close().await;
    }

    // 2. Full-duplex echo benchmark: start ONE honest clock `t0` BEFORE sending byte 0, and
    //    measure server-confirmed round-trip completion through the final echoed byte so a
    //    single chunk never yields a bogus ~0 µs duration.
    let stream = Arc::new(
        tokio::time::timeout(io_timeout, tunnel.open(echo_target))
            .await
            .context("open throughput stream timed out")?
            .map_err(|e| {
                anyhow!(
                    "open throughput stream: {}",
                    sanitize_error_text(&e.to_string())
                )
            })?,
    );
    let send_stream = Arc::clone(&stream);
    let recv_stream = Arc::clone(&stream);
    let t0 = Instant::now();

    let mut sender = tokio::spawn(async move {
        let payload = vec![0x5au8; CHUNK_SIZE];
        let mut remaining = bytes;
        while remaining > 0 {
            let n = remaining.min(CHUNK_SIZE);
            send_stream
                .send(payload[..n].to_vec().into())
                .await
                .map_err(|e| sanitize_error_text(&e.to_string()))?;
            remaining -= n;
        }
        Ok::<Duration, String>(t0.elapsed())
    });

    let mut receiver = tokio::spawn(async move {
        let mut received = 0usize;
        while received < bytes {
            let chunk = recv_stream
                .recv()
                .await
                .map_err(|e| sanitize_error_text(&e.to_string()))?;
            if chunk.is_empty() {
                return Err(format!(
                    "unexpected EOF during echo download ({received}/{bytes} bytes)"
                ));
            }
            received += chunk.len();
        }
        Ok::<(usize, Duration), String>((received, t0.elapsed()))
    });

    let mut up_result: Option<std::result::Result<Duration, String>> = None;
    let mut down_result: Option<std::result::Result<(usize, Duration), String>> = None;
    let mut abort_outcome: Option<DirectionOutcome> = None;

    let deadline = tokio::time::sleep(io_timeout);
    tokio::pin!(deadline);

    while up_result.is_none() || down_result.is_none() {
        tokio::select! {
            biased;
            _ = cancel.wait_for(|v| *v) => {
                abort_outcome = Some(DirectionOutcome::Cancelled);
                break;
            }
            () = &mut deadline => {
                abort_outcome = Some(DirectionOutcome::Timeout {
                    phase: "echo_transfer".into(),
                });
                break;
            }
            res = &mut sender, if up_result.is_none() => {
                let inner = res.unwrap_or_else(|_| Err("upload task panicked".into()));
                let failed = inner.is_err();
                up_result = Some(inner);
                if failed {
                    break;
                }
            }
            res = &mut receiver, if down_result.is_none() => {
                let inner = res.unwrap_or_else(|_| Err("download task panicked".into()));
                let failed = inner.is_err();
                down_result = Some(inner);
                if failed {
                    break;
                }
            }
        }
    }

    // ALWAYS abort & await any unfinished background task and close/reset the stream so ZERO
    // background transfer can continue after a timeout, error, or cancellation (§9.1).
    let had_abort = abort_outcome.is_some()
        || up_result.as_ref().is_some_and(|r| r.is_err())
        || down_result.as_ref().is_some_and(|r| r.is_err());

    if had_abort {
        if up_result.is_none() {
            sender.abort();
            let _ = sender.await;
        }
        if down_result.is_none() {
            receiver.abort();
            let _ = receiver.await;
        }
        let _ = stream.reset().await;
    } else {
        let _ = stream.close().await;
    }

    let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
    let (estimated_wire_bytes, overhead_percent) =
        estimate_protocol_overhead(bytes, overhead_transport);

    let (upload_outcome, upload_transport_mbps, upload_mbps, upload_duration_ms, confirmed_up) =
        match (&abort_outcome, &up_result, &down_result) {
            (Some(ab), _, _) => (ab.clone(), None, None, None, None),
            (None, Some(Ok(send_elapsed)), Some(Ok((recv_n, total_elapsed))))
                if *recv_n >= bytes =>
            {
                // Transport estimate = local send time; confirmed upload = full echo round-trip
                // so queueing into a local buffer is never conflated with confirmed delivery.
                (
                    DirectionOutcome::Ok,
                    Some(compute_mbps(bytes as u64, *send_elapsed)),
                    Some(compute_mbps(bytes as u64, *total_elapsed)),
                    Some(total_elapsed.as_secs_f64() * 1000.0),
                    Some(bytes as u64),
                )
            }
            (None, Some(Err(e)), _) => (
                DirectionOutcome::IoError { reason: e.clone() },
                None,
                None,
                None,
                None,
            ),
            (None, _, Some(Err(e))) => (
                DirectionOutcome::IoError { reason: e.clone() },
                None,
                None,
                None,
                None,
            ),
            _ => (
                DirectionOutcome::TruncatedBody {
                    received: 0,
                    expected: bytes as u64,
                },
                None,
                None,
                None,
                None,
            ),
        };

    let (download_outcome, download_mbps, download_duration_ms, confirmed_down) =
        match (&abort_outcome, &down_result) {
            (Some(ab), _) => (ab.clone(), None, None, 0u64),
            (None, Some(Ok((recv_n, total_elapsed)))) if *recv_n == bytes => (
                DirectionOutcome::Ok,
                Some(compute_mbps(*recv_n as u64, *total_elapsed)),
                Some(total_elapsed.as_secs_f64() * 1000.0),
                *recv_n as u64,
            ),
            (None, Some(Ok((recv_n, _)))) => (
                DirectionOutcome::ExcessBody {
                    received: *recv_n as u64,
                    expected: bytes as u64,
                },
                None,
                None,
                *recv_n as u64,
            ),
            (None, Some(Err(e))) => (
                DirectionOutcome::IoError { reason: e.clone() },
                None,
                None,
                0u64,
            ),
            (None, None) => (DirectionOutcome::Cancelled, None, None, 0u64),
        };

    let status = if matches!(abort_outcome, Some(DirectionOutcome::Cancelled)) {
        RunStatus::Cancelled
    } else if upload_outcome.is_ok() && download_outcome.is_ok() {
        RunStatus::Complete
    } else {
        RunStatus::CompletedWithErrors
    };

    Ok(SpeedtestReport {
        schema_version: 2,
        status,
        target_uri_redacted: uri_redacted.to_string(),
        requested_transport: requested_transport.as_flag().to_string(),
        transport: actual_transport,
        transport_source,
        payload_bytes: bytes,
        handshake_ms,
        rtt_min_ms,
        rtt_avg_ms,
        rtt_max_ms,
        jitter_ms,
        upload_mbps,
        upload_transport_mbps,
        download_mbps,
        upload_duration_ms,
        download_duration_ms,
        confirmed_upload_bytes: confirmed_up,
        confirmed_download_bytes: confirmed_down,
        upload_outcome,
        download_outcome,
        estimated_wire_bytes,
        overhead_percent,
    })
}

// ============================================================================
// Strict HTTP/HTTPS Benchmark (Verified TLS, Status, Length & POST Confirm)
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(crate) async fn benchmark_over_http_endpoint(
    tunnel: &dyn Tunnel,
    host: &str,
    port: u16,
    use_tls: bool,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    bytes: usize,
    rtt_probes: usize,
    handshake_ms: f64,
    requested_transport: SpeedtestTransport,
    uri_redacted: &str,
    io_timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<SpeedtestReport> {
    anyhow::ensure!(bytes > 0, "--bytes must be greater than 0");
    let probes = rtt_probes.max(1);
    let (actual_transport, transport_source, overhead_transport) =
        resolve_actual_transport(requested_transport, tunnel.transport_kind());

    // 1. RTT probes via 1-byte GET `/__down?bytes=1` (verifies HTTP 200 and 1 byte body).
    let mut rtt_samples = Vec::with_capacity(probes);
    let mut rtt_fatal_outcome: Option<DirectionOutcome> = None;
    for _ in 0..probes {
        if *cancel.borrow() {
            rtt_fatal_outcome = Some(DirectionOutcome::Cancelled);
            break;
        }
        let t0 = Instant::now();
        let mut conn =
            match SpeedtestStream::open(tunnel, host, port, use_tls, tls_cfg.clone(), io_timeout)
                .await
            {
                Ok(c) => c,
                Err(outcome) => {
                    rtt_fatal_outcome = Some(outcome);
                    break;
                }
            };
        let req =
            format!("GET /__down?bytes=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        if let Err(outcome) = conn
            .write_all_bounded(req.as_bytes(), io_timeout, cancel)
            .await
        {
            conn.finish(false).await;
            rtt_fatal_outcome = Some(outcome);
            break;
        }
        let _ = conn.flush_bounded(io_timeout, cancel).await;
        let resp = conn
            .read_http(ExpectedBodyLen::Exact(1), io_timeout, cancel)
            .await;
        let ok = resp.outcome.is_ok();
        conn.finish(ok).await;
        if !ok {
            rtt_fatal_outcome = Some(resp.outcome);
            break;
        }
        rtt_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    if let Some(fatal) = rtt_fatal_outcome {
        let (estimated_wire_bytes, overhead_percent) =
            estimate_protocol_overhead(bytes, overhead_transport);
        let status = if matches!(fatal, DirectionOutcome::Cancelled) {
            RunStatus::Cancelled
        } else {
            RunStatus::CompletedWithErrors
        };
        return Ok(SpeedtestReport {
            schema_version: 2,
            status,
            target_uri_redacted: uri_redacted.to_string(),
            requested_transport: requested_transport.as_flag().to_string(),
            transport: actual_transport,
            transport_source,
            payload_bytes: bytes,
            handshake_ms,
            rtt_min_ms: 0.0,
            rtt_avg_ms: 0.0,
            rtt_max_ms: 0.0,
            jitter_ms: 0.0,
            upload_mbps: None,
            upload_transport_mbps: None,
            download_mbps: None,
            upload_duration_ms: None,
            download_duration_ms: None,
            confirmed_upload_bytes: None,
            confirmed_download_bytes: 0,
            upload_outcome: fatal.clone(),
            download_outcome: fatal,
            estimated_wire_bytes,
            overhead_percent,
        });
    }

    // 2. Download via GET `/__down?bytes=<bytes>` with strict status + exact body verification.
    let (download_outcome, download_mbps, download_duration_ms, confirmed_download_bytes) = {
        match SpeedtestStream::open(tunnel, host, port, use_tls, tls_cfg.clone(), io_timeout).await
        {
            Err(outcome) => (outcome, None, None, 0u64),
            Ok(mut conn) => {
                let req = format!(
                    "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                );
                let t0 = Instant::now();
                let write_res = conn
                    .write_all_bounded(req.as_bytes(), io_timeout, cancel)
                    .await;
                if let Err(outcome) = write_res {
                    conn.finish(false).await;
                    (outcome, None, None, 0u64)
                } else {
                    let _ = conn.flush_bounded(io_timeout, cancel).await;
                    let resp = conn
                        .read_http(ExpectedBodyLen::Exact(bytes as u64), io_timeout, cancel)
                        .await;
                    let elapsed = t0.elapsed();
                    let ok = resp.outcome.is_ok();
                    conn.finish(ok).await;
                    if ok {
                        (
                            DirectionOutcome::Ok,
                            Some(compute_mbps(resp.body_bytes, elapsed)),
                            Some(elapsed.as_secs_f64() * 1000.0),
                            resp.body_bytes,
                        )
                    } else {
                        (resp.outcome, None, None, resp.body_bytes)
                    }
                }
            }
        }
    };

    // Respect 429 rate-limit: do NOT issue POST if GET already received HTTP 429 (§9.2).
    let rate_limited = matches!(
        download_outcome,
        DirectionOutcome::HttpStatus { code: 429, .. }
    );

    // 3. Upload via POST `/__up` — await and verify server response!
    let (
        upload_outcome,
        upload_mbps,
        upload_transport_mbps,
        upload_duration_ms,
        confirmed_upload_bytes,
    ) = if rate_limited {
        (download_outcome.clone(), None, None, None, None)
    } else {
        match SpeedtestStream::open(tunnel, host, port, use_tls, tls_cfg, io_timeout).await {
            Err(outcome) => (outcome, None, None, None, None),
            Ok(mut conn) => {
                let header = format!(
                    "POST /__up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {bytes}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
                );
                let payload = vec![0x42u8; CHUNK_SIZE];
                let t0 = Instant::now();
                let mut send_err: Option<DirectionOutcome> = conn
                    .write_all_bounded(header.as_bytes(), io_timeout, cancel)
                    .await
                    .err();
                let mut remaining = bytes;
                while send_err.is_none() && remaining > 0 {
                    let n = remaining.min(CHUNK_SIZE);
                    if let Err(outcome) = conn
                        .write_all_bounded(&payload[..n], io_timeout, cancel)
                        .await
                    {
                        send_err = Some(outcome);
                        break;
                    }
                    remaining -= n;
                }
                if send_err.is_none() {
                    send_err = conn.flush_bounded(io_timeout, cancel).await.err();
                }
                let transport_elapsed = t0.elapsed();
                if let Some(outcome) = send_err {
                    conn.finish(false).await;
                    (outcome, None, None, None, None)
                } else {
                    let transport_mbps = Some(compute_mbps(bytes as u64, transport_elapsed));
                    let resp = conn
                        .read_http(ExpectedBodyLen::AnyComplete, io_timeout, cancel)
                        .await;
                    let confirmed_elapsed = t0.elapsed();
                    let ok = resp.outcome.is_ok();
                    conn.finish(ok).await;
                    if !ok {
                        (resp.outcome, None, transport_mbps, None, None)
                    } else if let Some(confirmed_hdr) = resp
                        .headers
                        .get("x-confirmed-bytes")
                        .and_then(|v| v.parse::<u64>().ok())
                        && confirmed_hdr != bytes as u64
                    {
                        (
                            DirectionOutcome::TruncatedBody {
                                received: confirmed_hdr,
                                expected: bytes as u64,
                            },
                            None,
                            transport_mbps,
                            None,
                            Some(confirmed_hdr),
                        )
                    } else {
                        (
                            DirectionOutcome::Ok,
                            Some(compute_mbps(bytes as u64, confirmed_elapsed)),
                            transport_mbps,
                            Some(confirmed_elapsed.as_secs_f64() * 1000.0),
                            Some(bytes as u64),
                        )
                    }
                }
            }
        }
    };

    let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
    let (estimated_wire_bytes, overhead_percent) =
        estimate_protocol_overhead(bytes, overhead_transport);

    let status = if matches!(download_outcome, DirectionOutcome::Cancelled)
        || matches!(upload_outcome, DirectionOutcome::Cancelled)
    {
        RunStatus::Cancelled
    } else if download_outcome.is_ok() && upload_outcome.is_ok() {
        RunStatus::Complete
    } else {
        RunStatus::CompletedWithErrors
    };

    Ok(SpeedtestReport {
        schema_version: 2,
        status,
        target_uri_redacted: uri_redacted.to_string(),
        requested_transport: requested_transport.as_flag().to_string(),
        transport: actual_transport,
        transport_source,
        payload_bytes: bytes,
        handshake_ms,
        rtt_min_ms,
        rtt_avg_ms,
        rtt_max_ms,
        jitter_ms,
        upload_mbps,
        upload_transport_mbps,
        download_mbps,
        upload_duration_ms,
        download_duration_ms,
        confirmed_upload_bytes,
        confirmed_download_bytes,
        upload_outcome,
        download_outcome,
        estimated_wire_bytes,
        overhead_percent,
    })
}

/// Dial the URI and execute the benchmark, returning structured [`SpeedtestReport`].
pub async fn run_benchmark(opts: &SpeedtestOpts<'_>) -> Result<SpeedtestReport> {
    anyhow::ensure!(opts.bytes > 0, "--bytes must be greater than 0");
    let parsed = RealityUri::parse(opts.uri.trim()).map_err(|_| anyhow!("bad uri"))?;
    if opts.transport == SpeedtestTransport::Quic {
        let q = parsed
            .quic
            .as_ref()
            .ok_or_else(|| anyhow!("--transport quic but the URI has no quic= endpoint"))?;
        if q.cert_sha256.is_none() {
            anyhow::bail!("QUIC endpoint has no qcert= pin; refusing unpinned QUIC speedtest");
        }
    }
    let target = parse_benchmark_target(opts.target)?;
    let uri_redacted = redact_uri(opts.uri);
    let t0 = Instant::now();
    let tunnel = RealTransport
        .dial(opts.uri.trim(), opts.transport.to_pref())
        .await
        .map_err(|e| {
            anyhow!(
                "dial ({}): {}",
                opts.transport.as_flag(),
                sanitize_error_text(&e.to_string())
            )
        })?;
    let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);

    match target {
        BenchmarkTarget::Echo { addr } => {
            benchmark_over_echo_with_options(
                tunnel.as_ref(),
                &addr,
                opts.bytes,
                opts.rtt_probes,
                handshake_ms,
                opts.transport,
                &uri_redacted,
                STREAM_IO_TIMEOUT,
                &mut cancel_rx,
            )
            .await
        }
        BenchmarkTarget::Https { host, port } => {
            benchmark_over_http_endpoint(
                tunnel.as_ref(),
                &host,
                port,
                true,
                None,
                opts.bytes,
                opts.rtt_probes,
                handshake_ms,
                opts.transport,
                &uri_redacted,
                STREAM_IO_TIMEOUT,
                &mut cancel_rx,
            )
            .await
        }
        BenchmarkTarget::Http { host, port } => {
            benchmark_over_http_endpoint(
                tunnel.as_ref(),
                &host,
                port,
                false,
                None,
                opts.bytes,
                opts.rtt_probes,
                handshake_ms,
                opts.transport,
                &uri_redacted,
                STREAM_IO_TIMEOUT,
                &mut cancel_rx,
            )
            .await
        }
    }
}

/// Render [`SpeedtestReport`] as a clean human-readable table.
pub fn render_table(report: &SpeedtestReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Leshiy-AEGIS Speedtest");
    let _ = writeln!(out, "  status:     {:?}", report.status);
    let _ = writeln!(out, "  profile:    {}", report.target_uri_redacted);
    let _ = writeln!(
        out,
        "  transport:  {} (requested: {}, source: {})",
        report.transport, report.requested_transport, report.transport_source
    );
    let _ = writeln!(
        out,
        "  payload:    {} bytes / direction",
        report.payload_bytes
    );
    let _ = writeln!(out, "  handshake:  {:.2} ms", report.handshake_ms);
    let _ = writeln!(
        out,
        "  rtt:        min {:.2} ms / avg {:.2} ms / max {:.2} ms (jitter {:.2} ms)",
        report.rtt_min_ms, report.rtt_avg_ms, report.rtt_max_ms, report.jitter_ms
    );
    match (report.upload_mbps, report.upload_duration_ms) {
        (Some(mbps), Some(ms)) => {
            let _ = writeln!(out, "  upload:     {mbps:.2} Mbps ({ms:.2} ms, confirmed)");
        }
        _ => {
            let _ = writeln!(out, "  upload:     N/A ({:?})", report.upload_outcome);
        }
    }
    match (report.download_mbps, report.download_duration_ms) {
        (Some(mbps), Some(ms)) => {
            let _ = writeln!(out, "  download:   {mbps:.2} Mbps ({ms:.2} ms, verified)");
        }
        _ => {
            let _ = writeln!(out, "  download:   N/A ({:?})", report.download_outcome);
        }
    }
    let _ = writeln!(
        out,
        "  overhead:   {:.2}% (est. {} wire bytes)",
        report.overhead_percent, report.estimated_wire_bytes
    );
    out
}

/// Execute `leshiy speedtest`.
pub async fn run(opts: SpeedtestOpts<'_>) -> Result<()> {
    let report = run_benchmark(&opts).await?;
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_table(&report));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_client::error::ClientError;
    use leshiy_reality::config::{AegisProfile, ServerAuthConfig, format_aegis_uri};
    use leshiy_reality::egress::{DirectEgress, Egress};
    use leshiy_reality::handshake::ServerCert;
    use leshiy_reality::server::run_reality_server_with_sessions;
    use leshiy_reality::session_registry::SessionRegistry;
    use leshiy_reality::user::{InMemoryUserStore, UserStore};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer},
    };
    use x25519_dalek::{PublicKey, StaticSecret};
    use zeroize::Zeroizing;

    type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    /// Direct loopback `Tunnel` connecting directly to local test HTTP/HTTPS/echo servers.
    struct DirectLoopbackTunnel {
        kind: Option<TransportKind>,
    }

    struct DirectTcpProxyStream {
        reader: tokio::sync::Mutex<tokio::net::tcp::OwnedReadHalf>,
        writer: tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>,
    }

    impl ProxyStream for DirectTcpProxyStream {
        fn send<'life0, 'async_trait>(
            &'life0 self,
            data: Bytes,
        ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.writer
                    .lock()
                    .await
                    .write_all(&data)
                    .await
                    .map_err(|_| ClientError::ConnectFailed)
            })
        }
        fn recv<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Bytes>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let n = self
                    .reader
                    .lock()
                    .await
                    .read(&mut buf)
                    .await
                    .map_err(|_| ClientError::ConnectFailed)?;
                buf.truncate(n);
                Ok(Bytes::from(buf))
            })
        }
        fn shutdown_write<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.writer
                    .lock()
                    .await
                    .shutdown()
                    .await
                    .map_err(|_| ClientError::ConnectFailed)
            })
        }
        fn close<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let _ = self.writer.lock().await.shutdown().await;
                Ok(())
            })
        }
        fn supports_half_close(&self) -> bool {
            true
        }
    }

    impl Tunnel for DirectLoopbackTunnel {
        fn open<'life0, 'life1, 'async_trait>(
            &'life0 self,
            target: &'life1 str,
        ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let sock = tokio::net::TcpStream::connect(target)
                    .await
                    .map_err(|_| ClientError::ConnectFailed)?;
                let _ = sock.set_nodelay(true);
                let (r, w) = sock.into_split();
                Ok(Box::new(DirectTcpProxyStream {
                    reader: tokio::sync::Mutex::new(r),
                    writer: tokio::sync::Mutex::new(w),
                }) as Box<dyn ProxyStream>)
            })
        }
        fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                std::future::pending::<()>().await;
            })
        }
        fn transport_kind(&self) -> Option<TransportKind> {
            self.kind
        }
    }

    /// Reusable local-loopback speedtest harness: spawns a self-signed TLS 1.3 dest,
    /// a real REALITY server with loopback egress, and a TCP echo target.
    struct LocalLoopbackHarness {
        uri: String,
        echo_addr: String,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Drop for LocalLoopbackHarness {
        fn drop(&mut self) {
            for t in &self.tasks {
                t.abort();
            }
        }
    }

    impl LocalLoopbackHarness {
        async fn spawn() -> Self {
            let mut tasks = Vec::new();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let cert_der = CertificateDer::from(cert.cert.der().to_vec());
            let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
            let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
            let dest_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest_addr = dest_l.local_addr().unwrap().to_string();
            tasks.push(tokio::spawn(async move {
                while let Ok((sock, _)) = dest_l.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = acc.accept(sock).await;
                    });
                }
            }));

            let echo_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_addr = echo_l.local_addr().unwrap().to_string();
            tasks.push(tokio::spawn(async move {
                while let Ok((mut s, _)) = echo_l.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 32 * 1024];
                        loop {
                            let n = s.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }));

            let secret = [0x37u8; 32];
            let sk = StaticSecret::from(secret);
            let pk = PublicKey::from(&sk).to_bytes();
            let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

            let srv_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_l.local_addr().unwrap().to_string();
            let auth = Arc::new(ServerAuthConfig {
                static_secret: Zeroizing::new(secret),
                server_names: std::iter::once("localhost".to_string()).collect(),
                short_ids: std::iter::once(short_id).collect(),
                max_time_diff: Duration::from_secs(120),
                dest: dest_addr,
                dest_by_sni: Default::default(),
                mtproxy: None,
            });
            let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::from_short_ids([short_id]));
            let egress: Arc<dyn Egress> = Arc::new(DirectEgress::allowing_private());
            let srv_cert = Arc::new(ServerCert::generate());
            let sessions = Arc::new(SessionRegistry::new());
            tasks.push(tokio::spawn(async move {
                let _ = run_reality_server_with_sessions(
                    srv_l, auth, store, egress, srv_cert, sessions,
                )
                .await;
            }));

            let profile = AegisProfile::new(srv_addr, pk, short_id, "localhost");
            let uri = format_aegis_uri(&profile);
            Self {
                uri,
                echo_addr,
                tasks,
            }
        }
    }

    async fn parse_one_http_response(raw: &[u8], expected: ExpectedBodyLen) -> ParsedHttpResponse {
        let mut cursor = std::io::Cursor::new(raw);
        let (_tx, mut cancel) = watch::channel(false);
        read_strict_http_response(&mut cursor, expected, Duration::from_secs(2), &mut cancel).await
    }

    #[test]
    fn rtt_summary_and_overhead_and_transport_resolution() {
        let (min, avg, max, jitter) = summarize_rtt(&[10.0, 14.0, 12.0, 16.0]);
        assert!((min - 10.0).abs() < 1e-6);
        assert!((avg - 13.0).abs() < 1e-6);
        assert!((max - 16.0).abs() < 1e-6);
        assert!((jitter - (10.0 / 3.0)).abs() < 1e-6);

        let (wire_tcp, ov_tcp) = estimate_protocol_overhead(1_048_576, SpeedtestTransport::Tcp);
        assert!(wire_tcp > 1_048_576);
        assert!(ov_tcp > 0.0 && ov_tcp < 15.0);

        let (wire_mp, ov_mp) = estimate_protocol_overhead(1_048_576, SpeedtestTransport::MicroPool);
        assert!(wire_mp > wire_tcp);
        assert!(ov_mp > ov_tcp);

        // Auto without proven transport kind MUST report "unknown" (never guess "quic"!).
        assert_eq!(
            resolve_actual_transport(SpeedtestTransport::Auto, None),
            ("unknown".into(), "unknown".into(), SpeedtestTransport::Auto)
        );
        assert_eq!(
            resolve_actual_transport(SpeedtestTransport::Auto, Some(TransportKind::Tcp)),
            ("tcp".into(), "negotiated".into(), SpeedtestTransport::Tcp)
        );
        assert_eq!(
            parse_benchmark_target(None).unwrap(),
            BenchmarkTarget::Https {
                host: "speed.cloudflare.com".into(),
                port: 443,
            }
        );
        assert!(sanitize_error_text("fail leshiy://secret?pbk=abc").ends_with("<redacted>"));
    }

    /// Covers the entire §9.1 HTTP response matrix: 200 exact, truncated, excess, 301, 403, 413,
    /// 429, 5xx, chunked valid/truncated, close-without-length, stalled headers, cancellation.
    #[tokio::test]
    async fn strict_http_parser_covers_all_status_framing_and_error_cases() {
        // 200 exact Content-Length
        let ok = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            ExpectedBodyLen::Exact(5),
        )
        .await;
        assert_eq!(ok.outcome, DirectionOutcome::Ok);
        assert_eq!(ok.body_bytes, 5);

        // 200 truncated body
        let trunc = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            ExpectedBodyLen::Exact(10),
        )
        .await;
        assert_eq!(
            trunc.outcome,
            DirectionOutcome::TruncatedBody {
                received: 5,
                expected: 10
            }
        );

        // 200 excess body
        let excess = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
            ExpectedBodyLen::Exact(5),
        )
        .await;
        assert_eq!(
            excess.outcome,
            DirectionOutcome::ExcessBody {
                received: 10,
                expected: 5
            }
        );

        // 301, 403, 413, 429 (with Retry-After), 503
        for (code, raw, expect_rej, expect_retry) in [
            (
                301u16,
                b"HTTP/1.1 301 Moved\r\nLocation: https://example/\r\nContent-Length: 0\r\n\r\n"
                    .as_slice(),
                false,
                None,
            ),
            (
                403,
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".as_slice(),
                false,
                None,
            ),
            (
                413,
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n".as_slice(),
                true,
                None,
            ),
            (
                429,
                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 12\r\nContent-Length: 0\r\n\r\n"
                    .as_slice(),
                false,
                Some(12),
            ),
            (
                503,
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".as_slice(),
                false,
                None,
            ),
        ] {
            let r = parse_one_http_response(raw, ExpectedBodyLen::Exact(10)).await;
            assert_eq!(
                r.outcome,
                DirectionOutcome::HttpStatus {
                    code,
                    retry_after_secs: expect_retry,
                    payload_rejected: expect_rej,
                }
            );
        }

        // Valid chunked
        let ch_ok = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            ExpectedBodyLen::Exact(5),
        )
        .await;
        assert_eq!(ch_ok.outcome, DirectionOutcome::Ok);
        assert_eq!(ch_ok.body_bytes, 5);

        // Truncated chunked (missing 0\r\n\r\n)
        let ch_bad = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
            ExpectedBodyLen::Exact(3),
        )
        .await;
        assert!(matches!(
            ch_bad.outcome,
            DirectionOutcome::TruncatedBody { .. }
        ));

        // Close without Content-Length or chunked
        let no_len = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
            ExpectedBodyLen::Exact(5),
        )
        .await;
        assert_eq!(
            no_len.outcome,
            DirectionOutcome::CloseWithoutLength {
                received: 5,
                expected: 5
            }
        );

        // Stalled headers -> Timeout
        let (_w, mut r) = tokio::io::duplex(64);
        let (_tx, mut cancel) = watch::channel(false);
        let stalled = read_strict_http_response(
            &mut r,
            ExpectedBodyLen::Exact(10),
            Duration::from_millis(30),
            &mut cancel,
        )
        .await;
        assert_eq!(
            stalled.outcome,
            DirectionOutcome::Timeout {
                phase: "response_headers".into()
            }
        );

        // Cancellation -> Cancelled
        let (_w2, mut r2) = tokio::io::duplex(64);
        let (tx2, mut cancel2) = watch::channel(false);
        tx2.send(true).unwrap();
        let cancelled = read_strict_http_response(
            &mut r2,
            ExpectedBodyLen::Exact(10),
            Duration::from_secs(5),
            &mut cancel2,
        )
        .await;
        assert_eq!(cancelled.outcome, DirectionOutcome::Cancelled);
    }

    /// Verifies POST failure (e.g. HTTP 413) sets `upload_mbps = None` while valid GET still
    /// reports verified Mbps, AND verifies TLS rejects untrusted self-signed certs by default
    /// while succeeding with the trusted root CA (§9.1).
    #[tokio::test]
    async fn http_post_413_and_tls_verification_behave_honestly() {
        // 1. Local HTTP server returning 200 for GET and 413 for POST.
        let http_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_l.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = http_l.accept().await {
                tokio::spawn(async move {
                    let mut req = vec![0u8; 4096];
                    let n = s.read(&mut req).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&req[..n]);
                    if head.starts_with("GET /__down?bytes=1 ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx")
                            .await;
                    } else if head.starts_with("GET /__down?bytes=1024 ") {
                        let mut resp =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n"
                                .to_vec();
                        resp.extend_from_slice(&vec![0x11u8; 1024]);
                        let _ = s.write_all(&resp).await;
                    } else if head.starts_with("POST /__up ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let tunnel = DirectLoopbackTunnel {
            kind: Some(TransportKind::Tcp),
        };
        let (_tx, mut cancel) = watch::channel(false);
        let report = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            http_port,
            false,
            None,
            1024,
            1,
            1.0,
            SpeedtestTransport::Auto,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();

        assert_eq!(report.status, RunStatus::CompletedWithErrors);
        assert_eq!(report.requested_transport, "auto");
        assert_eq!(report.transport, "tcp");
        assert_eq!(report.download_outcome, DirectionOutcome::Ok);
        assert!(report.download_mbps.is_some());
        assert_eq!(report.confirmed_download_bytes, 1024);
        assert_eq!(
            report.upload_outcome,
            DirectionOutcome::HttpStatus {
                code: 413,
                retry_after_secs: None,
                payload_rejected: true,
            }
        );
        assert!(
            report.upload_mbps.is_none(),
            "failed POST (413) MUST have empty upload_mbps"
        );
        http_task.abort();

        // 2. Local HTTPS server with self-signed cert for "localhost":
        //    default webpki roots MUST reject with TlsError (empty mbps);
        //    explicit root store containing that cert MUST succeed.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let https_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_port = https_l.local_addr().unwrap().port();
        let https_task = tokio::spawn(async move {
            while let Ok((sock, _)) = https_l.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(sock).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 4096];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.starts_with("GET /__down?bytes=1 ") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx")
                            .await;
                    } else if head.starts_with("GET /__down?bytes=512 ") {
                        let mut resp =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 512\r\nConnection: close\r\n\r\n"
                                .to_vec();
                        resp.extend_from_slice(&vec![0x22u8; 512]);
                        let _ = tls.write_all(&resp).await;
                    } else if head.starts_with("POST /__up ") {
                        // Drain remaining POST bytes
                        let hend = buf[..n]
                            .windows(4)
                            .position(|w| w == b"\r\n\r\n")
                            .unwrap_or(0)
                            + 4;
                        let mut got = n.saturating_sub(hend);
                        while got < 512 {
                            let m = tls.read(&mut buf).await.unwrap_or(0);
                            if m == 0 {
                                break;
                            }
                            got += m;
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {got}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });

        // Untrusted self-signed cert rejected cleanly with TlsError!
        let bad_tls = benchmark_over_http_endpoint(
            &tunnel,
            "localhost",
            https_port,
            true,
            None,
            512,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://localhost:443#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();
        assert!(matches!(
            bad_tls.download_outcome,
            DirectionOutcome::TlsError { .. }
        ));
        assert!(bad_tls.download_mbps.is_none());
        assert!(bad_tls.upload_mbps.is_none());

        // Trusted custom root CA succeeds end-to-end with verified upload & download!
        let mut custom_roots = rustls::RootCertStore::empty();
        custom_roots.add(cert_der).unwrap();
        let custom_tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(custom_roots)
            .with_no_client_auth(),
        );
        let good_tls = benchmark_over_http_endpoint(
            &tunnel,
            "localhost",
            https_port,
            true,
            Some(custom_tls),
            512,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://localhost:443#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();
        assert_eq!(good_tls.status, RunStatus::Complete);
        assert!(good_tls.download_mbps.is_some());
        assert!(good_tls.upload_mbps.is_some());
        assert_eq!(good_tls.confirmed_upload_bytes, Some(512));
        assert_eq!(good_tls.confirmed_download_bytes, 512);
        https_task.abort();
    }

    /// Verifies echo single-chunk timing is honest (not ~0s) AND timeout aborts & awaits both
    /// background tasks so zero bytes are sent after timeout (§9.1).
    #[tokio::test]
    async fn echo_single_chunk_timing_is_honest_and_timeout_stops_all_background_transfers() {
        // 1. Single-chunk delayed echo (40ms): duration MUST reflect the real ~40ms delay.
        let delay_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let delay_addr = delay_l.local_addr().unwrap().to_string();
        let delay_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = delay_l.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(35)).await;
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let tunnel = DirectLoopbackTunnel { kind: None };
        let (_tx, mut cancel) = watch::channel(false);
        let single_chunk = benchmark_over_echo_with_options(
            &tunnel,
            &delay_addr,
            1024, // fits in 1 single chunk!
            1,
            1.0,
            SpeedtestTransport::Auto,
            "leshiy://test#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();
        assert_eq!(single_chunk.status, RunStatus::Complete);
        assert_eq!(single_chunk.transport, "unknown");
        assert!(
            single_chunk.download_duration_ms.unwrap() >= 30.0,
            "single-chunk echo must measure real elapsed time (>=30ms), got {:?}",
            single_chunk.download_duration_ms
        );
        delay_task.abort();

        // 2. Stalling stream timeout MUST abort + await sender/receiver and stop further sends!
        struct CountingStallStream {
            sends: Arc<AtomicUsize>,
            reset_called: Arc<AtomicBool>,
        }
        impl ProxyStream for CountingStallStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                _data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    self.sends.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok(())
                })
            }
            fn recv<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Bytes>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { Ok(()) })
            }
            fn reset<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    self.reset_called.store(true, Ordering::SeqCst);
                    Ok(())
                })
            }
        }
        struct EchoThenStallTunnel {
            opened: AtomicUsize,
            sends: Arc<AtomicUsize>,
            reset_called: Arc<AtomicBool>,
        }
        struct InstantRttStream;
        impl ProxyStream for InstantRttStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                _data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { Ok(()) })
            }
            fn recv<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Bytes>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { Ok(Bytes::from(vec![0u8; 32])) })
            }
            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { Ok(()) })
            }
        }
        impl Tunnel for EchoThenStallTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _t: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if self.opened.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(Box::new(InstantRttStream) as Box<dyn ProxyStream>)
                    } else {
                        Ok(Box::new(CountingStallStream {
                            sends: Arc::clone(&self.sends),
                            reset_called: Arc::clone(&self.reset_called),
                        }) as Box<dyn ProxyStream>)
                    }
                })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
        }

        let sends = Arc::new(AtomicUsize::new(0));
        let reset_called = Arc::new(AtomicBool::new(false));
        let stall_tunnel = EchoThenStallTunnel {
            opened: AtomicUsize::new(0),
            sends: Arc::clone(&sends),
            reset_called: Arc::clone(&reset_called),
        };
        let timed_out = benchmark_over_echo_with_options(
            &stall_tunnel,
            "127.0.0.1:9",
            4 * 1024 * 1024,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://test#<redacted>",
            Duration::from_millis(60),
            &mut cancel,
        )
        .await
        .unwrap();
        let sends_at_return = sends.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let sends_after_wait = sends.load(Ordering::SeqCst);

        assert_eq!(timed_out.status, RunStatus::CompletedWithErrors);
        assert!(matches!(
            timed_out.download_outcome,
            DirectionOutcome::Timeout { .. }
        ));
        assert!(timed_out.download_mbps.is_none());
        assert!(timed_out.upload_mbps.is_none());
        assert!(reset_called.load(Ordering::SeqCst));
        assert_eq!(
            sends_at_return, sends_after_wait,
            "ZERO background sends may occur after echo timeout!"
        );
    }

    #[test]
    fn measurement_report_v1_compat_and_v2_status_classification() {
        let v1_json = r#"{"version":"1.0","status":"complete","transport":"L2","groups":[{}]}"#;
        assert!(matches!(
            parse_measurement_report(v1_json).unwrap(),
            ParsedMeasurementReport::V1(_)
        ));

        let g_ok = MeasurementGroupV2 {
            name: "quick".into(),
            direction: "down".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 1,
            started_connections: 1,
            succeeded_connections: 1,
            group_duration_ms: 100.0,
            aggregate_mbps: Some(40.0),
            confirmed_total_bytes: 1024,
            probe_started_ms: Some(1.0),
            probe_finished_ms: Some(99.0),
            connections: vec![ConnectionMeasurement {
                conn_index: 0,
                confirmed_bytes: 1024,
                duration_ms: 100.0,
                mbps: Some(40.0),
                outcome: DirectionOutcome::Ok,
            }],
        };
        let g_fail = MeasurementGroupV2 {
            succeeded_connections: 0,
            aggregate_mbps: None,
            connections: vec![ConnectionMeasurement {
                conn_index: 0,
                confirmed_bytes: 0,
                duration_ms: 10.0,
                mbps: None,
                outcome: DirectionOutcome::HttpStatus {
                    code: 413,
                    retry_after_secs: None,
                    payload_rejected: true,
                },
            }],
            ..g_ok.clone()
        };
        assert_eq!(
            MeasurementReportV2::classify_status(std::slice::from_ref(&g_ok), false, false),
            RunStatus::Complete
        );
        assert_eq!(
            MeasurementReportV2::classify_status(&[g_ok.clone(), g_fail], false, false),
            RunStatus::CompletedWithErrors
        );
        assert_eq!(
            MeasurementReportV2::classify_status(std::slice::from_ref(&g_ok), true, false),
            RunStatus::Cancelled
        );
        assert_eq!(
            MeasurementReportV2::classify_status(&[g_ok], false, true),
            RunStatus::Stopped
        );
    }

    #[tokio::test]
    async fn local_loopback_speedtest_measures_tcp_and_micropool_end_to_end() {
        let harness = LocalLoopbackHarness::spawn().await;

        for transport in [SpeedtestTransport::Tcp, SpeedtestTransport::MicroPool] {
            let report = run_benchmark(&SpeedtestOpts {
                uri: &harness.uri,
                bytes: 65_536,
                transport,
                target: Some(&harness.echo_addr),
                rtt_probes: 3,
                json: false,
            })
            .await
            .unwrap_or_else(|e| panic!("loopback speedtest ({transport:?}) failed: {e}"));

            assert_eq!(report.status, RunStatus::Complete);
            assert_eq!(report.payload_bytes, 65_536);
            assert_eq!(report.transport, transport.as_flag());
            assert_eq!(report.requested_transport, transport.as_flag());
            assert!(report.handshake_ms > 0.0);
            assert!(report.rtt_min_ms >= 0.0);
            assert!(report.rtt_avg_ms >= report.rtt_min_ms);
            assert!(report.rtt_max_ms >= report.rtt_avg_ms);
            assert!(report.jitter_ms >= 0.0);
            assert!(report.upload_mbps.unwrap() > 0.0);
            assert!(report.download_mbps.unwrap() > 0.0);
            assert!(report.overhead_percent > 0.0);
            assert!(report.target_uri_redacted.contains("<redacted>"));
            assert!(!report.target_uri_redacted.contains("1122334455667788"));

            let table = render_table(&report);
            assert!(table.contains("Leshiy-AEGIS Speedtest"));
            assert!(table.contains("Mbps"));
            assert!(!table.contains("1122334455667788"));

            let json = serde_json::to_string_pretty(&report).unwrap();
            assert!(json.contains("\"upload_mbps\""));
            assert!(json.contains("\"download_mbps\""));
            assert!(!json.contains("1122334455667788"));
        }
    }
}
