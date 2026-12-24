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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

const DEFAULT_PUBLIC_HOST: &str = "speed.cloudflare.com";
const DEFAULT_PUBLIC_PORT: u16 = 443;
const CHUNK_SIZE: usize = 16 * 1024;
const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);
const BRIDGE_CLEAN_CLOSE_GRACE: Duration = Duration::from_millis(250);
const CLEANUP_BUDGET: Duration = Duration::from_millis(500);
const ECHO_NO_HALF_CLOSE_TAIL_PROBE: Duration = Duration::from_millis(50);
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_HTTP_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRANSFER_DEADLINE: Duration = Duration::from_secs(600);
const NOTE_2XX_WITHOUT_ATTESTED_BYTES: &str = "2xx without server-attested byte count";
const NOTE_EARLY_2XX_BEFORE_BODY_COMPLETE: &str = "early 2xx response before upload body completed";
const NOTE_ECHO_UNVERIFIED_EOF: &str =
    "echo completed without verified remote EOF (transport lacks half-close)";

/// Dual timeout budget: per-phase idle timeout prevents stalls while overall transfer deadline
/// prevents infinite slow-drip transfers without prematurely killing large healthy transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TransferTimeouts {
    pub idle_timeout: Duration,
    pub overall_deadline: Duration,
}

impl TransferTimeouts {
    pub(crate) fn for_transfer(bytes: usize, idle_timeout: Duration) -> Self {
        let overall_deadline = if idle_timeout < Duration::from_secs(1) {
            idle_timeout.saturating_mul(4).max(idle_timeout)
        } else {
            // Assume a conservative ~1 Mbps (~128 KiB/s) floor so e.g. 64 MiB transfers have
            // enough headroom while slow-drip stalls remain bounded by MAX_TRANSFER_DEADLINE.
            let size_budget_secs = (bytes as u64).div_ceil(128 * 1024);
            idle_timeout
                .saturating_add(Duration::from_secs(size_budget_secs))
                .min(MAX_TRANSFER_DEADLINE)
                .max(idle_timeout.saturating_mul(2))
        };
        Self {
            idle_timeout,
            overall_deadline,
        }
    }

    fn step_budget(&self, deadline: tokio::time::Instant) -> Option<(Duration, bool)> {
        let rem = deadline.checked_duration_since(tokio::time::Instant::now())?;
        if rem.is_zero() {
            return None;
        }
        let hit_deadline = rem <= self.idle_timeout;
        Some((self.idle_timeout.min(rem), hit_deadline))
    }
}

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
    /// Server declared a `Content-Length` that disagrees with the expected body size; keeps
    /// `declared` distinct from the number of payload bytes actually `received` on wire.
    ContentLengthMismatch {
        declared: u64,
        expected: u64,
        received: u64,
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

pub const REPORT_KIND_CLI_SPEEDTEST: &str = "cli_speedtest";
#[allow(dead_code)]
pub const REPORT_KIND_SERIES_MEASUREMENT: &str = "series_measurement";

fn default_cli_report_kind() -> String {
    REPORT_KIND_CLI_SPEEDTEST.to_string()
}

#[allow(dead_code)]
fn default_series_report_kind() -> String {
    REPORT_KIND_SERIES_MEASUREMENT.to_string()
}

/// Source / attestation level of recorded `upload_mbps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadMbpsSource {
    /// Server explicitly attested exact uploaded byte count via `X-Confirmed-Bytes`.
    ServerConfirmed,
    /// Server returned HTTP 2xx without an `X-Confirmed-Bytes` attestation header; throughput is
    /// measured until the final HTTP response arrived, while `confirmed_upload_bytes` stays `None`.
    HttpResponse,
    /// Raw TCP echo server echoed back every uploaded byte AND remote EOF was verified.
    EchoConfirmed,
    /// Raw TCP echo server echoed back every expected byte over a transport without half-close
    /// support where remote EOF could not be confirmed before teardown; excluded from confirmed
    /// medians while `confirmed_upload_bytes` stays `None`.
    EchoUnverifiedEof,
}

impl UploadMbpsSource {
    /// Explicit allowlist of confirmed upload throughput sources. Excludes unverified
    /// `HttpResponse`, `EchoUnverifiedEof`, and unknown (`None`) provenance from legacy JSON
    /// reports.
    pub fn is_confirmed_source(source: Option<Self>) -> bool {
        matches!(source, Some(Self::ServerConfirmed | Self::EchoConfirmed))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedtestReport {
    pub schema_version: u32,
    #[serde(default = "default_cli_report_kind")]
    pub report_kind: String,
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
    /// Upload goodput measured through final server HTTP response (or echo round-trip) in Mbps.
    /// `None` on failed/invalid upload; check `upload_mbps_source` & `confirmed_upload_bytes` to
    /// distinguish server-attested uploads from unverified 2xx `http_response` estimates.
    pub upload_mbps: Option<f64>,
    /// Local transport-submission estimate in Mbps (never substituted for server confirmation).
    pub upload_transport_mbps: Option<f64>,
    /// Verified download goodput in Mbps (`None` when download failed or was truncated).
    pub download_mbps: Option<f64>,
    pub upload_duration_ms: Option<f64>,
    pub download_duration_ms: Option<f64>,
    /// Locally written upload payload bytes accepted by the stream writer (distinct from
    /// server-attested `confirmed_upload_bytes`).
    #[serde(default)]
    pub upload_written_bytes: u64,
    /// Source of `upload_mbps`: `"server_confirmed"`, `"http_response"`, `"echo_confirmed"`, or
    /// `"echo_unverified_eof"`.
    #[serde(default)]
    pub upload_mbps_source: Option<UploadMbpsSource>,
    /// Explicit attestation note (e.g. `"2xx without server-attested byte count"`).
    #[serde(default)]
    pub upload_attestation_note: Option<String>,
    /// Stage where upload completed or terminated (e.g. `"send_body"`, `"complete"`).
    #[serde(default)]
    pub upload_stage: Option<String>,
    /// Server-attested uploaded byte count (`None` when server did not attest or attestation failed).
    pub confirmed_upload_bytes: Option<u64>,
    pub confirmed_download_bytes: u64,
    pub upload_outcome: DirectionOutcome,
    pub download_outcome: DirectionOutcome,
    pub estimated_wire_bytes: u64,
    pub overhead_percent: f64,
    /// Non-fatal secondary teardown/cleanup/join failures observed during RTT, GET, POST, or
    /// echo stream cleanup. Any non-empty entry prevents `RunStatus::Complete` without
    /// overwriting a primary HTTP/transport outcome.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cleanup_errors: Vec<String>,
}

impl SpeedtestReport {
    /// True ONLY when the run completed cleanly with zero cleanup errors, upload succeeded, AND
    /// the server explicitly attested (or EOF-verified echo confirmed) every byte.
    #[allow(dead_code)]
    pub fn is_upload_server_confirmed(&self) -> bool {
        self.status == RunStatus::Complete
            && self.cleanup_errors.is_empty()
            && self.upload_outcome.is_ok()
            && self.confirmed_upload_bytes == Some(self.payload_bytes as u64)
            && UploadMbpsSource::is_confirmed_source(self.upload_mbps_source)
    }
}

/// Compute the median server-confirmed upload goodput (Mbps), strictly excluding failed,
/// cancelled/incomplete (`status != RunStatus::Complete`), uncleaned (`!cleanup_errors.is_empty()`),
/// and unverified (`http_response`, `echo_unverified_eof`, unknown) transfers.
#[allow(dead_code)]
pub fn confirmed_upload_median_mbps(reports: &[SpeedtestReport]) -> Option<f64> {
    let mut vals: Vec<f64> = reports
        .iter()
        .filter(|r| {
            r.status == RunStatus::Complete
                && r.cleanup_errors.is_empty()
                && r.is_upload_server_confirmed()
        })
        .filter_map(|r| r.upload_mbps.filter(|v| v.is_finite() && *v >= 0.0))
        .collect();
    median_f64(&mut vals)
}

#[allow(dead_code)]
fn median_f64(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        Some(vals[mid])
    } else {
        Some((vals[mid - 1] + vals[mid]) / 2.0)
    }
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
    #[serde(default)]
    pub written_bytes: Option<u64>,
    #[serde(default)]
    pub mbps_source: Option<UploadMbpsSource>,
}

/// Compute the median server-confirmed goodput across per-connection series measurements,
/// strictly excluding failed and unverified (`http_response`) transfers.
#[allow(dead_code)]
pub fn confirmed_connection_median_mbps(
    conns: &[ConnectionMeasurement],
    expected_bytes: Option<u64>,
) -> Option<f64> {
    let mut vals: Vec<f64> = conns
        .iter()
        .filter(|c| {
            c.outcome.is_ok()
                && c.confirmed_bytes > 0
                && expected_bytes.is_none_or(|exp| c.confirmed_bytes == exp)
                && UploadMbpsSource::is_confirmed_source(c.mbps_source)
        })
        .filter_map(|c| c.mbps.filter(|v| v.is_finite() && *v >= 0.0))
        .collect();
    median_f64(&mut vals)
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
    #[serde(default = "default_series_report_kind")]
    pub report_kind: String,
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
    /// Derive honest [`RunStatus`] from planned vs started vs succeeded group outcomes.
    pub fn classify_status(
        groups: &[MeasurementGroupV2],
        cancelled: bool,
        stopped: bool,
    ) -> RunStatus {
        Self::classify_status_with_route(groups, cancelled, stopped, false)
    }

    /// Derive honest [`RunStatus`] while also taking mid-run `route_changed` into account.
    pub fn classify_status_with_route(
        groups: &[MeasurementGroupV2],
        cancelled: bool,
        stopped: bool,
        route_changed: bool,
    ) -> RunStatus {
        if cancelled {
            return RunStatus::Cancelled;
        }
        let rate_limited = groups.iter().any(|g| {
            g.connections
                .iter()
                .any(|c| matches!(c.outcome, DirectionOutcome::HttpStatus { code: 429, .. }))
        });
        if stopped || rate_limited {
            return RunStatus::Stopped;
        }
        if route_changed || groups.is_empty() {
            return RunStatus::CompletedWithErrors;
        }
        let all_clean = groups.iter().all(Self::group_is_clean);
        if all_clean {
            RunStatus::Complete
        } else {
            RunStatus::CompletedWithErrors
        }
    }

    /// Derive honest [`RunStatus`] for this report using its groups and `route_changed` flag.
    pub fn derive_status(&self, cancelled: bool, stopped: bool) -> RunStatus {
        Self::classify_status_with_route(&self.groups, cancelled, stopped, self.route_changed)
    }

    fn group_is_clean(g: &MeasurementGroupV2) -> bool {
        if g.planned_connections == 0
            || g.started_connections != g.planned_connections
            || g.succeeded_connections != g.planned_connections
            || g.connections.len() != g.planned_connections
        {
            return false;
        }
        let mut seen_indices = std::collections::HashSet::with_capacity(g.connections.len());
        let mut ok_bytes_sum = 0u64;
        for c in &g.connections {
            if !seen_indices.insert(c.conn_index) {
                return false;
            }
            if !c.outcome.is_ok() {
                return false;
            }
            if c.confirmed_bytes == 0 {
                return false;
            }
            if !c.mbps.is_some_and(|v| v.is_finite() && v >= 0.0) {
                return false;
            }
            let Some(sum) = ok_bytes_sum.checked_add(c.confirmed_bytes) else {
                return false;
            };
            ok_bytes_sum = sum;
        }
        g.confirmed_total_bytes == ok_bytes_sum && g.confirmed_total_bytes > 0
    }

    /// Validate structural, `route_changed`, unique `conn_index`, and non-ok connection byte
    /// invariants across the entire report.
    pub fn validate_invariants(&self) -> Result<()> {
        for g in &self.groups {
            let mut seen_indices = std::collections::HashSet::with_capacity(g.connections.len());
            let mut ok_count = 0usize;
            let mut ok_bytes_sum = 0u64;
            for c in &g.connections {
                anyhow::ensure!(
                    seen_indices.insert(c.conn_index),
                    "group '{}' contains duplicate conn_index {}",
                    g.name,
                    c.conn_index
                );
                if c.outcome.is_ok() {
                    ok_count += 1;
                    anyhow::ensure!(
                        c.confirmed_bytes > 0,
                        "group '{}' ok connection {} has zero confirmed_bytes",
                        g.name,
                        c.conn_index
                    );
                    anyhow::ensure!(
                        c.mbps.is_some_and(|v| v.is_finite() && v >= 0.0),
                        "group '{}' ok connection {} has missing/invalid mbps",
                        g.name,
                        c.conn_index
                    );
                    ok_bytes_sum = ok_bytes_sum
                        .checked_add(c.confirmed_bytes)
                        .ok_or_else(|| anyhow!("group '{}' confirmed_bytes overflow", g.name))?;
                } else {
                    anyhow::ensure!(
                        c.mbps.is_none(),
                        "group '{}' non-ok connection {} must have mbps=None",
                        g.name,
                        c.conn_index
                    );
                    anyhow::ensure!(
                        c.confirmed_bytes == 0,
                        "group '{}' non-ok connection {} must have confirmed_bytes=0",
                        g.name,
                        c.conn_index
                    );
                }
            }
            anyhow::ensure!(
                g.succeeded_connections == ok_count,
                "group '{}' succeeded_connections ({}) != ok connection count ({ok_count})",
                g.name,
                g.succeeded_connections
            );
            anyhow::ensure!(
                g.confirmed_total_bytes == ok_bytes_sum,
                "group '{}' confirmed_total_bytes ({}) != sum of ok connection bytes ({ok_bytes_sum})",
                g.name,
                g.confirmed_total_bytes
            );
        }
        if self.status == RunStatus::Complete {
            anyhow::ensure!(
                !self.route_changed,
                "report with route_changed=true cannot have status Complete"
            );
            anyhow::ensure!(
                !self.groups.is_empty() && self.groups.iter().all(Self::group_is_clean),
                "report with status Complete failed group cleanliness invariants"
            );
        }
        Ok(())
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

/// Parse a CLI v2 [`SpeedtestReport`], a series v2 [`MeasurementReportV2`], or a legacy
/// SpeedLab 1.0 JSON document. Unknown schema versions and report kinds are rejected explicitly.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedMeasurementReport {
    CliV2(Box<SpeedtestReport>),
    V2(Box<MeasurementReportV2>),
    V1(MeasurementReportV1Compat),
}

#[allow(dead_code)]
pub fn parse_measurement_report(json_str: &str) -> Result<ParsedMeasurementReport> {
    let raw: serde_json::Value = serde_json::from_str(json_str).context("invalid report JSON")?;
    let obj = raw
        .as_object()
        .ok_or_else(|| anyhow!("measurement report JSON must be an object"))?;

    if let Some(sv_val) = obj.get("schema_version") {
        let sv = sv_val
            .as_u64()
            .ok_or_else(|| anyhow!("unsupported non-integer schema_version: {sv_val}"))?;
        return match sv {
            2 => parse_v2_measurement_report(raw),
            1 => {
                let v1: MeasurementReportV1Compat = serde_json::from_value(raw)?;
                Ok(ParsedMeasurementReport::V1(v1))
            }
            other => anyhow::bail!("unsupported measurement report schema_version: {other}"),
        };
    }

    if let Some(kind) = obj.get("report_kind") {
        anyhow::bail!("missing schema_version for report_kind {kind}");
    }
    if let Some(ver) = obj.get("version") {
        let Some(ver_str) = ver.as_str() else {
            anyhow::bail!("unsupported legacy report version: {ver}");
        };
        if ver_str != "1.0" && !ver_str.starts_with("1.") {
            anyhow::bail!("unsupported legacy report version: {ver_str}");
        }
    }
    let has_v1_marker = ["version", "groups", "transport", "status"]
        .iter()
        .any(|k| obj.contains_key(*k));
    anyhow::ensure!(
        has_v1_marker,
        "unrecognized measurement report JSON (missing schema_version and v1 fields)"
    );
    let v1: MeasurementReportV1Compat = serde_json::from_value(raw)?;
    Ok(ParsedMeasurementReport::V1(v1))
}

#[allow(dead_code)]
fn parse_v2_measurement_report(raw: serde_json::Value) -> Result<ParsedMeasurementReport> {
    let obj = raw
        .as_object()
        .ok_or_else(|| anyhow!("measurement report JSON must be an object"))?;
    if let Some(kind_val) = obj.get("report_kind") {
        let kind = kind_val
            .as_str()
            .ok_or_else(|| anyhow!("invalid non-string report_kind: {kind_val}"))?;
        return match kind {
            REPORT_KIND_CLI_SPEEDTEST => {
                let cli: SpeedtestReport = serde_json::from_value(raw)?;
                Ok(ParsedMeasurementReport::CliV2(Box::new(cli)))
            }
            REPORT_KIND_SERIES_MEASUREMENT => {
                let series: MeasurementReportV2 = serde_json::from_value(raw)?;
                Ok(ParsedMeasurementReport::V2(Box::new(series)))
            }
            other => anyhow::bail!("unsupported v2 report_kind: {other}"),
        };
    }

    // Legacy v2 compatibility (documents written before `report_kind` was added).
    if obj.contains_key("groups") || obj.contains_key("build_version") {
        let series: MeasurementReportV2 = serde_json::from_value(raw)?;
        return Ok(ParsedMeasurementReport::V2(Box::new(series)));
    }
    if obj.contains_key("payload_bytes")
        && (obj.contains_key("upload_outcome") || obj.contains_key("download_outcome"))
    {
        let cli: SpeedtestReport = serde_json::from_value(raw)?;
        return Ok(ParsedMeasurementReport::CliV2(Box::new(cli)));
    }
    anyhow::bail!("unrecognized schema_version=2 report document")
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
    const MAX_ERR_BYTES: usize = 160;
    let mut s = raw.to_string();
    for marker in ["leshiy://", "pbk=", "sid=", "qcert=", "dnsk=", "Bearer "] {
        if let Some(pos) = s.find(marker) {
            s.truncate(pos);
            s.push_str("<redacted>");
        }
    }
    if s.len() > MAX_ERR_BYTES {
        let mut end = MAX_ERR_BYTES;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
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
    // Actual `leshiy_core::frame::Frame::encode` header is 4B stream_id + 1B frame type = 5B.
    const MUX_FRAME_HEADER_BYTES: u64 = 5;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UploadHeaderSnapshot {
    pub written_body: u64,
    pub written_to_duplex: u64,
    pub sent_to_stream: u64,
    pub body_flushed_to_bridge: bool,
    pub writer_flush_completed: bool,
    pub had_send_err: bool,
    pub has_bridge: bool,
}

impl UploadHeaderSnapshot {
    /// True ONLY when every POST body byte was written AND flushed past any local duplex / TLS
    /// buffers through `ProxyStream::send` BEFORE final HTTP response headers arrived, with no
    /// bridge send error.
    pub(crate) fn is_upload_flushed_before_headers(&self, expected_body_bytes: u64) -> bool {
        if self.had_send_err || self.written_body < expected_body_bytes {
            return false;
        }
        if self.writer_flush_completed {
            return true;
        }
        self.has_bridge
            && self.body_flushed_to_bridge
            && self.written_to_duplex > 0
            && self.sent_to_stream >= self.written_to_duplex
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub header_values: HashMap<String, Vec<String>>,
    pub declared_content_length: Option<u64>,
    pub body_bytes: u64,
    pub outcome: DirectionOutcome,
    pub upload_snapshot_at_headers: Option<UploadHeaderSnapshot>,
}

impl ParsedHttpResponse {
    fn with_outcome(
        status_code: u16,
        headers: HashMap<String, String>,
        header_values: HashMap<String, Vec<String>>,
        declared_content_length: Option<u64>,
        body_bytes: u64,
        outcome: DirectionOutcome,
    ) -> Self {
        Self {
            status_code,
            headers,
            header_values,
            declared_content_length,
            body_bytes,
            outcome,
            upload_snapshot_at_headers: None,
        }
    }

    pub(crate) fn header_all(&self, lowercase_name: &str) -> &[String] {
        self.header_values
            .get(lowercase_name)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Strict classification of server `X-Confirmed-Bytes` attestation header(s) on a 2xx POST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfirmedBytesHeader {
    Missing,
    Exact(u64),
    Undercount { confirmed: u64, expected: u64 },
    Overcount { confirmed: u64, expected: u64 },
    InvalidSyntax { raw: String },
    ConflictingDuplicate { values: Vec<u64> },
}

pub(crate) fn parse_confirmed_upload_bytes(
    values: &[String],
    expected: u64,
) -> ConfirmedBytesHeader {
    if values.is_empty() {
        return ConfirmedBytesHeader::Missing;
    }
    let mut parsed_vals = Vec::new();
    for raw_hdr in values {
        let parts: Vec<&str> = raw_hdr.split(',').map(str::trim).collect();
        if parts.is_empty() {
            return ConfirmedBytesHeader::InvalidSyntax {
                raw: sanitize_error_text(raw_hdr),
            };
        }
        for part in parts {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return ConfirmedBytesHeader::InvalidSyntax {
                    raw: sanitize_error_text(raw_hdr),
                };
            }
            match part.parse::<u64>() {
                Ok(n) => parsed_vals.push(n),
                Err(_) => {
                    return ConfirmedBytesHeader::InvalidSyntax {
                        raw: sanitize_error_text(raw_hdr),
                    };
                }
            }
        }
    }
    let first = parsed_vals[0];
    if parsed_vals.iter().any(|&v| v != first) {
        return ConfirmedBytesHeader::ConflictingDuplicate {
            values: parsed_vals,
        };
    }
    match first.cmp(&expected) {
        std::cmp::Ordering::Equal => ConfirmedBytesHeader::Exact(first),
        std::cmp::Ordering::Less => ConfirmedBytesHeader::Undercount {
            confirmed: first,
            expected,
        },
        std::cmp::Ordering::Greater => ConfirmedBytesHeader::Overcount {
            confirmed: first,
            expected,
        },
    }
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
/// header/chunk limits, per-phase idle timeout, overall transfer deadline, and cancellation.
pub(crate) async fn read_strict_http_response<R>(
    reader: &mut R,
    expected: ExpectedBodyLen,
    io_timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> ParsedHttpResponse
where
    R: AsyncRead + Unpin,
{
    let expected_bytes = match expected {
        ExpectedBodyLen::Exact(n) => usize::try_from(n).unwrap_or(usize::MAX),
        ExpectedBodyLen::AnyComplete => 0,
    };
    let timeouts = TransferTimeouts::for_transfer(expected_bytes, io_timeout);
    read_strict_http_response_with_timeouts(reader, expected, timeouts, cancel).await
}

/// Shared progress signal between a concurrent POST body writer (and its tunnel pump) and the
/// concurrent HTTP response header reader. Keeps waiting for response headers while upload bytes
/// are actively making forward progress within `idle_timeout`, while still enforcing
/// `overall_deadline` and applying the normal `idle_timeout` once uploading finishes or stalls.
pub(crate) struct UploadProgressSignal {
    started_at: Instant,
    last_write_us: AtomicU64,
    finished_at_us: AtomicU64,
    upload_finished: AtomicBool,
    written_body: AtomicU64,
    body_write_completed: AtomicBool,
    body_flushed_to_bridge: AtomicBool,
    writer_flush_completed: AtomicBool,
    bridge: Option<std::sync::Weak<BridgeState>>,
}

impl UploadProgressSignal {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self {
            started_at: Instant::now(),
            last_write_us: AtomicU64::new(0),
            finished_at_us: AtomicU64::new(0),
            upload_finished: AtomicBool::new(false),
            written_body: AtomicU64::new(0),
            body_write_completed: AtomicBool::new(false),
            body_flushed_to_bridge: AtomicBool::new(false),
            writer_flush_completed: AtomicBool::new(false),
            bridge: None,
        }
    }

    fn with_bridge(bridge: &Arc<BridgeState>) -> Self {
        Self {
            bridge: Some(Arc::downgrade(bridge)),
            ..Self::new()
        }
    }

    fn elapsed_us(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    pub(crate) fn record_write(&self) {
        let now = self.elapsed_us();
        self.last_write_us.fetch_max(now, Ordering::Release);
    }

    pub(crate) fn written_body(&self) -> u64 {
        self.written_body.load(Ordering::SeqCst)
    }

    pub(crate) fn mark_body_written(&self) {
        self.body_write_completed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn note_bridge_flush_reached(&self) {
        if self.body_write_completed.load(Ordering::SeqCst) {
            self.body_flushed_to_bridge.store(true, Ordering::SeqCst);
        }
    }

    pub(crate) fn mark_writer_flushed(&self) {
        self.writer_flush_completed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn mark_finished(&self) {
        let now = self.elapsed_us();
        self.last_write_us.fetch_max(now, Ordering::Release);
        self.finished_at_us.fetch_max(now, Ordering::Release);
        self.upload_finished.store(true, Ordering::Release);
    }

    pub(crate) fn snapshot_at_final_headers(&self) -> UploadHeaderSnapshot {
        let writer_flush_completed = self.writer_flush_completed.load(Ordering::SeqCst);
        let body_flushed_to_bridge = self.body_flushed_to_bridge.load(Ordering::SeqCst);
        let written_body = self.written_body.load(Ordering::SeqCst);
        let (sent_to_stream, written_to_duplex, had_send_err, has_bridge) =
            if let Some(bridge) = self.bridge.as_ref().and_then(std::sync::Weak::upgrade) {
                // Conservative load order: load `sent_to_stream` BEFORE `written_to_duplex`.
                let sent = bridge.sent_to_stream.load(Ordering::SeqCst);
                let written = bridge.written_to_duplex.load(Ordering::SeqCst);
                let err = bridge.get_write_err_msg().is_some();
                (sent, written, err, true)
            } else {
                (0, 0, false, false)
            };
        UploadHeaderSnapshot {
            written_body,
            written_to_duplex,
            sent_to_stream,
            body_flushed_to_bridge,
            writer_flush_completed,
            had_send_err,
            has_bridge,
        }
    }

    pub(crate) fn remaining_idle_budget(&self, idle_timeout: Duration) -> Duration {
        let now = self.elapsed_us();
        let last_write = self.last_write_us.load(Ordering::Acquire);
        let ref_us = if self.upload_finished.load(Ordering::Acquire) {
            self.finished_at_us.load(Ordering::Acquire).max(last_write)
        } else {
            last_write
        };
        let elapsed = Duration::from_micros(now.saturating_sub(ref_us));
        idle_timeout.saturating_sub(elapsed)
    }
}

pub(crate) async fn read_strict_http_response_with_timeouts<R>(
    reader: &mut R,
    expected: ExpectedBodyLen,
    timeouts: TransferTimeouts,
    cancel: &mut watch::Receiver<bool>,
) -> ParsedHttpResponse
where
    R: AsyncRead + Unpin,
{
    read_strict_http_response_with_progress(reader, expected, timeouts, cancel, None).await
}

pub(crate) async fn read_strict_http_response_with_progress<R>(
    reader: &mut R,
    expected: ExpectedBodyLen,
    timeouts: TransferTimeouts,
    cancel: &mut watch::Receiver<bool>,
    upload_progress: Option<Arc<UploadProgressSignal>>,
) -> ParsedHttpResponse
where
    R: AsyncRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeouts.overall_deadline;
    let mut buf = Vec::<u8>::new();
    let mut tmp = vec![0u8; 32 * 1024];
    let mut interim_count = 0usize;
    let mut response_start_snapshot: Option<UploadHeaderSnapshot> = None;

    // 1 & 2. Loop past any 1xx interim responses (100 Continue, 102, 103, ..., excluding 101)
    //        until we parse the final response status line and headers.
    let (
        hend,
        status_code,
        headers,
        header_values,
        content_length,
        saw_transfer_encoding,
        is_chunked,
    ) = loop {
        let hend = loop {
            if *cancel.borrow() {
                return ParsedHttpResponse::with_outcome(
                    0,
                    HashMap::new(),
                    HashMap::new(),
                    None,
                    0,
                    DirectionOutcome::Cancelled,
                );
            }
            // Check 64 KiB header size limit BEFORE scanning for \r\n\r\n.
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                return ParsedHttpResponse::with_outcome(
                    0,
                    HashMap::new(),
                    HashMap::new(),
                    None,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "HTTP response header exceeded 64 KiB".into(),
                    },
                );
            }
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return ParsedHttpResponse::with_outcome(
                    0,
                    HashMap::new(),
                    HashMap::new(),
                    None,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "HTTP response header exceeded 64 KiB".into(),
                    },
                );
            }
            let Some((base_step_timeout, mut hit_deadline)) = timeouts.step_budget(deadline) else {
                return ParsedHttpResponse::with_outcome(
                    0,
                    HashMap::new(),
                    HashMap::new(),
                    None,
                    0,
                    DirectionOutcome::Timeout {
                        phase: "response_headers_deadline".into(),
                    },
                );
            };
            let step_timeout = if buf.is_empty()
                && let Some(progress) = upload_progress.as_deref()
            {
                let rem_deadline = deadline.saturating_duration_since(tokio::time::Instant::now());
                let rem_idle = progress.remaining_idle_budget(timeouts.idle_timeout);
                if rem_idle.is_zero() {
                    return ParsedHttpResponse::with_outcome(
                        0,
                        HashMap::new(),
                        HashMap::new(),
                        None,
                        0,
                        DirectionOutcome::Timeout {
                            phase: "response_headers".into(),
                        },
                    );
                }
                hit_deadline = rem_deadline <= rem_idle;
                rem_idle.min(rem_deadline)
            } else {
                base_step_timeout
            };
            let read_cap = tmp.len().min(MAX_HTTP_HEADER_BYTES - buf.len());
            let step = tokio::select! {
                biased;
                _ = cancel.wait_for(|v| *v) => {
                    return ParsedHttpResponse::with_outcome(
                        0,
                        HashMap::new(),
                        HashMap::new(),
                        None,
                        0,
                        DirectionOutcome::Cancelled,
                    );
                }
                r = tokio::time::timeout(step_timeout, reader.read(&mut tmp[..read_cap])) => r,
            };
            match step {
                Ok(Ok(0)) => {
                    return ParsedHttpResponse::with_outcome(
                        0,
                        HashMap::new(),
                        HashMap::new(),
                        None,
                        0,
                        DirectionOutcome::MalformedHttp {
                            reason: "unexpected EOF before HTTP header terminator".into(),
                        },
                    );
                }
                Ok(Ok(n)) => {
                    if response_start_snapshot.is_none() {
                        response_start_snapshot = upload_progress
                            .as_deref()
                            .map(UploadProgressSignal::snapshot_at_final_headers);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                Ok(Err(e)) => {
                    return ParsedHttpResponse::with_outcome(
                        0,
                        HashMap::new(),
                        HashMap::new(),
                        None,
                        0,
                        DirectionOutcome::IoError {
                            reason: sanitize_error_text(&e.to_string()),
                        },
                    );
                }
                Err(_) => {
                    if hit_deadline || tokio::time::Instant::now() >= deadline {
                        return ParsedHttpResponse::with_outcome(
                            0,
                            HashMap::new(),
                            HashMap::new(),
                            None,
                            0,
                            DirectionOutcome::Timeout {
                                phase: "response_headers_deadline".into(),
                            },
                        );
                    }
                    if buf.is_empty()
                        && let Some(progress) = upload_progress.as_deref()
                        && !progress
                            .remaining_idle_budget(timeouts.idle_timeout)
                            .is_zero()
                    {
                        continue;
                    }
                    return ParsedHttpResponse::with_outcome(
                        0,
                        HashMap::new(),
                        HashMap::new(),
                        None,
                        0,
                        DirectionOutcome::Timeout {
                            phase: "response_headers".into(),
                        },
                    );
                }
            }
        };

        let header_bytes = &buf[..hend - 4];
        let Ok(header_str) = std::str::from_utf8(header_bytes) else {
            return ParsedHttpResponse::with_outcome(
                0,
                HashMap::new(),
                HashMap::new(),
                None,
                0,
                DirectionOutcome::MalformedHttp {
                    reason: "non-UTF8 HTTP response headers".into(),
                },
            );
        };
        let mut lines = header_str.split("\r\n");
        let Some(status_line) = lines.next() else {
            return ParsedHttpResponse::with_outcome(
                0,
                HashMap::new(),
                HashMap::new(),
                None,
                0,
                DirectionOutcome::MalformedHttp {
                    reason: "empty HTTP status line".into(),
                },
            );
        };
        let mut status_parts = status_line.split_whitespace();
        let proto = status_parts.next().unwrap_or("");
        let code_str = status_parts.next().unwrap_or("");
        let Ok(status_code) = code_str.parse::<u16>() else {
            return ParsedHttpResponse::with_outcome(
                0,
                HashMap::new(),
                HashMap::new(),
                None,
                0,
                DirectionOutcome::MalformedHttp {
                    reason: "invalid HTTP status code".into(),
                },
            );
        };
        if !proto.starts_with("HTTP/1.") {
            return ParsedHttpResponse::with_outcome(
                0,
                HashMap::new(),
                HashMap::new(),
                None,
                0,
                DirectionOutcome::MalformedHttp {
                    reason: "unsupported HTTP version".into(),
                },
            );
        }

        let mut headers = HashMap::new();
        let mut header_values: HashMap<String, Vec<String>> = HashMap::new();
        let mut header_count = 0usize;
        let mut content_length: Option<u64> = None;
        let mut saw_conflicting_cl = false;
        let mut saw_transfer_encoding = false;
        let mut te_tokens: Vec<String> = Vec::new();
        let mut saw_empty_te_token = false;

        for line in lines {
            if line.is_empty() {
                continue;
            }
            header_count += 1;
            if header_count > MAX_HTTP_HEADERS {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "too many HTTP response headers".into(),
                    },
                );
            }
            let Some((k, v)) = line.split_once(':') else {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "malformed HTTP header line".into(),
                    },
                );
            };
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                let parts: Vec<&str> = vt.split(',').map(str::trim).collect();
                if parts.is_empty() {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        0,
                        DirectionOutcome::MalformedHttp {
                            reason: "invalid Content-Length header".into(),
                        },
                    );
                }
                for part in parts {
                    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                        return ParsedHttpResponse::with_outcome(
                            status_code,
                            headers,
                            header_values,
                            content_length,
                            0,
                            DirectionOutcome::MalformedHttp {
                                reason: "invalid Content-Length header".into(),
                            },
                        );
                    }
                    match part.parse::<u64>() {
                        Ok(cl) => {
                            if let Some(prev) = content_length
                                && prev != cl
                            {
                                saw_conflicting_cl = true;
                            }
                            content_length = Some(cl);
                        }
                        Err(_) => {
                            return ParsedHttpResponse::with_outcome(
                                status_code,
                                headers,
                                header_values,
                                content_length,
                                0,
                                DirectionOutcome::MalformedHttp {
                                    reason: "invalid Content-Length header".into(),
                                },
                            );
                        }
                    }
                }
            } else if kl == "transfer-encoding" {
                saw_transfer_encoding = true;
                for raw_tok in vt.split(',') {
                    let tok = raw_tok.trim().to_ascii_lowercase();
                    if tok.is_empty() {
                        saw_empty_te_token = true;
                    } else {
                        te_tokens.push(tok);
                    }
                }
            }
            header_values
                .entry(kl.clone())
                .or_default()
                .push(vt.clone());
            headers.insert(kl, vt);
        }

        // RFC 9110 §15.2: consume 1xx interim responses (100 Continue, 102, 103, ..., except 101)
        // cleanly and continue reading for the final response on the same stream.
        if (100..=199).contains(&status_code) && status_code != 101 {
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    None,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "too many 1xx interim HTTP responses".into(),
                    },
                );
            }
            buf.drain(..hend);
            response_start_snapshot = if !buf.is_empty() {
                upload_progress
                    .as_deref()
                    .map(UploadProgressSignal::snapshot_at_final_headers)
            } else {
                None
            };
            continue;
        }

        if saw_conflicting_cl {
            return ParsedHttpResponse::with_outcome(
                status_code,
                headers,
                header_values,
                content_length,
                0,
                DirectionOutcome::MalformedHttp {
                    reason: "conflicting Content-Length headers".into(),
                },
            );
        }

        // RFC 9112 §6.3 smuggling guard: NEVER accept both Transfer-Encoding and Content-Length.
        if saw_transfer_encoding && content_length.is_some() {
            return ParsedHttpResponse::with_outcome(
                status_code,
                headers,
                header_values,
                content_length,
                0,
                DirectionOutcome::MalformedHttp {
                    reason: "conflicting Transfer-Encoding and Content-Length headers".into(),
                },
            );
        }

        let is_chunked = if saw_transfer_encoding {
            if saw_empty_te_token || te_tokens.is_empty() {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "invalid Transfer-Encoding header".into(),
                    },
                );
            }
            let chunked_count = te_tokens.iter().filter(|t| t.as_str() == "chunked").count();
            if chunked_count > 1 {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "duplicate chunked Transfer-Encoding".into(),
                    },
                );
            }
            if te_tokens.last().map(String::as_str) != Some("chunked") {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    0,
                    DirectionOutcome::MalformedHttp {
                        reason: "Transfer-Encoding must end with chunked".into(),
                    },
                );
            }
            true
        } else {
            false
        };

        break (
            hend,
            status_code,
            headers,
            header_values,
            content_length,
            saw_transfer_encoding,
            is_chunked,
        );
    };

    // Snapshot upload write + bridge flush progress AT THE EXACT INSTANT final HTTP response
    // headers are parsed (BEFORE reading the response body!), so an early 200 with a delayed
    // response body (e.g. `Content-Length: 1` withheld until upload finishes) or an unflushed
    // small payload (< 64 KiB duplex buffer) can NEVER be falsely promoted to `ServerConfirmed`.
    let header_end_snapshot = upload_progress
        .as_deref()
        .map(UploadProgressSignal::snapshot_at_final_headers);
    let upload_snapshot_at_headers = match (response_start_snapshot, header_end_snapshot) {
        (Some(mut start), Some(end)) => {
            start.had_send_err |= end.had_send_err;
            Some(start)
        }
        (Some(start), None) => Some(start),
        (None, end) => end,
    };

    let mut parsed = read_strict_http_body(
        reader,
        buf,
        tmp,
        hend,
        status_code,
        headers,
        header_values,
        content_length,
        saw_transfer_encoding,
        is_chunked,
        expected,
        timeouts,
        deadline,
        cancel,
    )
    .await;
    parsed.upload_snapshot_at_headers = upload_snapshot_at_headers;
    parsed
}

#[allow(clippy::too_many_arguments)]
async fn read_strict_http_body<R>(
    reader: &mut R,
    mut buf: Vec<u8>,
    mut tmp: Vec<u8>,
    hend: usize,
    status_code: u16,
    headers: HashMap<String, String>,
    header_values: HashMap<String, Vec<String>>,
    content_length: Option<u64>,
    saw_transfer_encoding: bool,
    is_chunked: bool,
    expected: ExpectedBodyLen,
    timeouts: TransferTimeouts,
    deadline: tokio::time::Instant,
    cancel: &mut watch::Receiver<bool>,
) -> ParsedHttpResponse
where
    R: AsyncRead + Unpin,
{
    // 3. Reject non-2xx responses with explicit structured status (301, 403, 413, 429, 5xx, ...).
    if !(200..=299).contains(&status_code) {
        let retry_after_secs = headers
            .get("retry-after")
            .and_then(|v| v.parse::<u64>().ok());
        return ParsedHttpResponse::with_outcome(
            status_code,
            headers,
            header_values,
            content_length,
            0,
            DirectionOutcome::HttpStatus {
                code: status_code,
                retry_after_secs,
                payload_rejected: status_code == 413,
            },
        );
    }

    let initial_body = buf.split_off(hend);

    // 3b. RFC 9110 §15.3.5 / RFC 9112 §6.3: 204 No Content has a zero-length body and MUST NOT
    //     read payload bytes from the connection.
    if status_code == 204 {
        if saw_transfer_encoding || content_length.is_some_and(|cl| cl > 0) {
            return ParsedHttpResponse::with_outcome(
                status_code,
                headers,
                header_values,
                content_length,
                initial_body.len() as u64,
                DirectionOutcome::MalformedHttp {
                    reason: "204 No Content must not declare a message body".into(),
                },
            );
        }
        if !initial_body.is_empty() {
            return ParsedHttpResponse::with_outcome(
                status_code,
                headers,
                header_values,
                content_length,
                initial_body.len() as u64,
                DirectionOutcome::ExcessBody {
                    received: initial_body.len() as u64,
                    expected: 0,
                },
            );
        }
        return finalize_body_length(
            status_code,
            headers,
            header_values,
            content_length,
            0,
            expected,
            false,
        );
    }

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
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::MalformedHttp {
                            reason: "invalid chunked hex length".into(),
                        },
                    );
                };
                if chunk_len > MAX_HTTP_CHUNK_BYTES {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::MalformedHttp {
                            reason: "chunk size exceeds limit".into(),
                        },
                    );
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
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::MalformedHttp {
                            reason: "missing CRLF after chunk payload".into(),
                        },
                    );
                }
                decoded_bytes = decoded_bytes.saturating_add(chunk_len as u64);
                wire.drain(..needed);
                if let ExpectedBodyLen::Exact(exp) = expected
                    && decoded_bytes > exp
                {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::ExcessBody {
                            received: decoded_bytes,
                            expected: exp,
                        },
                    );
                }
            }
            if finished_chunks {
                return finalize_body_length(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    decoded_bytes,
                    expected,
                    false,
                );
            }
            if wire.len() > MAX_HTTP_CHUNK_BYTES + 1024 {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    decoded_bytes,
                    DirectionOutcome::MalformedHttp {
                        reason: "chunked buffer overflow".into(),
                    },
                );
            }
            let Some((step_timeout, hit_deadline)) = timeouts.step_budget(deadline) else {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    content_length,
                    decoded_bytes,
                    DirectionOutcome::Timeout {
                        phase: "chunked_body_deadline".into(),
                    },
                );
            };
            let step = tokio::select! {
                biased;
                _ = cancel.wait_for(|v| *v) => {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::Cancelled,
                    );
                }
                r = tokio::time::timeout(step_timeout, reader.read(&mut tmp)) => r,
            };
            match step {
                Ok(Ok(0)) => {
                    let exp = match expected {
                        ExpectedBodyLen::Exact(e) => e,
                        ExpectedBodyLen::AnyComplete => decoded_bytes + 1,
                    };
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::TruncatedBody {
                            received: decoded_bytes,
                            expected: exp,
                        },
                    );
                }
                Ok(Ok(n)) => wire.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::IoError {
                            reason: sanitize_error_text(&e.to_string()),
                        },
                    );
                }
                Err(_) => {
                    let phase = if hit_deadline {
                        "chunked_body_deadline"
                    } else {
                        "chunked_body"
                    };
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        content_length,
                        decoded_bytes,
                        DirectionOutcome::Timeout {
                            phase: phase.into(),
                        },
                    );
                }
            }
        }
    } else if let Some(cl) = content_length {
        let mut received = initial_body.len() as u64;
        if let ExpectedBodyLen::Exact(exp) = expected
            && cl != exp
        {
            return ParsedHttpResponse::with_outcome(
                status_code,
                headers,
                header_values,
                Some(cl),
                received,
                DirectionOutcome::ContentLengthMismatch {
                    declared: cl,
                    expected: exp,
                    received,
                },
            );
        }
        if received > cl {
            return ParsedHttpResponse::with_outcome(
                status_code,
                headers,
                header_values,
                Some(cl),
                received,
                DirectionOutcome::ExcessBody {
                    received,
                    expected: cl,
                },
            );
        }
        while received < cl {
            let Some((step_timeout, hit_deadline)) = timeouts.step_budget(deadline) else {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    Some(cl),
                    received,
                    DirectionOutcome::Timeout {
                        phase: "recv_body_deadline".into(),
                    },
                );
            };
            let step = tokio::select! {
                biased;
                _ = cancel.wait_for(|v| *v) => {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        Some(cl),
                        received,
                        DirectionOutcome::Cancelled,
                    );
                }
                r = tokio::time::timeout(step_timeout, reader.read(&mut tmp)) => r,
            };
            match step {
                Ok(Ok(0)) => {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        Some(cl),
                        received,
                        DirectionOutcome::TruncatedBody {
                            received,
                            expected: cl,
                        },
                    );
                }
                Ok(Ok(n)) => {
                    received = received.saturating_add(n as u64);
                    if received > cl {
                        return ParsedHttpResponse::with_outcome(
                            status_code,
                            headers,
                            header_values,
                            Some(cl),
                            received,
                            DirectionOutcome::ExcessBody {
                                received,
                                expected: cl,
                            },
                        );
                    }
                }
                Ok(Err(e)) => {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        Some(cl),
                        received,
                        DirectionOutcome::IoError {
                            reason: sanitize_error_text(&e.to_string()),
                        },
                    );
                }
                Err(_) => {
                    let phase = if hit_deadline {
                        "recv_body_deadline"
                    } else {
                        "recv_body"
                    };
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        Some(cl),
                        received,
                        DirectionOutcome::Timeout {
                            phase: phase.into(),
                        },
                    );
                }
            }
        }
        finalize_body_length(
            status_code,
            headers,
            header_values,
            Some(cl),
            received,
            expected,
            false,
        )
    } else {
        // Close-delimited response (no Content-Length and no Transfer-Encoding: chunked).
        let mut received = initial_body.len() as u64;
        loop {
            if let ExpectedBodyLen::Exact(exp) = expected
                && received > exp
            {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    None,
                    received,
                    DirectionOutcome::ExcessBody {
                        received,
                        expected: exp,
                    },
                );
            }
            let Some((step_timeout, hit_deadline)) = timeouts.step_budget(deadline) else {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    None,
                    received,
                    DirectionOutcome::Timeout {
                        phase: "close_delimited_body_deadline".into(),
                    },
                );
            };
            let step = tokio::select! {
                biased;
                _ = cancel.wait_for(|v| *v) => {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        None,
                        received,
                        DirectionOutcome::Cancelled,
                    );
                }
                r = tokio::time::timeout(step_timeout, reader.read(&mut tmp)) => r,
            };
            match step {
                Ok(Ok(0)) => {
                    return finalize_body_length(
                        status_code,
                        headers,
                        header_values,
                        None,
                        received,
                        expected,
                        true,
                    );
                }
                Ok(Ok(n)) => received = received.saturating_add(n as u64),
                Ok(Err(e)) => {
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        None,
                        received,
                        DirectionOutcome::IoError {
                            reason: sanitize_error_text(&e.to_string()),
                        },
                    );
                }
                Err(_) => {
                    let phase = if hit_deadline {
                        "close_delimited_body_deadline"
                    } else {
                        "close_delimited_body"
                    };
                    return ParsedHttpResponse::with_outcome(
                        status_code,
                        headers,
                        header_values,
                        None,
                        received,
                        DirectionOutcome::Timeout {
                            phase: phase.into(),
                        },
                    );
                }
            }
        }
    }
}

fn finalize_body_length(
    status_code: u16,
    headers: HashMap<String, String>,
    header_values: HashMap<String, Vec<String>>,
    declared_content_length: Option<u64>,
    received: u64,
    expected: ExpectedBodyLen,
    close_delimited: bool,
) -> ParsedHttpResponse {
    match expected {
        ExpectedBodyLen::Exact(exp) => {
            if close_delimited {
                // Close without Content-Length/chunked cannot prove truncation didn't occur on
                // wire; explicitly report CloseWithoutLength per §9.1!
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    declared_content_length,
                    received,
                    DirectionOutcome::CloseWithoutLength {
                        received,
                        expected: exp,
                    },
                );
            }
            if received < exp {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    declared_content_length,
                    received,
                    DirectionOutcome::TruncatedBody {
                        received,
                        expected: exp,
                    },
                );
            }
            if received > exp {
                return ParsedHttpResponse::with_outcome(
                    status_code,
                    headers,
                    header_values,
                    declared_content_length,
                    received,
                    DirectionOutcome::ExcessBody {
                        received,
                        expected: exp,
                    },
                );
            }
            ParsedHttpResponse::with_outcome(
                status_code,
                headers,
                header_values,
                declared_content_length,
                received,
                DirectionOutcome::Ok,
            )
        }
        ExpectedBodyLen::AnyComplete => ParsedHttpResponse::with_outcome(
            status_code,
            headers,
            header_values,
            declared_content_length,
            received,
            DirectionOutcome::Ok,
        ),
    }
}

// ============================================================================
// AsyncRead/AsyncWrite Bridge Over ProxyStream (Enables Real TLS Verification)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeCloseMode {
    Open,
    Clean,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BridgeErrKind {
    Io(String),
    InternalCancel(String),
}

impl BridgeErrKind {
    fn sanitized_io(err: &str) -> Self {
        Self::Io(sanitize_error_text(err))
    }

    fn sanitized_internal_cancel(err: &str) -> Self {
        Self::InternalCancel(sanitize_error_text(err))
    }

    fn message(&self) -> &str {
        match self {
            Self::Io(msg) | Self::InternalCancel(msg) => msg,
        }
    }

    fn io_message(&self) -> Option<&str> {
        match self {
            Self::Io(msg) => Some(msg),
            Self::InternalCancel(_) => None,
        }
    }
}

struct BridgeState {
    recv_err: std::sync::Mutex<Option<BridgeErrKind>>,
    send_err: std::sync::Mutex<Option<BridgeErrKind>>,
    shutdown_write_err: std::sync::Mutex<Option<BridgeErrKind>>,
    write_waker: std::sync::Mutex<Option<std::task::Waker>>,
    flush_waker: std::sync::Mutex<Option<std::task::Waker>>,
    written_to_duplex: AtomicU64,
    sent_to_stream: AtomicU64,
    upload_progress: std::sync::Mutex<Option<Arc<UploadProgressSignal>>>,
    send_err_tx: watch::Sender<Option<String>>,
    closing_tx: watch::Sender<BridgeCloseMode>,
}

impl BridgeState {
    fn new() -> (
        Self,
        watch::Receiver<Option<String>>,
        watch::Receiver<BridgeCloseMode>,
    ) {
        let (send_err_tx, send_err_rx) = watch::channel(None);
        let (closing_tx, closing_rx) = watch::channel(BridgeCloseMode::Open);
        (
            Self {
                recv_err: std::sync::Mutex::new(None),
                send_err: std::sync::Mutex::new(None),
                shutdown_write_err: std::sync::Mutex::new(None),
                write_waker: std::sync::Mutex::new(None),
                flush_waker: std::sync::Mutex::new(None),
                written_to_duplex: AtomicU64::new(0),
                sent_to_stream: AtomicU64::new(0),
                upload_progress: std::sync::Mutex::new(None),
                send_err_tx,
                closing_tx,
            },
            send_err_rx,
            closing_rx,
        )
    }

    fn attach_upload_progress(&self, progress: Arc<UploadProgressSignal>) {
        *self
            .upload_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(progress);
    }

    fn note_bridge_flush_reached(&self) {
        if let Some(progress) = self
            .upload_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            progress.note_bridge_flush_reached();
        }
    }

    fn record_duplex_written(&self, n: u64) {
        self.written_to_duplex.fetch_add(n, Ordering::SeqCst);
    }

    fn record_stream_sent(&self, n: u64) {
        self.sent_to_stream.fetch_add(n, Ordering::SeqCst);
        if let Some(progress) = self
            .upload_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            progress.record_write();
        }
        self.wake_flush();
    }

    fn is_send_flushed(&self) -> bool {
        self.sent_to_stream.load(Ordering::SeqCst) >= self.written_to_duplex.load(Ordering::SeqCst)
    }

    fn register_flush_waker(&self, waker: &std::task::Waker) {
        let mut g = self.flush_waker.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(waker.clone());
    }

    fn wake_flush(&self) {
        if let Some(w) = self
            .flush_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            w.wake();
        }
    }

    fn wake_writers(&self) {
        if let Some(w) = self
            .write_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            w.wake();
        }
        self.wake_flush();
    }

    fn set_recv_err(&self, err: BridgeErrKind) {
        let mut g = self.recv_err.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = Some(err);
        }
    }

    fn get_recv_err_msg(&self) -> Option<String> {
        self.recv_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.message().to_string())
    }

    fn get_recv_io_err(&self) -> Option<String> {
        self.recv_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|e| e.io_message().map(str::to_string))
    }

    fn set_send_err(&self, err: BridgeErrKind) {
        let notify_msg = {
            let mut g = self.send_err.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_none() {
                let notify = err.io_message().map(str::to_string);
                *g = Some(err);
                notify
            } else {
                None
            }
        };
        self.wake_writers();
        if let Some(msg) = notify_msg {
            let _ = self.send_err_tx.send(Some(msg));
        }
    }

    fn register_write_waker(&self, waker: &std::task::Waker) {
        let mut g = self.write_waker.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(waker.clone());
    }

    fn get_send_err_msg(&self) -> Option<String> {
        self.send_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.message().to_string())
    }

    fn get_send_io_err(&self) -> Option<String> {
        self.send_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|e| e.io_message().map(str::to_string))
    }

    fn set_shutdown_write_err(&self, err: BridgeErrKind) {
        {
            let mut g = self
                .shutdown_write_err
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if g.is_none() {
                *g = Some(err);
            }
        }
        // Keep `shutdown_write_err` strictly separate from `send_err` so teardown reports each
        // failure source at most once with its true prefix; still wake blocked AsyncWrite pollers.
        self.wake_writers();
    }

    fn get_shutdown_write_err_msg(&self) -> Option<String> {
        self.shutdown_write_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|e| e.message().to_string())
    }

    fn get_shutdown_write_io_err(&self) -> Option<String> {
        self.shutdown_write_err
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|e| e.io_message().map(str::to_string))
    }

    /// Combines `send_err` and `shutdown_write_err` ONLY at `AsyncWrite` poll / upload snapshot
    /// sites without ever duplicating `shutdown_write_err` into `send_err` in state.
    fn get_write_err_msg(&self) -> Option<String> {
        self.get_send_err_msg()
            .or_else(|| self.get_shutdown_write_err_msg())
    }

    fn signal_closing(&self) {
        self.closing_tx.send_if_modified(|m| {
            if *m == BridgeCloseMode::Open {
                *m = BridgeCloseMode::Clean;
                true
            } else {
                false
            }
        });
    }

    fn signal_abort(&self) {
        let _ = self.closing_tx.send(BridgeCloseMode::Abort);
        self.wake_writers();
    }
}

/// `DuplexStream` wrapper that propagates background `ProxyStream` send/recv errors as real
/// `std::io::Error`s instead of collapsing abnormal stream resets into clean EOF.
struct BridgeIo {
    duplex: tokio::io::DuplexStream,
    state: Arc<BridgeState>,
}

impl AsyncRead for BridgeIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.duplex).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                // Deliver any already-buffered bytes first; only once the duplex drains to EOF
                // do we surface a recorded `ProxyStream::recv` transport error!
                if buf.filled().len() == before
                    && let Some(msg) = self.state.get_recv_err_msg()
                {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        msg,
                    )));
                }
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for BridgeIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if let Some(msg) = self.state.get_write_err_msg() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                msg,
            )));
        }
        match std::pin::Pin::new(&mut self.duplex).poll_write(cx, buf) {
            std::task::Poll::Pending => {
                self.state.register_write_waker(cx.waker());
                // Re-check after registering waker to avoid lost wakeup if set_send_err raced.
                if let Some(msg) = self.state.get_write_err_msg() {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        msg,
                    )));
                }
                std::task::Poll::Pending
            }
            std::task::Poll::Ready(Err(e)) => {
                if let Some(msg) = self.state.get_write_err_msg() {
                    std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        msg,
                    )))
                } else {
                    std::task::Poll::Ready(Err(e))
                }
            }
            std::task::Poll::Ready(Ok(n)) => {
                self.state.record_duplex_written(n as u64);
                std::task::Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(msg) = self.state.get_write_err_msg() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                msg,
            )));
        }
        match std::pin::Pin::new(&mut self.duplex).poll_flush(cx) {
            std::task::Poll::Ready(Ok(())) => {}
            other => return other,
        }
        self.state.note_bridge_flush_reached();
        if self.state.is_send_flushed() {
            return std::task::Poll::Ready(Ok(()));
        }
        self.state.register_flush_waker(cx.waker());
        if let Some(msg) = self.state.get_write_err_msg() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                msg,
            )));
        }
        if self.state.is_send_flushed() {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(msg) = self.state.get_write_err_msg() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                msg,
            )));
        }
        std::pin::Pin::new(&mut self.duplex).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PumpFinishOutcome {
    Clean,
    JoinFailed(String),
    TimedOut(String),
    Cancelled(String),
}

impl PumpFinishOutcome {
    fn is_clean(&self) -> bool {
        matches!(self, Self::Clean)
    }

    fn err_message(self) -> Option<String> {
        match self {
            Self::Clean => None,
            Self::JoinFailed(msg) | Self::TimedOut(msg) | Self::Cancelled(msg) => Some(msg),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CleanupResult {
    errors: Vec<String>,
    cancelled: bool,
}

fn push_unique_cleanup_error(errors: &mut Vec<String>, msg: String) {
    if !msg.is_empty() && !errors.contains(&msg) {
        errors.push(msg);
    }
}

fn extend_unique_cleanup_errors(
    target: &mut Vec<String>,
    prefix: Option<&str>,
    source: impl IntoIterator<Item = String>,
) {
    for err in source {
        if err.is_empty() {
            continue;
        }
        let formatted = match prefix {
            Some(p) => format!("{p}: {err}"),
            None => err,
        };
        if !target.contains(&formatted) {
            target.push(formatted);
        }
    }
}

fn format_join_error(task_name: &str, err: &tokio::task::JoinError) -> String {
    if err.is_panic() {
        format!(
            "{task_name} task panicked: {}",
            sanitize_error_text(&err.to_string())
        )
    } else if err.is_cancelled() {
        format!("{task_name} task was cancelled unexpectedly")
    } else {
        format!(
            "{task_name} task failed to join: {}",
            sanitize_error_text(&err.to_string())
        )
    }
}

/// Ensures the background bridge task is ALWAYS aborted on early error, panic, cancellation,
/// or drop. Keeps the `JoinHandle` inside `self.handle` while awaiting so cancelling
/// `finish_clean` / `abort_and_await` mid-await immediately aborts the task on `Drop`.
struct PumpTaskGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl PumpTaskGuard {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn finish_clean(self, state: &BridgeState) -> PumpFinishOutcome {
        self.finish_clean_until(state, tokio::time::Instant::now() + CLEANUP_BUDGET)
            .await
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn finish_clean_until(
        self,
        state: &BridgeState,
        deadline: tokio::time::Instant,
    ) -> PumpFinishOutcome {
        self.finish_clean_until_with_cancel(state, deadline, None)
            .await
    }

    async fn finish_clean_until_with_cancel(
        mut self,
        state: &BridgeState,
        deadline: tokio::time::Instant,
        cancel: Option<&mut watch::Receiver<bool>>,
    ) -> PumpFinishOutcome {
        state.signal_closing();
        let Some(ref mut handle) = self.handle else {
            return PumpFinishOutcome::Clean;
        };
        let mut cancelled = cancel.as_deref().is_some_and(|rx| *rx.borrow());
        if !cancelled {
            let grace = BRIDGE_CLEAN_CLOSE_GRACE
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if !grace.is_zero() {
                let step = if let Some(rx) = cancel {
                    tokio::select! {
                        biased;
                        _ = rx.wait_for(|v| *v) => None,
                        r = tokio::time::timeout(grace, &mut *handle) => Some(r),
                    }
                } else {
                    Some(tokio::time::timeout(grace, &mut *handle).await)
                };
                match step {
                    Some(Ok(Ok(()))) => {
                        self.handle = None;
                        return PumpFinishOutcome::Clean;
                    }
                    Some(Ok(Err(join_err))) => {
                        self.handle = None;
                        let msg = format_join_error("bridge pump", &join_err);
                        tracing::debug!("speedtest cleanup warning: {msg}");
                        return PumpFinishOutcome::JoinFailed(msg);
                    }
                    Some(Err(_)) => {
                        // Grace elapsed -> escalate to abort within the SAME monotonic deadline.
                    }
                    None => {
                        cancelled = true;
                    }
                }
            }
        }
        state.signal_abort();
        handle.abort();
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if !rem.is_zero() {
            match tokio::time::timeout(rem, &mut *handle).await {
                Ok(Ok(())) => {}
                Ok(Err(join_err)) if join_err.is_cancelled() => {}
                Ok(Err(join_err)) => {
                    self.handle = None;
                    let msg = format_join_error("bridge pump", &join_err);
                    tracing::debug!("speedtest cleanup warning: {msg}");
                    return PumpFinishOutcome::JoinFailed(msg);
                }
                Err(_) => {
                    self.handle = None;
                    let msg = if cancelled {
                        "bridge pump cleanup cancelled and abort timed out".to_string()
                    } else {
                        "bridge pump exceeded clean close grace and abort timed out".to_string()
                    };
                    tracing::debug!("speedtest cleanup warning: {msg}");
                    return if cancelled {
                        PumpFinishOutcome::Cancelled(msg)
                    } else {
                        PumpFinishOutcome::TimedOut(msg)
                    };
                }
            }
        }
        self.handle = None;
        if cancelled {
            let msg = "bridge pump cleanup cancelled".to_string();
            tracing::debug!("speedtest cleanup warning: {msg}");
            PumpFinishOutcome::Cancelled(msg)
        } else {
            let msg = "bridge pump exceeded clean close grace".to_string();
            tracing::debug!("speedtest cleanup warning: {msg}");
            PumpFinishOutcome::TimedOut(msg)
        }
    }

    async fn abort_and_await_until(
        mut self,
        state: &BridgeState,
        deadline: tokio::time::Instant,
    ) -> PumpFinishOutcome {
        state.signal_abort();
        let Some(ref mut handle) = self.handle else {
            return PumpFinishOutcome::Clean;
        };
        handle.abort();
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let outcome = if !rem.is_zero() {
            match tokio::time::timeout(rem, &mut *handle).await {
                Ok(Ok(())) => PumpFinishOutcome::Clean,
                Ok(Err(join_err)) if join_err.is_cancelled() => PumpFinishOutcome::Clean,
                Ok(Err(join_err)) => {
                    let msg = format_join_error("bridge pump", &join_err);
                    tracing::debug!("speedtest cleanup warning: {msg}");
                    PumpFinishOutcome::JoinFailed(msg)
                }
                Err(_) => {
                    let msg = "bridge pump abort timed out within cleanup budget".to_string();
                    tracing::debug!("speedtest cleanup warning: {msg}");
                    PumpFinishOutcome::TimedOut(msg)
                }
            }
        } else {
            let msg = "bridge pump abort skipped: cleanup budget exhausted".to_string();
            tracing::debug!("speedtest cleanup warning: {msg}");
            PumpFinishOutcome::TimedOut(msg)
        };
        self.handle = None;
        outcome
    }
}

impl Drop for PumpTaskGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn bounded_stream_cleanup(
    stream: &dyn ProxyStream,
    clean: bool,
    deadline: tokio::time::Instant,
) -> Option<String> {
    let op_name = if clean { "close" } else { "reset" };
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        let msg = format!("stream {op_name} skipped: cleanup budget exhausted");
        tracing::debug!("speedtest cleanup warning: {msg}");
        return Some(msg);
    }
    let res = if clean {
        tokio::time::timeout(rem, stream.close()).await
    } else {
        tokio::time::timeout(rem, stream.reset()).await
    };
    match res {
        Ok(Ok(())) => None,
        Ok(Err(e)) => {
            let msg = format!(
                "stream {op_name} failed during cleanup: {}",
                sanitize_error_text(&e.to_string())
            );
            tracing::debug!("speedtest cleanup warning: {msg}");
            Some(msg)
        }
        Err(_) => {
            let msg = format!("stream {op_name} timed out within cleanup budget");
            tracing::debug!("speedtest cleanup warning: {msg}");
            Some(msg)
        }
    }
}

async fn bounded_stream_cleanup_with_cancel(
    stream: &dyn ProxyStream,
    clean: bool,
    deadline: tokio::time::Instant,
    cancel: Option<&mut watch::Receiver<bool>>,
) -> CleanupResult {
    let op_name = if clean { "close" } else { "reset" };
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        let msg = format!("stream {op_name} skipped: cleanup budget exhausted");
        tracing::debug!("speedtest cleanup warning: {msg}");
        return CleanupResult {
            errors: vec![msg],
            cancelled: false,
        };
    }

    if clean && let Some(cancel_rx) = cancel {
        if *cancel_rx.borrow() {
            let mut errors = vec!["stream close cancelled during cleanup".to_string()];
            if let Some(reset_err) = bounded_stream_cleanup(stream, false, deadline).await {
                push_unique_cleanup_error(&mut errors, reset_err);
            }
            for msg in &errors {
                tracing::debug!("speedtest cleanup warning: {msg}");
            }
            return CleanupResult {
                errors,
                cancelled: true,
            };
        }
        let step = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|v| *v) => None,
            r = tokio::time::timeout(rem, stream.close()) => Some(r),
        };
        return match step {
            Some(Ok(Ok(()))) => CleanupResult {
                errors: Vec::new(),
                cancelled: false,
            },
            Some(Ok(Err(e))) => {
                let msg = format!(
                    "stream close failed during cleanup: {}",
                    sanitize_error_text(&e.to_string())
                );
                tracing::debug!("speedtest cleanup warning: {msg}");
                CleanupResult {
                    errors: vec![msg],
                    cancelled: false,
                }
            }
            Some(Err(_)) => {
                let msg = "stream close timed out within cleanup budget".to_string();
                tracing::debug!("speedtest cleanup warning: {msg}");
                CleanupResult {
                    errors: vec![msg],
                    cancelled: false,
                }
            }
            None => {
                // Cancelled during clean close -> immediately escalate to bounded reset sharing
                // the SAME monotonic `deadline` (never extending CLEANUP_BUDGET).
                let mut errors = vec!["stream close cancelled during cleanup".to_string()];
                if let Some(reset_err) = bounded_stream_cleanup(stream, false, deadline).await {
                    push_unique_cleanup_error(&mut errors, reset_err);
                }
                for msg in &errors {
                    tracing::debug!("speedtest cleanup warning: {msg}");
                }
                CleanupResult {
                    errors,
                    cancelled: true,
                }
            }
        };
    }

    let errors = bounded_stream_cleanup(stream, clean, deadline)
        .await
        .into_iter()
        .collect();
    CleanupResult {
        errors,
        cancelled: false,
    }
}

struct BridgeTeardown {
    pump_guard: PumpTaskGuard,
    state: Arc<BridgeState>,
    send_err_rx: watch::Receiver<Option<String>>,
    stream: Arc<Box<dyn ProxyStream>>,
}

impl BridgeTeardown {
    async fn finish(self, clean: bool) -> Vec<String> {
        self.finish_until(clean, tokio::time::Instant::now() + CLEANUP_BUDGET)
            .await
    }

    async fn finish_until(self, clean: bool, deadline: tokio::time::Instant) -> Vec<String> {
        self.finish_until_with_cancel(clean, deadline, None)
            .await
            .errors
    }

    async fn finish_until_with_cancel(
        self,
        clean: bool,
        deadline: tokio::time::Instant,
        mut cancel: Option<&mut watch::Receiver<bool>>,
    ) -> CleanupResult {
        let mut errors: Vec<String> = Vec::new();
        let mut cancelled = false;
        let pump_outcome = if clean {
            self.pump_guard
                .finish_clean_until_with_cancel(&self.state, deadline, cancel.as_deref_mut())
                .await
        } else {
            self.pump_guard
                .abort_and_await_until(&self.state, deadline)
                .await
        };
        if matches!(pump_outcome, PumpFinishOutcome::Cancelled(_)) {
            cancelled = true;
        }
        let mut stream_clean = clean && pump_outcome.is_clean();
        if let Some(msg) = pump_outcome.err_message() {
            push_unique_cleanup_error(&mut errors, msg);
        }

        // Re-read pump state AFTER join so late `shutdown_write` (FIN) or genuine concurrent pump
        // I/O errors saved just before task exit are never silently lost on EITHER clean or abort
        // teardown paths, while internal teardown cancellations (`BridgeErrKind::InternalCancel`)
        // are filtered out by type. `shutdown_write_err`, `send_err`, and `recv_err` are kept in
        // strictly separate slots so a single `shutdown_write` failure is never duplicated as a
        // `send` error.
        if let Some(fin_err) = self.state.get_shutdown_write_io_err() {
            let msg = format!("stream shutdown_write failed during cleanup: {fin_err}");
            tracing::debug!("speedtest cleanup warning: {msg}");
            push_unique_cleanup_error(&mut errors, msg);
            stream_clean = false;
        }
        if let Some(send_err) = self.state.get_send_io_err() {
            let msg = format!("bridge send failed during cleanup: {send_err}");
            tracing::debug!("speedtest cleanup warning: {msg}");
            push_unique_cleanup_error(&mut errors, msg);
            stream_clean = false;
        }
        if let Some(recv_err) = self.state.get_recv_io_err() {
            let msg = format!("bridge recv failed during cleanup: {recv_err}");
            tracing::debug!("speedtest cleanup warning: {msg}");
            push_unique_cleanup_error(&mut errors, msg);
            stream_clean = false;
        }

        let stream_res = bounded_stream_cleanup_with_cancel(
            self.stream.as_ref().as_ref(),
            stream_clean,
            deadline,
            if stream_clean { cancel } else { None },
        )
        .await;
        cancelled |= stream_res.cancelled;
        extend_unique_cleanup_errors(&mut errors, None, stream_res.errors);
        CleanupResult { errors, cancelled }
    }
}

struct TunneledIo {
    io: BridgeIo,
    teardown: BridgeTeardown,
}

impl TunneledIo {
    fn new(stream: Box<dyn ProxyStream>) -> Self {
        let stream = Arc::new(stream);
        let (local, remote) = tokio::io::duplex(64 * 1024);
        let (state, send_err_rx, closing_rx) = BridgeState::new();
        let state = Arc::new(state);
        let s_up = Arc::clone(&stream);
        let s_down = Arc::clone(&stream);
        let state_up = Arc::clone(&state);
        let state_down = Arc::clone(&state);
        let (mut rr, mut rw) = tokio::io::split(remote);
        let mut closing_rx_up = closing_rx.clone();
        let mut closing_rx_down = closing_rx;
        let pump_task = tokio::spawn(async move {
            let up = async {
                let mut buf = vec![0u8; CHUNK_SIZE];
                loop {
                    if *closing_rx_up.borrow() == BridgeCloseMode::Abort {
                        break;
                    }
                    let read_step = tokio::select! {
                        biased;
                        r = rr.read(&mut buf) => r,
                        _ = closing_rx_up.wait_for(|m| *m != BridgeCloseMode::Open) => break,
                    };
                    match read_step {
                        Ok(0) => {
                            if *closing_rx_up.borrow() == BridgeCloseMode::Abort {
                                break;
                            }
                            let shutdown_step = tokio::select! {
                                biased;
                                _ = closing_rx_up.wait_for(|m| *m == BridgeCloseMode::Abort) => {
                                    state_up.set_shutdown_write_err(
                                        BridgeErrKind::sanitized_internal_cancel("stream closing"),
                                    );
                                    break;
                                }
                                r = s_up.shutdown_write() => r,
                            };
                            if let Err(e) = shutdown_step {
                                state_up.set_shutdown_write_err(BridgeErrKind::sanitized_io(
                                    &e.to_string(),
                                ));
                            }
                            break;
                        }
                        Ok(n) => {
                            let send_step = tokio::select! {
                                biased;
                                _ = closing_rx_up.wait_for(|m| *m == BridgeCloseMode::Abort) => {
                                    state_up.set_send_err(
                                        BridgeErrKind::sanitized_internal_cancel("stream closing"),
                                    );
                                    break;
                                }
                                r = s_up.send(Bytes::copy_from_slice(&buf[..n])) => r,
                            };
                            if let Err(e) = send_step {
                                state_up.set_send_err(BridgeErrKind::sanitized_io(&e.to_string()));
                                break;
                            }
                            state_up.record_stream_sent(n as u64);
                        }
                        Err(e) => {
                            let err = if *closing_rx_up.borrow() == BridgeCloseMode::Abort {
                                BridgeErrKind::sanitized_internal_cancel(&e.to_string())
                            } else {
                                BridgeErrKind::sanitized_io(&e.to_string())
                            };
                            state_up.set_send_err(err);
                            break;
                        }
                    }
                }
                drop(rr);
            };
            let down = async {
                loop {
                    let step = tokio::select! {
                        biased;
                        _ = closing_rx_down.wait_for(|m| *m != BridgeCloseMode::Open) => {
                            state_down.set_recv_err(
                                BridgeErrKind::sanitized_internal_cancel("stream closing"),
                            );
                            break;
                        }
                        r = s_down.recv() => r,
                    };
                    match step {
                        Ok(b) if !b.is_empty() => {
                            if rw.write_all(&b).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {
                            // Genuine clean remote EOF (empty Bytes).
                            let _ = rw.shutdown().await;
                            break;
                        }
                        Err(e) => {
                            // Abnormal stream reset / error: record BEFORE shutting down rw so
                            // BridgeIo::poll_read wakes immediately and returns Err (NOT EOF!).
                            state_down.set_recv_err(BridgeErrKind::sanitized_io(&e.to_string()));
                            let _ = rw.shutdown().await;
                            break;
                        }
                    }
                }
                drop(rw);
            };
            let _ = tokio::join!(up, down);
        });
        Self {
            io: BridgeIo {
                duplex: local,
                state: Arc::clone(&state),
            },
            teardown: BridgeTeardown {
                pump_guard: PumpTaskGuard::new(pump_task),
                state,
                send_err_rx,
                stream,
            },
        }
    }

    async fn close_clean_until_with_cancel(
        mut self,
        deadline: tokio::time::Instant,
        mut cancel: Option<&mut watch::Receiver<bool>>,
    ) -> CleanupResult {
        let shutdown_budget = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(BRIDGE_CLEAN_CLOSE_GRACE);
        let mut errors: Vec<String> = Vec::new();
        let mut clean = true;
        let mut cancelled = cancel.as_deref().is_some_and(|rx| *rx.borrow());
        if cancelled {
            clean = false;
            push_unique_cleanup_error(
                &mut errors,
                "duplex shutdown cancelled during cleanup".into(),
            );
        } else if shutdown_budget.is_zero() {
            clean = false;
            push_unique_cleanup_error(
                &mut errors,
                "duplex shutdown skipped: cleanup budget exhausted".into(),
            );
        } else {
            let step = if let Some(rx) = cancel.as_deref_mut() {
                tokio::select! {
                    biased;
                    _ = rx.wait_for(|v| *v) => None,
                    r = tokio::time::timeout(shutdown_budget, self.io.shutdown()) => Some(r),
                }
            } else {
                Some(tokio::time::timeout(shutdown_budget, self.io.shutdown()).await)
            };
            match step {
                Some(Ok(Ok(()))) => {}
                Some(Ok(Err(e))) => {
                    clean = false;
                    push_unique_cleanup_error(
                        &mut errors,
                        format!(
                            "duplex shutdown failed: {}",
                            sanitize_error_text(&e.to_string())
                        ),
                    );
                }
                Some(Err(_)) => {
                    clean = false;
                    push_unique_cleanup_error(
                        &mut errors,
                        "duplex shutdown timed out within cleanup budget".into(),
                    );
                }
                None => {
                    clean = false;
                    cancelled = true;
                    push_unique_cleanup_error(
                        &mut errors,
                        "duplex shutdown cancelled during cleanup".into(),
                    );
                }
            }
        }
        for msg in &errors {
            tracing::debug!("speedtest cleanup warning: {msg}");
        }
        if !clean {
            self.teardown.state.signal_abort();
        }
        drop(self.io);
        let teardown_res = self
            .teardown
            .finish_until_with_cancel(clean, deadline, if clean { cancel } else { None })
            .await;
        extend_unique_cleanup_errors(&mut errors, None, teardown_res.errors);
        CleanupResult {
            errors,
            cancelled: cancelled || teardown_res.cancelled,
        }
    }

    async fn abort_and_reset_until(self, deadline: tokio::time::Instant) -> CleanupResult {
        self.teardown.state.signal_abort();
        drop(self.io);
        self.teardown
            .finish_until_with_cancel(false, deadline, None)
            .await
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

enum SplitSpeedtestReader {
    Plain(tokio::io::ReadHalf<BridgeIo>),
    Tls(tokio::io::ReadHalf<tokio_rustls::client::TlsStream<BridgeIo>>),
}

impl AsyncRead for SplitSpeedtestReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(r) => std::pin::Pin::new(r).poll_read(cx, buf),
            Self::Tls(r) => std::pin::Pin::new(r).poll_read(cx, buf),
        }
    }
}

enum SplitSpeedtestWriter {
    Plain(tokio::io::WriteHalf<BridgeIo>),
    Tls(tokio::io::WriteHalf<tokio_rustls::client::TlsStream<BridgeIo>>),
}

impl AsyncWrite for SplitSpeedtestWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(w) => std::pin::Pin::new(w).poll_write(cx, buf),
            Self::Tls(w) => std::pin::Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(w) => std::pin::Pin::new(w).poll_flush(cx),
            Self::Tls(w) => std::pin::Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(w) => std::pin::Pin::new(w).poll_shutdown(cx),
            Self::Tls(w) => std::pin::Pin::new(w).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
struct OpenStreamError {
    outcome: DirectionOutcome,
    cleanup_errors: Vec<String>,
}

enum SpeedtestStream {
    Plain(TunneledIo),
    Tls {
        tls: Box<tokio_rustls::client::TlsStream<BridgeIo>>,
        teardown: BridgeTeardown,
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
    ) -> std::result::Result<Self, OpenStreamError> {
        // Validate TLS ServerName BEFORE opening a tunnel stream or spawning a bridge task!
        let server_name = if use_tls {
            Some(
                ServerName::try_from(host.to_string()).map_err(|_| OpenStreamError {
                    outcome: DirectionOutcome::TlsError {
                        reason: "invalid TLS server name".into(),
                    },
                    cleanup_errors: Vec::new(),
                })?,
            )
        } else {
            None
        };
        let target_addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let raw_stream = tokio::time::timeout(io_timeout, tunnel.open(&target_addr))
            .await
            .map_err(|_| OpenStreamError {
                outcome: DirectionOutcome::Timeout {
                    phase: "tunnel_open".into(),
                },
                cleanup_errors: Vec::new(),
            })?
            .map_err(|e| OpenStreamError {
                outcome: DirectionOutcome::IoError {
                    reason: sanitize_error_text(&e.to_string()),
                },
                cleanup_errors: Vec::new(),
            })?;
        let tun_io = TunneledIo::new(raw_stream);
        let Some(server_name) = server_name else {
            return Ok(Self::Plain(tun_io));
        };
        let cfg = tls_cfg.unwrap_or_else(default_tls_client_config);
        let connector = TlsConnector::from(cfg);
        let TunneledIo { io, teardown } = tun_io;
        match tokio::time::timeout(io_timeout, connector.connect(server_name, io)).await {
            Ok(Ok(tls)) => Ok(Self::Tls {
                tls: Box::new(tls),
                teardown,
            }),
            Ok(Err(e)) => {
                let cleanup_errors = teardown.finish(false).await;
                Err(OpenStreamError {
                    outcome: DirectionOutcome::TlsError {
                        reason: sanitize_error_text(&e.to_string()),
                    },
                    cleanup_errors,
                })
            }
            Err(_) => {
                let cleanup_errors = teardown.finish(false).await;
                Err(OpenStreamError {
                    outcome: DirectionOutcome::Timeout {
                        phase: "tls_handshake".into(),
                    },
                    cleanup_errors,
                })
            }
        }
    }

    fn into_split(self) -> (SplitSpeedtestReader, SplitSpeedtestWriter, BridgeTeardown) {
        match self {
            Self::Plain(TunneledIo { io, teardown }) => {
                let (r, w) = tokio::io::split(io);
                (
                    SplitSpeedtestReader::Plain(r),
                    SplitSpeedtestWriter::Plain(w),
                    teardown,
                )
            }
            Self::Tls { tls, teardown } => {
                let (r, w) = tokio::io::split(*tls);
                (
                    SplitSpeedtestReader::Tls(r),
                    SplitSpeedtestWriter::Tls(w),
                    teardown,
                )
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
                    Self::Plain(t) => t.io.write_all(data).await,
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
        if *cancel.borrow() {
            return Err(DirectionOutcome::Cancelled);
        }
        let step = tokio::select! {
            biased;
            _ = cancel.wait_for(|v| *v) => return Err(DirectionOutcome::Cancelled),
            r = tokio::time::timeout(io_timeout, async {
                match self {
                    Self::Plain(t) => t.io.flush().await,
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
                read_strict_http_response(&mut t.io, expected, io_timeout, cancel).await
            }
            Self::Tls { tls, .. } => {
                read_strict_http_response(tls.as_mut(), expected, io_timeout, cancel).await
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn finish(self, clean: bool) -> Vec<String> {
        self.finish_with_cancel(clean, None).await.errors
    }

    async fn finish_with_cancel(
        self,
        clean: bool,
        mut cancel: Option<&mut watch::Receiver<bool>>,
    ) -> CleanupResult {
        let deadline = tokio::time::Instant::now() + CLEANUP_BUDGET;
        match self {
            Self::Plain(t) => {
                if clean {
                    t.close_clean_until_with_cancel(deadline, cancel).await
                } else {
                    t.abort_and_reset_until(deadline).await
                }
            }
            Self::Tls { mut tls, teardown } => {
                let mut errors: Vec<String> = Vec::new();
                let mut teardown_clean = clean;
                let mut cancelled = false;
                if clean {
                    if cancel.as_deref().is_some_and(|rx| *rx.borrow()) {
                        teardown_clean = false;
                        cancelled = true;
                        push_unique_cleanup_error(
                            &mut errors,
                            "TLS shutdown cancelled during cleanup".into(),
                        );
                    } else {
                        let shutdown_budget = deadline
                            .saturating_duration_since(tokio::time::Instant::now())
                            .min(BRIDGE_CLEAN_CLOSE_GRACE);
                        if shutdown_budget.is_zero() {
                            teardown_clean = false;
                            push_unique_cleanup_error(
                                &mut errors,
                                "TLS shutdown skipped: cleanup budget exhausted".into(),
                            );
                        } else {
                            let step = if let Some(rx) = cancel.as_deref_mut() {
                                tokio::select! {
                                    biased;
                                    _ = rx.wait_for(|v| *v) => None,
                                    r = tokio::time::timeout(shutdown_budget, tls.shutdown()) => Some(r),
                                }
                            } else {
                                Some(tokio::time::timeout(shutdown_budget, tls.shutdown()).await)
                            };
                            match step {
                                Some(Ok(Ok(()))) => {}
                                Some(Ok(Err(e))) => {
                                    teardown_clean = false;
                                    push_unique_cleanup_error(
                                        &mut errors,
                                        format!(
                                            "TLS shutdown failed during cleanup: {}",
                                            sanitize_error_text(&e.to_string())
                                        ),
                                    );
                                }
                                Some(Err(_)) => {
                                    teardown_clean = false;
                                    push_unique_cleanup_error(
                                        &mut errors,
                                        "TLS shutdown timed out within cleanup budget".into(),
                                    );
                                }
                                None => {
                                    teardown_clean = false;
                                    cancelled = true;
                                    push_unique_cleanup_error(
                                        &mut errors,
                                        "TLS shutdown cancelled during cleanup".into(),
                                    );
                                }
                            }
                        }
                    }
                    for msg in &errors {
                        tracing::debug!("speedtest cleanup warning: {msg}");
                    }
                }
                if !teardown_clean {
                    teardown.state.signal_abort();
                }
                drop(tls);
                let teardown_res = teardown
                    .finish_until_with_cancel(
                        teardown_clean,
                        deadline,
                        if teardown_clean { cancel } else { None },
                    )
                    .await;
                extend_unique_cleanup_errors(&mut errors, None, teardown_res.errors);
                CleanupResult {
                    errors,
                    cancelled: cancelled || teardown_res.cancelled,
                }
            }
        }
    }
}

// ============================================================================
// Echo Benchmark (Honest Timing + Guaranteed Task Abort/Await Cleanup)
// ============================================================================

/// Deterministic position-dependent byte pattern for echo integrity verification.
/// Detects single-byte flips, chunk swaps, offset shifts, and duplicate chunks.
#[inline]
fn echo_pattern_byte(offset: u64) -> u8 {
    let x = offset
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0x5A5A_A5A5_3C3C_C3C3);
    ((x ^ (x >> 29) ^ (x >> 47)) & 0xFF) as u8
}

fn fill_echo_pattern(offset: u64, buf: &mut [u8]) {
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = echo_pattern_byte(offset.saturating_add(i as u64));
    }
}

/// Benchmark an established [`Tunnel`] against a raw TCP echo server (`echo_target`).
///
/// Measures honest round-trip duration from start of send through final confirmed echo byte
/// (preventing the single-chunk zero-duration bug), verifies every echoed byte by exact offset
/// with zero excess tail bytes, and guarantees BOTH background tasks are aborted & awaited and
/// the stream is closed/reset on any timeout, error, or cancellation.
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
    let mut cleanup_errors: Vec<String> = Vec::new();
    let mut cancelled_during_cleanup = false;

    // 1. RTT & jitter via 32-byte echo pings over one tunneled stream.
    let mut rtt_samples = Vec::with_capacity(probes);
    let mut rtt_fatal_outcome: Option<DirectionOutcome> = None;
    {
        let open_res = tokio::time::timeout(io_timeout, tunnel.open(echo_target)).await;
        match open_res {
            Err(_) => {
                rtt_fatal_outcome = Some(DirectionOutcome::Timeout {
                    phase: "tunnel_open".into(),
                });
            }
            Ok(Err(e)) => {
                rtt_fatal_outcome = Some(DirectionOutcome::IoError {
                    reason: format!("open RTT stream: {}", sanitize_error_text(&e.to_string())),
                });
            }
            Ok(Ok(stream)) => {
                let probe_res: std::result::Result<(), DirectionOutcome> = async {
                    for i in 0..probes {
                        if *cancel.borrow() {
                            return Err(DirectionOutcome::Cancelled);
                        }
                        let mut pkt = [0u8; 32];
                        pkt[..8].copy_from_slice(&(i as u64).to_be_bytes());
                        let t0 = Instant::now();
                        let send_step = tokio::select! {
                            biased;
                            _ = cancel.wait_for(|v| *v) => return Err(DirectionOutcome::Cancelled),
                            r = tokio::time::timeout(io_timeout, stream.send(pkt.to_vec().into())) => r,
                        };
                        match send_step {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => {
                                return Err(DirectionOutcome::IoError {
                                    reason: format!(
                                        "RTT ping send: {}",
                                        sanitize_error_text(&e.to_string())
                                    ),
                                });
                            }
                            Err(_) => {
                                return Err(DirectionOutcome::Timeout {
                                    phase: "rtt_probe_send".into(),
                                });
                            }
                        }
                        let mut echoed = Vec::with_capacity(32);
                        while echoed.len() < pkt.len() {
                            let recv_step = tokio::select! {
                                biased;
                                _ = cancel.wait_for(|v| *v) => {
                                    return Err(DirectionOutcome::Cancelled);
                                }
                                r = tokio::time::timeout(io_timeout, stream.recv()) => r,
                            };
                            let chunk = match recv_step {
                                Ok(Ok(c)) => c,
                                Ok(Err(e)) => {
                                    return Err(DirectionOutcome::IoError {
                                        reason: format!(
                                            "RTT ping recv: {}",
                                            sanitize_error_text(&e.to_string())
                                        ),
                                    });
                                }
                                Err(_) => {
                                    return Err(DirectionOutcome::Timeout {
                                        phase: "rtt_probe_recv".into(),
                                    });
                                }
                            };
                            if chunk.is_empty() {
                                return Err(DirectionOutcome::TruncatedBody {
                                    received: echoed.len() as u64,
                                    expected: pkt.len() as u64,
                                });
                            }
                            echoed.extend_from_slice(&chunk);
                        }
                        if echoed.len() > pkt.len() {
                            return Err(DirectionOutcome::ExcessBody {
                                received: echoed.len() as u64,
                                expected: pkt.len() as u64,
                            });
                        }
                        if echoed != pkt {
                            return Err(DirectionOutcome::IoError {
                                reason: format!("RTT echo payload mismatch (len={})", echoed.len()),
                            });
                        }
                        rtt_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
                    }
                    Ok(())
                }
                .await;
                let cleanup_deadline = tokio::time::Instant::now() + CLEANUP_BUDGET;
                if let Err(fatal) = probe_res {
                    if let Some(err) =
                        bounded_stream_cleanup(stream.as_ref(), false, cleanup_deadline).await
                    {
                        push_unique_cleanup_error(&mut cleanup_errors, format!("rtt_probe: {err}"));
                    }
                    rtt_fatal_outcome = Some(fatal);
                } else {
                    let rtt_cleanup = bounded_stream_cleanup_with_cancel(
                        stream.as_ref(),
                        true,
                        cleanup_deadline,
                        Some(cancel),
                    )
                    .await;
                    cancelled_during_cleanup |= rtt_cleanup.cancelled;
                    extend_unique_cleanup_errors(
                        &mut cleanup_errors,
                        Some("rtt_probe"),
                        rtt_cleanup.errors,
                    );
                }
            }
        }
    }

    if let Some(fatal) = rtt_fatal_outcome {
        let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
        let (estimated_wire_bytes, overhead_percent) =
            estimate_protocol_overhead(bytes, overhead_transport);
        let status = if matches!(fatal, DirectionOutcome::Cancelled) {
            RunStatus::Cancelled
        } else {
            RunStatus::CompletedWithErrors
        };
        return Ok(SpeedtestReport {
            schema_version: 2,
            report_kind: REPORT_KIND_CLI_SPEEDTEST.to_string(),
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
            upload_mbps: None,
            upload_transport_mbps: None,
            download_mbps: None,
            upload_duration_ms: None,
            download_duration_ms: None,
            upload_written_bytes: 0,
            upload_mbps_source: None,
            upload_attestation_note: None,
            upload_stage: Some("rtt_probe".into()),
            confirmed_upload_bytes: None,
            confirmed_download_bytes: 0,
            upload_outcome: fatal.clone(),
            download_outcome: fatal,
            estimated_wire_bytes,
            overhead_percent,
            cleanup_errors,
        });
    }

    if cancelled_during_cleanup || *cancel.borrow() {
        let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
        let (estimated_wire_bytes, overhead_percent) =
            estimate_protocol_overhead(bytes, overhead_transport);
        return Ok(SpeedtestReport {
            schema_version: 2,
            report_kind: REPORT_KIND_CLI_SPEEDTEST.to_string(),
            status: RunStatus::Cancelled,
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
            upload_mbps: None,
            upload_transport_mbps: None,
            download_mbps: None,
            upload_duration_ms: None,
            download_duration_ms: None,
            upload_written_bytes: 0,
            upload_mbps_source: None,
            upload_attestation_note: None,
            upload_stage: Some("cancelled".into()),
            confirmed_upload_bytes: None,
            confirmed_download_bytes: 0,
            upload_outcome: DirectionOutcome::Cancelled,
            download_outcome: DirectionOutcome::Cancelled,
            estimated_wire_bytes,
            overhead_percent,
            cleanup_errors,
        });
    }

    // 2. Full-duplex echo benchmark: start ONE honest clock `t0` BEFORE sending byte 0, and
    //    measure server-confirmed round-trip completion through the final echoed byte so a
    //    single chunk never yields a bogus ~0 µs duration.
    //    Enforce BOTH a per-op idle timeout (detects stalls) and an overall transfer deadline
    //    (prevents slow-drip hangs without killing large healthy transfers such as 64 MiB echo).
    let timeouts = TransferTimeouts::for_transfer(bytes, io_timeout);
    let stream = match tokio::time::timeout(timeouts.idle_timeout, tunnel.open(echo_target)).await {
        Ok(Ok(s)) => Arc::new(s),
        Ok(Err(e)) => {
            let fatal = DirectionOutcome::IoError {
                reason: format!(
                    "open throughput stream: {}",
                    sanitize_error_text(&e.to_string())
                ),
            };
            let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
            let (estimated_wire_bytes, overhead_percent) =
                estimate_protocol_overhead(bytes, overhead_transport);
            return Ok(SpeedtestReport {
                schema_version: 2,
                report_kind: REPORT_KIND_CLI_SPEEDTEST.to_string(),
                status: RunStatus::CompletedWithErrors,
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
                upload_mbps: None,
                upload_transport_mbps: None,
                download_mbps: None,
                upload_duration_ms: None,
                download_duration_ms: None,
                upload_written_bytes: 0,
                upload_mbps_source: None,
                upload_attestation_note: None,
                upload_stage: Some("open".into()),
                confirmed_upload_bytes: None,
                confirmed_download_bytes: 0,
                upload_outcome: fatal.clone(),
                download_outcome: fatal,
                estimated_wire_bytes,
                overhead_percent,
                cleanup_errors,
            });
        }
        Err(_) => {
            let fatal = DirectionOutcome::Timeout {
                phase: "tunnel_open".into(),
            };
            let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
            let (estimated_wire_bytes, overhead_percent) =
                estimate_protocol_overhead(bytes, overhead_transport);
            return Ok(SpeedtestReport {
                schema_version: 2,
                report_kind: REPORT_KIND_CLI_SPEEDTEST.to_string(),
                status: RunStatus::CompletedWithErrors,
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
                upload_mbps: None,
                upload_transport_mbps: None,
                download_mbps: None,
                upload_duration_ms: None,
                download_duration_ms: None,
                upload_written_bytes: 0,
                upload_mbps_source: None,
                upload_attestation_note: None,
                upload_stage: Some("open".into()),
                confirmed_upload_bytes: None,
                confirmed_download_bytes: 0,
                upload_outcome: fatal.clone(),
                download_outcome: fatal,
                estimated_wire_bytes,
                overhead_percent,
                cleanup_errors,
            });
        }
    };
    let supports_half_close = stream.supports_half_close();
    let send_stream = Arc::clone(&stream);
    let recv_stream = Arc::clone(&stream);
    let idle_timeout = timeouts.idle_timeout;
    let t0 = Instant::now();

    #[derive(Clone)]
    enum EchoTaskErr {
        Io(String),
        Timeout(&'static str),
        ExcessBody { received: u64, expected: u64 },
        TruncatedBody { received: u64, expected: u64 },
    }

    impl EchoTaskErr {
        fn into_outcome(self) -> DirectionOutcome {
            match self {
                Self::Io(reason) => DirectionOutcome::IoError { reason },
                Self::Timeout(phase) => DirectionOutcome::Timeout {
                    phase: phase.into(),
                },
                Self::ExcessBody { received, expected } => {
                    DirectionOutcome::ExcessBody { received, expected }
                }
                Self::TruncatedBody { received, expected } => {
                    DirectionOutcome::TruncatedBody { received, expected }
                }
            }
        }
    }

    let written_up = Arc::new(AtomicU64::new(0));
    let written_up_sender = Arc::clone(&written_up);

    struct TaskAbortGuard<T>(Option<tokio::task::JoinHandle<T>>);

    impl<T> TaskAbortGuard<T> {
        async fn abort_and_await_until(
            &mut self,
            name: &str,
            deadline: tokio::time::Instant,
        ) -> PumpFinishOutcome {
            let Some(ref mut handle) = self.0 else {
                return PumpFinishOutcome::Clean;
            };
            handle.abort();
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let outcome = if !rem.is_zero() {
                match tokio::time::timeout(rem, &mut *handle).await {
                    Ok(Ok(_)) => PumpFinishOutcome::Clean,
                    Ok(Err(join_err)) if join_err.is_cancelled() => PumpFinishOutcome::Clean,
                    Ok(Err(join_err)) => {
                        let msg = format_join_error(name, &join_err);
                        tracing::debug!("speedtest echo cleanup warning: {msg}");
                        PumpFinishOutcome::JoinFailed(msg)
                    }
                    Err(_) => {
                        let msg = format!("{name} task abort timed out within cleanup budget");
                        tracing::debug!("speedtest echo cleanup warning: {msg}");
                        PumpFinishOutcome::TimedOut(msg)
                    }
                }
            } else {
                let msg = format!("{name} task abort skipped: cleanup budget exhausted");
                tracing::debug!("speedtest echo cleanup warning: {msg}");
                PumpFinishOutcome::TimedOut(msg)
            };
            self.0 = None;
            outcome
        }
    }

    impl<T> Drop for TaskAbortGuard<T> {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
            }
        }
    }

    let mut sender = TaskAbortGuard(Some(tokio::spawn(async move {
        let mut payload = vec![0u8; CHUNK_SIZE];
        let mut offset = 0usize;
        while offset < bytes {
            let n = (bytes - offset).min(CHUNK_SIZE);
            fill_echo_pattern(offset as u64, &mut payload[..n]);
            tokio::time::timeout(idle_timeout, send_stream.send(payload[..n].to_vec().into()))
                .await
                .map_err(|_| EchoTaskErr::Timeout("echo_send_idle"))?
                .map_err(|e| EchoTaskErr::Io(sanitize_error_text(&e.to_string())))?;
            written_up_sender.fetch_add(n as u64, Ordering::SeqCst);
            offset += n;
        }
        let send_elapsed = t0.elapsed();
        if supports_half_close {
            tokio::time::timeout(idle_timeout, send_stream.shutdown_write())
                .await
                .map_err(|_| EchoTaskErr::Timeout("echo_shutdown_write"))?
                .map_err(|e| {
                    EchoTaskErr::Io(format!(
                        "echo shutdown_write failed: {}",
                        sanitize_error_text(&e.to_string())
                    ))
                })?;
        }
        Ok::<Duration, EchoTaskErr>(send_elapsed)
    })));

    let mut receiver = TaskAbortGuard(Some(tokio::spawn(async move {
        let mut received = 0usize;
        while received < bytes {
            let chunk = tokio::time::timeout(idle_timeout, recv_stream.recv())
                .await
                .map_err(|_| EchoTaskErr::Timeout("echo_recv_idle"))?
                .map_err(|e| EchoTaskErr::Io(sanitize_error_text(&e.to_string())))?;
            if chunk.is_empty() {
                return Err(EchoTaskErr::TruncatedBody {
                    received: received as u64,
                    expected: bytes as u64,
                });
            }
            let valid_len = chunk.len().min(bytes - received);
            for (i, &actual) in chunk[..valid_len].iter().enumerate() {
                let pos = (received + i) as u64;
                let expected = echo_pattern_byte(pos);
                if actual != expected {
                    return Err(EchoTaskErr::Io(format!(
                        "echo payload mismatch at byte offset {pos}"
                    )));
                }
            }
            if chunk.len() > bytes - received {
                return Err(EchoTaskErr::ExcessBody {
                    received: (received as u64).saturating_add(chunk.len() as u64),
                    expected: bytes as u64,
                });
            }
            received += chunk.len();
        }
        let transfer_elapsed = t0.elapsed();
        let eof_verified = if supports_half_close {
            let tail = tokio::time::timeout(idle_timeout, recv_stream.recv())
                .await
                .map_err(|_| EchoTaskErr::Timeout("echo_recv_eof"))?
                .map_err(|e| EchoTaskErr::Io(sanitize_error_text(&e.to_string())))?;
            if !tail.is_empty() {
                return Err(EchoTaskErr::ExcessBody {
                    received: (bytes as u64).saturating_add(tail.len() as u64),
                    expected: bytes as u64,
                });
            }
            true
        } else {
            // Non-half-close transport cannot signal write-side FIN without closing the stream.
            // Still probe briefly for an immediate separate trailing excess chunk (or early remote
            // EOF / I/O error), and ONLY mark EOF verified if the peer explicitly sent EOF.
            let probe_budget = ECHO_NO_HALF_CLOSE_TAIL_PROBE.min(idle_timeout);
            match tokio::time::timeout(probe_budget, recv_stream.recv()).await {
                Ok(Ok(tail)) if tail.is_empty() => true,
                Ok(Ok(tail)) => {
                    return Err(EchoTaskErr::ExcessBody {
                        received: (bytes as u64).saturating_add(tail.len() as u64),
                        expected: bytes as u64,
                    });
                }
                Ok(Err(e)) => {
                    return Err(EchoTaskErr::Io(sanitize_error_text(&e.to_string())));
                }
                Err(_) => false,
            }
        };
        Ok::<(usize, Duration, bool), EchoTaskErr>((received, transfer_elapsed, eof_verified))
    })));

    let mut up_result: Option<std::result::Result<Duration, EchoTaskErr>> = None;
    let mut down_result: Option<std::result::Result<(usize, Duration, bool), EchoTaskErr>> = None;
    let mut abort_outcome: Option<DirectionOutcome> = None;

    let deadline = tokio::time::sleep(timeouts.overall_deadline);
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
                    phase: "echo_transfer_deadline".into(),
                });
                break;
            }
            res = async { sender.0.as_mut().expect("sender present").await }, if up_result.is_none() => {
                sender.0 = None;
                let inner = res.unwrap_or_else(|e| Err(EchoTaskErr::Io(format_join_error("echo upload", &e))));
                let failed = inner.is_err();
                up_result = Some(inner);
                if failed {
                    break;
                }
            }
            res = async { receiver.0.as_mut().expect("receiver present").await }, if down_result.is_none() => {
                receiver.0 = None;
                let inner = res.unwrap_or_else(|e| Err(EchoTaskErr::Io(format_join_error("echo download", &e))));
                let failed = inner.is_err();
                down_result = Some(inner);
                if failed {
                    break;
                }
            }
        }
    }

    // ALWAYS abort & await any unfinished background task and close/reset the stream within a
    // single finite CLEANUP_BUDGET so ZERO background transfer or stuck reset can hang (§9.1).
    let had_abort = abort_outcome.is_some()
        || up_result.as_ref().is_some_and(|r| r.is_err())
        || down_result.as_ref().is_some_and(|r| r.is_err());

    let cleanup_deadline = tokio::time::Instant::now() + CLEANUP_BUDGET;
    if had_abort {
        if up_result.is_none()
            && let Some(err) = sender
                .abort_and_await_until("echo sender", cleanup_deadline)
                .await
                .err_message()
        {
            push_unique_cleanup_error(&mut cleanup_errors, format!("echo: {err}"));
        }
        if down_result.is_none()
            && let Some(err) = receiver
                .abort_and_await_until("echo receiver", cleanup_deadline)
                .await
                .err_message()
        {
            push_unique_cleanup_error(&mut cleanup_errors, format!("echo: {err}"));
        }
        if let Some(err) =
            bounded_stream_cleanup(stream.as_ref().as_ref(), false, cleanup_deadline).await
        {
            push_unique_cleanup_error(&mut cleanup_errors, format!("echo: {err}"));
        }
    } else {
        let stream_res = bounded_stream_cleanup_with_cancel(
            stream.as_ref().as_ref(),
            true,
            cleanup_deadline,
            Some(cancel),
        )
        .await;
        cancelled_during_cleanup |= stream_res.cancelled;
        extend_unique_cleanup_errors(&mut cleanup_errors, Some("echo"), stream_res.errors);
    }

    let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
    let (estimated_wire_bytes, overhead_percent) =
        estimate_protocol_overhead(bytes, overhead_transport);

    let (
        upload_outcome,
        upload_transport_mbps,
        upload_mbps,
        upload_duration_ms,
        confirmed_up,
        echo_eof_verified,
    ) = match (&abort_outcome, &up_result, &down_result) {
        (Some(ab), _, _) => (ab.clone(), None, None, None, None, false),
        (None, Some(Ok(send_elapsed)), Some(Ok((recv_n, total_elapsed, eof_verified))))
            if *recv_n == bytes =>
        {
            // Transport estimate = local send time; confirmed upload = full echo round-trip
            // ONLY when exact byte count AND exact byte-by-offset payload matched AND remote EOF
            // was verified with zero excess tail bytes.
            (
                DirectionOutcome::Ok,
                Some(compute_mbps(bytes as u64, *send_elapsed)),
                Some(compute_mbps(bytes as u64, *total_elapsed)),
                Some(total_elapsed.as_secs_f64() * 1000.0),
                eof_verified.then_some(bytes as u64),
                *eof_verified,
            )
        }
        (None, Some(Err(e)), _) => (e.clone().into_outcome(), None, None, None, None, false),
        (None, _, Some(Err(e))) => (e.clone().into_outcome(), None, None, None, None, false),
        (None, _, Some(Ok((recv_n, _, _)))) if *recv_n > bytes => (
            DirectionOutcome::ExcessBody {
                received: *recv_n as u64,
                expected: bytes as u64,
            },
            None,
            None,
            None,
            None,
            false,
        ),
        (None, _, Some(Ok((recv_n, _, _)))) => (
            DirectionOutcome::TruncatedBody {
                received: *recv_n as u64,
                expected: bytes as u64,
            },
            None,
            None,
            None,
            None,
            false,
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
            false,
        ),
    };

    let (download_outcome, download_mbps, download_duration_ms, confirmed_down) =
        match (&abort_outcome, &down_result) {
            (Some(ab), _) => (ab.clone(), None, None, 0u64),
            (None, Some(Ok((recv_n, total_elapsed, _)))) if *recv_n == bytes => (
                DirectionOutcome::Ok,
                Some(compute_mbps(*recv_n as u64, *total_elapsed)),
                Some(total_elapsed.as_secs_f64() * 1000.0),
                *recv_n as u64,
            ),
            (None, Some(Ok((recv_n, _, _)))) if *recv_n > bytes => (
                DirectionOutcome::ExcessBody {
                    received: *recv_n as u64,
                    expected: bytes as u64,
                },
                None,
                None,
                0u64,
            ),
            (None, Some(Ok((recv_n, _, _)))) => (
                DirectionOutcome::TruncatedBody {
                    received: *recv_n as u64,
                    expected: bytes as u64,
                },
                None,
                None,
                0u64,
            ),
            (None, Some(Err(e))) => (e.clone().into_outcome(), None, None, 0u64),
            (None, None) => (DirectionOutcome::Cancelled, None, None, 0u64),
        };

    let status =
        if matches!(abort_outcome, Some(DirectionOutcome::Cancelled)) || cancelled_during_cleanup {
            RunStatus::Cancelled
        } else if upload_outcome.is_ok() && download_outcome.is_ok() && cleanup_errors.is_empty() {
            RunStatus::Complete
        } else {
            RunStatus::CompletedWithErrors
        };

    let upload_written_bytes = written_up.load(Ordering::SeqCst);
    let (upload_mbps_source, upload_attestation_note) =
        if upload_outcome.is_ok() && download_outcome.is_ok() && upload_mbps.is_some() {
            if echo_eof_verified {
                (Some(UploadMbpsSource::EchoConfirmed), None)
            } else {
                (
                    Some(UploadMbpsSource::EchoUnverifiedEof),
                    Some(NOTE_ECHO_UNVERIFIED_EOF.to_string()),
                )
            }
        } else {
            (None, None)
        };
    let upload_stage = if upload_outcome.is_ok() {
        Some("complete".to_string())
    } else if matches!(abort_outcome, Some(DirectionOutcome::Cancelled)) {
        Some("cancelled".to_string())
    } else if matches!(abort_outcome, Some(DirectionOutcome::Timeout { .. })) {
        Some("echo_transfer_deadline".to_string())
    } else {
        Some("echo_transfer".to_string())
    };

    Ok(SpeedtestReport {
        schema_version: 2,
        report_kind: REPORT_KIND_CLI_SPEEDTEST.to_string(),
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
        upload_written_bytes,
        upload_mbps_source,
        upload_attestation_note,
        upload_stage,
        confirmed_upload_bytes: confirmed_up,
        confirmed_download_bytes: confirmed_down,
        upload_outcome,
        download_outcome,
        estimated_wire_bytes,
        overhead_percent,
        cleanup_errors,
    })
}

// ============================================================================
// Strict HTTP/HTTPS Benchmark (Verified TLS, Status, Length & POST Confirm)
// ============================================================================

struct HttpPostResult {
    outcome: DirectionOutcome,
    mbps: Option<f64>,
    transport_mbps: Option<f64>,
    duration_ms: Option<f64>,
    written_bytes: u64,
    mbps_source: Option<UploadMbpsSource>,
    attestation_note: Option<String>,
    stage: Option<String>,
    confirmed_bytes: Option<u64>,
    cleanup_errors: Vec<String>,
    cancelled_during_cleanup: bool,
}

#[allow(clippy::too_many_arguments)]
async fn write_slice_with_budget<W>(
    writer: &mut W,
    data: &[u8],
    timeouts: TransferTimeouts,
    deadline: tokio::time::Instant,
    cancel: &mut watch::Receiver<bool>,
    phase: &str,
    counter: Option<&AtomicU64>,
    progress: Option<&UploadProgressSignal>,
) -> std::result::Result<(), DirectionOutcome>
where
    W: AsyncWrite + Unpin,
{
    let mut off = 0usize;
    while off < data.len() {
        if *cancel.borrow() {
            return Err(DirectionOutcome::Cancelled);
        }
        let Some((step_timeout, hit_deadline)) = timeouts.step_budget(deadline) else {
            return Err(DirectionOutcome::Timeout {
                phase: format!("{phase}_deadline"),
            });
        };
        let step = tokio::select! {
            biased;
            _ = cancel.wait_for(|v| *v) => return Err(DirectionOutcome::Cancelled),
            r = tokio::time::timeout(step_timeout, writer.write(&data[off..])) => r,
        };
        match step {
            Ok(Ok(0)) => {
                return Err(DirectionOutcome::IoError {
                    reason: "unexpected zero-byte write on upload stream".into(),
                });
            }
            Ok(Ok(n)) => {
                off += n;
                if let Some(c) = counter {
                    c.fetch_add(n as u64, Ordering::SeqCst);
                }
                if let Some(p) = progress {
                    p.record_write();
                }
            }
            Ok(Err(e)) => {
                return Err(DirectionOutcome::IoError {
                    reason: sanitize_error_text(&e.to_string()),
                });
            }
            Err(_) => {
                let p = if hit_deadline {
                    format!("{phase}_deadline")
                } else {
                    phase.to_string()
                };
                return Err(DirectionOutcome::Timeout { phase: p });
            }
        }
    }
    Ok(())
}

/// Stream a POST `/__up` upload while CONCURRENTLY reading the server's HTTP response.
///
/// - Handles `1xx` interim responses transparently while streaming.
/// - On any early terminal refusal (`413`, `429`, `4xx/5xx`), immediately stops sending the body
///   and preserves exact HTTP status code, stage, and actually written bytes.
/// - Strictly parses `X-Confirmed-Bytes` without ever fabricating `confirmed_upload_bytes` on a
///   2xx response lacking server attestation.
async fn execute_http_post_upload(
    conn: SpeedtestStream,
    host: &str,
    bytes: usize,
    io_timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> HttpPostResult {
    let timeouts = TransferTimeouts::for_transfer(bytes, io_timeout);
    execute_http_post_upload_with_timeouts(conn, host, bytes, timeouts, cancel).await
}

async fn execute_http_post_upload_with_timeouts(
    conn: SpeedtestStream,
    host: &str,
    bytes: usize,
    timeouts: TransferTimeouts,
    cancel: &mut watch::Receiver<bool>,
) -> HttpPostResult {
    let deadline = tokio::time::Instant::now() + timeouts.overall_deadline;
    let header = format!(
        "POST /__up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {bytes}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
    );

    let (mut reader, mut writer, teardown) = conn.into_split();
    let mut read_cancel = cancel.clone();
    let mut write_cancel = cancel.clone();
    let mut send_err_rx = teardown.send_err_rx.clone();

    let upload_progress = Arc::new(UploadProgressSignal::with_bridge(&teardown.state));
    teardown
        .state
        .attach_upload_progress(Arc::clone(&upload_progress));

    let stage_cell = std::sync::Mutex::new("send_headers");
    let t0 = Instant::now();

    let mut write_done: Option<std::result::Result<Duration, DirectionOutcome>> = None;
    let mut response_done: Option<(ParsedHttpResponse, Duration)> = None;

    {
        let write_progress = Arc::clone(&upload_progress);
        let write_fut = async {
            let res: std::result::Result<Duration, DirectionOutcome> = async {
                write_slice_with_budget(
                    &mut writer,
                    header.as_bytes(),
                    timeouts,
                    deadline,
                    &mut write_cancel,
                    "send_headers",
                    None,
                    Some(write_progress.as_ref()),
                )
                .await?;

                *stage_cell.lock().unwrap_or_else(|e| e.into_inner()) = "send_body";
                let payload = vec![0x42u8; CHUNK_SIZE];
                let mut remaining = bytes;
                while remaining > 0 {
                    let n = remaining.min(CHUNK_SIZE);
                    write_slice_with_budget(
                        &mut writer,
                        &payload[..n],
                        timeouts,
                        deadline,
                        &mut write_cancel,
                        "send_body",
                        Some(&write_progress.written_body),
                        Some(write_progress.as_ref()),
                    )
                    .await?;
                    remaining -= n;
                }
                write_progress.mark_body_written();

                *stage_cell.lock().unwrap_or_else(|e| e.into_inner()) = "flush";
                loop {
                    if timeouts.step_budget(deadline).is_none() {
                        return Err(DirectionOutcome::Timeout {
                            phase: "flush_deadline".into(),
                        });
                    }
                    let rem_deadline =
                        deadline.saturating_duration_since(tokio::time::Instant::now());
                    let rem_idle = write_progress.remaining_idle_budget(timeouts.idle_timeout);
                    if rem_idle.is_zero() {
                        return Err(DirectionOutcome::Timeout {
                            phase: "flush".into(),
                        });
                    }
                    let hit_deadline = rem_deadline <= rem_idle;
                    let step_timeout = rem_idle.min(rem_deadline);
                    let step = tokio::select! {
                        biased;
                        _ = write_cancel.wait_for(|v| *v) => return Err(DirectionOutcome::Cancelled),
                        r = tokio::time::timeout(step_timeout, writer.flush()) => r,
                    };
                    match step {
                        Ok(Ok(())) => break,
                        Ok(Err(e)) => {
                            return Err(DirectionOutcome::IoError {
                                reason: sanitize_error_text(&e.to_string()),
                            });
                        }
                        Err(_) => {
                            if hit_deadline || tokio::time::Instant::now() >= deadline {
                                return Err(DirectionOutcome::Timeout {
                                    phase: "flush_deadline".into(),
                                });
                            }
                            if !write_progress
                                .remaining_idle_budget(timeouts.idle_timeout)
                                .is_zero()
                            {
                                continue;
                            }
                            return Err(DirectionOutcome::Timeout {
                                phase: "flush".into(),
                            });
                        }
                    }
                }
                write_progress.mark_writer_flushed();

                *stage_cell.lock().unwrap_or_else(|e| e.into_inner()) = "response_headers";
                Ok::<Duration, DirectionOutcome>(t0.elapsed())
            }
            .await;
            write_progress.mark_finished();
            res
        };
        let read_fut = read_strict_http_response_with_progress(
            &mut reader,
            ExpectedBodyLen::AnyComplete,
            timeouts,
            &mut read_cancel,
            Some(Arc::clone(&upload_progress)),
        );
        tokio::pin!(write_fut);
        tokio::pin!(read_fut);

        while write_done.is_none() || response_done.is_none() {
            tokio::select! {
                biased;
                resp = &mut read_fut, if response_done.is_none() => {
                    let resp_elapsed = t0.elapsed();
                    let is_ok = resp.outcome.is_ok();
                    response_done = Some((resp, resp_elapsed));
                    if !is_ok || write_done.is_some() {
                        // Early terminal refusal (413/429/4xx/5xx), transport error, or cancel:
                        // STOP sending the remaining POST body immediately!
                        break;
                    }
                }
                wres = &mut write_fut, if write_done.is_none() => {
                    let failed = wres.is_err();
                    let cancelled = matches!(wres, Err(DirectionOutcome::Cancelled));
                    write_done = Some(wres);
                    if failed {
                        // If the server sent an early HTTP refusal (e.g. 413/429) and closed the
                        // socket right away, give `read_fut` a brief bounded drain window so we
                        // preserve the exact HTTP status instead of masking it as BrokenPipe!
                        if response_done.is_none() && !cancelled {
                            let drain_grace = timeouts.idle_timeout.min(Duration::from_millis(500));
                            if let Ok(resp) = tokio::time::timeout(drain_grace, &mut read_fut).await {
                                response_done = Some((resp, t0.elapsed()));
                            }
                        }
                        break;
                    }
                    if response_done.is_some() {
                        break;
                    }
                }
                Ok(err_ref) = send_err_rx.wait_for(|e| e.is_some()), if write_done.is_some() && response_done.is_none() => {
                    let msg = err_ref
                        .clone()
                        .unwrap_or_else(|| "tunnel send failed".into());
                    drop(err_ref);
                    write_done = Some(Err(DirectionOutcome::IoError { reason: msg }));
                    let drain_grace = timeouts.idle_timeout.min(Duration::from_millis(500));
                    if let Ok(resp) = tokio::time::timeout(drain_grace, &mut read_fut).await {
                        response_done = Some((resp, t0.elapsed()));
                    }
                    break;
                }
            }
        }
    }

    let written_bytes = upload_progress.written_body();
    let stage_at_stop = *stage_cell.lock().unwrap_or_else(|e| e.into_inner());
    let transport_mbps = match &write_done {
        Some(Ok(elapsed)) if written_bytes == bytes as u64 => {
            Some(compute_mbps(written_bytes, *elapsed))
        }
        _ => None,
    };

    let mut result = match (write_done, response_done) {
        // Explicit HTTP status (e.g. early 413/429/4xx/5xx) ALWAYS takes precedence over a
        // concurrent write EPIPE/ECONNRESET caused by the server closing after rejecting!
        (_, Some((resp, _))) if matches!(resp.outcome, DirectionOutcome::HttpStatus { .. }) => {
            HttpPostResult {
                outcome: resp.outcome,
                mbps: None,
                transport_mbps,
                duration_ms: None,
                written_bytes,
                mbps_source: None,
                attestation_note: None,
                stage: Some(stage_at_stop.to_string()),
                confirmed_bytes: None,
                cleanup_errors: Vec::new(),
                cancelled_during_cleanup: false,
            }
        }
        // Clean complete body write + 2xx HTTP response: strictly classify X-Confirmed-Bytes and
        // require full body write AND bridge flush BEFORE final response headers (snapshotted at
        // final header parse, BEFORE reading response body) to promote to `ServerConfirmed`!
        (Some(Ok(write_elapsed)), Some((resp, resp_elapsed))) if resp.outcome.is_ok() => {
            let early_2xx = !resp
                .upload_snapshot_at_headers
                .is_some_and(|snap| snap.is_upload_flushed_before_headers(bytes as u64));
            let effective_elapsed = resp_elapsed.max(write_elapsed);
            match parse_confirmed_upload_bytes(resp.header_all("x-confirmed-bytes"), bytes as u64) {
                ConfirmedBytesHeader::Exact(_) | ConfirmedBytesHeader::Missing if early_2xx => {
                    HttpPostResult {
                        outcome: DirectionOutcome::Ok,
                        mbps: Some(compute_mbps(bytes as u64, effective_elapsed)),
                        transport_mbps,
                        duration_ms: Some(effective_elapsed.as_secs_f64() * 1000.0),
                        written_bytes,
                        mbps_source: Some(UploadMbpsSource::HttpResponse),
                        attestation_note: Some(NOTE_EARLY_2XX_BEFORE_BODY_COMPLETE.into()),
                        stage: Some("complete".into()),
                        confirmed_bytes: None,
                        cleanup_errors: Vec::new(),
                        cancelled_during_cleanup: false,
                    }
                }
                ConfirmedBytesHeader::Exact(confirmed) => HttpPostResult {
                    outcome: DirectionOutcome::Ok,
                    mbps: Some(compute_mbps(confirmed, effective_elapsed)),
                    transport_mbps,
                    duration_ms: Some(effective_elapsed.as_secs_f64() * 1000.0),
                    written_bytes,
                    mbps_source: Some(UploadMbpsSource::ServerConfirmed),
                    attestation_note: None,
                    stage: Some("complete".into()),
                    confirmed_bytes: Some(confirmed),
                    cleanup_errors: Vec::new(),
                    cancelled_during_cleanup: false,
                },
                ConfirmedBytesHeader::Missing => HttpPostResult {
                    outcome: DirectionOutcome::Ok,
                    mbps: Some(compute_mbps(bytes as u64, effective_elapsed)),
                    transport_mbps,
                    duration_ms: Some(effective_elapsed.as_secs_f64() * 1000.0),
                    written_bytes,
                    mbps_source: Some(UploadMbpsSource::HttpResponse),
                    attestation_note: Some(NOTE_2XX_WITHOUT_ATTESTED_BYTES.into()),
                    stage: Some("complete".into()),
                    confirmed_bytes: None,
                    cleanup_errors: Vec::new(),
                    cancelled_during_cleanup: false,
                },
                ConfirmedBytesHeader::Undercount {
                    confirmed,
                    expected,
                } => HttpPostResult {
                    outcome: DirectionOutcome::TruncatedBody {
                        received: confirmed,
                        expected,
                    },
                    mbps: None,
                    transport_mbps,
                    duration_ms: None,
                    written_bytes,
                    mbps_source: None,
                    attestation_note: Some(format!(
                        "server X-Confirmed-Bytes undercount ({confirmed}/{expected})"
                    )),
                    stage: Some("verify_confirmed_bytes".into()),
                    confirmed_bytes: Some(confirmed),
                    cleanup_errors: Vec::new(),
                    cancelled_during_cleanup: false,
                },
                ConfirmedBytesHeader::Overcount {
                    confirmed,
                    expected,
                } => HttpPostResult {
                    outcome: DirectionOutcome::ExcessBody {
                        received: confirmed,
                        expected,
                    },
                    mbps: None,
                    transport_mbps,
                    duration_ms: None,
                    written_bytes,
                    mbps_source: None,
                    attestation_note: Some(format!(
                        "server X-Confirmed-Bytes overcount ({confirmed}/{expected})"
                    )),
                    stage: Some("verify_confirmed_bytes".into()),
                    confirmed_bytes: None,
                    cleanup_errors: Vec::new(),
                    cancelled_during_cleanup: false,
                },
                ConfirmedBytesHeader::InvalidSyntax { .. } => HttpPostResult {
                    outcome: DirectionOutcome::MalformedHttp {
                        reason: "invalid X-Confirmed-Bytes header".into(),
                    },
                    mbps: None,
                    transport_mbps,
                    duration_ms: None,
                    written_bytes,
                    mbps_source: None,
                    attestation_note: None,
                    stage: Some("verify_confirmed_bytes".into()),
                    confirmed_bytes: None,
                    cleanup_errors: Vec::new(),
                    cancelled_during_cleanup: false,
                },
                ConfirmedBytesHeader::ConflictingDuplicate { .. } => HttpPostResult {
                    outcome: DirectionOutcome::MalformedHttp {
                        reason: "conflicting X-Confirmed-Bytes headers".into(),
                    },
                    mbps: None,
                    transport_mbps,
                    duration_ms: None,
                    written_bytes,
                    mbps_source: None,
                    attestation_note: None,
                    stage: Some("verify_confirmed_bytes".into()),
                    confirmed_bytes: None,
                    cleanup_errors: Vec::new(),
                    cancelled_during_cleanup: false,
                },
            }
        }
        // Writer failed (mid-body TCP reset, tunnel send error, timeout, cancel) without any HTTP
        // status refusal from server: preserve exact write error (NEVER guess an HTTP code!).
        (Some(Err(write_err)), Some((resp, _))) => {
            let outcome = if resp.outcome.is_ok() {
                match parse_confirmed_upload_bytes(
                    resp.header_all("x-confirmed-bytes"),
                    bytes as u64,
                ) {
                    ConfirmedBytesHeader::Undercount {
                        confirmed,
                        expected,
                    } => DirectionOutcome::TruncatedBody {
                        received: confirmed,
                        expected,
                    },
                    ConfirmedBytesHeader::Overcount {
                        confirmed,
                        expected,
                    } => DirectionOutcome::ExcessBody {
                        received: confirmed,
                        expected,
                    },
                    ConfirmedBytesHeader::InvalidSyntax { .. } => DirectionOutcome::MalformedHttp {
                        reason: "invalid X-Confirmed-Bytes header".into(),
                    },
                    ConfirmedBytesHeader::ConflictingDuplicate { .. } => {
                        DirectionOutcome::MalformedHttp {
                            reason: "conflicting X-Confirmed-Bytes headers".into(),
                        }
                    }
                    _ => write_err,
                }
            } else {
                write_err
            };
            HttpPostResult {
                outcome,
                mbps: None,
                transport_mbps: None,
                duration_ms: None,
                written_bytes,
                mbps_source: None,
                attestation_note: None,
                stage: Some(stage_at_stop.to_string()),
                confirmed_bytes: None,
                cleanup_errors: Vec::new(),
                cancelled_during_cleanup: false,
            }
        }
        (Some(Err(write_err)), None) => HttpPostResult {
            outcome: write_err,
            mbps: None,
            transport_mbps: None,
            duration_ms: None,
            written_bytes,
            mbps_source: None,
            attestation_note: None,
            stage: Some(stage_at_stop.to_string()),
            confirmed_bytes: None,
            cleanup_errors: Vec::new(),
            cancelled_during_cleanup: false,
        },
        // Reader terminated with error/cancel/timeout (either after write succeeded or while
        // streaming body, e.g. mid-body TCP reset seen by recv first).
        (_, Some((resp, _))) => HttpPostResult {
            outcome: resp.outcome,
            mbps: None,
            transport_mbps,
            duration_ms: None,
            written_bytes,
            mbps_source: None,
            attestation_note: None,
            stage: Some(stage_at_stop.to_string()),
            confirmed_bytes: None,
            cleanup_errors: Vec::new(),
            cancelled_during_cleanup: false,
        },
        (Some(Ok(_)), None) | (None, None) => HttpPostResult {
            outcome: DirectionOutcome::IoError {
                reason: "upload terminated without HTTP response".into(),
            },
            mbps: None,
            transport_mbps,
            duration_ms: None,
            written_bytes,
            mbps_source: None,
            attestation_note: None,
            stage: Some(stage_at_stop.to_string()),
            confirmed_bytes: None,
            cleanup_errors: Vec::new(),
            cancelled_during_cleanup: false,
        },
    };

    let clean = result.outcome.is_ok();
    let cleanup_deadline = tokio::time::Instant::now() + CLEANUP_BUDGET;
    let mut teardown_clean = clean;
    let mut post_cleanup_errors: Vec<String> = Vec::new();
    let mut cancelled_during_cleanup = false;
    if clean {
        if *cancel.borrow() {
            teardown_clean = false;
            cancelled_during_cleanup = true;
            push_unique_cleanup_error(
                &mut post_cleanup_errors,
                "POST writer shutdown cancelled during cleanup".into(),
            );
        } else {
            let shutdown_budget = cleanup_deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(BRIDGE_CLEAN_CLOSE_GRACE);
            if shutdown_budget.is_zero() {
                teardown_clean = false;
                push_unique_cleanup_error(
                    &mut post_cleanup_errors,
                    "writer shutdown skipped: cleanup budget exhausted".into(),
                );
            } else {
                let step = tokio::select! {
                    biased;
                    _ = cancel.wait_for(|v| *v) => None,
                    r = tokio::time::timeout(shutdown_budget, writer.shutdown()) => Some(r),
                };
                match step {
                    Some(Ok(Ok(()))) => {}
                    Some(Ok(Err(e))) => {
                        teardown_clean = false;
                        push_unique_cleanup_error(
                            &mut post_cleanup_errors,
                            format!(
                                "writer shutdown failed during cleanup: {}",
                                sanitize_error_text(&e.to_string())
                            ),
                        );
                    }
                    Some(Err(_)) => {
                        teardown_clean = false;
                        push_unique_cleanup_error(
                            &mut post_cleanup_errors,
                            "writer shutdown timed out within cleanup budget".into(),
                        );
                    }
                    None => {
                        teardown_clean = false;
                        cancelled_during_cleanup = true;
                        push_unique_cleanup_error(
                            &mut post_cleanup_errors,
                            "writer shutdown cancelled during cleanup".into(),
                        );
                    }
                }
            }
        }
        for msg in &post_cleanup_errors {
            tracing::debug!("speedtest POST cleanup warning: {msg}");
        }
    }
    if !teardown_clean {
        teardown.state.signal_abort();
    }
    drop(writer);
    drop(reader);
    let teardown_res = teardown
        .finish_until_with_cancel(
            teardown_clean,
            cleanup_deadline,
            if teardown_clean { Some(cancel) } else { None },
        )
        .await;
    cancelled_during_cleanup |= teardown_res.cancelled;
    extend_unique_cleanup_errors(&mut post_cleanup_errors, None, teardown_res.errors);
    result.cleanup_errors = post_cleanup_errors;
    result.cancelled_during_cleanup = cancelled_during_cleanup;
    result
}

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
    let mut cleanup_errors: Vec<String> = Vec::new();
    let mut cancelled_during_cleanup = false;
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
                Err(open_err) => {
                    extend_unique_cleanup_errors(
                        &mut cleanup_errors,
                        Some("rtt_probe"),
                        open_err.cleanup_errors,
                    );
                    rtt_fatal_outcome = Some(open_err.outcome);
                    break;
                }
            };
        let req =
            format!("GET /__down?bytes=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        if let Err(outcome) = conn
            .write_all_bounded(req.as_bytes(), io_timeout, cancel)
            .await
        {
            extend_unique_cleanup_errors(
                &mut cleanup_errors,
                Some("rtt_probe"),
                conn.finish(false).await,
            );
            rtt_fatal_outcome = Some(outcome);
            break;
        }
        if let Err(outcome) = conn.flush_bounded(io_timeout, cancel).await {
            extend_unique_cleanup_errors(
                &mut cleanup_errors,
                Some("rtt_probe"),
                conn.finish(false).await,
            );
            rtt_fatal_outcome = Some(outcome);
            break;
        }
        let resp = conn
            .read_http(ExpectedBodyLen::Exact(1), io_timeout, cancel)
            .await;
        let ok = resp.outcome.is_ok();
        let fin = conn
            .finish_with_cancel(ok, if ok { Some(cancel) } else { None })
            .await;
        extend_unique_cleanup_errors(&mut cleanup_errors, Some("rtt_probe"), fin.errors);
        if !ok {
            rtt_fatal_outcome = Some(resp.outcome);
            break;
        }
        if fin.cancelled {
            rtt_fatal_outcome = Some(DirectionOutcome::Cancelled);
            break;
        }
        rtt_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    if let Some(fatal) = rtt_fatal_outcome {
        let (estimated_wire_bytes, overhead_percent) =
            estimate_protocol_overhead(bytes, overhead_transport);
        let status = if matches!(fatal, DirectionOutcome::Cancelled) {
            RunStatus::Cancelled
        } else if matches!(fatal, DirectionOutcome::HttpStatus { code: 429, .. }) {
            RunStatus::Stopped
        } else {
            RunStatus::CompletedWithErrors
        };
        return Ok(SpeedtestReport {
            schema_version: 2,
            report_kind: REPORT_KIND_CLI_SPEEDTEST.to_string(),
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
            upload_written_bytes: 0,
            upload_mbps_source: None,
            upload_attestation_note: None,
            upload_stage: Some("rtt_probe".into()),
            confirmed_upload_bytes: None,
            confirmed_download_bytes: 0,
            upload_outcome: fatal.clone(),
            download_outcome: fatal,
            estimated_wire_bytes,
            overhead_percent,
            cleanup_errors,
        });
    }

    // 2. Download via GET `/__down?bytes=<bytes>` with strict status + exact body verification.
    let (download_outcome, download_mbps, download_duration_ms, confirmed_download_bytes) = {
        match SpeedtestStream::open(tunnel, host, port, use_tls, tls_cfg.clone(), io_timeout).await
        {
            Err(open_err) => {
                extend_unique_cleanup_errors(
                    &mut cleanup_errors,
                    Some("download"),
                    open_err.cleanup_errors,
                );
                (open_err.outcome, None, None, 0u64)
            }
            Ok(mut conn) => {
                let req = format!(
                    "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                );
                let t0 = Instant::now();
                let write_res = conn
                    .write_all_bounded(req.as_bytes(), io_timeout, cancel)
                    .await;
                if let Err(outcome) = write_res {
                    extend_unique_cleanup_errors(
                        &mut cleanup_errors,
                        Some("download"),
                        conn.finish(false).await,
                    );
                    (outcome, None, None, 0u64)
                } else if let Err(outcome) = conn.flush_bounded(io_timeout, cancel).await {
                    extend_unique_cleanup_errors(
                        &mut cleanup_errors,
                        Some("download"),
                        conn.finish(false).await,
                    );
                    (outcome, None, None, 0u64)
                } else {
                    let resp = conn
                        .read_http(ExpectedBodyLen::Exact(bytes as u64), io_timeout, cancel)
                        .await;
                    let elapsed = t0.elapsed();
                    let ok = resp.outcome.is_ok();
                    let fin = conn
                        .finish_with_cancel(ok, if ok { Some(cancel) } else { None })
                        .await;
                    cancelled_during_cleanup |= fin.cancelled;
                    extend_unique_cleanup_errors(&mut cleanup_errors, Some("download"), fin.errors);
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

    // 3. Upload via POST `/__up` — stream body concurrently while reading HTTP response!
    let post = if rate_limited {
        HttpPostResult {
            outcome: download_outcome.clone(),
            mbps: None,
            transport_mbps: None,
            duration_ms: None,
            written_bytes: 0,
            mbps_source: None,
            attestation_note: None,
            stage: Some("skipped_rate_limited".into()),
            confirmed_bytes: None,
            cleanup_errors: Vec::new(),
            cancelled_during_cleanup: false,
        }
    } else if cancelled_during_cleanup || *cancel.borrow() {
        HttpPostResult {
            outcome: DirectionOutcome::Cancelled,
            mbps: None,
            transport_mbps: None,
            duration_ms: None,
            written_bytes: 0,
            mbps_source: None,
            attestation_note: None,
            stage: Some("cancelled".into()),
            confirmed_bytes: None,
            cleanup_errors: Vec::new(),
            cancelled_during_cleanup: false,
        }
    } else {
        match SpeedtestStream::open(tunnel, host, port, use_tls, tls_cfg, io_timeout).await {
            Err(open_err) => HttpPostResult {
                outcome: open_err.outcome,
                mbps: None,
                transport_mbps: None,
                duration_ms: None,
                written_bytes: 0,
                mbps_source: None,
                attestation_note: None,
                stage: Some("open".into()),
                confirmed_bytes: None,
                cleanup_errors: open_err.cleanup_errors,
                cancelled_during_cleanup: false,
            },
            Ok(conn) => execute_http_post_upload(conn, host, bytes, io_timeout, cancel).await,
        }
    };
    cancelled_during_cleanup |= post.cancelled_during_cleanup;
    extend_unique_cleanup_errors(&mut cleanup_errors, Some("upload"), post.cleanup_errors);

    let (rtt_min_ms, rtt_avg_ms, rtt_max_ms, jitter_ms) = summarize_rtt(&rtt_samples);
    let (estimated_wire_bytes, overhead_percent) =
        estimate_protocol_overhead(bytes, overhead_transport);

    let status = if matches!(download_outcome, DirectionOutcome::Cancelled)
        || matches!(post.outcome, DirectionOutcome::Cancelled)
        || cancelled_during_cleanup
    {
        RunStatus::Cancelled
    } else if rate_limited || matches!(post.outcome, DirectionOutcome::HttpStatus { code: 429, .. })
    {
        RunStatus::Stopped
    } else if download_outcome.is_ok() && post.outcome.is_ok() && cleanup_errors.is_empty() {
        RunStatus::Complete
    } else {
        RunStatus::CompletedWithErrors
    };

    Ok(SpeedtestReport {
        schema_version: 2,
        report_kind: REPORT_KIND_CLI_SPEEDTEST.to_string(),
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
        upload_mbps: post.mbps,
        upload_transport_mbps: post.transport_mbps,
        download_mbps,
        upload_duration_ms: post.duration_ms,
        download_duration_ms,
        upload_written_bytes: post.written_bytes,
        upload_mbps_source: post.mbps_source,
        upload_attestation_note: post.attestation_note,
        upload_stage: post.stage,
        confirmed_upload_bytes: post.confirmed_bytes,
        confirmed_download_bytes,
        upload_outcome: post.outcome,
        download_outcome,
        estimated_wire_bytes,
        overhead_percent,
        cleanup_errors,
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
            let label = match report.upload_mbps_source {
                Some(UploadMbpsSource::HttpResponse) => report
                    .upload_attestation_note
                    .as_deref()
                    .unwrap_or(NOTE_2XX_WITHOUT_ATTESTED_BYTES),
                Some(UploadMbpsSource::EchoUnverifiedEof) => report
                    .upload_attestation_note
                    .as_deref()
                    .unwrap_or(NOTE_ECHO_UNVERIFIED_EOF),
                Some(UploadMbpsSource::EchoConfirmed) => "echo_confirmed",
                Some(UploadMbpsSource::ServerConfirmed) => "server_confirmed",
                None if report.confirmed_upload_bytes.is_some() => "unknown_source",
                None => "unconfirmed",
            };
            let _ = writeln!(out, "  upload:     {mbps:.2} Mbps ({ms:.2} ms, {label})");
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
    if !report.cleanup_errors.is_empty() {
        let _ = writeln!(out, "  cleanup:    {}", report.cleanup_errors.join("; "));
    }
    out
}

/// Return an error when the CLI measurement did not complete cleanly so `leshiy speedtest`
/// exits non-zero rather than silently masking failed runs.
pub(crate) fn ensure_cli_report_succeeded(report: &SpeedtestReport) -> Result<()> {
    match report.status {
        RunStatus::Complete => Ok(()),
        RunStatus::CompletedWithErrors | RunStatus::Stopped | RunStatus::Cancelled => {
            if report.cleanup_errors.is_empty() {
                anyhow::bail!(
                    "speedtest finished with status {:?} (download={:?}, upload={:?})",
                    report.status,
                    report.download_outcome,
                    report.upload_outcome
                )
            } else {
                anyhow::bail!(
                    "speedtest finished with status {:?} (download={:?}, upload={:?}, cleanup={:?})",
                    report.status,
                    report.download_outcome,
                    report.upload_outcome,
                    report.cleanup_errors
                )
            }
        }
    }
}

/// Execute `leshiy speedtest`.
pub async fn run(opts: SpeedtestOpts<'_>) -> Result<()> {
    let report = run_benchmark(&opts).await?;
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_table(&report));
    }
    ensure_cli_report_succeeded(&report)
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
                written_bytes: Some(1024),
                mbps_source: Some(UploadMbpsSource::ServerConfirmed),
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
                written_bytes: Some(65_536),
                mbps_source: None,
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

    #[test]
    fn sanitize_error_text_handles_multibyte_utf8_without_panicking() {
        // 1 ASCII byte + 90 Cyrillic chars (2 bytes each = 181 bytes): byte 160 splits a Cyrillic char!
        let ru = format!("x{}", "ошибка_соединения_".repeat(12));
        let sanitized = sanitize_error_text(&ru);
        assert!(sanitized.len() <= 160);
        assert!(sanitized.is_char_boundary(sanitized.len()));

        // 4-byte emoji straddling byte 160
        let emoji = format!("{}🚀{}", "a".repeat(158), "b".repeat(20));
        let sanitized_emoji = sanitize_error_text(&emoji);
        assert!(sanitized_emoji.len() <= 160);
        assert_eq!(sanitized_emoji, "a".repeat(158));

        // Multibyte prefix followed by redacted secret
        let secret_ru = format!(
            "сбой подключения leshiy://secret?pbk=abc {}",
            "я".repeat(100)
        );
        let sanitized_secret = sanitize_error_text(&secret_ru);
        assert!(sanitized_secret.ends_with("<redacted>"));
        assert!(!sanitized_secret.contains("secret"));
    }

    #[test]
    fn mux_overhead_uses_actual_five_byte_frame_header() {
        let encoded_empty = leshiy_core::frame::Frame {
            stream_id: 1,
            ftype: leshiy_core::frame::FrameType::Data as u8,
            payload: Bytes::new(),
        }
        .encode();
        assert_eq!(encoded_empty.len(), 5);

        let payload = 1_048_576usize;
        let chunks = (payload as u64).div_ceil(leshiy_core::frame::MAX_FRAME_PAYLOAD as u64);
        let expected_wire_tcp = payload as u64 + chunks * (5 + 22 + 54) + 512;
        let (wire_tcp, _) = estimate_protocol_overhead(payload, SpeedtestTransport::Tcp);
        assert_eq!(
            wire_tcp, expected_wire_tcp,
            "TCP overhead must use 5-byte Frame::encode header, not 9 bytes"
        );

        let chunks_mp = (payload as u64).div_ceil(2048);
        let expected_wire_mp =
            payload as u64 + chunks_mp * (5 + 22 + 54) + (payload as u64 / 14_336 + 1) * 600;
        let (wire_mp, _) = estimate_protocol_overhead(payload, SpeedtestTransport::MicroPool);
        assert_eq!(
            wire_mp, expected_wire_mp,
            "MicroPool overhead must use 5-byte Frame::encode header, not 9 bytes"
        );
    }

    #[tokio::test]
    async fn strict_http_parser_m9_hardening_guards() {
        // 1. Header > 64 KiB even when terminated by \r\n\r\n MUST be rejected!
        let mut oversized = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Pad: ".to_vec();
        oversized.extend(std::iter::repeat_n(b'a', MAX_HTTP_HEADER_BYTES));
        oversized.extend_from_slice(b"\r\n\r\n");
        let r_big = parse_one_http_response(&oversized, ExpectedBodyLen::AnyComplete).await;
        assert!(
            matches!(r_big.outcome, DirectionOutcome::MalformedHttp { .. }),
            "headers > 64 KiB must be rejected, got {:?}",
            r_big.outcome
        );

        // Exact <= 64 KiB header MUST still succeed.
        let prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let pad_len = MAX_HTTP_HEADER_BYTES - prefix.len() - suffix.len();
        let mut exact_max = Vec::with_capacity(MAX_HTTP_HEADER_BYTES + 2);
        exact_max.extend_from_slice(prefix);
        exact_max.extend(std::iter::repeat_n(b'b', pad_len));
        exact_max.extend_from_slice(suffix);
        exact_max.extend_from_slice(b"ok");
        let r_exact = parse_one_http_response(&exact_max, ExpectedBodyLen::Exact(2)).await;
        assert_eq!(r_exact.outcome, DirectionOutcome::Ok);
        assert_eq!(r_exact.body_bytes, 2);

        // 2. RFC 9112 §6.3 smuggling guard: BOTH Transfer-Encoding AND Content-Length rejected!
        let smuggled = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ExpectedBodyLen::Exact(5),
        )
        .await;
        assert!(
            matches!(smuggled.outcome, DirectionOutcome::MalformedHttp { .. }),
            "TE + CL must be rejected, got {:?}",
            smuggled.outcome
        );

        // 3. Transfer-Encoding token checks: chunked must be the FINAL token (not substring).
        for bad_te in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .as_slice(),
        ] {
            let r = parse_one_http_response(bad_te, ExpectedBodyLen::Exact(5)).await;
            assert!(
                matches!(r.outcome, DirectionOutcome::MalformedHttp { .. }),
                "invalid TE must be rejected, got {:?}",
                r.outcome
            );
        }

        // Valid Transfer-Encoding where chunked is the final token succeeds.
        let te_final = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ExpectedBodyLen::Exact(5),
        )
        .await;
        assert_eq!(te_final.outcome, DirectionOutcome::Ok);
        assert_eq!(te_final.body_bytes, 5);

        // 4. 204 No Content MUST return zero-length immediately without reading payload / waiting EOF!
        let (mut w204, mut r204) = tokio::io::duplex(256);
        w204.write_all(b"HTTP/1.1 204 No Content\r\nX-Confirmed-Bytes: 1024\r\n\r\n")
            .await
            .unwrap();
        // Deliberately keep `w204` open (no EOF)!
        let (_tx, mut cancel) = watch::channel(false);
        let resp_204 = read_strict_http_response(
            &mut r204,
            ExpectedBodyLen::AnyComplete,
            Duration::from_millis(100),
            &mut cancel,
        )
        .await;
        assert_eq!(resp_204.status_code, 204);
        assert_eq!(resp_204.body_bytes, 0);
        assert_eq!(resp_204.outcome, DirectionOutcome::Ok);
        drop(w204);

        // 204 No Content when Exact(10) expected -> TruncatedBody { received: 0, expected: 10 }
        let resp_204_exact = parse_one_http_response(
            b"HTTP/1.1 204 No Content\r\n\r\n",
            ExpectedBodyLen::Exact(10),
        )
        .await;
        assert_eq!(
            resp_204_exact.outcome,
            DirectionOutcome::TruncatedBody {
                received: 0,
                expected: 10
            }
        );

        // 5. Distinguish declared Content-Length from actually received bytes!
        let cl_mismatch_under = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n",
            ExpectedBodyLen::Exact(1000),
        )
        .await;
        assert_eq!(cl_mismatch_under.declared_content_length, Some(500));
        assert_eq!(cl_mismatch_under.body_bytes, 0);
        assert_eq!(
            cl_mismatch_under.outcome,
            DirectionOutcome::ContentLengthMismatch {
                declared: 500,
                expected: 1000,
                received: 0,
            }
        );

        let cl_mismatch_over = parse_one_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n0123456789",
            ExpectedBodyLen::Exact(1000),
        )
        .await;
        assert_eq!(cl_mismatch_over.declared_content_length, Some(2000));
        assert_eq!(cl_mismatch_over.body_bytes, 10);
        assert_eq!(
            cl_mismatch_over.outcome,
            DirectionOutcome::ContentLengthMismatch {
                declared: 2000,
                expected: 1000,
                received: 10,
            }
        );
    }

    #[tokio::test]
    async fn slow_drip_http_response_is_terminated_by_overall_deadline() {
        let (mut w, mut r) = tokio::io::duplex(256);
        let drip = tokio::spawn(async move {
            let _ = w
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n")
                .await;
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(12)).await;
                if w.write_all(b"x").await.is_err() {
                    break;
                }
            }
        });
        let (_tx, mut cancel) = watch::channel(false);
        // Each byte arrives every 12ms (< 45ms idle timeout), total would take ~480ms,
        // so overall deadline (4x 45ms = 180ms) MUST terminate this slow drip!
        let resp = read_strict_http_response(
            &mut r,
            ExpectedBodyLen::Exact(40),
            Duration::from_millis(45),
            &mut cancel,
        )
        .await;
        drip.abort();
        assert!(
            matches!(resp.outcome, DirectionOutcome::Timeout { .. }),
            "slow drip must hit overall transfer deadline instead of completing/hanging, got {:?}",
            resp.outcome
        );
    }

    #[tokio::test]
    async fn dual_timeouts_allow_healthy_long_transfer_and_size_64mib_headroom() {
        // 64 MiB transfer MUST NOT be killed by a flat 30s timeout.
        let t64 = TransferTimeouts::for_transfer(64 * 1024 * 1024, STREAM_IO_TIMEOUT);
        assert_eq!(t64.idle_timeout, STREAM_IO_TIMEOUT);
        assert!(
            t64.overall_deadline >= Duration::from_secs(300),
            "64 MiB transfer deadline must exceed 300s, got {:?}",
            t64.overall_deadline
        );

        // Healthy transfer taking ~90ms total (> 55ms idle_timeout, < 220ms overall_deadline)
        // MUST succeed in echo mode instead of dying at the single idle_timeout!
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
                        if n > 32 {
                            // Drip back in 4 slices spaced 20ms apart (~80ms total, < 55ms per step).
                            let mut off = 0;
                            let step = (n / 4).max(1);
                            while off < n {
                                let end = (off + step).min(n);
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                if s.write_all(&buf[off..end]).await.is_err() {
                                    return;
                                }
                                off = end;
                            }
                        } else if s.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let tunnel = DirectLoopbackTunnel {
            kind: Some(TransportKind::Tcp),
        };
        let (_tx, mut cancel) = watch::channel(false);
        let report = benchmark_over_echo_with_options(
            &tunnel,
            &delay_addr,
            4096,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://test#<redacted>",
            Duration::from_millis(60), // idle=60ms, overall_deadline=240ms
            &mut cancel,
        )
        .await
        .unwrap();
        delay_task.abort();

        assert_eq!(report.status, RunStatus::Complete);
        assert_eq!(report.download_outcome, DirectionOutcome::Ok);
        assert_eq!(report.upload_outcome, DirectionOutcome::Ok);
        assert!(
            report.download_duration_ms.unwrap() >= 70.0,
            "transfer should exceed single idle_timeout (~80ms total) and still succeed"
        );
    }

    #[test]
    fn cli_speedtest_report_v2_roundtrips_and_unknown_versions_rejected() {
        let cli_report = SpeedtestReport {
            schema_version: 2,
            report_kind: REPORT_KIND_CLI_SPEEDTEST.into(),
            status: RunStatus::Complete,
            target_uri_redacted: "leshiy://127.0.0.1:443#<redacted>".into(),
            requested_transport: "auto".into(),
            transport: "tcp".into(),
            transport_source: "negotiated".into(),
            payload_bytes: 1_048_576,
            handshake_ms: 12.5,
            rtt_min_ms: 10.0,
            rtt_avg_ms: 11.0,
            rtt_max_ms: 12.0,
            jitter_ms: 1.0,
            upload_mbps: Some(50.0),
            upload_transport_mbps: Some(80.0),
            download_mbps: Some(100.0),
            upload_duration_ms: Some(167.7),
            download_duration_ms: Some(83.8),
            upload_written_bytes: 1_048_576,
            upload_mbps_source: Some(UploadMbpsSource::ServerConfirmed),
            upload_attestation_note: None,
            upload_stage: Some("complete".into()),
            confirmed_upload_bytes: Some(1_048_576),
            confirmed_download_bytes: 1_048_576,
            upload_outcome: DirectionOutcome::Ok,
            download_outcome: DirectionOutcome::Ok,
            estimated_wire_bytes: 1_054_353,
            overhead_percent: 0.55,
            cleanup_errors: Vec::new(),
        };
        let json = serde_json::to_string_pretty(&cli_report).unwrap();
        let parsed = parse_measurement_report(&json).expect("CLI v2 JSON must parse");
        assert_eq!(
            parsed,
            ParsedMeasurementReport::CliV2(Box::new(cli_report.clone()))
        );

        // Legacy CLI v2 JSON without `report_kind` must also round-trip cleanly.
        let mut legacy_val: serde_json::Value = serde_json::from_str(&json).unwrap();
        legacy_val.as_object_mut().unwrap().remove("report_kind");
        let legacy_parsed = parse_measurement_report(&legacy_val.to_string())
            .expect("legacy CLI v2 JSON without report_kind must parse");
        assert_eq!(
            legacy_parsed,
            ParsedMeasurementReport::CliV2(Box::new(cli_report.clone()))
        );

        // Series MeasurementReportV2 round-trips cleanly (both with and without `report_kind`).
        let series = MeasurementReportV2 {
            schema_version: 2,
            report_kind: REPORT_KIND_SERIES_MEASUREMENT.into(),
            status: RunStatus::Complete,
            build_version: "2.0.0".into(),
            mode: "lab".into(),
            node_label: "vps-lab".into(),
            network_label: "isp-lab".into(),
            transport_label: "tcp".into(),
            transport_source: TransportLabelSource::Negotiated,
            applied_mtu: 1340,
            reconnect_count: 0,
            route_changed: false,
            groups: vec![MeasurementGroupV2 {
                name: "quick".into(),
                direction: "down".into(),
                volume_mode: GroupVolumeMode::SameTotalVolume,
                planned_connections: 1,
                started_connections: 1,
                succeeded_connections: 1,
                group_duration_ms: 100.0,
                aggregate_mbps: Some(80.0),
                confirmed_total_bytes: 1_048_576,
                probe_started_ms: Some(0.0),
                probe_finished_ms: Some(100.0),
                connections: vec![ConnectionMeasurement {
                    conn_index: 0,
                    confirmed_bytes: 1_048_576,
                    duration_ms: 100.0,
                    mbps: Some(80.0),
                    outcome: DirectionOutcome::Ok,
                    written_bytes: Some(1_048_576),
                    mbps_source: Some(UploadMbpsSource::ServerConfirmed),
                }],
            }],
        };
        let series_json = serde_json::to_string_pretty(&series).unwrap();
        assert_eq!(
            parse_measurement_report(&series_json).unwrap(),
            ParsedMeasurementReport::V2(Box::new(series.clone()))
        );
        let mut legacy_series_val: serde_json::Value = serde_json::from_str(&series_json).unwrap();
        legacy_series_val
            .as_object_mut()
            .unwrap()
            .remove("report_kind");
        assert_eq!(
            parse_measurement_report(&legacy_series_val.to_string()).unwrap(),
            ParsedMeasurementReport::V2(Box::new(series))
        );

        for invalid in [
            r#"{"schema_version": 99}"#,
            r#"{"schema_version": 0}"#,
            r#"{"schema_version": "2.0-bogus"}"#,
            r#"{"schema_version": 2, "report_kind": "unknown_kind"}"#,
            r#"{"schema_version": 2, "unrelated": true}"#,
            r#"{"version": "3.0", "status": "complete"}"#,
            r#"{}"#,
        ] {
            assert!(
                parse_measurement_report(invalid).is_err(),
                "invalid/unknown report JSON must be rejected: {invalid}"
            );
        }

        // CLI status signaling: Complete succeeds, any failure/stop/cancel returns Err.
        assert!(ensure_cli_report_succeeded(&cli_report).is_ok());
        for bad_status in [
            RunStatus::CompletedWithErrors,
            RunStatus::Stopped,
            RunStatus::Cancelled,
        ] {
            let mut failed = cli_report.clone();
            failed.status = bad_status;
            assert!(
                ensure_cli_report_succeeded(&failed).is_err(),
                "CLI must signal error on status {bad_status:?}"
            );
        }
    }

    #[test]
    fn classify_status_validates_planned_started_and_nonempty_connections() {
        let base_conn = ConnectionMeasurement {
            conn_index: 0,
            confirmed_bytes: 1024,
            duration_ms: 10.0,
            mbps: Some(10.0),
            outcome: DirectionOutcome::Ok,
            written_bytes: Some(1024),
            mbps_source: Some(UploadMbpsSource::ServerConfirmed),
        };
        let empty_conns = MeasurementGroupV2 {
            name: "empty".into(),
            direction: "up".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 2,
            started_connections: 2,
            succeeded_connections: 2,
            group_duration_ms: 10.0,
            aggregate_mbps: Some(10.0),
            confirmed_total_bytes: 2048,
            probe_started_ms: None,
            probe_finished_ms: None,
            connections: vec![],
        };
        assert_eq!(
            MeasurementReportV2::classify_status(&[empty_conns], false, false),
            RunStatus::CompletedWithErrors,
            "empty connections vector must NOT pass .all()!"
        );

        let started_mismatch = MeasurementGroupV2 {
            name: "started-mismatch".into(),
            direction: "up".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 2,
            started_connections: 1,
            succeeded_connections: 2,
            group_duration_ms: 10.0,
            aggregate_mbps: Some(10.0),
            confirmed_total_bytes: 2048,
            probe_started_ms: None,
            probe_finished_ms: None,
            connections: vec![base_conn.clone(), base_conn.clone()],
        };
        assert_eq!(
            MeasurementReportV2::classify_status(&[started_mismatch], false, false),
            RunStatus::CompletedWithErrors,
            "started_connections != planned_connections must NOT be Complete"
        );

        let len_mismatch = MeasurementGroupV2 {
            name: "len-mismatch".into(),
            direction: "up".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 2,
            started_connections: 2,
            succeeded_connections: 2,
            group_duration_ms: 10.0,
            aggregate_mbps: Some(10.0),
            confirmed_total_bytes: 2048,
            probe_started_ms: None,
            probe_finished_ms: None,
            connections: vec![base_conn],
        };
        assert_eq!(
            MeasurementReportV2::classify_status(&[len_mismatch], false, false),
            RunStatus::CompletedWithErrors,
            "connections.len() != planned_connections must NOT be Complete"
        );
    }

    #[derive(Clone, Copy)]
    enum Post8MibMode {
        Exact,
        Undercount,
        Overcount,
        NonNumeric,
        ConflictingDuplicates,
        MissingHeader,
        Interim100ThenExact,
        Early413NoDrain,
        Early413ImmediateClose,
        Early429NoDrain,
        MidBodyTcpReset,
    }

    /// Spawn a deterministic loopback HTTP server for 8 MiB POST matrix tests.
    async fn spawn_8mib_post_server(mode: Post8MibMode) -> (u16, tokio::task::JoinHandle<()>) {
        const EIGHT_MIB: usize = 8 * 1024 * 1024;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = sock.set_nodelay(true);
                    // Read request headers up to \r\n\r\n.
                    let mut req = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 4096];
                    let hend = loop {
                        if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&req[..hend]);
                    if head.starts_with("GET /__down?bytes=1 ") {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
                            )
                            .await;
                        let _ = sock.shutdown().await;
                        return;
                    }
                    if head.starts_with("GET /__down?bytes=") {
                        let req_bytes: usize = head
                            .split_whitespace()
                            .nth(1)
                            .and_then(|p| p.strip_prefix("/__down?bytes="))
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(EIGHT_MIB);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {req_bytes}\r\nConnection: close\r\n\r\n"
                        );
                        if sock.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        let chunk = vec![0x33u8; 64 * 1024];
                        let mut rem = req_bytes;
                        while rem > 0 {
                            let n = rem.min(chunk.len());
                            if sock.write_all(&chunk[..n]).await.is_err() {
                                return;
                            }
                            rem -= n;
                        }
                        let _ = sock.shutdown().await;
                        return;
                    }
                    if !head.starts_with("POST /__up ") {
                        return;
                    }

                    let mut already_read = req.len().saturating_sub(hend);
                    let mut drain_buf = vec![0u8; 64 * 1024];

                    match mode {
                        Post8MibMode::Early413NoDrain => {
                            // Reply immediately without draining the 8 MiB body, keeping the
                            // socket briefly alive so a non-concurrent client deadlocks!
                            let _ = sock
                                .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            let _ = sock.flush().await;
                            tokio::time::sleep(Duration::from_millis(500)).await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                        Post8MibMode::Early413ImmediateClose => {
                            // Reply immediately and shut down socket right away (tests write EPIPE
                            // vs concurrent 413 response race!).
                            let _ = sock
                                .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                            drop(sock);
                            return;
                        }
                        Post8MibMode::Early429NoDrain => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            let _ = sock.flush().await;
                            tokio::time::sleep(Duration::from_millis(500)).await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                        Post8MibMode::MidBodyTcpReset => {
                            let target = 256 * 1024;
                            while already_read < target {
                                let n = sock.read(&mut drain_buf).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                already_read += n;
                            }
                            // Force an immediate TCP RST via SO_LINGER=0 without any HTTP response!
                            let sref = socket2::SockRef::from(&sock);
                            let _ = sref.set_linger(Some(Duration::ZERO));
                            drop(sock);
                            return;
                        }
                        Post8MibMode::Interim100ThenExact => {
                            let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                            let _ = sock.flush().await;
                        }
                        _ => {}
                    }

                    while already_read < EIGHT_MIB {
                        let n = sock.read(&mut drain_buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        already_read += n;
                    }

                    let resp = match mode {
                        Post8MibMode::Exact | Post8MibMode::Interim100ThenExact => format!(
                            "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {already_read}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        Post8MibMode::Undercount => format!(
                            "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            EIGHT_MIB / 2
                        ),
                        Post8MibMode::Overcount => format!(
                            "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            EIGHT_MIB + 65_536
                        ),
                        Post8MibMode::NonNumeric => "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: not-a-number\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        Post8MibMode::ConflictingDuplicates => format!(
                            "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {}\r\nX-Confirmed-Bytes: {EIGHT_MIB}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            EIGHT_MIB / 2
                        ),
                        Post8MibMode::MissingHeader => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        _ => unreachable!(),
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (port, task)
    }

    #[tokio::test]
    async fn post_8mib_x_confirmed_bytes_matrix_and_missing_header() {
        const EIGHT_MIB: usize = 8 * 1024 * 1024;
        let tunnel = DirectLoopbackTunnel {
            kind: Some(TransportKind::Tcp),
        };
        let (_tx, mut cancel) = watch::channel(false);

        // 1. Exact X-Confirmed-Bytes == 8 MiB
        let (port, task) = spawn_8mib_post_server(Post8MibMode::Exact).await;
        let r = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(5),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r.status, RunStatus::Complete);
        assert_eq!(r.upload_outcome, DirectionOutcome::Ok);
        assert_eq!(r.confirmed_upload_bytes, Some(EIGHT_MIB as u64));
        assert_eq!(r.upload_written_bytes, EIGHT_MIB as u64);
        assert_eq!(
            r.upload_mbps_source,
            Some(UploadMbpsSource::ServerConfirmed)
        );
        assert_eq!(r.upload_stage.as_deref(), Some("complete"));
        assert!(r.is_upload_server_confirmed());
        assert!(r.upload_mbps.is_some());

        // 2. 200 OK WITHOUT X-Confirmed-Bytes -> confirmed_upload_bytes MUST be None,
        //    source = "http_response", note explicitly states lack of server attestation!
        let (port, task) = spawn_8mib_post_server(Post8MibMode::MissingHeader).await;
        let r = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(5),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r.status, RunStatus::Complete);
        assert_eq!(r.upload_outcome, DirectionOutcome::Ok);
        assert_eq!(
            r.confirmed_upload_bytes, None,
            "200 OK without X-Confirmed-Bytes MUST NOT fabricate confirmed_upload_bytes"
        );
        assert_eq!(r.upload_written_bytes, EIGHT_MIB as u64);
        assert_eq!(r.upload_mbps_source, Some(UploadMbpsSource::HttpResponse));
        assert_eq!(
            r.upload_attestation_note.as_deref(),
            Some("2xx without server-attested byte count")
        );
        assert!(!r.is_upload_server_confirmed());
        assert!(r.upload_mbps.is_some());
        let tbl = render_table(&r);
        assert!(tbl.contains("2xx without server-attested byte count"));
        assert!(!tbl.contains(", confirmed)"));

        // 3. Undercount (< 8 MiB)
        let (port, task) = spawn_8mib_post_server(Post8MibMode::Undercount).await;
        let r = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(5),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r.status, RunStatus::CompletedWithErrors);
        assert_eq!(
            r.upload_outcome,
            DirectionOutcome::TruncatedBody {
                received: (EIGHT_MIB / 2) as u64,
                expected: EIGHT_MIB as u64,
            }
        );
        assert!(r.upload_mbps.is_none());

        // 4. Overcount (> 8 MiB) -> MUST be ExcessBody, NOT TruncatedBody!
        let (port, task) = spawn_8mib_post_server(Post8MibMode::Overcount).await;
        let r = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(5),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r.status, RunStatus::CompletedWithErrors);
        assert_eq!(
            r.upload_outcome,
            DirectionOutcome::ExcessBody {
                received: (EIGHT_MIB + 65_536) as u64,
                expected: EIGHT_MIB as u64,
            }
        );
        assert!(r.upload_mbps.is_none());
        assert_eq!(r.confirmed_upload_bytes, None);

        // 5. Non-numeric X-Confirmed-Bytes -> MalformedHttp, confirmed_upload_bytes == None!
        let (port, task) = spawn_8mib_post_server(Post8MibMode::NonNumeric).await;
        let r = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(5),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r.status, RunStatus::CompletedWithErrors);
        assert!(
            matches!(r.upload_outcome, DirectionOutcome::MalformedHttp { .. }),
            "non-numeric X-Confirmed-Bytes must be MalformedHttp, got {:?}",
            r.upload_outcome
        );
        assert!(r.upload_mbps.is_none());
        assert_eq!(r.confirmed_upload_bytes, None);

        // 6. Conflicting duplicate X-Confirmed-Bytes headers -> MalformedHttp!
        let (port, task) = spawn_8mib_post_server(Post8MibMode::ConflictingDuplicates).await;
        let r = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(5),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r.status, RunStatus::CompletedWithErrors);
        assert!(
            matches!(r.upload_outcome, DirectionOutcome::MalformedHttp { .. }),
            "conflicting X-Confirmed-Bytes headers must be MalformedHttp, got {:?}",
            r.upload_outcome
        );
        assert!(r.upload_mbps.is_none());
        assert_eq!(r.confirmed_upload_bytes, None);
    }

    #[tokio::test]
    async fn post_8mib_early_413_429_and_100_continue_concurrent_reading() {
        const EIGHT_MIB: usize = 8 * 1024 * 1024;
        let tunnel = DirectLoopbackTunnel {
            kind: Some(TransportKind::Tcp),
        };
        let (_tx, mut cancel) = watch::channel(false);

        // 1. Early 413 without draining 8 MiB body
        let (port, task) = spawn_8mib_post_server(Post8MibMode::Early413NoDrain).await;
        let r413 = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_millis(400),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(
            r413.upload_outcome,
            DirectionOutcome::HttpStatus {
                code: 413,
                retry_after_secs: None,
                payload_rejected: true,
            },
            "early 413 must be read concurrently while streaming 8 MiB"
        );
        assert!(r413.upload_mbps.is_none());
        assert_eq!(r413.confirmed_upload_bytes, None);
        assert!(
            r413.upload_written_bytes < EIGHT_MIB as u64,
            "early 413 must stop sending before finishing 8 MiB (wrote {})",
            r413.upload_written_bytes
        );
        assert!(r413.upload_stage.is_some());

        // 1b. Early 413 followed immediately by server close (write EPIPE race) MUST still
        //     preserve HTTP 413 instead of collapsing into IoError!
        let (port, task) = spawn_8mib_post_server(Post8MibMode::Early413ImmediateClose).await;
        let r413_close = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(
            r413_close.upload_outcome,
            DirectionOutcome::HttpStatus {
                code: 413,
                retry_after_secs: None,
                payload_rejected: true,
            },
            "early 413 + immediate close must preserve HTTP 413, got {:?}",
            r413_close.upload_outcome
        );
        assert!(r413_close.upload_mbps.is_none());
        assert_eq!(r413_close.confirmed_upload_bytes, None);

        // 2. Early 429 without draining 8 MiB body -> stops series (Stopped)
        let (port, task) = spawn_8mib_post_server(Post8MibMode::Early429NoDrain).await;
        let r429 = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_millis(400),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r429.status, RunStatus::Stopped);
        assert_eq!(
            r429.upload_outcome,
            DirectionOutcome::HttpStatus {
                code: 429,
                retry_after_secs: Some(7),
                payload_rejected: false,
            }
        );
        assert!(r429.upload_mbps.is_none());
        assert_eq!(r429.confirmed_upload_bytes, None);

        // 3. 100 Continue interim response followed by 200 OK + exact X-Confirmed-Bytes
        let (port, task) = spawn_8mib_post_server(Post8MibMode::Interim100ThenExact).await;
        let r100 = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(5),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(r100.status, RunStatus::Complete);
        assert_eq!(r100.upload_outcome, DirectionOutcome::Ok);
        assert_eq!(r100.confirmed_upload_bytes, Some(EIGHT_MIB as u64));
    }

    #[tokio::test]
    async fn duplex_bridge_propagates_errors_sends_fin_and_cleans_up_invalid_sni() {
        // 1. ProxyStream::recv returning Err MUST propagate as IoError (NOT clean EOF!).
        struct RecvErrStream;
        impl ProxyStream for RecvErrStream {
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
                Box::pin(async move { Err(ClientError::ConnectFailed) })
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
        struct SingleStreamTunnel {
            factory: Box<dyn Fn() -> Box<dyn ProxyStream> + Send + Sync>,
        }
        impl Tunnel for SingleStreamTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let s = (self.factory)();
                Box::pin(async move { Ok(s) })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
        }

        let err_tunnel = SingleStreamTunnel {
            factory: Box::new(|| Box::new(RecvErrStream)),
        };
        let mut s = SpeedtestStream::open(
            &err_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let (_tx, mut cancel) = watch::channel(false);
        let resp = s
            .read_http(
                ExpectedBodyLen::AnyComplete,
                Duration::from_secs(1),
                &mut cancel,
            )
            .await;
        s.finish(false).await;
        assert!(
            matches!(resp.outcome, DirectionOutcome::IoError { .. }),
            "ProxyStream::recv Err must propagate as IoError instead of clean EOF, got {:?}",
            resp.outcome
        );

        // 1b. ProxyStream::send returning Err while duplex write buffer is full and recv() is
        //     pending MUST wake the writer and propagate IoError immediately (not timeout!).
        struct SendErrStream;
        impl ProxyStream for SendErrStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                _data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Err(ClientError::ConnectFailed)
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
        }
        let send_err_tunnel = SingleStreamTunnel {
            factory: Box::new(|| Box::new(SendErrStream)),
        };
        let mut s_send = SpeedtestStream::open(
            &send_err_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let big_payload = vec![0x77u8; 256 * 1024];
        let write_outcome = s_send
            .write_all_bounded(&big_payload, Duration::from_secs(1), &mut cancel)
            .await;
        s_send.finish(false).await;
        assert!(
            matches!(write_outcome, Err(DirectionOutcome::IoError { .. })),
            "ProxyStream::send Err must wake full duplex writer with IoError, got {write_outcome:?}"
        );

        // 2. Clean close MUST give bridge grace time to call shutdown_write() (FIN).
        struct FinTrackingStream {
            shutdown_called: Arc<AtomicBool>,
        }
        impl ProxyStream for FinTrackingStream {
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
                Box::pin(async move { std::future::pending().await })
            }
            fn shutdown_write<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    self.shutdown_called.store(true, Ordering::SeqCst);
                    Ok(())
                })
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
            fn supports_half_close(&self) -> bool {
                true
            }
        }
        let fin_called = Arc::new(AtomicBool::new(false));
        let fin_called_c = Arc::clone(&fin_called);
        let fin_tunnel = SingleStreamTunnel {
            factory: Box::new(move || {
                Box::new(FinTrackingStream {
                    shutdown_called: Arc::clone(&fin_called_c),
                })
            }),
        };
        let s2 = SpeedtestStream::open(
            &fin_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        s2.finish(true).await;
        assert!(
            fin_called.load(Ordering::SeqCst),
            "clean close must give bridge task bounded grace time to send FIN (shutdown_write)"
        );

        // 3. Invalid TLS ServerName MUST NOT leak spawned bridge task / ProxyStream!
        struct DropTrackingStream {
            dropped: Arc<AtomicBool>,
        }
        impl Drop for DropTrackingStream {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }
        impl ProxyStream for DropTrackingStream {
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
        }
        let opened = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let opened_c = Arc::clone(&opened);
        let dropped_c = Arc::clone(&dropped);
        let sni_tunnel = SingleStreamTunnel {
            factory: Box::new(move || {
                opened_c.store(true, Ordering::SeqCst);
                Box::new(DropTrackingStream {
                    dropped: Arc::clone(&dropped_c),
                })
            }),
        };
        let bad_sni = SpeedtestStream::open(
            &sni_tunnel,
            "invalid host name with spaces",
            443,
            true,
            None,
            Duration::from_secs(1),
        )
        .await;
        assert!(matches!(
            bad_sni,
            Err(OpenStreamError {
                outcome: DirectionOutcome::TlsError { .. },
                ref cleanup_errors,
            }) if cleanup_errors.is_empty()
        ));
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !opened.load(Ordering::SeqCst) || dropped.load(Ordering::SeqCst),
            "invalid TLS ServerName must never leak an opened ProxyStream / background bridge task!"
        );
    }

    #[tokio::test]
    async fn post_8mib_mid_body_tcp_reset_and_4063232_byte_failure() {
        const EIGHT_MIB: usize = 8 * 1024 * 1024;
        const CUT_OFFSET: usize = 4_063_232; // 4 MiB - 128 KiB
        let (_tx, mut cancel) = watch::channel(false);

        // 1. Real loopback mid-body TCP RST (SO_LINGER=0) without any HTTP response:
        //    MUST report IoError (NEVER guess 413/429!), empty upload_mbps & confirmed_upload_bytes.
        let tunnel = DirectLoopbackTunnel {
            kind: Some(TransportKind::Tcp),
        };
        let (port, task) = spawn_8mib_post_server(Post8MibMode::MidBodyTcpReset).await;
        let rst_report = benchmark_over_http_endpoint(
            &tunnel,
            "127.0.0.1",
            port,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(3),
            &mut cancel,
        )
        .await
        .unwrap();
        task.abort();
        assert_eq!(rst_report.status, RunStatus::CompletedWithErrors);
        assert!(
            matches!(rst_report.upload_outcome, DirectionOutcome::IoError { .. }),
            "mid-body TCP reset without HTTP response must report IoError (never guess HTTP status), got {:?}",
            rst_report.upload_outcome
        );
        assert!(rst_report.upload_mbps.is_none());
        assert_eq!(rst_report.confirmed_upload_bytes, None);
        assert!(rst_report.upload_written_bytes > 0);

        // 2. Deterministic failure right after 4_063_232 POST body bytes:
        //    ProxyStream accepts HTTP headers + exactly 4_063_232 body bytes, then errors on
        //    send() and recv() with NO HTTP response.
        struct FailAfter4063232Stream {
            kind: StreamPhase,
            header_done: std::sync::Mutex<(bool, Vec<u8>)>,
            body_accepted: AtomicUsize,
            failed: AtomicBool,
            fail_notify: Arc<tokio::sync::Notify>,
            resp_sent: AtomicBool,
        }
        #[derive(Clone, Copy)]
        enum StreamPhase {
            Rtt,
            Download(usize),
            PostFailAt4063232,
        }
        impl ProxyStream for FailAfter4063232Stream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if !matches!(self.kind, StreamPhase::PostFailAt4063232) {
                        return Ok(());
                    }
                    if self.failed.load(Ordering::SeqCst) {
                        return Err(ClientError::ConnectFailed);
                    }
                    let mut body_chunk_len = 0usize;
                    {
                        let mut g = self.header_done.lock().unwrap();
                        if g.0 {
                            body_chunk_len = data.len();
                        } else {
                            g.1.extend_from_slice(&data);
                            if let Some(pos) = g.1.windows(4).position(|w| w == b"\r\n\r\n") {
                                let hend = pos + 4;
                                body_chunk_len = g.1.len().saturating_sub(hend);
                                g.0 = true;
                                g.1.clear();
                            }
                        }
                    }
                    if body_chunk_len > 0 {
                        let prev = self
                            .body_accepted
                            .fetch_add(body_chunk_len, Ordering::SeqCst);
                        if prev + body_chunk_len > CUT_OFFSET {
                            self.failed.store(true, Ordering::SeqCst);
                            self.fail_notify.notify_waiters();
                            return Err(ClientError::ConnectFailed);
                        }
                    }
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
                Box::pin(async move {
                    match self.kind {
                        StreamPhase::Rtt => {
                            if self.resp_sent.swap(true, Ordering::SeqCst) {
                                Ok(Bytes::new())
                            } else {
                                Ok(Bytes::from_static(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
                                ))
                            }
                        }
                        StreamPhase::Download(n) => {
                            if self.resp_sent.swap(true, Ordering::SeqCst) {
                                Ok(Bytes::new())
                            } else {
                                let mut out = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
                                )
                                .into_bytes();
                                out.resize(out.len() + n, 0x22);
                                Ok(Bytes::from(out))
                            }
                        }
                        StreamPhase::PostFailAt4063232 => {
                            if !self.failed.load(Ordering::SeqCst) {
                                self.fail_notify.notified().await;
                            }
                            Err(ClientError::ConnectFailed)
                        }
                    }
                })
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
        struct Cut4063232Tunnel {
            calls: AtomicUsize,
            bytes: usize,
        }
        impl Tunnel for Cut4063232Tunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let phase = match self.calls.fetch_add(1, Ordering::SeqCst) {
                    0 => StreamPhase::Rtt,
                    1 => StreamPhase::Download(self.bytes),
                    _ => StreamPhase::PostFailAt4063232,
                };
                Box::pin(async move {
                    Ok(Box::new(FailAfter4063232Stream {
                        kind: phase,
                        header_done: std::sync::Mutex::new((false, Vec::new())),
                        body_accepted: AtomicUsize::new(0),
                        failed: AtomicBool::new(false),
                        fail_notify: Arc::new(tokio::sync::Notify::new()),
                        resp_sent: AtomicBool::new(false),
                    }) as Box<dyn ProxyStream>)
                })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        let cut_tunnel = Cut4063232Tunnel {
            calls: AtomicUsize::new(0),
            bytes: EIGHT_MIB,
        };
        let cut_report = benchmark_over_http_endpoint(
            &cut_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            EIGHT_MIB,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(3),
            &mut cancel,
        )
        .await
        .unwrap();
        assert_eq!(cut_report.status, RunStatus::CompletedWithErrors);
        assert_eq!(cut_report.download_outcome, DirectionOutcome::Ok);
        assert!(
            matches!(cut_report.upload_outcome, DirectionOutcome::IoError { .. }),
            "failure right after 4_063_232 bytes must report IoError (never guess HTTP status), got {:?}",
            cut_report.upload_outcome
        );
        assert!(cut_report.upload_mbps.is_none());
        assert_eq!(cut_report.confirmed_upload_bytes, None);
        assert!(
            cut_report.upload_written_bytes >= CUT_OFFSET as u64
                && cut_report.upload_written_bytes < EIGHT_MIB as u64,
            "expected upload_written_bytes in [{CUT_OFFSET}, {EIGHT_MIB}), got {}",
            cut_report.upload_written_bytes
        );
        assert_eq!(cut_report.upload_stage.as_deref(), Some("send_body"));
    }

    #[tokio::test]
    async fn get_429_stops_series_without_issuing_post() {
        let post_hits = Arc::new(AtomicUsize::new(0));
        let post_hits_srv = Arc::clone(&post_hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let hits = Arc::clone(&post_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.starts_with("GET /__down?bytes=1 ") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
                            )
                            .await;
                    } else if head.starts_with("GET /__down?bytes=") {
                        let _ = s
                            .write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 15\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if head.starts_with("POST /__up ") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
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
            port,
            false,
            None,
            65_536,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();
        srv.abort();

        assert_eq!(report.status, RunStatus::Stopped);
        assert_eq!(post_hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            report.download_outcome,
            DirectionOutcome::HttpStatus {
                code: 429,
                retry_after_secs: Some(15),
                payload_rejected: false,
            }
        );
        assert_eq!(report.upload_stage.as_deref(), Some("skipped_rate_limited"));
        assert_eq!(report.upload_written_bytes, 0);
        assert!(report.upload_mbps.is_none());
    }

    #[test]
    fn confirmed_upload_median_excludes_failed_and_unverified_and_reads_legacy_json() {
        let mk = |mbps: Option<f64>,
                  confirmed: Option<u64>,
                  src: Option<UploadMbpsSource>,
                  outcome: DirectionOutcome| SpeedtestReport {
            schema_version: 2,
            report_kind: REPORT_KIND_CLI_SPEEDTEST.into(),
            status: if outcome.is_ok() {
                RunStatus::Complete
            } else {
                RunStatus::CompletedWithErrors
            },
            target_uri_redacted: "leshiy://test#<redacted>".into(),
            requested_transport: "tcp".into(),
            transport: "tcp".into(),
            transport_source: "requested".into(),
            payload_bytes: 8_388_608,
            handshake_ms: 1.0,
            rtt_min_ms: 1.0,
            rtt_avg_ms: 1.0,
            rtt_max_ms: 1.0,
            jitter_ms: 0.0,
            upload_mbps: mbps,
            upload_transport_mbps: Some(200.0),
            download_mbps: Some(100.0),
            upload_duration_ms: mbps.map(|_| 100.0),
            download_duration_ms: Some(100.0),
            upload_written_bytes: 8_388_608,
            upload_mbps_source: src,
            upload_attestation_note: None,
            upload_stage: Some("complete".into()),
            confirmed_upload_bytes: confirmed,
            confirmed_download_bytes: 8_388_608,
            upload_outcome: outcome,
            download_outcome: DirectionOutcome::Ok,
            estimated_wire_bytes: 8_400_000,
            overhead_percent: 0.5,
            cleanup_errors: Vec::new(),
        };

        let samples = vec![
            // Verified server-confirmed: 40, 60, 80 -> median MUST be 60.0!
            mk(
                Some(40.0),
                Some(8_388_608),
                Some(UploadMbpsSource::ServerConfirmed),
                DirectionOutcome::Ok,
            ),
            mk(
                Some(80.0),
                Some(8_388_608),
                Some(UploadMbpsSource::ServerConfirmed),
                DirectionOutcome::Ok,
            ),
            mk(
                Some(60.0),
                Some(8_388_608),
                Some(UploadMbpsSource::EchoConfirmed),
                DirectionOutcome::Ok,
            ),
            // Unverified 2xx without X-Confirmed-Bytes (must be EXCLUDED!)
            mk(
                Some(999.0),
                None,
                Some(UploadMbpsSource::HttpResponse),
                DirectionOutcome::Ok,
            ),
            // Failed 413 (must be EXCLUDED!)
            mk(
                None,
                None,
                None,
                DirectionOutcome::HttpStatus {
                    code: 413,
                    retry_after_secs: None,
                    payload_rejected: true,
                },
            ),
            // Undercount (must be EXCLUDED!)
            mk(
                Some(500.0),
                Some(4_000_000),
                Some(UploadMbpsSource::ServerConfirmed),
                DirectionOutcome::TruncatedBody {
                    received: 4_000_000,
                    expected: 8_388_608,
                },
            ),
        ];
        assert_eq!(confirmed_upload_median_mbps(&samples), Some(60.0));
        // Only unverified & failed reports -> None!
        assert_eq!(confirmed_upload_median_mbps(&samples[3..]), None);

        // Connection-level median helper also excludes failed and unverified http_response entries.
        let conns = vec![
            ConnectionMeasurement {
                conn_index: 0,
                confirmed_bytes: 1024,
                duration_ms: 10.0,
                mbps: Some(30.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(1024),
                mbps_source: Some(UploadMbpsSource::ServerConfirmed),
            },
            ConnectionMeasurement {
                conn_index: 1,
                confirmed_bytes: 1024,
                duration_ms: 10.0,
                mbps: Some(50.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(1024),
                mbps_source: Some(UploadMbpsSource::ServerConfirmed),
            },
            ConnectionMeasurement {
                conn_index: 2,
                confirmed_bytes: 1024,
                duration_ms: 10.0,
                mbps: Some(900.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(1024),
                mbps_source: Some(UploadMbpsSource::HttpResponse),
            },
        ];
        assert_eq!(
            confirmed_connection_median_mbps(&conns, Some(1024)),
            Some(40.0)
        );

        // Backward-compatible reading of old CLI SpeedtestReport JSON lacking all new fields!
        let old_cli_json = r#"{
            "schema_version": 2,
            "status": "complete",
            "target_uri_redacted": "leshiy://old#<redacted>",
            "requested_transport": "auto",
            "transport": "tcp",
            "transport_source": "negotiated",
            "payload_bytes": 1024,
            "handshake_ms": 5.0,
            "rtt_min_ms": 1.0,
            "rtt_avg_ms": 2.0,
            "rtt_max_ms": 3.0,
            "jitter_ms": 0.5,
            "upload_mbps": 25.0,
            "upload_transport_mbps": 50.0,
            "download_mbps": 60.0,
            "upload_duration_ms": 10.0,
            "download_duration_ms": 5.0,
            "confirmed_upload_bytes": 1024,
            "confirmed_download_bytes": 1024,
            "upload_outcome": {"kind": "ok"},
            "download_outcome": {"kind": "ok"},
            "estimated_wire_bytes": 1100,
            "overhead_percent": 7.4
        }"#;
        let parsed = parse_measurement_report(old_cli_json).expect("legacy CLI v2 JSON must parse");
        match parsed {
            ParsedMeasurementReport::CliV2(r) => {
                assert_eq!(r.report_kind, REPORT_KIND_CLI_SPEEDTEST);
                assert_eq!(r.upload_written_bytes, 0);
                assert_eq!(r.upload_mbps_source, None);
                assert_eq!(r.confirmed_upload_bytes, Some(1024));
            }
            other => panic!("expected CliV2, got {other:?}"),
        }
    }

    /// Loopback TCP proxy stream that paces large sends (>= 4 KiB) by `pace_per_send` and
    /// optionally stalls permanently after `stall_after_bytes` sent bytes.
    struct PacedLoopbackProxyStream {
        reader: tokio::sync::Mutex<tokio::net::tcp::OwnedReadHalf>,
        writer: tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>,
        pace_per_send: Duration,
        stall_after_bytes: Option<usize>,
        sent_bytes: AtomicUsize,
    }

    impl ProxyStream for PacedLoopbackProxyStream {
        fn send<'life0, 'async_trait>(
            &'life0 self,
            data: Bytes,
        ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let prev = self.sent_bytes.fetch_add(data.len(), Ordering::SeqCst);
                if let Some(limit) = self.stall_after_bytes
                    && prev >= limit
                {
                    std::future::pending::<()>().await;
                }
                if data.len() >= 4096 && !self.pace_per_send.is_zero() {
                    tokio::time::sleep(self.pace_per_send).await;
                }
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

    struct PacedLoopbackTunnel {
        pace_per_send: Duration,
        stall_after_bytes: Option<usize>,
    }

    impl Tunnel for PacedLoopbackTunnel {
        fn open<'life0, 'life1, 'async_trait>(
            &'life0 self,
            target: &'life1 str,
        ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let pace = self.pace_per_send;
            let stall_after = self.stall_after_bytes;
            Box::pin(async move {
                let sock = tokio::net::TcpStream::connect(target)
                    .await
                    .map_err(|_| ClientError::ConnectFailed)?;
                let _ = sock.set_nodelay(true);
                let (r, w) = sock.into_split();
                Ok(Box::new(PacedLoopbackProxyStream {
                    reader: tokio::sync::Mutex::new(r),
                    writer: tokio::sync::Mutex::new(w),
                    pace_per_send: pace,
                    stall_after_bytes: stall_after,
                    sent_bytes: AtomicUsize::new(0),
                }) as Box<dyn ProxyStream>)
            })
        }

        fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { std::future::pending().await })
        }

        fn transport_kind(&self) -> Option<TransportKind> {
            Some(TransportKind::Tcp)
        }
    }

    #[derive(Clone, Copy)]
    enum SlowPostServerBehavior {
        ConfirmAfterFullBody,
        StallAfterFullBody,
        Early413,
    }

    async fn handle_slow_post_stream<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        expected_body: usize,
        behavior: SlowPostServerBehavior,
    ) {
        let mut req = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let hend = loop {
            if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            req.extend_from_slice(&tmp[..n]);
        };
        if matches!(behavior, SlowPostServerBehavior::Early413) {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = stream.shutdown().await;
            return;
        }
        let mut got = req.len().saturating_sub(hend);
        let mut drain = vec![0u8; 32 * 1024];
        while got < expected_body {
            let n = stream.read(&mut drain).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            got += n;
        }
        match behavior {
            SlowPostServerBehavior::ConfirmAfterFullBody => {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {got}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
            SlowPostServerBehavior::StallAfterFullBody => {
                // Keep socket open without sending headers so client must hit header idle timeout.
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            SlowPostServerBehavior::Early413 => unreachable!(),
        }
    }

    /// Medium #8: Slow healthy POST streaming chunks steadily for ~450ms (~3x idle_timeout=150ms)
    /// MUST succeed over BOTH plain HTTP and TLS when the server only sends headers after the
    /// final byte, while stalled upload, stalled server after body finish, overall deadline, and
    /// early 413 still behave cleanly.
    #[tokio::test]
    async fn slow_healthy_post_exceeding_header_idle_timeout_succeeds_over_http_and_tls() {
        const PAYLOAD_BYTES: usize = 256 * 1024; // 16 chunks * 30ms = ~480ms (~3x 150ms)
        let timeouts = TransferTimeouts {
            idle_timeout: Duration::from_millis(150),
            overall_deadline: Duration::from_secs(5),
        };
        let (_tx, mut cancel) = watch::channel(false);

        // 1. Plain HTTP slow healthy POST (~480ms > 3x 150ms idle_timeout) -> MUST succeed!
        let http_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_l.local_addr().unwrap().port();
        let http_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = http_l.accept().await {
                let _ = sock.set_nodelay(true);
                tokio::spawn(handle_slow_post_stream(
                    sock,
                    PAYLOAD_BYTES,
                    SlowPostServerBehavior::ConfirmAfterFullBody,
                ));
            }
        });
        let paced_tunnel = PacedLoopbackTunnel {
            pace_per_send: Duration::from_millis(30),
            stall_after_bytes: None,
        };
        let conn = SpeedtestStream::open(
            &paced_tunnel,
            "127.0.0.1",
            http_port,
            false,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let res_http = execute_http_post_upload_with_timeouts(
            conn,
            "127.0.0.1",
            PAYLOAD_BYTES,
            timeouts,
            &mut cancel,
        )
        .await;
        http_srv.abort();
        assert_eq!(
            res_http.outcome,
            DirectionOutcome::Ok,
            "slow healthy plain-HTTP POST (~480ms) must not be killed by 150ms header idle timeout"
        );
        assert_eq!(res_http.confirmed_bytes, Some(PAYLOAD_BYTES as u64));
        assert_eq!(
            res_http.mbps_source,
            Some(UploadMbpsSource::ServerConfirmed)
        );
        assert!(
            res_http.duration_ms.unwrap() >= 300.0,
            "expected slow upload duration >= 300ms, got {:?}",
            res_http.duration_ms
        );

        // 2. TLS slow healthy POST (~480ms > 3x 150ms idle_timeout) -> MUST succeed!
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
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let https_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_port = https_l.local_addr().unwrap().port();
        let https_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = https_l.accept().await {
                let _ = sock.set_nodelay(true);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(sock).await {
                        handle_slow_post_stream(
                            tls,
                            PAYLOAD_BYTES,
                            SlowPostServerBehavior::ConfirmAfterFullBody,
                        )
                        .await;
                    }
                });
            }
        });
        let conn_tls = SpeedtestStream::open(
            &paced_tunnel,
            "localhost",
            https_port,
            true,
            Some(client_tls),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let res_tls = execute_http_post_upload_with_timeouts(
            conn_tls,
            "localhost",
            PAYLOAD_BYTES,
            timeouts,
            &mut cancel,
        )
        .await;
        https_srv.abort();
        assert_eq!(
            res_tls.outcome,
            DirectionOutcome::Ok,
            "slow healthy TLS POST (~480ms) must not be killed by 150ms header idle timeout"
        );
        assert_eq!(res_tls.confirmed_bytes, Some(PAYLOAD_BYTES as u64));
        assert_eq!(res_tls.mbps_source, Some(UploadMbpsSource::ServerConfirmed));
        assert!(
            res_tls.duration_ms.unwrap() >= 300.0,
            "expected slow TLS upload duration >= 300ms, got {:?}",
            res_tls.duration_ms
        );

        // 3. Stalled upload mid-body MUST still time out within idle_timeout!
        let stall_up_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_up_port = stall_up_l.local_addr().unwrap().port();
        let stall_up_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = stall_up_l.accept().await {
                tokio::spawn(handle_slow_post_stream(
                    sock,
                    PAYLOAD_BYTES,
                    SlowPostServerBehavior::ConfirmAfterFullBody,
                ));
            }
        });
        let stalled_tunnel = PacedLoopbackTunnel {
            pace_per_send: Duration::from_millis(10),
            stall_after_bytes: Some(32 * 1024),
        };
        let conn_stall = SpeedtestStream::open(
            &stalled_tunnel,
            "127.0.0.1",
            stall_up_port,
            false,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let t_stall = Instant::now();
        let res_stall = execute_http_post_upload_with_timeouts(
            conn_stall,
            "127.0.0.1",
            PAYLOAD_BYTES,
            timeouts,
            &mut cancel,
        )
        .await;
        stall_up_srv.abort();
        assert!(
            matches!(res_stall.outcome, DirectionOutcome::Timeout { .. }),
            "stalled upload must time out, got {:?}",
            res_stall.outcome
        );
        assert!(
            t_stall.elapsed() < Duration::from_secs(2),
            "stalled upload should time out promptly (~150ms), took {:?}",
            t_stall.elapsed()
        );

        // 4. Stalled server AFTER slow body finish MUST still time out cleanly after idle_timeout!
        let stall_srv_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_srv_port = stall_srv_l.local_addr().unwrap().port();
        let stall_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = stall_srv_l.accept().await {
                tokio::spawn(handle_slow_post_stream(
                    sock,
                    PAYLOAD_BYTES,
                    SlowPostServerBehavior::StallAfterFullBody,
                ));
            }
        });
        let conn_srv_stall = SpeedtestStream::open(
            &paced_tunnel,
            "127.0.0.1",
            stall_srv_port,
            false,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let t_srv_stall = Instant::now();
        let res_srv_stall = execute_http_post_upload_with_timeouts(
            conn_srv_stall,
            "127.0.0.1",
            PAYLOAD_BYTES,
            timeouts,
            &mut cancel,
        )
        .await;
        stall_srv.abort();
        assert_eq!(
            res_srv_stall.outcome,
            DirectionOutcome::Timeout {
                phase: "response_headers".into()
            },
            "stalled server after body finish must hit response_headers idle timeout"
        );
        assert!(
            t_srv_stall.elapsed() >= Duration::from_millis(450)
                && t_srv_stall.elapsed() < Duration::from_secs(2),
            "stalled server should time out ~150ms after ~480ms body finish, took {:?}",
            t_srv_stall.elapsed()
        );

        // 5. Overall deadline is STILL enforced even while upload chunks trickle steadily!
        let deadline_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let deadline_port = deadline_l.local_addr().unwrap().port();
        let deadline_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = deadline_l.accept().await {
                tokio::spawn(handle_slow_post_stream(
                    sock,
                    PAYLOAD_BYTES,
                    SlowPostServerBehavior::ConfirmAfterFullBody,
                ));
            }
        });
        let conn_dl = SpeedtestStream::open(
            &paced_tunnel,
            "127.0.0.1",
            deadline_port,
            false,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let tight_deadline = TransferTimeouts {
            idle_timeout: Duration::from_millis(150),
            overall_deadline: Duration::from_millis(260),
        };
        let res_dl = execute_http_post_upload_with_timeouts(
            conn_dl,
            "127.0.0.1",
            PAYLOAD_BYTES,
            tight_deadline,
            &mut cancel,
        )
        .await;
        deadline_srv.abort();
        assert!(
            matches!(res_dl.outcome, DirectionOutcome::Timeout { ref phase } if phase.ends_with("_deadline")),
            "overall_deadline must still terminate slow-drip upload, got {:?}",
            res_dl.outcome
        );

        // 6. Early 413 while slow upload is streaming MUST still stop immediately!
        let e413_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e413_port = e413_l.local_addr().unwrap().port();
        let e413_srv = tokio::spawn(async move {
            while let Ok((sock, _)) = e413_l.accept().await {
                tokio::spawn(handle_slow_post_stream(
                    sock,
                    PAYLOAD_BYTES,
                    SlowPostServerBehavior::Early413,
                ));
            }
        });
        let conn_413 = SpeedtestStream::open(
            &paced_tunnel,
            "127.0.0.1",
            e413_port,
            false,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let res_413 = execute_http_post_upload_with_timeouts(
            conn_413,
            "127.0.0.1",
            PAYLOAD_BYTES,
            timeouts,
            &mut cancel,
        )
        .await;
        e413_srv.abort();
        assert_eq!(
            res_413.outcome,
            DirectionOutcome::HttpStatus {
                code: 413,
                retry_after_secs: None,
                payload_rejected: true,
            }
        );
    }

    /// Medium #9: Early 2xx completing BEFORE the full POST body was written MUST NOT be
    /// classified as `ServerConfirmed`, MUST NOT set `confirmed_upload_bytes`, and MUST NOT
    /// divide full `bytes` by the prematurely short `resp_elapsed`.
    #[tokio::test]
    async fn early_2xx_before_body_completion_is_not_server_confirmed_or_inflated() {
        const PAYLOAD_BYTES: usize = 256 * 1024; // 16 chunks * 20ms = ~320ms write duration
        let timeouts = TransferTimeouts {
            idle_timeout: Duration::from_secs(2),
            overall_deadline: Duration::from_secs(5),
        };
        let paced_tunnel = PacedLoopbackTunnel {
            pace_per_send: Duration::from_millis(20),
            stall_after_bytes: None,
        };
        let (_tx, mut cancel) = watch::channel(false);

        for with_spoofed_confirmed_header in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let _ = sock.set_nodelay(true);
                    tokio::spawn(async move {
                        let mut req = Vec::with_capacity(4096);
                        let mut tmp = [0u8; 4096];
                        let hend = loop {
                            if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            req.extend_from_slice(&tmp[..n]);
                        };
                        // Reply 200 OK IMMEDIATELY before the body has finished arriving!
                        let resp = if with_spoofed_confirmed_header {
                            format!(
                                "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {PAYLOAD_BYTES}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.flush().await;
                        // Keep draining the request body so client write_fut completes cleanly.
                        let mut got = req.len().saturating_sub(hend);
                        let mut drain = vec![0u8; 32 * 1024];
                        while got < PAYLOAD_BYTES {
                            let n = sock.read(&mut drain).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            got += n;
                        }
                        let _ = sock.shutdown().await;
                    });
                }
            });

            let conn = SpeedtestStream::open(
                &paced_tunnel,
                "127.0.0.1",
                port,
                false,
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            let res = execute_http_post_upload_with_timeouts(
                conn,
                "127.0.0.1",
                PAYLOAD_BYTES,
                timeouts,
                &mut cancel,
            )
            .await;
            srv.abort();

            assert_eq!(res.outcome, DirectionOutcome::Ok);
            assert_eq!(
                res.confirmed_bytes, None,
                "early 2xx before body completion (spoofed_hdr={with_spoofed_confirmed_header}) MUST leave confirmed_bytes=None"
            );
            assert_eq!(
                res.mbps_source,
                Some(UploadMbpsSource::HttpResponse),
                "early 2xx before body completion MUST NOT be ServerConfirmed"
            );
            let note = res
                .attestation_note
                .as_deref()
                .expect("early 2xx must record an explicit attestation_note");
            assert!(
                note.to_ascii_lowercase().contains("early 2xx"),
                "attestation note should explain early 2xx, got {note:?}"
            );
            assert!(
                res.duration_ms.unwrap() >= 200.0,
                "early 2xx duration must reflect full completion time (>=200ms), not premature response arrival ({:?} ms)",
                res.duration_ms
            );
        }
    }

    /// Medium #9: Legacy JSON reports with `upload_mbps_source == None` remain readable,
    /// NEVER qualify as server-confirmed, NEVER enter confirmed medians, and NEVER render as
    /// `"confirmed"` in table output.
    #[test]
    fn legacy_json_source_none_is_readable_but_excluded_from_confirmed_medians() {
        let old_cli_json = r#"{
            "schema_version": 2,
            "status": "complete",
            "target_uri_redacted": "leshiy://old#<redacted>",
            "requested_transport": "auto",
            "transport": "tcp",
            "transport_source": "negotiated",
            "payload_bytes": 1024,
            "handshake_ms": 5.0,
            "rtt_min_ms": 1.0,
            "rtt_avg_ms": 2.0,
            "rtt_max_ms": 3.0,
            "jitter_ms": 0.5,
            "upload_mbps": 999.0,
            "upload_transport_mbps": 50.0,
            "download_mbps": 60.0,
            "upload_duration_ms": 10.0,
            "download_duration_ms": 5.0,
            "confirmed_upload_bytes": 1024,
            "confirmed_download_bytes": 1024,
            "upload_outcome": {"kind": "ok"},
            "download_outcome": {"kind": "ok"},
            "estimated_wire_bytes": 1100,
            "overhead_percent": 7.4
        }"#;
        let legacy_report = match parse_measurement_report(old_cli_json).unwrap() {
            ParsedMeasurementReport::CliV2(r) => *r,
            other => panic!("expected CliV2, got {other:?}"),
        };
        assert_eq!(legacy_report.upload_mbps_source, None);
        assert_eq!(legacy_report.confirmed_upload_bytes, Some(1024));
        assert!(
            !legacy_report.is_upload_server_confirmed(),
            "legacy JSON with upload_mbps_source=None must NOT pass is_upload_server_confirmed()"
        );
        assert_eq!(
            confirmed_upload_median_mbps(std::slice::from_ref(&legacy_report)),
            None,
            "legacy JSON with upload_mbps_source=None must NEVER enter confirmed_upload_median_mbps"
        );
        let tbl = render_table(&legacy_report);
        assert!(
            !tbl.contains(", confirmed)"),
            "legacy JSON with unknown source must NOT render as confirmed:\n{tbl}"
        );

        let mut confirmed_a = legacy_report.clone();
        confirmed_a.upload_mbps = Some(40.0);
        confirmed_a.upload_mbps_source = Some(UploadMbpsSource::ServerConfirmed);
        let mut confirmed_b = legacy_report.clone();
        confirmed_b.upload_mbps = Some(60.0);
        confirmed_b.upload_mbps_source = Some(UploadMbpsSource::EchoConfirmed);
        assert_eq!(
            confirmed_upload_median_mbps(&[confirmed_a, confirmed_b, legacy_report]),
            Some(50.0)
        );

        let conns = vec![
            ConnectionMeasurement {
                conn_index: 0,
                confirmed_bytes: 1024,
                duration_ms: 10.0,
                mbps: Some(30.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(1024),
                mbps_source: Some(UploadMbpsSource::ServerConfirmed),
            },
            ConnectionMeasurement {
                conn_index: 1,
                confirmed_bytes: 1024,
                duration_ms: 10.0,
                mbps: Some(50.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(1024),
                mbps_source: Some(UploadMbpsSource::EchoConfirmed),
            },
            ConnectionMeasurement {
                conn_index: 2,
                confirmed_bytes: 1024,
                duration_ms: 10.0,
                mbps: Some(999.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(1024),
                mbps_source: None,
            },
        ];
        assert_eq!(
            confirmed_connection_median_mbps(&conns, Some(1024)),
            Some(40.0),
            "connection entries with mbps_source=None must be excluded from confirmed median"
        );
        assert_eq!(
            confirmed_connection_median_mbps(&conns[2..], Some(1024)),
            None
        );
    }

    /// M9: GET and RTT probe paths MUST check and propagate `flush_bounded` errors instead of
    /// silently ignoring them via `let _ = ...`.
    #[tokio::test]
    async fn get_and_rtt_probe_propagate_flush_errors() {
        struct FlushFailStream {
            fail_send: bool,
            stall_send: bool,
            canned_resp: Bytes,
            sent_resp: AtomicBool,
        }
        impl ProxyStream for FlushFailStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                _data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if self.stall_send {
                        std::future::pending::<()>().await;
                    }
                    if self.fail_send {
                        return Err(ClientError::ConnectFailed);
                    }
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
                let resp = self.canned_resp.clone();
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    if self.sent_resp.swap(true, Ordering::SeqCst) {
                        Ok(Bytes::new())
                    } else {
                        Ok(resp)
                    }
                })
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
        struct SeqTunnel {
            calls: AtomicUsize,
            fail_on_call: usize,
            stall_on_call: Option<usize>,
        }
        impl Tunnel for SeqTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let fail_send = idx == self.fail_on_call;
                let stall_send = self.stall_on_call == Some(idx);
                let canned = if idx == 0 {
                    Bytes::from_static(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
                    )
                } else {
                    let mut v =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"
                            .to_vec();
                    v.extend_from_slice(&[0x55u8; 64]);
                    Bytes::from(v)
                };
                Box::pin(async move {
                    Ok(Box::new(FlushFailStream {
                        fail_send,
                        stall_send,
                        canned_resp: canned,
                        sent_resp: AtomicBool::new(false),
                    }) as Box<dyn ProxyStream>)
                })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        let (_tx, mut cancel) = watch::channel(false);

        // 1. RTT probe flush failure (call 0) MUST fail with IoError instead of reading canned 200!
        let rtt_fail_tunnel = SeqTunnel {
            calls: AtomicUsize::new(0),
            fail_on_call: 0,
            stall_on_call: None,
        };
        let r_rtt = benchmark_over_http_endpoint(
            &rtt_fail_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            64,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_millis(500),
            &mut cancel,
        )
        .await
        .unwrap();
        assert_eq!(r_rtt.status, RunStatus::CompletedWithErrors);
        assert_eq!(r_rtt.upload_stage.as_deref(), Some("rtt_probe"));
        assert!(
            matches!(r_rtt.download_outcome, DirectionOutcome::IoError { .. }),
            "RTT probe flush error must propagate as IoError, got {:?}",
            r_rtt.download_outcome
        );

        // 2. GET download flush failure (call 1) MUST fail with IoError instead of reading canned 200!
        let get_fail_tunnel = SeqTunnel {
            calls: AtomicUsize::new(0),
            fail_on_call: 1,
            stall_on_call: None,
        };
        let r_get = benchmark_over_http_endpoint(
            &get_fail_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            64,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_millis(500),
            &mut cancel,
        )
        .await
        .unwrap();
        assert_eq!(r_get.status, RunStatus::CompletedWithErrors);
        assert!(
            matches!(r_get.download_outcome, DirectionOutcome::IoError { .. }),
            "GET flush error must propagate as IoError, got {:?}",
            r_get.download_outcome
        );
        assert!(r_get.download_mbps.is_none());

        // 3. GET download flush timeout (call 1 stalls in send) MUST propagate Timeout { phase: "flush" }!
        let get_stall_tunnel = SeqTunnel {
            calls: AtomicUsize::new(0),
            fail_on_call: usize::MAX,
            stall_on_call: Some(1),
        };
        let r_stall = benchmark_over_http_endpoint(
            &get_stall_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            64,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://127.0.0.1:443#<redacted>",
            Duration::from_millis(120),
            &mut cancel,
        )
        .await
        .unwrap();
        assert_eq!(
            r_stall.download_outcome,
            DirectionOutcome::Timeout {
                phase: "flush".into()
            },
            "stalled GET flush must propagate Timeout(flush), got {:?}",
            r_stall.download_outcome
        );
    }

    /// M8: `classify_status` MUST enforce unique `conn_index` values and byte invariants.
    #[test]
    fn classify_status_enforces_unique_conn_index_and_byte_invariants() {
        let mk_conn = |idx: usize, bytes: u64, outcome: DirectionOutcome| ConnectionMeasurement {
            conn_index: idx,
            confirmed_bytes: bytes,
            duration_ms: 10.0,
            mbps: if outcome.is_ok() { Some(10.0) } else { None },
            outcome,
            written_bytes: Some(bytes),
            mbps_source: Some(UploadMbpsSource::ServerConfirmed),
        };
        let dup_idx = MeasurementGroupV2 {
            name: "dup-idx".into(),
            direction: "up".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 2,
            started_connections: 2,
            succeeded_connections: 2,
            group_duration_ms: 10.0,
            aggregate_mbps: Some(20.0),
            confirmed_total_bytes: 2048,
            probe_started_ms: None,
            probe_finished_ms: None,
            connections: vec![
                mk_conn(0, 1024, DirectionOutcome::Ok),
                mk_conn(0, 1024, DirectionOutcome::Ok),
            ],
        };
        assert_eq!(
            MeasurementReportV2::classify_status(&[dup_idx], false, false),
            RunStatus::CompletedWithErrors,
            "duplicate conn_index in group.connections must NOT classify as Complete"
        );

        let zero_bytes_ok = MeasurementGroupV2 {
            name: "zero-bytes".into(),
            direction: "up".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 1,
            started_connections: 1,
            succeeded_connections: 1,
            group_duration_ms: 10.0,
            aggregate_mbps: Some(10.0),
            confirmed_total_bytes: 0,
            probe_started_ms: None,
            probe_finished_ms: None,
            connections: vec![mk_conn(0, 0, DirectionOutcome::Ok)],
        };
        assert_eq!(
            MeasurementReportV2::classify_status(&[zero_bytes_ok], false, false),
            RunStatus::CompletedWithErrors,
            "Ok connection with 0 confirmed_bytes must NOT classify as Complete"
        );

        let total_mismatch = MeasurementGroupV2 {
            name: "total-mismatch".into(),
            direction: "up".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 2,
            started_connections: 2,
            succeeded_connections: 2,
            group_duration_ms: 10.0,
            aggregate_mbps: Some(20.0),
            confirmed_total_bytes: 9999,
            probe_started_ms: None,
            probe_finished_ms: None,
            connections: vec![
                mk_conn(0, 1024, DirectionOutcome::Ok),
                mk_conn(1, 1024, DirectionOutcome::Ok),
            ],
        };
        assert_eq!(
            MeasurementReportV2::classify_status(&[total_mismatch], false, false),
            RunStatus::CompletedWithErrors,
            "confirmed_total_bytes mismatching sum of ok connections must NOT classify as Complete"
        );

        let clean_group = MeasurementGroupV2 {
            name: "clean".into(),
            direction: "up".into(),
            volume_mode: GroupVolumeMode::SameTotalVolume,
            planned_connections: 2,
            started_connections: 2,
            succeeded_connections: 2,
            group_duration_ms: 10.0,
            aggregate_mbps: Some(20.0),
            confirmed_total_bytes: 2048,
            probe_started_ms: None,
            probe_finished_ms: None,
            connections: vec![
                mk_conn(0, 1024, DirectionOutcome::Ok),
                mk_conn(1, 1024, DirectionOutcome::Ok),
            ],
        };
        assert_eq!(
            MeasurementReportV2::classify_status_with_route(
                std::slice::from_ref(&clean_group),
                false,
                false,
                false
            ),
            RunStatus::Complete
        );
        assert_eq!(
            MeasurementReportV2::classify_status_with_route(
                std::slice::from_ref(&clean_group),
                false,
                false,
                true
            ),
            RunStatus::CompletedWithErrors,
            "route_changed=true must prevent Complete status"
        );
        assert_eq!(
            MeasurementReportV2::classify_status_with_route(
                std::slice::from_ref(&clean_group),
                true,
                false,
                true
            ),
            RunStatus::Cancelled
        );
        assert_eq!(
            MeasurementReportV2::classify_status_with_route(
                std::slice::from_ref(&clean_group),
                false,
                true,
                true
            ),
            RunStatus::Stopped
        );

        let mut report = MeasurementReportV2 {
            schema_version: 2,
            report_kind: REPORT_KIND_SERIES_MEASUREMENT.into(),
            status: RunStatus::Complete,
            build_version: "2.0.0".into(),
            mode: "lab".into(),
            node_label: "vps".into(),
            network_label: "isp".into(),
            transport_label: "tcp".into(),
            transport_source: TransportLabelSource::Negotiated,
            applied_mtu: 1340,
            reconnect_count: 0,
            route_changed: false,
            groups: vec![clean_group.clone()],
        };
        assert_eq!(report.derive_status(false, false), RunStatus::Complete);
        assert!(report.validate_invariants().is_ok());

        // route_changed=true fails Complete invariant and derives CompletedWithErrors.
        report.route_changed = true;
        assert_eq!(
            report.derive_status(false, false),
            RunStatus::CompletedWithErrors
        );
        assert!(report.validate_invariants().is_err());

        // Non-ok connection carrying confirmed_bytes or mbps violates byte invariants!
        let mut bad_non_ok_bytes = report.clone();
        bad_non_ok_bytes.route_changed = false;
        bad_non_ok_bytes.status = RunStatus::CompletedWithErrors;
        bad_non_ok_bytes.groups[0].succeeded_connections = 1;
        bad_non_ok_bytes.groups[0].confirmed_total_bytes = 1024;
        bad_non_ok_bytes.groups[0].connections[1] = ConnectionMeasurement {
            conn_index: 1,
            confirmed_bytes: 512,
            duration_ms: 10.0,
            mbps: None,
            outcome: DirectionOutcome::HttpStatus {
                code: 413,
                retry_after_secs: None,
                payload_rejected: true,
            },
            written_bytes: Some(512),
            mbps_source: None,
        };
        assert!(bad_non_ok_bytes.validate_invariants().is_err());

        let mut bad_non_ok_mbps = bad_non_ok_bytes.clone();
        bad_non_ok_mbps.groups[0].connections[1].confirmed_bytes = 0;
        bad_non_ok_mbps.groups[0].connections[1].mbps = Some(10.0);
        assert!(bad_non_ok_mbps.validate_invariants().is_err());

        let mut valid_partial = bad_non_ok_mbps;
        valid_partial.groups[0].connections[1].mbps = None;
        assert!(valid_partial.validate_invariants().is_ok());
    }

    /// Medium #10(a): Cancelling `PumpTaskGuard::finish_clean` mid-await MUST immediately abort
    /// the background pump task (0 leaked tasks), AND `closing_rx` wired to the upload half MUST
    /// unwind a stuck upload promptly on teardown.
    #[tokio::test]
    async fn pump_task_guard_finish_clean_is_cancel_safe_and_unwinds_stuck_upload() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // 1. Cancel `finish_clean` mid-await (at 25ms inside 250ms grace) -> task MUST abort!
        let dropped = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicUsize::new(0));
        let dropped_task = Arc::clone(&dropped);
        let ticks_task = Arc::clone(&ticks);
        let handle = tokio::spawn(async move {
            let _flag = DropFlag(dropped_task);
            loop {
                ticks_task.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let guard = PumpTaskGuard::new(handle);
        let (state, _send_err_rx, _closing_rx) = BridgeState::new();
        let timed_out =
            tokio::time::timeout(Duration::from_millis(25), guard.finish_clean(&state)).await;
        assert!(
            timed_out.is_err(),
            "outer timeout should cancel finish_clean mid-await"
        );

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            dropped.load(Ordering::SeqCst),
            "cancelling finish_clean mid-await MUST abort the background task (0 leaked tasks)"
        );
        let ticks_after_cancel = ticks.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            ticks_after_cancel,
            ticks.load(Ordering::SeqCst),
            "no ticks may occur after finish_clean cancellation"
        );

        // 2. Upload half watching `closing_rx`: even while `io` is held open (so `rr.read` is
        //    pending), `teardown.pump_guard.finish_clean(&state)` unwinds promptly (<100ms, NOT
        //    hitting the full 250ms grace timeout!).
        struct PendingStream;
        impl ProxyStream for PendingStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                _data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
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
        }
        let TunneledIo {
            io: _held_io,
            teardown,
        } = TunneledIo::new(Box::new(PendingStream));
        let t0 = Instant::now();
        teardown.pump_guard.finish_clean(&teardown.state).await;
        assert!(
            t0.elapsed() < Duration::from_millis(120),
            "closing_rx wired to upload half must unwind stuck rr.read promptly (<120ms), took {:?}",
            t0.elapsed()
        );
    }

    /// Medium #10(b): Stuck `stream.close()` / `stream.reset()` / `tls.shutdown()` during HTTP
    /// POST, plain/TLS finish, and Echo teardown MUST terminate within `CLEANUP_BUDGET` (500ms)
    /// and preserve the primary error!
    #[tokio::test]
    async fn stuck_stream_close_and_reset_terminate_within_cleanup_budget_preserving_primary_error()
    {
        struct StuckCleanupStream {
            recv_payload: Option<Bytes>,
            recv_sent: AtomicBool,
            hang_recv: bool,
            hang_close_and_reset: bool,
        }
        impl ProxyStream for StuckCleanupStream {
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
                let payload = self.recv_payload.clone();
                let hang = self.hang_recv;
                Box::pin(async move {
                    if hang {
                        std::future::pending().await
                    } else if !self.recv_sent.swap(true, Ordering::SeqCst)
                        && let Some(p) = payload
                    {
                        Ok(p)
                    } else {
                        Ok(Bytes::new())
                    }
                })
            }
            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let hang = self.hang_close_and_reset;
                Box::pin(async move {
                    if hang {
                        std::future::pending().await
                    } else {
                        Ok(())
                    }
                })
            }
            fn reset<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let hang = self.hang_close_and_reset;
                Box::pin(async move {
                    if hang {
                        std::future::pending().await
                    } else {
                        Ok(())
                    }
                })
            }
        }
        struct SingleFactoryTunnel {
            calls: AtomicUsize,
            factory: Box<dyn Fn(usize) -> Box<dyn ProxyStream> + Send + Sync>,
        }
        impl Tunnel for SingleFactoryTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let s = (self.factory)(idx);
                Box::pin(async move { Ok(s) })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        let (_tx, mut cancel) = watch::channel(false);

        // 1. POST primary error (HTTP 413) with permanently hung `reset()`:
        //    MUST finish within CLEANUP_BUDGET and preserve HTTP 413!
        let post_tunnel = SingleFactoryTunnel {
            calls: AtomicUsize::new(0),
            factory: Box::new(|_| {
                Box::new(StuckCleanupStream {
                    recv_payload: Some(Bytes::from_static(
                        b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )),
                    recv_sent: AtomicBool::new(false),
                    hang_recv: false,
                    hang_close_and_reset: true,
                })
            }),
        };
        let conn = SpeedtestStream::open(
            &post_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let t_post = Instant::now();
        let post_res = tokio::time::timeout(
            Duration::from_millis(1200),
            execute_http_post_upload(
                conn,
                "127.0.0.1",
                65_536,
                Duration::from_secs(1),
                &mut cancel,
            ),
        )
        .await
        .expect("POST with stuck stream.reset() MUST terminate within CLEANUP_BUDGET");
        assert!(
            t_post.elapsed() < Duration::from_millis(950),
            "POST cleanup should finish within CLEANUP_BUDGET (~500ms), took {:?}",
            t_post.elapsed()
        );
        assert_eq!(
            post_res.outcome,
            DirectionOutcome::HttpStatus {
                code: 413,
                retry_after_secs: None,
                payload_rejected: true,
            },
            "primary HTTP 413 error MUST be preserved when reset() hangs"
        );

        // 2. Clean SpeedtestStream::finish(true) with permanently hung `close()`:
        //    MUST terminate within CLEANUP_BUDGET!
        let close_tunnel = SingleFactoryTunnel {
            calls: AtomicUsize::new(0),
            factory: Box::new(|_| {
                Box::new(StuckCleanupStream {
                    recv_payload: None,
                    recv_sent: AtomicBool::new(false),
                    hang_recv: true,
                    hang_close_and_reset: true,
                })
            }),
        };
        let conn_clean = SpeedtestStream::open(
            &close_tunnel,
            "127.0.0.1",
            80,
            false,
            None,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let t_clean = Instant::now();
        let clean_errs = tokio::time::timeout(Duration::from_millis(1200), conn_clean.finish(true))
            .await
            .expect(
                "SpeedtestStream::finish(true) with stuck close() MUST terminate within CLEANUP_BUDGET",
            );
        assert!(
            t_clean.elapsed() < Duration::from_millis(950),
            "clean finish should be bounded by CLEANUP_BUDGET (~500ms), took {:?}",
            t_clean.elapsed()
        );
        assert!(
            clean_errs
                .iter()
                .any(|m| m.contains("timed out") || m.contains("close")),
            "secondary cleanup timeout should be recorded, got {clean_errs:?}"
        );

        // 2b. TLS SpeedtestStream::finish(true) with stuck send/close/reset MUST also terminate
        //     within CLEANUP_BUDGET and record secondary cleanup error!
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
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let tls_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_port = tls_l.local_addr().unwrap().port();
        let tls_srv = tokio::spawn(async move {
            if let Ok((sock, _)) = tls_l.accept().await
                && let Ok(_tls) = acceptor.accept(sock).await
            {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        struct FreezeAfterHandshakeStream {
            reader: tokio::sync::Mutex<tokio::net::tcp::OwnedReadHalf>,
            writer: tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>,
            freeze: Arc<AtomicBool>,
        }
        impl ProxyStream for FreezeAfterHandshakeStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if self.freeze.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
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
            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn reset<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
        }
        struct FreezeTlsTunnel {
            freeze: Arc<AtomicBool>,
        }
        impl Tunnel for FreezeTlsTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let freeze = Arc::clone(&self.freeze);
                Box::pin(async move {
                    let sock = tokio::net::TcpStream::connect(target)
                        .await
                        .map_err(|_| ClientError::ConnectFailed)?;
                    let (r, w) = sock.into_split();
                    Ok(Box::new(FreezeAfterHandshakeStream {
                        reader: tokio::sync::Mutex::new(r),
                        writer: tokio::sync::Mutex::new(w),
                        freeze,
                    }) as Box<dyn ProxyStream>)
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
        let freeze = Arc::new(AtomicBool::new(false));
        let freeze_tunnel = FreezeTlsTunnel {
            freeze: Arc::clone(&freeze),
        };
        let tls_conn = SpeedtestStream::open(
            &freeze_tunnel,
            "localhost",
            tls_port,
            true,
            Some(client_tls),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        freeze.store(true, Ordering::SeqCst);
        let t_tls_clean = Instant::now();
        let tls_clean_errs = tokio::time::timeout(
            Duration::from_millis(1200),
            tls_conn.finish(true),
        )
        .await
        .expect("TLS finish(true) with stuck shutdown/reset MUST terminate within CLEANUP_BUDGET");
        tls_srv.abort();
        assert!(
            t_tls_clean.elapsed() < Duration::from_millis(950),
            "TLS finish(true) should be bounded by CLEANUP_BUDGET (~500ms), took {:?}",
            t_tls_clean.elapsed()
        );
        assert!(
            !tls_clean_errs.is_empty(),
            "stuck TLS shutdown/reset should record secondary cleanup failure"
        );

        // 3. Echo primary error (Timeout) with permanently hung `reset()`:
        //    MUST terminate within CLEANUP_BUDGET and preserve Timeout!
        let echo_tunnel = SingleFactoryTunnel {
            calls: AtomicUsize::new(0),
            factory: Box::new(|idx| {
                if idx == 0 {
                    // RTT stream: instant 32-byte zero ping echo + normal close.
                    Box::new(StuckCleanupStream {
                        recv_payload: Some(Bytes::from(vec![0u8; 32])),
                        recv_sent: AtomicBool::new(false),
                        hang_recv: false,
                        hang_close_and_reset: false,
                    })
                } else {
                    // Throughput stream: recv hangs (primary timeout), reset hangs forever!
                    Box::new(StuckCleanupStream {
                        recv_payload: None,
                        recv_sent: AtomicBool::new(false),
                        hang_recv: true,
                        hang_close_and_reset: true,
                    })
                }
            }),
        };
        let t_echo = Instant::now();
        let echo_report = tokio::time::timeout(
            Duration::from_millis(1400),
            benchmark_over_echo_with_options(
                &echo_tunnel,
                "127.0.0.1:9",
                65_536,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_millis(80),
                &mut cancel,
            ),
        )
        .await
        .expect("Echo benchmark with stuck reset() MUST terminate within CLEANUP_BUDGET")
        .unwrap();
        assert!(
            t_echo.elapsed() < Duration::from_millis(1100),
            "Echo teardown with stuck reset() should complete within ~80ms + CLEANUP_BUDGET, took {:?}",
            t_echo.elapsed()
        );
        assert_eq!(echo_report.status, RunStatus::CompletedWithErrors);
        assert!(
            matches!(
                echo_report.download_outcome,
                DirectionOutcome::Timeout { .. }
            ),
            "primary echo Timeout must be preserved when reset() hangs, got {:?}",
            echo_report.download_outcome
        );
    }

    fn make_test_localhost_tls_pair() -> (TlsAcceptor, Arc<rustls::ClientConfig>) {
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
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        (acceptor, client_tls)
    }

    /// M5: Early 200 OK with spoofed `X-Confirmed-Bytes` and a delayed 1-byte response body,
    /// slow flush, payload smaller than the 64 KiB duplex buffer, and early non-2xx errors
    /// MUST all be classified honestly over BOTH plain HTTP and TLS.
    #[tokio::test]
    async fn m5_early_2xx_delayed_body_slow_flush_small_payload_and_early_error_http_and_tls() {
        #[derive(Clone, Copy)]
        enum M5ServerMode {
            /// Sends `200 OK` + spoofed `X-Confirmed-Bytes` + `Content-Length: 1` immediately
            /// after request headers, drains full upload body, then releases the final 1 byte.
            Early200DelayedOneByteBody,
            /// Sends `200 OK` + spoofed `X-Confirmed-Bytes` immediately on connect/handshake
            /// (before body flush completes), then drains body.
            ImmediateEarly200BeforeBody,
            /// Waits until ALL `expected_body` bytes are received, then replies `200 OK` +
            /// exact `X-Confirmed-Bytes`.
            HonestAfterFullBody,
            /// Immediately replies `413 Payload Too Large` without waiting for body.
            Early413,
        }

        async fn handle_m5_stream<S: AsyncRead + AsyncWrite + Unpin>(
            mut stream: S,
            expected_body: usize,
            mode: M5ServerMode,
        ) {
            if matches!(mode, M5ServerMode::ImmediateEarly200BeforeBody) {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {expected_body}\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.flush().await;
            }
            let mut req = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let hend = loop {
                if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                req.extend_from_slice(&tmp[..n]);
            };
            match mode {
                M5ServerMode::Early413 => {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = stream.shutdown().await;
                    return;
                }
                M5ServerMode::Early200DelayedOneByteBody => {
                    // Send full 200 headers BEFORE the body arrives, holding back the 1-byte body!
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {expected_body}\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.flush().await;
                }
                M5ServerMode::ImmediateEarly200BeforeBody | M5ServerMode::HonestAfterFullBody => {}
            }

            let mut got = req.len().saturating_sub(hend);
            let mut drain = vec![0u8; 32 * 1024];
            while got < expected_body {
                let n = stream.read(&mut drain).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                got += n;
            }

            match mode {
                M5ServerMode::Early200DelayedOneByteBody
                | M5ServerMode::ImmediateEarly200BeforeBody => {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let _ = stream.write_all(b"z").await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
                M5ServerMode::HonestAfterFullBody => {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: {got}\r\nContent-Length: 1\r\nConnection: close\r\n\r\ny"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
                M5ServerMode::Early413 => unreachable!(),
            }
        }

        struct ArmedSlowSendStream {
            reader: tokio::sync::Mutex<tokio::net::tcp::OwnedReadHalf>,
            writer: tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>,
            armed: Arc<AtomicBool>,
            delay: Duration,
            send_started: Arc<tokio::sync::Notify>,
        }
        impl ProxyStream for ArmedSlowSendStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if self.armed.load(Ordering::SeqCst) {
                        self.send_started.notify_waiters();
                        tokio::time::sleep(self.delay).await;
                    }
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
        struct ArmedSlowSendTunnel {
            armed: Arc<AtomicBool>,
            delay: Duration,
            send_started: Arc<tokio::sync::Notify>,
        }
        impl Tunnel for ArmedSlowSendTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let armed = Arc::clone(&self.armed);
                let delay = self.delay;
                let send_started = Arc::clone(&self.send_started);
                Box::pin(async move {
                    let sock = tokio::net::TcpStream::connect(target)
                        .await
                        .map_err(|_| ClientError::ConnectFailed)?;
                    let _ = sock.set_nodelay(true);
                    let (r, w) = sock.into_split();
                    Ok(Box::new(ArmedSlowSendStream {
                        reader: tokio::sync::Mutex::new(r),
                        writer: tokio::sync::Mutex::new(w),
                        armed,
                        delay,
                        send_started,
                    }) as Box<dyn ProxyStream>)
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

        let (acceptor, client_tls) = make_test_localhost_tls_pair();
        let timeouts = TransferTimeouts {
            idle_timeout: Duration::from_secs(2),
            overall_deadline: Duration::from_secs(6),
        };
        let (_tx, mut cancel) = watch::channel(false);

        for use_tls in [false, true] {
            let host = if use_tls { "localhost" } else { "127.0.0.1" };
            let tls_cfg = if use_tls {
                Some(Arc::clone(&client_tls))
            } else {
                None
            };

            // (a) Early 200 OK + spoofed X-Confirmed-Bytes + Content-Length: 1 with DELAYED
            //     1-byte response body (large 256 KiB paced POST): MUST NOT become ServerConfirmed!
            {
                const LARGE_BYTES: usize = 256 * 1024;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let acc = acceptor.clone();
                let srv = tokio::spawn(async move {
                    if let Ok((sock, _)) = listener.accept().await {
                        let _ = sock.set_nodelay(true);
                        if use_tls {
                            if let Ok(tls) = acc.accept(sock).await {
                                handle_m5_stream(
                                    tls,
                                    LARGE_BYTES,
                                    M5ServerMode::Early200DelayedOneByteBody,
                                )
                                .await;
                            }
                        } else {
                            handle_m5_stream(
                                sock,
                                LARGE_BYTES,
                                M5ServerMode::Early200DelayedOneByteBody,
                            )
                            .await;
                        }
                    }
                });
                let paced_tunnel = PacedLoopbackTunnel {
                    pace_per_send: Duration::from_millis(15),
                    stall_after_bytes: None,
                };
                let conn = SpeedtestStream::open(
                    &paced_tunnel,
                    host,
                    port,
                    use_tls,
                    tls_cfg.clone(),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                let res = execute_http_post_upload_with_timeouts(
                    conn,
                    host,
                    LARGE_BYTES,
                    timeouts,
                    &mut cancel,
                )
                .await;
                srv.abort();
                assert_eq!(
                    res.outcome,
                    DirectionOutcome::Ok,
                    "delayed 1-byte body early-200 (tls={use_tls}) should complete Ok"
                );
                assert_eq!(
                    res.mbps_source,
                    Some(UploadMbpsSource::HttpResponse),
                    "early 200 with delayed 1-byte body (tls={use_tls}) MUST stay HttpResponse, NEVER ServerConfirmed"
                );
                assert_eq!(
                    res.confirmed_bytes, None,
                    "early 200 with delayed 1-byte body (tls={use_tls}) MUST keep confirmed_bytes=None"
                );
                assert!(
                    res.attestation_note
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains("early 2xx")),
                    "expected early-2xx attestation note (tls={use_tls}), got {:?}",
                    res.attestation_note
                );
                assert!(
                    res.duration_ms.unwrap() >= 180.0,
                    "duration must preserve max(read_duration, write_duration) (>=180ms, tls={use_tls}), got {:?}",
                    res.duration_ms
                );
                assert!(res.cleanup_errors.is_empty());
            }

            // (b) Payload SMALLER than 64 KiB duplex buffer (8 KiB) + slow bridge flush + early
            //     200 OK: local `written_body` reaches 8 KiB immediately inside the duplex buffer,
            //     while bridge flush has NOT completed yet -> MUST stay HttpResponse, NEVER ServerConfirmed!
            {
                const SMALL_BYTES: usize = 8 * 1024;
                let send_started = Arc::new(tokio::sync::Notify::new());
                let send_started_srv = Arc::clone(&send_started);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let acc = acceptor.clone();
                let srv = tokio::spawn(async move {
                    if let Ok((sock, _)) = listener.accept().await {
                        let _ = sock.set_nodelay(true);
                        if use_tls {
                            if let Ok(tls) = acc.accept(sock).await {
                                // Wait until the client has written all 8 KiB locally into the
                                // 64 KiB duplex buffer and entered the delayed `ProxyStream::send`,
                                // so `written_body == 8 KiB` while bridge flush is STILL in flight!
                                send_started_srv.notified().await;
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                handle_m5_stream(
                                    tls,
                                    SMALL_BYTES,
                                    M5ServerMode::ImmediateEarly200BeforeBody,
                                )
                                .await;
                            }
                        } else {
                            send_started_srv.notified().await;
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            handle_m5_stream(
                                sock,
                                SMALL_BYTES,
                                M5ServerMode::ImmediateEarly200BeforeBody,
                            )
                            .await;
                        }
                    }
                });
                let armed = Arc::new(AtomicBool::new(false));
                let slow_tunnel = ArmedSlowSendTunnel {
                    armed: Arc::clone(&armed),
                    delay: Duration::from_millis(180),
                    send_started,
                };
                let conn = SpeedtestStream::open(
                    &slow_tunnel,
                    host,
                    port,
                    use_tls,
                    tls_cfg.clone(),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                // Arm slow flush AFTER TCP connect / TLS handshake completes!
                armed.store(true, Ordering::SeqCst);
                let res = execute_http_post_upload_with_timeouts(
                    conn,
                    host,
                    SMALL_BYTES,
                    timeouts,
                    &mut cancel,
                )
                .await;
                srv.abort();
                assert_eq!(res.outcome, DirectionOutcome::Ok);
                assert_eq!(res.written_bytes, SMALL_BYTES as u64);
                assert_eq!(
                    res.mbps_source,
                    Some(UploadMbpsSource::HttpResponse),
                    "small <64KiB POST with early 200 during slow flush (tls={use_tls}) MUST stay HttpResponse"
                );
                assert_eq!(
                    res.confirmed_bytes, None,
                    "small <64KiB POST with early 200 during slow flush (tls={use_tls}) MUST leave confirmed_bytes=None"
                );
                assert!(
                    res.duration_ms.unwrap() >= 140.0,
                    "small slow-flush POST must preserve max(read, write) duration (>=140ms, tls={use_tls}), got {:?}",
                    res.duration_ms
                );
            }

            // (c) Legitimate small payload (< 64 KiB) with slow flush where server waits until
            //     full body arrives BEFORE sending 200 OK -> MUST classify as ServerConfirmed!
            {
                const SMALL_BYTES: usize = 8 * 1024;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let acc = acceptor.clone();
                let srv = tokio::spawn(async move {
                    if let Ok((sock, _)) = listener.accept().await {
                        let _ = sock.set_nodelay(true);
                        if use_tls {
                            if let Ok(tls) = acc.accept(sock).await {
                                handle_m5_stream(
                                    tls,
                                    SMALL_BYTES,
                                    M5ServerMode::HonestAfterFullBody,
                                )
                                .await;
                            }
                        } else {
                            handle_m5_stream(sock, SMALL_BYTES, M5ServerMode::HonestAfterFullBody)
                                .await;
                        }
                    }
                });
                let armed = Arc::new(AtomicBool::new(false));
                let slow_tunnel = ArmedSlowSendTunnel {
                    armed: Arc::clone(&armed),
                    delay: Duration::from_millis(80),
                    send_started: Arc::new(tokio::sync::Notify::new()),
                };
                let conn = SpeedtestStream::open(
                    &slow_tunnel,
                    host,
                    port,
                    use_tls,
                    tls_cfg.clone(),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                armed.store(true, Ordering::SeqCst);
                let res = execute_http_post_upload_with_timeouts(
                    conn,
                    host,
                    SMALL_BYTES,
                    timeouts,
                    &mut cancel,
                )
                .await;
                srv.abort();
                assert_eq!(res.outcome, DirectionOutcome::Ok);
                assert_eq!(
                    res.mbps_source,
                    Some(UploadMbpsSource::ServerConfirmed),
                    "honest small <64KiB POST after full flush (tls={use_tls}) MUST achieve ServerConfirmed"
                );
                assert_eq!(res.confirmed_bytes, Some(SMALL_BYTES as u64));
                assert!(
                    res.duration_ms.unwrap() >= 65.0,
                    "honest slow-flush POST duration should reflect flush delay (tls={use_tls}), got {:?}",
                    res.duration_ms
                );
                assert!(res.cleanup_errors.is_empty());
            }

            // (d) Early non-2xx error (413) over BOTH HTTP and TLS -> stops immediately, no Mbps!
            {
                const LARGE_BYTES: usize = 256 * 1024;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let acc = acceptor.clone();
                let srv = tokio::spawn(async move {
                    if let Ok((sock, _)) = listener.accept().await {
                        let _ = sock.set_nodelay(true);
                        if use_tls {
                            if let Ok(tls) = acc.accept(sock).await {
                                handle_m5_stream(tls, LARGE_BYTES, M5ServerMode::Early413).await;
                            }
                        } else {
                            handle_m5_stream(sock, LARGE_BYTES, M5ServerMode::Early413).await;
                        }
                    }
                });
                let paced_tunnel = PacedLoopbackTunnel {
                    pace_per_send: Duration::from_millis(15),
                    stall_after_bytes: None,
                };
                let conn = SpeedtestStream::open(
                    &paced_tunnel,
                    host,
                    port,
                    use_tls,
                    tls_cfg,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                let res = execute_http_post_upload_with_timeouts(
                    conn,
                    host,
                    LARGE_BYTES,
                    timeouts,
                    &mut cancel,
                )
                .await;
                srv.abort();
                assert_eq!(
                    res.outcome,
                    DirectionOutcome::HttpStatus {
                        code: 413,
                        retry_after_secs: None,
                        payload_rejected: true,
                    },
                    "early 413 (tls={use_tls}) must preserve exact HttpStatus"
                );
                assert!(res.mbps.is_none());
                assert_eq!(res.confirmed_bytes, None);
                assert_eq!(res.mbps_source, None);
            }
        }
    }

    /// M6: Echo mode MUST verify echoed bytes against the deterministic sender pattern at exact
    /// byte offsets and enforce exact length with zero excess tail bytes. Both single-byte
    /// corruption and excess tail bytes MUST fail BOTH upload AND download and NEVER yield
    /// `EchoConfirmed` or enter confirmed medians.
    #[tokio::test]
    async fn m6_echo_verifies_payload_bytes_by_offset_and_rejects_excess_tail_bytes() {
        #[derive(Clone, Copy)]
        enum EchoFault {
            CorruptSingleByteAt(usize),
            ExcessInsideLastChunk(usize),
            ExcessSeparateTrailingChunk(usize),
            SwapFirstTwoHalves,
        }

        async fn spawn_faulty_echo_server(
            expected_bytes: usize,
            fault: EchoFault,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let conn_idx = Arc::new(AtomicUsize::new(0));
            let task = tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let _ = s.set_nodelay(true);
                    let idx = conn_idx.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if idx == 0 {
                            // Clean RTT probe connection.
                            let mut buf = [0u8; 64];
                            loop {
                                let n = s.read(&mut buf).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            let _ = s.shutdown().await;
                            return;
                        }
                        // Throughput connection: read full expected payload, then inject fault.
                        let mut data = Vec::with_capacity(expected_bytes);
                        let mut tmp = vec![0u8; 32 * 1024];
                        while data.len() < expected_bytes {
                            let n = s.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            data.extend_from_slice(&tmp[..n]);
                        }
                        match fault {
                            EchoFault::CorruptSingleByteAt(pos) => {
                                if pos < data.len() {
                                    data[pos] ^= 0x01;
                                }
                                let _ = s.write_all(&data).await;
                            }
                            EchoFault::ExcessInsideLastChunk(extra) => {
                                data.extend(std::iter::repeat_n(0xEEu8, extra));
                                let _ = s.write_all(&data).await;
                            }
                            EchoFault::ExcessSeparateTrailingChunk(extra) => {
                                let _ = s.write_all(&data).await;
                                let _ = s.flush().await;
                                tokio::time::sleep(Duration::from_millis(10)).await;
                                let _ = s.write_all(&vec![0xDDu8; extra]).await;
                            }
                            EchoFault::SwapFirstTwoHalves => {
                                let half = data.len() / 2;
                                let _ = s.write_all(&data[half..]).await;
                                let _ = s.write_all(&data[..half]).await;
                            }
                        }
                        let _ = s.flush().await;
                        let _ = s.shutdown().await;
                    });
                }
            });
            (addr, task)
        }

        let tunnel = DirectLoopbackTunnel {
            kind: Some(TransportKind::Tcp),
        };
        let (_tx, mut cancel) = watch::channel(false);

        // 1. Single-byte corruption at exact same length (mid-payload AND final byte)
        for corrupt_pos in [123usize, 4095usize] {
            const PAYLOAD_BYTES: usize = 4096;
            let (addr, srv) = spawn_faulty_echo_server(
                PAYLOAD_BYTES,
                EchoFault::CorruptSingleByteAt(corrupt_pos),
            )
            .await;
            let report = benchmark_over_echo_with_options(
                &tunnel,
                &addr,
                PAYLOAD_BYTES,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            srv.abort();

            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert!(
                matches!(
                    report.upload_outcome,
                    DirectionOutcome::IoError { ref reason } if reason.contains("payload mismatch")
                ),
                "corrupted echo byte at {corrupt_pos} MUST fail upload, got {:?}",
                report.upload_outcome
            );
            assert!(
                matches!(
                    report.download_outcome,
                    DirectionOutcome::IoError { ref reason } if reason.contains("payload mismatch")
                ),
                "corrupted echo byte at {corrupt_pos} MUST fail download, got {:?}",
                report.download_outcome
            );
            assert!(report.upload_mbps.is_none());
            assert!(report.download_mbps.is_none());
            assert_eq!(report.upload_mbps_source, None);
            assert_eq!(report.confirmed_upload_bytes, None);
            assert_eq!(report.confirmed_download_bytes, 0);
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 2. Excess tail bytes INSIDE the last chunk (also tested without half-close via mock stream!)
        {
            const PAYLOAD_BYTES: usize = 4096;
            const EXTRA: usize = 17;
            let (addr, srv) =
                spawn_faulty_echo_server(PAYLOAD_BYTES, EchoFault::ExcessInsideLastChunk(EXTRA))
                    .await;
            let report = benchmark_over_echo_with_options(
                &tunnel,
                &addr,
                PAYLOAD_BYTES,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            srv.abort();

            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                },
                "excess tail bytes in last chunk MUST fail upload (NEVER EchoConfirmed!)"
            );
            assert_eq!(
                report.download_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                }
            );
            assert!(report.upload_mbps.is_none());
            assert!(report.download_mbps.is_none());
            assert_eq!(report.upload_mbps_source, None);
            assert_eq!(report.confirmed_upload_bytes, None);
            assert_eq!(report.confirmed_download_bytes, 0);
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 3. Excess tail bytes arriving in a separate trailing chunk after exact `bytes`
        {
            const PAYLOAD_BYTES: usize = 4096;
            const EXTRA: usize = 9;
            let (addr, srv) = spawn_faulty_echo_server(
                PAYLOAD_BYTES,
                EchoFault::ExcessSeparateTrailingChunk(EXTRA),
            )
            .await;
            let report = benchmark_over_echo_with_options(
                &tunnel,
                &addr,
                PAYLOAD_BYTES,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            srv.abort();

            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                }
            );
            assert_eq!(
                report.download_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                }
            );
            assert_eq!(report.upload_mbps_source, None);
            assert_eq!(report.confirmed_upload_bytes, None);
            assert_eq!(report.confirmed_download_bytes, 0);
            assert!(!report.is_upload_server_confirmed());
        }

        // 4. Swapped halves at exact same length MUST fail both directions (proves offset check!)
        {
            const PAYLOAD_BYTES: usize = 4096;
            let (addr, srv) =
                spawn_faulty_echo_server(PAYLOAD_BYTES, EchoFault::SwapFirstTwoHalves).await;
            let report = benchmark_over_echo_with_options(
                &tunnel,
                &addr,
                PAYLOAD_BYTES,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            srv.abort();

            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert!(!report.upload_outcome.is_ok());
            assert!(!report.download_outcome.is_ok());
            assert_eq!(report.upload_mbps_source, None);
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 5. Excess tail bytes inside the last chunk on a stream WITHOUT half-close support
        //    (`supports_half_close() == false`): MUST still reject BOTH upload and download!
        {
            struct NoHalfCloseExcessEchoStream {
                is_rtt: bool,
                expected: usize,
                extra: usize,
                buf: tokio::sync::Mutex<Vec<u8>>,
                notify: Arc<tokio::sync::Notify>,
                replied: AtomicBool,
            }
            impl ProxyStream for NoHalfCloseExcessEchoStream {
                fn send<'life0, 'async_trait>(
                    &'life0 self,
                    data: Bytes,
                ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
                where
                    'life0: 'async_trait,
                    Self: 'async_trait,
                {
                    Box::pin(async move {
                        self.buf.lock().await.extend_from_slice(&data);
                        self.notify.notify_waiters();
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
                    Box::pin(async move {
                        loop {
                            let notified = self.notify.notified();
                            {
                                let mut g = self.buf.lock().await;
                                if self.is_rtt && g.len() >= 32 {
                                    let out = std::mem::take(&mut *g);
                                    return Ok(Bytes::from(out));
                                }
                                if !self.is_rtt && g.len() >= self.expected {
                                    if self.replied.swap(true, Ordering::SeqCst) {
                                        return Ok(Bytes::new());
                                    }
                                    let mut out = std::mem::take(&mut *g);
                                    out.extend(std::iter::repeat_n(0xAAu8, self.extra));
                                    return Ok(Bytes::from(out));
                                }
                            }
                            notified.await;
                        }
                    })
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
                fn supports_half_close(&self) -> bool {
                    false
                }
            }
            struct NoHalfCloseTunnel {
                calls: AtomicUsize,
                expected: usize,
                extra: usize,
            }
            impl Tunnel for NoHalfCloseTunnel {
                fn open<'life0, 'life1, 'async_trait>(
                    &'life0 self,
                    _target: &'life1 str,
                ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
                where
                    'life0: 'async_trait,
                    'life1: 'async_trait,
                    Self: 'async_trait,
                {
                    let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                    let expected = self.expected;
                    let extra = self.extra;
                    Box::pin(async move {
                        Ok(Box::new(NoHalfCloseExcessEchoStream {
                            is_rtt: idx == 0,
                            expected,
                            extra,
                            buf: tokio::sync::Mutex::new(Vec::new()),
                            notify: Arc::new(tokio::sync::Notify::new()),
                            replied: AtomicBool::new(false),
                        }) as Box<dyn ProxyStream>)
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
            const PAYLOAD_BYTES: usize = 2048;
            const EXTRA: usize = 11;
            let no_hc_tunnel = NoHalfCloseTunnel {
                calls: AtomicUsize::new(0),
                expected: PAYLOAD_BYTES,
                extra: EXTRA,
            };
            let report = benchmark_over_echo_with_options(
                &no_hc_tunnel,
                "127.0.0.1:9",
                PAYLOAD_BYTES,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                }
            );
            assert_eq!(
                report.download_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                }
            );
            assert_eq!(report.upload_mbps_source, None);
            assert_eq!(report.confirmed_upload_bytes, None);
            assert_eq!(report.confirmed_download_bytes, 0);
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }
    }

    /// M7: Panicking pump task, late `shutdown_write` (FIN) failure, hung `close()`/`reset()`
    /// sharing one monotonic `CLEANUP_BUDGET`, and cancellation during `finish` MUST ALL be
    /// surfaced across RTT, GET, POST, and Echo without overwriting primary HTTP errors or
    /// extending the 500ms budget.
    #[tokio::test]
    async fn m7_cleanup_propagates_pump_panic_late_fin_hung_close_and_cancel_within_monotonic_budget()
     {
        #[derive(Clone, Copy)]
        enum TeardownFault {
            None,
            PanicInShutdownWrite,
            LateShutdownWriteErr,
            HangClose,
            HangShutdownWriteAndReset,
            HangCloseFastReset,
        }

        struct FaultyTeardownStream {
            resp: Bytes,
            resp_sent: AtomicBool,
            fault: TeardownFault,
            reset_called: Arc<AtomicBool>,
            close_entered: Arc<tokio::sync::Notify>,
            /// For echo RTT / throughput mocks: if true, echoes sent bytes instead of canned HTTP.
            echo_mode: bool,
            echo_buf: tokio::sync::Mutex<Vec<u8>>,
            echo_notify: Arc<tokio::sync::Notify>,
            write_closed: AtomicBool,
        }

        impl FaultyTeardownStream {
            fn http(
                resp: Bytes,
                fault: TeardownFault,
                reset_called: Arc<AtomicBool>,
                close_entered: Arc<tokio::sync::Notify>,
            ) -> Self {
                Self {
                    resp,
                    resp_sent: AtomicBool::new(false),
                    fault,
                    reset_called,
                    close_entered,
                    echo_mode: false,
                    echo_buf: tokio::sync::Mutex::new(Vec::new()),
                    echo_notify: Arc::new(tokio::sync::Notify::new()),
                    write_closed: AtomicBool::new(false),
                }
            }

            fn echo(
                fault: TeardownFault,
                reset_called: Arc<AtomicBool>,
                close_entered: Arc<tokio::sync::Notify>,
            ) -> Self {
                Self {
                    resp: Bytes::new(),
                    resp_sent: AtomicBool::new(false),
                    fault,
                    reset_called,
                    close_entered,
                    echo_mode: true,
                    echo_buf: tokio::sync::Mutex::new(Vec::new()),
                    echo_notify: Arc::new(tokio::sync::Notify::new()),
                    write_closed: AtomicBool::new(false),
                }
            }
        }

        impl ProxyStream for FaultyTeardownStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if self.echo_mode {
                        self.echo_buf.lock().await.extend_from_slice(&data);
                        self.echo_notify.notify_waiters();
                    }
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
                Box::pin(async move {
                    if self.echo_mode {
                        loop {
                            let notified = self.echo_notify.notified();
                            {
                                let mut g = self.echo_buf.lock().await;
                                if !g.is_empty() {
                                    let out = std::mem::take(&mut *g);
                                    return Ok(Bytes::from(out));
                                }
                            }
                            if self.write_closed.load(Ordering::SeqCst) {
                                return Ok(Bytes::new());
                            }
                            notified.await;
                        }
                    } else if !self.resp_sent.swap(true, Ordering::SeqCst) {
                        Ok(self.resp.clone())
                    } else {
                        Ok(Bytes::new())
                    }
                })
            }

            fn shutdown_write<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let fault = self.fault;
                Box::pin(async move {
                    self.write_closed.store(true, Ordering::SeqCst);
                    self.echo_notify.notify_waiters();
                    match fault {
                        TeardownFault::PanicInShutdownWrite => {
                            panic!("simulated bridge pump panic in shutdown_write");
                        }
                        TeardownFault::LateShutdownWriteErr => {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            Err(ClientError::ConnectFailed)
                        }
                        TeardownFault::HangShutdownWriteAndReset => std::future::pending().await,
                        _ => Ok(()),
                    }
                })
            }

            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let fault = self.fault;
                Box::pin(async move {
                    self.close_entered.notify_waiters();
                    match fault {
                        TeardownFault::HangClose
                        | TeardownFault::HangShutdownWriteAndReset
                        | TeardownFault::HangCloseFastReset => std::future::pending().await,
                        _ => Ok(()),
                    }
                })
            }

            fn reset<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let fault = self.fault;
                Box::pin(async move {
                    self.reset_called.store(true, Ordering::SeqCst);
                    match fault {
                        TeardownFault::HangClose | TeardownFault::HangShutdownWriteAndReset => {
                            std::future::pending().await
                        }
                        _ => Ok(()),
                    }
                })
            }

            fn supports_half_close(&self) -> bool {
                true
            }
        }

        struct ScriptedTunnel {
            calls: AtomicUsize,
            factory: Box<dyn Fn(usize) -> Box<dyn ProxyStream> + Send + Sync>,
        }
        impl Tunnel for ScriptedTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let s = (self.factory)(idx);
                Box::pin(async move { Ok(s) })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        let rtt_200 = Bytes::from_static(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
        );
        let get_200 = {
            let mut v =
                b"HTTP/1.1 200 OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\n".to_vec();
            v.extend_from_slice(&[0x33u8; 128]);
            Bytes::from(v)
        };
        let post_200 = Bytes::from_static(
            b"HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: 128\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let post_413 = Bytes::from_static(
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );

        // 1. Direct unit check: panicking pump task MUST return JoinFailed (NEVER Clean!).
        {
            let (state, _send_err_rx, _closing_rx) = BridgeState::new();
            let guard = PumpTaskGuard::new(tokio::spawn(async {
                panic!("intentional pump panic");
            }));
            let outcome = guard.finish_clean(&state).await;
            assert!(
                matches!(outcome, PumpFinishOutcome::JoinFailed(ref m) if m.contains("panicked")),
                "panicking pump task MUST yield JoinFailed, got {outcome:?}"
            );
        }

        // 2. Panicking pump task during POST clean teardown MUST NOT leave status Complete
        //    and MUST NOT overwrite primary HTTP 200 outcome!
        {
            let (_tx, mut cancel) = watch::channel(false);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_200.clone();
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| {
                    let (resp, fault) = match idx {
                        0 => (rtt_r.clone(), TeardownFault::None),
                        1 => (get_r.clone(), TeardownFault::None),
                        _ => (post_r.clone(), TeardownFault::PanicInShutdownWrite),
                    };
                    Box::new(FaultyTeardownStream::http(
                        resp,
                        fault,
                        Arc::new(AtomicBool::new(false)),
                        Arc::new(tokio::sync::Notify::new()),
                    ))
                }),
            };
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(report.download_outcome, DirectionOutcome::Ok);
            assert_eq!(report.upload_outcome, DirectionOutcome::Ok);
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("upload:") && e.contains("panicked")),
                "POST pump panic must be recorded in cleanup_errors, got {:?}",
                report.cleanup_errors
            );
            assert!(ensure_cli_report_succeeded(&report).is_err());
        }

        // 3. Late `shutdown_write` (FIN) failure across RTT, GET, and POST:
        //    re-reading pump state after join MUST capture it and prevent RunStatus::Complete!
        for (fault_idx, expected_prefix) in
            [(0usize, "rtt_probe:"), (1, "download:"), (2, "upload:")]
        {
            let (_tx, mut cancel) = watch::channel(false);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_200.clone();
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| {
                    let resp = match idx {
                        0 => rtt_r.clone(),
                        1 => get_r.clone(),
                        _ => post_r.clone(),
                    };
                    let fault = if idx == fault_idx {
                        TeardownFault::LateShutdownWriteErr
                    } else {
                        TeardownFault::None
                    };
                    Box::new(FaultyTeardownStream::http(
                        resp,
                        fault,
                        Arc::new(AtomicBool::new(false)),
                        Arc::new(tokio::sync::Notify::new()),
                    ))
                }),
            };
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(
                report.status,
                RunStatus::CompletedWithErrors,
                "late shutdown_write error in {expected_prefix} must prevent Complete"
            );
            assert_eq!(report.download_outcome, DirectionOutcome::Ok);
            assert_eq!(report.upload_outcome, DirectionOutcome::Ok);
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with(expected_prefix) && e.contains("shutdown_write")),
                "late shutdown_write error in {expected_prefix} must be recorded, got {:?}",
                report.cleanup_errors
            );
        }

        // 4. Primary HTTP 413 + hung `reset()` MUST preserve HTTP 413 AND record cleanup error!
        {
            let (_tx, mut cancel) = watch::channel(false);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_413.clone();
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| {
                    let (resp, fault) = match idx {
                        0 => (rtt_r.clone(), TeardownFault::None),
                        1 => (get_r.clone(), TeardownFault::None),
                        _ => (post_r.clone(), TeardownFault::HangClose),
                    };
                    Box::new(FaultyTeardownStream::http(
                        resp,
                        fault,
                        Arc::new(AtomicBool::new(false)),
                        Arc::new(tokio::sync::Notify::new()),
                    ))
                }),
            };
            let t0 = Instant::now();
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert!(
                t0.elapsed() < Duration::from_millis(950),
                "primary 413 + hung reset must stay within single CLEANUP_BUDGET, took {:?}",
                t0.elapsed()
            );
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::HttpStatus {
                    code: 413,
                    retry_after_secs: None,
                    payload_rejected: true,
                },
                "secondary cleanup failure MUST NEVER overwrite primary HTTP 413"
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("upload:") && e.contains("timed out")),
                "secondary reset timeout must still be recorded, got {:?}",
                report.cleanup_errors
            );
        }

        // 5. Stacked hung `shutdown_write` (burns 250ms grace) + hung `reset` MUST share ONE
        //    single monotonic CLEANUP_BUDGET (500ms total, NOT 250ms + 500ms!) AND fail Complete!
        {
            let (_tx, mut cancel) = watch::channel(false);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_200.clone();
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| {
                    let (resp, fault) = match idx {
                        0 => (rtt_r.clone(), TeardownFault::None),
                        1 => (get_r.clone(), TeardownFault::HangShutdownWriteAndReset),
                        _ => (post_r.clone(), TeardownFault::None),
                    };
                    Box::new(FaultyTeardownStream::http(
                        resp,
                        fault,
                        Arc::new(AtomicBool::new(false)),
                        Arc::new(tokio::sync::Notify::new()),
                    ))
                }),
            };
            let t0 = Instant::now();
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert!(
                t0.elapsed() < Duration::from_millis(850),
                "stacked hung shutdown_write + hung reset must fit in ONE monotonic 500ms budget, took {:?}",
                t0.elapsed()
            );
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(report.download_outcome, DirectionOutcome::Ok);
            assert_eq!(report.upload_outcome, DirectionOutcome::Ok);
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("download:") && e.contains("clean close grace")),
                "download pump grace timeout must be preserved, got {:?}",
                report.cleanup_errors
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("download:") && e.contains("stream reset timed out")),
                "download hung reset timeout must ALSO be preserved (not dropped by Option::or), got {:?}",
                report.cleanup_errors
            );
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 6. Echo RTT and Echo throughput hung `close()` MUST NOT remain RunStatus::Complete!
        for (fault_idx, expected_prefix) in [(0usize, "rtt_probe:"), (1, "echo:")] {
            let (_tx, mut cancel) = watch::channel(false);
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| {
                    let fault = if idx == fault_idx {
                        TeardownFault::HangClose
                    } else {
                        TeardownFault::None
                    };
                    Box::new(FaultyTeardownStream::echo(
                        fault,
                        Arc::new(AtomicBool::new(false)),
                        Arc::new(tokio::sync::Notify::new()),
                    ))
                }),
            };
            let t0 = Instant::now();
            let report = benchmark_over_echo_with_options(
                &tunnel,
                "127.0.0.1:9",
                2048,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert!(
                t0.elapsed() < Duration::from_millis(950),
                "echo hung close ({expected_prefix}) must stay within CLEANUP_BUDGET, took {:?}",
                t0.elapsed()
            );
            assert_eq!(
                report.status,
                RunStatus::CompletedWithErrors,
                "echo hung close ({expected_prefix}) MUST NOT report Complete"
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with(expected_prefix) && e.contains("timed out")),
                "echo cleanup error ({expected_prefix}) must be recorded, got {:?}",
                report.cleanup_errors
            );
        }

        // 7a. Cooperative cancellation DURING clean finish (hung `close()`, fast `reset()`):
        //     escalates immediately to `reset()` and reports `RunStatus::Cancelled`!
        {
            let (cancel_tx, mut cancel_rx) = watch::channel(false);
            let reset_called = Arc::new(AtomicBool::new(false));
            let close_entered = Arc::new(tokio::sync::Notify::new());
            let close_entered_waiter = Arc::clone(&close_entered);
            let reset_c = Arc::clone(&reset_called);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_200.clone();
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| {
                    if idx < 2 {
                        let resp = if idx == 0 {
                            rtt_r.clone()
                        } else {
                            get_r.clone()
                        };
                        Box::new(FaultyTeardownStream::http(
                            resp,
                            TeardownFault::None,
                            Arc::new(AtomicBool::new(false)),
                            Arc::new(tokio::sync::Notify::new()),
                        ))
                    } else {
                        Box::new(FaultyTeardownStream::http(
                            post_r.clone(),
                            TeardownFault::HangCloseFastReset,
                            Arc::clone(&reset_c),
                            Arc::clone(&close_entered),
                        ))
                    }
                }),
            };
            let trigger = tokio::spawn(async move {
                close_entered_waiter.notified().await;
                tokio::time::sleep(Duration::from_millis(40)).await;
                let _ = cancel_tx.send(true);
            });
            let t0 = Instant::now();
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel_rx,
            )
            .await
            .unwrap();
            let _ = trigger.await;
            assert!(
                t0.elapsed() < Duration::from_millis(350),
                "cancel during hung close with fast reset must unwind quickly, took {:?}",
                t0.elapsed()
            );
            assert!(
                reset_called.load(Ordering::SeqCst),
                "cancel during clean close must escalate to reset()"
            );
            assert_eq!(report.status, RunStatus::Cancelled);
            assert!(
                !report.cleanup_errors.is_empty(),
                "cancel during finish must record cleanup error"
            );
        }

        // 7b. Cooperative cancellation DURING hung `close()` when `reset()` ALSO hangs:
        //     MUST stay within the ORIGINAL single monotonic 500ms budget (NOT 200ms + 500ms)!
        {
            let (cancel_tx, mut cancel_rx) = watch::channel(false);
            let reset_called = Arc::new(AtomicBool::new(false));
            let close_entered = Arc::new(tokio::sync::Notify::new());
            let close_entered_waiter = Arc::clone(&close_entered);
            let reset_c = Arc::clone(&reset_called);
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |_| {
                    Box::new(FaultyTeardownStream::http(
                        Bytes::new(),
                        TeardownFault::HangClose,
                        Arc::clone(&reset_c),
                        Arc::clone(&close_entered),
                    ))
                }),
            };
            let conn = SpeedtestStream::open(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            let trigger = tokio::spawn(async move {
                close_entered_waiter.notified().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = cancel_tx.send(true);
            });
            let t0 = Instant::now();
            let fin = conn.finish_with_cancel(true, Some(&mut cancel_rx)).await;
            let _ = trigger.await;
            assert!(
                t0.elapsed() < Duration::from_millis(680),
                "cancel at 200ms + hung reset MUST NOT extend original 500ms monotonic budget, took {:?}",
                t0.elapsed()
            );
            assert!(fin.cancelled);
            assert!(!fin.errors.is_empty());
            assert!(reset_called.load(Ordering::SeqCst));
        }

        // 7c. Future cancellation (dropping `SpeedtestStream::finish(true)` mid-await) MUST
        //     immediately abort the background pump task with zero leaked tasks!
        {
            struct DropTrackHangShutdownStream {
                shutdown_dropped: Arc<AtomicBool>,
                shutdown_entered: Arc<tokio::sync::Notify>,
            }
            impl ProxyStream for DropTrackHangShutdownStream {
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
                    Box::pin(async move { std::future::pending().await })
                }
                fn shutdown_write<'life0, 'async_trait>(
                    &'life0 self,
                ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
                where
                    'life0: 'async_trait,
                    Self: 'async_trait,
                {
                    struct Flag(Arc<AtomicBool>);
                    impl Drop for Flag {
                        fn drop(&mut self) {
                            self.0.store(true, Ordering::SeqCst);
                        }
                    }
                    let dropped = Arc::clone(&self.shutdown_dropped);
                    let entered = Arc::clone(&self.shutdown_entered);
                    Box::pin(async move {
                        let _f = Flag(dropped);
                        entered.notify_waiters();
                        std::future::pending::<leshiy_client::error::Result<()>>().await
                    })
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
                fn supports_half_close(&self) -> bool {
                    true
                }
            }
            let shutdown_dropped = Arc::new(AtomicBool::new(false));
            let shutdown_entered = Arc::new(tokio::sync::Notify::new());
            let sd_c = Arc::clone(&shutdown_dropped);
            let se_c = Arc::clone(&shutdown_entered);
            let tunnel = ScriptedTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |_| {
                    Box::new(DropTrackHangShutdownStream {
                        shutdown_dropped: Arc::clone(&sd_c),
                        shutdown_entered: Arc::clone(&se_c),
                    })
                }),
            };
            let conn = SpeedtestStream::open(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            let cancelled_finish =
                tokio::time::timeout(Duration::from_millis(40), conn.finish(true)).await;
            assert!(
                cancelled_finish.is_err(),
                "outer timeout should drop SpeedtestStream::finish mid-await"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                shutdown_dropped.load(Ordering::SeqCst),
                "dropping SpeedtestStream::finish mid-await MUST immediately abort the pump task"
            );
        }
    }

    /// M6 (Round 4): Separate trailing excess chunks MUST be rejected on BOTH
    /// `supports_half_close == true` AND `supports_half_close == false` (failing BOTH upload
    /// and download with `ExcessBody`), AND a healthy non-half-close echo run where remote EOF
    /// cannot be verified MUST be marked `EchoUnverifiedEof` and excluded from confirmed medians.
    #[tokio::test]
    async fn m6_echo_non_half_close_catches_separate_trailing_chunk_and_marks_unverified_eof() {
        struct ConfigurableHalfCloseTcpStream {
            reader: tokio::sync::Mutex<tokio::net::tcp::OwnedReadHalf>,
            writer: tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>,
            half_close: bool,
        }
        impl ProxyStream for ConfigurableHalfCloseTcpStream {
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
                    if self.half_close {
                        self.writer
                            .lock()
                            .await
                            .shutdown()
                            .await
                            .map_err(|_| ClientError::ConnectFailed)
                    } else {
                        Ok(())
                    }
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
                self.half_close
            }
        }
        struct ConfigurableHalfCloseTunnel {
            half_close: bool,
        }
        impl Tunnel for ConfigurableHalfCloseTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let half_close = self.half_close;
                Box::pin(async move {
                    let sock = tokio::net::TcpStream::connect(target)
                        .await
                        .map_err(|_| ClientError::ConnectFailed)?;
                    let _ = sock.set_nodelay(true);
                    let (r, w) = sock.into_split();
                    Ok(Box::new(ConfigurableHalfCloseTcpStream {
                        reader: tokio::sync::Mutex::new(r),
                        writer: tokio::sync::Mutex::new(w),
                        half_close,
                    }) as Box<dyn ProxyStream>)
                })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        const PAYLOAD_BYTES: usize = 4096;
        const EXTRA: usize = 13;
        let (_tx, mut cancel) = watch::channel(false);

        // 1. Separate trailing excess chunk MUST fail BOTH upload and download for BOTH
        //    `supports_half_close == true` AND `supports_half_close == false`!
        for half_close in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let conn_idx = Arc::new(AtomicUsize::new(0));
            let srv = tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let _ = s.set_nodelay(true);
                    let idx = conn_idx.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if idx == 0 {
                            let mut buf = [0u8; 64];
                            loop {
                                let n = s.read(&mut buf).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            let _ = s.shutdown().await;
                            return;
                        }
                        let mut data = Vec::with_capacity(PAYLOAD_BYTES);
                        let mut tmp = vec![0u8; 32 * 1024];
                        while data.len() < PAYLOAD_BYTES {
                            let n = s.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            data.extend_from_slice(&tmp[..n]);
                        }
                        // Send exact valid payload first, flush, pause briefly, then send a
                        // SEPARATE trailing excess chunk without closing first!
                        let _ = s.write_all(&data).await;
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        let _ = s.write_all(&[0xCCu8; EXTRA]).await;
                        let _ = s.flush().await;
                        let _ = s.shutdown().await;
                    });
                }
            });

            let tunnel = ConfigurableHalfCloseTunnel { half_close };
            let report = benchmark_over_echo_with_options(
                &tunnel,
                &addr,
                PAYLOAD_BYTES,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            srv.abort();

            assert_eq!(
                report.status,
                RunStatus::CompletedWithErrors,
                "separate trailing chunk (half_close={half_close}) MUST fail run"
            );
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                },
                "separate trailing chunk (half_close={half_close}) MUST fail upload with ExcessBody"
            );
            assert_eq!(
                report.download_outcome,
                DirectionOutcome::ExcessBody {
                    received: (PAYLOAD_BYTES + EXTRA) as u64,
                    expected: PAYLOAD_BYTES as u64,
                },
                "separate trailing chunk (half_close={half_close}) MUST fail download with ExcessBody"
            );
            assert!(report.upload_mbps.is_none());
            assert!(report.download_mbps.is_none());
            assert_eq!(report.upload_mbps_source, None);
            assert_eq!(report.confirmed_upload_bytes, None);
            assert_eq!(report.confirmed_download_bytes, 0);
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 2. Healthy standard echo server (stays open waiting for client FIN):
        //    - half_close == true  -> EchoConfirmed, confirmed_upload_bytes = Some(N), enters median
        //    - half_close == false -> EchoUnverifiedEof, confirmed_upload_bytes = None,
        //                             explicit attestation note, EXCLUDED from confirmed medians!
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap().to_string();
        let echo_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                let _ = s.set_nodelay(true);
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
                    let _ = s.shutdown().await;
                });
            }
        });

        let hc_report = benchmark_over_echo_with_options(
            &ConfigurableHalfCloseTunnel { half_close: true },
            &echo_addr,
            PAYLOAD_BYTES,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://test#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();
        assert_eq!(hc_report.status, RunStatus::Complete);
        assert_eq!(hc_report.upload_outcome, DirectionOutcome::Ok);
        assert_eq!(hc_report.download_outcome, DirectionOutcome::Ok);
        assert_eq!(
            hc_report.upload_mbps_source,
            Some(UploadMbpsSource::EchoConfirmed)
        );
        assert_eq!(hc_report.confirmed_upload_bytes, Some(PAYLOAD_BYTES as u64));
        assert_eq!(hc_report.upload_attestation_note, None);
        assert!(hc_report.is_upload_server_confirmed());
        assert_eq!(
            confirmed_upload_median_mbps(std::slice::from_ref(&hc_report)),
            hc_report.upload_mbps
        );

        let no_hc_report = benchmark_over_echo_with_options(
            &ConfigurableHalfCloseTunnel { half_close: false },
            &echo_addr,
            PAYLOAD_BYTES,
            1,
            1.0,
            SpeedtestTransport::Tcp,
            "leshiy://test#<redacted>",
            Duration::from_secs(2),
            &mut cancel,
        )
        .await
        .unwrap();
        echo_srv.abort();

        assert_eq!(no_hc_report.status, RunStatus::Complete);
        assert_eq!(no_hc_report.upload_outcome, DirectionOutcome::Ok);
        assert_eq!(no_hc_report.download_outcome, DirectionOutcome::Ok);
        assert!(no_hc_report.upload_mbps.is_some());
        assert!(no_hc_report.download_mbps.is_some());
        assert_eq!(
            no_hc_report.upload_mbps_source,
            Some(UploadMbpsSource::EchoUnverifiedEof)
        );
        assert_eq!(no_hc_report.confirmed_upload_bytes, None);
        assert_eq!(
            no_hc_report.upload_attestation_note.as_deref(),
            Some(NOTE_ECHO_UNVERIFIED_EOF)
        );
        assert!(!no_hc_report.is_upload_server_confirmed());
        assert_eq!(
            confirmed_upload_median_mbps(std::slice::from_ref(&no_hc_report)),
            None
        );
        // Combined slice: ONLY the EOF-verified half-close report contributes to the median.
        assert_eq!(
            confirmed_upload_median_mbps(&[hc_report.clone(), no_hc_report.clone()]),
            hc_report.upload_mbps
        );
        let tbl = render_table(&no_hc_report);
        assert!(
            tbl.contains(NOTE_ECHO_UNVERIFIED_EOF) && !tbl.contains("echo_confirmed"),
            "non-half-close echo table must display unverified-EOF note, got:\n{tbl}"
        );
        let json = serde_json::to_string(&no_hc_report).unwrap();
        assert!(json.contains("\"echo_unverified_eof\""));
        let parsed: SpeedtestReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.status, no_hc_report.status);
        assert_eq!(
            parsed.upload_mbps_source,
            Some(UploadMbpsSource::EchoUnverifiedEof)
        );
        assert_eq!(parsed.confirmed_upload_bytes, None);
        assert_eq!(
            parsed.upload_attestation_note.as_deref(),
            Some(NOTE_ECHO_UNVERIFIED_EOF)
        );
        assert_eq!(parsed.upload_outcome, DirectionOutcome::Ok);
        assert_eq!(parsed.download_outcome, DirectionOutcome::Ok);
        assert!(parsed.cleanup_errors.is_empty());
        assert!((parsed.upload_mbps.unwrap() - no_hc_report.upload_mbps.unwrap()).abs() < 1e-9);
        assert!(!parsed.is_upload_server_confirmed());

        // Connection-level confirmed median helper must also exclude EchoUnverifiedEof.
        let conns = vec![
            ConnectionMeasurement {
                conn_index: 0,
                confirmed_bytes: PAYLOAD_BYTES as u64,
                duration_ms: 10.0,
                mbps: Some(50.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(PAYLOAD_BYTES as u64),
                mbps_source: Some(UploadMbpsSource::EchoConfirmed),
            },
            ConnectionMeasurement {
                conn_index: 1,
                confirmed_bytes: PAYLOAD_BYTES as u64,
                duration_ms: 10.0,
                mbps: Some(999.0),
                outcome: DirectionOutcome::Ok,
                written_bytes: Some(PAYLOAD_BYTES as u64),
                mbps_source: Some(UploadMbpsSource::EchoUnverifiedEof),
            },
        ];
        assert_eq!(
            confirmed_connection_median_mbps(&conns, Some(PAYLOAD_BYTES as u64)),
            Some(50.0)
        );
        assert_eq!(
            confirmed_connection_median_mbps(&conns[1..], Some(PAYLOAD_BYTES as u64)),
            None
        );
    }

    /// M7 (Round 4):
    /// 1. Simultaneous primary connection failure + panicking pump join + hung reset MUST all stay
    ///    within ONE single 500ms monotonic `CLEANUP_BUDGET` and preserve ALL errors (primary +
    ///    every distinct cleanup failure, never dropping secondary errors via `Option::or`).
    /// 2. Early TLS fatal-alert failure AND early TLS handshake timeout with failing/hung teardown
    ///    MUST surface all teardown errors in `cleanup_errors` while keeping the primary outcome.
    /// 3. Errored echo RTT probes with failing/hung `reset()` MUST surface teardown errors in
    ///    `cleanup_errors` while preserving the primary RTT failure outcome.
    #[tokio::test]
    async fn m7_simultaneous_primary_failure_pump_panic_and_hung_reset_preserve_all_errors_within_single_deadline()
     {
        struct FactoryTunnel {
            calls: AtomicUsize,
            factory: Box<dyn Fn(usize) -> Box<dyn ProxyStream> + Send + Sync>,
        }
        impl Tunnel for FactoryTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let s = (self.factory)(idx);
                Box::pin(async move { Ok(s) })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        struct CannedHttpStream {
            resp: Bytes,
            sent: AtomicBool,
        }
        impl ProxyStream for CannedHttpStream {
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
                Box::pin(async move {
                    if !self.sent.swap(true, Ordering::SeqCst) {
                        Ok(self.resp.clone())
                    } else {
                        Ok(Bytes::new())
                    }
                })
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
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let rtt_200 = Bytes::from_static(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
        );
        let get_200 = {
            let mut v =
                b"HTTP/1.1 200 OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\n".to_vec();
            v.extend_from_slice(&[0x44u8; 128]);
            Bytes::from(v)
        };

        // 1. Simultaneous primary connection failure (`send()` -> Err) + panicking pump join
        //    (`recv()` panics right after `send()` sets send_err) + hung `reset()` during POST:
        //    ALL 3 errors MUST be preserved within ONE 500ms monotonic CLEANUP_BUDGET!
        {
            struct TripleFaultPostStream {
                send_failed: Arc<tokio::sync::Notify>,
                reset_called: Arc<AtomicBool>,
            }
            impl ProxyStream for TripleFaultPostStream {
                fn send<'life0, 'async_trait>(
                    &'life0 self,
                    _data: Bytes,
                ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
                where
                    'life0: 'async_trait,
                    Self: 'async_trait,
                {
                    Box::pin(async move {
                        self.send_failed.notify_one();
                        Err(ClientError::ConnectFailed)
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
                        self.send_failed.notified().await;
                        // Give `write_fut` a brief moment to observe `send_err` and enter POST's
                        // `drain_grace` before `down` panics the pump task and drops `rw`.
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        panic!("simulated pump join panic during primary connection failure");
                    })
                }
                fn close<'life0, 'async_trait>(
                    &'life0 self,
                ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
                where
                    'life0: 'async_trait,
                    Self: 'async_trait,
                {
                    Box::pin(async move { std::future::pending().await })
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
                        std::future::pending().await
                    })
                }
                fn supports_half_close(&self) -> bool {
                    true
                }
            }

            let (_tx, mut cancel) = watch::channel(false);
            let reset_called = Arc::new(AtomicBool::new(false));
            let reset_c = Arc::clone(&reset_called);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let tunnel = FactoryTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| match idx {
                    0 => Box::new(CannedHttpStream {
                        resp: rtt_r.clone(),
                        sent: AtomicBool::new(false),
                    }),
                    1 => Box::new(CannedHttpStream {
                        resp: get_r.clone(),
                        sent: AtomicBool::new(false),
                    }),
                    _ => Box::new(TripleFaultPostStream {
                        send_failed: Arc::new(tokio::sync::Notify::new()),
                        reset_called: Arc::clone(&reset_c),
                    }),
                }),
            };

            let t0 = Instant::now();
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            let elapsed = t0.elapsed();

            assert!(
                elapsed < Duration::from_millis(850),
                "primary failure + panicking join + hung reset MUST stay within ONE 500ms budget, took {elapsed:?}"
            );
            assert!(reset_called.load(Ordering::SeqCst));
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(report.download_outcome, DirectionOutcome::Ok);
            assert!(
                matches!(report.upload_outcome, DirectionOutcome::IoError { .. }),
                "primary connection IoError MUST be preserved intact, got {:?}",
                report.upload_outcome
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("upload:") && e.contains("panicked")),
                "panicking pump join MUST be preserved in cleanup_errors, got {:?}",
                report.cleanup_errors
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("upload:") && e.contains("stream reset timed out")),
                "hung stream reset timeout MUST ALSO be preserved in cleanup_errors, got {:?}",
                report.cleanup_errors
            );
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 2a. Early TLS fatal-alert failure + panicking pump join + hung reset during
        //     `SpeedtestStream::open`: MUST preserve primary `TlsError` AND surface BOTH
        //     teardown errors in `cleanup_errors` within ONE single 500ms deadline!
        {
            struct EarlyTlsAlertPanicHungResetStream {
                recv_calls: AtomicUsize,
            }
            impl ProxyStream for EarlyTlsAlertPanicHungResetStream {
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
                    Box::pin(async move {
                        let call = self.recv_calls.fetch_add(1, Ordering::SeqCst);
                        if call == 0 {
                            // TLS record: Alert (0x15), TLS 1.2 (0x03 0x03), len 2, Fatal (0x02),
                            // HandshakeFailure (0x28). Written synchronously to duplex, then 2nd
                            // recv() in the same loop immediately panics the pump task!
                            Ok(Bytes::from_static(&[
                                0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28,
                            ]))
                        } else {
                            panic!("simulated pump panic during early TLS handshake failure");
                        }
                    })
                }
                fn close<'life0, 'async_trait>(
                    &'life0 self,
                ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
                where
                    'life0: 'async_trait,
                    Self: 'async_trait,
                {
                    Box::pin(async move { std::future::pending().await })
                }
                fn reset<'life0, 'async_trait>(
                    &'life0 self,
                ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
                where
                    'life0: 'async_trait,
                    Self: 'async_trait,
                {
                    Box::pin(async move { std::future::pending().await })
                }
            }

            let (_tx, mut cancel) = watch::channel(false);
            let tunnel = FactoryTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(|_| {
                    Box::new(EarlyTlsAlertPanicHungResetStream {
                        recv_calls: AtomicUsize::new(0),
                    })
                }),
            };
            let t0 = Instant::now();
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "localhost",
                443,
                true,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            let elapsed = t0.elapsed();

            assert!(
                elapsed < Duration::from_millis(850),
                "early TLS failure + pump panic + hung reset MUST fit within single 500ms budget, took {elapsed:?}"
            );
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert!(
                matches!(report.upload_outcome, DirectionOutcome::TlsError { .. }),
                "primary TlsError must stay intact, got {:?}",
                report.upload_outcome
            );
            assert!(
                matches!(report.download_outcome, DirectionOutcome::TlsError { .. }),
                "primary TlsError must stay intact, got {:?}",
                report.download_outcome
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("rtt_probe:") && e.contains("panicked")),
                "early TLS teardown pump panic must surface in cleanup_errors, got {:?}",
                report.cleanup_errors
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("rtt_probe:") && e.contains("stream reset timed out")),
                "early TLS teardown hung reset must ALSO surface in cleanup_errors, got {:?}",
                report.cleanup_errors
            );
        }

        // 2b. Early TLS handshake timeout + failing `reset()` during `SpeedtestStream::open`:
        //     MUST preserve primary `Timeout { phase: "tls_handshake" }` AND surface teardown error!
        {
            struct EarlyTlsTimeoutFailResetStream;
            impl ProxyStream for EarlyTlsTimeoutFailResetStream {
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
                    Box::pin(async move { Err(ClientError::ConnectFailed) })
                }
            }

            let (_tx, mut cancel) = watch::channel(false);
            let tunnel = FactoryTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(|_| Box::new(EarlyTlsTimeoutFailResetStream)),
            };
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "localhost",
                443,
                true,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_millis(70),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::Timeout {
                    phase: "tls_handshake".into(),
                }
            );
            assert_eq!(
                report.download_outcome,
                DirectionOutcome::Timeout {
                    phase: "tls_handshake".into(),
                }
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("rtt_probe:") && e.contains("stream reset failed")),
                "early TLS handshake timeout teardown failure must surface in cleanup_errors, got {:?}",
                report.cleanup_errors
            );
        }

        // 3. Errored echo RTT probe with hung `reset()` AND with failing `reset()`:
        //    MUST preserve primary RTT failure AND surface teardown error in `cleanup_errors`!
        {
            struct EchoRttFaultStream {
                hang_recv: bool,
                hang_reset: bool,
            }
            impl ProxyStream for EchoRttFaultStream {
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
                    let hang = self.hang_recv;
                    Box::pin(async move {
                        if hang {
                            std::future::pending().await
                        } else {
                            Err(ClientError::ConnectFailed)
                        }
                    })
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
                    let hang = self.hang_reset;
                    Box::pin(async move {
                        if hang {
                            std::future::pending().await
                        } else {
                            Err(ClientError::ConnectFailed)
                        }
                    })
                }
            }

            let (_tx, mut cancel) = watch::channel(false);
            let io_err_tunnel = FactoryTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(|_| {
                    Box::new(EchoRttFaultStream {
                        hang_recv: false,
                        hang_reset: true,
                    })
                }),
            };
            let t0 = Instant::now();
            let report_io = benchmark_over_echo_with_options(
                &io_err_tunnel,
                "127.0.0.1:9",
                2048,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert!(
                t0.elapsed() < Duration::from_millis(850),
                "errored echo RTT probe + hung reset must fit in ONE 500ms budget, took {:?}",
                t0.elapsed()
            );
            assert_eq!(report_io.status, RunStatus::CompletedWithErrors);
            assert!(
                matches!(
                    report_io.upload_outcome,
                    DirectionOutcome::IoError { ref reason } if reason.contains("RTT ping recv")
                ),
                "primary echo RTT IoError must stay intact, got {:?}",
                report_io.upload_outcome
            );
            assert_eq!(report_io.download_outcome, report_io.upload_outcome);
            assert!(
                report_io
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("rtt_probe:") && e.contains("stream reset timed out")),
                "errored echo RTT hung reset must surface in cleanup_errors, got {:?}",
                report_io.cleanup_errors
            );
            assert!(ensure_cli_report_succeeded(&report_io).is_err());

            let timeout_tunnel = FactoryTunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(|_| {
                    Box::new(EchoRttFaultStream {
                        hang_recv: true,
                        hang_reset: false,
                    })
                }),
            };
            let report_to = benchmark_over_echo_with_options(
                &timeout_tunnel,
                "127.0.0.1:9",
                2048,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_millis(60),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(report_to.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report_to.upload_outcome,
                DirectionOutcome::Timeout {
                    phase: "rtt_probe_recv".into(),
                }
            );
            assert!(
                report_to
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("rtt_probe:") && e.contains("stream reset failed")),
                "errored echo RTT reset failure must surface in cleanup_errors, got {:?}",
                report_to.cleanup_errors
            );
        }
    }

    /// M7 (Round 4): Confirmed upload medians and `is_upload_server_confirmed()` MUST explicitly
    /// exclude cancelled/incomplete runs (`status != RunStatus::Complete`) AND runs with non-empty
    /// `cleanup_errors`, even when `upload_outcome == Ok`, `confirmed_upload_bytes == Some(bytes)`,
    /// and `upload_mbps_source == Some(ServerConfirmed | EchoConfirmed)`.
    #[test]
    fn m7_confirmed_median_excludes_cancelled_incomplete_and_uncleaned_runs() {
        let base = SpeedtestReport {
            schema_version: 2,
            report_kind: REPORT_KIND_CLI_SPEEDTEST.into(),
            status: RunStatus::Complete,
            target_uri_redacted: "leshiy://test#<redacted>".into(),
            requested_transport: "tcp".into(),
            transport: "tcp".into(),
            transport_source: "negotiated".into(),
            payload_bytes: 4_194_304,
            handshake_ms: 5.0,
            rtt_min_ms: 1.0,
            rtt_avg_ms: 1.5,
            rtt_max_ms: 2.0,
            jitter_ms: 0.2,
            upload_mbps: Some(40.0),
            upload_transport_mbps: Some(60.0),
            download_mbps: Some(80.0),
            upload_duration_ms: Some(100.0),
            download_duration_ms: Some(50.0),
            upload_written_bytes: 4_194_304,
            upload_mbps_source: Some(UploadMbpsSource::ServerConfirmed),
            upload_attestation_note: None,
            upload_stage: Some("complete".into()),
            confirmed_upload_bytes: Some(4_194_304),
            confirmed_download_bytes: 4_194_304,
            upload_outcome: DirectionOutcome::Ok,
            download_outcome: DirectionOutcome::Ok,
            estimated_wire_bytes: 4_250_000,
            overhead_percent: 1.3,
            cleanup_errors: Vec::new(),
        };

        let mut clean_60 = base.clone();
        clean_60.upload_mbps = Some(60.0);
        clean_60.upload_mbps_source = Some(UploadMbpsSource::EchoConfirmed);

        // Excluded #1: status == Cancelled (e.g. cancelled during post-upload teardown)
        let mut cancelled_run = base.clone();
        cancelled_run.status = RunStatus::Cancelled;
        cancelled_run.upload_mbps = Some(999.0);

        // Excluded #2: status == CompletedWithErrors (e.g. download failed or teardown failed)
        let mut incomplete_run = base.clone();
        incomplete_run.status = RunStatus::CompletedWithErrors;
        incomplete_run.upload_mbps = Some(999.0);

        // Excluded #3: status == Stopped
        let mut stopped_run = base.clone();
        stopped_run.status = RunStatus::Stopped;
        stopped_run.upload_mbps = Some(999.0);

        // Excluded #4: status == Complete YET non-empty cleanup_errors (hand-crafted/corrupt report)
        let mut uncleaned_run = base.clone();
        uncleaned_run.upload_mbps = Some(999.0);
        uncleaned_run
            .cleanup_errors
            .push("upload: stream close timed out within cleanup budget".into());

        // Excluded #5: non-half-close unverified-EOF echo
        let mut echo_unverified_eof = base.clone();
        echo_unverified_eof.upload_mbps = Some(999.0);
        echo_unverified_eof.upload_mbps_source = Some(UploadMbpsSource::EchoUnverifiedEof);
        echo_unverified_eof.confirmed_upload_bytes = None;

        assert!(base.is_upload_server_confirmed());
        assert!(clean_60.is_upload_server_confirmed());
        assert!(!cancelled_run.is_upload_server_confirmed());
        assert!(!incomplete_run.is_upload_server_confirmed());
        assert!(!stopped_run.is_upload_server_confirmed());
        assert!(!uncleaned_run.is_upload_server_confirmed());
        assert!(!echo_unverified_eof.is_upload_server_confirmed());

        let excluded = vec![
            cancelled_run,
            incomplete_run,
            stopped_run,
            uncleaned_run,
            echo_unverified_eof,
        ];
        assert_eq!(
            confirmed_upload_median_mbps(&excluded),
            None,
            "cancelled, incomplete, stopped, uncleaned, and unverified-EOF runs MUST NEVER enter confirmed medians"
        );

        let mut mixed = vec![base, clean_60];
        mixed.extend(excluded);
        assert_eq!(
            confirmed_upload_median_mbps(&mixed),
            Some(50.0),
            "median MUST be computed strictly over clean Complete runs with zero cleanup_errors"
        );
    }

    /// R5 / R4-07 (M7):
    /// 1. `clean == true` with `shutdown_write` failure MUST emit the `shutdown_write` error
    ///    EXACTLY ONCE (never duplicated into `send_err` / `bridge send failed`), while still
    ///    surfacing `shutdown_write_err` through `BridgeIo::poll_shutdown`.
    /// 2. `clean == false` with simultaneous `FIN`/`shutdown_write` error + genuine concurrent
    ///    `recv` I/O failure + failing `reset()` MUST preserve ALL THREE distinct errors in
    ///    `cleanup_errors` (0 duplicates, 0 internal-cancel noise) and exclude the run from
    ///    confirmed medians.
    /// 3. `clean == false` with ONLY expected internal cancel on `recv` (and `send`) + clean
    ///    `reset()` MUST keep `cleanup_errors` completely clean (0 spurious internal-cancel noise).
    #[tokio::test]
    async fn r5_r407_distinct_fin_read_io_and_reset_errors_no_duplicates_and_no_dropped_io() {
        struct R407Tunnel {
            calls: AtomicUsize,
            factory: Box<dyn Fn(usize) -> Box<dyn ProxyStream> + Send + Sync>,
        }
        impl Tunnel for R407Tunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<Box<dyn ProxyStream>>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let s = (self.factory)(idx);
                Box::pin(async move { Ok(s) })
            }
            fn closed<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, ()>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move { std::future::pending().await })
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        struct ScriptedR407Stream {
            send_hang: bool,
            send_entered: Arc<tokio::sync::Notify>,
            body_sent_bytes: Arc<AtomicUsize>,
            wait_send_bytes_for_resp: usize,
            send_progress: Arc<tokio::sync::Notify>,
            resp: Option<Bytes>,
            recv_calls: AtomicUsize,
            recv_io_err: Option<&'static str>,
            recv_hang_after_resp: bool,
            shutdown_write_err: Option<&'static str>,
            reset_err: Option<&'static str>,
            reset_called: Arc<AtomicBool>,
        }
        impl ScriptedR407Stream {
            fn clean_http(resp: Bytes) -> Self {
                Self {
                    send_hang: false,
                    send_entered: Arc::new(tokio::sync::Notify::new()),
                    body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                    wait_send_bytes_for_resp: 0,
                    send_progress: Arc::new(tokio::sync::Notify::new()),
                    resp: Some(resp),
                    recv_calls: AtomicUsize::new(0),
                    recv_io_err: None,
                    recv_hang_after_resp: false,
                    shutdown_write_err: None,
                    reset_err: None,
                    reset_called: Arc::new(AtomicBool::new(false)),
                }
            }
        }
        impl ProxyStream for ScriptedR407Stream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                data: Bytes,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let hang = self.send_hang;
                let entered = Arc::clone(&self.send_entered);
                let sent_bytes = Arc::clone(&self.body_sent_bytes);
                let progress = Arc::clone(&self.send_progress);
                Box::pin(async move {
                    entered.notify_one();
                    if hang {
                        std::future::pending::<()>().await;
                    }
                    sent_bytes.fetch_add(data.len(), Ordering::SeqCst);
                    progress.notify_waiters();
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
                let call = self.recv_calls.fetch_add(1, Ordering::SeqCst);
                let resp = self.resp.clone();
                let wait_bytes = self.wait_send_bytes_for_resp;
                let sent_bytes = Arc::clone(&self.body_sent_bytes);
                let progress = Arc::clone(&self.send_progress);
                let recv_err = self.recv_io_err;
                let hang_after = self.recv_hang_after_resp;
                Box::pin(async move {
                    if call == 0
                        && let Some(r) = resp
                    {
                        while sent_bytes.load(Ordering::SeqCst) < wait_bytes {
                            let notified = progress.notified();
                            if sent_bytes.load(Ordering::SeqCst) >= wait_bytes {
                                break;
                            }
                            notified.await;
                        }
                        return Ok(r);
                    }
                    if let Some(msg) = recv_err {
                        return Err(ClientError::Io(std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            msg,
                        )));
                    }
                    if hang_after {
                        std::future::pending().await
                    } else {
                        Ok(Bytes::new())
                    }
                })
            }
            fn shutdown_write<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, leshiy_client::error::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let err = self.shutdown_write_err;
                Box::pin(async move {
                    if let Some(msg) = err {
                        Err(ClientError::Io(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            msg,
                        )))
                    } else {
                        Ok(())
                    }
                })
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
                let err = self.reset_err;
                let called = Arc::clone(&self.reset_called);
                Box::pin(async move {
                    called.store(true, Ordering::SeqCst);
                    if let Some(msg) = err {
                        Err(ClientError::Io(std::io::Error::other(msg)))
                    } else {
                        Ok(())
                    }
                })
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let rtt_200 = Bytes::from_static(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
        );
        let get_200 = {
            let mut v =
                b"HTTP/1.1 200 OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\n".to_vec();
            v.extend_from_slice(&[0x55u8; 128]);
            Bytes::from(v)
        };
        let post_200 = Bytes::from_static(
            b"HTTP/1.1 200 OK\r\nX-Confirmed-Bytes: 128\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let post_413 = Bytes::from_static(
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let expected_post_req_bytes =
            "POST /__up HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 128\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
                .len()
                + 128;

        // 1a. BridgeState separation & BridgeIo::poll_shutdown surfacing without duplicating into send_err:
        {
            let (state, _send_err_rx, _closing_rx) = BridgeState::new();
            let state = Arc::new(state);
            state.set_shutdown_write_err(BridgeErrKind::sanitized_io("fin_only_error"));
            assert_eq!(
                state.get_shutdown_write_io_err().as_deref(),
                Some("fin_only_error")
            );
            assert_eq!(
                state.get_send_io_err(),
                None,
                "set_shutdown_write_err MUST NOT copy into send_err"
            );
            assert_eq!(state.get_send_err_msg(), None);
            let (local, _remote) = tokio::io::duplex(1024);
            let mut bridge_io = BridgeIo {
                duplex: local,
                state: Arc::clone(&state),
            };
            let shutdown_err = bridge_io
                .shutdown()
                .await
                .expect_err("BridgeIo::poll_shutdown must still surface shutdown_write_err");
            assert!(shutdown_err.to_string().contains("fin_only_error"));
        }

        // 1b. `clean == true` with `shutdown_write` failure (direct + end-to-end HTTP):
        //     `cleanup_errors` MUST contain the `shutdown_write` error EXACTLY ONCE (no duplicate `send:` entry).
        {
            let reset_called = Arc::new(AtomicBool::new(false));
            let tun_io = TunneledIo::new(Box::new(ScriptedR407Stream {
                send_hang: false,
                send_entered: Arc::new(tokio::sync::Notify::new()),
                body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                wait_send_bytes_for_resp: 0,
                send_progress: Arc::new(tokio::sync::Notify::new()),
                resp: None,
                recv_calls: AtomicUsize::new(0),
                recv_io_err: None,
                recv_hang_after_resp: false,
                shutdown_write_err: Some("fin_clean_only_boom"),
                reset_err: None,
                reset_called: Arc::clone(&reset_called),
            }));
            let res = tun_io
                .close_clean_until_with_cancel(tokio::time::Instant::now() + CLEANUP_BUDGET, None)
                .await;
            assert!(reset_called.load(Ordering::SeqCst));
            assert_eq!(
                res.errors.len(),
                1,
                "clean == true with shutdown_write error MUST emit EXACTLY 1 error (no duplicate send error), got {:?}",
                res.errors
            );
            assert!(
                res.errors[0].contains("shutdown_write")
                    && res.errors[0].contains("fin_clean_only_boom"),
                "expected shutdown_write error, got {:?}",
                res.errors
            );
            assert!(!res.errors.iter().any(|e| e.contains("bridge send")));
        }
        {
            let (_tx, mut cancel) = watch::channel(false);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_200.clone();
            let tunnel = R407Tunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| match idx {
                    0 => Box::new(ScriptedR407Stream::clean_http(rtt_r.clone())),
                    1 => Box::new(ScriptedR407Stream::clean_http(get_r.clone())),
                    _ => Box::new(ScriptedR407Stream {
                        send_hang: false,
                        send_entered: Arc::new(tokio::sync::Notify::new()),
                        body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                        wait_send_bytes_for_resp: expected_post_req_bytes,
                        send_progress: Arc::new(tokio::sync::Notify::new()),
                        resp: Some(post_r.clone()),
                        recv_calls: AtomicUsize::new(0),
                        recv_io_err: None,
                        recv_hang_after_resp: false,
                        shutdown_write_err: Some("fin_http_clean_boom"),
                        reset_err: None,
                        reset_called: Arc::new(AtomicBool::new(false)),
                    }),
                }),
            };
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(report.download_outcome, DirectionOutcome::Ok);
            assert_eq!(report.upload_outcome, DirectionOutcome::Ok);
            assert_eq!(
                report.cleanup_errors.len(),
                1,
                "clean == true HTTP POST shutdown_write failure MUST emit EXACTLY 1 cleanup error (no duplicate send:), got {:?}",
                report.cleanup_errors
            );
            assert!(
                report.cleanup_errors[0].starts_with("upload:")
                    && report.cleanup_errors[0].contains("shutdown_write")
                    && report.cleanup_errors[0].contains("fin_http_clean_boom"),
                "expected single upload shutdown_write error, got {:?}",
                report.cleanup_errors
            );
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 2a. `clean == false` (direct `abort_and_reset_until`) with simultaneous `FIN`/`shutdown_write`
        //     error + genuine concurrent `recv` I/O failure + failing `reset()`:
        //     ALL THREE distinct errors MUST appear in `cleanup_errors` with 0 duplicates & 0 cancel noise.
        {
            let reset_called = Arc::new(AtomicBool::new(false));
            let mut tun_io = TunneledIo::new(Box::new(ScriptedR407Stream {
                send_hang: false,
                send_entered: Arc::new(tokio::sync::Notify::new()),
                body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                wait_send_bytes_for_resp: 0,
                send_progress: Arc::new(tokio::sync::Notify::new()),
                resp: None,
                recv_calls: AtomicUsize::new(0),
                recv_io_err: Some("concurrent_recv_io_boom"),
                recv_hang_after_resp: false,
                shutdown_write_err: Some("concurrent_fin_io_boom"),
                reset_err: Some("concurrent_reset_io_boom"),
                reset_called: Arc::clone(&reset_called),
            }));
            // Trigger `shutdown_write` while `recv` fails concurrently before teardown abort.
            tun_io.io.shutdown().await.unwrap();
            let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            while tun_io.teardown.state.get_shutdown_write_io_err().is_none()
                || tun_io.teardown.state.get_recv_io_err().is_none()
            {
                assert!(
                    tokio::time::Instant::now() < wait_deadline,
                    "timed out waiting for concurrent FIN and recv I/O errors to land in BridgeState"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                tun_io.teardown.state.get_send_io_err(),
                None,
                "FIN error must never be duplicated into send_err"
            );

            let res = tun_io
                .abort_and_reset_until(tokio::time::Instant::now() + CLEANUP_BUDGET)
                .await;
            assert!(reset_called.load(Ordering::SeqCst));
            assert_eq!(
                res.errors.len(),
                3,
                "clean == false MUST preserve all 3 distinct errors (FIN + recv I/O + reset) with 0 duplicates and 0 internal-cancel noise, got {:?}",
                res.errors
            );
            assert_eq!(
                res.errors
                    .iter()
                    .filter(|e| e.contains("shutdown_write") && e.contains("concurrent_fin_io_boom"))
                    .count(),
                1,
                "expected exact 1 FIN/shutdown_write error, got {:?}",
                res.errors
            );
            assert_eq!(
                res.errors
                    .iter()
                    .filter(|e| e.contains("bridge recv") && e.contains("concurrent_recv_io_boom"))
                    .count(),
                1,
                "expected exact 1 genuine recv I/O error on clean == false, got {:?}",
                res.errors
            );
            assert_eq!(
                res.errors
                    .iter()
                    .filter(|e| e.contains("stream reset") && e.contains("concurrent_reset_io_boom"))
                    .count(),
                1,
                "expected exact 1 reset error, got {:?}",
                res.errors
            );
            assert!(
                !res.errors
                    .iter()
                    .any(|e| e.contains("bridge send") || e.contains("stream closing")),
                "must contain 0 duplicate send errors and 0 internal-cancel noise, got {:?}",
                res.errors
            );
        }

        // 2b. End-to-end HTTP POST with simultaneous FIN + concurrent recv I/O + failing reset:
        //     ALL THREE distinct errors MUST surface in `report.cleanup_errors`, with 0 duplicates,
        //     0 internal-cancel noise, and the run MUST be excluded from confirmed medians!
        {
            let (_tx, mut cancel) = watch::channel(false);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_200.clone();
            let tunnel = R407Tunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| match idx {
                    0 => Box::new(ScriptedR407Stream::clean_http(rtt_r.clone())),
                    1 => Box::new(ScriptedR407Stream::clean_http(get_r.clone())),
                    _ => Box::new(ScriptedR407Stream {
                        send_hang: false,
                        send_entered: Arc::new(tokio::sync::Notify::new()),
                        body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                        wait_send_bytes_for_resp: expected_post_req_bytes,
                        send_progress: Arc::new(tokio::sync::Notify::new()),
                        resp: Some(post_r.clone()),
                        recv_calls: AtomicUsize::new(0),
                        recv_io_err: Some("e2e_recv_io_boom"),
                        recv_hang_after_resp: false,
                        shutdown_write_err: Some("e2e_fin_io_boom"),
                        reset_err: Some("e2e_reset_io_boom"),
                        reset_called: Arc::new(AtomicBool::new(false)),
                    }),
                }),
            };
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(report.upload_outcome, DirectionOutcome::Ok);
            assert_eq!(report.confirmed_upload_bytes, Some(128));
            assert_eq!(
                report.cleanup_errors.len(),
                3,
                "expected exactly 3 distinct upload cleanup errors (FIN + recv + reset), got {:?}",
                report.cleanup_errors
            );
            assert_eq!(
                report
                    .cleanup_errors
                    .iter()
                    .filter(|e| e.starts_with("upload:")
                        && e.contains("shutdown_write")
                        && e.contains("e2e_fin_io_boom"))
                    .count(),
                1
            );
            assert_eq!(
                report
                    .cleanup_errors
                    .iter()
                    .filter(|e| e.starts_with("upload:")
                        && e.contains("bridge recv")
                        && e.contains("e2e_recv_io_boom"))
                    .count(),
                1
            );
            assert_eq!(
                report
                    .cleanup_errors
                    .iter()
                    .filter(|e| e.starts_with("upload:")
                        && e.contains("stream reset")
                        && e.contains("e2e_reset_io_boom"))
                    .count(),
                1
            );
            assert!(
                !report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.contains("bridge send") || e.contains("stream closing"))
            );
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 2c. End-to-end HTTP POST with primary HTTP 413 (`clean == false`) + genuine concurrent
        //     `recv` I/O failure + failing `reset()`: BOTH `recv` I/O and `reset` errors MUST be
        //     preserved (NOT suppressed by `clean == false`) while preserving HTTP 413!
        {
            let (_tx, mut cancel) = watch::channel(false);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_413.clone();
            let tunnel = R407Tunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| match idx {
                    0 => Box::new(ScriptedR407Stream::clean_http(rtt_r.clone())),
                    1 => Box::new(ScriptedR407Stream::clean_http(get_r.clone())),
                    _ => Box::new(ScriptedR407Stream {
                        send_hang: false,
                        send_entered: Arc::new(tokio::sync::Notify::new()),
                        body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                        wait_send_bytes_for_resp: 0,
                        send_progress: Arc::new(tokio::sync::Notify::new()),
                        resp: Some(post_r.clone()),
                        recv_calls: AtomicUsize::new(0),
                        recv_io_err: Some("post413_recv_io_boom"),
                        recv_hang_after_resp: false,
                        shutdown_write_err: None,
                        reset_err: Some("post413_reset_boom"),
                        reset_called: Arc::new(AtomicBool::new(false)),
                    }),
                }),
            };
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::HttpStatus {
                    code: 413,
                    retry_after_secs: None,
                    payload_rejected: true,
                }
            );
            assert_eq!(
                report.cleanup_errors.len(),
                2,
                "clean == false HTTP 413 must preserve BOTH genuine recv I/O and reset errors, got {:?}",
                report.cleanup_errors
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("upload:")
                        && e.contains("bridge recv")
                        && e.contains("post413_recv_io_boom"))
            );
            assert!(
                report
                    .cleanup_errors
                    .iter()
                    .any(|e| e.starts_with("upload:")
                        && e.contains("stream reset")
                        && e.contains("post413_reset_boom"))
            );
            assert!(!report.is_upload_server_confirmed());
            assert_eq!(confirmed_upload_median_mbps(&[report]), None);
        }

        // 3a. `clean == false` with ONLY expected internal cancel on `recv` (and `send`) + clean `reset()`:
        //     `cleanup_errors` MUST stay completely empty (0 spurious internal-cancel noise)!
        {
            let reset_called = Arc::new(AtomicBool::new(false));
            let send_entered = Arc::new(tokio::sync::Notify::new());
            let mut tun_io = TunneledIo::new(Box::new(ScriptedR407Stream {
                send_hang: true,
                send_entered: Arc::clone(&send_entered),
                body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                wait_send_bytes_for_resp: 0,
                send_progress: Arc::new(tokio::sync::Notify::new()),
                resp: None,
                recv_calls: AtomicUsize::new(0),
                recv_io_err: None,
                recv_hang_after_resp: true,
                shutdown_write_err: Some("must_not_run_on_abort"),
                reset_err: None,
                reset_called: Arc::clone(&reset_called),
            }));
            // Push 1 byte so `up` enters `s_up.send(...)` while `down` blocks in `s_down.recv()`.
            tun_io.io.write_all(b"x").await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), send_entered.notified())
                .await
                .expect("pump upload half should enter send()");

            // Trigger internal abort BEFORE calling `abort_and_reset_until` and verify BOTH
            // `recv_err` and `send_err` record `BridgeErrKind::InternalCancel` (NOT `Io`)!
            tun_io.teardown.state.signal_abort();
            let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            while tun_io.teardown.state.get_recv_err_msg().is_none()
                || tun_io.teardown.state.get_send_err_msg().is_none()
            {
                assert!(
                    tokio::time::Instant::now() < wait_deadline,
                    "timed out waiting for pump task to record InternalCancel on recv/send"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(tun_io.teardown.state.get_recv_io_err(), None);
            assert_eq!(tun_io.teardown.state.get_send_io_err(), None);
            assert_eq!(tun_io.teardown.state.get_shutdown_write_io_err(), None);

            let res = tun_io
                .abort_and_reset_until(tokio::time::Instant::now() + CLEANUP_BUDGET)
                .await;
            assert!(reset_called.load(Ordering::SeqCst));
            assert!(
                res.errors.is_empty(),
                "clean == false with ONLY expected internal cancel + clean reset MUST yield 0 cleanup_errors, got {:?}",
                res.errors
            );
            assert!(!res.cancelled);
        }

        // 3b. End-to-end HTTP POST with early 413 (`clean == false`), pending `recv`, and clean `reset()`:
        //     `cleanup_errors` MUST remain empty (no spurious internal-cancel noise)!
        {
            let (_tx, mut cancel) = watch::channel(false);
            let reset_called = Arc::new(AtomicBool::new(false));
            let reset_c = Arc::clone(&reset_called);
            let rtt_r = rtt_200.clone();
            let get_r = get_200.clone();
            let post_r = post_413.clone();
            let tunnel = R407Tunnel {
                calls: AtomicUsize::new(0),
                factory: Box::new(move |idx| match idx {
                    0 => Box::new(ScriptedR407Stream::clean_http(rtt_r.clone())),
                    1 => Box::new(ScriptedR407Stream::clean_http(get_r.clone())),
                    _ => Box::new(ScriptedR407Stream {
                        send_hang: false,
                        send_entered: Arc::new(tokio::sync::Notify::new()),
                        body_sent_bytes: Arc::new(AtomicUsize::new(0)),
                        wait_send_bytes_for_resp: 0,
                        send_progress: Arc::new(tokio::sync::Notify::new()),
                        resp: Some(post_r.clone()),
                        recv_calls: AtomicUsize::new(0),
                        recv_io_err: None,
                        recv_hang_after_resp: true,
                        shutdown_write_err: Some("must_not_run_on_abort"),
                        reset_err: None,
                        reset_called: Arc::clone(&reset_c),
                    }),
                }),
            };
            let report = benchmark_over_http_endpoint(
                &tunnel,
                "127.0.0.1",
                80,
                false,
                None,
                128,
                1,
                1.0,
                SpeedtestTransport::Tcp,
                "leshiy://test#<redacted>",
                Duration::from_secs(2),
                &mut cancel,
            )
            .await
            .unwrap();
            assert!(reset_called.load(Ordering::SeqCst));
            assert_eq!(report.status, RunStatus::CompletedWithErrors);
            assert_eq!(
                report.upload_outcome,
                DirectionOutcome::HttpStatus {
                    code: 413,
                    retry_after_secs: None,
                    payload_rejected: true,
                }
            );
            assert!(
                report.cleanup_errors.is_empty(),
                "clean == false HTTP 413 with ONLY expected internal cancel + clean reset MUST stay clean, got {:?}",
                report.cleanup_errors
            );
        }
    }
}
