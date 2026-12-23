#![forbid(unsafe_code)]
//! `leshiy doctor`: AEGIS diagnostics & strictly redacted support report (Stage 13.1).
//!
//! Checks build identity, URI/profile validity, DNS resolution latency, TCP/UDP reachability,
//! local TUN/MTU/IPv6/route sanity, helper socket availability, and optional server config
//! hygiene. All secrets (keys, `short_id`s, `dnsk` PSKs, `mtproxy_secret`, URI fragments)
//! are redacted via [`leshiy_client::profile::redact_uri`] and scrubbed before output.

use crate::cli::DoctorScope;
use crate::reality_config::{RealityServerConfig, ServerRole};
use anyhow::Result;
use leshiy_client::profile::redact_uri;
use leshiy_reality::config::{AegisProfile, RealityUri};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const HELPER_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckItem {
    pub category: String,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildIdentity {
    pub version: String,
    pub source: String,
    pub git_sha: String,
    pub build_date: String,
    pub target_os: String,
    pub target_arch: String,
}

impl BuildIdentity {
    pub fn current() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            source: crate::cli::BUILD_SOURCE.to_string(),
            git_sha: crate::cli::BUILD_GIT_SHA.to_string(),
            build_date: crate::cli::BUILD_DATE.to_string(),
            target_os: std::env::consts::OS.to_string(),
            target_arch: std::env::consts::ARCH.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub build: BuildIdentity,
    pub scope: DoctorScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_uri: Option<String>,
    pub checks: Vec<CheckItem>,
    pub summary: ReportSummary,
}

impl DoctorReport {
    fn from_checks(
        scope: DoctorScope,
        redacted_uri: Option<String>,
        checks: Vec<CheckItem>,
    ) -> Self {
        let mut ok = 0;
        let mut warn = 0;
        let mut fail = 0;
        for c in &checks {
            match c.status {
                CheckStatus::Ok => ok += 1,
                CheckStatus::Warn => warn += 1,
                CheckStatus::Fail => fail += 1,
            }
        }
        Self {
            build: BuildIdentity::current(),
            scope,
            redacted_uri,
            checks,
            summary: ReportSummary { ok, warn, fail },
        }
    }
}

pub struct DoctorOpts<'a> {
    pub scope: DoctorScope,
    pub uri: Option<&'a str>,
    pub config: Option<&'a str>,
    pub socket: &'a str,
    pub json: bool,
}

/// Collect raw sensitive tokens from a URI so we can defensively scrub any error message.
fn extract_uri_secret_tokens(uri: &str) -> Vec<String> {
    let mut secrets = Vec::new();
    let trimmed = uri.trim();
    if let Some((_, rest)) = trimmed.split_once("://") {
        let (no_frag, frag) = rest.split_once('#').unwrap_or((rest, ""));
        if !frag.is_empty() {
            secrets.push(frag.to_string());
        }
        let (auth_path, query) = no_frag.split_once('?').unwrap_or((no_frag, ""));
        let auth = auth_path.split('/').next().unwrap_or("");
        if let Some((userinfo, _)) = auth.rsplit_once('@')
            && !userinfo.is_empty()
        {
            secrets.push(userinfo.to_string());
        }
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let lk = k.to_ascii_lowercase();
                if matches!(
                    lk.as_str(),
                    "sid"
                        | "short_id"
                        | "shortid"
                        | "dnsk"
                        | "psk"
                        | "key"
                        | "pubkey"
                        | "pbk"
                        | "secret"
                        | "token"
                        | "password"
                        | "pass"
                        | "auth"
                ) && !v.is_empty()
                {
                    secrets.push(v.to_string());
                }
            }
        }
    }
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets.dedup();
    secrets
}

fn scrub_secrets(mut text: String, secrets: &[String]) -> String {
    for secret in secrets {
        if secret.len() >= 4 && text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), "<redacted>");
        }
    }
    text
}

fn includes(scope: DoctorScope, target: DoctorScope) -> bool {
    matches!(scope, DoctorScope::All | DoctorScope::Report) || scope == target
}

fn check_uri(raw_uri: &str, secrets: &[String], checks: &mut Vec<CheckItem>) -> Option<RealityUri> {
    let redacted = redact_uri(raw_uri);
    match RealityUri::parse(raw_uri.trim()) {
        Ok(parsed) => {
            let mut features = Vec::new();
            features.push(format!("v={}", parsed.format_version));
            features.push(format!("sni={}", parsed.client.sni));
            if parsed.sni_pool.len() > 1 {
                features.push(format!("sni_pool={}", parsed.sni_pool.len()));
            }
            if parsed.quic.is_some() {
                features.push("quic=yes".to_string());
            }
            if parsed.dns.is_some() {
                features.push("dns_fallback=yes".to_string());
            }
            if let Some(ref fp) = parsed.fingerprint {
                features.push(format!("fp={fp}"));
            }
            if let Some(ref d) = parsed.desync {
                features.push(format!("desync={d}"));
            }
            if let Some((a, b)) = parsed.quic_hop_range {
                features.push(format!("qhop={a}-{b}"));
            }
            let profile_ok = AegisProfile::from_uri(raw_uri.trim()).is_ok();
            checks.push(CheckItem {
                category: "profile".into(),
                name: "uri-syntax".into(),
                status: if profile_ok {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                },
                detail: format!("{redacted} ({})", features.join(", ")),
                recommendation: if profile_ok {
                    None
                } else {
                    Some("Re-issue URI from an AEGIS v2 server to preserve all extensions.".into())
                },
            });

            if let Some(ref q) = parsed.quic
                && q.cert_sha256.is_none()
            {
                checks.push(CheckItem {
                    category: "profile".into(),
                    name: "quic-pin".into(),
                    status: CheckStatus::Warn,
                    detail: format!("QUIC endpoint {} has no qcert= SHA-256 pin", q.addr),
                    recommendation: Some(
                        "Add qcert= pin (re-issue URI from server) so QUIC refuses unpinned fallback."
                            .into(),
                    ),
                });
            }
            Some(parsed)
        }
        Err(e) => {
            let msg = scrub_secrets(e.to_string(), secrets);
            checks.push(CheckItem {
                category: "profile".into(),
                name: "uri-syntax".into(),
                status: CheckStatus::Fail,
                detail: format!("{redacted}: invalid URI ({msg})"),
                recommendation: Some(
                    "Verify the leshiy:// URI is complete and not truncated or corrupted.".into(),
                ),
            });
            None
        }
    }
}

async fn check_network(parsed_uri: Option<&RealityUri>, checks: &mut Vec<CheckItem>) {
    if let Some(uri) = parsed_uri {
        let start = Instant::now();
        match tokio::time::timeout(
            PROBE_TIMEOUT,
            tokio::net::TcpStream::connect(&uri.server_addr),
        )
        .await
        {
            Ok(Ok(_stream)) => {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                checks.push(CheckItem {
                    category: "network".into(),
                    name: "tcp-reachability".into(),
                    status: CheckStatus::Ok,
                    detail: format!("TCP {} reachable ({ms:.1} ms)", uri.server_addr),
                    recommendation: None,
                });
            }
            Ok(Err(e)) => {
                checks.push(CheckItem {
                    category: "network".into(),
                    name: "tcp-reachability".into(),
                    status: CheckStatus::Fail,
                    detail: format!("TCP {} unreachable: {e}", uri.server_addr),
                    recommendation: Some(
                        "Check server firewall/port, ISP blocking, or try `--transport micropool` / Tier-4 DNS."
                            .into(),
                    ),
                });
            }
            Err(_) => {
                checks.push(CheckItem {
                    category: "network".into(),
                    name: "tcp-reachability".into(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "TCP {} timed out after {} ms",
                        uri.server_addr,
                        PROBE_TIMEOUT.as_millis()
                    ),
                    recommendation: Some(
                        "Server IP/port may be blackholed or firewalled; verify port 443 and try an Entry relay."
                            .into(),
                    ),
                });
            }
        }

        if let Some(ref q) = uri.quic {
            let udp_res = tokio::time::timeout(PROBE_TIMEOUT, async {
                let mut addrs = tokio::net::lookup_host(&q.addr).await?;
                let target = addrs
                    .next()
                    .ok_or_else(|| std::io::Error::other("no UDP address resolved"))?;
                let bind_addr: SocketAddr = if target.is_ipv6() {
                    "[::]:0".parse().expect("valid v6 bind")
                } else {
                    "0.0.0.0:0".parse().expect("valid v4 bind")
                };
                let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
                sock.connect(target).await?;
                Ok::<SocketAddr, std::io::Error>(target)
            })
            .await;

            match udp_res {
                Ok(Ok(target)) => checks.push(CheckItem {
                    category: "network".into(),
                    name: "udp-quic-socket".into(),
                    status: CheckStatus::Ok,
                    detail: format!("UDP route to QUIC endpoint {target} ready"),
                    recommendation: None,
                }),
                Ok(Err(e)) => checks.push(CheckItem {
                    category: "network".into(),
                    name: "udp-quic-socket".into(),
                    status: CheckStatus::Warn,
                    detail: format!("UDP QUIC endpoint {} failed socket check: {e}", q.addr),
                    recommendation: Some(
                        "UDP may be blocked on this network; `--transport auto` will fall back to REALITY/TCP."
                            .into(),
                    ),
                }),
                Err(_) => checks.push(CheckItem {
                    category: "network".into(),
                    name: "udp-quic-socket".into(),
                    status: CheckStatus::Warn,
                    detail: format!("UDP QUIC endpoint {} resolution timed out", q.addr),
                    recommendation: Some(
                        "Check DNS/UDP egress or force `--transport tcp`.".into(),
                    ),
                }),
            }
        }
    } else {
        // Basic local network stack socket sanity check.
        let tcp_ok = tokio::net::TcpListener::bind("127.0.0.1:0").await.is_ok();
        let udp_ok = tokio::net::UdpSocket::bind("127.0.0.1:0").await.is_ok();
        checks.push(CheckItem {
            category: "network".into(),
            name: "local-sockets".into(),
            status: if tcp_ok && udp_ok {
                CheckStatus::Ok
            } else {
                CheckStatus::Fail
            },
            detail: format!(
                "loopback TCP={}, UDP={} (pass --uri to probe a remote server)",
                if tcp_ok { "ok" } else { "fail" },
                if udp_ok { "ok" } else { "fail" }
            ),
            recommendation: if tcp_ok && udp_ok {
                None
            } else {
                Some("Check local firewall/sandbox socket permissions.".into())
            },
        });
    }
}

async fn check_dns(parsed_uri: Option<&RealityUri>, checks: &mut Vec<CheckItem>) {
    #[cfg(unix)]
    {
        match std::fs::read_to_string("/etc/resolv.conf") {
            Ok(content) => {
                let ns_count = content
                    .lines()
                    .map(str::trim)
                    .filter(|l| l.starts_with("nameserver "))
                    .count();
                if ns_count > 0 {
                    checks.push(CheckItem {
                        category: "dns".into(),
                        name: "system-resolvers".into(),
                        status: CheckStatus::Ok,
                        detail: format!("{ns_count} system nameserver(s) configured"),
                        recommendation: None,
                    });
                } else {
                    checks.push(CheckItem {
                        category: "dns".into(),
                        name: "system-resolvers".into(),
                        status: CheckStatus::Warn,
                        detail: "no nameserver entries found in /etc/resolv.conf".into(),
                        recommendation: Some(
                            "Configure a valid resolver or pass `--dns 1.1.1.1` when starting VPN."
                                .into(),
                        ),
                    });
                }
            }
            Err(e) => checks.push(CheckItem {
                category: "dns".into(),
                name: "system-resolvers".into(),
                status: CheckStatus::Warn,
                detail: format!("could not inspect /etc/resolv.conf: {e}"),
                recommendation: None,
            }),
        }
    }

    let (target_label, host_to_resolve) = match parsed_uri {
        Some(u) => {
            let (host, _) = leshiy_reality::addr::split_host_port(&u.server_addr);
            if host.parse::<std::net::IpAddr>().is_ok() {
                ("server-sni", u.client.sni.clone())
            } else {
                ("server-host", host.to_string())
            }
        }
        None => ("loopback", "localhost".to_string()),
    };

    let start = Instant::now();
    match tokio::time::timeout(
        PROBE_TIMEOUT,
        tokio::net::lookup_host((host_to_resolve.as_str(), 443)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            let list: Vec<SocketAddr> = addrs.collect();
            let v4 = list.iter().filter(|a| a.is_ipv4()).count();
            let v6 = list.iter().filter(|a| a.is_ipv6()).count();
            let slow = ms > 500.0;
            checks.push(CheckItem {
                category: "dns".into(),
                name: format!("resolve-{target_label}"),
                status: if list.is_empty() {
                    CheckStatus::Fail
                } else if slow {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Ok
                },
                detail: format!(
                    "resolved {host_to_resolve} in {ms:.1} ms (IPv4={v4}, IPv6={v6})"
                ),
                recommendation: if slow {
                    Some("High DNS latency detected; consider `--dns 1.1.1.1` or `--suppress-aaaa` on IPv4-only tunnels.".into())
                } else if v6 > 0 {
                    Some("AAAA records present; pass `--suppress-aaaa` if running an IPv4-only tunnel to avoid IPv6 stalls.".into())
                } else {
                    None
                },
            });
        }
        Ok(Err(e)) => checks.push(CheckItem {
            category: "dns".into(),
            name: format!("resolve-{target_label}"),
            status: CheckStatus::Warn,
            detail: format!("DNS lookup for {host_to_resolve} failed: {e}"),
            recommendation: Some(
                "Check local DNS connectivity or use an IP literal in the server URI.".into(),
            ),
        }),
        Err(_) => checks.push(CheckItem {
            category: "dns".into(),
            name: format!("resolve-{target_label}"),
            status: CheckStatus::Warn,
            detail: format!(
                "DNS lookup for {host_to_resolve} timed out after {} ms",
                PROBE_TIMEOUT.as_millis()
            ),
            recommendation: Some("Local resolver may be throttled or offline.".into()),
        }),
    }
}

async fn check_routes(socket: &str, checks: &mut Vec<CheckItem>) {
    // Default IPv4 gateway
    match tokio::time::timeout(HELPER_TIMEOUT, leshiy_tun::discover::default_gateway_v4()).await {
        Ok(Ok(gw)) => checks.push(CheckItem {
            category: "routes".into(),
            name: "ipv4-gateway".into(),
            status: CheckStatus::Ok,
            detail: format!("default IPv4 gateway detected ({gw})"),
            recommendation: None,
        }),
        Ok(Err(e)) => checks.push(CheckItem {
            category: "routes".into(),
            name: "ipv4-gateway".into(),
            status: CheckStatus::Warn,
            detail: format!("no default IPv4 gateway detected ({e})"),
            recommendation: Some(
                "Full-tunnel TUN routing requires an active IPv4 default route.".into(),
            ),
        }),
        Err(_) => checks.push(CheckItem {
            category: "routes".into(),
            name: "ipv4-gateway".into(),
            status: CheckStatus::Warn,
            detail: "IPv4 gateway discovery timed out".into(),
            recommendation: None,
        }),
    }

    // Default IPv6 gateway
    match tokio::time::timeout(HELPER_TIMEOUT, leshiy_tun::discover::default_gateway_v6()).await {
        Ok(Ok(gw6)) => checks.push(CheckItem {
            category: "routes".into(),
            name: "ipv6-gateway".into(),
            status: CheckStatus::Ok,
            detail: format!("default IPv6 gateway detected ({gw6})"),
            recommendation: Some(
                "Host has IPv6; keep `--ipv6-policy ipv4-only --suppress-aaaa` unless your server supports dual-stack IPv6.".into(),
            ),
        }),
        _ => checks.push(CheckItem {
            category: "routes".into(),
            name: "ipv6-gateway".into(),
            status: CheckStatus::Ok,
            detail: "no default IPv6 gateway detected (IPv4-only host)".into(),
            recommendation: None,
        }),
    }

    // TUN device & AEGIS safe MTU
    #[cfg(target_os = "linux")]
    {
        let tun_dev = Path::new("/dev/net/tun");
        let tun_exists = tun_dev.exists();
        checks.push(CheckItem {
            category: "routes".into(),
            name: "tun-device".into(),
            status: if tun_exists {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            detail: format!(
                "/dev/net/tun={}, AEGIS safe MTU={} (clamped {}..={})",
                if tun_exists { "present" } else { "missing" },
                leshiy_tun::AEGIS_SAFE_MTU,
                leshiy_tun::MIN_TUN_MTU,
                leshiy_tun::MAX_TUN_MTU,
            ),
            recommendation: if tun_exists {
                None
            } else {
                Some("Enable the `tun` kernel module (or container `--device /dev/net/tun`) for full-tunnel VPN; SOCKS5 mode works without it.".into())
            },
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        checks.push(CheckItem {
            category: "routes".into(),
            name: "tun-mtu".into(),
            status: CheckStatus::Ok,
            detail: format!(
                "AEGIS safe MTU={} (clamped {}..={})",
                leshiy_tun::AEGIS_SAFE_MTU,
                leshiy_tun::MIN_TUN_MTU,
                leshiy_tun::MAX_TUN_MTU,
            ),
            recommendation: None,
        });
    }

    // Privileged helper socket availability
    let sock_path = Path::new(socket);
    if !sock_path.exists() {
        checks.push(CheckItem {
            category: "routes".into(),
            name: "helper-socket".into(),
            status: CheckStatus::Warn,
            detail: format!("leshiy-helper socket not found at {socket}"),
            recommendation: Some(
                "Start/install `leshiy-helper` for unprivileged `leshiy vpn`, or use `leshiy tun` / `leshiy connect`."
                    .into(),
            ),
        });
    } else {
        let client = leshiy_helper::HelperClient::connect_path(socket);
        match tokio::time::timeout(HELPER_TIMEOUT, client.get_status()).await {
            Ok(Ok(st)) => checks.push(CheckItem {
                category: "routes".into(),
                name: "helper-socket".into(),
                status: CheckStatus::Ok,
                detail: format!(
                    "leshiy-helper responsive (state={:?}, phase={}, mtu={}, kill_switch={}, ipv6_policy={})",
                    st.state,
                    crate::vpn::phase_label(st.telemetry.phase),
                    st.telemetry
                        .applied_mtu
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "-".into()),
                    crate::vpn::kill_switch_label(st.telemetry.kill_switch),
                    crate::vpn::ipv6_policy_label(st.telemetry.ipv6_policy),
                ),
                recommendation: None,
            }),
            Ok(Err(e)) => checks.push(CheckItem {
                category: "routes".into(),
                name: "helper-socket".into(),
                status: CheckStatus::Warn,
                detail: format!("leshiy-helper socket exists at {socket} but query failed: {e}"),
                recommendation: Some(
                    "Check `leshiy-helper` permissions/UID authorization or restart the helper service."
                        .into(),
                ),
            }),
            Err(_) => checks.push(CheckItem {
                category: "routes".into(),
                name: "helper-socket".into(),
                status: CheckStatus::Warn,
                detail: format!("leshiy-helper socket at {socket} timed out"),
                recommendation: Some("Restart the `leshiy-helper` daemon.".into()),
            }),
        }
    }
}

fn check_server_config(config_path: &str, checks: &mut Vec<CheckItem>) {
    let path = Path::new(config_path);
    if !path.exists() {
        checks.push(CheckItem {
            category: "server".into(),
            name: "server-config".into(),
            status: CheckStatus::Warn,
            detail: format!("server config not found at {config_path}"),
            recommendation: Some(
                "Pass `--config <path>` to audit an installed server config.".into(),
            ),
        });
        return;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                checks.push(CheckItem {
                    category: "server".into(),
                    name: "config-permissions".into(),
                    status: CheckStatus::Warn,
                    detail: format!("{config_path} has loose permissions ({mode:o})"),
                    recommendation: Some(format!(
                        "Restrict server config containing static private key: chmod 600 {config_path}"
                    )),
                });
            } else {
                checks.push(CheckItem {
                    category: "server".into(),
                    name: "config-permissions".into(),
                    status: CheckStatus::Ok,
                    detail: format!("{config_path} permissions are owner-only ({mode:o})"),
                    recommendation: None,
                });
            }
        }
    }

    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            checks.push(CheckItem {
                category: "server".into(),
                name: "server-config".into(),
                status: CheckStatus::Fail,
                detail: format!("could not read {config_path}: {e}"),
                recommendation: Some("Verify file ownership and read permissions.".into()),
            });
            return;
        }
    };

    let cfg: RealityServerConfig = match toml::from_str(&raw) {
        Ok(c) => c,
        Err(e) => {
            checks.push(CheckItem {
                category: "server".into(),
                name: "server-config".into(),
                status: CheckStatus::Fail,
                detail: format!("invalid server TOML in {config_path}: {e}"),
                recommendation: Some("Fix syntax errors in the server TOML config.".into()),
            });
            return;
        }
    };

    let limits = cfg.resource_profile.limits();
    let effective_strict = cfg.effective_strict_entry(None, false);
    let connector_summary = match cfg.connector.as_deref() {
        Some(u) => format!("connector={}", redact_uri(u)),
        None => "connector=none".to_string(),
    };
    checks.push(CheckItem {
        category: "server".into(),
        name: "server-config".into(),
        status: CheckStatus::Ok,
        detail: format!(
            "role={}, strict_entry={}, profile={} ({} sessions / {} MiB), listen={}, dest={}, quic={}, dns={}, {connector_summary}",
            cfg.role,
            effective_strict,
            cfg.resource_profile,
            limits.max_logical_sessions,
            limits.max_total_buffer_bytes / (1024 * 1024),
            cfg.listen,
            cfg.dest,
            cfg.quic_listen.is_some(),
            cfg.dns_domain.is_some(),
        ),
        recommendation: None,
    });

    if cfg.role == ServerRole::Entry && cfg.connector.is_none() {
        checks.push(CheckItem {
            category: "server".into(),
            name: "entry-egress-invariant".into(),
            status: CheckStatus::Fail,
            detail: "role=entry has no upstream connector; DirectEgress is refused (BlackholeEgress active)".into(),
            recommendation: Some(
                "Configure `connector = \"leshiy://...\"` pointing at your Exit node's QUIC URI."
                    .into(),
            ),
        });
    } else if cfg.role == ServerRole::Exit && cfg.quic_listen.is_none() {
        checks.push(CheckItem {
            category: "server".into(),
            name: "exit-quic-carrier".into(),
            status: CheckStatus::Fail,
            detail: "role=exit has no quic_listen configured; Entry nodes cannot dial this Exit"
                .into(),
            recommendation: Some(
                "Enable QUIC (`quic_listen`, `quic_cert_path`, `quic_key_path`) on Exit nodes."
                    .into(),
            ),
        });
    }

    let sock_path = cfg
        .control_socket
        .clone()
        .unwrap_or_else(|| crate::server::default_sock_path(config_path));
    if Path::new(&sock_path).exists() {
        checks.push(CheckItem {
            category: "server".into(),
            name: "control-socket".into(),
            status: CheckStatus::Ok,
            detail: format!("control socket present at {sock_path}"),
            recommendation: None,
        });
    } else {
        checks.push(CheckItem {
            category: "server".into(),
            name: "control-socket".into(),
            status: CheckStatus::Warn,
            detail: format!("control socket not found at {sock_path} (server may be stopped)"),
            recommendation: Some(
                "Start the server with `leshiy server --config <path>` or `systemctl start leshiy`."
                    .into(),
            ),
        });
    }
}

async fn check_performance(parsed_uri: Option<&RealityUri>, checks: &mut Vec<CheckItem>) {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    checks.push(CheckItem {
        category: "performance".into(),
        name: "host-capacity".into(),
        status: CheckStatus::Ok,
        detail: format!(
            "available_cpus={cpus}, recommended_tun_mtu={}",
            leshiy_tun::AEGIS_SAFE_MTU
        ),
        recommendation: None,
    });

    if let Some(uri) = parsed_uri {
        let mut samples = Vec::new();
        for _ in 0..3 {
            let start = Instant::now();
            if let Ok(Ok(_)) = tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::TcpStream::connect(&uri.server_addr),
            )
            .await
            {
                samples.push(start.elapsed().as_secs_f64() * 1000.0);
            }
        }
        if samples.is_empty() {
            checks.push(CheckItem {
                category: "performance".into(),
                name: "tcp-rtt".into(),
                status: CheckStatus::Fail,
                detail: format!("all 3 TCP RTT probes to {} failed", uri.server_addr),
                recommendation: Some(
                    "Verify server reachability before running `leshiy speedtest`.".into(),
                ),
            });
        } else {
            let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
            let max = samples.iter().copied().fold(0.0_f64, f64::max);
            let avg = samples.iter().sum::<f64>() / samples.len() as f64;
            let jitter = if samples.len() > 1 {
                let diffs: f64 = samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
                diffs / (samples.len() - 1) as f64
            } else {
                0.0
            };
            checks.push(CheckItem {
                category: "performance".into(),
                name: "tcp-rtt".into(),
                status: if avg > 350.0 {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Ok
                },
                detail: format!(
                    "TCP {} RTT min={min:.1} ms avg={avg:.1} ms max={max:.1} ms jitter={jitter:.1} ms ({}/3 probes)",
                    uri.server_addr,
                    samples.len()
                ),
                recommendation: if avg > 350.0 {
                    Some("High RTT observed; consider a geographically closer Entry/Exit pair.".into())
                } else {
                    None
                },
            });
        }
    }
}

/// Build a full, strictly redacted [`DoctorReport`] for `opts`.
pub async fn build_report(opts: &DoctorOpts<'_>) -> DoctorReport {
    let mut checks = Vec::new();
    let build = BuildIdentity::current();

    checks.push(CheckItem {
        category: "build".into(),
        name: "identity".into(),
        status: CheckStatus::Ok,
        detail: format!(
            "v{} | {} | commit {} | built {} | {}/{}",
            build.version,
            build.source,
            build.git_sha,
            build.build_date,
            build.target_os,
            build.target_arch,
        ),
        recommendation: None,
    });

    let secrets = opts.uri.map(extract_uri_secret_tokens).unwrap_or_default();
    let redacted_uri = opts.uri.map(redact_uri);
    let parsed_uri = opts
        .uri
        .and_then(|raw| check_uri(raw, &secrets, &mut checks));

    if includes(opts.scope, DoctorScope::Network) {
        check_network(parsed_uri.as_ref(), &mut checks).await;
    }
    if includes(opts.scope, DoctorScope::Dns) {
        check_dns(parsed_uri.as_ref(), &mut checks).await;
    }
    if includes(opts.scope, DoctorScope::Routes) {
        check_routes(opts.socket, &mut checks).await;
    }
    if opts.scope == DoctorScope::Server {
        let cfg_path = opts.config.unwrap_or(crate::cli::DEFAULT_CONFIG);
        check_server_config(cfg_path, &mut checks);
    } else if includes(opts.scope, DoctorScope::Server)
        && let Some(cfg_path) = opts.config.or_else(|| {
            Path::new(crate::cli::DEFAULT_CONFIG)
                .exists()
                .then_some(crate::cli::DEFAULT_CONFIG)
        })
    {
        check_server_config(cfg_path, &mut checks);
    }
    if includes(opts.scope, DoctorScope::Performance) {
        check_performance(parsed_uri.as_ref(), &mut checks).await;
    }

    // Final defense-in-depth scrub across every emitted detail and recommendation.
    if !secrets.is_empty() {
        for c in &mut checks {
            c.detail = scrub_secrets(std::mem::take(&mut c.detail), &secrets);
            if let Some(rec) = c.recommendation.take() {
                c.recommendation = Some(scrub_secrets(rec, &secrets));
            }
        }
    }

    DoctorReport::from_checks(opts.scope, redacted_uri, checks)
}

/// Render [`DoctorReport`] as a clean aligned text table with actionable recommendations.
pub fn render_report_table(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Leshiy-AEGIS Doctor Report (v{}, commit {}, {})",
        report.build.version, report.build.git_sha, report.build.source
    );
    if let Some(ref u) = report.redacted_uri {
        let _ = writeln!(out, "Profile: {u}");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<6} {:<12} {:<22} DETAIL",
        "STATUS", "CATEGORY", "CHECK"
    );
    let _ = writeln!(out, "{}", "-".repeat(78));
    for c in &report.checks {
        let _ = writeln!(
            out,
            "{:<6} {:<12} {:<22} {}",
            c.status.as_str(),
            c.category,
            c.name,
            c.detail
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Summary: {} OK, {} WARN, {} FAIL",
        report.summary.ok, report.summary.warn, report.summary.fail
    );

    let recs: Vec<(&str, &str)> = report
        .checks
        .iter()
        .filter_map(|c| c.recommendation.as_deref().map(|r| (c.name.as_str(), r)))
        .collect();
    if !recs.is_empty() {
        let _ = writeln!(out, "\nRecommendations:");
        for (name, rec) in recs {
            let _ = writeln!(out, "  - [{name}] {rec}");
        }
    }
    let _ = writeln!(
        out,
        "\nRedaction: all keys, short_ids, PSKs, and credential fragments have been stripped."
    );
    out
}

/// Render [`DoctorReport`] as pretty-printed JSON (all secrets redacted).
pub fn render_report_json(report: &DoctorReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

/// Execute `leshiy doctor`.
pub async fn run(opts: DoctorOpts<'_>) -> Result<()> {
    let report = build_report(&opts).await;
    if opts.json {
        println!("{}", render_report_json(&report)?);
    } else {
        print!("{}", render_report_table(&report));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    #[tokio::test]
    async fn doctor_report_redacts_all_secrets_in_table_and_json() {
        let dir = std::env::temp_dir().join(format!("leshiy-doc-redact-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("server.toml");

        let pubkey_secret = URL_SAFE_NO_PAD.encode([0xab; 32]);
        let short_id_secret = "deadbeefcafebabe";
        let dns_psk_secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let frag_secret = "MyPrivateTokenLabel999";
        let static_priv_secret = URL_SAFE_NO_PAD.encode([0xcd; 32]);
        let mtproxy_secret = "ffeeddccbbaa99887766554433221100";
        let conn_pub_secret = URL_SAFE_NO_PAD.encode([0xef; 32]);
        let conn_sid_secret = "1122334455667788";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let raw_uri = format!(
            "leshiy://{pubkey_secret}@{addr}?v=2&sni=www.microsoft.com&sid={short_id_secret}&dns=t.aegis.test&dnsk={dns_psk_secret}#{frag_secret}"
        );
        let conn_uri = format!(
            "leshiy://{conn_pub_secret}@198.51.100.7:443?sni=www.cloudflare.com&sid={conn_sid_secret}&quic=198.51.100.7:443&qsni=www.cloudflare.com"
        );

        std::fs::write(
            &cfg_path,
            format!(
                r#"
listen = "127.0.0.1:443"
dest = "www.microsoft.com:443"
server_names = ["www.microsoft.com"]
static_private_key_b64 = "{static_priv_secret}"
short_ids = []
max_time_diff_secs = 120
role = "entry"
strict_entry = true
connector = "{conn_uri}"
mtproxy_secret = "{mtproxy_secret}"
dns_domain = "t.aegis.test"
dns_psk = "{dns_psk_secret}"
"#
            ),
        )
        .unwrap();

        let report = build_report(&DoctorOpts {
            scope: DoctorScope::Report,
            uri: Some(&raw_uri),
            config: Some(cfg_path.to_str().unwrap()),
            socket: "/nonexistent/leshiy-doctor-test.sock",
            json: false,
        })
        .await;

        let table = render_report_table(&report);
        let json = render_report_json(&report).unwrap();

        for secret in [
            pubkey_secret.as_str(),
            short_id_secret,
            dns_psk_secret,
            frag_secret,
            static_priv_secret.as_str(),
            mtproxy_secret,
            conn_pub_secret.as_str(),
            conn_sid_secret,
        ] {
            assert!(
                !table.contains(secret),
                "doctor table leaked secret {secret:?}:\n{table}"
            );
            assert!(
                !json.contains(secret),
                "doctor JSON leaked secret {secret:?}:\n{json}"
            );
        }

        assert!(table.contains("Leshiy-AEGIS (nIzE-666/leshiy-aegis)"));
        assert!(table.contains("<redacted>"));
        assert!(table.contains("OK"));
        assert!(report.summary.ok >= 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn doctor_server_scope_flags_entry_without_connector() {
        let dir = std::env::temp_dir().join(format!("leshiy-doc-srv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("entry.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
listen = "127.0.0.1:443"
dest = "www.microsoft.com:443"
server_names = ["www.microsoft.com"]
static_private_key_b64 = "{}"
short_ids = []
max_time_diff_secs = 120
role = "entry"
"#,
                URL_SAFE_NO_PAD.encode([0x12; 32])
            ),
        )
        .unwrap();

        let report = build_report(&DoctorOpts {
            scope: DoctorScope::Server,
            uri: None,
            config: Some(cfg_path.to_str().unwrap()),
            socket: "/nonexistent/helper.sock",
            json: false,
        })
        .await;

        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "entry-egress-invariant" && c.status == CheckStatus::Fail),
            "expected FAIL for Entry without connector: {:?}",
            report.checks
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn doctor_invalid_uri_reports_fail_without_leaking_tokens() {
        let bad_uri = "leshiy://SUPERSECRETKEY1234567890@1.2.3.4:443?sni=x&sid=NOTVALIDHEXSECRET";
        let report = build_report(&DoctorOpts {
            scope: DoctorScope::Network,
            uri: Some(bad_uri),
            config: None,
            socket: "/nonexistent/helper.sock",
            json: false,
        })
        .await;

        let table = render_report_table(&report);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "uri-syntax" && c.status == CheckStatus::Fail)
        );
        assert!(!table.contains("SUPERSECRETKEY1234567890"));
        assert!(!table.contains("NOTVALIDHEXSECRET"));
    }
}
