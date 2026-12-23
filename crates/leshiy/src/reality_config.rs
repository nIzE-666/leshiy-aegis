//! TOML config for the REALITY server, mapped to leshiy_reality::config::ServerAuthConfig.
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use leshiy_reality::config::ServerAuthConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::time::Duration;
use zeroize::Zeroizing;

/// Operational role of a Leshiy-AEGIS server node (Stage 7.1).
///
/// Persisted in server TOML config (`role = "single" | "entry" | "exit" | "standby"`).
/// When `role == ServerRole::Entry`, `strict_entry` is ALWAYS enforced automatically so
/// an Entry node can never implicitly fall back to `DirectEgress`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ServerRole {
    /// Standalone server (default): clients connect, server egresses directly.
    #[default]
    Single,
    /// Censor-facing entry that forwards to an exit via `--connector` / `--exit-uri`.
    /// Always enforces `strict_entry = true` (refuses implicit `DirectEgress`).
    Entry,
    /// Clean-egress exit (requires QUIC); its share URI is the connector credential.
    Exit,
    /// Warm standby node ready for failover promotion.
    Standby,
}

impl ServerRole {
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Entry => "entry",
            Self::Exit => "exit",
            Self::Standby => "standby",
        }
    }
}

impl fmt::Display for ServerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_flag())
    }
}

#[derive(Serialize, Deserialize)]
pub struct RealityServerConfig {
    pub listen: String,
    pub dest: String,
    pub server_names: Vec<String>,
    /// Optional per-SNI borrowed-site overrides (`sni -> host:port`). When advertising multiple
    /// `server_names`, map each to its own real origin so the borrowed cert matches the SNI. Any
    /// SNI not listed falls back to `dest`.
    #[serde(default)]
    pub dest_by_sni: std::collections::HashMap<String, String>,
    pub static_private_key_b64: String,
    pub short_ids: Vec<String>, // hex, 8 bytes each
    pub max_time_diff_secs: u64,
    /// Public host:port used in leshiy:// URIs. Written by server-init; if empty, not used.
    #[serde(default)]
    pub host: String,
    /// Path to the Unix control socket. Defaults to `<config_dir>/leshiy.sock`.
    #[serde(default)]
    pub control_socket: Option<String>,
    /// Path to the sqlite user database. When set, users survive restart.
    /// If absent, falls back to in-memory store seeded from `short_ids`.
    #[serde(default)]
    pub user_db: Option<String>,
    /// QUIC listen address (e.g. "0.0.0.0:8443"). When set, the QUIC server also starts.
    #[serde(default)]
    pub quic_listen: Option<String>,
    /// Path to the QUIC TLS certificate PEM file.
    #[serde(default)]
    pub quic_cert_path: Option<String>,
    /// Path to the QUIC TLS private key PEM file.
    #[serde(default)]
    pub quic_key_path: Option<String>,
    /// SNI domain for the QUIC endpoint (used in the URI's qsni param).
    #[serde(default)]
    pub quic_domain: Option<String>,
    /// Hex-encoded SHA-256 fingerprint of the QUIC cert (for pinned verification).
    #[serde(default)]
    pub quic_cert_sha256: Option<String>,
    /// Exit-node `leshiy://` URI.  When set, the server forwards traffic to that exit
    /// via `ConnectorEgress` (QUIC).  When absent, traffic is forwarded directly
    /// (`DirectEgress`) unless `strict_entry` or `role == ServerRole::Entry` is active.
    #[serde(default)]
    pub connector: Option<String>,
    /// Allow direct egress to loopback / RFC 1918 / IPv6 unique-local targets.
    /// Off by default: an authenticated client must not be able to reach the
    /// exit's own host or internal LAN (SSRF). Enable only when the exit is
    /// deliberately run to reach an internal network.
    #[serde(default)]
    pub allow_private_egress: bool,
    /// Reverse-proxy the QUIC web masquerade to this real HTTP origin (`host:port`) instead of
    /// serving the built-in static page — a more credible cover for probers. When absent, the
    /// static "It works!" page is used.
    #[serde(default)]
    pub masquerade_origin: Option<String>,
    /// Telegram MTProxy secret (32 hex chars). When set, Telegram clients holding the matching
    /// `tg://proxy` link are served on the REALITY listener (ADR-0035).
    #[serde(default)]
    pub mtproxy_secret: Option<String>,
    /// Server role (`single`, `entry`, `exit`, `standby`). Omitted in legacy configs → `single`.
    #[serde(default)]
    pub role: ServerRole,
    /// Enforce the AEGIS `Ingress != Egress` invariant on Entry nodes: when `true` (or when
    /// `role == ServerRole::Entry`) and `connector` is absent, refuse `DirectEgress` and install
    /// `BlackholeEgress` so no client traffic can ever leave this node directly to the internet.
    #[serde(default)]
    pub strict_entry: bool,
    /// VPS resource sizing profile (`small`, `standard`, `performance`). Defaults to `small`
    /// (`ResourceProfile::SmallVps`: 128 sessions / 128 MiB buffer cap for 2 GB VPS safety).
    #[serde(default)]
    pub resource_profile: leshiy_core::ResourceProfile,
    /// Optional authoritative base domain for the Tier-4 DNS tunnel (e.g. `t.example.com`).
    #[serde(default)]
    pub dns_domain: Option<String>,
    /// Optional UDP listen address for the Tier-4 DNS tunnel (e.g. `0.0.0.0:5353`).
    #[serde(default)]
    pub dns_listen_udp: Option<String>,
    /// Optional TCP/53 (RFC 7766) listen address for the Tier-4 DNS tunnel (e.g. `0.0.0.0:5353`).
    #[serde(default)]
    pub dns_listen_tcp: Option<String>,
    /// Optional 32-byte pre-shared key (64 hex chars) for the Tier-4 DNS tunnel.
    #[serde(default)]
    pub dns_psk: Option<String>,
    /// Optional recursive DNS resolvers advertised in issued AEGIS URIs (`&dnsr=...`).
    #[serde(default)]
    pub dns_resolvers: Vec<String>,
    /// Optional TLS fingerprint profile advertised in issued AEGIS URIs (`&fp=...`).
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Optional ClientHello DPI desync mode advertised in issued AEGIS URIs (`&desync=...`).
    #[serde(default)]
    pub desync: Option<String>,
    /// Optional QUIC UDP port-hopping range advertised in issued AEGIS URIs (`&qhop=start-end`).
    #[serde(default)]
    pub quic_hop_ports: Option<(u16, u16)>,
    /// Optional default profile label advertised in issued AEGIS URIs (`#<label>`).
    #[serde(default)]
    pub profile_label: Option<String>,
    /// Optional experimental feature flags advertised in issued AEGIS URIs (`&exp=...`).
    #[serde(default)]
    pub experimental_features: Vec<String>,
    /// Optional loopback-only Prometheus metrics endpoint (e.g. `127.0.0.1:9100`). Off by default.
    #[serde(default)]
    pub metrics_listen: Option<String>,
}

impl RealityServerConfig {
    /// Resolve the effective operational role, letting an explicit CLI `--role` override TOML.
    pub fn effective_role(&self, cli_role: Option<ServerRole>) -> ServerRole {
        cli_role.unwrap_or(self.role)
    }

    /// Resolve effective `strict_entry` enforcement.
    ///
    /// `ServerRole::Entry` ALWAYS forces `strict_entry = true` so an Entry node can never
    /// silently fall back to `DirectEgress`.
    pub fn effective_strict_entry(
        &self,
        cli_role: Option<ServerRole>,
        cli_strict_entry: bool,
    ) -> bool {
        self.effective_role(cli_role) == ServerRole::Entry || self.strict_entry || cli_strict_entry
    }

    pub fn to_auth_config(&self) -> Result<ServerAuthConfig> {
        let key_vec = URL_SAFE_NO_PAD
            .decode(&self.static_private_key_b64)
            .context("bad static key b64")?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("static key must be 32 bytes"))?;
        let mut short_ids = HashSet::new();
        for s in &self.short_ids {
            let v = hex::decode(s).with_context(|| format!("bad short_id hex: {s}"))?;
            let id: [u8; 8] = v
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("short_id must be 8 bytes: {s}"))?;
            short_ids.insert(id);
        }
        Ok(ServerAuthConfig {
            static_secret: Zeroizing::new(key),
            server_names: self.server_names.iter().cloned().collect(),
            short_ids,
            max_time_diff: Duration::from_secs(self.max_time_diff_secs),
            dest: self.dest.clone(),
            dest_by_sni: self.dest_by_sni.clone(),
            mtproxy: self
                .mtproxy_secret
                .as_deref()
                .map(leshiy_reality::mtproxy::MtProxySecret::from_hex)
                .transpose()
                .context("bad mtproxy_secret")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_to_auth_config() {
        let c = RealityServerConfig {
            listen: "0.0.0.0:443".into(),
            dest: "www.microsoft.com:443".into(),
            dest_by_sni: Default::default(),
            server_names: vec!["www.microsoft.com".into()],
            static_private_key_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode([5u8; 32]),
            short_ids: vec!["0102030400000000".into()],
            max_time_diff_secs: 120,
            host: "www.example.com:443".into(),
            control_socket: None,
            user_db: None,
            quic_listen: None,
            quic_cert_path: None,
            quic_key_path: None,
            quic_domain: None,
            quic_cert_sha256: None,
            connector: None,
            allow_private_egress: false,
            masquerade_origin: None,
            mtproxy_secret: None,
            role: ServerRole::Single,
            strict_entry: false,
            resource_profile: leshiy_core::ResourceProfile::SmallVps,
            dns_domain: None,
            dns_listen_udp: None,
            dns_listen_tcp: None,
            dns_psk: None,
            dns_resolvers: Vec::new(),
            fingerprint: None,
            desync: None,
            quic_hop_ports: None,
            profile_label: None,
            experimental_features: Vec::new(),
            metrics_listen: None,
        };
        let ac = c.to_auth_config().unwrap();
        assert!(ac.mtproxy.is_none());
        assert_eq!(ac.dest, "www.microsoft.com:443");
        assert!(ac.sni_allowed("www.microsoft.com"));
        assert!(ac.short_id_allowed(&[1, 2, 3, 4, 0, 0, 0, 0]));
        assert_eq!(*ac.static_secret, [5u8; 32]);
    }

    #[test]
    fn mtproxy_secret_is_optional_and_parsed() {
        let base = r#"
listen = "0.0.0.0:443"
dest = "www.microsoft.com:443"
server_names = ["www.microsoft.com"]
static_private_key_b64 = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
short_ids = []
max_time_diff_secs = 120
"#;
        let legacy: RealityServerConfig = toml::from_str(base).unwrap();
        assert!(legacy.to_auth_config().unwrap().mtproxy.is_none());
        assert_eq!(legacy.role, ServerRole::Single);
        assert_eq!(
            legacy.resource_profile,
            leshiy_core::ResourceProfile::SmallVps
        );
        assert!(!legacy.strict_entry);
        assert!(!legacy.effective_strict_entry(None, false));
        assert!(legacy.dns_domain.is_none());
        assert!(legacy.dns_listen_udp.is_none());
        assert!(legacy.dns_listen_tcp.is_none());
        assert!(legacy.dns_psk.is_none());
        assert!(legacy.metrics_listen.is_none());

        let with = format!("{base}mtproxy_secret = \"00112233445566778899aabbccddeeff\"\n");
        let c: RealityServerConfig = toml::from_str(&with).unwrap();
        assert!(c.to_auth_config().unwrap().mtproxy.is_some());

        let bad = format!("{base}mtproxy_secret = \"nothex\"\n");
        let c: RealityServerConfig = toml::from_str(&bad).unwrap();
        assert!(c.to_auth_config().is_err());
    }

    #[test]
    fn aegis_strict_entry_roles_profile_and_dns_fields_parse_from_toml() {
        let toml_str = r#"
listen = "0.0.0.0:443"
dest = "www.microsoft.com:443"
server_names = ["www.microsoft.com", "www.apple.com"]
static_private_key_b64 = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
short_ids = []
max_time_diff_secs = 120
role = "entry"
strict_entry = false
resource_profile = "standard"
dns_domain = "t.example.com"
dns_listen_udp = "0.0.0.0:5353"
dns_listen_tcp = "0.0.0.0:5353"
dns_psk = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
dns_resolvers = ["1.1.1.1:53", "8.8.8.8:53"]
fingerprint = "chrome120"
desync = "split2"
quic_hop_ports = [40000, 41000]
profile_label = "frankfurt-entry"
experimental_features = ["pq"]
metrics_listen = "127.0.0.1:9100"
"#;
        let cfg: RealityServerConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.role, ServerRole::Entry);
        // Even when TOML explicitly sets strict_entry = false, Entry role MUST force true.
        assert!(cfg.effective_strict_entry(None, false));
        assert_eq!(
            cfg.resource_profile,
            leshiy_core::ResourceProfile::StandardVps
        );
        assert_eq!(cfg.dns_domain.as_deref(), Some("t.example.com"));
        assert_eq!(cfg.dns_listen_udp.as_deref(), Some("0.0.0.0:5353"));
        assert_eq!(cfg.dns_listen_tcp.as_deref(), Some("0.0.0.0:5353"));
        assert_eq!(
            cfg.dns_psk.as_deref(),
            Some("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
        );
        assert_eq!(cfg.dns_resolvers, vec!["1.1.1.1:53", "8.8.8.8:53"]);
        assert_eq!(cfg.fingerprint.as_deref(), Some("chrome120"));
        assert_eq!(cfg.desync.as_deref(), Some("split2"));
        assert_eq!(cfg.quic_hop_ports, Some((40000, 41000)));
        assert_eq!(cfg.profile_label.as_deref(), Some("frankfurt-entry"));
        assert_eq!(cfg.experimental_features, vec!["pq"]);
        assert_eq!(cfg.metrics_listen.as_deref(), Some("127.0.0.1:9100"));
    }

    #[test]
    fn server_role_standby_and_cli_entry_override_enforce_strict_entry() {
        let base = r#"
listen = "0.0.0.0:443"
dest = "www.microsoft.com:443"
server_names = ["www.microsoft.com"]
static_private_key_b64 = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
short_ids = []
max_time_diff_secs = 120
role = "standby"
"#;
        let cfg: RealityServerConfig = toml::from_str(base).unwrap();
        assert_eq!(cfg.role, ServerRole::Standby);
        assert!(!cfg.effective_strict_entry(None, false));
        // Passing --role entry on CLI MUST force strict_entry even if config says standby/single.
        assert!(cfg.effective_strict_entry(Some(ServerRole::Entry), false));
    }
}
