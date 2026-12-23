//! REALITY server/client configuration and unified AEGIS `leshiy://` profile URIs.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::collections::HashSet;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::error::{RealityError, Result};

/// Legacy `leshiy://` URI version (when `v=` is omitted or `v=1`).
pub const AEGIS_URI_VERSION_LEGACY: u8 = 1;
/// Unified AEGIS `leshiy://` URI version (`v=2`).
pub const AEGIS_URI_VERSION: u8 = 2;

/// Typed parse error returned by [`AegisProfile::from_uri`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum UriError {
    #[error("missing leshiy:// scheme")]
    MissingScheme,
    #[error("missing @")]
    MissingAuthority,
    #[error("missing query")]
    MissingQuery,
    #[error("empty server address")]
    EmptyServerAddr,
    #[error("bad base64 pubkey")]
    BadPubkeyEncoding,
    #[error("pubkey must be 32 bytes")]
    BadPubkeyLength,
    #[error("missing {0}")]
    MissingParam(&'static str),
    #[error("duplicate query parameter: {0}")]
    DuplicateParam(String),
    #[error("unsupported uri version: {0}")]
    UnsupportedVersion(String),
    #[error("invalid query parameter `{param}`: {reason}")]
    InvalidParam { param: &'static str, reason: String },
}

impl From<UriError> for RealityError {
    fn from(err: UriError) -> Self {
        RealityError::Malformed(err.to_string())
    }
}

/// Optional QUIC endpoint carried in a `leshiy://` URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicEndpoint {
    pub addr: String,
    pub sni: String,
    pub cert_sha256: Option<[u8; 32]>,
}

/// Optional DNS-tunnel fallback endpoint carried in a `leshiy://` URI
/// (`&dns=<domain>&dnsr=<r1,r2>&dnsk=<64hex>`).
#[derive(Clone, PartialEq, Eq)]
pub struct DnsEndpoint {
    pub domain: String,
    pub resolvers: Vec<String>,
    pub psk: [u8; 32],
}

impl std::fmt::Debug for DnsEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsEndpoint")
            .field("domain", &self.domain)
            .field("resolvers", &self.resolvers)
            .field("psk", &"<redacted>")
            .finish()
    }
}

/// Optional AEGIS URI extensions appended by [`format_reality_uri_aegis`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AegisUriOptions<'a> {
    pub quic: Option<&'a QuicEndpoint>,
    pub sni_pool: &'a [String],
    pub fingerprint: Option<&'a str>,
    pub desync: Option<&'a str>,
    pub quic_hop_range: Option<(u16, u16)>,
    pub dns: Option<&'a DnsEndpoint>,
}

/// Unified typed AEGIS v2 connection profile (`leshiy://` URI format v2, backward compatible
/// with legacy v1 URIs).
#[derive(Clone, PartialEq, Eq)]
pub struct AegisProfile {
    /// URI format version: `2` for unified AEGIS v2 URIs (`v=2`), `1` for legacy v1 URIs.
    pub format_version: u8,
    /// Primary REALITY server `host:port` (IPv4, hostname, or bracketed IPv6).
    pub server_addr: String,
    /// Server X25519 static public key (32 bytes).
    pub pubkey: [u8; 32],
    /// Per-user 8-byte short ID.
    pub short_id: [u8; 8],
    /// Primary decoy SNI hostname.
    pub sni: String,
    /// Multi-SNI rotation pool (`snis=a.example.com,b.example.com`).
    pub sni_pool: Vec<String>,
    /// Optional TLS fingerprint profile name (`fp=firefox_pq`).
    pub fingerprint: Option<String>,
    /// Optional ClientHello DPI desync mode (`desync=record|tcp|combined|off`).
    pub desync: Option<String>,
    /// Optional QUIC UDP port (`qport=8443` or extracted from `quic=<host>:<port>`).
    pub quic_port: Option<u16>,
    /// Optional QUIC UDP port-hopping range (`qhop=20000-40000`).
    pub quic_hop_ports: Option<(u16, u16)>,
    /// Optional Tier-4 DNS tunnel base domain (`dns=t.example.org`).
    pub dns_domain: Option<String>,
    /// Optional Tier-4 DNS resolver list (`dnsr=1.1.1.1:53,8.8.8.8:53`).
    pub dns_resolvers: Vec<String>,
    /// Optional Tier-4 DNS tunnel 32-byte PSK (`dnsk=<64hex>`).
    pub dns_psk: Option<[u8; 32]>,
    /// Optional human-readable profile label carried in `#<percent-encoded-label>`.
    pub label: Option<String>,
    /// Optional experimental feature flags (`exp=feat1,feat2`).
    pub experimental_features: Vec<String>,
}

impl std::fmt::Debug for AegisProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AegisProfile")
            .field("format_version", &self.format_version)
            .field("server_addr", &self.server_addr)
            .field("pubkey", &URL_SAFE_NO_PAD.encode(self.pubkey))
            .field("short_id", &hex::encode(self.short_id))
            .field("sni", &self.sni)
            .field("sni_pool", &self.sni_pool)
            .field("fingerprint", &self.fingerprint)
            .field("desync", &self.desync)
            .field("quic_port", &self.quic_port)
            .field("quic_hop_ports", &self.quic_hop_ports)
            .field("dns_domain", &self.dns_domain)
            .field("dns_resolvers", &self.dns_resolvers)
            .field("dns_psk", &self.dns_psk.as_ref().map(|_| "<redacted>"))
            .field("label", &self.label)
            .field("experimental_features", &self.experimental_features)
            .finish()
    }
}

impl AegisProfile {
    /// Construct a minimal AEGIS v2 profile with default optional fields.
    pub fn new(
        server_addr: impl Into<String>,
        pubkey: [u8; 32],
        short_id: [u8; 8],
        sni: impl Into<String>,
    ) -> Self {
        Self {
            format_version: AEGIS_URI_VERSION,
            server_addr: server_addr.into(),
            pubkey,
            short_id,
            sni: sni.into(),
            sni_pool: Vec::new(),
            fingerprint: None,
            desync: None,
            quic_port: None,
            quic_hop_ports: None,
            dns_domain: None,
            dns_resolvers: Vec::new(),
            dns_psk: None,
            label: None,
            experimental_features: Vec::new(),
        }
    }

    /// Return the effective SNI rotation pool: `self.sni_pool` if non-empty, else `[self.sni]`.
    pub fn effective_sni_pool(&self) -> Vec<String> {
        let pool: Vec<String> = self
            .sni_pool
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if pool.is_empty() {
            vec![self.sni.clone()]
        } else {
            pool
        }
    }

    /// Serialize this profile to a canonical `leshiy://` URI without losing any AEGIS field.
    pub fn to_uri(&self) -> String {
        format_aegis_uri_internal(self, None)
    }

    /// Parse a `leshiy://` URI (v1 legacy or v2 AEGIS) into a typed [`AegisProfile`].
    ///
    /// Rejects duplicate query parameters, unsupported `v=` versions, malformed hex/base64
    /// values, invalid port ranges, and incomplete `quic=`/`dns=` parameter sets.
    pub fn from_uri(uri: &str) -> std::result::Result<Self, UriError> {
        let parsed = parse_uri_components(uri)?;
        Ok(parsed.profile)
    }

    /// Convert this profile into a [`RealityUri`] compatible with legacy dialers.
    pub fn to_reality_uri(&self) -> RealityUri {
        let quic = self.quic_port.map(|port| QuicEndpoint {
            addr: replace_addr_port(&self.server_addr, port),
            sni: self.sni.clone(),
            cert_sha256: None,
        });
        let dns = match (&self.dns_domain, self.dns_psk) {
            (Some(domain), Some(psk)) => Some(DnsEndpoint {
                domain: domain.clone(),
                resolvers: self.dns_resolvers.clone(),
                psk,
            }),
            _ => None,
        };
        RealityUri {
            format_version: self.format_version,
            server_addr: self.server_addr.clone(),
            client: ClientAuthConfig {
                server_public: self.pubkey,
                short_id: self.short_id,
                sni: self.sni.clone(),
            },
            quic,
            sni_pool: self.effective_sni_pool(),
            fingerprint: self.fingerprint.clone(),
            desync: self.desync.clone(),
            quic_hop_range: self.quic_hop_ports,
            dns,
            label: self.label.clone(),
            experimental_features: self.experimental_features.clone(),
        }
    }
}

pub struct ServerAuthConfig {
    pub static_secret: Zeroizing<[u8; 32]>,
    pub server_names: HashSet<String>,
    pub short_ids: HashSet<[u8; 8]>,
    pub max_time_diff: Duration,
    /// Default borrowed-site `host:port`, used for any SNI without a specific entry in
    /// [`dest_by_sni`](Self::dest_by_sni) (and for connections with no SNI).
    pub dest: String,
    /// Per-SNI borrowed-site overrides. When an operator advertises multiple `server_names`,
    /// each should mirror its OWN real origin — otherwise the borrowed ServerHello/cert only
    /// matches one advertised name and the others are distinguishable (cert-SAN mismatch). An
    /// SNI absent here falls back to [`dest`](Self::dest). Empty = single-dest (legacy) behavior.
    pub dest_by_sni: std::collections::HashMap<String, String>,
    /// When set, Telegram MTProxy (fake-TLS) clients holding this secret are served on the same
    /// listener (ADR-0035). `None` = REALITY only.
    pub mtproxy: Option<crate::mtproxy::MtProxySecret>,
}

#[derive(Clone)]
pub struct ClientAuthConfig {
    pub server_public: [u8; 32],
    pub short_id: [u8; 8],
    pub sni: String,
}

impl ServerAuthConfig {
    pub fn short_id_allowed(&self, id: &[u8; 8]) -> bool {
        self.short_ids.contains(id)
    }
    pub fn sni_allowed(&self, sni: &str) -> bool {
        self.server_names.contains(sni)
    }
    /// The borrowed-site `host:port` to mirror for a connection with the given SNI: the per-SNI
    /// override if one exists, else the default [`dest`](Self::dest). Mirroring each advertised
    /// name to its own origin keeps the borrowed ServerHello/cert consistent with the SNI.
    pub fn dest_for(&self, sni: Option<&str>) -> &str {
        sni.and_then(|s| self.dest_by_sni.get(s))
            .map(String::as_str)
            .unwrap_or(&self.dest)
    }
}

/// Format a unified AEGIS `leshiy://` URI from a typed [`AegisProfile`].
pub fn format_aegis_uri(profile: &AegisProfile) -> String {
    profile.to_uri()
}

/// Format a unified AEGIS `leshiy://` URI while also preserving an explicit [`QuicEndpoint`]
/// (including custom `qsni=` and optional `qcert=` pinning) when provided.
pub fn format_aegis_uri_with_quic(profile: &AegisProfile, quic: Option<&QuicEndpoint>) -> String {
    format_aegis_uri_internal(profile, quic)
}

fn format_aegis_uri_internal(
    profile: &AegisProfile,
    explicit_quic: Option<&QuicEndpoint>,
) -> String {
    let mut s = format!(
        "leshiy://{}@{}?",
        URL_SAFE_NO_PAD.encode(profile.pubkey),
        profile.server_addr,
    );
    if profile.format_version >= AEGIS_URI_VERSION {
        s.push_str(&format!("v={}&", profile.format_version));
    }
    s.push_str(&format!(
        "sni={}&sid={}",
        profile.sni,
        hex::encode(profile.short_id),
    ));

    if let Some(q) = explicit_quic {
        s.push_str(&format!("&quic={}&qsni={}", q.addr, q.sni));
        if let Some(c) = &q.cert_sha256 {
            s.push_str(&format!("&qcert={}", hex::encode(c)));
        }
    } else if let Some(port) = profile.quic_port {
        s.push_str(&format!("&qport={port}"));
    }

    let snis: Vec<&str> = profile
        .sni_pool
        .iter()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .collect();
    if !snis.is_empty() {
        s.push_str("&snis=");
        s.push_str(&snis.join(","));
    }
    if let Some(fp) = profile
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        s.push_str("&fp=");
        s.push_str(fp);
    }
    if let Some(desync) = profile
        .desync
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        s.push_str("&desync=");
        s.push_str(desync);
    }
    if let Some((start, end)) = profile.quic_hop_ports {
        s.push_str(&format!("&qhop={start}-{end}"));
    }
    if let Some(domain) = profile
        .dns_domain
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        s.push_str("&dns=");
        s.push_str(domain);
        let resolvers: Vec<&str> = profile
            .dns_resolvers
            .iter()
            .map(|r| r.trim())
            .filter(|r| !r.is_empty())
            .collect();
        if !resolvers.is_empty() {
            s.push_str("&dnsr=");
            s.push_str(&resolvers.join(","));
        }
        if let Some(psk) = &profile.dns_psk {
            s.push_str(&format!("&dnsk={}", hex::encode(psk)));
        }
    }
    let exp: Vec<&str> = profile
        .experimental_features
        .iter()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .collect();
    if !exp.is_empty() {
        s.push_str("&exp=");
        s.push_str(&exp.join(","));
    }
    if let Some(label) = profile.label.as_deref().filter(|v| !v.is_empty()) {
        s.push('#');
        s.push_str(&percent_encode(label));
    }
    s
}

/// leshiy://<base64url server_pubkey>@<host:port>?sni=<sni>&sid=<hex short_id>
pub fn format_reality_uri(
    server_public: &[u8; 32],
    host_port: &str,
    sni: &str,
    short_id: &[u8; 8],
) -> String {
    format_reality_uri_full(server_public, host_port, sni, short_id, None)
}

/// Backward-compatible v1 formatter: like `format_reality_uri` but optionally appends
/// `&quic=<addr>&qsni=<sni>[&qcert=<hex>]`.
pub fn format_reality_uri_full(
    server_public: &[u8; 32],
    host_port: &str,
    sni: &str,
    short_id: &[u8; 8],
    quic: Option<&QuicEndpoint>,
) -> String {
    let mut profile = AegisProfile::new(host_port, *server_public, *short_id, sni);
    profile.format_version = AEGIS_URI_VERSION_LEGACY;
    format_aegis_uri_internal(&profile, quic)
}

/// Format a `leshiy://` URI including optional AEGIS parameters
/// (`&quic=`, `&qsni=`, `&qcert=`, `&snis=`, `&fp=`, `&desync=`, `&qhop=`,
/// `&dns=`, `&dnsr=`, `&dnsk=`).
pub fn format_reality_uri_aegis(
    server_public: &[u8; 32],
    host_port: &str,
    sni: &str,
    short_id: &[u8; 8],
    opts: &AegisUriOptions<'_>,
) -> String {
    let mut profile = AegisProfile::new(host_port, *server_public, *short_id, sni);
    profile.format_version = AEGIS_URI_VERSION_LEGACY;
    profile.sni_pool = opts.sni_pool.to_vec();
    profile.fingerprint = opts.fingerprint.map(ToOwned::to_owned);
    profile.desync = opts.desync.map(ToOwned::to_owned);
    profile.quic_hop_ports = opts.quic_hop_range;
    if let Some(dns) = opts.dns {
        profile.dns_domain = Some(dns.domain.clone());
        profile.dns_resolvers = dns.resolvers.clone();
        profile.dns_psk = Some(dns.psk);
    }
    format_aegis_uri_internal(&profile, opts.quic)
}

pub struct RealityUri {
    /// URI format version (`1` for legacy URIs without `v=`, `2` for unified AEGIS v2 URIs).
    pub format_version: u8,
    pub server_addr: String,
    pub client: ClientAuthConfig,
    pub quic: Option<QuicEndpoint>,
    /// Multi-SNI rotation pool (`&snis=a.example.com,b.example.com`).
    /// Defaults to `[client.sni]` when absent or empty.
    pub sni_pool: Vec<String>,
    /// Optional TLS fingerprint profile name (`&fp=firefox_pq`).
    pub fingerprint: Option<String>,
    /// Optional ClientHello DPI desync mode (`&desync=record|tcp|combined|off`).
    pub desync: Option<String>,
    /// Optional QUIC UDP port-hopping range (`&qhop=20000-40000`).
    pub quic_hop_range: Option<(u16, u16)>,
    /// Optional DNS-tunnel fallback endpoint (`&dns=...&dnsr=...&dnsk=<64hex>`).
    pub dns: Option<DnsEndpoint>,
    /// Optional human-readable profile label from `#<label>`.
    pub label: Option<String>,
    /// Optional experimental feature flags (`&exp=feat1,feat2`).
    pub experimental_features: Vec<String>,
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn percent_decode(input: &str) -> std::result::Result<String, UriError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(UriError::InvalidParam {
                    param: "label",
                    reason: "truncated percent-encoding in fragment".into(),
                });
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => {
                    return Err(UriError::InvalidParam {
                        param: "label",
                        reason: "invalid hex escape in fragment".into(),
                    });
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| UriError::InvalidParam {
        param: "label",
        reason: "fragment is not valid UTF-8".into(),
    })
}

fn extract_addr_port(addr: &str) -> Option<u16> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (_, after) = rest.split_once("]:")?;
        after.parse::<u16>().ok().filter(|&p| p > 0)
    } else {
        let (host, port_str) = addr.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        port_str.parse::<u16>().ok().filter(|&p| p > 0)
    }
}

fn replace_addr_port(addr: &str, new_port: u16) -> String {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return format!("[{host}]:{new_port}");
        }
        return format!("{addr}:{new_port}");
    }
    if let Some((host, _)) = addr.rsplit_once(':')
        && !host.contains(':')
    {
        return format!("{host}:{new_port}");
    }
    format!("{addr}:{new_port}")
}

fn parse_port_range(raw: &str) -> std::result::Result<(u16, u16), UriError> {
    let (a, b) = raw.split_once('-').ok_or_else(|| UriError::InvalidParam {
        param: "qhop",
        reason: "qhop must be <start>-<end>".into(),
    })?;
    let start: u16 = a.parse().map_err(|_| UriError::InvalidParam {
        param: "qhop",
        reason: "bad qhop start port".into(),
    })?;
    let end: u16 = b.parse().map_err(|_| UriError::InvalidParam {
        param: "qhop",
        reason: "bad qhop end port".into(),
    })?;
    if start == 0 || start > end {
        return Err(UriError::InvalidParam {
            param: "qhop",
            reason: "invalid qhop port range".into(),
        });
    }
    Ok((start, end))
}

struct ParsedUriComponents {
    profile: AegisProfile,
    explicit_quic: Option<QuicEndpoint>,
}

fn parse_uri_components(s: &str) -> std::result::Result<ParsedUriComponents, UriError> {
    let rest = s.strip_prefix("leshiy://").ok_or(UriError::MissingScheme)?;

    let (without_fragment, label) = match rest.split_once('#') {
        Some((before, frag)) => {
            let decoded = if frag.is_empty() {
                None
            } else {
                Some(percent_decode(frag)?)
            };
            (before, decoded)
        }
        None => (rest, None),
    };

    let (auth, hostq) = without_fragment
        .split_once('@')
        .ok_or(UriError::MissingAuthority)?;
    let pk_vec = URL_SAFE_NO_PAD
        .decode(auth)
        .map_err(|_| UriError::BadPubkeyEncoding)?;
    let server_public: [u8; 32] = pk_vec
        .as_slice()
        .try_into()
        .map_err(|_| UriError::BadPubkeyLength)?;
    let (host_port, query) = hostq.split_once('?').ok_or(UriError::MissingQuery)?;
    if host_port.trim().is_empty() {
        return Err(UriError::EmptyServerAddr);
    }

    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut version_raw = None;
    let mut sni = None;
    let mut sid = None;
    let mut quic_addr = None;
    let mut quic_sni = None;
    let mut quic_cert = None;
    let mut qport_raw = None;
    let mut snis_raw = None;
    let mut fingerprint = None;
    let mut desync = None;
    let mut qhop_raw = None;
    let mut dns_domain = None;
    let mut dns_resolvers_raw = None;
    let mut dns_psk_raw = None;
    let mut exp_raw = None;

    for kv in query.split('&') {
        if kv.is_empty() {
            continue;
        }
        let (k, v) = kv.split_once('=').ok_or_else(|| UriError::InvalidParam {
            param: "query",
            reason: format!("malformed query segment `{kv}`"),
        })?;
        if !seen_keys.insert(k) {
            return Err(UriError::DuplicateParam(k.to_string()));
        }
        match k {
            "v" => version_raw = Some(v),
            "sni" => sni = Some(v.to_string()),
            "sid" => sid = Some(v.to_string()),
            "quic" => quic_addr = Some(v.to_string()),
            "qsni" => quic_sni = Some(v.to_string()),
            "qcert" => quic_cert = Some(v.to_string()),
            "qport" => qport_raw = Some(v.trim().to_string()),
            "snis" => snis_raw = Some(v.to_string()),
            "fp" if !v.trim().is_empty() => fingerprint = Some(v.trim().to_string()),
            "desync" if !v.trim().is_empty() => desync = Some(v.trim().to_string()),
            "qhop" if !v.trim().is_empty() => qhop_raw = Some(v.trim().to_string()),
            "dns" if !v.trim().is_empty() => dns_domain = Some(v.trim().to_string()),
            "dnsr" => dns_resolvers_raw = Some(v.to_string()),
            "dnsk" => dns_psk_raw = Some(v.to_string()),
            "exp" => exp_raw = Some(v.to_string()),
            _ => {}
        }
    }

    let format_version = match version_raw {
        None => AEGIS_URI_VERSION_LEGACY,
        Some("1") => AEGIS_URI_VERSION_LEGACY,
        Some("2") => AEGIS_URI_VERSION,
        Some(other) => return Err(UriError::UnsupportedVersion(other.to_string())),
    };

    let sni = sni.ok_or(UriError::MissingParam("sni"))?;
    let sid_hex = sid.ok_or(UriError::MissingParam("sid"))?;
    let sid_vec = hex::decode(&sid_hex).map_err(|_| UriError::InvalidParam {
        param: "sid",
        reason: "bad sid hex".into(),
    })?;
    let short_id: [u8; 8] = sid_vec
        .as_slice()
        .try_into()
        .map_err(|_| UriError::InvalidParam {
            param: "sid",
            reason: "sid must be 8 bytes".into(),
        })?;

    let explicit_qport = match qport_raw {
        None => None,
        Some(raw) => {
            let port = raw.parse::<u16>().map_err(|_| UriError::InvalidParam {
                param: "qport",
                reason: "bad qport number".into(),
            })?;
            if port == 0 {
                return Err(UriError::InvalidParam {
                    param: "qport",
                    reason: "qport must be > 0".into(),
                });
            }
            Some(port)
        }
    };

    let explicit_quic = if let Some(addr) = quic_addr {
        let qsni = quic_sni.ok_or_else(|| UriError::InvalidParam {
            param: "quic",
            reason: "quic= requires qsni=".into(),
        })?;
        let cert_sha256 = match quic_cert {
            None => None,
            Some(hex_str) => {
                let bytes = hex::decode(&hex_str).map_err(|_| UriError::InvalidParam {
                    param: "qcert",
                    reason: "bad qcert hex".into(),
                })?;
                let arr: [u8; 32] =
                    bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| UriError::InvalidParam {
                            param: "qcert",
                            reason: "qcert must be 32 bytes".into(),
                        })?;
                Some(arr)
            }
        };
        Some(QuicEndpoint {
            addr,
            sni: qsni,
            cert_sha256,
        })
    } else {
        None
    };

    let quic_port = match (&explicit_quic, explicit_qport) {
        (Some(q), Some(qp)) => {
            if let Some(q_addr_port) = extract_addr_port(&q.addr)
                && q_addr_port != qp
            {
                return Err(UriError::InvalidParam {
                    param: "qport",
                    reason: "qport= conflicts with quic= port".into(),
                });
            }
            Some(qp)
        }
        (Some(q), None) => extract_addr_port(&q.addr),
        (None, Some(qp)) => Some(qp),
        (None, None) => None,
    };

    let sni_pool: Vec<String> = snis_raw
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let quic_hop_ports = match qhop_raw {
        None => None,
        Some(raw) => Some(parse_port_range(&raw)?),
    };

    let (dns_domain, dns_resolvers, dns_psk) = if let Some(domain) = dns_domain {
        let psk_hex = dns_psk_raw.ok_or_else(|| UriError::InvalidParam {
            param: "dns",
            reason: "dns= requires dnsk=".into(),
        })?;
        let psk_bytes = hex::decode(psk_hex.trim()).map_err(|_| UriError::InvalidParam {
            param: "dnsk",
            reason: "bad dnsk hex".into(),
        })?;
        let psk: [u8; 32] =
            psk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| UriError::InvalidParam {
                    param: "dnsk",
                    reason: "dnsk must be 32 bytes".into(),
                })?;
        let resolvers = dns_resolvers_raw
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        (Some(domain), resolvers, Some(psk))
    } else {
        if dns_psk_raw.is_some() {
            return Err(UriError::InvalidParam {
                param: "dnsk",
                reason: "dnsk= requires dns=".into(),
            });
        }
        if dns_resolvers_raw.is_some() {
            return Err(UriError::InvalidParam {
                param: "dnsr",
                reason: "dnsr= requires dns=".into(),
            });
        }
        (None, Vec::new(), None)
    };

    let experimental_features: Vec<String> = exp_raw
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let profile = AegisProfile {
        format_version,
        server_addr: host_port.to_string(),
        pubkey: server_public,
        short_id,
        sni,
        sni_pool,
        fingerprint,
        desync,
        quic_port,
        quic_hop_ports,
        dns_domain,
        dns_resolvers,
        dns_psk,
        label,
        experimental_features,
    };

    Ok(ParsedUriComponents {
        profile,
        explicit_quic,
    })
}

impl RealityUri {
    pub fn parse(s: &str) -> Result<RealityUri> {
        let ParsedUriComponents {
            profile,
            explicit_quic,
        } = parse_uri_components(s)?;

        let quic = explicit_quic.or_else(|| {
            profile.quic_port.map(|port| QuicEndpoint {
                addr: replace_addr_port(&profile.server_addr, port),
                sni: profile.sni.clone(),
                cert_sha256: None,
            })
        });

        let dns = match (&profile.dns_domain, profile.dns_psk) {
            (Some(domain), Some(psk)) => Some(DnsEndpoint {
                domain: domain.clone(),
                resolvers: profile.dns_resolvers.clone(),
                psk,
            }),
            _ => None,
        };

        let sni_pool = profile.effective_sni_pool();

        Ok(RealityUri {
            format_version: profile.format_version,
            server_addr: profile.server_addr,
            client: ClientAuthConfig {
                server_public: profile.pubkey,
                short_id: profile.short_id,
                sni: profile.sni,
            },
            quic,
            sni_pool,
            fingerprint: profile.fingerprint,
            desync: profile.desync,
            quic_hop_range: profile.quic_hop_ports,
            dns,
            label: profile.label,
            experimental_features: profile.experimental_features,
        })
    }

    /// Convert this parsed [`RealityUri`] into a typed [`AegisProfile`].
    pub fn to_aegis_profile(&self) -> AegisProfile {
        let quic_port = self.quic.as_ref().and_then(|q| extract_addr_port(&q.addr));
        let (dns_domain, dns_resolvers, dns_psk) = match &self.dns {
            Some(d) => (Some(d.domain.clone()), d.resolvers.clone(), Some(d.psk)),
            None => (None, Vec::new(), None),
        };
        AegisProfile {
            format_version: self.format_version,
            server_addr: self.server_addr.clone(),
            pubkey: self.client.server_public,
            short_id: self.client.short_id,
            sni: self.client.sni.clone(),
            sni_pool: self.sni_pool.clone(),
            fingerprint: self.fingerprint.clone(),
            desync: self.desync.clone(),
            quic_port,
            quic_hop_ports: self.quic_hop_range,
            dns_domain,
            dns_resolvers,
            dns_psk,
            label: self.label.clone(),
            experimental_features: self.experimental_features.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dest_for_selects_per_sni_then_falls_back() {
        let cfg = ServerAuthConfig {
            static_secret: Zeroizing::new([0u8; 32]),
            server_names: HashSet::from(["a.example".into(), "b.example".into()]),
            short_ids: HashSet::new(),
            max_time_diff: Duration::from_secs(120),
            dest: "default.origin:443".into(),
            dest_by_sni: std::collections::HashMap::from([(
                "b.example".to_string(),
                "b.origin:443".to_string(),
            )]),
            mtproxy: None,
        };
        // Per-SNI override wins.
        assert_eq!(cfg.dest_for(Some("b.example")), "b.origin:443");
        // SNI without an override falls back to the default dest.
        assert_eq!(cfg.dest_for(Some("a.example")), "default.origin:443");
        // No SNI → default dest.
        assert_eq!(cfg.dest_for(None), "default.origin:443");
    }

    #[test]
    fn reality_uri_roundtrip() {
        let pk = [7u8; 32];
        let sid = [1u8, 2, 3, 4, 0, 0, 0, 0];
        let uri = format_reality_uri(&pk, "vps.example.com:443", "www.microsoft.com", &sid);
        let p = RealityUri::parse(&uri).unwrap();
        assert_eq!(p.format_version, AEGIS_URI_VERSION_LEGACY);
        assert_eq!(p.server_addr, "vps.example.com:443");
        assert_eq!(p.client.server_public, pk);
        assert_eq!(p.client.sni, "www.microsoft.com");
        assert_eq!(p.client.short_id, sid);
    }

    #[test]
    fn reality_uri_rejects_garbage() {
        assert!(RealityUri::parse("https://nope").is_err()); // wrong scheme
        assert!(RealityUri::parse("leshiy://bad@h:1").is_err()); // pubkey not 32 bytes
        // valid 32-byte pubkey but no ?sni=&sid= query → missing params
        let pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert!(RealityUri::parse(&format!("leshiy://{pk}@h:1")).is_err());
    }

    #[test]
    fn reality_uri_with_quic_roundtrip() {
        let pk = [7u8; 32];
        let sid = [1, 2, 3, 4, 0, 0, 0, 0];
        let qc = [9u8; 32];
        let q = QuicEndpoint {
            addr: "vps:8443".into(),
            sni: "www.example.com".into(),
            cert_sha256: Some(qc),
        };
        let uri = format_reality_uri_full(&pk, "vps:443", "www.example.com", &sid, Some(&q));
        let p = RealityUri::parse(&uri).unwrap();
        let pq = p.quic.unwrap();
        assert_eq!(pq.addr, "vps:8443");
        assert_eq!(pq.sni, "www.example.com");
        assert_eq!(pq.cert_sha256, Some(qc));
    }

    #[test]
    fn reality_uri_without_quic() {
        let uri = format_reality_uri(
            &[7u8; 32],
            "vps:443",
            "www.example.com",
            &[1, 2, 3, 4, 0, 0, 0, 0],
        );
        assert!(RealityUri::parse(&uri).unwrap().quic.is_none());
    }

    /// quic= without qsni= must be rejected with an explicit error.
    #[test]
    fn reality_uri_quic_without_qsni_rejected() {
        let pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        // quic= present but no qsni= → parse error
        let uri = format!("leshiy://{pk}@h:1?sni=x&sid=0102030400000000&quic=h:2");
        match RealityUri::parse(&uri) {
            Err(e) => assert!(
                e.to_string().contains("quic= requires qsni="),
                "unexpected error: {e}"
            ),
            Ok(_) => panic!("expected parse to fail when quic= is present but qsni= is absent"),
        }
    }

    /// quic= with qsni= must be accepted and round-trip correctly.
    #[test]
    fn reality_uri_quic_with_qsni_accepted() {
        let pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
        let uri = format!("leshiy://{pk}@h:1?sni=x&sid=0102030400000000&quic=h:2&qsni=y");
        let parsed = RealityUri::parse(&uri).unwrap();
        let q = parsed.quic.unwrap();
        assert_eq!(q.addr, "h:2");
        assert_eq!(q.sni, "y");
        assert!(q.cert_sha256.is_none());
    }

    #[test]
    fn reality_uri_legacy_defaults_sni_pool_to_client_sni() {
        let uri = format_reality_uri(
            &[7u8; 32],
            "vps:443",
            "www.example.com",
            &[1, 2, 3, 4, 0, 0, 0, 0],
        );
        let parsed = RealityUri::parse(&uri).unwrap();
        assert_eq!(parsed.format_version, AEGIS_URI_VERSION_LEGACY);
        assert_eq!(parsed.sni_pool, vec!["www.example.com".to_string()]);
        assert!(parsed.fingerprint.is_none());
        assert!(parsed.desync.is_none());
        assert!(parsed.quic_hop_range.is_none());
        assert!(parsed.dns.is_none());
        assert!(parsed.label.is_none());
        assert!(parsed.experimental_features.is_empty());
    }

    #[test]
    fn reality_uri_aegis_full_roundtrip() {
        let pk = [0x11u8; 32];
        let sid = [1, 2, 3, 4, 5, 6, 7, 8];
        let quic = QuicEndpoint {
            addr: "vps.example.com:8443".into(),
            sni: "a.example.com".into(),
            cert_sha256: Some([0x22u8; 32]),
        };
        let dns = DnsEndpoint {
            domain: "t.example.org".into(),
            resolvers: vec!["1.1.1.1:53".into(), "8.8.8.8:53".into()],
            psk: [0xabu8; 32],
        };
        let snis = vec!["a.example.com".to_string(), "b.example.com".to_string()];
        let opts = AegisUriOptions {
            quic: Some(&quic),
            sni_pool: &snis,
            fingerprint: Some("firefox_pq"),
            desync: Some("combined"),
            quic_hop_range: Some((20000, 40000)),
            dns: Some(&dns),
        };
        let uri =
            format_reality_uri_aegis(&pk, "vps.example.com:443", "a.example.com", &sid, &opts);
        let parsed = RealityUri::parse(&uri).unwrap();
        assert_eq!(parsed.server_addr, "vps.example.com:443");
        assert_eq!(parsed.client.server_public, pk);
        assert_eq!(parsed.client.short_id, sid);
        assert_eq!(parsed.client.sni, "a.example.com");
        assert_eq!(parsed.quic, Some(quic));
        assert_eq!(parsed.sni_pool, snis);
        assert_eq!(parsed.fingerprint.as_deref(), Some("firefox_pq"));
        assert_eq!(parsed.desync.as_deref(), Some("combined"));
        assert_eq!(parsed.quic_hop_range, Some((20000, 40000)));
        assert_eq!(parsed.dns, Some(dns));
    }

    #[test]
    fn reality_uri_rejects_bad_qhop_and_bad_dns() {
        let pk = URL_SAFE_NO_PAD.encode([0u8; 32]);
        let base = format!("leshiy://{pk}@h:443?sni=x.example&sid=0102030400000000");

        // Bad qhop formats / inverted range / zero port
        for bad in ["20000", "40000-20000", "0-100", "abc-200"] {
            assert!(
                RealityUri::parse(&format!("{base}&qhop={bad}")).is_err(),
                "expected qhop={bad} to fail"
            );
        }

        // dns= without dnsk= or wrong dnsk length/hex
        assert!(RealityUri::parse(&format!("{base}&dns=t.example")).is_err());
        assert!(RealityUri::parse(&format!("{base}&dns=t.example&dnsk=deadbeef")).is_err());
        assert!(RealityUri::parse(&format!("{base}&dns=t.example&dnsk=zzzz")).is_err());

        // Valid dns= without dnsr= succeeds with empty resolvers
        let valid_psk = hex::encode([0x5au8; 32]);
        let p = RealityUri::parse(&format!("{base}&dns=t.example&dnsk={valid_psk}")).unwrap();
        let d = p.dns.unwrap();
        assert_eq!(d.domain, "t.example");
        assert!(d.resolvers.is_empty());
        assert_eq!(d.psk, [0x5au8; 32]);
        assert!(format!("{d:?}").contains("<redacted>"));
    }

    #[test]
    fn aegis_profile_v2_roundtrip_zero_parameter_loss() {
        let profile = AegisProfile {
            format_version: AEGIS_URI_VERSION,
            server_addr: "vps.example.com:443".into(),
            pubkey: [0x11u8; 32],
            short_id: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            sni: "www.example.com".into(),
            sni_pool: vec![
                "www.example.com".into(),
                "cdn.example.com".into(),
                "api.example.com".into(),
            ],
            fingerprint: Some("firefox_pq".into()),
            desync: Some("combined".into()),
            quic_port: Some(8443),
            quic_hop_ports: Some((20000, 40000)),
            dns_domain: Some("t.example.org".into()),
            dns_resolvers: vec!["1.1.1.1:53".into(), "8.8.8.8:53".into()],
            dns_psk: Some([0xabu8; 32]),
            label: Some("Frankfurt AEGIS #1 (Москва & Co)".into()),
            experimental_features: vec!["pq-hybrid".into(), "micro-pool".into()],
        };

        let uri = format_aegis_uri(&profile);
        assert!(uri.contains("?v=2&"), "expected v=2 tag in URI: {uri}");
        assert!(uri.contains("#Frankfurt%20AEGIS%20%231"));
        assert!(format!("{profile:?}").contains("<redacted>"));
        assert!(!format!("{profile:?}").contains("abababab"));

        let parsed = AegisProfile::from_uri(&uri).expect("AegisProfile::from_uri");
        assert_eq!(parsed, profile);

        // RealityUri::parse also parses v2 URIs seamlessly with zero loss.
        let ruri = RealityUri::parse(&uri).expect("RealityUri::parse on v2 URI");
        assert_eq!(ruri.format_version, 2);
        assert_eq!(ruri.server_addr, profile.server_addr);
        assert_eq!(ruri.client.server_public, profile.pubkey);
        assert_eq!(ruri.client.short_id, profile.short_id);
        assert_eq!(ruri.client.sni, profile.sni);
        assert_eq!(ruri.sni_pool, profile.sni_pool);
        assert_eq!(ruri.fingerprint, profile.fingerprint);
        assert_eq!(ruri.desync, profile.desync);
        assert_eq!(
            ruri.quic.as_ref().map(|q| q.addr.as_str()),
            Some("vps.example.com:8443")
        );
        assert_eq!(ruri.quic_hop_range, profile.quic_hop_ports);
        let dns = ruri.dns.as_ref().unwrap();
        assert_eq!(dns.domain, "t.example.org");
        assert_eq!(dns.resolvers, profile.dns_resolvers);
        assert_eq!(dns.psk, [0xabu8; 32]);
        assert_eq!(ruri.label, profile.label);
        assert_eq!(ruri.experimental_features, profile.experimental_features);
    }

    #[test]
    fn aegis_profile_ipv6_host_and_qport_roundtrip() {
        let mut profile = AegisProfile::new(
            "[2001:db8::1]:443",
            [0x33u8; 32],
            [9, 8, 7, 6, 5, 4, 3, 2],
            "www.microsoft.com",
        );
        profile.quic_port = Some(9443);
        let uri = profile.to_uri();
        let parsed = AegisProfile::from_uri(&uri).unwrap();
        assert_eq!(parsed, profile);

        let ruri = RealityUri::parse(&uri).unwrap();
        assert_eq!(
            ruri.quic.as_ref().map(|q| q.addr.as_str()),
            Some("[2001:db8::1]:9443")
        );
    }

    #[test]
    fn uri_rejects_duplicate_query_parameters() {
        let pk = URL_SAFE_NO_PAD.encode([0x44u8; 32]);
        let base = format!("leshiy://{pk}@vps.example.com:443?sni=a.example&sid=0102030405060708");

        let cases = [
            (format!("{base}&sni=evil.example"), "sni"),
            (format!("{base}&sid=ffffffffffffffff"), "sid"),
            (format!("{base}&fp=chrome&fp=firefox"), "fp"),
            (format!("{base}&desync=tcp&desync=off"), "desync"),
            (format!("{base}&v=2&v=1"), "v"),
            (format!("{base}&qport=443&qport=8443"), "qport"),
            (format!("{base}&qhop=1000-2000&qhop=3000-4000"), "qhop"),
            (format!("{base}&exp=a&exp=b"), "exp"),
            (format!("{base}&unknown=1&unknown=2"), "unknown"),
        ];

        for (uri, dup_key) in cases {
            let err = AegisProfile::from_uri(&uri).expect_err(&format!(
                "expected duplicate `{dup_key}` to be rejected in AegisProfile::from_uri"
            ));
            assert_eq!(err, UriError::DuplicateParam(dup_key.to_string()));

            let rerr = match RealityUri::parse(&uri) {
                Err(e) => e,
                Ok(_) => {
                    panic!("expected duplicate `{dup_key}` to be rejected in RealityUri::parse")
                }
            };
            assert!(
                rerr.to_string()
                    .contains(&format!("duplicate query parameter: {dup_key}")),
                "unexpected RealityUri error: {rerr}"
            );
        }
    }

    #[test]
    fn aegis_profile_legacy_v1_compat_and_unsupported_version() {
        let pk = [0x77u8; 32];
        let sid = [1, 2, 3, 4, 0, 0, 0, 0];
        let v1_uri = format_reality_uri(&pk, "legacy.example.com:443", "www.microsoft.com", &sid);
        assert!(!v1_uri.contains("v="));

        let profile = AegisProfile::from_uri(&v1_uri).expect("v1 URI must parse cleanly");
        assert_eq!(profile.format_version, 1);
        assert_eq!(profile.server_addr, "legacy.example.com:443");
        assert_eq!(profile.pubkey, pk);
        assert_eq!(profile.short_id, sid);
        assert_eq!(profile.sni, "www.microsoft.com");
        assert!(profile.sni_pool.is_empty());
        assert_eq!(
            profile.effective_sni_pool(),
            vec!["www.microsoft.com".to_string()]
        );
        assert!(profile.fingerprint.is_none());
        assert!(profile.desync.is_none());
        assert!(profile.quic_port.is_none());
        assert!(profile.quic_hop_ports.is_none());
        assert!(profile.dns_domain.is_none());
        assert!(profile.dns_resolvers.is_empty());
        assert!(profile.dns_psk.is_none());
        assert!(profile.label.is_none());
        assert!(profile.experimental_features.is_empty());

        // Unsupported version numbers must be rejected explicitly.
        let pk_b64 = URL_SAFE_NO_PAD.encode(pk);
        for bad_v in ["0", "3", "99", "abc", ""] {
            let bad_uri = format!(
                "leshiy://{pk_b64}@legacy.example.com:443?v={bad_v}&sni=x&sid=0102030400000000"
            );
            assert_eq!(
                AegisProfile::from_uri(&bad_uri),
                Err(UriError::UnsupportedVersion(bad_v.to_string()))
            );
        }
    }
}
