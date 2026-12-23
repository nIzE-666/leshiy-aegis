//! REALITY server/client configuration.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::collections::HashSet;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::error::{RealityError, Result};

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

/// leshiy://<base64url server_pubkey>@<host:port>?sni=<sni>&sid=<hex short_id>
pub fn format_reality_uri(
    server_public: &[u8; 32],
    host_port: &str,
    sni: &str,
    short_id: &[u8; 8],
) -> String {
    format_reality_uri_full(server_public, host_port, sni, short_id, None)
}

/// Like `format_reality_uri` but optionally appends `&quic=<addr>&qsni=<sni>[&qcert=<hex>]`.
pub fn format_reality_uri_full(
    server_public: &[u8; 32],
    host_port: &str,
    sni: &str,
    short_id: &[u8; 8],
    quic: Option<&QuicEndpoint>,
) -> String {
    let mut s = format!(
        "leshiy://{}@{}?sni={}&sid={}",
        URL_SAFE_NO_PAD.encode(server_public),
        host_port,
        sni,
        hex::encode(short_id),
    );
    if let Some(q) = quic {
        s.push_str(&format!("&quic={}&qsni={}", q.addr, q.sni));
        if let Some(c) = &q.cert_sha256 {
            s.push_str(&format!("&qcert={}", hex::encode(c)));
        }
    }
    s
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
    let mut s = format_reality_uri_full(server_public, host_port, sni, short_id, opts.quic);
    let snis: Vec<&str> = opts
        .sni_pool
        .iter()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .collect();
    if !snis.is_empty() {
        s.push_str("&snis=");
        s.push_str(&snis.join(","));
    }
    if let Some(fp) = opts.fingerprint.map(str::trim).filter(|v| !v.is_empty()) {
        s.push_str("&fp=");
        s.push_str(fp);
    }
    if let Some(desync) = opts.desync.map(str::trim).filter(|v| !v.is_empty()) {
        s.push_str("&desync=");
        s.push_str(desync);
    }
    if let Some((start, end)) = opts.quic_hop_range {
        s.push_str(&format!("&qhop={start}-{end}"));
    }
    if let Some(dns) = opts.dns {
        s.push_str(&format!("&dns={}", dns.domain));
        let resolvers: Vec<&str> = dns
            .resolvers
            .iter()
            .map(|r| r.trim())
            .filter(|r| !r.is_empty())
            .collect();
        if !resolvers.is_empty() {
            s.push_str("&dnsr=");
            s.push_str(&resolvers.join(","));
        }
        s.push_str(&format!("&dnsk={}", hex::encode(dns.psk)));
    }
    s
}

pub struct RealityUri {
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
}

fn parse_port_range(raw: &str) -> Result<(u16, u16)> {
    let (a, b) = raw
        .split_once('-')
        .ok_or_else(|| RealityError::Malformed("qhop must be <start>-<end>".into()))?;
    let start: u16 = a
        .parse()
        .map_err(|_| RealityError::Malformed("bad qhop start port".into()))?;
    let end: u16 = b
        .parse()
        .map_err(|_| RealityError::Malformed("bad qhop end port".into()))?;
    if start == 0 || start > end {
        return Err(RealityError::Malformed("invalid qhop port range".into()));
    }
    Ok((start, end))
}

impl RealityUri {
    pub fn parse(s: &str) -> Result<RealityUri> {
        let rest = s
            .strip_prefix("leshiy://")
            .ok_or_else(|| RealityError::Malformed("missing leshiy:// scheme".into()))?;
        let (auth, hostq) = rest
            .split_once('@')
            .ok_or_else(|| RealityError::Malformed("missing @".into()))?;
        let pk_vec = URL_SAFE_NO_PAD
            .decode(auth)
            .map_err(|_| RealityError::Malformed("bad base64 pubkey".into()))?;
        let server_public: [u8; 32] = pk_vec
            .as_slice()
            .try_into()
            .map_err(|_| RealityError::Malformed("pubkey must be 32 bytes".into()))?;
        let (host_port, query) = hostq
            .split_once('?')
            .ok_or_else(|| RealityError::Malformed("missing query".into()))?;
        let mut sni = None;
        let mut sid = None;
        let mut quic_addr = None;
        let mut quic_sni = None;
        let mut quic_cert = None;
        let mut snis_raw = None;
        let mut fingerprint = None;
        let mut desync = None;
        let mut qhop_raw = None;
        let mut dns_domain = None;
        let mut dns_resolvers_raw = None;
        let mut dns_psk_raw = None;
        for kv in query.split('&') {
            match kv.split_once('=') {
                Some(("sni", v)) => sni = Some(v.to_string()),
                Some(("sid", v)) => sid = Some(v.to_string()),
                Some(("quic", v)) => quic_addr = Some(v.to_string()),
                Some(("qsni", v)) => quic_sni = Some(v.to_string()),
                Some(("qcert", v)) => quic_cert = Some(v.to_string()),
                Some(("snis", v)) => snis_raw = Some(v.to_string()),
                Some(("fp", v)) if !v.trim().is_empty() => fingerprint = Some(v.trim().to_string()),
                Some(("desync", v)) if !v.trim().is_empty() => desync = Some(v.trim().to_string()),
                Some(("qhop", v)) if !v.trim().is_empty() => qhop_raw = Some(v.trim().to_string()),
                Some(("dns", v)) if !v.trim().is_empty() => dns_domain = Some(v.trim().to_string()),
                Some(("dnsr", v)) => dns_resolvers_raw = Some(v.to_string()),
                Some(("dnsk", v)) => dns_psk_raw = Some(v.to_string()),
                _ => {}
            }
        }
        let sni = sni.ok_or_else(|| RealityError::Malformed("missing sni".into()))?;
        let sid_hex = sid.ok_or_else(|| RealityError::Malformed("missing sid".into()))?;
        let sid_vec =
            hex::decode(&sid_hex).map_err(|_| RealityError::Malformed("bad sid hex".into()))?;
        let short_id: [u8; 8] = sid_vec
            .as_slice()
            .try_into()
            .map_err(|_| RealityError::Malformed("sid must be 8 bytes".into()))?;

        let quic = if let Some(addr) = quic_addr {
            let sni =
                quic_sni.ok_or_else(|| RealityError::Malformed("quic= requires qsni=".into()))?;
            let cert_sha256 = match quic_cert {
                None => None,
                Some(hex_str) => {
                    let bytes = hex::decode(&hex_str)
                        .map_err(|_| RealityError::Malformed("bad qcert hex".into()))?;
                    let arr: [u8; 32] = bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| RealityError::Malformed("qcert must be 32 bytes".into()))?;
                    Some(arr)
                }
            };
            Some(QuicEndpoint {
                addr,
                sni,
                cert_sha256,
            })
        } else {
            None
        };

        let mut sni_pool: Vec<String> = snis_raw
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if sni_pool.is_empty() {
            sni_pool.push(sni.clone());
        }

        let quic_hop_range = match qhop_raw {
            None => None,
            Some(raw) => Some(parse_port_range(&raw)?),
        };

        let dns = if let Some(domain) = dns_domain {
            let psk_hex =
                dns_psk_raw.ok_or_else(|| RealityError::Malformed("dns= requires dnsk=".into()))?;
            let psk_bytes = hex::decode(psk_hex.trim())
                .map_err(|_| RealityError::Malformed("bad dnsk hex".into()))?;
            let psk: [u8; 32] = psk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| RealityError::Malformed("dnsk must be 32 bytes".into()))?;
            let resolvers = dns_resolvers_raw
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Some(DnsEndpoint {
                domain,
                resolvers,
                psk,
            })
        } else {
            None
        };

        Ok(RealityUri {
            server_addr: host_port.to_string(),
            client: ClientAuthConfig {
                server_public,
                short_id,
                sni,
            },
            quic,
            sni_pool,
            fingerprint,
            desync,
            quic_hop_range,
            dns,
        })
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
        assert_eq!(parsed.sni_pool, vec!["www.example.com".to_string()]);
        assert!(parsed.fingerprint.is_none());
        assert!(parsed.desync.is_none());
        assert!(parsed.quic_hop_range.is_none());
        assert!(parsed.dns.is_none());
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
}
