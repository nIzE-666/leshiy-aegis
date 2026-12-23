//! Local control socket (ADR-0020): newline-delimited JSON over a 0600 Unix socket.
use crate::config::{
    AEGIS_URI_VERSION, AegisProfile, DnsEndpoint, QuicEndpoint, format_aegis_uri_with_quic,
    format_reality_uri_full,
};
use crate::user::{User, UserAdmin};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

#[derive(Clone)]
pub struct UriIssuer {
    pub server_public: [u8; 32],
    pub host: String,
    /// Optional QUIC endpoint to embed in the issued URIs.
    pub quic: Option<QuicEndpoint>,
    /// Default SNI used when an `add`/`uri` request omits one (the server's first
    /// configured server_name). Prevents emitting an unusable empty-`sni=` URI.
    pub default_sni: Option<String>,
}

/// Optional AEGIS v2 URI extensions stored on the control/server context so issued
/// `leshiy://` URIs preserve SNI pools, TLS fingerprint, DPI desync, QUIC port-hopping,
/// Tier-4 DNS fallback, profile label, and experimental feature flags.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AegisIssuerExtras {
    /// Multi-SNI rotation pool (`&snis=...`).
    pub sni_pool: Vec<String>,
    /// TLS fingerprint profile name (`&fp=...`).
    pub fingerprint: Option<String>,
    /// ClientHello DPI desync mode (`&desync=...`).
    pub desync: Option<String>,
    /// Optional QUIC UDP port used when [`UriIssuer::quic`] is `None`.
    pub quic_port: Option<u16>,
    /// Optional QUIC UDP port-hopping range (`&qhop=...`).
    pub quic_hop_ports: Option<(u16, u16)>,
    /// Optional Tier-4 DNS tunnel fallback endpoint (`&dns=...&dnsr=...&dnsk=...`).
    pub dns: Option<DnsEndpoint>,
    /// Optional default profile label (`#<label>`).
    pub label: Option<String>,
    /// Optional experimental feature flags (`&exp=...`).
    pub experimental_features: Vec<String>,
}

/// Control-socket URI issuer context wrapping [`UriIssuer`] with optional [`AegisIssuerExtras`].
#[derive(Clone)]
pub struct ControlUriContext {
    pub issuer: UriIssuer,
    pub aegis: Option<AegisIssuerExtras>,
}

impl From<UriIssuer> for ControlUriContext {
    fn from(issuer: UriIssuer) -> Self {
        Self {
            issuer,
            aegis: None,
        }
    }
}

impl UriIssuer {
    /// Attach AEGIS v2 URI extensions to this issuer to obtain a [`ControlUriContext`].
    pub fn with_aegis(self, aegis: AegisIssuerExtras) -> ControlUriContext {
        ControlUriContext {
            issuer: self,
            aegis: Some(aegis),
        }
    }
}

impl ControlUriContext {
    /// Create a legacy control URI context without extra AEGIS extensions.
    pub fn new(issuer: UriIssuer) -> Self {
        Self::from(issuer)
    }

    /// Attach or replace the AEGIS v2 extensions on this control URI context.
    pub fn with_aegis(mut self, aegis: AegisIssuerExtras) -> Self {
        self.aegis = Some(aegis);
        self
    }

    /// Format a `leshiy://` URI for `short_id`, preserving all configured AEGIS v2 extensions
    /// (and optional per-request `sni` / `label` overrides).
    pub fn issue_uri(
        &self,
        short_id: &[u8; 8],
        sni_override: Option<&str>,
        label_override: Option<&str>,
    ) -> String {
        let sni = sni_override
            .map(ToOwned::to_owned)
            .or_else(|| self.issuer.default_sni.clone())
            .unwrap_or_default();

        match (&self.aegis, label_override) {
            (None, None) => format_reality_uri_full(
                &self.issuer.server_public,
                &self.issuer.host,
                &sni,
                short_id,
                self.issuer.quic.as_ref(),
            ),
            (aegis_opt, label_opt) => {
                let mut profile =
                    AegisProfile::new(&self.issuer.host, self.issuer.server_public, *short_id, sni);
                profile.format_version = AEGIS_URI_VERSION;
                if let Some(ext) = aegis_opt {
                    profile.sni_pool = ext.sni_pool.clone();
                    profile.fingerprint = ext.fingerprint.clone();
                    profile.desync = ext.desync.clone();
                    profile.quic_port = ext.quic_port;
                    profile.quic_hop_ports = ext.quic_hop_ports;
                    if let Some(dns) = &ext.dns {
                        profile.dns_domain = Some(dns.domain.clone());
                        profile.dns_resolvers = dns.resolvers.clone();
                        profile.dns_psk = Some(dns.psk);
                    }
                    profile.label = ext.label.clone();
                    profile.experimental_features = ext.experimental_features.clone();
                }
                if let Some(lbl) = label_opt {
                    profile.label = Some(lbl.to_string());
                }
                format_aegis_uri_with_quic(&profile, self.issuer.quic.as_ref())
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
enum Req {
    Add {
        short_id: Option<String>,
        sni: Option<String>,
        enabled: Option<bool>,
        expires_at: Option<u64>,
        data_cap: Option<u64>,
        rate_up: Option<u32>,
        rate_down: Option<u32>,
        #[serde(default)]
        label: Option<String>,
    },
    Update {
        short_id: String,
        expires_at: Option<u64>,
        data_cap: Option<u64>,
        rate_up: Option<u32>,
        rate_down: Option<u32>,
    },
    Remove {
        short_id: String,
    },
    Disable {
        short_id: String,
    },
    Enable {
        short_id: String,
    },
    ResetUsage {
        short_id: String,
    },
    Show {
        short_id: String,
    },
    List,
    Uri {
        short_id: String,
        sni: Option<String>,
        #[serde(default)]
        label: Option<String>,
    },
}

#[derive(Serialize)]
struct Resp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    users: Option<Vec<UserJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<UserJson>,
}

impl Resp {
    fn ok() -> Self {
        Resp {
            ok: true,
            error: None,
            uri: None,
            users: None,
            user: None,
        }
    }
    fn err(m: impl Into<String>) -> Self {
        Resp {
            ok: false,
            error: Some(m.into()),
            uri: None,
            users: None,
            user: None,
        }
    }
}

#[derive(Serialize)]
struct UserJson {
    short_id: String,
    enabled: bool,
    expires_at: Option<u64>,
    data_cap: Option<u64>,
    rate_up: Option<u32>,
    rate_down: Option<u32>,
    used_up: u64,
    used_down: u64,
}

fn hexid(s: &str) -> Option<[u8; 8]> {
    let v = hex::decode(s).ok()?;
    v.as_slice().try_into().ok()
}

pub async fn serve_control(
    path: &Path,
    store: Arc<dyn UserAdmin>,
    issuer: UriIssuer,
) -> std::io::Result<()> {
    serve_control_with_context(path, store, ControlUriContext::from(issuer)).await
}

/// Like [`serve_control`], preserving [`AegisIssuerExtras`] on every issued `leshiy://` URI.
pub async fn serve_control_aegis(
    path: &Path,
    store: Arc<dyn UserAdmin>,
    issuer: UriIssuer,
    aegis: AegisIssuerExtras,
) -> std::io::Result<()> {
    serve_control_with_context(path, store, issuer.with_aegis(aegis)).await
}

/// Serve the local Unix control socket using a [`ControlUriContext`].
pub async fn serve_control_with_context(
    path: &Path,
    store: Arc<dyn UserAdmin>,
    ctx: ControlUriContext,
) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path); // unlink stale
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    let mut backoff = crate::acceptloop::AcceptBackoff::new();
    loop {
        // A transient accept() error must not terminate the control listener and tear down the
        // whole server (C1) — back off and continue, like the REALITY accept loop. The backoff is
        // what keeps a *persistent* error (FD exhaustion) from spinning and flooding the log.
        let (conn, _) = match listener.accept().await {
            Ok(x) => {
                backoff.record_success();
                x
            }
            Err(e) => {
                let f = backoff.record_failure(std::time::Instant::now());
                if let Some(suppressed) = f.log_suppressed {
                    tracing::warn!(error = %e, suppressed, "control accept failed; backing off");
                }
                tokio::time::sleep(f.delay).await;
                continue;
            }
        };
        let store = store.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _ = handle(conn, store, ctx).await;
        });
    }
}

/// Maximum bytes accepted per request. A line that hits this cap without a newline
/// produces a serde parse error → `{"ok":false}` (correct; no OOM).
const MAX_LINE: u64 = 64 * 1024;

async fn handle(
    conn: UnixStream,
    store: Arc<dyn UserAdmin>,
    ctx: ControlUriContext,
) -> std::io::Result<()> {
    // Cap the read side to MAX_LINE bytes so a client streaming bytes with no newline
    // cannot grow the String until OOM.  A line that hits the cap without a newline
    // produces a serde parse error → `{"ok":false}` (correct).
    let mut r = BufReader::new(conn.take(MAX_LINE));
    let mut line = String::new();
    if r.read_line(&mut line).await? == 0 {
        return Ok(());
    }
    // Recover the raw stream for writing:
    //   r.into_inner()             → Take<UnixStream>
    //   .into_inner()              → UnixStream
    let mut stream = r.into_inner().into_inner();
    let resp = match serde_json::from_str::<Req>(line.trim()) {
        // `dispatch` performs synchronous, blocking SQLite I/O (WAL commits fsync). Run it on the
        // blocking pool so it can't stall a Tokio worker — and any data-relay task sharing it (M3).
        Ok(req) => {
            let (store, ctx) = (store.clone(), ctx.clone());
            tokio::task::spawn_blocking(move || dispatch(req, &store, &ctx))
                .await
                .unwrap_or_else(|_| Resp::err("internal error"))
        }
        Err(e) => Resp::err(format!("bad request: {e}")),
    };
    let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".into());
    out.push('\n');
    stream.write_all(out.as_bytes()).await
}

fn rand_short_id() -> [u8; 8] {
    use rand::RngCore;
    let mut id = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut id);
    id
}

fn dispatch(req: Req, store: &Arc<dyn UserAdmin>, ctx: &ControlUriContext) -> Resp {
    match req {
        Req::Add {
            short_id,
            sni,
            enabled,
            expires_at,
            data_cap,
            rate_up,
            rate_down,
            label,
        } => {
            let id = match short_id {
                Some(s) => match hexid(&s) {
                    Some(i) => i,
                    None => return Resp::err("bad short_id"),
                },
                None => rand_short_id(),
            };
            store.upsert(User {
                short_id: id,
                enabled: enabled.unwrap_or(true),
                expires_at,
                data_cap,
                rate_up,
                rate_down,
            });
            let uri = ctx.issue_uri(&id, sni.as_deref(), label.as_deref());
            Resp {
                uri: Some(uri),
                ..Resp::ok()
            }
        }
        Req::Update {
            short_id,
            expires_at,
            data_cap,
            rate_up,
            rate_down,
        } => {
            let Some(id) = hexid(&short_id) else {
                return Resp::err("bad short_id");
            };
            // read current enabled via snapshot, then re-upsert with new limits
            let Some(cur) = store.snapshot().into_iter().find(|u| u.user.short_id == id) else {
                return Resp::err("unknown short_id");
            };
            store.upsert(User {
                short_id: id,
                enabled: cur.user.enabled,
                expires_at,
                data_cap,
                rate_up,
                rate_down,
            });
            Resp::ok()
        }
        Req::Remove { short_id } => gate(hexid(&short_id), |id| store.remove(&id)),
        Req::Disable { short_id } => gate(hexid(&short_id), |id| store.set_enabled(&id, false)),
        Req::Enable { short_id } => gate(hexid(&short_id), |id| store.set_enabled(&id, true)),
        Req::ResetUsage { short_id } => gate(hexid(&short_id), |id| store.reset_usage(&id)),
        Req::Show { short_id } => {
            let Some(id) = hexid(&short_id) else {
                return Resp::err("bad short_id");
            };
            match store.snapshot().into_iter().find(|u| u.user.short_id == id) {
                Some(s) => Resp {
                    user: Some(to_json(&s)),
                    ..Resp::ok()
                },
                None => Resp::err("unknown short_id"),
            }
        }
        Req::List => Resp {
            users: Some(store.snapshot().iter().map(to_json).collect()),
            ..Resp::ok()
        },
        Req::Uri {
            short_id,
            sni,
            label,
        } => match hexid(&short_id) {
            Some(id) => Resp {
                uri: Some(ctx.issue_uri(&id, sni.as_deref(), label.as_deref())),
                ..Resp::ok()
            },
            None => Resp::err("bad short_id"),
        },
    }
}

fn gate(id: Option<[u8; 8]>, f: impl FnOnce([u8; 8]) -> bool) -> Resp {
    match id {
        Some(i) => {
            if f(i) {
                Resp::ok()
            } else {
                Resp::err("unknown short_id")
            }
        }
        None => Resp::err("bad short_id"),
    }
}

fn to_json(s: &crate::user::UserStatus) -> UserJson {
    UserJson {
        short_id: hex::encode(s.user.short_id),
        enabled: s.user.enabled,
        expires_at: s.user.expires_at,
        data_cap: s.user.data_cap,
        rate_up: s.user.rate_up,
        rate_down: s.user.rate_down,
        used_up: s.used_up,
        used_down: s.used_down,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AegisProfile, RealityUri};
    use crate::user::{InMemoryUserStore, UserStore};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn control_add_list_disable_roundtrip() {
        let dir = std::env::temp_dir().join(format!("leshiy-ctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("c.sock");
        let store = Arc::new(InMemoryUserStore::new(vec![]));
        let issuer = UriIssuer {
            server_public: [9u8; 32],
            host: "h:443".into(),
            quic: None,
            default_sni: None,
        };
        let s2 = store.clone();
        let path = sock.clone();
        tokio::spawn(async move {
            let _ = serve_control(&path, s2, issuer).await;
        });
        // wait for the socket
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let resp = req(
            &sock,
            r#"{"cmd":"add","short_id":"0102030400000000","enabled":true,"expires_at":null,"data_cap":null,"rate_up":null,"rate_down":null}"#,
        )
        .await;
        assert!(resp.contains("\"ok\":true"));
        assert!(resp.contains("leshiy://")); // add returns a URI
        let list = req(&sock, r#"{"cmd":"list"}"#).await;
        assert!(list.contains("0102030400000000"));
        let dis = req(&sock, r#"{"cmd":"disable","short_id":"0102030400000000"}"#).await;
        assert!(dis.contains("\"ok\":true"));
        assert!(store.authorize(&[1, 2, 3, 4, 0, 0, 0, 0], 0).is_none()); // live effect
        let bad = req(&sock, r#"{"cmd":"frobnicate"}"#).await;
        assert!(bad.contains("\"ok\":false")); // unknown cmd, no panic
    }

    #[tokio::test]
    async fn add_without_sni_uses_issuer_default() {
        let dir = std::env::temp_dir().join(format!("leshiy-sni-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("c.sock");
        let store = Arc::new(InMemoryUserStore::new(vec![]));
        let issuer = UriIssuer {
            server_public: [9u8; 32],
            host: "vps:443".into(),
            quic: None,
            default_sni: Some("www.microsoft.com".into()),
        };
        let s2 = store.clone();
        let path = sock.clone();
        tokio::spawn(async move {
            let _ = serve_control(&path, s2, issuer).await;
        });
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // No sni in the request → URI must carry the issuer default, not an empty sni.
        let resp = req(&sock, r#"{"cmd":"add","enabled":true}"#).await;
        assert!(resp.contains("sni=www.microsoft.com"), "got: {resp}");
        assert!(
            !resp.contains("sni=&"),
            "must not emit an empty sni: {resp}"
        );

        // An explicit sni still wins.
        let resp2 = req(
            &sock,
            r#"{"cmd":"add","sni":"login.live.com","enabled":true}"#,
        )
        .await;
        assert!(resp2.contains("sni=login.live.com"), "got: {resp2}");
    }

    #[tokio::test]
    async fn control_aegis_preserves_all_extensions_on_add_and_uri() {
        let dir = std::env::temp_dir().join(format!("leshiy-aegis-ctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("c.sock");
        let store = Arc::new(InMemoryUserStore::new(vec![]));

        let quic = QuicEndpoint {
            addr: "vps.example.com:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x22u8; 32]),
        };
        let dns = DnsEndpoint {
            domain: "t.example.org".into(),
            resolvers: vec!["1.1.1.1:53".into(), "8.8.8.8:53".into()],
            psk: [0xabu8; 32],
        };
        let issuer = UriIssuer {
            server_public: [0x11u8; 32],
            host: "vps.example.com:443".into(),
            quic: Some(quic.clone()),
            default_sni: Some("www.example.com".into()),
        };
        let aegis = AegisIssuerExtras {
            sni_pool: vec!["www.example.com".into(), "cdn.example.com".into()],
            fingerprint: Some("firefox_pq".into()),
            desync: Some("combined".into()),
            quic_port: Some(8443),
            quic_hop_ports: Some((20000, 40000)),
            dns: Some(dns.clone()),
            label: Some("Primary Node".into()),
            experimental_features: vec!["pq-hybrid".into(), "micro-pool".into()],
        };

        let s2 = store.clone();
        let path = sock.clone();
        tokio::spawn(async move {
            let _ = serve_control_aegis(&path, s2, issuer, aegis).await;
        });
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // `add` must preserve every AEGIS extension.
        let add_raw = req(
            &sock,
            r#"{"cmd":"add","short_id":"0102030405060708","enabled":true}"#,
        )
        .await;
        let add_json: serde_json::Value = serde_json::from_str(&add_raw).unwrap();
        assert_eq!(add_json["ok"], true);
        let add_uri = add_json["uri"].as_str().unwrap();

        let profile = AegisProfile::from_uri(add_uri).expect("parse AegisProfile from add");
        assert_eq!(profile.format_version, 2);
        assert_eq!(profile.server_addr, "vps.example.com:443");
        assert_eq!(profile.pubkey, [0x11u8; 32]);
        assert_eq!(profile.short_id, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(profile.sni, "www.example.com");
        assert_eq!(
            profile.sni_pool,
            vec!["www.example.com".to_string(), "cdn.example.com".to_string()]
        );
        assert_eq!(profile.fingerprint.as_deref(), Some("firefox_pq"));
        assert_eq!(profile.desync.as_deref(), Some("combined"));
        assert_eq!(profile.quic_port, Some(8443));
        assert_eq!(profile.quic_hop_ports, Some((20000, 40000)));
        assert_eq!(profile.dns_domain.as_deref(), Some("t.example.org"));
        assert_eq!(profile.dns_resolvers, dns.resolvers);
        assert_eq!(profile.dns_psk, Some(dns.psk));
        assert_eq!(profile.label.as_deref(), Some("Primary Node"));
        assert_eq!(
            profile.experimental_features,
            vec!["pq-hybrid".to_string(), "micro-pool".to_string()]
        );

        // RealityUri also retains the full QuicEndpoint (custom qsni + qcert).
        let ruri = RealityUri::parse(add_uri).expect("RealityUri::parse");
        assert_eq!(ruri.quic, Some(quic));
        assert_eq!(ruri.dns, Some(dns));

        // `uri` command also preserves all AEGIS extensions and applies optional label override.
        let uri_raw = req(
            &sock,
            r#"{"cmd":"uri","short_id":"0102030405060708","sni":"cdn.example.com","label":"Alice Phone"}"#,
        )
        .await;
        let uri_json: serde_json::Value = serde_json::from_str(&uri_raw).unwrap();
        let issued_uri = uri_json["uri"].as_str().unwrap();
        let p2 = AegisProfile::from_uri(issued_uri).expect("parse AegisProfile from uri");
        assert_eq!(p2.sni, "cdn.example.com");
        assert_eq!(p2.label.as_deref(), Some("Alice Phone"));
        assert_eq!(p2.fingerprint.as_deref(), Some("firefox_pq"));
        assert_eq!(p2.desync.as_deref(), Some("combined"));
        assert_eq!(p2.quic_hop_ports, Some((20000, 40000)));
        assert_eq!(p2.dns_domain.as_deref(), Some("t.example.org"));
    }

    async fn req(sock: &std::path::Path, line: &str) -> String {
        let mut s = tokio::net::UnixStream::connect(sock).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        s.write_all(b"\n").await.unwrap();
        let mut r = BufReader::new(s);
        let mut out = String::new();
        r.read_line(&mut out).await.unwrap();
        out
    }
}
