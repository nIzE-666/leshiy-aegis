//! REALITY / AEGIS client CLI: parse the URI, dial over the selected transport
//! (`auto`, `quic`, `tcp`, `micropool`, or `dns`), and run the local SOCKS5 listener
//! (with optional RFC 1929 Username/Password authentication).
use anyhow::{Context, Result, anyhow};
use leshiy_client::settings::SocksAuth;
use leshiy_client::{ByteCounters, RealTransport, Transport as _, Tunnel};
use leshiy_reality::config::RealityUri;
use std::sync::Arc;

/// Parse `--socks-auth <user:pass>` into RFC 1929 [`SocksAuth`] credentials.
pub(crate) fn parse_socks_auth(raw: &str) -> Result<SocksAuth> {
    let (username, password) = raw
        .split_once(':')
        .ok_or_else(|| anyhow!("--socks-auth must be formatted as <user:pass> (missing ':')"))?;
    if username.is_empty() || password.is_empty() {
        anyhow::bail!("--socks-auth username and password must both be non-empty");
    }
    if username.len() > 255 || password.len() > 255 {
        anyhow::bail!(
            "--socks-auth username and password must each be at most 255 bytes (RFC 1929)"
        );
    }
    Ok(SocksAuth {
        username: username.to_string(),
        password: password.to_string(),
    })
}

/// Resolve CLI SOCKS5 authentication flags into `(Option<SocksAuth>, generated_random)`.
pub(crate) fn resolve_socks_auth(
    explicit: Option<&str>,
    random: bool,
) -> Result<(Option<SocksAuth>, bool)> {
    match (explicit, random) {
        (Some(_), true) => {
            anyhow::bail!("--socks-auth and --socks-auth-random are mutually exclusive")
        }
        (None, false) => Ok((None, false)),
        (None, true) => Ok((Some(SocksAuth::generate_session()), true)),
        (Some(raw), false) => Ok((Some(parse_socks_auth(raw)?), false)),
    }
}

fn transport_display(transport: crate::cli::Transport) -> &'static str {
    use crate::cli::Transport;
    match transport {
        Transport::Auto => "AEGIS auto",
        Transport::Quic => "QUIC",
        Transport::Tcp => "REALITY",
        Transport::MicroPool => "MicroPool",
        Transport::Dns => "DNS",
    }
}

pub async fn run(
    uri: &str,
    socks: &str,
    transport: crate::cli::Transport,
    socks_auth: Option<&str>,
    socks_auth_random: bool,
) -> Result<()> {
    use crate::cli::Transport;

    // Validate auth flags and URI preconditions before binding or dialing.
    let (auth, generated_random) = resolve_socks_auth(socks_auth, socks_auth_random)?;
    let parsed = RealityUri::parse(uri).map_err(|e| anyhow!("bad uri: {e}"))?;
    match transport {
        Transport::Quic => {
            let q = parsed
                .quic
                .as_ref()
                .ok_or_else(|| anyhow!("--transport quic but the URI has no quic= endpoint"))?;
            if q.cert_sha256.is_none() {
                return Err(anyhow!(
                    "QUIC endpoint has no qcert= pin; refusing public-CA fallback (add qcert= or use the REALITY transport)"
                ));
            }
        }
        Transport::Dns => {
            if parsed.dns.is_none() {
                return Err(anyhow!(
                    "--transport dns but the URI has no dns= / dnsk= endpoint"
                ));
            }
        }
        Transport::Auto | Transport::Tcp | Transport::MicroPool => {}
    }

    // Bind before dialing: a busy port then fails immediately instead of after a network
    // round trip, and success is only ever announced once the port is genuinely held.
    let listener = tokio::net::TcpListener::bind(socks)
        .await
        .with_context(|| format!("bind SOCKS5 listener on {socks}"))?;
    let bound_socks = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| socks.to_string());

    let pref = transport.to_pref();
    tracing::info!(transport = transport.as_flag(), "dialing tunnel");
    let tunnel: Arc<dyn Tunnel> = Arc::from(
        RealTransport
            .dial(uri, pref)
            .await
            .map_err(|e| anyhow!("dial ({}): {e}", transport.as_flag()))?,
    );

    announce(
        &bound_socks,
        transport_display(transport),
        auth.as_ref(),
        generated_random,
    );
    let counters = Arc::new(ByteCounters::new());
    leshiy_client::listener::serve_socks5_on_with_auth(tunnel, listener, counters, auth)
        .await
        .map_err(|e| anyhow!("socks5: {e}"))
}

/// Report an *established* tunnel. Called only after the dial succeeded and the listener is
/// bound, so `systemctl start` cannot report success for a proxy that never connected.
fn announce(socks: &str, transport: &str, auth: Option<&SocksAuth>, show_password: bool) {
    crate::ui::ok(&format!(
        "connected via {transport} — local SOCKS5 proxy on {}",
        crate::ui::value(socks)
    ));
    match auth {
        Some(a) if show_password => {
            let creds = format!("{}:{}", a.username, a.password);
            crate::ui::ok(&format!(
                "SOCKS5 RFC 1929 auth (random session): {}",
                crate::ui::value(&creds)
            ));
            crate::ui::hint(&format!(
                "point your browser/app at socks5://{creds}@{socks} (Ctrl-C to stop)"
            ));
        }
        Some(a) => {
            crate::ui::ok(&format!(
                "SOCKS5 RFC 1929 auth enabled for user {}",
                crate::ui::value(&a.username)
            ));
            crate::ui::hint(&format!(
                "point your browser/app at socks5://{}:<password>@{socks} (Ctrl-C to stop)",
                a.username
            ));
        }
        None => {
            crate::ui::hint(&format!(
                "point your browser/app at socks5://{socks} (Ctrl-C to stop)"
            ));
        }
    }
    crate::sdnotify::ready(&format!("connected via {transport}, SOCKS5 on {socks}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_socks_auth_accepts_valid_and_preserves_colons_in_password() {
        let a = parse_socks_auth("alice:p@ss:with:colons").unwrap();
        assert_eq!(a.username, "alice");
        assert_eq!(a.password, "p@ss:with:colons");
    }

    #[test]
    fn parse_socks_auth_rejects_malformed_or_oversized_credentials() {
        assert!(parse_socks_auth("nocolon").is_err());
        assert!(parse_socks_auth(":pass").is_err());
        assert!(parse_socks_auth("user:").is_err());
        assert!(parse_socks_auth(":").is_err());
        let long = "a".repeat(256);
        assert!(parse_socks_auth(&format!("{long}:pass")).is_err());
        assert!(parse_socks_auth(&format!("user:{long}")).is_err());
    }

    #[test]
    fn resolve_socks_auth_handles_none_explicit_random_and_conflict() {
        assert_eq!(resolve_socks_auth(None, false).unwrap(), (None, false));

        let (explicit, generated) = resolve_socks_auth(Some("u:p"), false).unwrap();
        assert!(!generated);
        assert_eq!(
            explicit,
            Some(SocksAuth {
                username: "u".into(),
                password: "p".into(),
            })
        );

        let (rand_auth, generated) = resolve_socks_auth(None, true).unwrap();
        assert!(generated);
        let rand_auth = rand_auth.expect("random credentials generated");
        assert!(rand_auth.username.starts_with("leshiy-"));
        assert!(!rand_auth.password.is_empty());

        assert!(resolve_socks_auth(Some("u:p"), true).is_err());
    }
}
