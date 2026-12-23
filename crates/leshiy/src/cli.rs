//! CLI subcommand definitions via clap derive.
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

pub use crate::reality_config::ServerRole;
pub type Role = ServerRole;

/// Build identity metadata injected by `crates/leshiy/build.rs` (Stage 2.1).
pub const BUILD_SOURCE: &str = env!("AEGIS_BUILD_SOURCE");
pub const BUILD_GIT_SHA: &str = env!("AEGIS_GIT_SHA");
pub const BUILD_DATE: &str = env!("AEGIS_BUILD_DATE");
pub const VERSION_INFO: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("AEGIS_BUILD_SOURCE"),
    ", commit ",
    env!("AEGIS_GIT_SHA"),
    ", built ",
    env!("AEGIS_BUILD_DATE"),
    ")"
);

/// Shown after `leshiy tun --help`. Elevation is automatic, so the only thing left to warn
/// about is the shortcut users reach for when they want it to stop asking for a password.
const SUDO_PATH_HELP: &str = "\
VPN mode needs root. Run it normally — it re-executes itself through sudo using its own\n\
absolute path, so no symlink or PATH change is required.\n\
\n\
If you want it passwordless, scope the sudoers rule to a root-owned path such as\n\
/usr/local/bin/leshiy. Never point a NOPASSWD rule at a user-writable location like\n\
~/.local/bin, and never add such a directory to sudoers secure_path: anything able to\n\
write there could then replace the binary and obtain root.";

/// Shown after `leshiy service start --help`. A tunnel inside WSL only ever covers WSL's
/// own traffic, which surprises people who expect their Windows browser to follow.
const WSL_SERVICE_HELP: &str = "\
Note for WSL2: a tunnel started inside WSL carries only WSL's own traffic. Windows\n\
applications keep using the Windows network stack and are unaffected, whether you use\n\
proxy mode or --tun.";

#[derive(Parser)]
#[command(
    name = "leshiy",
    version = VERSION_INFO,
    about = "Leshiy-AEGIS stealth tunnel"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
    /// Set on the sudo re-exec so the elevated process never elevates again.
    ///
    /// Global, because `ensure_root` appends it to whatever argv it re-runs: any
    /// subcommand that can elevate must accept it, or the elevated process dies on an
    /// "unexpected argument" from clap. An argv flag rather than an env var, since sudo's
    /// default `env_reset` would drop the latter.
    #[arg(long = "already-elevated", hide = true, global = true)]
    pub already_elevated: bool,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Print a fresh x25519 keypair (base64url).
    Keygen,
    /// Generate a REALITY server key + config + print the client leshiy:// URI.
    ///
    /// Required without `-i`: --host and --dest. With `-i`, anything omitted is asked for.
    ServerInit {
        /// Public host:port clients dial (goes in the URI).
        #[arg(long)]
        host: Option<String>,
        /// Borrowed TLS site to camouflage as, host:port (the dest).
        #[arg(long)]
        dest: Option<String>,
        /// Ask for whatever was not passed as a flag, probing the camouflage site first.
        #[arg(short = 'i', long)]
        interactive: bool,
        /// Bind address (default: 0.0.0.0:<host's port>).
        #[arg(long)]
        listen: Option<String>,
        #[arg(long, default_value = "leshiy-server.toml")]
        out: String,
        /// QUIC listen address (e.g. 0.0.0.0:8443). When set, generates a self-signed QUIC cert
        /// and pins its fingerprint in the URI.
        #[arg(long)]
        quic_listen: Option<String>,
        /// SNI domain for the QUIC TLS cert / endpoint (default: cdn.example.com).
        #[arg(long)]
        quic_domain: Option<String>,
        /// Path to an existing QUIC TLS certificate PEM (skips self-signed generation).
        #[arg(long)]
        quic_cert: Option<String>,
        /// Path to an existing QUIC TLS private key PEM (skips self-signed generation).
        #[arg(long)]
        quic_key: Option<String>,
        /// Exit-node `leshiy://` URI.  When set, the server becomes a connector (Entry)
        /// that forwards traffic to the specified Exit node over QUIC.
        /// The URI must include a `quic=` endpoint (e.g. `quic=host:port&qsni=…`).
        #[arg(long)]
        connector: Option<String>,
        /// Also serve Telegram on the same port: prints a `tg://proxy` link for the Telegram
        /// app (MTProxy, fake-TLS). Off by default — see `leshiy mtproxy --help` for the risk.
        #[arg(long)]
        mtproxy: bool,
        /// Operational server role: single (default), entry (forces strict-entry), exit, or standby.
        #[arg(long)]
        role: Option<ServerRole>,
        /// Enforce `Ingress != Egress`: refuse direct egress (use BlackholeEgress) when no
        /// upstream `--connector` (exit) is configured. Always enabled for `--role entry`.
        #[arg(long)]
        strict_entry: bool,
        /// VPS resource sizing profile: small (default, 2 GB VPS safe), standard, or performance.
        #[arg(long)]
        resource_profile: Option<CliResourceProfile>,
    },
    /// Run the REALITY server from a config file.
    Server {
        #[arg(long, default_value = "leshiy-server.toml")]
        config: String,
        /// Override operational role: single, entry (forces strict-entry), exit, or standby.
        #[arg(long)]
        role: Option<ServerRole>,
        /// Enforce `Ingress != Egress`: refuse direct egress (install BlackholeEgress) when
        /// no upstream `connector` (exit) is configured. Always enforced for `entry` role.
        #[arg(long)]
        strict_entry: bool,
        /// VPS resource sizing profile: small (default, 128 MiB / 128 sessions), standard, or performance.
        #[arg(long)]
        resource_profile: Option<CliResourceProfile>,
        /// Authoritative base domain for the Tier-4 DNS tunnel (e.g. t.example.com).
        #[arg(long)]
        dns_domain: Option<String>,
        /// UDP listen address for the Tier-4 DNS tunnel (e.g. 0.0.0.0:5353).
        #[arg(long)]
        dns_listen_udp: Option<String>,
        /// TCP/53 (RFC 7766) listen address for the Tier-4 DNS tunnel (e.g. 0.0.0.0:5353).
        #[arg(long)]
        dns_listen_tcp: Option<String>,
        /// 32-byte pre-shared key (64 hex chars) for the Tier-4 DNS tunnel.
        #[arg(long)]
        dns_psk: Option<String>,
        /// Optional loopback-only address for privacy-safe Prometheus metrics (e.g. 127.0.0.1:9100).
        #[arg(long)]
        metrics_listen: Option<String>,
    },
    /// Run a local SOCKS5 proxy tunneling to the REALITY server URI.
    Client {
        #[arg(long, conflicts_with = "uri_file")]
        uri: Option<String>,
        /// Read the `leshiy://` URI from a 0600 file instead of the command line, so the
        /// credential is not exposed in `ps` output. Used by the generated systemd unit.
        #[arg(long)]
        uri_file: Option<String>,
        /// Local SOCKS5 listen address [default: 127.0.0.1:1080].
        #[arg(long)]
        socks: Option<String>,
        /// Require RFC 1929 Username/Password auth on the local SOCKS5 listener (`user:pass`).
        #[arg(long, value_name = "USER:PASS", conflicts_with = "socks_auth_random")]
        socks_auth: Option<String>,
        /// Generate random per-session RFC 1929 SOCKS5 credentials and print them on startup.
        #[arg(long, conflicts_with = "socks_auth")]
        socks_auth_random: bool,
        /// Transport to use: auto (default: 4-tier AEGIS ladder), quic, tcp, micropool, or dns.
        #[arg(long)]
        transport: Option<Transport>,
        /// Ask for whatever was not passed as a flag, including which saved server to use.
        #[arg(short = 'i', long)]
        interactive: bool,
    },
    /// Connect a client: shorthand for `client` with friendly defaults (local SOCKS5 on
    /// 127.0.0.1:1080, transport auto). Just pass the leshiy:// URI your server printed.
    ///
    /// With `-i` the URI can be picked from the servers you provisioned instead of pasted.
    Connect {
        /// The leshiy:// share URI from your server.
        uri: Option<String>,
        /// Local SOCKS5 listen address [default: 127.0.0.1:1080].
        #[arg(long)]
        socks: Option<String>,
        /// Require RFC 1929 Username/Password auth on the local SOCKS5 listener (`user:pass`).
        #[arg(long, value_name = "USER:PASS", conflicts_with = "socks_auth_random")]
        socks_auth: Option<String>,
        /// Generate random per-session RFC 1929 SOCKS5 credentials and print them on startup.
        #[arg(long, conflicts_with = "socks_auth")]
        socks_auth_random: bool,
        /// Transport: auto (default: 4-tier AEGIS ladder), quic, tcp, micropool, or dns.
        #[arg(long)]
        transport: Option<Transport>,
        /// Ask for whatever was not passed as a flag, including which saved server to use.
        #[arg(short = 'i', long)]
        interactive: bool,
    },
    /// Run as a full-tunnel VPN via a TUN device (all traffic). Requires root / CAP_NET_ADMIN.
    #[command(after_help = SUDO_PATH_HELP)]
    Tun {
        /// The leshiy:// server URI.
        #[arg(long, conflicts_with = "uri_file")]
        uri: Option<String>,
        /// Read the `leshiy://` URI from a 0600 file instead of the command line, keeping
        /// the credential out of `ps`. Used by the generated systemd unit.
        #[arg(long)]
        uri_file: Option<String>,
        /// Transport: tcp (REALITY — default for full tunnel), quic, auto, micropool, or dns.
        #[arg(long)]
        transport: Option<Transport>,
        /// TUN MTU (kept below the transport's to absorb TLS + mux framing; clamped to 1280..=1420) [default: 1340].
        #[arg(long)]
        mtu: Option<u16>,
        /// TUN interface name [default: leshiy0].
        #[arg(long)]
        tun_name: Option<String>,
        /// DNS resolver forced through the tunnel [default: 1.1.1.1].
        #[arg(long)]
        dns: Option<String>,
        /// Carry IPv6 through the tunnel (dual-stack). Off by default: only enable when the
        /// server has working outbound IPv6, else v6-preferred traffic blackholes.
        #[arg(long)]
        ipv6: bool,
        /// Synthesize empty DNS NOERROR replies for AAAA queries while IPv4-only, preventing
        /// 30-180 s app stalls on broken IPv6 fallbacks (AEGIS hardening).
        #[arg(long)]
        suppress_aaaa: bool,
        /// Also run a local SOCKS5 proxy on this address, sharing the same tunnel.
        ///
        /// For apps that need an explicit proxy endpoint while the whole device is already
        /// tunneled. Loopback only. TCP CONNECT only — UDP needs no proxy here, because
        /// the full tunnel already carries it.
        #[arg(long)]
        socks: Option<String>,
        /// Ask for whatever was not passed as a flag. Everything is resolved before the
        /// sudo prompt, so the elevated process runs without re-asking.
        #[arg(short = 'i', long)]
        interactive: bool,
    },
    /// Run a full-tunnel VPN via the privileged `leshiy-helper` daemon (this process
    /// stays unprivileged). Requires `leshiy-helper` to be installed + running.
    Vpn {
        #[command(subcommand)]
        cmd: Option<VpnCmd>,
        /// The leshiy:// server URI.
        #[arg(long)]
        uri: Option<String>,
        /// Transport: tcp (REALITY — default for full tunnel), quic, auto, micropool, or dns.
        #[arg(long)]
        transport: Option<Transport>,
        /// TUN MTU (clamped to 1280..=1420) [default: 1340].
        #[arg(long)]
        mtu: Option<u16>,
        /// TUN interface name [default: leshiy0].
        #[arg(long)]
        tun_name: Option<String>,
        /// DNS resolver forced through the tunnel [default: 1.1.1.1].
        #[arg(long)]
        dns: Option<String>,
        /// Path to the helper's control socket [default: /run/leshiy/helper.sock].
        #[arg(long)]
        socket: Option<String>,
        /// Carry IPv6 through the tunnel (dual-stack). Off by default: only enable when the
        /// server has working outbound IPv6, else v6-preferred traffic blackholes.
        #[arg(long)]
        ipv6: bool,
        /// Kill-switch policy: off, session (default), always-on, or strict.
        #[arg(long)]
        kill_switch: Option<CliKillSwitchMode>,
        /// IPv6 handling policy: auto, ipv4-only (default), dual-stack-vpn, or block-ipv6.
        #[arg(long)]
        ipv6_policy: Option<CliIpv6Policy>,
        /// Synthesize empty DNS NOERROR replies for AAAA queries while IPv4-only (AEGIS hardening).
        #[arg(long)]
        suppress_aaaa: bool,
        /// Additional backup `leshiy://` server URI for automatic failover (repeatable).
        #[arg(long = "failover-uri", value_name = "URI")]
        failover_uris: Vec<String>,
        /// Endpoint failover selector mode: auto, manual, or disabled.
        #[arg(long)]
        selector_mode: Option<CliSelectorMode>,
        /// Traffic optimization usage profile: auto, gaming, video, work, or battery-saver.
        #[arg(long)]
        usage_profile: Option<CliUsageProfile>,
        /// Ask for whatever was not passed as a flag.
        #[arg(short = 'i', long)]
        interactive: bool,
    },
    /// Interactive (`-i`) or flag-driven single-server setup: probe dest, init, print
    /// URI + QR.
    Quickstart {
        /// Public host:port clients dial.
        #[arg(long)]
        host: Option<String>,
        /// Borrowed TLS site to camouflage as, host:port.
        #[arg(long)]
        dest: Option<String>,
        /// Ask for whatever was not passed as a flag, detecting this host's public address
        /// and probing the camouflage site.
        #[arg(short = 'i', long, conflicts_with = "summary_json")]
        interactive: bool,
        /// Output config path [default: leshiy-server.toml].
        #[arg(long)]
        out: Option<String>,
        /// Bind address (default 0.0.0.0:<host port>).
        #[arg(long)]
        listen: Option<String>,
        /// Enable QUIC by listening on this addr (e.g. 0.0.0.0:443).
        #[arg(long)]
        quic_listen: Option<String>,
        /// SNI advertised on the QUIC endpoint (qsni= in the URI + the self-signed cert
        /// domain). Defaults to the --dest hostname when unset.
        #[arg(long)]
        quic_sni: Option<String>,
        /// Skip the live TLS1.3 dest probe (for tests / offline).
        #[arg(long)]
        no_probe: bool,
        /// Emit one machine-readable JSON summary line on stdout (for install.sh).
        #[arg(long)]
        summary_json: bool,
        /// Connector role: single (default), entry (auto strict-entry), exit, or standby.
        #[arg(long)]
        role: Option<Role>,
        /// Exit node's `leshiy://` URI (the connector credential) — required for --role entry.
        #[arg(long)]
        exit_uri: Option<String>,
        /// Also serve Telegram on the same port: prints a `tg://proxy` link for the Telegram
        /// app (MTProxy, fake-TLS). Off by default — see `leshiy mtproxy --help` for the risk.
        #[arg(long)]
        mtproxy: bool,
        /// VPS resource sizing profile: small (default, 2 GB VPS safe), standard, or performance.
        #[arg(long)]
        resource_profile: Option<CliResourceProfile>,
    },
    /// Show service + config status for an installed server.
    Status {
        #[arg(long, default_value = "leshiy-server.toml")]
        config: String,
    },
    /// Stop and remove the installed server (keeps config unless --purge).
    Uninstall {
        #[arg(long, default_value = "leshiy-server.toml")]
        config: String,
        /// Also delete the config directory (identity, user DB). Irreversible.
        #[arg(long)]
        purge: bool,
    },
    /// Manage users on a running leshiy server via its control socket.
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Download + verify the latest (or --version) release binary and restart the service.
    ///
    /// This is the *server* path: it replaces /usr/local/bin/leshiy and restarts the
    /// `leshiy` systemd unit. To update the client you are running, use `leshiy update`.
    Upgrade {
        /// GitHub repo to pull from.
        #[arg(long, default_value = crate::lifecycle::DEFAULT_REPO)]
        repo: String,
        /// Explicitly pull from upstream `bigunmd/leshiy` for compatibility testing only.
        #[arg(long, conflicts_with = "repo")]
        upstream_leshiy: bool,
        /// Release tag to install (e.g. v0.2.0). Defaults to the latest release.
        #[arg(long)]
        version: Option<String>,
        /// Allow installing an unsigned prerelease (tag containing '-') when
        /// AEGIS_MINISIGN_PUBKEY is not configured. Always refused for stable tags.
        #[arg(long)]
        allow_unsigned_prerelease: bool,
    },
    /// Update this client: verify the release signature and replace the running binary.
    ///
    /// Works for a user-local install (`~/.local/bin/leshiy`) without root. The swap is an
    /// atomic rename, so the running process keeps the old build until it is restarted.
    /// Requires `minisign` on PATH, the same as the client installer.
    Update {
        /// GitHub repo to pull from.
        #[arg(long, default_value = crate::lifecycle::DEFAULT_REPO)]
        repo: String,
        /// Explicitly pull from upstream `bigunmd/leshiy` for compatibility testing only.
        #[arg(long, conflicts_with = "repo")]
        upstream_leshiy: bool,
        /// Release tag to install (e.g. v1.11.3). Defaults to the latest release.
        #[arg(long)]
        version: Option<String>,
        /// Install an older release than the one running. Refused by default: a valid
        /// signature cannot distinguish a legitimate rollback from a forced downgrade.
        #[arg(long)]
        force: bool,
        /// Allow installing an unsigned prerelease (tag containing '-') when
        /// AEGIS_MINISIGN_PUBKEY is not configured. Always refused for stable tags.
        #[arg(long)]
        allow_unsigned_prerelease: bool,
    },
    /// Provision and manage remote leshiy servers.
    Remote {
        #[command(subcommand)]
        cmd: RemoteCmd,
        /// Fill in whatever was not passed as a flag by asking for it, and pick saved
        /// servers from a list instead of typing their id.
        ///
        /// Flags always win: `remote provision -i --dest www.apple.com:443` asks for
        /// everything except the dest. Needs a terminal — in a script, pass flags.
        #[arg(short = 'i', long, global = true)]
        interactive: bool,
    },
    /// Run the client in the background as a systemd service that survives logout.
    Service {
        #[command(subcommand)]
        cmd: ServiceCmd,
        /// Ask for whatever was not passed as a flag, including which saved server to use.
        #[arg(short = 'i', long, global = true)]
        interactive: bool,
    },
    /// Container entrypoint: build config from LESHIY_* env vars on first boot, then run.
    Boot,
    /// Print this server's Telegram proxy (MTProxy) link, enabling it with `--enable`.
    ///
    /// Telegram clients using the link are served on the REALITY port; everyone else still sees
    /// the borrowed site. Telegram's own fake-TLS handshake is fingerprinted by some DPI, so a
    /// censor that flags it may block this server's IP — and leshiy with it.
    Mtproxy {
        #[arg(long, default_value = "leshiy-server.toml")]
        config: String,
        /// Generate a secret if the config has none. Restart the server to apply.
        #[arg(long)]
        enable: bool,
    },
    /// Run AEGIS diagnostics (build identity, URI validation, DNS, reachability, routes, helper).
    Doctor {
        /// Diagnostic scope: all (default), network, dns, routes, server, performance, or report.
        #[arg(value_enum)]
        scope: Option<DoctorScope>,
        /// Optional `leshiy://` URI to validate and probe (secrets are always redacted in output).
        #[arg(long, conflicts_with = "uri_file")]
        uri: Option<String>,
        /// Read the `leshiy://` URI from a 0600 file instead of argv.
        #[arg(long, conflicts_with = "uri")]
        uri_file: Option<String>,
        /// Optional path to a server config file (for `server` / `report` checks).
        #[arg(long)]
        config: Option<String>,
        /// Path to the helper control socket [default: /run/leshiy/helper.sock].
        #[arg(long)]
        socket: Option<String>,
        /// Emit machine-readable JSON diagnostic report (all secrets redacted).
        #[arg(long)]
        json: bool,
    },
    /// Benchmark tunnel handshake latency, RTT/jitter, upload/download goodput, and overhead.
    Speedtest {
        /// The `leshiy://` server URI to benchmark.
        #[arg(long, conflicts_with = "uri_file")]
        uri: Option<String>,
        /// Read the `leshiy://` URI from a 0600 file instead of argv.
        #[arg(long, conflicts_with = "uri")]
        uri_file: Option<String>,
        /// Payload size in bytes per direction (upload and download) [default: 1048576].
        #[arg(long, default_value_t = 1_048_576)]
        bytes: usize,
        /// Transport to benchmark: auto, quic, tcp, or micropool [default: auto].
        #[arg(long, default_value = "auto")]
        transport: SpeedtestTransport,
        /// Optional TCP echo/sink target `host:port` reachable through the server egress.
        #[arg(long)]
        target: Option<String>,
        /// Number of RTT probe rounds [default: 5].
        #[arg(long, default_value_t = 5)]
        rtt_probes: usize,
        /// Emit structured JSON benchmark results.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `leshiy vpn`.
#[derive(Subcommand)]
pub enum VpnCmd {
    /// Query and display the running `leshiy-helper` VPN status & telemetry.
    Status {
        /// Path to the helper's control socket [default: /run/leshiy/helper.sock].
        #[arg(long)]
        socket: Option<String>,
        /// Emit the raw status snapshot as pretty-printed JSON.
        #[arg(long)]
        json: bool,
    },
    /// Ask the running `leshiy-helper` daemon to stop the active VPN session.
    Stop {
        /// Path to the helper's control socket [default: /run/leshiy/helper.sock].
        #[arg(long)]
        socket: Option<String>,
    },
    /// Emergency recovery: clear stale OS kill-switch firewall rules and policy routing.
    ///
    /// Tries `leshiy-helper` first, then falls back to direct local OS cleanup if the helper
    /// is stopped or unreachable.
    RestoreNetwork {
        /// Path to the helper's control socket [default: /run/leshiy/helper.sock].
        #[arg(long)]
        socket: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum ServiceCmd {
    /// Connect, verify the tunnel actually works, then hand it to systemd and report how
    /// to check or stop it. Proxy mode installs a user unit (no root); `--tun` installs a
    /// system unit, since a full tunnel must change routes and DNS.
    #[command(after_help = WSL_SERVICE_HELP)]
    Start {
        /// The leshiy:// server URI.
        #[arg(long, conflicts_with = "uri_file")]
        uri: Option<String>,
        /// Read the URI from a 0600 file instead.
        #[arg(long)]
        uri_file: Option<String>,
        /// Transport. Defaults to `auto` for proxy mode and `tcp` for `--tun`, because a
        /// full tunnel needs UDP and ICMP, which only REALITY/TCP carries today.
        #[arg(long)]
        transport: Option<Transport>,
        /// Local SOCKS5 listen address, added alongside the tunnel with --tun
        /// [default: 127.0.0.1:1080].
        #[arg(long)]
        socks: Option<String>,
        /// Run a full-device tunnel instead of only a local proxy. Needs root.
        #[arg(long)]
        tun: bool,
        /// TUN interface name (--tun only) [default: leshiy0].
        #[arg(long)]
        tun_name: Option<String>,
        /// DNS resolver forced through the tunnel (--tun only) [default: 1.1.1.1].
        #[arg(long)]
        dns: Option<String>,
        /// TUN MTU (--tun only) [default: 1340].
        #[arg(long)]
        mtu: Option<u16>,
        /// Carry IPv6 through the tunnel (--tun only).
        #[arg(long)]
        ipv6: bool,
        /// Synthesize empty DNS NOERROR replies for AAAA queries while IPv4-only (--tun only).
        #[arg(long)]
        suppress_aaaa: bool,
        /// Do not expose a SOCKS5 proxy at all (--tun only): tunnel everything, listen
        /// nowhere.
        #[arg(long, conflicts_with = "socks")]
        no_socks: bool,
    },
    /// Stop the service and disable it at boot.
    Stop,
    /// Show whether the tunnel is running.
    Status,
    /// Show the service's log.
    Logs {
        /// Follow the log instead of printing the last lines.
        #[arg(short, long)]
        follow: bool,
    },
}

/// CLI selector for VPS resource sizing profile (Stage 4.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum CliResourceProfile {
    /// Conservative profile for 1-2 GB RAM VPS (default: 128 sessions, 128 MiB buffer cap).
    #[default]
    Small,
    /// Balanced profile for 4-8 GB RAM VPS (512 sessions, 512 MiB buffer cap).
    Standard,
    /// High-capacity profile for 8+ GB RAM servers (1024 sessions, 1 GiB buffer cap).
    Performance,
}

impl CliResourceProfile {
    pub const fn to_core(self) -> leshiy_core::ResourceProfile {
        match self {
            Self::Small => leshiy_core::ResourceProfile::SmallVps,
            Self::Standard => leshiy_core::ResourceProfile::StandardVps,
            Self::Performance => leshiy_core::ResourceProfile::PerformanceVps,
        }
    }
}

/// CLI selector for TUN/helper kill-switch policy (Stage 6.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum CliKillSwitchMode {
    /// Disable kill-switch enforcement beyond standard tunnel routing.
    Off,
    /// Fail-closed while the VPN session is active (default).
    #[default]
    Session,
    /// Force full-tunnel routing and block non-tunnel traffic except server/LAN bypasses.
    #[value(name = "always-on")]
    AlwaysOn,
    /// Force full-tunnel routing and block ALL non-tunnel traffic except the VPN server.
    Strict,
}

impl CliKillSwitchMode {
    pub const fn to_tun(self) -> leshiy_tun::KillSwitchMode {
        match self {
            Self::Off => leshiy_tun::KillSwitchMode::Off,
            Self::Session => leshiy_tun::KillSwitchMode::Session,
            Self::AlwaysOn => leshiy_tun::KillSwitchMode::AlwaysOn,
            Self::Strict => leshiy_tun::KillSwitchMode::Strict,
        }
    }
}

/// CLI selector for TUN/helper IPv6 handling policy (Stage 6.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum CliIpv6Policy {
    /// Automatically carry IPv6 if a host IPv6 gateway is present, else fail-close IPv6.
    Auto,
    /// IPv4-only tunnel with fail-closed IPv6 blackhole (default).
    #[default]
    #[value(name = "ipv4-only")]
    Ipv4Only,
    /// Dual-stack VPN carrying IPv6 through the tunnel.
    #[value(name = "dual-stack-vpn")]
    DualStackVpn,
    /// Explicitly block all IPv6 traffic via blackhole routes.
    #[value(name = "block-ipv6")]
    BlockIpv6,
}

impl CliIpv6Policy {
    pub const fn to_tun(self) -> leshiy_tun::Ipv6Policy {
        match self {
            Self::Auto => leshiy_tun::Ipv6Policy::Auto,
            Self::Ipv4Only => leshiy_tun::Ipv6Policy::Ipv4Only,
            Self::DualStackVpn => leshiy_tun::Ipv6Policy::DualStackVpn,
            Self::BlockIpv6 => leshiy_tun::Ipv6Policy::BlockIpv6,
        }
    }
}

/// CLI selector for endpoint failover mode (`--selector-mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliSelectorMode {
    /// Automatically score and fail over across configured server URIs.
    Auto,
    /// Pin to the primary server unless switched manually.
    Manual,
    /// Disable automatic endpoint selection/failover.
    Disabled,
}

impl CliSelectorMode {
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
            Self::Disabled => "disabled",
        }
    }
}

/// CLI selector for VPN traffic optimization profile (`--usage-profile`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliUsageProfile {
    /// Balanced automatic selection (default).
    Auto,
    /// Prefer lowest RTT and jitter.
    Gaming,
    /// Prefer sustained download throughput.
    Video,
    /// Prefer stability and low packet loss.
    Work,
    /// Minimize probing overhead and background wakeups.
    #[value(name = "battery-saver")]
    BatterySaver,
}

impl CliUsageProfile {
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Gaming => "gaming",
            Self::Video => "video",
            Self::Work => "work",
            Self::BatterySaver => "battery-saver",
        }
    }
}

/// Diagnostic scope for `leshiy doctor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DoctorScope {
    #[default]
    All,
    Network,
    Dns,
    Routes,
    Server,
    Performance,
    Report,
}

/// Transport selection for `leshiy speedtest`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpeedtestTransport {
    #[default]
    Auto,
    Quic,
    Tcp,
    #[value(name = "micropool", alias = "micro-pool")]
    MicroPool,
}

impl SpeedtestTransport {
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Quic => "quic",
            Self::Tcp => "tcp",
            Self::MicroPool => "micropool",
        }
    }

    pub const fn to_pref(self) -> leshiy_client::settings::TransportPref {
        use leshiy_client::settings::TransportPref;
        match self {
            Self::Auto => TransportPref::Auto,
            Self::Quic => TransportPref::Quic,
            Self::Tcp => TransportPref::Tcp,
            Self::MicroPool => TransportPref::MicroPool,
        }
    }
}

/// Transport selection for the client subcommand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Transport {
    /// Adaptive 4-tier AEGIS ladder: QUICv2 -> REALITY -> MicroPool -> DNS.
    Auto,
    /// Use QUIC/H3 transport (requires `quic=` in the URI).
    Quic,
    /// Use REALITY (TCP) transport.
    Tcp,
    /// Use REALITY <14 KiB Micro-Session Pool (Tier 3, evades TSPU 16 KiB cutoff).
    #[value(name = "micropool", alias = "micro-pool")]
    MicroPool,
    /// Use emergency Multipath DNS / TCP-53 transport (Tier 4, requires `dns=` & `dnsk=` in URI).
    Dns,
}

impl Transport {
    pub fn as_flag(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Quic => "quic",
            Self::Tcp => "tcp",
            Self::MicroPool => "micropool",
            Self::Dns => "dns",
        }
    }

    pub fn to_pref(self) -> leshiy_client::settings::TransportPref {
        use leshiy_client::settings::TransportPref;
        match self {
            Self::Auto => TransportPref::Auto,
            Self::Quic => TransportPref::Quic,
            Self::Tcp => TransportPref::Tcp,
            Self::MicroPool => TransportPref::MicroPool,
            Self::Dns => TransportPref::Dns,
        }
    }

    /// Pick the transport a generated unit should run with.
    ///
    /// A full tunnel carries DNS (UDP) and ping (ICMP), and only REALITY/TCP carries both
    /// today — `QuicTunnel` doesn't implement `open_icmp` at all. So `auto` picking QUIC
    /// leaves TCP streams working while DNS and ping die inside the tunnel, which presents
    /// as a totally dead network on a service that reports itself healthy. `leshiy tun`
    /// already defaults to tcp for this reason; the unit must not silently differ.
    pub fn for_service(explicit: Option<Self>, tun: bool) -> Self {
        match (explicit, tun) {
            (Some(t), _) => t,
            (None, true) => Self::Tcp,
            (None, false) => Self::Auto,
        }
    }
}

/// Default server config path (same default as `server --config`).
pub const DEFAULT_CONFIG: &str = "leshiy-server.toml";

/// Defaults for `remote provision`. These live here rather than in `default_value`
/// attributes because the fields are `Option`: `-i` has to distinguish "the operator
/// chose 443" from "nobody has said anything about the port yet", and a clap default
/// makes those two cases indistinguishable.
pub const DEFAULT_LISTEN_PORT: u16 = 443;
pub const DEFAULT_USER_LABEL: &str = "self";
pub const DEFAULT_CLIENT_LABEL: &str = "client";
pub const DEFAULT_ROLE: &str = "single";
pub const DEFAULT_IMAGE: &str =
    concat!("ghcr.io/nize-666/leshiy-aegis:v", env!("CARGO_PKG_VERSION"));
/// Explicit upstream compatibility image, used ONLY when `--upstream-leshiy` is passed.
pub const UPSTREAM_COMPAT_IMAGE: &str =
    concat!("ghcr.io/bigunmd/leshiy:v", env!("CARGO_PKG_VERSION"));

/// Client-side defaults, `Option` for the same reason as the provisioning ones above.
pub const DEFAULT_SOCKS: &str = "127.0.0.1:1080";
pub const DEFAULT_MTU: u16 = leshiy_tun::AEGIS_SAFE_MTU;
pub const DEFAULT_TUN_NAME: &str = "leshiy0";
pub const DEFAULT_DNS: &str = "1.1.1.1";
/// Must match `leshiy_helper::default_socket_path()`.
#[cfg(target_os = "macos")]
pub const DEFAULT_HELPER_SOCKET: &str = "/var/run/leshiy/helper.sock";
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_HELPER_SOCKET: &str = "/run/leshiy/helper.sock";

#[derive(Subcommand)]
pub enum UserCmd {
    /// Add a new user and print their leshiy:// URI.
    Add {
        /// SNI (server name) to embed in the URI.
        #[arg(long)]
        sni: Option<String>,
        /// Data cap, e.g. 10GB / 512MB / 1000000 (1000-based; bare = bytes).
        #[arg(long)]
        data_cap: Option<String>,
        /// Upload rate limit, e.g. 5Mbps / 500Kbps / 1MBps / 600KBps / bare bytes/s.
        #[arg(long)]
        rate_up: Option<String>,
        /// Download rate limit (same format as --rate-up).
        #[arg(long)]
        rate_down: Option<String>,
        /// Expiry: +30d / +12h / +45m relative to now, or a raw unix timestamp.
        #[arg(long)]
        expires: Option<String>,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
        /// Also render the URI as a scannable QR code.
        #[arg(long)]
        qr: bool,
    },
    /// List all users.
    List {
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
        /// Emit the raw users array as JSON (machine-readable) instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Show details for a single user.
    Show {
        /// User short_id (16 hex chars).
        short_id: String,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
    },
    /// Update limits for an existing user (replaces all limit fields).
    Update {
        /// User short_id (16 hex chars).
        short_id: String,
        /// New data cap (same format as `add --data-cap`).
        #[arg(long)]
        data_cap: Option<String>,
        /// New upload rate limit.
        #[arg(long)]
        rate_up: Option<String>,
        /// New download rate limit.
        #[arg(long)]
        rate_down: Option<String>,
        /// New expiry (same format as `add --expires`).
        #[arg(long)]
        expires: Option<String>,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
    },
    /// Disable a user (blocks new and mid-session connections).
    Disable {
        /// User short_id (16 hex chars).
        short_id: String,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
    },
    /// Re-enable a previously disabled user.
    Enable {
        /// User short_id (16 hex chars).
        short_id: String,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
    },
    /// Reset usage counters to zero for a user.
    ResetUsage {
        /// User short_id (16 hex chars).
        short_id: String,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
    },
    /// Remove a user permanently.
    Rm {
        /// User short_id (16 hex chars).
        short_id: String,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
    },
    /// Print the leshiy:// URI for an existing user.
    Uri {
        /// User short_id (16 hex chars).
        short_id: String,
        /// SNI override for the URI.
        #[arg(long)]
        sni: Option<String>,
        /// Server config file — used to locate the control socket when --socket is not given.
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        /// Explicit path to the control socket (overrides --config-derived path).
        #[arg(long)]
        socket: Option<String>,
        /// Also render the URI as a scannable QR code.
        #[arg(long)]
        qr: bool,
    },
}

#[derive(clap::Subcommand)]
pub enum RemoteCmd {
    /// Provision a fresh VPS into a leshiy server over SSH.
    ///
    /// Required without `-i`: --host and --dest. With `-i`, anything omitted is asked for.
    Provision {
        /// SSH target as user@host[:port].
        #[arg(long)]
        host: Option<String>,
        /// Path to a private key file (PEM). If omitted, you'll be prompted for a password.
        #[arg(long)]
        key: Option<String>,
        /// Read the SSH password from stdin (first line).
        #[arg(long, conflicts_with = "interactive")]
        password_stdin: bool,
        /// Read the private key's passphrase from stdin instead of prompting. Only
        /// meaningful with --key; ignored for an unencrypted key.
        #[arg(long, conflicts_with_all = ["password_stdin", "sudo_password_stdin", "interactive"])]
        key_passphrase_stdin: bool,
        /// Connect as a non-root user and run privileged commands via sudo.
        /// Prompts for the sudo password unless --sudo-password-stdin is set.
        #[arg(long)]
        sudo: bool,
        /// Read the sudo password from stdin instead of prompting (implies --sudo).
        /// Cannot be combined with --password-stdin.
        #[arg(long, conflicts_with_all = ["password_stdin", "interactive"])]
        sudo_password_stdin: bool,
        /// Borrowed TLS site for REALITY, host:port.
        #[arg(long)]
        dest: Option<String>,
        /// Override the container's DNS resolver (a bare IPv4/IPv6 literal). By
        /// default the host's IPv4 upstream is detected and a public IPv4 fallback
        /// is added; set this only for split-horizon/private-resolver hosts.
        #[arg(long)]
        dns: Option<String>,
        /// REALITY/TCP external listen port [default: 443].
        #[arg(long)]
        port: Option<u16>,
        /// Enable QUIC on this UDP port.
        #[arg(long)]
        quic: Option<u16>,
        /// Container image reference. Defaults to the release matching this CLI
        /// (`ghcr.io/nize-666/leshiy-aegis:v<CLI version>`), the tag CI publishes.
        #[arg(long)]
        image: Option<String>,
        /// Explicitly pull upstream `ghcr.io/bigunmd/leshiy` image for compatibility testing only.
        #[arg(long, conflicts_with = "image")]
        upstream_leshiy: bool,
        /// Friendly server label.
        #[arg(long)]
        label: Option<String>,
        /// Label for the first (self) client config [default: self].
        #[arg(long)]
        user_label: Option<String>,
        /// Connector role: single (default), exit, middle, or entry.
        #[arg(long)]
        role: Option<String>,
        /// For entry/middle: the saved downstream server (id or label) to forward to.
        #[arg(long)]
        downstream: Option<String>,
        /// Also serve Telegram on the same port and print its `tg://proxy` link (MTProxy,
        /// fake-TLS). Off by default — see `leshiy remote mtproxy --help` for the risk.
        #[arg(long)]
        mtproxy: bool,
    },
    /// Replace saved SSH credentials locally; does not connect to or modify the server.
    Credentials {
        /// Saved server ID or label (pick interactively with -i).
        server: Option<String>,
        /// Private key file; prompts for its passphrase if encrypted. Without this,
        /// prompts for a password (or selects the authentication method with -i).
        #[arg(long)]
        key: Option<String>,
    },
    /// List saved servers.
    Ls,
    /// Manage users on a saved server.
    User {
        #[command(subcommand)]
        cmd: RemoteUserCmd,
    },
    /// Show whether a saved server is running.
    Status { server: Option<String> },
    /// Print a saved server's Telegram proxy (MTProxy) link, enabling it with `--enable`.
    ///
    /// Telegram clients using the link are served on the REALITY port; everyone else still sees
    /// the borrowed site. Telegram's own fake-TLS handshake is fingerprinted by some DPI, so a
    /// censor that flags it may block this server's IP — and leshiy with it.
    Mtproxy {
        server: Option<String>,
        /// Enable it if the server has none (restarts the server container).
        #[arg(long)]
        enable: bool,
    },
    /// Upgrade a saved server: pull a new image and recreate its container.
    ///
    /// Re-running `provision` does NOT do this — it reuses an already-running container by
    /// design, so it silently changes nothing. Users, keys and client URIs survive (they live on
    /// the data volume); only `teardown --purge` removes those.
    Upgrade {
        server: Option<String>,
        /// Image reference to upgrade to. Defaults to the release matching this CLI
        /// (`ghcr.io/nize-666/leshiy-aegis:v<CLI version>`), the tag CI publishes.
        #[arg(long)]
        image: Option<String>,
        /// Explicitly pull upstream `ghcr.io/bigunmd/leshiy` image for compatibility testing only.
        #[arg(long, conflicts_with = "image")]
        upstream_leshiy: bool,
        /// Resolve the newest published release instead of the tag matching this CLI.
        /// Conflicts with an explicit --image.
        #[arg(long, conflicts_with = "image")]
        latest: bool,
    },
    /// Export an encrypted backup of a saved server.
    Backup {
        server: Option<String>,
        #[arg(long)]
        connection_only: bool,
        /// Destination path for the encrypted blob.
        #[arg(long)]
        out: Option<String>,
    },
    /// Import a server backup blob into the vault.
    Restore { file: Option<String> },
    /// Remove the server container; optionally purge its config.
    Teardown {
        server: Option<String>,
        #[arg(long)]
        purge: bool,
    },
}

#[derive(clap::Subcommand)]
pub enum RemoteUserCmd {
    /// Add a client and print its config (URI to stdout, QR to stderr).
    Add {
        server: Option<String>,
        /// Friendly name for the issued client [default: client].
        #[arg(long)]
        label: Option<String>,
    },
    /// List the users currently on the server (live).
    Ls { server: Option<String> },
    /// Delete a user on the server by short_id.
    Rm {
        server: Option<String>,
        short_id: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    /// The generated unit used to hardcode `auto`, which picks QUIC whenever the URI carries
    /// a `quic=` endpoint. QUIC declines `open_icmp` and did not carry DNS either, so the
    /// tunnel came up, reported healthy, served TCP over SOCKS -- and dropped every ping and
    /// DNS query inside the tunnel. Indistinguishable from a blackholed network.
    #[test]
    fn a_full_tunnel_defaults_to_tcp_because_only_reality_carries_udp_and_icmp() {
        use super::Transport;
        assert_eq!(Transport::for_service(None, true), Transport::Tcp);
        assert_eq!(Transport::for_service(None, false), Transport::Auto);
        // An explicit choice is still honored in both modes, warning or not.
        assert_eq!(
            Transport::for_service(Some(Transport::Quic), true),
            Transport::Quic
        );
        assert_eq!(
            Transport::for_service(Some(Transport::Tcp), false),
            Transport::Tcp
        );
    }

    use super::*;
    use clap::Parser;

    #[test]
    fn tun_parses_uri_and_leaves_omitted_options_unset() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "tun",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000",
        ])
        .expect("tun should parse");
        match cli.cmd {
            Cmd::Tun {
                uri,
                transport,
                mtu,
                tun_name,
                dns,
                ipv6,
                ..
            } => {
                assert_eq!(
                    uri.as_deref(),
                    Some("leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000")
                );
                // The values these carried as clap defaults now live in DEFAULT_* and are
                // applied by `client_wizard::plan_from_flags`, so `-i` can tell an omitted
                // option from a deliberate one. Unset must stay unset here.
                assert_eq!(transport, None);
                assert_eq!(mtu, None);
                assert_eq!(tun_name, None);
                assert_eq!(dns, None);
                // Dual-stack is opt-in: absent `--ipv6` means IPv4-only.
                assert!(!ipv6);
            }
            _ => panic!("expected Tun"),
        }
    }

    /// The defaults themselves did not change when they moved out of clap.
    #[test]
    fn the_documented_defaults_kept_their_values() {
        assert_eq!(DEFAULT_SOCKS, "127.0.0.1:1080");
        assert_eq!(DEFAULT_MTU, leshiy_tun::AEGIS_SAFE_MTU);
        assert_eq!(DEFAULT_MTU, 1340);
        assert_eq!(DEFAULT_TUN_NAME, "leshiy0");
        assert_eq!(DEFAULT_DNS, "1.1.1.1");
        assert_eq!(
            std::path::Path::new(DEFAULT_HELPER_SOCKET),
            leshiy_helper::default_socket_path()
        );
        assert_eq!(DEFAULT_LISTEN_PORT, 443);
        assert_eq!(DEFAULT_USER_LABEL, "self");
        assert_eq!(DEFAULT_CLIENT_LABEL, "client");
        assert_eq!(DEFAULT_ROLE, "single");
        assert_eq!(
            DEFAULT_IMAGE,
            concat!("ghcr.io/nize-666/leshiy-aegis:v", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn tun_ipv6_flag_opts_into_dual_stack() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "tun",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000",
            "--ipv6",
        ])
        .expect("tun --ipv6 should parse");
        match cli.cmd {
            Cmd::Tun { ipv6, .. } => assert!(ipv6),
            _ => panic!("expected Tun"),
        }
    }

    #[test]
    fn vpn_parses_uri_and_leaves_omitted_options_unset() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "vpn",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000",
        ])
        .expect("vpn should parse");
        match cli.cmd {
            Cmd::Vpn {
                uri,
                transport,
                mtu,
                tun_name,
                socket,
                ..
            } => {
                assert_eq!(
                    uri.as_deref(),
                    Some("leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000")
                );
                assert_eq!(transport, None);
                assert_eq!(mtu, None);
                assert_eq!(tun_name, None);
                assert_eq!(socket, None);
            }
            _ => panic!("expected Vpn"),
        }
    }

    /// `-i` is per-command on the client side rather than global, so each entry point has
    /// to actually carry it.
    #[test]
    fn every_client_subcommand_accepts_the_interactive_flag() {
        for argv in [
            vec!["leshiy", "connect", "-i"],
            vec!["leshiy", "client", "-i"],
            vec!["leshiy", "tun", "-i"],
            vec!["leshiy", "vpn", "-i"],
            vec!["leshiy", "service", "-i", "start"],
            vec!["leshiy", "service", "start", "-i"],
            vec!["leshiy", "service", "logs", "-i"],
        ] {
            Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("{argv:?} must parse with -i, got: {e}"));
        }
    }

    /// `connect`'s URI is positional and was required; `-i` can supply it instead, but the
    /// positional form must keep working untouched.
    #[test]
    fn connect_takes_an_optional_positional_uri() {
        let cli = Cli::try_parse_from(["leshiy", "connect"]).expect("connect -i form");
        let Cmd::Connect { uri, .. } = cli.cmd else {
            panic!("expected Connect")
        };
        assert_eq!(uri, None);
    }

    /// `ensure_root` appends `--already-elevated` to whatever argv it re-runs, so every
    /// subcommand that can elevate must accept it. Shipping it on `tun` alone made
    /// `service start --tun` die on "unexpected argument" the moment it re-execed.
    #[test]
    fn every_elevating_subcommand_accepts_the_guard_flag() {
        let uri = "leshiy://abc@1.2.3.4:443?sni=x&sid=00";
        for argv in [
            vec!["leshiy", "tun", "--uri", uri, "--already-elevated"],
            vec![
                "leshiy",
                "service",
                "start",
                "--tun",
                "--uri",
                uri,
                "--already-elevated",
            ],
        ] {
            let cli = Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("{argv:?} must parse, got: {e}"));
            assert!(cli.already_elevated, "{argv:?} lost the guard flag");
        }
    }

    /// The flag is global, so it must also parse before the subcommand.
    #[test]
    fn guard_flag_is_accepted_ahead_of_the_subcommand() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "--already-elevated",
            "tun",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
        ])
        .expect("global flag should parse before the subcommand");
        assert!(cli.already_elevated);
    }

    fn remote_interactive(argv: &[&str]) -> bool {
        match Cli::try_parse_from(argv)
            .unwrap_or_else(|e| panic!("{argv:?} must parse, got: {e}"))
            .cmd
        {
            Cmd::Remote { interactive, .. } => interactive,
            _ => panic!("expected Remote for {argv:?}"),
        }
    }

    /// `-i` is global on `remote`, so it must be accepted wherever a user naturally types
    /// it — before the subcommand, after it, and alongside the flags it complements.
    #[test]
    fn remote_accepts_the_interactive_flag_on_either_side_of_the_subcommand() {
        assert!(remote_interactive(&["leshiy", "remote", "-i", "provision"]));
        assert!(remote_interactive(&["leshiy", "remote", "provision", "-i"]));
        assert!(remote_interactive(&[
            "leshiy",
            "remote",
            "provision",
            "--interactive",
            "--host",
            "root@1.2.3.4"
        ]));
        assert!(remote_interactive(&[
            "leshiy", "remote", "-i", "user", "add"
        ]));
        assert!(remote_interactive(&["leshiy", "remote", "teardown", "-i"]));
        assert!(!remote_interactive(&["leshiy", "remote", "provision"]));
    }

    /// Each `--*-stdin` flag consumes the very stdin the wizard needs for its prompts, so
    /// the combination has to fail at parse time rather than deadlock on a read.
    #[test]
    fn interactive_conflicts_with_every_stdin_secret_flag() {
        for flag in [
            "--password-stdin",
            "--key-passphrase-stdin",
            "--sudo-password-stdin",
        ] {
            let argv = ["leshiy", "remote", "provision", "-i", flag];
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "{flag} must conflict with --interactive"
            );
            // Without -i the same flag is still perfectly valid.
            assert!(
                Cli::try_parse_from(["leshiy", "remote", "provision", flag]).is_ok(),
                "{flag} must still parse on its own"
            );
        }
    }

    /// `--host` / `--dest` moved from clap-required to code-required so `-i` can supply
    /// them. Parsing must therefore succeed while leaving them `None`.
    #[test]
    fn provision_leaves_omitted_options_unset_rather_than_defaulted() {
        let cli = Cli::try_parse_from(["leshiy", "remote", "provision", "-i"])
            .expect("provision -i should parse with no other flags");
        let Cmd::Remote {
            cmd:
                RemoteCmd::Provision {
                    host,
                    dest,
                    port,
                    image,
                    user_label,
                    role,
                    ..
                },
            ..
        } = cli.cmd
        else {
            panic!("expected Remote::Provision")
        };
        // All `None` — a clap `default_value` here would make "unset" indistinguishable
        // from an explicit choice, and the wizard would stop asking about them.
        assert_eq!(host, None);
        assert_eq!(dest, None);
        assert_eq!(port, None);
        assert_eq!(image, None);
        assert_eq!(user_label, None);
        assert_eq!(role, None);
    }

    #[test]
    fn provision_still_captures_every_option_when_passed_as_flags() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "remote",
            "provision",
            "--host",
            "deploy@1.2.3.4:2222",
            "--dest",
            "www.apple.com:443",
            "--port",
            "8443",
            "--quic",
            "8444",
            "--role",
            "entry",
            "--downstream",
            "exit-1",
            "--label",
            "paris",
            "--user-label",
            "phone",
            "--dns",
            "1.1.1.1",
            "--image",
            "ghcr.io/x/y:v9",
            "--key",
            "/k.pem",
            "--sudo",
        ])
        .expect("full flag form should parse");
        let Cmd::Remote {
            cmd:
                RemoteCmd::Provision {
                    host,
                    dest,
                    port,
                    quic,
                    role,
                    downstream,
                    label,
                    user_label,
                    dns,
                    image,
                    key,
                    sudo,
                    ..
                },
            ..
        } = cli.cmd
        else {
            panic!("expected Remote::Provision")
        };
        assert_eq!(host.as_deref(), Some("deploy@1.2.3.4:2222"));
        assert_eq!(dest.as_deref(), Some("www.apple.com:443"));
        assert_eq!(port, Some(8443));
        assert_eq!(quic, Some(8444));
        assert_eq!(role.as_deref(), Some("entry"));
        assert_eq!(downstream.as_deref(), Some("exit-1"));
        assert_eq!(label.as_deref(), Some("paris"));
        assert_eq!(user_label.as_deref(), Some("phone"));
        assert_eq!(dns.as_deref(), Some("1.1.1.1"));
        assert_eq!(image.as_deref(), Some("ghcr.io/x/y:v9"));
        assert_eq!(key.as_deref(), Some("/k.pem"));
        assert!(sudo);
    }

    /// Day-2 subcommands take their server positionally; `-i` picks it from the vault, so
    /// the positional had to become optional without becoming meaningless.
    #[test]
    fn day_two_subcommands_take_an_optional_server_positional() {
        for argv in [
            vec!["leshiy", "remote", "status"],
            vec!["leshiy", "remote", "upgrade"],
            vec!["leshiy", "remote", "teardown"],
            vec!["leshiy", "remote", "backup"],
            vec!["leshiy", "remote", "restore"],
            vec!["leshiy", "remote", "user", "ls"],
            vec!["leshiy", "remote", "user", "rm"],
        ] {
            Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("{argv:?} must parse without a server, got: {e}"));
        }
        // And the named form still works.
        let cli = Cli::try_parse_from(["leshiy", "remote", "status", "paris"]).unwrap();
        let Cmd::Remote {
            cmd: RemoteCmd::Status { server },
            ..
        } = cli.cmd
        else {
            panic!("expected Remote::Status")
        };
        assert_eq!(server.as_deref(), Some("paris"));
    }

    /// `--image` lost its `default_value`, which is what `--latest` was declared to
    /// conflict with; the conflict must survive that change.
    #[test]
    fn upgrade_latest_still_conflicts_with_an_explicit_image() {
        assert!(
            Cli::try_parse_from([
                "leshiy", "remote", "upgrade", "srv", "--latest", "--image", "x:1"
            ])
            .is_err(),
            "--latest and --image must conflict"
        );
        assert!(Cli::try_parse_from(["leshiy", "remote", "upgrade", "srv", "--latest"]).is_ok());
        assert!(
            Cli::try_parse_from(["leshiy", "remote", "upgrade", "srv", "--image", "x:1"]).is_ok()
        );
    }

    #[test]
    fn connect_takes_positional_uri_with_defaults() {
        let cli =
            Cli::try_parse_from(["leshiy", "connect", "leshiy://abc@1.2.3.4:443?sni=x&sid=00"])
                .expect("connect should parse");
        match cli.cmd {
            Cmd::Connect {
                uri,
                socks,
                socks_auth,
                socks_auth_random,
                transport,
                interactive,
            } => {
                assert_eq!(
                    uri.as_deref(),
                    Some("leshiy://abc@1.2.3.4:443?sni=x&sid=00")
                );
                assert_eq!(socks, None);
                assert_eq!(socks_auth, None);
                assert!(!socks_auth_random);
                assert_eq!(transport, None);
                assert!(!interactive);
            }
            _ => panic!("expected Connect"),
        }
    }

    #[test]
    fn transport_parses_micropool_and_dns_and_maps_to_transport_pref() {
        use leshiy_client::settings::TransportPref;

        let pairs = [
            ("auto", Transport::Auto, TransportPref::Auto),
            ("quic", Transport::Quic, TransportPref::Quic),
            ("tcp", Transport::Tcp, TransportPref::Tcp),
            ("micropool", Transport::MicroPool, TransportPref::MicroPool),
            ("dns", Transport::Dns, TransportPref::Dns),
        ];

        for (raw, expected, expected_pref) in pairs {
            let connect = Cli::try_parse_from([
                "leshiy",
                "connect",
                "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
                "--transport",
                raw,
            ])
            .unwrap_or_else(|e| panic!("connect --transport {raw} must parse: {e}"));
            let Cmd::Connect { transport, .. } = connect.cmd else {
                panic!("expected Connect");
            };
            assert_eq!(transport, Some(expected));
            assert_eq!(expected.as_flag(), raw);
            assert_eq!(expected.to_pref(), expected_pref);

            let tun = Cli::try_parse_from([
                "leshiy",
                "tun",
                "--uri",
                "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
                "--transport",
                raw,
            ])
            .unwrap_or_else(|e| panic!("tun --transport {raw} must parse: {e}"));
            let Cmd::Tun { transport, .. } = tun.cmd else {
                panic!("expected Tun");
            };
            assert_eq!(transport, Some(expected));

            let vpn = Cli::try_parse_from([
                "leshiy",
                "vpn",
                "--uri",
                "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
                "--transport",
                raw,
            ])
            .unwrap_or_else(|e| panic!("vpn --transport {raw} must parse: {e}"));
            let Cmd::Vpn { transport, .. } = vpn.cmd else {
                panic!("expected Vpn");
            };
            assert_eq!(transport, Some(expected));
        }
    }

    #[test]
    fn server_parses_strict_entry_and_tier4_dns_flags() {
        let psk = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let cli = Cli::try_parse_from([
            "leshiy",
            "server",
            "--config",
            "/etc/leshiy/entry.toml",
            "--role",
            "entry",
            "--strict-entry",
            "--resource-profile",
            "standard",
            "--dns-domain",
            "t.example.com",
            "--dns-listen-udp",
            "0.0.0.0:5353",
            "--dns-listen-tcp",
            "0.0.0.0:5354",
            "--dns-psk",
            psk,
            "--metrics-listen",
            "127.0.0.1:9100",
        ])
        .expect("server AEGIS flags should parse");
        match cli.cmd {
            Cmd::Server {
                config,
                role,
                strict_entry,
                resource_profile,
                dns_domain,
                dns_listen_udp,
                dns_listen_tcp,
                dns_psk,
                metrics_listen,
            } => {
                assert_eq!(config, "/etc/leshiy/entry.toml");
                assert_eq!(role, Some(ServerRole::Entry));
                assert!(strict_entry);
                assert_eq!(resource_profile, Some(CliResourceProfile::Standard));
                assert_eq!(dns_domain.as_deref(), Some("t.example.com"));
                assert_eq!(dns_listen_udp.as_deref(), Some("0.0.0.0:5353"));
                assert_eq!(dns_listen_tcp.as_deref(), Some("0.0.0.0:5354"));
                assert_eq!(dns_psk.as_deref(), Some(psk));
                assert_eq!(metrics_listen.as_deref(), Some("127.0.0.1:9100"));
            }
            _ => panic!("expected Server"),
        }

        // Defaults remain backward compatible when flags are omitted.
        let plain = Cli::try_parse_from(["leshiy", "server"]).expect("plain server must parse");
        match plain.cmd {
            Cmd::Server {
                config,
                role,
                strict_entry,
                resource_profile,
                dns_domain,
                dns_listen_udp,
                dns_listen_tcp,
                dns_psk,
                metrics_listen,
            } => {
                assert_eq!(config, "leshiy-server.toml");
                assert!(role.is_none());
                assert!(!strict_entry);
                assert!(resource_profile.is_none());
                assert!(dns_domain.is_none());
                assert!(dns_listen_udp.is_none());
                assert!(dns_listen_tcp.is_none());
                assert!(dns_psk.is_none());
                assert!(metrics_listen.is_none());
            }
            _ => panic!("expected Server"),
        }
    }

    #[test]
    fn connect_parses_socks_auth_and_rejects_conflict_with_random() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "connect",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
            "--socks-auth",
            "alice:s3cr3t",
        ])
        .expect("connect --socks-auth should parse");
        match cli.cmd {
            Cmd::Connect {
                socks_auth,
                socks_auth_random,
                ..
            } => {
                assert_eq!(socks_auth.as_deref(), Some("alice:s3cr3t"));
                assert!(!socks_auth_random);
            }
            _ => panic!("expected Connect"),
        }

        let rnd = Cli::try_parse_from([
            "leshiy",
            "connect",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
            "--socks-auth-random",
        ])
        .expect("connect --socks-auth-random should parse");
        match rnd.cmd {
            Cmd::Connect {
                socks_auth,
                socks_auth_random,
                ..
            } => {
                assert!(socks_auth.is_none());
                assert!(socks_auth_random);
            }
            _ => panic!("expected Connect"),
        }

        assert!(
            Cli::try_parse_from([
                "leshiy",
                "connect",
                "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
                "--socks-auth",
                "a:b",
                "--socks-auth-random",
            ])
            .is_err(),
            "--socks-auth and --socks-auth-random must conflict"
        );
    }

    #[test]
    fn tun_and_vpn_parse_suppress_aaaa_flag() {
        let tun = Cli::try_parse_from([
            "leshiy",
            "tun",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
            "--suppress-aaaa",
        ])
        .expect("tun --suppress-aaaa should parse");
        match tun.cmd {
            Cmd::Tun { suppress_aaaa, .. } => assert!(suppress_aaaa),
            _ => panic!("expected Tun"),
        }

        let vpn = Cli::try_parse_from([
            "leshiy",
            "vpn",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
            "--suppress-aaaa",
        ])
        .expect("vpn --suppress-aaaa should parse");
        match vpn.cmd {
            Cmd::Vpn { suppress_aaaa, .. } => assert!(suppress_aaaa),
            _ => panic!("expected Vpn"),
        }
    }

    #[test]
    fn upgrade_and_update_default_to_aegis_repo_and_support_upstream_opt_in() {
        let upg = Cli::try_parse_from(["leshiy", "upgrade"]).expect("upgrade default");
        match upg.cmd {
            Cmd::Upgrade {
                repo,
                upstream_leshiy,
                ..
            } => {
                assert_eq!(repo, "nIzE-666/leshiy-aegis");
                assert!(!upstream_leshiy);
            }
            _ => panic!("expected Upgrade"),
        }

        let upd = Cli::try_parse_from(["leshiy", "update"]).expect("update default");
        match upd.cmd {
            Cmd::Update {
                repo,
                upstream_leshiy,
                ..
            } => {
                assert_eq!(repo, "nIzE-666/leshiy-aegis");
                assert!(!upstream_leshiy);
            }
            _ => panic!("expected Update"),
        }

        let compat = Cli::try_parse_from(["leshiy", "update", "--upstream-leshiy"])
            .expect("update --upstream-leshiy");
        match compat.cmd {
            Cmd::Update {
                upstream_leshiy, ..
            } => assert!(upstream_leshiy),
            _ => panic!("expected Update"),
        }

        assert!(
            Cli::try_parse_from([
                "leshiy",
                "update",
                "--repo",
                "custom/fork",
                "--upstream-leshiy",
            ])
            .is_err(),
            "--repo and --upstream-leshiy must conflict"
        );

        assert_eq!(BUILD_SOURCE, "Leshiy-AEGIS (nIzE-666/leshiy-aegis)");
        assert!(VERSION_INFO.contains("Leshiy-AEGIS (nIzE-666/leshiy-aegis)"));
    }

    #[test]
    fn vpn_parses_kill_switch_ipv6_policy_and_status_subcommand() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "vpn",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
            "--kill-switch",
            "strict",
            "--ipv6-policy",
            "block-ipv6",
            "--suppress-aaaa",
        ])
        .expect("vpn policy flags");
        match cli.cmd {
            Cmd::Vpn {
                cmd,
                kill_switch,
                ipv6_policy,
                suppress_aaaa,
                ..
            } => {
                assert!(cmd.is_none());
                assert_eq!(kill_switch, Some(CliKillSwitchMode::Strict));
                assert_eq!(ipv6_policy, Some(CliIpv6Policy::BlockIpv6));
                assert!(suppress_aaaa);
            }
            _ => panic!("expected Vpn"),
        }

        let st = Cli::try_parse_from([
            "leshiy",
            "vpn",
            "status",
            "--socket",
            "/tmp/h.sock",
            "--json",
        ])
        .expect("vpn status subcommand");
        match st.cmd {
            Cmd::Vpn {
                cmd: Some(VpnCmd::Status { socket, json }),
                ..
            } => {
                assert_eq!(socket.as_deref(), Some("/tmp/h.sock"));
                assert!(json);
            }
            _ => panic!("expected Vpn::Status"),
        }
    }

    #[test]
    fn doctor_and_speedtest_and_standby_role_parse_cleanly() {
        let doc = Cli::try_parse_from([
            "leshiy",
            "doctor",
            "report",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
            "--json",
        ])
        .expect("doctor report");
        match doc.cmd {
            Cmd::Doctor {
                scope, uri, json, ..
            } => {
                assert_eq!(scope, Some(DoctorScope::Report));
                assert!(uri.is_some());
                assert!(json);
            }
            _ => panic!("expected Doctor"),
        }

        let sp = Cli::try_parse_from([
            "leshiy",
            "speedtest",
            "--uri",
            "leshiy://abc@1.2.3.4:443?sni=x&sid=00",
            "--bytes",
            "65536",
            "--transport",
            "micropool",
            "--json",
        ])
        .expect("speedtest");
        match sp.cmd {
            Cmd::Speedtest {
                bytes,
                transport,
                json,
                ..
            } => {
                assert_eq!(bytes, 65536);
                assert_eq!(transport, SpeedtestTransport::MicroPool);
                assert!(json);
            }
            _ => panic!("expected Speedtest"),
        }

        let standby = Cli::try_parse_from([
            "leshiy",
            "server-init",
            "--host",
            "1.2.3.4:443",
            "--dest",
            "www.microsoft.com:443",
            "--role",
            "standby",
            "--resource-profile",
            "performance",
        ])
        .expect("server-init standby");
        match standby.cmd {
            Cmd::ServerInit {
                role,
                resource_profile,
                ..
            } => {
                assert_eq!(role, Some(ServerRole::Standby));
                assert_eq!(resource_profile, Some(CliResourceProfile::Performance));
            }
            _ => panic!("expected ServerInit"),
        }
    }

    #[test]
    fn vpn_parses_failover_uris_selector_mode_usage_profile_and_restore_network() {
        let cli = Cli::try_parse_from([
            "leshiy",
            "vpn",
            "--uri",
            "leshiy://primary@1.2.3.4:443?sni=x&sid=0102030405060708#Primary",
            "--failover-uri",
            "leshiy://b1@5.6.7.8:443?sni=y&sid=0102030405060708#Frankfurt",
            "--failover-uri",
            "leshiy://b2@9.10.11.12:443?sni=z&sid=0102030405060708#Tokyo",
            "--selector-mode",
            "auto",
            "--usage-profile",
            "battery-saver",
        ])
        .expect("vpn failover flags should parse");
        match cli.cmd {
            Cmd::Vpn {
                cmd,
                failover_uris,
                selector_mode,
                usage_profile,
                ..
            } => {
                assert!(cmd.is_none());
                assert_eq!(failover_uris.len(), 2);
                assert!(failover_uris[0].ends_with("#Frankfurt"));
                assert!(failover_uris[1].ends_with("#Tokyo"));
                assert_eq!(selector_mode, Some(CliSelectorMode::Auto));
                assert_eq!(usage_profile, Some(CliUsageProfile::BatterySaver));
            }
            _ => panic!("expected Vpn"),
        }

        // Verify all valid selector-mode and usage-profile values parse.
        for (raw, want) in [
            ("auto", CliSelectorMode::Auto),
            ("manual", CliSelectorMode::Manual),
            ("disabled", CliSelectorMode::Disabled),
        ] {
            let c = Cli::try_parse_from([
                "leshiy",
                "vpn",
                "--uri",
                "leshiy://a@1.2.3.4:443?sni=x&sid=00",
                "--selector-mode",
                raw,
            ])
            .unwrap();
            let Cmd::Vpn { selector_mode, .. } = c.cmd else {
                panic!("expected Vpn");
            };
            assert_eq!(selector_mode, Some(want));
            assert_eq!(want.as_flag(), raw);
        }

        for (raw, want) in [
            ("auto", CliUsageProfile::Auto),
            ("gaming", CliUsageProfile::Gaming),
            ("video", CliUsageProfile::Video),
            ("work", CliUsageProfile::Work),
            ("battery-saver", CliUsageProfile::BatterySaver),
        ] {
            let c = Cli::try_parse_from([
                "leshiy",
                "vpn",
                "--uri",
                "leshiy://a@1.2.3.4:443?sni=x&sid=00",
                "--usage-profile",
                raw,
            ])
            .unwrap();
            let Cmd::Vpn { usage_profile, .. } = c.cmd else {
                panic!("expected Vpn");
            };
            assert_eq!(usage_profile, Some(want));
            assert_eq!(want.as_flag(), raw);
        }

        // Parse `leshiy vpn restore-network` (both with default socket and explicit --socket).
        let rn = Cli::try_parse_from(["leshiy", "vpn", "restore-network"])
            .expect("vpn restore-network should parse");
        match rn.cmd {
            Cmd::Vpn {
                cmd: Some(VpnCmd::RestoreNetwork { socket }),
                ..
            } => assert!(socket.is_none()),
            _ => panic!("expected Vpn::RestoreNetwork"),
        }

        let rn_sock = Cli::try_parse_from([
            "leshiy",
            "vpn",
            "restore-network",
            "--socket",
            "/tmp/custom-helper.sock",
        ])
        .expect("vpn restore-network --socket should parse");
        match rn_sock.cmd {
            Cmd::Vpn {
                cmd: Some(VpnCmd::RestoreNetwork { socket }),
                ..
            } => assert_eq!(socket.as_deref(), Some("/tmp/custom-helper.sock")),
            _ => panic!("expected Vpn::RestoreNetwork"),
        }
    }

    #[test]
    fn upgrade_and_update_parse_allow_unsigned_prerelease_flag() {
        let upg = Cli::try_parse_from([
            "leshiy",
            "upgrade",
            "--version",
            "v2.0.0-rc.1",
            "--allow-unsigned-prerelease",
        ])
        .expect("upgrade --allow-unsigned-prerelease");
        match upg.cmd {
            Cmd::Upgrade {
                version,
                allow_unsigned_prerelease,
                ..
            } => {
                assert_eq!(version.as_deref(), Some("v2.0.0-rc.1"));
                assert!(allow_unsigned_prerelease);
            }
            _ => panic!("expected Upgrade"),
        }

        let upd = Cli::try_parse_from([
            "leshiy",
            "update",
            "--version",
            "v2.0.0-rc.1",
            "--allow-unsigned-prerelease",
        ])
        .expect("update --allow-unsigned-prerelease");
        match upd.cmd {
            Cmd::Update {
                version,
                allow_unsigned_prerelease,
                ..
            } => {
                assert_eq!(version.as_deref(), Some("v2.0.0-rc.1"));
                assert!(allow_unsigned_prerelease);
            }
            _ => panic!("expected Update"),
        }
    }
}
