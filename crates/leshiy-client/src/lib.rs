//! Leshiy desktop client control library (GUI-agnostic).
//!
//! Provides the data + stats core (typed errors, persisted profiles and settings,
//! throughput accounting), the tunnel engine's functional core (`ProxyStream`/`Tunnel`/
//! `Transport`/`SystemProxy` seams, metered byte-`pump()`, and pure supervisor state
//! `Machine`), the 4-tier AEGIS adaptive fallback ladder (`ladder`), client-side
//! mini-blockcheck with `NEVER_AUTO_TUNNEL` protection (`blockcheck`), and real
//! QUICv2 / REALITY / Micro-Pool / DNS adapters.
#![forbid(unsafe_code)]

pub mod adapter;
pub mod blockcheck;
pub mod error;
pub mod ladder;
pub mod listener;
pub mod profile;
pub mod pump;
pub mod reconnect;
pub mod runtime;
pub mod settings;
pub mod split_tunnel;
pub mod stats;
pub mod stream;
pub mod subscription;
pub mod supervisor;
pub mod sysproxy;
pub mod transport;

pub use adapter::{DnsTunnel, QuicTunnel, RealTransport, RealityTunnel};
pub use blockcheck::{
    AUTO_TUNNEL_TTL, AutoTunnelEntry, BlockTrigger, MiniBlockcheck, NEVER_AUTO_TUNNEL,
    is_never_auto_tunnel,
};
pub use error::{ClientError, Result};
pub use ladder::{
    AegisTier, CUT_16KB_TTL, DEFAULT_FREEZE_MAX_BYTES, DEFAULT_FREEZE_MIN_BYTES,
    DEFAULT_FREEZE_STALL_TIMEOUT, DEFAULT_MAX_CONCURRENT_DIALS, DEFAULT_MIN_HELLO_SPACING,
    FREEZE_COOLDOWN_TTL, FreezeCooldownGuard, HandshakePacer, HandshakePermit, NetworkProfileCache,
    PQ_DROPPED_TTL, RouteHealth, SNI_RST_TTL, SilentFreezeDetector, UDP_DEAD_TTL,
};
pub use listener::{
    serve_metered, serve_metered_on, serve_socks5_on_with_auth, serve_socks5_with_auth,
    socks5_accept_with_auth,
};
pub use profile::{Profile, ProfileStore};
pub use pump::pump;
pub use reconnect::{ReconnectParams, ReconnectingTunnel};
pub use runtime::{SupervisorConfig, SupervisorHandle, spawn_supervisor};
pub use settings::{
    CloseBehavior, Mode, PerAppMode, PerAppRules, Settings, SocksAuth, TransportPref,
};
pub use split_tunnel::{RuleSet, SplitCidr, SplitMode, SplitParseError, SplitPlan, SplitTunnel};
pub use stats::{ByteCounters, Rates, Throughput, await_next_sample};
pub use stream::{DatagramFlow, ProxyStream};
pub use subscription::{
    SubFormat, Subscription, SubscriptionCache, SubscriptionCacheEntry, parse_subscription,
    validate_subscription_url,
};
pub use supervisor::{Action, Input, Machine, State, backoff_delay};
pub use sysproxy::{NoopProxy, SystemProxy, system_proxy};
pub use transport::{Transport, Tunnel};
