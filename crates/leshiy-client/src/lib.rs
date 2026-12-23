//! Leshiy desktop client control library (GUI-agnostic).
//!
//! Provides the data + stats core (typed errors, hardened persisted profiles and settings,
//! throughput accounting), the tunnel engine's functional core (`ProxyStream`/`Tunnel`/
//! `Transport`/`SystemProxy` seams, metered byte-`pump()`, and pure supervisor state
//! `Machine`), typed failure classification (`failure`), TiredVPN-inspired endpoint health
//! & scoring (`health`), TrustTunnel-style staggered fallback (`connection_manager`), the
//! 4-tier AEGIS adaptive fallback ladder (`ladder`), client-side mini-blockcheck with
//! `NEVER_AUTO_TUNNEL` protection (`blockcheck`), and real QUICv2 / REALITY / Micro-Pool /
//! DNS adapters.
#![forbid(unsafe_code)]

pub mod adapter;
pub mod blockcheck;
pub mod connection_manager;
pub mod error;
pub mod failover;
pub mod failure;
pub mod health;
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

pub use adapter::{
    DnsTunnel, FreezeDetectingTunnel, MicroPoolTunnel, QuicTunnel, RealTransport, RealityTunnel,
};
pub use blockcheck::{
    AUTO_TUNNEL_TTL, AutoTunnelEntry, BlockTrigger, MiniBlockcheck, NEVER_AUTO_TUNNEL,
    is_never_auto_tunnel,
};
pub use connection_manager::{
    AttemptRecord, CancelToken, CandidateStatus, ConnectionManager, DEFAULT_DIAL_BUDGET_TOTAL,
    DEFAULT_DIAL_MAX_CONCURRENT, DEFAULT_DIAL_STAGGER_DELAY, DialBudget, RaceError, RaceOutcome,
    TransportCandidate,
};
pub use error::{ClientError, Result};
pub use failover::{FailoverCandidate, FailoverPool};
pub use failure::{ConnectionFailure, classify_client_error, classify_error, classify_message};
pub use health::{
    CandidateState, CooldownConfig, CooldownState, CooldownTable, DecisionEvent, DecisionLog,
    EndpointCandidate, EndpointMetrics, EndpointSelector, HealthHistory, HealthSnapshot,
    InterfaceType, IpFamily, NetworkFingerprint, NetworkHistory, ProbeSample, ProfileWeights,
    ScoreBreakdown, SelectionDecision, SelectorConfig, SelectorMode, TransportKind, TransportStats,
    UsageProfile, load_health_snapshot, save_health_snapshot, score_endpoint,
    try_load_health_snapshot,
};
pub use ladder::{
    AegisTier, CUT_16KB_TTL, DEFAULT_FREEZE_MAX_BYTES, DEFAULT_FREEZE_MIN_BYTES,
    DEFAULT_FREEZE_STALL_TIMEOUT, DEFAULT_MAX_CONCURRENT_DIALS, DEFAULT_MIN_HELLO_SPACING,
    DEFAULT_NETWORK_SCOPE, FREEZE_COOLDOWN_TTL, FreezeCooldownGuard, HandshakePacer,
    HandshakePermit, MAX_TRANSPORT_HISTORY_ENTRIES, MIN_PASSIVE_GOODPUT_BYTES, NetworkProfileCache,
    PQ_DROPPED_TTL, RouteHealth, SNI_RST_TTL, SilentFreezeDetector,
    TRANSPORT_HISTORY_HYSTERESIS_RATIO, TRANSPORT_HISTORY_MAX_SAMPLES, TRANSPORT_HISTORY_MIN_OBS,
    TRANSPORT_HISTORY_TTL, TransportHistoryEntry, TransportHistorySummary, UDP_DEAD_TTL,
    UDP_UNCERTAIN_TTL,
};
pub use listener::{
    SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED, SOCKS5_REP_COMMAND_NOT_SUPPORTED,
    SOCKS5_REP_CONNECTION_REFUSED, SOCKS5_REP_GENERAL_FAILURE, SOCKS5_REP_HOST_UNREACHABLE,
    SOCKS5_REP_NETWORK_UNREACHABLE, SOCKS5_REP_SUCCEEDED, SOCKS5_REP_TTL_EXPIRED, serve_metered,
    serve_metered_on, serve_socks5_on_with_auth, serve_socks5_with_auth, socks5_accept_with_auth,
    socks5_read_request_with_auth, socks5_reply_code, socks5_reply_code_from_io, socks5_send_reply,
};
pub use profile::{
    LEGACY_PROFILES_FILENAME, LOCAL_PROFILE_KEY_FILENAME, Profile, ProfileMetadata,
    ProfileMetadataFile, ProfileSecretsFile, ProfileStore, SPLIT_META_FILENAME,
    SPLIT_SECRETS_FILENAME, SecretEnvelope, redact_uri,
};
pub use pump::pump;
pub use reconnect::{ReconnectParams, ReconnectingTunnel};
pub use runtime::{
    SupervisorConfig, SupervisorHandle, spawn_supervisor, spawn_supervisor_with_failover,
};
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
