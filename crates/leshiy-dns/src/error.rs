//! Error types for the `leshiy-dns` emergency Tier-4 transport and fountain bootstrap.

use thiserror::Error;

/// Unified error type for `leshiy-dns`.
#[derive(Debug, Error)]
pub enum DnsError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid base32 input: {0}")]
    InvalidBase32(String),

    #[error("dns name exceeds maximum length ({len} > {max} bytes)")]
    NameTooLong { len: usize, max: usize },

    #[error("invalid dns label: {0}")]
    InvalidLabel(String),

    #[error("dns qname does not match expected base domain")]
    DomainMismatch,

    #[error("dns message truncated or malformed: {0}")]
    MalformedMessage(String),

    #[error("dns compression pointer loop or out-of-bounds reference")]
    InvalidCompressionPointer,

    #[error("dns response truncated (TC=1)")]
    TruncatedResponse,

    #[error("dns tcp frame exceeds maximum u16 size ({0} bytes)")]
    TcpFrameTooLarge(usize),

    #[error("invalid crypto packet: {0}")]
    InvalidPacket(String),

    #[error("aead authentication failed")]
    CryptoAuthFailed,

    #[error("replay detected for packet sequence {0}")]
    ReplayDetected(u64),

    #[error("session id mismatch: expected {expected:#010x}, got {got:#010x}")]
    SessionMismatch { expected: u32, got: u32 },

    #[error("nonce counter exhausted")]
    NonceExhausted,

    #[error("key derivation error")]
    KeyDerivation,

    #[error("no healthy resolvers available")]
    NoHealthyResolvers,

    #[error("query timed out")]
    Timeout,

    #[error("tunnel closed")]
    Closed,

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("core transport error: {0}")]
    Core(#[from] leshiy_core::Error),

    #[error("manifest serialization error: {0}")]
    ManifestSerde(#[from] serde_json::Error),

    #[error("manifest signature verification failed")]
    ManifestSignatureInvalid,

    #[error("manifest rollback rejected: seq {got} < minimum {min_seq}")]
    ManifestRollback { got: u64, min_seq: u64 },

    #[error("manifest expired: expires_at {expires_at} <= now {now_secs}")]
    ManifestExpired { expires_at: u64, now_secs: u64 },

    #[error("invalid fountain droplet: {0}")]
    InvalidFountainDroplet(String),

    #[error("fountain metadata mismatch across droplets")]
    FountainMetadataMismatch,
}

pub type Result<T> = std::result::Result<T, DnsError>;

impl From<DnsError> for leshiy_core::Error {
    fn from(err: DnsError) -> Self {
        match err {
            DnsError::Io(e) => leshiy_core::Error::Io(e),
            DnsError::Closed => leshiy_core::Error::Closed,
            DnsError::Timeout => leshiy_core::Error::Timeout,
            DnsError::Core(e) => e,
            other => leshiy_core::Error::Protocol(other.to_string()),
        }
    }
}
