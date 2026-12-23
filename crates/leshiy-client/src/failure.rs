//! Typed failure classification for transport dialing and tunnel lifecycle errors.
//!
//! Distinguishes genuine UDP/path blackholes from local offline states, DNS outages,
//! authentication/certificate verification failures, user cancellations, and network
//! changes so adaptive fallback and health scoring never poison caches or downgrade
//! security on non-transport errors.

use crate::error::ClientError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::ErrorKind;

/// Structured cause of a connection, dial, or stream failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionFailure {
    /// Local host has no active network connectivity (offline, airplane mode, ENETUNREACH/ENETDOWN).
    NetworkUnavailable,
    /// Hostname lookup failed (NXDOMAIN, SERVFAIL, resolver timeout/unreachable).
    DnsResolutionFailed,
    /// Specific destination address/port is unreachable (EHOSTUNREACH, UDP blackhole path).
    AddressUnreachable,
    /// Handshake, dial, or transfer timed out (including UDP blackout / 16 KiB silent freeze).
    Timeout,
    /// Cryptographic authentication or credentials rejected (bad short_id, PSK, token, 401/403).
    AuthenticationFailed,
    /// Server TLS certificate or pin verification failed (potential MITM or misconfigured pin).
    CertificateMismatch,
    /// Local profile/URI or transport configuration is invalid or incomplete.
    InvalidConfiguration,
    /// Remote server actively refused, reset, or closed the connection / returned 5xx.
    ServerUnavailable,
    /// Underlying OS network interface or default route changed mid-attempt.
    NetworkChanged,
    /// Connection attempt was explicitly cancelled by the user or caller.
    UserCancelled,
    /// Local resource limits reached (EMFILE, ENOMEM, ENOBUFS, rate/quota limits).
    ResourceExhausted,
    /// Unexpected internal error not matching a more specific category.
    InternalError,
}

impl ConnectionFailure {
    /// Stable machine-readable snake_case identifier for logs and decision records.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkUnavailable => "network_unavailable",
            Self::DnsResolutionFailed => "dns_resolution_failed",
            Self::AddressUnreachable => "address_unreachable",
            Self::Timeout => "timeout",
            Self::AuthenticationFailed => "authentication_failed",
            Self::CertificateMismatch => "certificate_mismatch",
            Self::InvalidConfiguration => "invalid_configuration",
            Self::ServerUnavailable => "server_unavailable",
            Self::NetworkChanged => "network_changed",
            Self::UserCancelled => "user_cancelled",
            Self::ResourceExhausted => "resource_exhausted",
            Self::InternalError => "internal_error",
        }
    }

    /// Returns `true` ONLY when a UDP/QUIC failure indicates UDP blocking/blackholing on an
    /// otherwise reachable network (`Timeout` or `AddressUnreachable`).
    ///
    /// Returns `false` for `NetworkUnavailable`, `DnsResolutionFailed`,
    /// `AuthenticationFailed`, `CertificateMismatch`, `InvalidConfiguration`,
    /// `NetworkChanged`, `UserCancelled`, `ServerUnavailable`, `ResourceExhausted`, and
    /// `InternalError` so transient local or security errors never poison the UDP cache.
    pub const fn should_mark_udp_dead(self) -> bool {
        matches!(self, Self::Timeout | Self::AddressUnreachable)
    }

    /// Returns `true` when this failure MUST abort further fallback/retries on the current
    /// route (security violations, invalid configuration, or explicit user cancellation).
    ///
    /// Prevents silently downgrading away from a failed certificate pin or authentication
    /// check, and avoids wasting time retrying broken configs or cancelled dials.
    pub const fn is_fatal_for_route(self) -> bool {
        matches!(
            self,
            Self::AuthenticationFailed
                | Self::CertificateMismatch
                | Self::InvalidConfiguration
                | Self::UserCancelled
        )
    }

    /// Returns `true` when this failure should penalize server health / trigger endpoint
    /// cooldown (excludes local offline, DNS, network-change, and user cancellation).
    pub const fn penalizes_endpoint(self) -> bool {
        matches!(
            self,
            Self::AddressUnreachable
                | Self::Timeout
                | Self::AuthenticationFailed
                | Self::CertificateMismatch
                | Self::ServerUnavailable
        )
    }

    /// Returns `true` when a staggered transport race should immediately launch the next
    /// fallback candidate without waiting for the stagger delay.
    pub const fn is_immediate_hard_failure(self) -> bool {
        matches!(self, Self::AddressUnreachable | Self::ServerUnavailable)
    }

    /// Human-readable Russian summary safe to display in end-user UI without leaking secrets.
    pub const fn user_summary_ru(self) -> &'static str {
        match self {
            Self::NetworkUnavailable => {
                "Нет подключения к сети. Проверьте Wi-Fi или мобильные данные."
            }
            Self::DnsResolutionFailed => "Не удалось определить адрес сервера (ошибка DNS).",
            Self::AddressUnreachable => "Адрес сервера недоступен из текущей сети.",
            Self::Timeout => "Превышено время ожидания ответа от сервера.",
            Self::AuthenticationFailed => {
                "Ошибка аутентификации. Проверьте ключ или профиль сервера."
            }
            Self::CertificateMismatch => "Сертификат сервера не прошёл проверку безопасности.",
            Self::InvalidConfiguration => "Некорректная конфигурация профиля подключения.",
            Self::ServerUnavailable => "Сервер временно недоступен или отклонил подключение.",
            Self::NetworkChanged => "Сеть изменилась, выполняется переподключение.",
            Self::UserCancelled => "Подключение отменено пользователем.",
            Self::ResourceExhausted => "Недостаточно системных ресурсов для подключения.",
            Self::InternalError => "Внутренняя ошибка клиента при подключении.",
        }
    }

    /// Human-readable English summary safe to display in end-user UI without leaking secrets.
    pub const fn user_summary_en(self) -> &'static str {
        match self {
            Self::NetworkUnavailable => {
                "Network unavailable. Check your Wi-Fi or mobile connection."
            }
            Self::DnsResolutionFailed => "Failed to resolve server address (DNS error).",
            Self::AddressUnreachable => "Server address is unreachable from the current network.",
            Self::Timeout => "Connection timed out waiting for the server.",
            Self::AuthenticationFailed => {
                "Authentication failed. Check your server profile or credentials."
            }
            Self::CertificateMismatch => "Server certificate failed security verification.",
            Self::InvalidConfiguration => "Invalid connection profile configuration.",
            Self::ServerUnavailable => "Server is temporarily unavailable or refused connection.",
            Self::NetworkChanged => "Network changed; reconnecting.",
            Self::UserCancelled => "Connection cancelled by user.",
            Self::ResourceExhausted => "System resources exhausted while connecting.",
            Self::InternalError => "Internal client error while connecting.",
        }
    }
}

impl fmt::Display for ConnectionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classify a `std::io::Error` into a typed [`ConnectionFailure`].
///
/// Inspects specific message clues (for security/DNS/cancel errors wrapped inside generic
/// `std::io::Error` values), OS error numbers, and `std::io::ErrorKind`.
pub fn classify_error(err: &std::io::Error) -> ConnectionFailure {
    // First inspect the error message for high-specificity semantic causes that `std::io::Error`
    // cannot represent via `ErrorKind` alone (e.g. DNS lookup failures, TLS cert errors, auth
    // errors, network changes, explicit user cancellations).
    let msg = err.to_string();
    let from_msg = classify_message(&msg);
    if matches!(
        from_msg,
        ConnectionFailure::UserCancelled
            | ConnectionFailure::NetworkChanged
            | ConnectionFailure::CertificateMismatch
            | ConnectionFailure::AuthenticationFailed
            | ConnectionFailure::DnsResolutionFailed
    ) {
        return from_msg;
    }

    // Check stable `ErrorKind` variants.
    match err.kind() {
        ErrorKind::TimedOut => return ConnectionFailure::Timeout,
        ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown | ErrorKind::NotConnected => {
            return ConnectionFailure::NetworkUnavailable;
        }
        ErrorKind::HostUnreachable | ErrorKind::AddrNotAvailable => {
            return ConnectionFailure::AddressUnreachable;
        }
        ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof => {
            return ConnectionFailure::ServerUnavailable;
        }
        ErrorKind::InvalidInput | ErrorKind::InvalidData => {
            return if from_msg != ConnectionFailure::InternalError {
                from_msg
            } else {
                ConnectionFailure::InvalidConfiguration
            };
        }
        ErrorKind::OutOfMemory | ErrorKind::QuotaExceeded | ErrorKind::ResourceBusy => {
            return ConnectionFailure::ResourceExhausted;
        }
        ErrorKind::PermissionDenied => {
            return if from_msg != ConnectionFailure::InternalError {
                from_msg
            } else {
                ConnectionFailure::AuthenticationFailed
            };
        }
        _ => {}
    }

    // Fallback to raw POSIX/Linux errno values when `ErrorKind` is `Other`/`Uncategorized`.
    if let Some(code) = err.raw_os_error()
        && let Some(mapped) = classify_raw_os_error(code)
    {
        return mapped;
    }

    from_msg
}

#[cfg(target_os = "linux")]
fn classify_raw_os_error(code: i32) -> Option<ConnectionFailure> {
    match code {
        100 | 101 => Some(ConnectionFailure::NetworkUnavailable), // ENETDOWN, ENETUNREACH
        113 | 99 => Some(ConnectionFailure::AddressUnreachable),  // EHOSTUNREACH, EADDRNOTAVAIL
        110 => Some(ConnectionFailure::Timeout),                  // ETIMEDOUT
        111 | 104 | 32 => Some(ConnectionFailure::ServerUnavailable), // ECONNREFUSED, ECONNRESET, EPIPE
        12 | 23 | 24 | 105 => Some(ConnectionFailure::ResourceExhausted), // ENOMEM, ENFILE, EMFILE, ENOBUFS
        125 => Some(ConnectionFailure::UserCancelled),                    // ECANCELED
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn classify_raw_os_error(_code: i32) -> Option<ConnectionFailure> {
    None
}

/// Classify a free-form error string (e.g. from QUIC, TLS, DNS, or HTTP error messages) into a
/// typed [`ConnectionFailure`].
///
/// Precedence favors security-critical and explicit lifecycle causes first so certificate or
/// authentication failures are never misclassified as generic timeouts or network outages.
pub fn classify_message(msg: &str) -> ConnectionFailure {
    let lower = msg.to_ascii_lowercase();

    if contains_any(
        &lower,
        &[
            "user cancel",
            "user_cancel",
            "cancelled by user",
            "canceled by user",
            "operation canceled",
            "operation cancelled",
            "aborted by user",
            "cancelled",
            "canceled",
        ],
    ) {
        return ConnectionFailure::UserCancelled;
    }

    if contains_any(
        &lower,
        &[
            "network changed",
            "network_changed",
            "interface changed",
            "route changed",
            "network switch",
            "network handoff",
        ],
    ) {
        return ConnectionFailure::NetworkChanged;
    }

    if contains_any(
        &lower,
        &[
            "missing pin",
            "missing qcert",
            "no qcert",
            "unpinned",
            "invalid uri",
            "invalid config",
            "invalid_configuration",
            "invalid address",
            "invalid port",
            "invalid url",
            "invalid sni",
            "malformed",
            "parse error",
            "missing dns",
            "invalid input",
        ],
    ) {
        return ConnectionFailure::InvalidConfiguration;
    }

    if contains_any(
        &lower,
        &[
            "certificate",
            "cert mismatch",
            "cert_mismatch",
            "cert pin mismatch",
            "pin mismatch",
            "unknown issuer",
            "bad cert",
            "invalid peer cert",
            "hostname mismatch",
            "x509",
            "webpki",
            "tls verify",
            "self-signed",
            "untrusted root",
        ],
    ) {
        return ConnectionFailure::CertificateMismatch;
    }

    if contains_any(
        &lower,
        &[
            "authentication",
            "auth failed",
            "authentication_failed",
            "unauthorized",
            "invalid credential",
            "bad credential",
            "short_id",
            "short id",
            "invalid key",
            "bad mac",
            "aead",
            "decryption failed",
            "invalid psk",
            "forbidden",
            "status 401",
            "status 403",
            "http 401",
            "http 403",
            "permission denied",
        ],
    ) {
        return ConnectionFailure::AuthenticationFailed;
    }

    if contains_any(
        &lower,
        &[
            "failed to lookup address",
            "name or service not known",
            "temporary failure in name resolution",
            "nodename nor servname",
            "no such host",
            "dns resolution",
            "dns_resolution",
            "dns error",
            "resolve failed",
            "nxdomain",
            "servfail",
            "getaddrinfo",
        ],
    ) {
        return ConnectionFailure::DnsResolutionFailed;
    }

    if contains_any(
        &lower,
        &[
            "network is unreachable",
            "network unreachable",
            "network_unavailable",
            "network is down",
            "network down",
            "no internet",
            "offline",
            "no route to network",
            "enetunreach",
            "enetdown",
            "not connected",
        ],
    ) {
        return ConnectionFailure::NetworkUnavailable;
    }

    if contains_any(
        &lower,
        &[
            "host is unreachable",
            "host unreachable",
            "no route to host",
            "address unreachable",
            "address_unreachable",
            "address not available",
            "ehostunreach",
            "eaddrnotavail",
            "unreachable",
        ],
    ) {
        return ConnectionFailure::AddressUnreachable;
    }

    if contains_any(
        &lower,
        &[
            "timed out",
            "timeout",
            "deadline",
            "elapsed",
            "etimedout",
            "16 kib",
            "16kb",
            "silent freeze",
            "stalled",
        ],
    ) {
        return ConnectionFailure::Timeout;
    }

    if contains_any(
        &lower,
        &[
            "too many open files",
            "out of memory",
            "resource exhausted",
            "resource_exhausted",
            "no buffer space",
            "quota exceeded",
            "rate limit",
            "emfile",
            "enfile",
            "enobufs",
            "enomem",
            "exhausted",
        ],
    ) {
        return ConnectionFailure::ResourceExhausted;
    }

    if contains_any(
        &lower,
        &[
            "connection refused",
            "connection reset",
            "broken pipe",
            "unexpected eof",
            "server unavailable",
            "server_unavailable",
            "service unavailable",
            "bad gateway",
            "reset by peer",
            "closed by peer",
            "econnrefused",
            "econnreset",
            "connect status 502",
            "connect status 503",
            "connect status 504",
            "status 502",
            "status 503",
            "status 504",
        ],
    ) {
        return ConnectionFailure::ServerUnavailable;
    }

    ConnectionFailure::InternalError
}

/// Classify a [`ClientError`] into a typed [`ConnectionFailure`].
pub fn classify_client_error(err: &ClientError) -> ConnectionFailure {
    match err {
        ClientError::InvalidUri => ConnectionFailure::InvalidConfiguration,
        ClientError::Io(io) => classify_error(io),
        ClientError::Store(msg) | ClientError::Proxy(msg) => classify_message(msg),
        ClientError::ConnectFailed => ConnectionFailure::ServerUnavailable,
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_mark_udp_dead_only_for_timeout_and_address_unreachable() {
        let all = [
            ConnectionFailure::NetworkUnavailable,
            ConnectionFailure::DnsResolutionFailed,
            ConnectionFailure::AddressUnreachable,
            ConnectionFailure::Timeout,
            ConnectionFailure::AuthenticationFailed,
            ConnectionFailure::CertificateMismatch,
            ConnectionFailure::InvalidConfiguration,
            ConnectionFailure::ServerUnavailable,
            ConnectionFailure::NetworkChanged,
            ConnectionFailure::UserCancelled,
            ConnectionFailure::ResourceExhausted,
            ConnectionFailure::InternalError,
        ];

        for variant in all {
            let expected = matches!(
                variant,
                ConnectionFailure::Timeout | ConnectionFailure::AddressUnreachable
            );
            assert_eq!(
                variant.should_mark_udp_dead(),
                expected,
                "unexpected should_mark_udp_dead for {variant:?}"
            );
        }
    }

    #[test]
    fn is_fatal_for_route_protects_security_and_cancel_states() {
        assert!(ConnectionFailure::AuthenticationFailed.is_fatal_for_route());
        assert!(ConnectionFailure::CertificateMismatch.is_fatal_for_route());
        assert!(ConnectionFailure::InvalidConfiguration.is_fatal_for_route());
        assert!(ConnectionFailure::UserCancelled.is_fatal_for_route());

        assert!(!ConnectionFailure::Timeout.is_fatal_for_route());
        assert!(!ConnectionFailure::AddressUnreachable.is_fatal_for_route());
        assert!(!ConnectionFailure::ServerUnavailable.is_fatal_for_route());
        assert!(!ConnectionFailure::NetworkUnavailable.is_fatal_for_route());
        assert!(!ConnectionFailure::DnsResolutionFailed.is_fatal_for_route());
        assert!(!ConnectionFailure::NetworkChanged.is_fatal_for_route());
        assert!(!ConnectionFailure::ResourceExhausted.is_fatal_for_route());
        assert!(!ConnectionFailure::InternalError.is_fatal_for_route());
    }

    #[test]
    fn classify_io_errors_accurately() {
        assert_eq!(
            classify_error(&std::io::Error::new(ErrorKind::TimedOut, "timed out")),
            ConnectionFailure::Timeout
        );
        assert_eq!(
            classify_error(&std::io::Error::new(
                ErrorKind::NetworkUnreachable,
                "network is unreachable"
            )),
            ConnectionFailure::NetworkUnavailable
        );
        assert_eq!(
            classify_error(&std::io::Error::new(
                ErrorKind::HostUnreachable,
                "no route to host"
            )),
            ConnectionFailure::AddressUnreachable
        );
        assert_eq!(
            classify_error(&std::io::Error::new(
                ErrorKind::ConnectionRefused,
                "connection refused"
            )),
            ConnectionFailure::ServerUnavailable
        );
        assert_eq!(
            classify_error(&std::io::Error::other(
                "failed to lookup address information: Name or service not known"
            )),
            ConnectionFailure::DnsResolutionFailed
        );
        assert_eq!(
            classify_error(&std::io::Error::new(
                ErrorKind::OutOfMemory,
                "cannot allocate memory"
            )),
            ConnectionFailure::ResourceExhausted
        );
        assert_eq!(
            classify_error(&std::io::Error::new(
                ErrorKind::InvalidData,
                "invalid peer certificate: pin mismatch"
            )),
            ConnectionFailure::CertificateMismatch
        );
        assert_eq!(
            classify_error(&std::io::Error::new(
                ErrorKind::Interrupted,
                "operation cancelled by user"
            )),
            ConnectionFailure::UserCancelled
        );
    }

    #[test]
    fn classify_messages_covers_all_categories() {
        assert_eq!(
            classify_message("crypto error: invalid peer certificate (UnknownIssuer)"),
            ConnectionFailure::CertificateMismatch
        );
        assert_eq!(
            classify_message("server rejected short_id authentication"),
            ConnectionFailure::AuthenticationFailed
        );
        assert_eq!(
            classify_message("connect status 401"),
            ConnectionFailure::AuthenticationFailed
        );
        assert_eq!(
            classify_message("Temporary failure in name resolution"),
            ConnectionFailure::DnsResolutionFailed
        );
        assert_eq!(
            classify_message("network changed during dial"),
            ConnectionFailure::NetworkChanged
        );
        assert_eq!(
            classify_message("missing qcert pin in URI"),
            ConnectionFailure::InvalidConfiguration
        );
        assert_eq!(
            classify_message("handshake timed out after 3s"),
            ConnectionFailure::Timeout
        );
        assert_eq!(
            classify_message("too many open files (EMFILE)"),
            ConnectionFailure::ResourceExhausted
        );
        assert_eq!(
            classify_message("completely opaque panic string"),
            ConnectionFailure::InternalError
        );
    }

    #[test]
    fn all_variants_have_non_empty_ru_and_en_summaries() {
        let all = [
            ConnectionFailure::NetworkUnavailable,
            ConnectionFailure::DnsResolutionFailed,
            ConnectionFailure::AddressUnreachable,
            ConnectionFailure::Timeout,
            ConnectionFailure::AuthenticationFailed,
            ConnectionFailure::CertificateMismatch,
            ConnectionFailure::InvalidConfiguration,
            ConnectionFailure::ServerUnavailable,
            ConnectionFailure::NetworkChanged,
            ConnectionFailure::UserCancelled,
            ConnectionFailure::ResourceExhausted,
            ConnectionFailure::InternalError,
        ];
        for v in all {
            assert!(!v.user_summary_ru().is_empty());
            assert!(!v.user_summary_en().is_empty());
            assert_eq!(v.to_string(), v.as_str());
        }
    }
}
