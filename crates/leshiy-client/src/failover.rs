//! Multi-server failover pool bridging TiredVPN's [`EndpointSelector`], [`HealthHistory`],
//! [`NetworkProfileCache`], [`DecisionLog`], and atomic `health.json` persistence with
//! [`crate::ReconnectingTunnel`] and [`crate::SupervisorHandle`].

use crate::error::Result;
use crate::failure::ConnectionFailure;
use crate::health::{
    CandidateState, DecisionEvent, DecisionLog, EndpointCandidate, EndpointSelector,
    HealthSnapshot, NetworkFingerprint, ProbeSample, SelectorConfig, SelectorMode, TransportKind,
    UsageProfile, load_health_snapshot, save_health_snapshot,
};
use crate::ladder::NetworkProfileCache;
use crate::profile::redact_uri;
use leshiy_reality::config::RealityUri;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Per-hostname DNS lookup budget for [`FailoverPool::resolve_all_candidate_ips`].
const CANDIDATE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// One selectable server endpoint in a [`FailoverPool`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverCandidate {
    /// Stable opaque server identifier (e.g. profile UUID or `"jp-tokyo"`).
    pub id: String,
    /// Human-readable server label (e.g. `"Tokyo"` or `"Япония"`).
    pub label: String,
    /// Optional ISO country code (e.g. `"JP"`, `"DE"`) for `SelectorMode::CountryLocked`.
    #[serde(default)]
    pub country: Option<String>,
    /// Full `leshiy://` URI for dialing this endpoint.
    pub uri: String,
}

impl fmt::Debug for FailoverCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailoverCandidate")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("country", &self.country)
            .field("uri", &redact_uri(&self.uri))
            .finish()
    }
}

impl FailoverCandidate {
    /// Create a [`FailoverCandidate`] with no country tag.
    pub fn new(id: impl Into<String>, label: impl Into<String>, uri: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            country: None,
            uri: uri.into(),
        }
    }

    /// Attach an ISO country code (e.g. `"JP"`) for regional filtering.
    pub fn with_country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    fn to_endpoint_candidate(&self, priority: u32) -> EndpointCandidate {
        let mut ep = EndpointCandidate::new(&self.id, &self.label).with_priority(priority);
        if let Some(ref cc) = self.country {
            ep = ep.with_country(cc);
        }
        ep
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Extract the `host[:port]` authority segment from a `leshiy://` (or generic scheme) URI
/// without requiring full cryptographic query parameters.
pub(crate) fn extract_uri_server_addr(uri: &str) -> Option<&str> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return None;
    }
    let without_frag = rest.split_once('#').map_or(rest, |(b, _)| b);
    let authority_and_path = without_frag
        .split_once('?')
        .map_or(without_frag, |(ap, _)| ap);
    let authority = authority_and_path
        .split_once('/')
        .map_or(authority_and_path, |(a, _)| a);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp)
        .trim();
    if host_port.is_empty() {
        None
    } else {
        Some(host_port)
    }
}

/// Parse a literal IPv4 or IPv6 address from `host[:port]` (supporting `1.2.3.4:443`,
/// `[2001:db8::1]:443`, `[2001:db8::1]`, `1.2.3.4`, and bare `2001:db8::1`) synchronously
/// without touching DNS.
pub(crate) fn parse_literal_ip(host_port: &str) -> Option<IpAddr> {
    let trimmed = host_port.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    None
}

/// Split a non-IPv6-literal `host[:port]` into `(host, port)`, defaulting to port `443`
/// when no explicit port is present so `tokio::net::lookup_host` always receives a valid pair.
pub(crate) fn split_host_and_port(host_port: &str) -> Option<(&str, u16)> {
    let trimmed = host_port.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    match trimmed.matches(':').count() {
        0 => Some((trimmed, 443)),
        1 => {
            let (host, port_str) = trimmed.rsplit_once(':')?;
            if host.is_empty() {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some((host, port))
        }
        // Multiple colons without brackets is not a valid hostname:port.
        _ => None,
    }
}

/// Resolve `host:port` to deduplicated [`IpAddr`]s within `timeout`, returning an empty list
/// on timeout or DNS error without logging URI secrets.
pub(crate) async fn resolve_hostname_ips(host: &str, port: u16, timeout: Duration) -> Vec<IpAddr> {
    match tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(addrs)) => {
            let mut seen = HashSet::new();
            let mut ips = Vec::new();
            for addr in addrs {
                let ip = addr.ip();
                if seen.insert(ip) {
                    ips.push(ip);
                }
            }
            ips
        }
        Ok(Err(err)) => {
            tracing::debug!(host, port, %err, "candidate hostname DNS resolution failed");
            Vec::new()
        }
        Err(_) => {
            tracing::debug!(
                host,
                port,
                ?timeout,
                "candidate hostname DNS resolution timed out"
            );
            Vec::new()
        }
    }
}

fn normalized_host_key(addr: &str) -> String {
    if let Some(ip) = parse_literal_ip(addr) {
        ip.to_string()
    } else if let Some((host, _)) = split_host_and_port(addr) {
        host.to_ascii_lowercase()
    } else {
        addr.trim().to_ascii_lowercase()
    }
}

fn candidate_server_addrs(uri: &str) -> Vec<String> {
    let mut addrs = Vec::with_capacity(2);
    let mut seen_hosts = Vec::with_capacity(2);

    if let Some(primary) = extract_uri_server_addr(uri) {
        seen_hosts.push(normalized_host_key(primary));
        addrs.push(primary.to_string());
    }
    if let Ok(parsed) = RealityUri::parse(uri.trim())
        && let Some(quic) = parsed.quic
    {
        let q_addr = quic.addr.trim();
        if !q_addr.is_empty() {
            let q_key = normalized_host_key(q_addr);
            if !seen_hosts.contains(&q_key) {
                seen_hosts.push(q_key);
                addrs.push(q_addr.to_string());
            }
        }
    }
    addrs
}

/// Thread-safe multi-server failover coordinator combining TiredVPN's [`EndpointSelector`]
/// with AEGIS's per-network [`NetworkProfileCache`], unified [`DecisionLog`], and optional
/// atomic `health.json` persistence.
#[derive(Clone, Debug)]
pub struct FailoverPool {
    candidates: Vec<FailoverCandidate>,
    selector: Arc<Mutex<EndpointSelector>>,
    cache: Arc<NetworkProfileCache>,
    decision_log: Arc<Mutex<DecisionLog>>,
    persistence_path: Option<PathBuf>,
}

impl FailoverPool {
    /// Create a new [`FailoverPool`] over `candidates` using `selector_mode`, `usage_profile`,
    /// and a shared [`NetworkProfileCache`].
    pub fn new(
        candidates: Vec<FailoverCandidate>,
        selector_mode: SelectorMode,
        usage_profile: UsageProfile,
        cache: Arc<NetworkProfileCache>,
    ) -> Self {
        let mut selector =
            EndpointSelector::new(selector_mode, usage_profile, SelectorConfig::default());
        let ep_candidates: Vec<EndpointCandidate> = candidates
            .iter()
            .enumerate()
            .map(|(i, c)| c.to_endpoint_candidate(i as u32))
            .collect();
        selector.set_candidates(ep_candidates);
        Self {
            candidates,
            selector: Arc::new(Mutex::new(selector)),
            cache,
            decision_log: Arc::new(Mutex::new(DecisionLog::new())),
            persistence_path: None,
        }
    }

    /// Replace the [`EndpointSelector`]'s [`SelectorConfig`] (e.g. hysteresis/cooldown tuning)
    /// while preserving candidates, mode, usage profile, and existing health state.
    pub fn with_selector_config(self, config: SelectorConfig) -> Self {
        {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            let mode = sel.mode().clone();
            let profile = sel.profile();
            let network = sel.network().clone();
            let preferred = sel.preferred_server().map(ToOwned::to_owned);
            let active = sel.active_server().map(ToOwned::to_owned);
            let history = sel.history().clone();
            let cooldowns = sel.cooldowns().clone();
            let log = sel.decision_log().clone();
            let cands = sel.candidates().to_vec();

            let mut rebuilt =
                EndpointSelector::with_state(mode, profile, config, history, cooldowns, log);
            rebuilt.set_candidates(cands);
            rebuilt.set_network(network);
            rebuilt.set_preferred_server(preferred);
            if let Some(active_id) = active {
                rebuilt.set_active_server(&active_id, now_unix_secs());
            }
            *sel = rebuilt;
        }
        self
    }

    /// Share an external [`DecisionLog`] (e.g. the same log attached to [`crate::RealTransport`])
    /// so transport-level races and server-level failover events appear in one timeline.
    pub fn with_decision_log(mut self, decision_log: Arc<Mutex<DecisionLog>>) -> Self {
        self.decision_log = decision_log;
        self
    }

    /// Designate a preferred server ID eligible for automatic return once healthy again.
    pub fn with_preferred_server(self, server_id: Option<String>) -> Self {
        self.selector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_preferred_server(server_id);
        self
    }

    /// Enable atomic `health.json` persistence at `path`.
    ///
    /// Immediately loads any existing [`HealthSnapshot`] (recovering cleanly and backing up
    /// corrupt files as `.corrupt.<ts>`), restores persisted [`crate::HealthHistory`],
    /// [`crate::CooldownTable`], and [`DecisionLog`], and atomically persists future updates.
    pub fn with_persistence(mut self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let snap = load_health_snapshot(&path);

        {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            let mode = sel.mode().clone();
            let profile = sel.profile();
            let config = sel.config().clone();
            let network = sel.network().clone();
            let preferred = sel.preferred_server().map(ToOwned::to_owned);
            let active = sel.active_server().map(ToOwned::to_owned);
            let cands = sel.candidates().to_vec();

            let mut restored = EndpointSelector::with_state(
                mode,
                profile,
                config,
                snap.history,
                snap.cooldowns,
                snap.decision_log.clone(),
            );
            restored.set_candidates(cands);
            restored.set_network(network);
            restored.set_preferred_server(preferred);
            if let Some(active_id) = active {
                restored.set_active_server(&active_id, now_unix_secs());
            }
            *sel = restored;
        }

        if !snap.decision_log.is_empty() {
            let mut log = self.decision_log.lock().unwrap_or_else(|e| e.into_inner());
            for ev in snap.decision_log.entries() {
                log.push(ev.clone());
            }
        }

        self.persistence_path = Some(path);
        self
    }

    /// Return all configured candidates in registration order.
    pub fn candidates(&self) -> &[FailoverCandidate] {
        &self.candidates
    }

    /// Look up one configured candidate by `id`.
    pub fn candidate_by_id(&self, id: &str) -> Option<FailoverCandidate> {
        self.candidates.iter().find(|c| c.id == id).cloned()
    }

    /// Extract all literal IPv4 and IPv6 server addresses from configured failover candidates
    /// synchronously without performing DNS lookups.
    ///
    /// Returns deduplicated [`IpAddr`]s in candidate registration order (skipping hostname
    /// endpoints and malformed URIs). Use [`Self::resolve_all_candidate_ips`] when hostname
    /// candidates should also be resolved upfront.
    pub fn candidate_server_ips(&self) -> Vec<IpAddr> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for cand in &self.candidates {
            for addr in candidate_server_addrs(&cand.uri) {
                if let Some(ip) = parse_literal_ip(&addr)
                    && seen.insert(ip)
                {
                    out.push(ip);
                }
            }
        }
        out
    }

    /// Resolve all configured primary and backup candidate server IPs upfront (literal IPv4/IPv6
    /// parsed immediately; hostnames resolved concurrently with a bounded `lookup_host` timeout),
    /// returning deduplicated [`IpAddr`]s in deterministic candidate order.
    ///
    /// Intended for callers (such as `leshiy-helper`) to pre-populate OS bypass routes and Strict
    /// Kill Switch allowlists before `TunEngine` starts.
    pub async fn resolve_all_candidate_ips(&self) -> Vec<IpAddr> {
        let mut addrs = Vec::new();
        for cand in &self.candidates {
            addrs.extend(candidate_server_addrs(&cand.uri));
        }

        let mut slots: Vec<Vec<IpAddr>> = vec![Vec::new(); addrs.len()];
        let mut join_set = tokio::task::JoinSet::new();
        let mut seen_hostnames: HashSet<String> = HashSet::new();

        for (idx, addr) in addrs.into_iter().enumerate() {
            if let Some(ip) = parse_literal_ip(&addr) {
                slots[idx].push(ip);
                continue;
            }
            let Some((host, port)) = split_host_and_port(&addr) else {
                continue;
            };
            if !seen_hostnames.insert(host.to_ascii_lowercase()) {
                continue;
            }
            let host = host.to_string();
            join_set.spawn(async move {
                let resolved = resolve_hostname_ips(&host, port, CANDIDATE_RESOLVE_TIMEOUT).await;
                (idx, resolved)
            });
        }

        while let Some(res) = join_set.join_next().await {
            if let Ok((idx, ips)) = res {
                slots[idx] = ips;
            }
        }

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for ips in slots {
            for ip in ips {
                if seen.insert(ip) {
                    out.push(ip);
                }
            }
        }
        out
    }

    /// Return the shared [`NetworkProfileCache`].
    pub fn cache(&self) -> Arc<NetworkProfileCache> {
        Arc::clone(&self.cache)
    }

    /// Return the shared [`EndpointSelector`] handle.
    pub fn selector(&self) -> Arc<Mutex<EndpointSelector>> {
        Arc::clone(&self.selector)
    }

    /// Return the shared [`DecisionLog`] handle.
    pub fn decision_log(&self) -> Arc<Mutex<DecisionLog>> {
        Arc::clone(&self.decision_log)
    }

    /// Mark `id` as the currently active connected server (e.g. when seeding a
    /// [`crate::ReconnectingTunnel`] from an initial dial).
    pub fn set_active_server(&self, id: &str) -> bool {
        self.selector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_active_server(id, now_unix_secs())
    }

    /// Evaluate candidates via [`EndpointSelector::reconsider`] and return them in failover
    /// dial order: the selected best healthy server first, followed by remaining eligible
    /// candidates sorted by readiness (non-cooldown first, then shortest cooldown, then
    /// highest health score, then priority).
    pub fn select_ordered_candidates(&self) -> Vec<FailoverCandidate> {
        if self.candidates.is_empty() {
            return Vec::new();
        }
        let now = now_unix_secs();
        let (decision, states, mode, priorities) = {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            let decision = sel.reconsider(now);
            let states = sel.candidate_states(now);
            let mode = sel.mode().clone();
            let priorities: HashMap<String, u32> = sel
                .candidates()
                .iter()
                .map(|c| (c.server_id.clone(), c.priority))
                .collect();
            (decision, states, mode, priorities)
        };

        let mut switched = false;
        if let Some(ref d) = decision
            && d.switched
        {
            switched = true;
            self.push_decision(
                &d.reason_code,
                d.summary.clone(),
                Some(d.selected_server_id.clone()),
                d.previous_server_id.clone(),
                now,
            );
        }

        let primary_id = decision.as_ref().map(|d| d.selected_server_id.clone());

        let is_eligible = |cand: &FailoverCandidate| -> bool {
            match &mode {
                SelectorMode::Auto | SelectorMode::Disabled => true,
                SelectorMode::ManualPinned(pinned) => cand.id == *pinned,
                SelectorMode::CountryLocked(cc) => cand
                    .country
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(cc)),
            }
        };

        // Respect ManualPinned / Disabled: never silently fail over to unpinned endpoints.
        if matches!(mode, SelectorMode::ManualPinned(_) | SelectorMode::Disabled) {
            let out = primary_id
                .and_then(|id| self.candidate_by_id(&id))
                .into_iter()
                .collect();
            if switched {
                self.persist_best_effort();
            }
            return out;
        }

        let state_by_id: HashMap<&str, &CandidateState> =
            states.iter().map(|s| (s.server_id.as_str(), s)).collect();

        let mut remaining: Vec<(&FailoverCandidate, bool, u64, f64, u32)> = self
            .candidates
            .iter()
            .filter(|c| is_eligible(c))
            .filter(|c| primary_id.as_deref() != Some(c.id.as_str()))
            .map(|c| {
                let st = state_by_id.get(c.id.as_str());
                let in_cd = st.is_some_and(|s| s.in_cooldown);
                let cd_rem = st.map_or(0, |s| s.cooldown_remaining_secs);
                let score = st.map_or(50.0, |s| s.score);
                let prio = priorities.get(&c.id).copied().unwrap_or(u32::MAX);
                (c, in_cd, cd_rem, score, prio)
            })
            .collect();

        let any_ready = remaining.iter().any(|(_, in_cd, _, _, _)| !*in_cd);
        remaining.sort_by(|a, b| {
            if any_ready {
                a.1.cmp(&b.1)
                    .then_with(|| b.3.total_cmp(&a.3))
                    .then_with(|| a.4.cmp(&b.4))
                    .then_with(|| a.0.id.cmp(&b.0.id))
            } else {
                a.2.cmp(&b.2)
                    .then_with(|| b.3.total_cmp(&a.3))
                    .then_with(|| a.4.cmp(&b.4))
                    .then_with(|| a.0.id.cmp(&b.0.id))
            }
        });

        let mut ordered = Vec::with_capacity(remaining.len() + 1);
        if let Some(ref pid) = primary_id
            && let Some(primary) = self.candidate_by_id(pid)
        {
            ordered.push(primary);
        }
        ordered.extend(remaining.into_iter().map(|(c, _, _, _, _)| c.clone()));

        if switched {
            self.persist_best_effort();
        }
        ordered
    }

    /// Record a successful dial to `id` with measured `rtt_ms` and `transport_kind`.
    ///
    /// Updates [`EndpointSelector::report_probe`], [`EndpointSelector::report_session_useful`],
    /// marks `id` active, records a human-readable [`DecisionEvent`], and persists health state.
    pub fn report_dial_success(&self, id: &str, rtt_ms: f64, transport_kind: TransportKind) {
        let now = now_unix_secs();
        let prev_active = {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            let prev = sel.active_server().map(ToOwned::to_owned);
            sel.report_probe(
                id,
                transport_kind,
                ProbeSample {
                    rtt_ms: Some(rtt_ms.max(0.0)),
                    handshake_ms: Some(rtt_ms.max(0.0)),
                    ..Default::default()
                },
                now,
            );
            sel.report_session_useful(id, transport_kind, 1.0, None, now);
            sel.set_active_server(id, now);
            prev
        };

        let label = self.label_for(id);
        let switched = prev_active.as_deref().is_some_and(|p| p != id);
        let reason_code = if switched {
            "failover_connected"
        } else {
            "dial_succeeded"
        };
        let summary = if let Some(ref prev_id) = prev_active
            && prev_id != id
        {
            let prev_label = self.label_for(prev_id);
            format!(
                "Переключение с {prev_label} на {label} ({transport_kind}): RTT {:.0} мс",
                rtt_ms.max(0.0)
            )
        } else {
            format!(
                "Подключено к {label} ({transport_kind}): RTT {:.0} мс",
                rtt_ms.max(0.0)
            )
        };
        self.push_decision(
            reason_code,
            summary,
            Some(id.to_string()),
            if switched { prev_active } else { None },
            now,
        );
        self.persist_best_effort();
    }

    /// Record a typed [`ConnectionFailure`] for `(id, transport_kind)` into
    /// [`EndpointSelector::report_failure`], cooldown table, [`DecisionLog`], and persistence.
    pub fn report_dial_failure(
        &self,
        id: &str,
        failure: ConnectionFailure,
        transport_kind: TransportKind,
    ) {
        let now = now_unix_secs();
        let prev_active = {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            let prev = sel.active_server().map(ToOwned::to_owned);
            sel.report_failure(id, transport_kind, failure, now);
            prev
        };

        let label = self.label_for(id);
        let summary = format!(
            "Сбой подключения к {label} ({transport_kind}, {})",
            failure.as_str()
        );
        self.push_decision(
            &format!("dial_failure_{}", failure.as_str()),
            summary,
            Some(id.to_string()),
            prev_active,
            now,
        );
        self.persist_best_effort();
    }

    /// Record a full-endpoint failure when an `Auto` dial exhausted all transports on `id`,
    /// putting both TCP and UDP into cooldown for immediate failover.
    pub fn report_dial_failure_all_transports(&self, id: &str, failure: ConnectionFailure) {
        let now = now_unix_secs();
        let prev_active = {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            let prev = sel.active_server().map(ToOwned::to_owned);
            sel.report_all_transports_failure(id, failure, now);
            prev
        };

        let label = self.label_for(id);
        let summary = format!(
            "Сервер {label} недоступен по всем транспортам ({})",
            failure.as_str()
        );
        self.push_decision(
            &format!("dial_failure_{}", failure.as_str()),
            summary,
            Some(id.to_string()),
            prev_active,
            now,
        );
        self.persist_best_effort();
    }

    /// Feed a live tunnel RTT measurement (in milliseconds) into [`EndpointSelector`] EWMA.
    pub fn report_live_rtt(&self, id: &str, rtt_ms: f64, transport_kind: TransportKind) {
        if !rtt_ms.is_finite() || rtt_ms < 0.0 {
            return;
        }
        let now = now_unix_secs();
        {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            sel.report_probe(
                id,
                transport_kind,
                ProbeSample {
                    rtt_ms: Some(rtt_ms),
                    ..Default::default()
                },
                now,
            );
        }
        self.persist_best_effort();
    }

    /// Notify BOTH [`NetworkProfileCache`] and [`EndpointSelector`] that the active OS
    /// network changed to `fp`, isolating per-network health and DPI observations.
    pub fn on_network_changed(&self, fp: NetworkFingerprint) {
        let now = now_unix_secs();
        let short_id = fp.short_id().to_string();
        self.cache.set_network_fingerprint(&fp);
        {
            let mut sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            sel.set_network(fp);
        }
        self.push_decision(
            "network_changed",
            format!("Сеть изменилась (контекст {short_id}); кэш маршрутов изолирован"),
            None,
            None,
            now,
        );
        self.persist_best_effort();
    }

    /// Return the currently active [`FailoverCandidate`], if one has been selected/connected.
    pub fn active_candidate(&self) -> Option<FailoverCandidate> {
        let active_id = self
            .selector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_server()
            .map(ToOwned::to_owned)?;
        self.candidate_by_id(&active_id)
    }

    /// Return up to `max` most recent [`DecisionEvent`]s (newest first).
    pub fn decision_log_snapshot(&self, max: usize) -> Vec<DecisionEvent> {
        self.decision_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent(max)
    }

    /// Explicitly flush the current [`HealthSnapshot`] atomically to the configured
    /// persistence path (no-op if persistence was not enabled).
    pub fn persist(&self) -> Result<()> {
        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };
        let (history, cooldowns) = {
            let sel = self.selector.lock().unwrap_or_else(|e| e.into_inner());
            (sel.history().clone(), sel.cooldowns().clone())
        };
        let decision_log = self
            .decision_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let snap = HealthSnapshot {
            version: crate::health::HEALTH_SNAPSHOT_VERSION,
            history,
            cooldowns,
            decision_log,
        };
        save_health_snapshot(path, &snap)
    }

    fn persist_best_effort(&self) {
        if let Err(err) = self.persist() {
            tracing::warn!(%err, "failed to persist failover health snapshot");
        }
    }

    fn label_for(&self, id: &str) -> String {
        self.candidates
            .iter()
            .find(|c| c.id == id)
            .map_or_else(|| id.to_string(), |c| c.label.clone())
    }

    fn push_decision(
        &self,
        reason_code: &str,
        summary: String,
        server_id: Option<String>,
        previous_server_id: Option<String>,
        timestamp_unix: u64,
    ) {
        self.decision_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(DecisionEvent {
                timestamp_unix,
                summary,
                reason_code: reason_code.to_string(),
                server_id,
                previous_server_id,
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{InterfaceType, IpFamily};

    fn sample_candidates() -> Vec<FailoverCandidate> {
        vec![
            FailoverCandidate::new(
                "srv-a",
                "Tokyo",
                "leshiy://secret1@198.51.100.1:443?sid=1111",
            )
            .with_country("JP"),
            FailoverCandidate::new(
                "srv-b",
                "Frankfurt",
                "leshiy://secret2@198.51.100.2:443?sid=2222",
            )
            .with_country("DE"),
            FailoverCandidate::new(
                "srv-c",
                "Amsterdam",
                "leshiy://secret3@198.51.100.3:443?sid=3333",
            )
            .with_country("NL"),
        ]
    }

    #[test]
    fn failover_candidate_debug_redacts_uri_secrets() {
        let c = &sample_candidates()[0];
        let dbg = format!("{c:?}");
        assert!(dbg.contains("198.51.100.1:443"));
        assert!(!dbg.contains("secret1"));
        assert!(!dbg.contains("1111"));
    }

    #[test]
    fn select_ordered_candidates_prioritizes_healthy_server_and_fails_over_on_errors() {
        let cache = Arc::new(NetworkProfileCache::new());
        let pool = FailoverPool::new(
            sample_candidates(),
            SelectorMode::Auto,
            UsageProfile::Auto,
            cache,
        );

        // Give srv-b a fast low-RTT probe so it ranks highest initially.
        pool.report_live_rtt("srv-b", 35.0, TransportKind::Udp);
        pool.report_live_rtt("srv-a", 180.0, TransportKind::Udp);

        let ordered = pool.select_ordered_candidates();
        assert_eq!(ordered.len(), 3);
        assert_eq!(ordered[0].id, "srv-b");

        // Now mark srv-b down across all transports -> next selection immediately fails over!
        pool.report_dial_failure_all_transports("srv-b", ConnectionFailure::ServerUnavailable);
        let after_fail = pool.select_ordered_candidates();
        assert_eq!(after_fail.len(), 3);
        assert_ne!(after_fail[0].id, "srv-b");
        assert_eq!(after_fail[2].id, "srv-b", "cooling-down server sorted last");

        // Connecting to the chosen healthy server updates active_candidate and DecisionLog.
        let winner_id = after_fail[0].id.clone();
        pool.report_dial_success(&winner_id, 42.0, TransportKind::Tcp);
        assert_eq!(pool.active_candidate().unwrap().id, winner_id);
        let log = pool.decision_log_snapshot(10);
        assert!(!log.is_empty());
        assert!(
            log.iter()
                .any(|e| e.server_id.as_deref() == Some(winner_id.as_str()))
        );
    }

    #[test]
    fn on_network_changed_updates_both_cache_and_selector_cleanly() {
        let cache = Arc::new(NetworkProfileCache::new());
        let pool = FailoverPool::new(
            sample_candidates(),
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        );

        let wifi = NetworkFingerprint::from_typed(InterfaceType::Wifi, "home-gw", IpFamily::Ipv4);
        let lte =
            NetworkFingerprint::from_typed(InterfaceType::Cellular, "lte-gw", IpFamily::DualStack);

        pool.on_network_changed(wifi.clone());
        assert_eq!(cache.current_network(), wifi.as_str());
        assert_eq!(pool.selector().lock().unwrap().network(), &wifi);

        // Mark route UDP dead + srv-a cooling down on Wi-Fi.
        cache.mark_udp_dead("198.51.100.1:443");
        pool.report_dial_failure_all_transports("srv-a", ConnectionFailure::Timeout);
        assert!(cache.is_udp_dead("198.51.100.1:443"));

        // Roam to LTE -> both cache and selector switch cleanly without Wi-Fi pollution.
        pool.on_network_changed(lte.clone());
        assert_eq!(cache.current_network(), lte.as_str());
        assert_eq!(pool.selector().lock().unwrap().network(), &lte);
        assert!(!cache.is_udp_dead("198.51.100.1:443"));
        let states = pool
            .selector()
            .lock()
            .unwrap()
            .candidate_states(now_unix_secs());
        assert!(
            !states
                .iter()
                .find(|s| s.server_id == "srv-a")
                .unwrap()
                .in_cooldown,
            "LTE must not inherit Wi-Fi cooldowns"
        );
    }

    #[test]
    fn persistence_saves_and_restores_health_history_across_restarts() {
        let path = std::env::temp_dir().join(format!(
            "leshiy-failover-health-{}.json",
            uuid::Uuid::new_v4()
        ));
        let wifi = NetworkFingerprint::from_typed(InterfaceType::Wifi, "gw-1", IpFamily::Ipv4);

        {
            let cache = Arc::new(NetworkProfileCache::new());
            let pool = FailoverPool::new(
                sample_candidates(),
                SelectorMode::Auto,
                UsageProfile::Auto,
                cache,
            )
            .with_persistence(&path);
            pool.on_network_changed(wifi.clone());
            pool.report_dial_success("srv-b", 28.0, TransportKind::Udp);
            pool.report_dial_failure_all_transports("srv-a", ConnectionFailure::Timeout);
        }

        assert!(path.exists(), "health.json must be persisted atomically");

        // Fresh pool instance restores health history, cooldowns, and decision log from disk.
        let cache2 = Arc::new(NetworkProfileCache::new());
        let restored = FailoverPool::new(
            sample_candidates(),
            SelectorMode::Auto,
            UsageProfile::Auto,
            cache2,
        )
        .with_persistence(&path);
        restored.on_network_changed(wifi);

        let ordered = restored.select_ordered_candidates();
        assert_eq!(
            ordered[0].id, "srv-b",
            "restored HealthHistory must preserve srv-b superiority over failed srv-a"
        );
        assert_eq!(ordered[2].id, "srv-a");
        assert!(!restored.decision_log_snapshot(20).is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn candidate_server_ips_returns_deduplicated_ipv4_and_bracketed_ipv6() {
        let cache = Arc::new(NetworkProfileCache::new());
        let pool = FailoverPool::new(
            vec![
                FailoverCandidate::new("v4-a", "V4 A", "leshiy://secret1@198.51.100.1:443?sid=11"),
                FailoverCandidate::new(
                    "v6-a",
                    "V6 A",
                    "leshiy://secret2@[2001:db8::1]:443?sid=22#EU",
                ),
                // Duplicate IPv4 on another port and expanded IPv6 form must deduplicate.
                FailoverCandidate::new(
                    "v4-dup",
                    "V4 Dup",
                    "leshiy://secret3@198.51.100.1:8443?sid=33",
                ),
                FailoverCandidate::new(
                    "v6-dup",
                    "V6 Dup",
                    "leshiy://secret4@[2001:0db8:0000:0000:0000:0000:0000:0001]:8443?sid=44",
                ),
                // Hostname and malformed URI must be skipped synchronously without DNS.
                FailoverCandidate::new("host", "Localhost", "leshiy://secret5@localhost:443"),
                FailoverCandidate::new("bad", "Malformed", "not-a-valid-uri"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            cache,
        );

        let ips = pool.candidate_server_ips();
        let expected: Vec<IpAddr> = vec![
            "198.51.100.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        assert_eq!(ips, expected);
    }

    #[tokio::test]
    async fn resolve_all_candidate_ips_deduplicates_ipv4_bracketed_ipv6_and_localhost() {
        let cache = Arc::new(NetworkProfileCache::new());
        let pool = FailoverPool::new(
            vec![
                FailoverCandidate::new("v4-a", "V4 A", "leshiy://secret1@198.51.100.1:443?sid=11"),
                FailoverCandidate::new(
                    "v6-a",
                    "V6 A",
                    "leshiy://secret2@[2001:db8::1]:443?sid=22#Tokyo",
                ),
                FailoverCandidate::new("v4-dup", "V4 Dup", "leshiy://secret3@198.51.100.1:8443"),
                FailoverCandidate::new("v6-dup", "V6 Dup", "leshiy://secret4@[2001:db8::1]:8443"),
                FailoverCandidate::new("local-1", "Local 1", "leshiy://secret5@localhost:443"),
                FailoverCandidate::new("local-2", "Local 2", "leshiy://secret6@localhost:8443"),
                FailoverCandidate::new("local-lit", "Loopback", "leshiy://secret7@127.0.0.1:443"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            cache,
        );

        let ips = pool.resolve_all_candidate_ips().await;
        let v4: IpAddr = "198.51.100.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let loopback_v4: IpAddr = "127.0.0.1".parse().unwrap();

        assert_eq!(ips[0], v4);
        assert_eq!(ips[1], v6);
        assert!(
            ips.iter().any(IpAddr::is_loopback),
            "localhost must resolve to at least one loopback IP, got {ips:?}"
        );
        assert!(
            ips.contains(&loopback_v4),
            "explicit 127.0.0.1 literal must be included, got {ips:?}"
        );
        let unique: HashSet<IpAddr> = ips.iter().copied().collect();
        assert_eq!(
            ips.len(),
            unique.len(),
            "resolved candidate IPs must be deduplicated, got {ips:?}"
        );
    }

    #[test]
    fn candidate_server_ips_includes_distinct_explicit_quic_endpoint_ip() {
        let pk_b64 = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        let uri = format!(
            "leshiy://{pk_b64}@198.51.100.10:443?sni=example.com&sid=0102030405060708&quic=203.0.113.99:8443&qsni=example.com"
        );
        let cache = Arc::new(NetworkProfileCache::new());
        let pool = FailoverPool::new(
            vec![FailoverCandidate::new("split-quic", "Split QUIC", uri)],
            SelectorMode::Auto,
            UsageProfile::Auto,
            cache,
        );

        let ips = pool.candidate_server_ips();
        assert_eq!(
            ips,
            vec![
                "198.51.100.10".parse::<IpAddr>().unwrap(),
                "203.0.113.99".parse::<IpAddr>().unwrap(),
            ]
        );
    }
}
