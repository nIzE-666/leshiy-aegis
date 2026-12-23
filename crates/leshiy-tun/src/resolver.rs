//! Domain-rule resolution for split-tunnel. Domain rules name hostnames; we resolve them to
//! IPs (via the system resolver) and install one host route per IP — a `bypass` route in
//! Exclude mode, a `via_tun` route in Include mode — refreshing periodically while the
//! session is up.
//!
//! **Known limitation (v1):** resolved IPs only capture what the resolver returns at refresh
//! time. CDN / geo-balanced domains (e.g. `netflix.com`, `*.cloudflare.com`) may resolve to a
//! small or location-specific subset, so traffic to other edge/anycast IPs of the same service
//! is NOT split-routed; resolved IPs can also be stale between refreshes (up to [`REFRESH`]).
//! Precise per-flow domain routing would need DNS-packet sniffing, which is out of scope here.
use crate::route_plan::{Cidr, KillSwitchMode};
use crate::sys::RouteController;
use leshiy_client::SplitMode;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// How often domain rules are re-resolved while a session is up. Larger than a manual-only
/// session would need, because subscription lists can hold thousands of domains.
pub(crate) const REFRESH: Duration = Duration::from_secs(1800);

/// Cap on the number of domains resolved per direction — guards against a pathological
/// subscription list. Excess is dropped (with a warning), never silently.
pub(crate) const MAX_DOMAINS: usize = 50_000;

/// Above this many resolved routes in one direction, warn about routing-table bloat. The engine's
/// static-plan `ROUTE_WARN_THRESHOLD` can't see these runtime, domain-driven routes (each domain
/// can fan out to many A/AAAA records), so the visibility has to live here (M12).
pub(crate) const RESOLVED_ROUTE_WARN_THRESHOLD: usize = 5000;

/// How many `getaddrinfo` lookups run concurrently (bounds the blocking-pool pressure while
/// still resolving thousands of domains in seconds rather than minutes).
const RESOLVE_CONCURRENCY: usize = 64;

/// The CIDRs added / removed between two resolution snapshots.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CidrDiff {
    pub added: Vec<Cidr>,
    pub removed: Vec<Cidr>,
}

/// Set difference both ways: what's newly present, and what's gone.
pub fn diff(old: &BTreeSet<Cidr>, new: &BTreeSet<Cidr>) -> CidrDiff {
    CidrDiff {
        added: new.difference(old).copied().collect(),
        removed: old.difference(new).copied().collect(),
    }
}

/// Remembers the currently-installed resolved CIDRs across refreshes (the diff baseline).
#[derive(Default)]
pub struct ResolverState {
    current: BTreeSet<Cidr>,
}

impl ResolverState {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Filter dynamically resolved CIDRs according to split direction and [`KillSwitchMode`].
///
/// For [`SplitMode::Exclude`], every CIDR is checked against
/// [`KillSwitchMode::allows_bypass_cidr`]:
/// - `Off` / `Session`: all resolved CIDRs are permitted.
/// - `AlwaysOn`: only LAN CIDRs (`Cidr::is_lan`) are permitted; public Internet IPs are blocked.
/// - `Strict`: returns an empty set (zero dynamic bypasses permitted).
///
/// For [`SplitMode::Include`], all resolved CIDRs are permitted (routing into the TUN is safe).
pub fn filter_resolved_cidrs(
    mode: SplitMode,
    kill_switch: KillSwitchMode,
    resolved: BTreeSet<Cidr>,
) -> BTreeSet<Cidr> {
    match mode {
        SplitMode::Include => resolved,
        SplitMode::Exclude => {
            if kill_switch == KillSwitchMode::Strict {
                return BTreeSet::new();
            }
            resolved
                .into_iter()
                .filter(|c| kill_switch.allows_bypass_cidr(*c))
                .collect()
        }
    }
}

/// Apply one resolution snapshot with default [`KillSwitchMode::Session`]: install
/// newly-resolved CIDRs and remove stale ones via the controller, remembering only successful
/// changes so failures retry on the next snapshot. Exclude mutates `bypass` routes; Include
/// mutates `via_tun` routes. Controller errors are logged, not fatal.
pub async fn apply_resolution(
    ctrl: &dyn RouteController,
    mode: SplitMode,
    state: &mut ResolverState,
    resolved: BTreeSet<Cidr>,
) {
    apply_resolution_with_kill_switch(ctrl, mode, KillSwitchMode::Session, state, resolved).await;
}

/// Like [`apply_resolution`], enforcing `kill_switch` on dynamically resolved bypass routes.
///
/// - Under [`KillSwitchMode::Strict`], `SplitMode::Exclude` installs ZERO bypass routes (and
///   removes any previously installed ones).
/// - Under [`KillSwitchMode::AlwaysOn`], `SplitMode::Exclude` installs ONLY LAN CIDRs and
///   blocks all public Internet IPs.
pub async fn apply_resolution_with_kill_switch(
    ctrl: &dyn RouteController,
    mode: SplitMode,
    kill_switch: KillSwitchMode,
    state: &mut ResolverState,
    resolved: BTreeSet<Cidr>,
) {
    let raw_count = resolved.len();
    let resolved = filter_resolved_cidrs(mode, kill_switch, resolved);
    if mode == SplitMode::Exclude && resolved.len() < raw_count {
        tracing::info!(
            blocked = raw_count - resolved.len(),
            allowed = resolved.len(),
            ?kill_switch,
            "kill-switch blocked dynamic domain bypass CIDRs"
        );
    }
    // Domain resolution can fan a modest domain list into a large route set; surface that here,
    // since the engine's static-plan route-count warning can't account for these routes (M12).
    if resolved.len() > RESOLVED_ROUTE_WARN_THRESHOLD {
        let dir = match mode {
            SplitMode::Include => "include",
            SplitMode::Exclude => "exclude",
        };
        tracing::warn!(
            count = resolved.len(),
            direction = dir,
            "split-tunnel: domain resolution produced a large route set; routing-table bloat / slow install"
        );
    }
    let d = diff(&state.current, &resolved);
    for c in &d.added {
        let r = match mode {
            SplitMode::Exclude => ctrl.add_bypass(c).await,
            SplitMode::Include => ctrl.add_via_tun(c).await,
        };
        if let Err(e) = r {
            tracing::warn!(cidr = %c, "split-tunnel: add resolved route failed: {e}");
        } else {
            state.current.insert(*c);
        }
    }
    for c in &d.removed {
        let r = match mode {
            SplitMode::Exclude => ctrl.remove_bypass(c).await,
            SplitMode::Include => ctrl.remove_via_tun(c).await,
        };
        if let Err(e) = r {
            tracing::warn!(cidr = %c, "split-tunnel: remove resolved route failed: {e}");
        } else {
            state.current.remove(c);
        }
    }
}

/// Cap a domain list to [`MAX_DOMAINS`], returning the kept slice and whether it was truncated.
fn capped(domains: &[String]) -> (&[String], bool) {
    if domains.len() > MAX_DOMAINS {
        (&domains[..MAX_DOMAINS], true)
    } else {
        (domains, false)
    }
}

/// Resolve `domains` to host CIDRs (`/32` for IPv4, `/128` for IPv6) via the system resolver,
/// with bounded concurrency so large subscription lists resolve in seconds. Both families are
/// emitted; a v6 route is a no-op when the session doesn't carry IPv6. Unresolvable domains are
/// skipped (logged); the list is capped to [`MAX_DOMAINS`] (warned, never silent).
pub async fn resolve_domains(domains: &[String]) -> BTreeSet<Cidr> {
    let total = domains.len();
    let (domains, truncated) = capped(domains);
    if truncated {
        tracing::warn!(
            total,
            "split-tunnel: domain list exceeds {MAX_DOMAINS}; resolving only the first {MAX_DOMAINS}"
        );
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(RESOLVE_CONCURRENCY));
    let mut tasks = tokio::task::JoinSet::new();
    for d in domains {
        let d = d.clone();
        let sem = sem.clone();
        tasks.spawn(async move {
            // Permit is held for the lookup, bounding concurrent getaddrinfo calls.
            let _permit = sem.acquire().await;
            resolve_one(&d).await
        });
    }
    let mut out = BTreeSet::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok(cidrs) = res {
            out.extend(cidrs);
        }
    }
    out
}

/// Resolve a single domain to its host CIDRs (`/32` for IPv4, `/128` for IPv6). Empty on
/// failure (logged). Both families are emitted; the per-OS backend decides whether a v6 route is
/// installable (it drops v6 when the session doesn't carry IPv6 — a safe no-op).
async fn resolve_one(domain: &str) -> Vec<Cidr> {
    // `lookup_host` needs a port; 0 is fine since we only use the addresses.
    match tokio::net::lookup_host((domain, 0)).await {
        Ok(addrs) => addrs
            .map(|a| match a.ip() {
                IpAddr::V4(v4) => Cidr {
                    addr: v4.into(),
                    prefix: 32,
                },
                IpAddr::V6(v6) => Cidr {
                    addr: v6.into(),
                    prefix: 128,
                },
            })
            .collect(),
        Err(e) => {
            tracing::warn!(domain = %domain, "split-tunnel: resolve failed: {e}");
            Vec::new()
        }
    }
}

/// Periodically resolve the plan's **include** and **exclude** domains and apply the route
/// changes via `ctrl`, forever (the engine aborts this task when the session ends). Include
/// domains become via-tun routes, exclude domains become bypass routes; each direction keeps
/// its own diff baseline. The dynamic routes are cleaned up by the session teardown guard, so
/// abort is safe.
///
/// Uses default [`KillSwitchMode::Session`]; see [`run_resolver_with_kill_switch`] for
/// policy-enforced resolution.
pub async fn run_resolver(
    ctrl: Arc<dyn RouteController>,
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
    interval: Duration,
) {
    run_resolver_with_kill_switch(
        ctrl,
        include_domains,
        exclude_domains,
        KillSwitchMode::Session,
        interval,
    )
    .await;
}

/// Like [`run_resolver`], enforcing `kill_switch` on every resolution cycle:
/// - Under [`KillSwitchMode::Strict`], `exclude_domains` are NEVER resolved and ZERO bypass
///   routes are installed. If `include_domains` is also empty, this returns immediately.
/// - Under [`KillSwitchMode::AlwaysOn`], `exclude_domains` are filtered through
///   [`KillSwitchMode::allows_bypass_cidr`] so only LAN CIDRs bypass while all public Internet
///   IPs remain forced through the tunnel.
pub async fn run_resolver_with_kill_switch(
    ctrl: Arc<dyn RouteController>,
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
    kill_switch: KillSwitchMode,
    interval: Duration,
) {
    let active_exclude = if kill_switch == KillSwitchMode::Strict {
        if !exclude_domains.is_empty() {
            tracing::info!(
                blocked_domains = exclude_domains.len(),
                "kill-switch Strict: blocking all dynamic exclude-domain bypass resolution"
            );
        }
        Vec::new()
    } else {
        exclude_domains
    };
    if include_domains.is_empty() && active_exclude.is_empty() {
        return;
    }
    let mut inc_state = ResolverState::new();
    let mut exc_state = ResolverState::new();
    loop {
        if !include_domains.is_empty() {
            let resolved = resolve_domains(&include_domains).await;
            apply_resolution_with_kill_switch(
                &*ctrl,
                SplitMode::Include,
                kill_switch,
                &mut inc_state,
                resolved,
            )
            .await;
        }
        if !active_exclude.is_empty() {
            let resolved = resolve_domains(&active_exclude).await;
            apply_resolution_with_kill_switch(
                &*ctrl,
                SplitMode::Exclude,
                kill_switch,
                &mut exc_state,
                resolved,
            )
            .await;
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::Mutex;

    fn host(s: &str) -> Cidr {
        Cidr {
            addr: s.parse().unwrap(),
            prefix: 32,
        }
    }

    fn host6(s: &str) -> Cidr {
        Cidr {
            addr: s.parse().unwrap(),
            prefix: 128,
        }
    }

    /// `lookup_host` returns IP literals verbatim (no DNS), so passing one exercises the
    /// address→CIDR mapping deterministically and offline.
    #[tokio::test]
    async fn resolve_one_maps_families_to_host_prefixes() {
        assert_eq!(resolve_one("127.0.0.1").await, vec![host("127.0.0.1")]);
        // v6 was previously dropped; it must now map to a /128 so v6 domain rules apply.
        assert_eq!(resolve_one("::1").await, vec![host6("::1")]);
    }

    #[test]
    fn diff_reports_added_and_removed_cidrs() {
        let old: BTreeSet<Cidr> = [host("1.1.1.1"), host("2.2.2.2")].into();
        let new: BTreeSet<Cidr> = [host("2.2.2.2"), host("3.3.3.3")].into();
        let d = diff(&old, &new);
        assert_eq!(d.added, vec![host("3.3.3.3")]);
        assert_eq!(d.removed, vec![host("1.1.1.1")]);
    }

    #[test]
    fn empty_diff_when_unchanged() {
        let s: BTreeSet<Cidr> = [host("1.1.1.1")].into();
        let d = diff(&s, &s);
        assert!(d.added.is_empty() && d.removed.is_empty());
    }

    #[test]
    fn capped_truncates_past_the_limit() {
        let small: Vec<String> = (0..10).map(|i| format!("d{i}.example")).collect();
        let (kept, trunc) = capped(&small);
        assert_eq!(kept.len(), 10);
        assert!(!trunc);

        let big: Vec<String> = (0..MAX_DOMAINS + 5)
            .map(|i| format!("d{i}.example"))
            .collect();
        let (kept, trunc) = capped(&big);
        assert_eq!(kept.len(), MAX_DOMAINS);
        assert!(trunc);
    }

    /// Records the controller calls so the apply loop can be tested without real routing.
    #[derive(Default)]
    struct RecordingController {
        bypass_added: Mutex<Vec<Cidr>>,
        bypass_removed: Mutex<Vec<Cidr>>,
        via_tun_added: Mutex<Vec<Cidr>>,
        via_tun_removed: Mutex<Vec<Cidr>>,
        fail: std::sync::atomic::AtomicBool,
    }

    impl RecordingController {
        fn result(&self) -> std::io::Result<()> {
            if self.fail.load(std::sync::atomic::Ordering::Relaxed) {
                Err(std::io::Error::other("injected route failure"))
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn unchanged_snapshot_retries_failed_adds_and_removals() {
        use std::sync::atomic::Ordering;
        for mode in [SplitMode::Include, SplitMode::Exclude] {
            let ctrl = RecordingController::default();
            let mut state = ResolverState::new();
            let desired = BTreeSet::from([host("1.1.1.1")]);
            ctrl.fail.store(true, Ordering::Relaxed);
            apply_resolution(&ctrl, mode, &mut state, desired.clone()).await;
            assert!(state.current.is_empty(), "failed add is not applied");
            ctrl.fail.store(false, Ordering::Relaxed);
            apply_resolution(&ctrl, mode, &mut state, desired.clone()).await;
            assert_eq!(state.current, desired);
            ctrl.fail.store(true, Ordering::Relaxed);
            apply_resolution(&ctrl, mode, &mut state, BTreeSet::new()).await;
            assert_eq!(state.current, desired, "failed removal remains applied");
            ctrl.fail.store(false, Ordering::Relaxed);
            apply_resolution(&ctrl, mode, &mut state, BTreeSet::new()).await;
            assert!(state.current.is_empty());
            let (adds, removes) = match mode {
                SplitMode::Include => (&ctrl.via_tun_added, &ctrl.via_tun_removed),
                SplitMode::Exclude => (&ctrl.bypass_added, &ctrl.bypass_removed),
            };
            assert_eq!(adds.lock().unwrap().len(), 2);
            assert_eq!(removes.lock().unwrap().len(), 2);
        }
    }

    #[async_trait]
    impl RouteController for RecordingController {
        async fn add_bypass(&self, c: &Cidr) -> std::io::Result<()> {
            self.bypass_added.lock().unwrap().push(*c);
            self.result()
        }
        async fn remove_bypass(&self, c: &Cidr) -> std::io::Result<()> {
            self.bypass_removed.lock().unwrap().push(*c);
            self.result()
        }
        async fn add_via_tun(&self, c: &Cidr) -> std::io::Result<()> {
            self.via_tun_added.lock().unwrap().push(*c);
            self.result()
        }
        async fn remove_via_tun(&self, c: &Cidr) -> std::io::Result<()> {
            self.via_tun_removed.lock().unwrap().push(*c);
            self.result()
        }
    }

    #[tokio::test]
    async fn exclude_apply_adds_new_then_removes_stale_via_bypass() {
        let ctrl = RecordingController::default();
        let mut state = ResolverState::new();
        // First pass: example.com -> 1.1.1.1.
        apply_resolution(
            &ctrl,
            SplitMode::Exclude,
            &mut state,
            [host("1.1.1.1")].into(),
        )
        .await;
        assert_eq!(*ctrl.bypass_added.lock().unwrap(), vec![host("1.1.1.1")]);
        // Second pass: now 2.2.2.2 (1.1.1.1 dropped).
        apply_resolution(
            &ctrl,
            SplitMode::Exclude,
            &mut state,
            [host("2.2.2.2")].into(),
        )
        .await;
        assert!(ctrl.bypass_added.lock().unwrap().contains(&host("2.2.2.2")));
        assert_eq!(*ctrl.bypass_removed.lock().unwrap(), vec![host("1.1.1.1")]);
    }

    #[tokio::test]
    async fn include_apply_uses_via_tun_calls() {
        let ctrl = RecordingController::default();
        let mut state = ResolverState::new();
        apply_resolution(
            &ctrl,
            SplitMode::Include,
            &mut state,
            [host("3.3.3.3")].into(),
        )
        .await;
        assert_eq!(*ctrl.via_tun_added.lock().unwrap(), vec![host("3.3.3.3")]);
        assert!(ctrl.bypass_added.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn strict_kill_switch_blocks_all_dynamic_domain_exclusions() {
        let ctrl = Arc::new(RecordingController::default());
        let mut state = ResolverState::new();
        let mixed: BTreeSet<Cidr> = [
            host("1.1.1.1"),
            host("93.184.216.34"),
            host("192.168.1.50"),
            host("10.0.0.1"),
            host("127.0.0.1"),
            host6("2001:db8::1"),
            host6("fe80::1"),
            host6("fd00:71::1"),
        ]
        .into();

        apply_resolution_with_kill_switch(
            &*ctrl,
            SplitMode::Exclude,
            KillSwitchMode::Strict,
            &mut state,
            mixed,
        )
        .await;

        assert!(
            ctrl.bypass_added.lock().unwrap().is_empty(),
            "Strict kill-switch must block EVERY dynamic domain bypass (both public and LAN)"
        );
        assert!(state.current.is_empty());

        // `run_resolver_with_kill_switch` with only exclude domains under Strict must return
        // immediately without installing any bypass routes.
        tokio::time::timeout(
            Duration::from_secs(1),
            run_resolver_with_kill_switch(
                ctrl.clone(),
                Vec::new(),
                vec!["1.1.1.1".into(), "192.168.1.10".into(), "127.0.0.1".into()],
                KillSwitchMode::Strict,
                Duration::from_secs(60),
            ),
        )
        .await
        .expect("Strict resolver with only exclude domains must return immediately");
        assert!(ctrl.bypass_added.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn always_on_kill_switch_blocks_public_dynamic_exclusions_and_allows_lan() {
        let ctrl = Arc::new(RecordingController::default());
        let mut state = ResolverState::new();
        let mixed: BTreeSet<Cidr> = [
            host("1.1.1.1"),
            host("93.184.216.34"),
            host("192.168.1.50"),
            host("10.0.0.5"),
            host("172.16.0.10"),
            host6("2001:db8::1"),
            host6("fe80::1"),
            host6("fd00::1"),
        ]
        .into();

        apply_resolution_with_kill_switch(
            &*ctrl,
            SplitMode::Exclude,
            KillSwitchMode::AlwaysOn,
            &mut state,
            mixed,
        )
        .await;

        let added: BTreeSet<Cidr> = ctrl.bypass_added.lock().unwrap().iter().copied().collect();
        let expected_lan: BTreeSet<Cidr> = [
            host("192.168.1.50"),
            host("10.0.0.5"),
            host("172.16.0.10"),
            host6("fe80::1"),
            host6("fd00::1"),
        ]
        .into();
        assert_eq!(
            added, expected_lan,
            "AlwaysOn must allow ONLY LAN CIDRs and block all public-Internet dynamic bypasses"
        );
        assert_eq!(state.current, expected_lan);

        // Also exercise the live resolver loop end-to-end with offline IP literals.
        let loop_ctrl = Arc::new(RecordingController::default());
        let handle = tokio::spawn(run_resolver_with_kill_switch(
            loop_ctrl.clone(),
            Vec::new(),
            vec!["1.1.1.1".into(), "192.168.1.42".into(), "8.8.8.8".into()],
            KillSwitchMode::AlwaysOn,
            Duration::from_secs(3600),
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while loop_ctrl.bypass_added.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("AlwaysOn resolver should install the LAN literal bypass");
        handle.abort();
        let _ = handle.await;

        assert_eq!(
            *loop_ctrl.bypass_added.lock().unwrap(),
            vec![host("192.168.1.42")],
            "public IP literals must never be bypassed under AlwaysOn"
        );
    }

    #[tokio::test]
    async fn strict_and_always_on_still_allow_dynamic_include_via_tun() {
        for mode in [KillSwitchMode::AlwaysOn, KillSwitchMode::Strict] {
            let ctrl = RecordingController::default();
            let mut state = ResolverState::new();
            apply_resolution_with_kill_switch(
                &ctrl,
                SplitMode::Include,
                mode,
                &mut state,
                [host("1.1.1.1")].into(),
            )
            .await;
            assert_eq!(*ctrl.via_tun_added.lock().unwrap(), vec![host("1.1.1.1")]);
            assert!(ctrl.bypass_added.lock().unwrap().is_empty());
        }
    }
}
