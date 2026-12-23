package dev.leshiy

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.content.Context
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.graphics.drawable.Icon
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import dev.leshiy.data.AppPrefs
import dev.leshiy.data.PerAppMode
import dev.leshiy.data.PerAppStore
import dev.leshiy.data.SplitKind
import dev.leshiy.data.SplitStore
import dev.leshiy.data.TunnelRepository
import dev.leshiy.data.UiEvents
import dev.leshiy.data.VPN_DNS_SERVERS
import dev.leshiy.data.UiMessage
import dev.leshiy.data.UiMessageKind
import dev.leshiy.data.cidrParts
import dev.leshiy.data.mergeDomainRoutes
import dev.leshiy.data.netRoutePlan
import dev.leshiy.data.perAppPlan
import dev.leshiy.ui.i18n.LangState
import dev.leshiy.ui.i18n.stringsFor
import java.util.concurrent.Executors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.leshiy.ui.formatBytes
import dev.leshiy.ui.formatDuration
import uniffi.leshiy_mobile.ConnState
import uniffi.leshiy_mobile.LeshiyBridge
import uniffi.leshiy_mobile.Status
import uniffi.leshiy_mobile.StatusListener

/**
 * Structured diagnostic report produced when applying split-tunnel routes and per-app rules to
 * [VpnService.Builder].
 *
 * Captures every failed `addRoute` / `excludeRoute` / `addAllowedApplication` /
 * `addDisallowedApplication` call rather than silently swallowing exceptions in `runCatching`,
 * and flags Android < API 33 `excludeRoute` limits as well as Always-on lockdown conflicts.
 */
data class RouteApplyReport(
    val appliedCount: Int,
    val failedRoutes: List<String> = emptyList(),
    val failedApps: List<String> = emptyList(),
    val api33ExcludeSupported: Boolean = true,
    val alwaysOnBlockWarning: Boolean = false,
) {
    /** True when any route/app failed to apply or Always-on lockdown conflicts with exclusions. */
    val hasActionableIssues: Boolean
        get() = failedRoutes.isNotEmpty() || failedApps.isNotEmpty() || alwaysOnBlockWarning

    /** True when any route/app failed, API 33 exclude is unavailable, or Always-on lockdown conflicts. */
    val hasWarnings: Boolean
        get() = hasActionableIssues || !api33ExcludeSupported

    /** Compact diagnostic summary for logs and UI warnings; empty when clean. */
    fun diagnosticSummary(): String {
        val parts = mutableListOf<String>()
        if (failedRoutes.isNotEmpty()) {
            parts += "failed routes (${failedRoutes.size}): ${failedRoutes.joinToString(", ")}"
        }
        if (failedApps.isNotEmpty()) {
            parts += "failed apps (${failedApps.size}): ${failedApps.joinToString(", ")}"
        }
        if (!api33ExcludeSupported && failedRoutes.any { it.contains("API 33") }) {
            parts += "excludeRoute requires Android 13+ (API 33)"
        }
        if (alwaysOnBlockWarning) {
            parts += "Always-on 'Block connections without VPN' may block excluded apps"
        }
        return parts.joinToString("; ")
    }
}

/** Minimal sink abstracting [VpnService.Builder] route/app calls for pure JVM unit testing. */
interface VpnRouteSink {
    fun addAddress(address: String, prefixLength: Int)
    fun addRoute(address: String, prefixLength: Int)
    fun excludeRoute(address: String, prefixLength: Int)
    fun addAllowedApplication(packageName: String)
    fun addDisallowedApplication(packageName: String)
}

private const val TUN_ULA_V6 = "fd00:71::2"

private fun failureReason(e: Throwable): String =
    e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName

/**
 * Apply network-mode split-tunnel routes to [sink] and return a [RouteApplyReport] recording
 * every applied and failed entry instead of silently swallowing failures. Pure — unit-tested.
 */
fun applyNetworkSplitRoutes(
    sink: VpnRouteSink,
    mode: PerAppMode,
    cidrs: List<Pair<String, Int>>,
    blockV6: Boolean,
    api33ExcludeSupported: Boolean,
    selfPkg: String,
    dnsServers: List<String> = VPN_DNS_SERVERS,
    alwaysOnLockdown: Boolean = false,
): RouteApplyReport {
    val plan = netRoutePlan(
        mode = mode,
        cidrs = cidrs,
        blockV6 = blockV6,
        canExclude = api33ExcludeSupported,
        dnsServers = dnsServers,
    )
    var applied = 0
    val failedRoutes = mutableListOf<String>()
    val failedApps = mutableListOf<String>()

    if (plan.v6Address) {
        try {
            sink.addAddress(TUN_ULA_V6, 128)
        } catch (e: Exception) {
            failedRoutes += "addr:$TUN_ULA_V6/128 (${failureReason(e)})"
        }
    }

    for ((addr, prefix) in plan.routes) {
        try {
            sink.addRoute(addr, prefix)
            applied++
        } catch (e: Exception) {
            failedRoutes += "add:$addr/$prefix (${failureReason(e)})"
        }
    }

    if (api33ExcludeSupported) {
        for ((addr, prefix) in plan.excludes) {
            try {
                sink.excludeRoute(addr, prefix)
                applied++
            } catch (e: Exception) {
                failedRoutes += "exclude:$addr/$prefix (${failureReason(e)})"
            }
        }
    } else if (mode == PerAppMode.EXCLUDE) {
        val unapplied = cidrs.filter { blockV6 || ':' !in it.first }
        for ((addr, prefix) in unapplied) {
            failedRoutes += "exclude:$addr/$prefix (requires API 33+)"
        }
    }

    // Loop avoidance: our own dial must bypass the tunnel.
    try {
        sink.addDisallowedApplication(selfPkg)
        applied++
    } catch (e: Exception) {
        failedApps += "disallow:$selfPkg (${failureReason(e)})"
    }

    val hasBypassedTraffic =
        (mode == PerAppMode.EXCLUDE && plan.excludes.isNotEmpty()) ||
            (mode == PerAppMode.INCLUDE && cidrs.isNotEmpty())

    return RouteApplyReport(
        appliedCount = applied,
        failedRoutes = failedRoutes,
        failedApps = failedApps,
        api33ExcludeSupported = api33ExcludeSupported,
        alwaysOnBlockWarning = alwaysOnLockdown && hasBypassedTraffic,
    )
}

/**
 * Apply app-mode split-tunnel routes and allow/disallow package lists to [sink], recording
 * every applied and failed entry in a [RouteApplyReport]. Pure — unit-tested.
 */
fun applyAppSplitRoutes(
    sink: VpnRouteSink,
    mode: PerAppMode,
    packages: Set<String>,
    selfPkg: String,
    blockV6: Boolean,
    isInstalled: (String) -> Boolean = { true },
    api33ExcludeSupported: Boolean = true,
    alwaysOnLockdown: Boolean = false,
): RouteApplyReport {
    var applied = 0
    val failedRoutes = mutableListOf<String>()
    val failedApps = mutableListOf<String>()

    try {
        sink.addRoute("0.0.0.0", 0)
        applied++
    } catch (e: Exception) {
        failedRoutes += "add:0.0.0.0/0 (${failureReason(e)})"
    }

    if (blockV6) {
        try {
            sink.addAddress(TUN_ULA_V6, 128)
        } catch (e: Exception) {
            failedRoutes += "addr:$TUN_ULA_V6/128 (${failureReason(e)})"
        }
        try {
            sink.addRoute("::", 0)
            applied++
        } catch (e: Exception) {
            failedRoutes += "add:::/0 (${failureReason(e)})"
        }
    }

    val plan = perAppPlan(mode, packages, selfPkg, isInstalled)
    for (pkg in plan.allowed) {
        try {
            sink.addAllowedApplication(pkg)
            applied++
        } catch (e: Exception) {
            failedApps += "allow:$pkg (${failureReason(e)})"
        }
    }
    for (pkg in plan.disallowed) {
        try {
            sink.addDisallowedApplication(pkg)
            applied++
        } catch (e: Exception) {
            failedApps += "disallow:$pkg (${failureReason(e)})"
        }
    }

    val hasBypassedUserApps =
        (mode == PerAppMode.EXCLUDE && plan.disallowed.any { it != selfPkg }) ||
            (mode == PerAppMode.INCLUDE && plan.allowed.isNotEmpty())

    return RouteApplyReport(
        appliedCount = applied,
        failedRoutes = failedRoutes,
        failedApps = failedApps,
        api33ExcludeSupported = api33ExcludeSupported,
        alwaysOnBlockWarning = alwaysOnLockdown && hasBypassedUserApps,
    )
}

/**
 * Establishes the Android TUN interface and hands its fd to the Rust bridge, which runs the
 * REALITY tunnel. Routing/DNS are owned by [VpnService.Builder]; the Rust side only pumps
 * packets between the fd and the tunnel.
 */
class LeshiyVpnService : VpnService() {

    private val bridge = LeshiyBridge()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_RECONFIGURE -> {
                if (!sessionActive) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                scheduleReconfigure()
                return START_STICKY
            }
        }

        // Foreground promptly — required within 5s when launched via
        // startForegroundService (QS tile), and before any potentially slow work.
        LangState.init(applicationContext)
        profileName = activeProfileName()
        startForeground(NOTIFICATION_ID, buildNotification())

        // Explicit URI from the UI, or (always-on / boot / tile) the persisted active profile.
        val uri = intent?.getStringExtra(EXTRA_URI)
            ?: dev.leshiy.data.Profiles.manager(applicationContext).activeUri()
            ?: run { stopTunnel(); return START_NOT_STICKY }

        // A session is already up or coming up (double tap, tile + widget, always-on + boot):
        // starting another would establish a second interface over the live one and trip the
        // bridge's AlreadyRunning. Only a FAILED session is replaced — that is what Retry means.
        val failed = TunnelRepository.status.value?.state == ConnState.FAILED
        if (sessionActive && !failed) return START_STICKY
        if (sessionActive) teardownSession()
        sessionActive = true
        startJob = scope.launch { buildAndStart(uri) }
        return START_STICKY
    }

    /** True from a start request until [stopTunnel]. Main-confined. */
    private var sessionActive = false

    /**
     * The newest start id delivered. [stopTunnel] stops only up to it, so a connect queued right
     * behind a disconnect is not killed along with the old session.
     */
    private var lastStartId = 0
    private var startJob: Job? = null
    private var reconfigJob: Job? = null

    /** The domain rules [domainRoutes] was resolved from; a change invalidates the routes. */
    private var domainRoutesFor: List<String> = emptyList()

    /**
     * Apply edited split-tunnel rules (or the IPv6 switch) to the live session: re-establish the
     * interface and hand the engine the new fd — no re-dial. Debounced, because every re-establish
     * breaks in-flight flows and a user ticking through an app list would otherwise pay it per tap.
     */
    private fun scheduleReconfigure() {
        reconfigJob?.cancel()
        reconfigJob = scope.launch {
            delay(RECONFIGURE_DEBOUNCE_MS)
            // Still starting: the start path's establish() reads the rules itself.
            if (!TunnelRepository.running.value) return@launch
            // Routes accumulated for rules that changed (or were removed) must not linger.
            if (SplitStore(applicationContext).domains() != domainRoutesFor) domainRoutes = emptySet()
            if (reestablish(domainRoutes)) startDomainRefresh()
        }
    }

    /**
     * Resolved domain-rule routes currently baked into the interface. Only ever grows — see
     * [refreshDomainRoutes]. Confined to [scope]'s main dispatcher, so no synchronisation.
     */
    private var domainRoutes: Set<Pair<String, Int>> = emptySet()
    private var refreshJob: Job? = null

    /** `elapsedRealtime` of the first CONNECTED this session (0 = not yet). Drives the notification's
     *  live duration. Written from the bridge's status thread, read on main. */
    @Volatile
    private var connectedSince = 0L

    /** Ticks the ongoing notification's live up/down + duration while connected. */
    private var notifJob: Job? = null

    /** Registered default-network watch; see [startNetworkWatch]. Main-confined. */
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /** Dynamic screen on/off receiver for immediate wake re-check; see [startScreenWatch]. */
    private var screenReceiver: BroadcastReceiver? = null
    private var screenOffAtElapsedMs = 0L

    private suspend fun buildAndStart(uri: String) {
        val initialFingerprint = currentActiveNetworkFingerprint()
        try {
            // Domain rules resolve through the tunnel, so there is nothing to resolve them with
            // yet: start without them and let [startDomainRefresh] bake them in once connected.
            domainRoutes = emptySet()
            val mtu = AppPrefs.tunnelMtu(applicationContext)
            val failoverUris = savedFailoverUris(uri)
            // Null means consent was revoked in the meantime; the Builder can also throw
            // (IllegalState / Security) when another app holds always-on VPN.
            val tun = establish(domainRoutes, mtu) ?: error("VPN permission not granted")
            startBridge(tun, uri, mtu, failoverUris, initialFingerprint)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.w(TAG, "could not start the tunnel: $e")
            UiEvents.emit(UiMessage(stringsFor(LangState.lang.value).connFailed, UiMessageKind.CONNECTION_FAILURE))
            stopTunnel()
            return
        }
        TunnelRepository.setRunning(true)
        LeshiyTileService.requestUpdate(applicationContext)
        LeshiyWidgetProvider.requestUpdate(applicationContext)
        KeepalivePingReceiver.resetIdleState()
        startDomainRefresh()
        startNetworkWatch(initialFingerprint)
        startScreenWatch()
        startNotificationUpdates()
        scheduleKeepaliveAlarm(applicationContext)
    }

    /**
     * Collect all saved profile URIs (excluding the active primary [primaryUri]) so the Rust
     * `FailoverPool` can automatically fail over to healthy secondary servers.
     */
    private fun savedFailoverUris(primaryUri: String): List<String> =
        runCatching {
            dev.leshiy.data.Profiles.manager(applicationContext)
                .list()
                .map { it.uri }
                .filter { it.isNotBlank() && it != primaryUri }
        }.getOrDefault(emptyList())

    /** Extract the anonymized fingerprint of the current system default network, if available. */
    private fun currentActiveNetworkFingerprint(): NetworkFingerprintInfo? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        val active = runCatching { cm.activeNetwork }.getOrNull() ?: return null
        val caps = runCatching { cm.getNetworkCapabilities(active) }.getOrNull()
        val lp = runCatching { cm.getLinkProperties(active) }.getOrNull()
        return NetworkFingerprintHelper.fromAndroidNetwork(caps, lp)
    }

    /**
     * Hand the interface to the bridge on [bridgeDispatcher], so it is ordered after any stop still
     * winding down. Ownership of the fd passes to native code, which closes it on stop; if the
     * hand-off never happens, the fd is closed here; native code also owns rejected descriptors.
     */
    private suspend fun startBridge(
        tun: ParcelFileDescriptor,
        uri: String,
        mtu: Int,
        failoverUris: List<String>,
        initialFingerprint: NetworkFingerprintInfo?,
    ) {
        var handedOff = false
        try {
            withContext(bridgeDispatcher) {
                bridge.setTunMtu(mtu.toUShort())
                bridge.setFailoverUris(failoverUris)
                initialFingerprint?.let { fp ->
                    bridge.notifyNetworkChange(fp.interfaceType, fp.gatewayHash, fp.hasV4, fp.hasV6)
                }
                val fd = tun.detachFd()
                handedOff = true
                // Native PendingTunFd closes on rejection too; never close the detached fd twice.
                bridge.start(fd, uri, statusListener)
            }
        } finally {
            if (!handedOff) runCatching { tun.close() }
        }
    }

    private val statusListener = object : StatusListener {
        override fun onStatus(status: Status) {
            // Stamp the session start on the first CONNECTED; kept across reconnects.
            if (status.state == ConnState.CONNECTED && connectedSince == 0L) {
                connectedSince = SystemClock.elapsedRealtime()
            }
            TunnelRepository.onStatus(status)
            runCatching { bridge.recentDecisions() }.getOrNull()?.let(TunnelRepository::onDecisions)
        }
    }

    /**
     * Refresh the ongoing notification every second while connected, so it shows live up/down and
     * session duration. IMPORTANCE_LOW, so these silent updates never buzz or interrupt. Built and
     * posted off the main thread (it shares a process with the UI), and skipped while the screen
     * is off, where nobody can see it.
     */
    private fun startNotificationUpdates() {
        notifJob?.cancel()
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val power = getSystemService(PowerManager::class.java)
        notifJob = scope.launch(Dispatchers.Default) {
            while (true) {
                delay(NOTIF_UPDATE_MS)
                if (power?.isInteractive == false) continue
                val st = TunnelRepository.status.value ?: continue
                if (st.state != ConnState.CONNECTED) continue
                val seconds = if (connectedSince > 0L) (SystemClock.elapsedRealtime() - connectedSince) / 1000 else 0L
                runCatching { nm.notify(NOTIFICATION_ID, buildNotification(st.upBytes, st.downBytes, seconds)) }
            }
        }
    }

    /** Build + establish the interface with `routes` as the resolved domain-rule routes. */
    private fun establish(
        routes: Set<Pair<String, Int>>,
        mtu: Int = AppPrefs.tunnelMtu(applicationContext),
    ): ParcelFileDescriptor? {
        bridge.setTunMtu(mtu.toUShort())
        val builder = Builder()
            .setSession("leshiy")
            .addAddress("10.71.0.2", 32)
            .setMtu(mtu)
        VPN_DNS_SERVERS.forEach { builder.addDnsServer(it) }
        val report = configureSplit(builder, applicationContext, routes)
        publishRouteApplyReport(report)
        return builder.establish()
    }

    /**
     * Resolve domain rules as soon as the tunnel connects, then periodically, re-establishing
     * when new IPs appear.
     *
     * Resolution goes through the tunnel ([LeshiyBridge.resolveViaTunnel]), never the system
     * resolver: this app is excluded from its own VPN, so a local lookup would hand the censor
     * the rule list in plaintext and take back its poisoned answers for exactly those domains.
     * Until the first pass lands the interface carries no domain routes (Include with only domain
     * rules is briefly a full tunnel — over-inclusion, the safe direction).
     *
     * Android's VPN routes are immutable once established, so a domain rule can only be honoured
     * by baking its resolved IPs into the interface — and any resolution is stale the moment a
     * DNS TTL expires. Without this, traffic to a domain's newer IPs silently
     * leaves the tunnel for the rest of the session, which on a censored path means the site
     * simply stops loading.
     *
     * **Accumulate, never replace.** The desktop resolver diffs and removes stale IPs, because
     * mutating a route there is cheap. Here every change costs an interface re-establish, which
     * drops the netstack's per-flow state and breaks in-flight connections — so a CDN rotating
     * through its pool would otherwise churn the tunnel every refresh, forever. Taking the union
     * converges instead: re-establishes get rarer as the pool is discovered, and the cost of
     * keeping an IP a domain no longer uses is over-inclusion (something unrelated gets tunneled)
     * rather than under-inclusion (the site is blocked). For a circumvention tool that is the
     * safe direction to err in.
     */
    private fun startDomainRefresh() {
        refreshJob?.cancel()
        if (!hasDomainRules(applicationContext)) return
        refreshJob = scope.launch {
            TunnelRepository.status.first { it?.state == ConnState.CONNECTED }
            while (true) {
                refreshDomainRoutes()
                // Nothing resolved yet (tunnel still settling) → retry soon, not in half an hour.
                delay(if (domainRoutes.isEmpty()) DOMAIN_RETRY_MS else DOMAIN_REFRESH_MS)
            }
        }
    }

    /** One refresh pass. Visible for the service's own loop; no-ops unless the union grew. */
    private suspend fun refreshDomainRoutes() {
        val rules = SplitStore(applicationContext).domains()
        val fresh = withContext(Dispatchers.IO) { resolveDomainRoutes(applicationContext) }
        val union = mergeDomainRoutes(domainRoutes, fresh)
        if (union == domainRoutes) return // nothing new — never churn the interface for free
        if (reestablish(union)) {
            domainRoutes = union
            domainRoutesFor = rules
        }
    }

    /**
     * Establish a fresh interface for the current rules plus [routes] and move the engine onto it.
     * Returns false if the interface could not be replaced (the session keeps its current one, or
     * — if the hand-over itself failed — has been torn down).
     */
    private fun reestablish(routes: Set<Pair<String, Int>>): Boolean {
        // establish() supersedes the live interface, keeping the old fd valid until we drop it;
        // if it fails, the platform leaves the existing interface untouched, so we keep running
        // on the routes we have and simply try again next pass.
        val tun = runCatching { establish(routes) }.getOrNull() ?: run {
            Log.w(TAG, "re-establish failed; keeping current routes")
            return false
        }
        // Past this point the old interface is superseded and packets are already being routed to
        // `tun`, so the fd MUST reach the engine. If handing it over fails there is nothing left
        // reading the live interface — every packet would blackhole — so tear down rather than
        // wedge. Native PendingTunFd owns the detached fd even when the hand-over is rejected.
        val fd = tun.detachFd()
        return runCatching { bridge.reattachTun(fd) }
            .onFailure { e ->
                Log.w(TAG, "reattach after re-establish failed; stopping: $e")
                stopTunnel()
            }
            .isSuccess
    }

    /**
     * Schedule the sleep-keepalive alarm, if the user opted in (ADR-0031).
     *
     * The CPU suspends seconds after screen-off and every tokio timer freezes with it, so nothing
     * pings and the server eventually gives up on us. `setExactAndAllowWhileIdle` is the only way
     * to wake from Doze, and it is capped at once per ~9 minutes per app — which is precisely why
     * the server's tolerance had to be negotiated up to 10 minutes first. At 45s no alarm could
     * ever have arrived in time.
     *
     * The receiver does not need to *do* anything: waking the CPU is the whole job. The mux's
     * keepalive is driven by the wall clock, so it notices on its first poll that a ping is
     * overdue and sends one. It just has to stay awake long enough for that poll — hence the brief
     * hold in [KeepalivePingReceiver].
     *
     * Deliberately not exact-alarm-permission territory: `SCHEDULE_EXACT_ALARM` is for
     * user-visible scheduled events (alarms, reminders) and Google rejects it for keepalives.
     * `setAndAllowWhileIdle` is inexact, needs no permission, and a keepalive does not care about
     * a few minutes of jitter — the tolerance has 90 seconds of headroom over the interval.
     */
    /**
     * Watch the default network, so a Wi-Fi↔cellular switch re-dials at once.
     *
     * Two jobs, of unequal weight. [setUnderlyingNetworks] tells the platform what the VPN rides
     * on so its capabilities (metered, validated, …) track the real upstream; the default of
     * `null` already means "whatever the system default is", which is where our own sockets go
     * anyway since the app is disallowed from its own tunnel — so that part is belt-and-braces.
     *
     * The re-dial is the real point. When the default network changes, the tunnel's socket is
     * already dead — its source address no longer exists — but nothing on the wire says so, so
     * the mux would spend its whole idle timeout finding out while every flow hangs. The OS knows
     * immediately; this passes that on.
     *
     * Each watch owns callback-thread-confined recovery state, independent of previous sessions.
     */
    private fun startNetworkWatch(initialFingerprint: NetworkFingerprintInfo? = null) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            private val tracker = NetworkChangeTracker<Network>(initialFingerprint)
            private val capsByNetwork = HashMap<Network, NetworkCapabilities>()
            private val linkPropsByNetwork = HashMap<Network, LinkProperties>()

            private fun notifyBridge(fp: NetworkFingerprintInfo, reason: String) {
                Log.i(
                    TAG,
                    "$reason (iface=${fp.interfaceType}, v4=${fp.hasV4}, v6=${fp.hasV6}); notifying bridge",
                )
                KeepalivePingReceiver.resetIdleState()
                scheduleKeepaliveAlarm(applicationContext)
                runCatching {
                    bridge.notifyNetworkChange(fp.interfaceType, fp.gatewayHash, fp.hasV4, fp.hasV6)
                }.onFailure { Log.w(TAG, "notifyNetworkChange failed: $it") }
            }

            override fun onAvailable(network: Network) {
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
                val caps = capsByNetwork[network]
                    ?: runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                        ?.also { capsByNetwork[network] = it }
                val lp = linkPropsByNetwork[network]
                    ?: runCatching { cm.getLinkProperties(network) }.getOrNull()
                        ?.also { linkPropsByNetwork[network] = it }
                val fp = NetworkFingerprintHelper.fromAndroidNetwork(caps, lp)
                // Skip only initial registration and duplicates, not switches or recovery after a loss.
                tracker.onAvailable(network, fp)?.let { changed ->
                    notifyBridge(changed, "default network changed")
                }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                capsByNetwork[network] = networkCapabilities
                val lp = linkPropsByNetwork[network]
                    ?: runCatching { cm.getLinkProperties(network) }.getOrNull()
                        ?.also { linkPropsByNetwork[network] = it }
                val fp = NetworkFingerprintHelper.fromAndroidNetwork(networkCapabilities, lp)
                tracker.onPropertiesUpdated(network, fp)?.let { changed ->
                    notifyBridge(changed, "network capabilities changed")
                }
            }

            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) {
                linkPropsByNetwork[network] = linkProperties
                val caps = capsByNetwork[network]
                    ?: runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                        ?.also { capsByNetwork[network] = it }
                val fp = NetworkFingerprintHelper.fromAndroidNetwork(caps, linkProperties)
                tracker.onPropertiesUpdated(network, fp)?.let { changed ->
                    notifyBridge(changed, "network link properties changed")
                }
            }

            override fun onLost(network: Network) {
                tracker.onLost(network)
                capsByNetwork.remove(network)
                linkPropsByNetwork.remove(network)
            }
        }
        runCatching { cm.registerDefaultNetworkCallback(cb) }
            .onSuccess { networkCallback = cb }
            .onFailure { Log.w(TAG, "could not watch the default network: $it") }
    }

    private fun stopNetworkWatch() {
        val cb = networkCallback ?: return
        networkCallback = null
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }
    }

    /**
     * Watch screen sleep/wake transitions so Doze-backed-off keepalives don't leave a stale socket
     * behind when the user wakes the phone.
     *
     * `ACTION_SCREEN_ON` / `ACTION_SCREEN_OFF` can only be received by dynamically registered
     * receivers. On screen-off we record the timestamp and re-arm the Doze-aware alarm; on
     * screen-on we reset idle backoff and immediately kick the tunnel if a Doze wake was skipped,
     * the screen slept past the NAT-expiry threshold, or the tunnel is not connected.
     */
    private fun startScreenWatch() {
        stopScreenWatch()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (!TunnelRepository.running.value) return
                when (intent.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        screenOffAtElapsedMs = SystemClock.elapsedRealtime()
                        scheduleKeepaliveAlarm(applicationContext)
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        val sleptMs = if (screenOffAtElapsedMs > 0L) {
                            (SystemClock.elapsedRealtime() - screenOffAtElapsedMs).coerceAtLeast(0L)
                        } else {
                            0L
                        }
                        screenOffAtElapsedMs = 0L
                        val hadSkipped = KeepalivePingReceiver.consumeSkippedDozeWake()
                        KeepalivePingReceiver.resetIdleState()
                        scheduleKeepaliveAlarm(applicationContext)
                        val connected = TunnelRepository.status.value?.state == ConnState.CONNECTED
                        if (KeepalivePolicy.shouldRecheckOnScreenWake(connected, hadSkipped, sleptMs)) {
                            Log.i(TAG, "screen wake re-check (connected=$connected, skipped=$hadSkipped, sleptMs=$sleptMs)")
                            val fp = currentActiveNetworkFingerprint()
                            runCatching {
                                if (fp != null) {
                                    bridge.notifyNetworkChange(fp.interfaceType, fp.gatewayHash, fp.hasV4, fp.hasV6)
                                } else {
                                    bridge.networkChanged()
                                }
                            }.onFailure { Log.w(TAG, "screen-wake notifyNetworkChange failed: $it") }
                        }
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        runCatching {
            ContextCompat.registerReceiver(applicationContext, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        }.onSuccess {
            screenReceiver = receiver
        }.onFailure {
            Log.w(TAG, "could not watch screen state: $it")
        }
    }

    private fun stopScreenWatch() {
        val receiver = screenReceiver ?: return
        screenReceiver = null
        screenOffAtElapsedMs = 0L
        runCatching { applicationContext.unregisterReceiver(receiver) }
    }

    /**
     * Resolve network-mode domain rules to `(ip, prefix)` routes through the tunnel. Blocking and
     * bounded (see [LeshiyBridge.resolveViaTunnel]); empty until the tunnel is up.
     */
    private fun resolveDomainRoutes(ctx: Context): Set<Pair<String, Int>> {
        if (!hasDomainRules(ctx)) return emptySet()
        val hosts = SplitStore(ctx).domains().map { it.removePrefix("*.") }.distinct()
        return runCatching { bridge.resolveViaTunnel(hosts, MAX_IPS_PER_DOMAIN.toUInt()) }
            .getOrDefault(emptyList())
            .mapTo(mutableSetOf()) { ip -> ip to if (':' in ip) 128 else 32 }
    }

    /** True when network-mode domain rules are active and worth resolving. */
    private fun hasDomainRules(ctx: Context): Boolean {
        val split = SplitStore(ctx)
        return split.kind() == SplitKind.NETWORK &&
            split.netMode() != PerAppMode.OFF &&
            split.domains().isNotEmpty()
    }

    /**
     * End the current session's engine and background work, leaving the service (and its
     * foreground notification) up. `bridge.stop()` can take up to its grace period, so it runs on
     * [bridgeDispatcher] — never on main, where it used to freeze the UI.
     */
    private fun teardownSession() {
        startJob?.cancel()
        startJob = null
        reconfigJob?.cancel()
        reconfigJob = null
        refreshJob?.cancel()
        refreshJob = null
        domainRoutesFor = emptyList()
        notifJob?.cancel()
        notifJob = null
        connectedSince = 0L
        stopScreenWatch()
        stopNetworkWatch()
        cancelKeepaliveAlarm(applicationContext)
        KeepalivePingReceiver.resetIdleState()
        stopBridge(bridge)
    }

    private fun stopTunnel() {
        sessionActive = false
        teardownSession()
        TunnelRepository.setRunning(false)
        LeshiyTileService.requestUpdate(applicationContext)
        LeshiyWidgetProvider.requestUpdate(applicationContext)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(lastStartId)
    }

    /**
     * Apply the active split-tunnel scheme to the Builder and return a structured
     * [RouteApplyReport] capturing every failed route/app call and OS split-tunnel limitation.
     *
     * App-based uses allow/disallow apps; network-based uses routes (include = route only these
     * CIDRs; exclude = full tunnel minus these, Android 13+). Our own app is always kept off the
     * tunnel to avoid a routing loop.
     *
     * IPv6: OFF by default IPv6 is left to the physical interface (goes direct). Android can't
     * carry v6 through the tunnel yet, so capturing it would black-hole every v6 site (e.g.
     * YouTube). Users who want strict no-leak can enable [AppPrefs.blockIpv6], which routes ::/0
     * into the tunnel in full-tunnel modes. Explicit v6 ranges in network-include are always routed.
     */
    private fun configureSplit(
        b: Builder,
        ctx: Context,
        domainRoutes: Set<Pair<String, Int>>,
    ): RouteApplyReport {
        val blockV6 = AppPrefs.blockIpv6(ctx)
        val api33ExcludeSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
        val alwaysOnLockdown = isAlwaysOnLockdownActive()
        val sink = object : VpnRouteSink {
            override fun addAddress(address: String, prefixLength: Int) {
                b.addAddress(address, prefixLength)
            }

            override fun addRoute(address: String, prefixLength: Int) {
                b.addRoute(address, prefixLength)
            }

            override fun excludeRoute(address: String, prefixLength: Int) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    b.excludeRoute(IpPrefix(InetAddresses.parseNumericAddress(address), prefixLength))
                } else {
                    throw UnsupportedOperationException("excludeRoute requires Android 13+ (API 33)")
                }
            }

            override fun addAllowedApplication(packageName: String) {
                b.addAllowedApplication(packageName)
            }

            override fun addDisallowedApplication(packageName: String) {
                b.addDisallowedApplication(packageName)
            }
        }
        return when (SplitStore(ctx).kind()) {
            SplitKind.NETWORK -> {
                val split = SplitStore(ctx)
                applyNetworkSplitRoutes(
                    sink = sink,
                    mode = split.netMode(),
                    cidrs = split.cidrs().mapNotNull { cidrParts(it) } + domainRoutes,
                    blockV6 = blockV6,
                    api33ExcludeSupported = api33ExcludeSupported,
                    selfPkg = ctx.packageName,
                    dnsServers = VPN_DNS_SERVERS,
                    alwaysOnLockdown = alwaysOnLockdown,
                )
            }
            SplitKind.APP -> {
                val store = PerAppStore(ctx)
                applyAppSplitRoutes(
                    sink = sink,
                    mode = store.mode(),
                    packages = store.packages(),
                    selfPkg = ctx.packageName,
                    blockV6 = blockV6,
                    isInstalled = { pkg ->
                        runCatching { ctx.packageManager.getApplicationInfo(pkg, 0) }.isSuccess
                    },
                    api33ExcludeSupported = api33ExcludeSupported,
                    alwaysOnLockdown = alwaysOnLockdown,
                )
            }
        }
    }

    /** True when Android Always-on "Block connections without VPN" (lockdown) is active (API 29+). */
    private fun isAlwaysOnLockdownActive(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            runCatching { isLockdownEnabled }.getOrDefault(false)

    /** Publish [report] to [TunnelRepository], optional diagnostic callback, logs, and UI warnings. */
    private fun publishRouteApplyReport(report: RouteApplyReport) {
        TunnelRepository.onRouteApplyReport(report)
        onRouteApplyReport?.invoke(report)
        if (report.hasActionableIssues) {
            val summary = report.diagnosticSummary()
            Log.w(TAG, "split-tunnel apply warning (applied=${report.appliedCount}): $summary")
            val s = stringsFor(LangState.lang.value)
            val msg = if (
                report.failedRoutes.isEmpty() &&
                report.failedApps.isEmpty() &&
                report.alwaysOnBlockWarning
            ) {
                s.alwaysOnLockdownWarning
            } else {
                s.routeApplyWarningFmt.format(summary)
            }
            UiEvents.emit(UiMessage(msg))
        }
    }

    override fun onRevoke() {
        // The system or another VPN app revoked our permission — tear down cleanly.
        stopTunnel()
    }

    override fun onDestroy() {
        stopScreenWatch()
        stopNetworkWatch()
        cancelKeepaliveAlarm(applicationContext)
        KeepalivePingReceiver.resetIdleState()
        stopBridge(bridge)
        TunnelRepository.setRunning(false)
        LeshiyTileService.requestUpdate(applicationContext)
        LeshiyWidgetProvider.requestUpdate(applicationContext)
        scope.cancel()
        super.onDestroy()
    }

    /** Display name of the active profile, or null when unnamed/absent. */
    private fun activeProfileName(): String? =
        runCatching {
            dev.leshiy.data.Profiles.manager(applicationContext)
                .list().firstOrNull { it.isActive }?.name
        }.getOrNull()?.takeIf { it.isNotBlank() }

    /**
     * The session's profile name, read once per start rather than on every notification tick —
     * and it is the profile the tunnel actually dialed, even if another is activated meanwhile.
     */
    @Volatile
    private var profileName: String? = null

    private val openAppIntent by lazy {
        PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private val stopIntent by lazy {
        PendingIntent.getService(
            this,
            1,
            Intent(this, LeshiyVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Leshiy VPN", NotificationManager.IMPORTANCE_LOW),
        )
    }

    private fun buildNotification(
        up: ULong = 0u,
        down: ULong = 0u,
        seconds: Long = -1L,
    ): Notification {
        val profileName = profileName
        val s = stringsFor(LangState.lang.value)
        // With live stats (seconds >= 0): profile name in the title, throughput + duration in the
        // text. Without (the initial foreground notification): the plain connected line.
        val title = if (seconds >= 0L) (profileName ?: "Leshiy") else "Leshiy"
        val text = if (seconds >= 0L) {
            "↓ ${formatBytes(down)}   ↑ ${formatBytes(up)}   ·   ${formatDuration(seconds)}"
        } else {
            profileName?.let { String.format(s.notifConnected, it) } ?: s.notifConnectedPlain
        }
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_qs_leshiy)
            .setContentIntent(openAppIntent)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_qs_leshiy),
                    s.notifDisconnect,
                    stopIntent,
                ).build(),
            )
            .setOngoing(true)
            .build()
    }

    companion object {
        const val EXTRA_URI = "uri"
        const val ACTION_STOP = "dev.leshiy.STOP"
        private const val ACTION_RECONFIGURE = "dev.leshiy.RECONFIGURE"
        private const val RECONFIGURE_DEBOUNCE_MS = 1500L

        /** Optional diagnostic hook invoked whenever split-tunnel routes/apps are applied. */
        @Volatile
        var onRouteApplyReport: ((RouteApplyReport) -> Unit)? = null

        /**
         * Push edited split-tunnel rules / IPv6 blocking into the running tunnel. No-op when the
         * tunnel is down — the next connect reads the rules anyway.
         */
        fun reconfigure(context: Context) {
            if (!TunnelRepository.running.value) return
            runCatching {
                context.startService(Intent(context, LeshiyVpnService::class.java).setAction(ACTION_RECONFIGURE))
            }.onFailure { Log.w(TAG, "could not apply the new rules live: $it") }
        }
        private const val CHANNEL_ID = "leshiy_vpn"
        private const val NOTIFICATION_ID = 1
        private const val TAG = "LeshiyVpnService"

        /** How often the ongoing notification's live up/down + duration refresh while connected. */
        private const val NOTIF_UPDATE_MS = 1000L

        /**
         * How often domain rules are re-resolved. Well above a typical DNS TTL (60–300s) on
         * purpose: chasing every rotation would re-establish the interface constantly, and each
         * re-establish breaks in-flight connections. Since the resolved set accumulates rather
         * than churns, a slow cadence still converges — it just takes longer to discover a large
         * CDN pool. Matches the desktop resolver's REFRESH.
         */
        private const val DOMAIN_REFRESH_MS = 30 * 60 * 1000L

        /** Retry gap while no domain rule has resolved yet (tunnel still settling, resolver slow). */
        private const val DOMAIN_RETRY_MS = 60 * 1000L

        /** Addresses taken per domain per resolution — a guard against a huge RRset. */
        private const val MAX_IPS_PER_DOMAIN = 8

        /**
         * Serialises every bridge start/stop, process-wide. Stop must stay off the main thread,
         * and a connect issued right after a disconnect must not overtake the stop — including
         * across service instances, since the native TUN-fd slot is process-global.
         */
        private val bridgeExecutor = Executors.newSingleThreadExecutor { r -> Thread(r, "leshiy-bridge") }
        private val bridgeDispatcher = bridgeExecutor.asCoroutineDispatcher()

        /** Not on the service scope: that is cancelled in onDestroy, and the stop must still run. */
        private fun stopBridge(bridge: LeshiyBridge) {
            bridgeExecutor.execute { bridge.stop() }
        }

        /**
         * Schedule the next sleep-keepalive alarm, if the user opted in (ADR-0031 + Doze hardening).
         *
         * The receiver sends nothing: waking the CPU is the whole job, because the mux's keepalive
         * is driven by the wall clock and fires on its first poll after any wake.
         *
         * When [allowWhileIdleWakeup] is true (short screen-off before overnight cap), uses
         * inexact `setAndAllowWhileIdle(ELAPSED_REALTIME_WAKEUP)` — no `SCHEDULE_EXACT_ALARM`
         * permission needed. When false (screen interactive, Deep Doze, Battery Saver, or overnight
         * idle), uses non-wakeup `AlarmManager.ELAPSED_REALTIME` so Android batches it into
         * maintenance windows without causing an overnight cellular-modem wake storm.
         *
         * Static so [KeepalivePingReceiver] can re-arm — allow-while-idle alarms are one-shot.
         */
        fun scheduleKeepaliveAlarm(
            context: Context,
            delayMs: Long? = null,
            allowWhileIdleWakeup: Boolean? = null,
        ) {
            if (!AppPrefs.sleepKeepalive(context)) return
            val am = context.getSystemService(AlarmManager::class.java) ?: return
            val (defaultDelay, defaultWakeup) = run {
                val pm = context.getSystemService(PowerManager::class.java)
                KeepalivePolicy.initialSchedule(
                    isInteractive = pm?.isInteractive ?: true,
                    isDeviceIdleMode = pm?.isDeviceIdleMode ?: false,
                    isPowerSaveMode = pm?.isPowerSaveMode ?: false,
                )
            }
            val effectiveDelay = (delayMs ?: defaultDelay).coerceAtLeast(KeepalivePolicy.INTERACTIVE_INTERVAL_MS)
            val effectiveWakeup = allowWhileIdleWakeup ?: defaultWakeup
            val triggerAt = SystemClock.elapsedRealtime() + effectiveDelay
            val pi = keepalivePendingIntent(context)
            runCatching {
                if (effectiveWakeup) {
                    am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
                } else {
                    am.set(AlarmManager.ELAPSED_REALTIME, triggerAt, pi)
                }
            }.onFailure { Log.w(TAG, "could not schedule the keepalive alarm: $it") }
        }

        fun cancelKeepaliveAlarm(context: Context) {
            runCatching {
                context
                    .getSystemService(AlarmManager::class.java)
                    ?.cancel(keepalivePendingIntent(context))
            }
        }

        private fun keepalivePendingIntent(context: Context): PendingIntent =
            PendingIntent.getBroadcast(
                context,
                0,
                Intent(context, KeepalivePingReceiver::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
    }
}
