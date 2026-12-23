package dev.leshiy

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import dev.leshiy.data.AppPrefs
import dev.leshiy.data.TunnelRepository
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Outcome of evaluating a keepalive alarm under the device's current power / Doze state.
 */
data class KeepaliveDecision(
    /** True when the receiver should briefly hold CPU awake for the mux's wall-clock keepalive poll. */
    val performWakeHold: Boolean,
    /** Delay until the next scheduled keepalive alarm. */
    val nextIntervalMs: Long,
    /**
     * True to arm `AlarmManager.setAndAllowWhileIdle(ELAPSED_REALTIME_WAKEUP, ...)`; false to use
     * an inexact non-wakeup `AlarmManager.ELAPSED_REALTIME` alarm so Android batches it with Doze
     * maintenance windows instead of waking the cellular modem overnight.
     */
    val allowWhileIdleWakeup: Boolean,
)

/**
 * Pure, Doze-aware keepalive policy (unit-tested off-device).
 *
 * Prevents overnight modem wake storms when `PowerManager.isInteractive == false`, in Deep Doze,
 * or under Battery Saver, while preserving immediate tunnel re-check on screen wake and network
 * transitions (see [shouldRecheckOnScreenWake]).
 */
object KeepalivePolicy {
    /** Baseline interval while the screen is interactive (non-wakeup; CPU is already awake). */
    const val INTERACTIVE_INTERVAL_MS = 9 * 60 * 1000L

    /** Backed-off interval while the screen is off (`isInteractive == false`), before overnight cap. */
    const val SCREEN_OFF_INTERVAL_MS = 20 * 60 * 1000L

    /** Long non-wakeup interval in Deep Doze, Battery Saver, or extended overnight sleep. */
    const val DOZE_INTERVAL_MS = 45 * 60 * 1000L

    /** Minimum gap between CPU wake-holds to guard against duplicate/coalesced alarm bursts. */
    const val MIN_WAKE_GAP_MS = 8 * 60 * 1000L

    /**
     * Maximum active modem wake-holds allowed during an unbroken screen-off stretch before
     * deferring to non-wakeup Doze maintenance windows (~40 min of untouched sleep).
     */
    const val MAX_SCREEN_OFF_WAKES = 2

    /** Screen-off duration beyond which carrier NAT or idle timers may have dropped the socket. */
    const val SCREEN_WAKE_RECHECK_THRESHOLD_MS = 5 * 60 * 1000L

    /**
     * Decide whether to execute a wake-hold for this alarm fire and how to schedule the next one.
     */
    fun evaluate(
        isInteractive: Boolean,
        isDeviceIdleMode: Boolean,
        isPowerSaveMode: Boolean,
        elapsedSinceLastWakeMs: Long,
        consecutiveIdleWakes: Int,
    ): KeepaliveDecision {
        // Screen ON: CPU and tokio timers are already running — no wakelock hold needed.
        if (isInteractive) {
            return KeepaliveDecision(
                performWakeHold = false,
                nextIntervalMs = INTERACTIVE_INTERVAL_MS,
                allowWhileIdleWakeup = false,
            )
        }

        // Deep Doze or Battery Saver: skip wake-hold and defer to non-wakeup Doze windows.
        if (isDeviceIdleMode || isPowerSaveMode) {
            return KeepaliveDecision(
                performWakeHold = false,
                nextIntervalMs = DOZE_INTERVAL_MS,
                allowWhileIdleWakeup = false,
            )
        }

        // Extended untouched screen-off (overnight sleep): stop active wakeups.
        if (consecutiveIdleWakes >= MAX_SCREEN_OFF_WAKES) {
            return KeepaliveDecision(
                performWakeHold = false,
                nextIntervalMs = DOZE_INTERVAL_MS,
                allowWhileIdleWakeup = false,
            )
        }

        // Rate-limit guard against duplicate/coalesced alarms causing a wake storm.
        if (elapsedSinceLastWakeMs in 0 until MIN_WAKE_GAP_MS) {
            return KeepaliveDecision(
                performWakeHold = false,
                nextIntervalMs = SCREEN_OFF_INTERVAL_MS,
                allowWhileIdleWakeup = true,
            )
        }

        // Gentle backed-off wake during brief screen-off; once cap is reached, switch to non-wakeup Doze.
        val nextWakes = consecutiveIdleWakes + 1
        val allowNextWakeup = nextWakes < MAX_SCREEN_OFF_WAKES
        return KeepaliveDecision(
            performWakeHold = true,
            nextIntervalMs = if (allowNextWakeup) SCREEN_OFF_INTERVAL_MS else DOZE_INTERVAL_MS,
            allowWhileIdleWakeup = allowNextWakeup,
        )
    }

    /**
     * Initial alarm `(delayMs, allowWhileIdleWakeup)` when arming outside an alarm fire (tunnel
     * start, toggle enable, or screen state change).
     */
    fun initialSchedule(
        isInteractive: Boolean,
        isDeviceIdleMode: Boolean,
        isPowerSaveMode: Boolean,
    ): Pair<Long, Boolean> = when {
        isInteractive -> INTERACTIVE_INTERVAL_MS to false
        isDeviceIdleMode || isPowerSaveMode -> DOZE_INTERVAL_MS to false
        else -> SCREEN_OFF_INTERVAL_MS to true
    }

    /**
     * Whether waking the screen should immediately kick the tunnel's reconnect supervisor.
     *
     * Re-checks immediately if the tunnel is not connected, if keepalive wakes were skipped in
     * Doze, or after a long screen-off sleep where carrier NAT mappings may have timed out —
     * while avoiding disruptive re-dials on brief screen lock/unlock cycles.
     */
    fun shouldRecheckOnScreenWake(
        isConnected: Boolean,
        hadSkippedDozeWake: Boolean,
        screenOffDurationMs: Long,
    ): Boolean = !isConnected || hadSkippedDozeWake || screenOffDurationMs >= SCREEN_WAKE_RECHECK_THRESHOLD_MS
}

/**
 * Wakes the CPU periodically (with Doze-aware backoff) so the tunnel's keepalive can fire during
 * brief sleep without causing an overnight cellular-modem wake storm (ADR-0031 + AEGIS hardening).
 * Scheduled by [LeshiyVpnService] only when the user opts in.
 *
 * It sends nothing itself. The mux decides when to ping from the **wall clock**, not a monotonic
 * timer — a `sleep(15s)` is frozen mid-count by suspend and would need 15 seconds of *awake* time
 * after waking. When [KeepalivePolicy.evaluate] allows a wake-hold, `goAsync` holds the CPU just
 * long enough for that poll to run; in Deep Doze, Battery Saver, or overnight idle it skips the
 * hold and defers to non-wakeup maintenance windows until screen wake or network change.
 */
class KeepalivePingReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        // The alarm outlives a stopped tunnel if teardown was skipped (crash, force-stop). Don't
        // hold the CPU for a tunnel that isn't there, and don't re-arm.
        if (!TunnelRepository.running.value || !AppPrefs.sleepKeepalive(context)) {
            resetIdleState()
            LeshiyVpnService.cancelKeepaliveAlarm(context)
            return
        }

        val pm = context.getSystemService(PowerManager::class.java)
        val isInteractive = pm?.isInteractive ?: true
        val isDeviceIdle = pm?.isDeviceIdleMode ?: false
        val isPowerSave = pm?.isPowerSaveMode ?: false

        val now = SystemClock.elapsedRealtime()
        val prevWake = lastWakeElapsedMs.get()
        val elapsedSinceLastWake = if (prevWake == 0L) Long.MAX_VALUE else (now - prevWake).coerceAtLeast(0L)
        if (isInteractive) consecutiveIdleWakes.set(0)

        val decision = KeepalivePolicy.evaluate(
            isInteractive = isInteractive,
            isDeviceIdleMode = isDeviceIdle,
            isPowerSaveMode = isPowerSave,
            elapsedSinceLastWakeMs = elapsedSinceLastWake,
            consecutiveIdleWakes = consecutiveIdleWakes.get(),
        )

        if (!decision.performWakeHold) {
            if (!isInteractive) {
                skippedDozeWake.set(true)
            }
            LeshiyVpnService.scheduleKeepaliveAlarm(
                context = context,
                delayMs = decision.nextIntervalMs,
                allowWhileIdleWakeup = decision.allowWhileIdleWakeup,
            )
            return
        }

        lastWakeElapsedMs.set(now)
        consecutiveIdleWakes.incrementAndGet()

        val result = goAsync()
        Thread {
            try {
                // Long enough for the mux's wall-clock keepalive poll to run and send.
                Thread.sleep(HOLD_MS)
            } catch (e: InterruptedException) {
                Log.w(TAG, "keepalive hold interrupted: $e")
                Thread.currentThread().interrupt()
            } finally {
                // Re-arm with Doze-aware interval and wakeup flag before releasing.
                LeshiyVpnService.scheduleKeepaliveAlarm(
                    context = context,
                    delayMs = decision.nextIntervalMs,
                    allowWhileIdleWakeup = decision.allowWhileIdleWakeup,
                )
                result.finish()
            }
        }.start()
    }

    companion object {
        private const val TAG = "LeshiyKeepalive"

        /** How long to hold the CPU so the wall-clock keepalive poll gets a turn. */
        private const val HOLD_MS = 2_000L

        private val lastWakeElapsedMs = AtomicLong(0L)
        private val consecutiveIdleWakes = AtomicInteger(0)
        private val skippedDozeWake = AtomicBoolean(false)

        /** Reset idle backoff counters (called on screen wake, network change, and session start/stop). */
        fun resetIdleState() {
            lastWakeElapsedMs.set(0L)
            consecutiveIdleWakes.set(0)
            skippedDozeWake.set(false)
        }

        /** Return whether a keepalive wake was skipped while sleeping, and clear the flag. */
        fun consumeSkippedDozeWake(): Boolean = skippedDozeWake.getAndSet(false)
    }
}
