package dev.leshiy.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.leshiy.LeshiyVpnService
import dev.leshiy.data.PerAppMode
import dev.leshiy.data.PerAppRuleStore
import dev.leshiy.data.PerAppStore
import dev.leshiy.data.RuPresetApps
import dev.leshiy.data.SplitKind
import dev.leshiy.data.SplitStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class AppRow(val pkg: String, val label: String, val checked: Boolean)

/** Exact snapshot of per-app split-tunnel rules captured prior to applying a preset (for 1-tap undo). */
data class SplitSnapshot(
    val mode: PerAppMode,
    val packages: Set<String>,
)

/**
 * Dry-run preview of applying [RuPresetApps] before mutating the user's split-tunnel rules.
 *
 * Flags [willSwitchFromIncludeToExclude] whenever the current mode is [PerAppMode.INCLUDE] so the
 * UI can warn the user instead of silently inverting split-tunnel semantics.
 */
data class PresetPreviewState(
    val willSwitchFromIncludeToExclude: Boolean,
    val packagesToAdd: List<String>,
    val alreadyPresentCount: Int,
    val previousIncludedCount: Int = 0,
)

/** Summary returned by [AppsViewModel.applyRuPreset] / [AppsViewModel.applyRuAntiBanPreset]. */
data class RuPresetResult(
    val added: Int,
    val totalPresetExcluded: Int,
    val switchedFromIncludeToExclude: Boolean = false,
    val canUndo: Boolean = true,
)

/**
 * Pure, JVM-testable state controller for per-app split-tunnel rules, RU anti-ban preset preview,
 * and 1-tap undo. Shared by [AppsViewModel] and off-device unit tests.
 */
class AppsSplitController(
    private val store: PerAppRuleStore,
    private val onRulesChanged: () -> Unit = {},
) {
    private val _mode = MutableStateFlow(store.mode())
    val mode: StateFlow<PerAppMode> = _mode.asStateFlow()

    private val _apps = MutableStateFlow<List<AppRow>>(emptyList())
    val apps: StateFlow<List<AppRow>> = _apps.asStateFlow()

    private val _presetPreview = MutableStateFlow<PresetPreviewState?>(null)
    val presetPreview: StateFlow<PresetPreviewState?> = _presetPreview.asStateFlow()

    private val _previousSnapshot = MutableStateFlow<SplitSnapshot?>(null)
    val previousSnapshot: StateFlow<SplitSnapshot?> = _previousSnapshot.asStateFlow()

    private val _lastPresetResult = MutableStateFlow<RuPresetResult?>(null)
    val lastPresetResult: StateFlow<RuPresetResult?> = _lastPresetResult.asStateFlow()

    /** Populate the loaded launcher app rows and sync checkbox state with [store]. */
    fun setLoadedApps(rows: List<AppRow>) {
        val checked = store.packages()
        _apps.value = rows.map { it.copy(checked = it.pkg in checked) }
    }

    fun setMode(m: PerAppMode) {
        store.setMode(m)
        _mode.value = m
        _presetPreview.value = null
        _lastPresetResult.value = null
        onRulesChanged()
    }

    fun toggle(pkg: String) {
        store.toggle(pkg)
        val checked = pkg in store.packages()
        _apps.update { rows -> rows.map { if (it.pkg == pkg) it.copy(checked = checked) else it } }
        if (store.mode() != PerAppMode.OFF) onRulesChanged()
    }

    /**
     * Compute a non-destructive preview of applying [RuPresetApps], updating [presetPreview].
     *
     * Does NOT mutate [store] or live VPN rules. When currently in [PerAppMode.INCLUDE],
     * [PresetPreviewState.willSwitchFromIncludeToExclude] is true so the caller can confirm
     * before switching semantics to [PerAppMode.EXCLUDE].
     */
    fun previewRuPreset(installedOverride: Set<String>? = null): PresetPreviewState {
        val currentMode = store.mode()
        val currentPackages = store.packages()
        val installed = installedOverride ?: _apps.value.mapTo(HashSet()) { it.pkg }.takeIf { it.isNotEmpty() }
        val candidates = if (installed == null) {
            RuPresetApps.entries.map { it.packageId }
        } else {
            RuPresetApps.entries.map { it.packageId }.filter { it in installed }
        }

        val willSwitch = currentMode == PerAppMode.INCLUDE
        val effectiveExisting = if (willSwitch) emptySet() else currentPackages
        val packagesToAdd = candidates.filter { it !in effectiveExisting }
        val alreadyPresentCount = candidates.size - packagesToAdd.size

        val preview = PresetPreviewState(
            willSwitchFromIncludeToExclude = willSwitch,
            packagesToAdd = packagesToAdd,
            alreadyPresentCount = alreadyPresentCount,
            previousIncludedCount = if (willSwitch) currentPackages.size else 0,
        )
        _presetPreview.value = preview
        return preview
    }

    /** Dismiss any pending [presetPreview] without changing rules. */
    fun dismissPresetPreview() {
        _presetPreview.value = null
    }

    /**
     * Apply the RU anti-ban preset: saves the exact prior [SplitSnapshot] for 1-tap undo via
     * [undoLastPreset], switches per-app split tunneling to [PerAppMode.EXCLUDE], and merges
     * installed Russian banks, gov portals, marketplaces, and domestic apps into exclusions.
     *
     * When switching from [PerAppMode.INCLUDE], previously-included packages are NOT carried over
     * as exclusions (otherwise tunnelled foreign apps would suddenly bypass the VPN), and the
     * returned [RuPresetResult.switchedFromIncludeToExclude] flag is set so the UI surfaces a
     * clear mode-change warning plus an Undo action.
     */
    fun applyRuPreset(installedOverride: Set<String>? = null): RuPresetResult {
        val prevMode = store.mode()
        val prevPackages = LinkedHashSet(store.packages())
        val snapshot = SplitSnapshot(mode = prevMode, packages = prevPackages)
        _previousSnapshot.value = snapshot

        val installed = installedOverride ?: _apps.value.mapTo(HashSet()) { it.pkg }.takeIf { it.isNotEmpty() }
        val switchedFromInclude = prevMode == PerAppMode.INCLUDE
        val existing = if (switchedFromInclude) emptySet() else prevPackages
        val next = RuPresetApps.mergeIntoExclusions(existing, installed)

        store.setRules(PerAppMode.EXCLUDE, next)
        _mode.value = PerAppMode.EXCLUDE
        _presetPreview.value = null
        _apps.update { rows -> rows.map { it.copy(checked = it.pkg in next) } }
        onRulesChanged()

        val result = RuPresetResult(
            added = (next - existing).size,
            totalPresetExcluded = next.count { it in RuPresetApps.allPackages },
            switchedFromIncludeToExclude = switchedFromInclude,
            canUndo = true,
        )
        _lastPresetResult.value = result
        return result
    }

    /**
     * Restore the exact per-app mode and package set saved prior to the last [applyRuPreset] call.
     * Returns the restored [SplitSnapshot], or null if no preset undo is available.
     */
    fun undoLastPreset(): SplitSnapshot? {
        val snapshot = _previousSnapshot.value ?: return null
        store.setRules(snapshot.mode, snapshot.packages)
        _previousSnapshot.value = null
        _presetPreview.value = null
        _lastPresetResult.value = null
        _mode.value = snapshot.mode
        _apps.update { rows -> rows.map { it.copy(checked = it.pkg in snapshot.packages) } }
        onRulesChanged()
        return snapshot
    }
}

class AppsViewModel(app: Application) : AndroidViewModel(app) {
    private val controller = AppsSplitController(PerAppStore(app)) { applyLive() }

    val mode: StateFlow<PerAppMode> = controller.mode
    val apps: StateFlow<List<AppRow>> = controller.apps
    val presetPreview: StateFlow<PresetPreviewState?> = controller.presetPreview
    val previousSnapshot: StateFlow<SplitSnapshot?> = controller.previousSnapshot
    val lastPresetResult: StateFlow<RuPresetResult?> = controller.lastPresetResult

    init {
        load()
    }

    private fun load() = viewModelScope.launch {
        val self = getApplication<Application>().packageName
        val pm = getApplication<Application>().packageManager
        val rows = withContext(Dispatchers.IO) {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            pm.queryIntentActivities(intent, 0)
                .map { it.activityInfo.packageName }
                .distinct()
                .filter { it != self }
                .mapNotNull { pkg ->
                    runCatching {
                        AppRow(
                            pkg = pkg,
                            label = pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString(),
                            checked = false,
                        )
                    }.getOrNull()
                }
                .sortedBy { it.label.lowercase() }
        }
        // Read the rules only now, so a toggle made while the list was loading is not lost.
        controller.setLoadedApps(rows)
    }

    fun setMode(m: PerAppMode) = controller.setMode(m)

    /**
     * Flip one app's box in place. Re-querying every installed app per tap was slow, and
     * overlapping reloads could land out of order and show a stale checkbox.
     */
    fun toggle(pkg: String) = controller.toggle(pkg)

    /** Dry-run preview of applying [RuPresetApps], flagging any `INCLUDE -> EXCLUDE` switch. */
    fun previewRuPreset(): PresetPreviewState = controller.previewRuPreset()

    /** Dismiss any active preset confirmation preview without changing rules. */
    fun dismissPresetPreview() = controller.dismissPresetPreview()

    /** Apply the RU anti-ban preset, saving [previousSnapshot] first for 1-tap undo. */
    fun applyRuPreset(): RuPresetResult = controller.applyRuPreset()

    /** Alias retained for callers expecting the original method name. */
    fun applyRuAntiBanPreset(): RuPresetResult = applyRuPreset()

    /** Restore the exact mode and package set from before the last preset application. */
    fun undoLastPreset(): SplitSnapshot? = controller.undoLastPreset()

    /** App rules only shape the tunnel while the app scheme is the active one. */
    private fun applyLive() {
        if (SplitStore(getApplication()).kind() == SplitKind.APP) LeshiyVpnService.reconfigure(getApplication())
    }
}
