package dev.leshiy

import dev.leshiy.data.PerAppMode
import dev.leshiy.data.PerAppRuleStore
import dev.leshiy.data.RuPresetApps
import dev.leshiy.ui.AppRow
import dev.leshiy.ui.AppsSplitController
import dev.leshiy.ui.SplitSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for Stage 10.2 RU Anti-ban preset preview warning and 1-tap undo ([AppsSplitController]).
 */
class AppsPresetUndoTest {

    private class FakePerAppRuleStore(
        initialMode: PerAppMode = PerAppMode.OFF,
        initialPackages: Set<String> = emptySet(),
    ) : PerAppRuleStore {
        private var currentMode = initialMode
        private var currentPackages = LinkedHashSet(initialPackages)

        override fun mode(): PerAppMode = currentMode
        override fun packages(): Set<String> = LinkedHashSet(currentPackages)

        override fun setMode(m: PerAppMode) {
            currentMode = m
        }

        override fun toggle(pkg: String) {
            if (!currentPackages.add(pkg)) currentPackages.remove(pkg)
        }

        override fun setRules(mode: PerAppMode, packages: Set<String>) {
            currentMode = mode
            currentPackages = LinkedHashSet(packages)
        }
    }

    private fun sampleInstalledRows(): List<AppRow> = listOf(
        AppRow("org.telegram.messenger", "Telegram", checked = false),
        AppRow("com.google.android.youtube", "YouTube", checked = false),
        AppRow("ru.sberbankmobile", "SberBank", checked = false),
        AppRow("ru.rostel", "Gosuslugi", checked = false),
        AppRow("ru.ozon.app.android", "Ozon", checked = false),
        AppRow("com.custom.local", "Custom Local", checked = false),
    )

    @Test
    fun previewRuPreset_warns_when_currently_in_include_mode_without_mutating_rules() {
        val originalPkgs = setOf("org.telegram.messenger", "com.google.android.youtube")
        val store = FakePerAppRuleStore(PerAppMode.INCLUDE, originalPkgs)
        var liveApplyCount = 0
        val controller = AppsSplitController(store) { liveApplyCount++ }
        controller.setLoadedApps(sampleInstalledRows())

        val preview = controller.previewRuPreset()

        assertTrue("must warn about INCLUDE -> EXCLUDE switch", preview.willSwitchFromIncludeToExclude)
        assertEquals(
            listOf("ru.sberbankmobile", "ru.rostel", "ru.ozon.app.android"),
            preview.packagesToAdd,
        )
        assertEquals(0, preview.alreadyPresentCount)
        assertEquals(2, preview.previousIncludedCount)
        assertEquals(preview, controller.presetPreview.value)

        // Dry run must NOT mutate store, mode, or live VPN rules.
        assertEquals(PerAppMode.INCLUDE, store.mode())
        assertEquals(originalPkgs, store.packages())
        assertEquals(PerAppMode.INCLUDE, controller.mode.value)
        assertEquals(0, liveApplyCount)
        assertNull(controller.previousSnapshot.value)
    }

    @Test
    fun previewRuPreset_in_exclude_mode_counts_already_present_and_does_not_warn_switch() {
        val store = FakePerAppRuleStore(
            PerAppMode.EXCLUDE,
            setOf("com.custom.local", "ru.sberbankmobile"),
        )
        val controller = AppsSplitController(store)
        controller.setLoadedApps(sampleInstalledRows())

        val preview = controller.previewRuPreset()

        assertFalse(preview.willSwitchFromIncludeToExclude)
        assertEquals(listOf("ru.rostel", "ru.ozon.app.android"), preview.packagesToAdd)
        assertEquals(1, preview.alreadyPresentCount)
        assertEquals(0, preview.previousIncludedCount)
    }

    @Test
    fun applyRuPreset_from_include_mode_and_undoLastPreset_restores_exact_prior_include_state() {
        val originalPkgs = setOf("org.telegram.messenger", "com.google.android.youtube")
        val store = FakePerAppRuleStore(PerAppMode.INCLUDE, originalPkgs)
        var liveApplyCount = 0
        val controller = AppsSplitController(store) { liveApplyCount++ }
        controller.setLoadedApps(sampleInstalledRows())

        // Apply directly (even without calling preview first): must save snapshot + flag mode switch.
        val result = controller.applyRuPreset()

        assertTrue(result.switchedFromIncludeToExclude)
        assertTrue(result.canUndo)
        assertEquals(3, result.added)
        assertEquals(3, result.totalPresetExcluded)
        assertEquals(PerAppMode.EXCLUDE, controller.mode.value)
        assertEquals(PerAppMode.EXCLUDE, store.mode())
        assertEquals(
            setOf("ru.sberbankmobile", "ru.rostel", "ru.ozon.app.android"),
            store.packages(),
        )
        // Foreign included apps must NOT be carried over into exclusions.
        assertFalse("org.telegram.messenger" in store.packages())
        assertFalse("com.google.android.youtube" in store.packages())
        assertEquals(SplitSnapshot(PerAppMode.INCLUDE, originalPkgs), controller.previousSnapshot.value)
        assertEquals(1, liveApplyCount)

        // Checkboxes reflect EXCLUDE set before undo.
        val checkedAfterApply = controller.apps.value.filter { it.checked }.map { it.pkg }.toSet()
        assertEquals(setOf("ru.sberbankmobile", "ru.rostel", "ru.ozon.app.android"), checkedAfterApply)

        // 1-tap Undo restores exact prior INCLUDE mode and exact package list.
        val restored = controller.undoLastPreset()
        assertNotNull(restored)
        assertEquals(SplitSnapshot(PerAppMode.INCLUDE, originalPkgs), restored)
        assertEquals(PerAppMode.INCLUDE, controller.mode.value)
        assertEquals(PerAppMode.INCLUDE, store.mode())
        assertEquals(originalPkgs, store.packages())
        assertNull(controller.previousSnapshot.value)
        assertNull(controller.lastPresetResult.value)
        assertEquals(2, liveApplyCount)

        // Checkboxes match restored INCLUDE set exactly.
        val checkedAfterUndo = controller.apps.value.filter { it.checked }.map { it.pkg }.toSet()
        assertEquals(originalPkgs, checkedAfterUndo)

        // Second undo is a safe no-op.
        assertNull(controller.undoLastPreset())
        assertEquals(2, liveApplyCount)
    }

    @Test
    fun applyRuPreset_from_exclude_preserves_custom_exclusions_and_undo_restores_prior_set() {
        val originalPkgs = setOf("com.custom.local", "ru.sberbankmobile")
        val store = FakePerAppRuleStore(PerAppMode.EXCLUDE, originalPkgs)
        val controller = AppsSplitController(store)
        controller.setLoadedApps(sampleInstalledRows())

        val result = controller.applyRuPreset()
        assertFalse(result.switchedFromIncludeToExclude)
        assertEquals(2, result.added)
        assertEquals(3, result.totalPresetExcluded)
        assertEquals(
            setOf("com.custom.local", "ru.sberbankmobile", "ru.rostel", "ru.ozon.app.android"),
            store.packages(),
        )

        val restored = controller.undoLastPreset()
        assertEquals(SplitSnapshot(PerAppMode.EXCLUDE, originalPkgs), restored)
        assertEquals(PerAppMode.EXCLUDE, store.mode())
        assertEquals(originalPkgs, store.packages())
    }

    @Test
    fun applyRuPreset_from_off_without_loaded_apps_falls_back_to_full_preset_and_is_undoable() {
        val store = FakePerAppRuleStore(PerAppMode.OFF, emptySet())
        val controller = AppsSplitController(store)

        val result = controller.applyRuPreset()
        assertFalse(result.switchedFromIncludeToExclude)
        assertEquals(RuPresetApps.allPackages.size, result.added)
        assertEquals(RuPresetApps.allPackages, store.packages())

        val restored = controller.undoLastPreset()
        assertEquals(SplitSnapshot(PerAppMode.OFF, emptySet()), restored)
        assertEquals(PerAppMode.OFF, store.mode())
        assertTrue(store.packages().isEmpty())
    }
}
