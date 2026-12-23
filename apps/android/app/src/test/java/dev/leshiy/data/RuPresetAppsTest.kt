package dev.leshiy.data

import dev.leshiy.KeepalivePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuPresetAppsTest {

    @Test
    fun preset_packages_are_unique_and_non_empty() {
        val raw = RuPresetApps.entries.map { it.packageId }
        assertTrue("preset must cover 30+ major RU apps", raw.size >= 35)
        assertEquals("duplicate package IDs in RuPresetApps.entries", raw.distinct().size, raw.size)
        assertEquals(raw.size, RuPresetApps.allPackages.size)
    }

    @Test
    fun preset_package_ids_have_valid_android_format() {
        for (pkg in RuPresetApps.allPackages) {
            assertTrue("invalid Android package ID: $pkg", RuPresetApps.isValidPackageId(pkg))
        }
        assertFalse(RuPresetApps.isValidPackageId(""))
        assertFalse(RuPresetApps.isValidPackageId("singleword"))
        assertFalse(RuPresetApps.isValidPackageId("ru.123bad"))
        assertFalse(RuPresetApps.isValidPackageId("ru.bad..pkg"))
        assertFalse(RuPresetApps.isValidPackageId("ru.has space"))
        assertFalse(RuPresetApps.isValidPackageId("ru.has-dash"))
    }

    @Test
    fun every_category_is_populated_and_matches_all_packages() {
        val flattened = mutableListOf<String>()
        for (cat in RuPresetApps.Category.entries) {
            val pkgs = RuPresetApps.byCategory[cat].orEmpty()
            assertTrue("category $cat should not be empty", pkgs.isNotEmpty())
            flattened.addAll(pkgs)
        }
        assertEquals(RuPresetApps.allPackages, flattened.toSet())
    }

    @Test
    fun preset_contains_key_ru_banks_gov_marketplaces_and_carriers() {
        val expected = listOf(
            "ru.sberbankmobile",
            "com.idamob.tinkoff.android",
            "ru.alfabank.mobile.android",
            "ru.vtb24.mobilebanking.android",
            "ru.gazprombank.android.mobilebank.app",
            "ru.raiffeisennews",
            "ru.sovcomcard.halva.v1",
            "ru.ozon.fintech.finance",
            "ru.rostel",
            "ru.gosuslugi.auto",
            "ru.fns.lkfl",
            "ru.sitesoft.fssp",
            "ru.mos.app",
            "ru.ozon.app.android",
            "com.wildberries.ru",
            "com.avito.android",
            "ru.yandex.taxi",
            "ru.beru.android",
            "ru.yandex.yandexmaps",
            "ru.yandex.yandexnavi",
            "ru.foodfox.client",
            "ru.yandex.music",
            "com.yandex.browser",
            "ru.dublgis.dgismobile",
            "ru.vkusvill",
            "ru.pyaterochka.app.browser",
            "ru.tander.magnit",
            "com.vkontakte.android",
            "com.vk.vkvideo",
            "ru.oneme.app",
            "ru.ok.android",
            "ru.rutube.app",
            "ru.vk.store",
            "ru.kinopoisk",
            "com.octopod.russianpost.client.android",
            "ru.rzd.pass",
            "ru.mts.mymts",
            "ru.megafon.mlk",
            "ru.beeline.services",
            "ru.tele2.mytele2",
        )
        for (pkg in expected) {
            assertTrue("missing expected RU preset package: $pkg", pkg in RuPresetApps.allPackages)
        }
    }

    @Test
    fun mergeIntoExclusions_without_installed_filter_adds_all_and_preserves_existing() {
        val existing = setOf("com.custom.localapp", "ru.sberbankmobile")
        val merged = RuPresetApps.mergeIntoExclusions(existing)
        assertTrue(merged.containsAll(existing))
        assertTrue(merged.containsAll(RuPresetApps.allPackages))
        assertEquals(RuPresetApps.allPackages.size + 1, merged.size)
    }

    @Test
    fun mergeIntoExclusions_with_installed_filter_adds_only_installed_preset_apps() {
        val existing = setOf("com.custom.localapp")
        val installed = setOf(
            "ru.sberbankmobile",
            "ru.rostel",
            "org.telegram.messenger", // non-preset: must NOT be excluded
            "com.google.android.youtube", // non-preset: must NOT be excluded
        )
        val merged = RuPresetApps.mergeIntoExclusions(existing, installed)
        assertEquals(setOf("com.custom.localapp", "ru.sberbankmobile", "ru.rostel"), merged)
    }

    @Test
    fun mergeIntoExclusions_with_empty_installed_keeps_existing_unchanged() {
        val existing = setOf("com.custom.localapp")
        assertEquals(existing, RuPresetApps.mergeIntoExclusions(existing, emptySet()))
    }

    @Test
    fun mergeIntoExclusions_is_idempotent() {
        val existing = setOf("com.custom.localapp")
        val installed = setOf("ru.sberbankmobile", "ru.ozon.app.android", "com.vkontakte.android")

        val onceFiltered = RuPresetApps.mergeIntoExclusions(existing, installed)
        val twiceFiltered = RuPresetApps.mergeIntoExclusions(onceFiltered, installed)
        assertEquals(onceFiltered, twiceFiltered)

        val onceAll = RuPresetApps.mergeIntoExclusions(existing, null)
        val twiceAll = RuPresetApps.mergeIntoExclusions(onceAll, null)
        assertEquals(onceAll, twiceAll)
    }

    @Test
    fun excluded_ru_apps_are_disallowed_on_vpn_builder_plan() {
        val installed = setOf("ru.sberbankmobile", "ru.rostel", "org.telegram.messenger")
        val excluded = RuPresetApps.mergeIntoExclusions(emptySet(), installed)
        val plan = perAppPlan(PerAppMode.EXCLUDE, excluded, selfPkg = "dev.leshiy") { it in installed }
        assertTrue(plan.allowed.isEmpty())
        assertTrue(plan.disallowed.containsAll(listOf("ru.sberbankmobile", "ru.rostel", "dev.leshiy")))
        assertFalse("org.telegram.messenger" in plan.disallowed)
    }

    @Test
    fun tunnel_mtu_default_and_clamp_bounds_are_safe() {
        assertEquals(1340, DEFAULT_TUNNEL_MTU)
        assertEquals(1280, MIN_TUNNEL_MTU)
        assertEquals(1420, MAX_TUNNEL_MTU)
        assertTrue(DEFAULT_TUNNEL_MTU in MIN_TUNNEL_MTU..MAX_TUNNEL_MTU)

        assertEquals(MIN_TUNNEL_MTU, clampTunnelMtu(-100))
        assertEquals(MIN_TUNNEL_MTU, clampTunnelMtu(0))
        assertEquals(MIN_TUNNEL_MTU, clampTunnelMtu(1279))
        assertEquals(1280, clampTunnelMtu(1280))
        assertEquals(1340, clampTunnelMtu(1340))
        assertEquals(1400, clampTunnelMtu(1400))
        assertEquals(1420, clampTunnelMtu(1420))
        assertEquals(MAX_TUNNEL_MTU, clampTunnelMtu(1421))
        assertEquals(MAX_TUNNEL_MTU, clampTunnelMtu(1500))
    }

    @Test
    fun tunnel_dns_uses_resilient_resolvers_routed_inside_tunnel() {
        assertEquals("9.9.9.9", VPN_DNS)
        assertTrue("expected primary + fallback DNS servers", VPN_DNS_SERVERS.size >= 2)
        assertEquals(VPN_DNS_SERVERS.distinct().size, VPN_DNS_SERVERS.size)
        for (dns in VPN_DNS_SERVERS) {
            val parts = cidrParts(dns)
            assertTrue("invalid DNS IP literal: $dns", parts != null && parts.second == 32)
        }

        val plan = netRoutePlan(
            mode = PerAppMode.INCLUDE,
            cidrs = listOf("10.0.0.0" to 8),
            blockV6 = false,
            canExclude = true,
            dnsServers = VPN_DNS_SERVERS,
        )
        for (dns in VPN_DNS_SERVERS) {
            assertTrue("DNS $dns must be routed inside tunnel in INCLUDE mode", (dns to 32) in plan.routes)
        }
    }

    @Test
    fun keepalive_policy_prevents_overnight_doze_wake_storms() {
        // Screen ON: CPU is already awake, skip wakelock hold and use non-wakeup alarm.
        val interactive = KeepalivePolicy.evaluate(
            isInteractive = true,
            isDeviceIdleMode = false,
            isPowerSaveMode = false,
            elapsedSinceLastWakeMs = Long.MAX_VALUE,
            consecutiveIdleWakes = 0,
        )
        assertFalse(interactive.performWakeHold)
        assertFalse(interactive.allowWhileIdleWakeup)

        // Deep Doze: skip wake hold, back off to long non-wakeup interval.
        val deepDoze = KeepalivePolicy.evaluate(
            isInteractive = false,
            isDeviceIdleMode = true,
            isPowerSaveMode = false,
            elapsedSinceLastWakeMs = Long.MAX_VALUE,
            consecutiveIdleWakes = 0,
        )
        assertFalse(deepDoze.performWakeHold)
        assertFalse(deepDoze.allowWhileIdleWakeup)
        assertEquals(KeepalivePolicy.DOZE_INTERVAL_MS, deepDoze.nextIntervalMs)
        assertTrue(deepDoze.nextIntervalMs > KeepalivePolicy.SCREEN_OFF_INTERVAL_MS)

        // Power Save: same Doze-safe backoff.
        val powerSave = KeepalivePolicy.evaluate(
            isInteractive = false,
            isDeviceIdleMode = false,
            isPowerSaveMode = true,
            elapsedSinceLastWakeMs = Long.MAX_VALUE,
            consecutiveIdleWakes = 0,
        )
        assertFalse(powerSave.performWakeHold)
        assertFalse(powerSave.allowWhileIdleWakeup)
        assertEquals(KeepalivePolicy.DOZE_INTERVAL_MS, powerSave.nextIntervalMs)

        // Screen OFF: gentler interval than interactive, and caps consecutive wake-holds overnight.
        assertTrue(KeepalivePolicy.SCREEN_OFF_INTERVAL_MS > KeepalivePolicy.INTERACTIVE_INTERVAL_MS)
        val firstScreenOff = KeepalivePolicy.evaluate(
            isInteractive = false,
            isDeviceIdleMode = false,
            isPowerSaveMode = false,
            elapsedSinceLastWakeMs = Long.MAX_VALUE,
            consecutiveIdleWakes = 0,
        )
        assertTrue(firstScreenOff.performWakeHold)
        assertEquals(KeepalivePolicy.SCREEN_OFF_INTERVAL_MS, firstScreenOff.nextIntervalMs)
        assertTrue(firstScreenOff.allowWhileIdleWakeup)

        val cappedScreenOff = KeepalivePolicy.evaluate(
            isInteractive = false,
            isDeviceIdleMode = false,
            isPowerSaveMode = false,
            elapsedSinceLastWakeMs = Long.MAX_VALUE,
            consecutiveIdleWakes = KeepalivePolicy.MAX_SCREEN_OFF_WAKES,
        )
        assertFalse(cappedScreenOff.performWakeHold)
        assertFalse(cappedScreenOff.allowWhileIdleWakeup)
        assertEquals(KeepalivePolicy.DOZE_INTERVAL_MS, cappedScreenOff.nextIntervalMs)

        // Rapid burst guard: skip hold if previous wake happened too recently.
        val burst = KeepalivePolicy.evaluate(
            isInteractive = false,
            isDeviceIdleMode = false,
            isPowerSaveMode = false,
            elapsedSinceLastWakeMs = 60_000L,
            consecutiveIdleWakes = 0,
        )
        assertFalse(burst.performWakeHold)
    }

    @Test
    fun screen_wake_recheck_triggers_only_when_needed() {
        assertFalse(
            KeepalivePolicy.shouldRecheckOnScreenWake(
                isConnected = true,
                hadSkippedDozeWake = false,
                screenOffDurationMs = 30_000L,
            ),
        )
        assertTrue(
            KeepalivePolicy.shouldRecheckOnScreenWake(
                isConnected = false,
                hadSkippedDozeWake = false,
                screenOffDurationMs = 1_000L,
            ),
        )
        assertTrue(
            KeepalivePolicy.shouldRecheckOnScreenWake(
                isConnected = true,
                hadSkippedDozeWake = true,
                screenOffDurationMs = 1_000L,
            ),
        )
        assertTrue(
            KeepalivePolicy.shouldRecheckOnScreenWake(
                isConnected = true,
                hadSkippedDozeWake = false,
                screenOffDurationMs = KeepalivePolicy.SCREEN_WAKE_RECHECK_THRESHOLD_MS,
            ),
        )
    }
}
