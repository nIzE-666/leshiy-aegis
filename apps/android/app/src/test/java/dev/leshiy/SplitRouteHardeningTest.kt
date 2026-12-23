package dev.leshiy

import dev.leshiy.data.PerAppMode
import dev.leshiy.data.TunnelRepository
import dev.leshiy.data.VPN_DNS_SERVERS
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for Stage 10.2 split-tunnel route/app apply error hardening ([RouteApplyReport]).
 */
class SplitRouteHardeningTest {

    private class RecordingSink(
        private val failAddresses: Set<String> = emptySet(),
        private val failAddRoutes: Set<String> = emptySet(),
        private val failExcludeRoutes: Set<String> = emptySet(),
        private val failAllowApps: Set<String> = emptySet(),
        private val failDisallowApps: Set<String> = emptySet(),
    ) : VpnRouteSink {
        val addedAddresses = mutableListOf<String>()
        val addedRoutes = mutableListOf<String>()
        val excludedRoutes = mutableListOf<String>()
        val allowedApps = mutableListOf<String>()
        val disallowedApps = mutableListOf<String>()

        override fun addAddress(address: String, prefixLength: Int) {
            val cidr = "$address/$prefixLength"
            if (cidr in failAddresses) throw IllegalArgumentException("bad address $cidr")
            addedAddresses += cidr
        }

        override fun addRoute(address: String, prefixLength: Int) {
            val cidr = "$address/$prefixLength"
            if (cidr in failAddRoutes) throw IllegalArgumentException("route rejected $cidr")
            addedRoutes += cidr
        }

        override fun excludeRoute(address: String, prefixLength: Int) {
            val cidr = "$address/$prefixLength"
            if (cidr in failExcludeRoutes) throw IllegalArgumentException("exclude rejected $cidr")
            excludedRoutes += cidr
        }

        override fun addAllowedApplication(packageName: String) {
            if (packageName in failAllowApps) throw IllegalStateException("pkg missing $packageName")
            allowedApps += packageName
        }

        override fun addDisallowedApplication(packageName: String) {
            if (packageName in failDisallowApps) throw IllegalStateException("pkg missing $packageName")
            disallowedApps += packageName
        }
    }

    @Test
    fun network_mode_captures_failed_add_routes_instead_of_swallowing() {
        val sink = RecordingSink(failAddRoutes = setOf("198.51.100.0/24"))
        val report = applyNetworkSplitRoutes(
            sink = sink,
            mode = PerAppMode.INCLUDE,
            cidrs = listOf("10.0.0.0" to 8, "198.51.100.0" to 24),
            blockV6 = false,
            api33ExcludeSupported = true,
            selfPkg = "dev.leshiy",
            dnsServers = VPN_DNS_SERVERS,
        )

        // 10.0.0.0/8 + 2 DNS routes + self disallow succeeded = 4; 198.51.100.0/24 failed.
        assertEquals(4, report.appliedCount)
        assertEquals(1, report.failedRoutes.size)
        assertTrue(report.failedRoutes.first().contains("198.51.100.0/24"))
        assertTrue(report.failedRoutes.first().contains("route rejected"))
        assertTrue(report.failedApps.isEmpty())
        assertTrue(report.api33ExcludeSupported)
        assertFalse(report.alwaysOnBlockWarning)
        assertTrue(report.hasActionableIssues)
        assertTrue(report.diagnosticSummary().contains("198.51.100.0/24"))
    }

    @Test
    fun network_exclude_captures_failed_exclude_routes_on_api33_plus() {
        val sink = RecordingSink(failExcludeRoutes = setOf("192.168.0.0/16"))
        val report = applyNetworkSplitRoutes(
            sink = sink,
            mode = PerAppMode.EXCLUDE,
            cidrs = listOf("10.0.0.0" to 8, "192.168.0.0" to 16),
            blockV6 = false,
            api33ExcludeSupported = true,
            selfPkg = "dev.leshiy",
        )

        // 0.0.0.0/0 + exclude 10.0.0.0/8 + disallow self = 3 applied; 192.168.0.0/16 failed.
        assertEquals(3, report.appliedCount)
        assertEquals(1, report.failedRoutes.size)
        assertTrue(report.failedRoutes.first().contains("exclude:192.168.0.0/16"))
        assertTrue(report.api33ExcludeSupported)
        assertTrue(report.hasActionableIssues)
    }

    @Test
    fun network_exclude_on_pre_api33_reports_unsupported_and_lists_unapplied_excludes() {
        val sink = RecordingSink()
        val report = applyNetworkSplitRoutes(
            sink = sink,
            mode = PerAppMode.EXCLUDE,
            cidrs = listOf("10.0.0.0" to 8, "172.16.0.0" to 12),
            blockV6 = false,
            api33ExcludeSupported = false,
            selfPkg = "dev.leshiy",
        )

        assertFalse(report.api33ExcludeSupported)
        assertEquals(2, report.appliedCount) // 0.0.0.0/0 + self disallow
        assertEquals(2, report.failedRoutes.size)
        assertTrue(report.failedRoutes.all { it.contains("API 33+") })
        assertTrue(report.hasActionableIssues)
        assertTrue(report.diagnosticSummary().contains("Android 13+"))
        assertTrue(sink.excludedRoutes.isEmpty())
    }

    @Test
    fun app_mode_captures_failed_apps_and_ipv6_route_errors() {
        val sink = RecordingSink(
            failAddRoutes = setOf("::/0"),
            failDisallowApps = setOf("ru.sberbankmobile"),
        )
        val report = applyAppSplitRoutes(
            sink = sink,
            mode = PerAppMode.EXCLUDE,
            packages = setOf("ru.sberbankmobile", "ru.rostel"),
            selfPkg = "dev.leshiy",
            blockV6 = true,
            isInstalled = { true },
            api33ExcludeSupported = true,
            alwaysOnLockdown = false,
        )

        // 0.0.0.0/0 + ru.rostel + dev.leshiy = 3 applied; ::/0 and ru.sberbankmobile failed.
        assertEquals(3, report.appliedCount)
        assertEquals(1, report.failedRoutes.size)
        assertTrue(report.failedRoutes.first().contains("::/0"))
        assertEquals(1, report.failedApps.size)
        assertTrue(report.failedApps.first().contains("ru.sberbankmobile"))
        assertFalse(report.alwaysOnBlockWarning)
        assertTrue(report.hasActionableIssues)
    }

    @Test
    fun app_mode_include_captures_failed_allowed_application() {
        val sink = RecordingSink(failAllowApps = setOf("org.telegram.messenger"))
        val report = applyAppSplitRoutes(
            sink = sink,
            mode = PerAppMode.INCLUDE,
            packages = setOf("org.telegram.messenger", "com.android.chrome"),
            selfPkg = "dev.leshiy",
            blockV6 = false,
            isInstalled = { true },
        )

        // 0.0.0.0/0 + com.android.chrome = 2 applied; org.telegram.messenger failed.
        assertEquals(2, report.appliedCount)
        assertTrue(report.failedRoutes.isEmpty())
        assertEquals(1, report.failedApps.size)
        assertTrue(report.failedApps.first().contains("allow:org.telegram.messenger"))
    }

    @Test
    fun always_on_lockdown_conflict_warns_only_when_user_apps_bypass_vpn() {
        val sinkExclude = RecordingSink()
        val excludeReport = applyAppSplitRoutes(
            sink = sinkExclude,
            mode = PerAppMode.EXCLUDE,
            packages = setOf("ru.sberbankmobile"),
            selfPkg = "dev.leshiy",
            blockV6 = false,
            alwaysOnLockdown = true,
        )
        assertTrue(excludeReport.alwaysOnBlockWarning)
        assertTrue(excludeReport.hasActionableIssues)
        assertTrue(excludeReport.diagnosticSummary().contains("Block connections without VPN"))

        val sinkOff = RecordingSink()
        val offReport = applyAppSplitRoutes(
            sink = sinkOff,
            mode = PerAppMode.OFF,
            packages = setOf("ru.sberbankmobile"),
            selfPkg = "dev.leshiy",
            blockV6 = false,
            alwaysOnLockdown = true,
        )
        assertFalse(offReport.alwaysOnBlockWarning)
        assertFalse(offReport.hasActionableIssues)
    }

    @Test
    fun tunnel_repository_exposes_latest_route_apply_report() {
        TunnelRepository.clearRouteApplyReport()
        val report = RouteApplyReport(
            appliedCount = 2,
            failedRoutes = listOf("add:10.0.0.0/8 (boom)"),
            failedApps = emptyList(),
            api33ExcludeSupported = true,
            alwaysOnBlockWarning = false,
        )
        TunnelRepository.onRouteApplyReport(report)
        assertEquals(report, TunnelRepository.routeApplyReport.value)
        TunnelRepository.clearRouteApplyReport()
        assertEquals(null, TunnelRepository.routeApplyReport.value)
    }
}
