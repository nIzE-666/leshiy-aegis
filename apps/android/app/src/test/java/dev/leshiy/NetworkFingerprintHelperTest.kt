package dev.leshiy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class NetworkFingerprintHelperTest {

    @Test
    fun `classifies coarse transport type without touching SSID`() {
        assertEquals(
            "wifi",
            NetworkFingerprintHelper.classifyInterfaceType(
                hasWifi = true,
                hasCellular = false,
                hasEthernet = false,
            ),
        )
        assertEquals(
            "cellular",
            NetworkFingerprintHelper.classifyInterfaceType(
                hasWifi = false,
                hasCellular = true,
                hasEthernet = false,
            ),
        )
        assertEquals(
            "ethernet",
            NetworkFingerprintHelper.classifyInterfaceType(
                hasWifi = false,
                hasCellular = false,
                hasEthernet = true,
            ),
        )
        assertEquals(
            "other",
            NetworkFingerprintHelper.classifyInterfaceType(
                hasWifi = false,
                hasCellular = false,
                hasEthernet = false,
            ),
        )
    }

    @Test
    fun `gateway hash is deterministic SHA-256 hex, order-independent, and never leaks raw values`() {
        val hash1 = NetworkFingerprintHelper.hashGatewayInputs(
            interfaceName = "wlan0",
            gatewayAddresses = listOf("192.168.1.1", "fe80::1"),
        )
        val hash2 = NetworkFingerprintHelper.hashGatewayInputs(
            interfaceName = "WLAN0",
            gatewayAddresses = listOf("fe80::1", "192.168.1.1", "192.168.1.1"),
        )
        val differentGw = NetworkFingerprintHelper.hashGatewayInputs(
            interfaceName = "wlan0",
            gatewayAddresses = listOf("10.0.0.1"),
        )
        val differentIface = NetworkFingerprintHelper.hashGatewayInputs(
            interfaceName = "rmnet_data0",
            gatewayAddresses = listOf("192.168.1.1", "fe80::1"),
        )

        assertEquals(64, hash1.length)
        assertTrue(hash1.all { it in '0'..'9' || it in 'a'..'f' })
        assertEquals(hash1, hash2)
        assertNotEquals(hash1, differentGw)
        assertNotEquals(hash1, differentIface)

        // Raw gateway IPs and interface names must never appear in the hash.
        for (raw in listOf("192.168.1.1", "fe80::1", "wlan0")) {
            assertFalse("gateway hash must not contain raw input $raw", hash1.contains(raw, ignoreCase = true))
        }
    }

    @Test
    fun `extractIpFamilies distinguishes v4, v6, dual-stack, and ignores loopback and link-local`() {
        val v4Global = InetAddress.getByName("192.168.1.42")
        val v6Global = InetAddress.getByName("2001:db8::42")
        val v6LinkLocal = InetAddress.getByName("fe80::1234:5678")
        val v4Loopback = InetAddress.getByName("127.0.0.1")
        val v6Loopback = InetAddress.getByName("::1")
        val v4Any = InetAddress.getByName("0.0.0.0")

        // IPv4 + IPv6 link-local must remain IPv4-only (not falsely DualStack).
        assertEquals(
            true to false,
            NetworkFingerprintHelper.extractIpFamilies(listOf(v4Global, v6LinkLocal, v4Loopback)),
        )
        assertEquals(
            false to true,
            NetworkFingerprintHelper.extractIpFamilies(listOf(v6Global, v6Loopback)),
        )
        assertEquals(
            true to true,
            NetworkFingerprintHelper.extractIpFamilies(listOf(v4Global, v6Global, v6LinkLocal)),
        )
        assertEquals(
            false to false,
            NetworkFingerprintHelper.extractIpFamilies(listOf(v4Loopback, v6Loopback, v6LinkLocal, v4Any)),
        )
    }

    @Test
    fun `buildFingerprint produces anonymized info with no SSID fields`() {
        val fp = NetworkFingerprintHelper.buildFingerprint(
            hasWifi = true,
            hasCellular = false,
            hasEthernet = false,
            interfaceName = "wlan0",
            defaultGateways = listOf("192.168.50.1"),
            addresses = listOf(
                InetAddress.getByName("192.168.50.10"),
                InetAddress.getByName("2001:db8::10"),
            ),
        )
        assertEquals("wifi", fp.interfaceType)
        assertEquals(64, fp.gatewayHash.length)
        assertTrue(fp.hasV4)
        assertTrue(fp.hasV6)
        assertFalse(fp.gatewayHash.contains("192.168.50.1"))
        assertFalse(fp.gatewayHash.contains("wlan0"))
        // Verify helper API has no SSID parameter or property on NetworkFingerprintInfo.
        assertFalse(fp.toString().contains("ssid", ignoreCase = true))
    }

    @Test
    fun `network change tracker suppresses duplicates and fires on switch, roam, and recovery`() {
        val wifiHome = NetworkFingerprintInfo("wifi", "a".repeat(64), hasV4 = true, hasV6 = false)
        val wifiOffice = NetworkFingerprintInfo("wifi", "b".repeat(64), hasV4 = true, hasV6 = false)
        val lte = NetworkFingerprintInfo("cellular", "c".repeat(64), hasV4 = true, hasV6 = true)

        val tracker = NetworkChangeTracker<String>()

        // Initial registration and duplicate RSSI capability updates do NOT trigger reconnect.
        assertNull(tracker.onAvailable("net-1", wifiHome))
        assertNull(tracker.onPropertiesUpdated("net-1", wifiHome))

        // Gateway roam on the same Network handle triggers a fingerprint update.
        val roamed = tracker.onPropertiesUpdated("net-1", wifiOffice)
        assertEquals(wifiOffice, roamed)
        // Repeating the same roamed properties is a no-op.
        assertNull(tracker.onPropertiesUpdated("net-1", wifiOffice))

        // Switching to cellular triggers an immediate notification.
        val switched = tracker.onAvailable("net-2", lte)
        assertEquals(lte, switched)

        // Late onLost / stale property updates for old network are ignored.
        tracker.onLost("net-1")
        assertNull(tracker.onPropertiesUpdated("net-1", wifiHome))

        // Losing the active network and recovering (even onto the same handle) triggers reconnect.
        tracker.onLost("net-2")
        val recovered = tracker.onAvailable("net-2", lte)
        assertNotNull(recovered)
        assertEquals(lte, recovered)
    }
}
