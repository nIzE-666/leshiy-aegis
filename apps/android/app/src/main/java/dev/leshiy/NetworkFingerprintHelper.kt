package dev.leshiy

import android.net.LinkProperties
import android.net.NetworkCapabilities
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.security.MessageDigest

/**
 * Privacy-preserving anonymized network fingerprint passed across UniFFI to
 * `LeshiyBridge.notifyNetworkChange(...)`.
 *
 * Guarantees that raw Wi-Fi SSIDs, BSSIDs, gateway IPs, and interface names are NEVER emitted
 * or logged — only coarse transport type (`"wifi"`, `"cellular"`, `"ethernet"`, `"other"`), a
 * locally-computed SHA-256 hex digest of default-route gateway(s) + interface name, and boolean
 * IPv4/IPv6 flags.
 */
data class NetworkFingerprintInfo(
    val interfaceType: String,
    val gatewayHash: String,
    val hasV4: Boolean,
    val hasV6: Boolean,
)

/**
 * Pure, JVM-testable helper extracting strictly anonymized network characteristics from Android's
 * [NetworkCapabilities] and [LinkProperties].
 *
 * Deliberately NEVER touches `WifiInfo`, `NetworkCapabilities.transportInfo`, SSID, or BSSID.
 */
object NetworkFingerprintHelper {
    private const val GATEWAY_HASH_DOMAIN = "leshiy-android-gw-v1\u0000"

    /** Map coarse transport flags to `"wifi"`, `"cellular"`, `"ethernet"`, or `"other"`. */
    fun classifyInterfaceType(
        hasWifi: Boolean,
        hasCellular: Boolean,
        hasEthernet: Boolean,
    ): String = when {
        hasWifi -> "wifi"
        hasCellular -> "cellular"
        hasEthernet -> "ethernet"
        else -> "other"
    }

    /** Extract coarse transport classification from Android [NetworkCapabilities] without reading SSID. */
    fun interfaceTypeFromCapabilities(caps: NetworkCapabilities?): String {
        if (caps == null) return "other"
        return classifyInterfaceType(
            hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
            hasCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
            hasEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
        )
    }

    /**
     * Compute a deterministic lowercase 64-char SHA-256 hex digest over active default-route
     * gateway addresses and interface name. Never exposes raw gateway IPs or interface names.
     */
    fun hashGatewayInputs(
        interfaceName: String?,
        gatewayAddresses: Collection<String>,
    ): String {
        val normIface = interfaceName?.trim()?.lowercase().orEmpty()
        val normGateways = gatewayAddresses
            .asSequence()
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && it != "0.0.0.0" && it != "::" }
            .distinct()
            .sorted()
            .toList()

        val md = MessageDigest.getInstance("SHA-256")
        md.update(GATEWAY_HASH_DOMAIN.toByteArray(Charsets.UTF_8))
        md.update(normIface.toByteArray(Charsets.UTF_8))
        md.update(0)
        for (gw in normGateways) {
            md.update(gw.toByteArray(Charsets.UTF_8))
            md.update(0)
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * Derive `(hasV4, hasV6)` from interface addresses, ignoring loopback (`127.0.0.1`, `::1`),
     * link-local (`169.254.x.x`, `fe80::`), and unspecified (`0.0.0.0`, `::`) addresses so an
     * IPv4-only Wi-Fi interface carrying only a link-local `fe80::` address is not misclassified
     * as dual-stack.
     */
    fun extractIpFamilies(addresses: Collection<InetAddress>): Pair<Boolean, Boolean> {
        var hasV4 = false
        var hasV6 = false
        for (addr in addresses) {
            if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isAnyLocalAddress) continue
            when (addr) {
                is Inet4Address -> hasV4 = true
                is Inet6Address -> hasV6 = true
            }
        }
        return hasV4 to hasV6
    }

    /** Pure constructor used by both Android callbacks and JVM unit tests. */
    fun buildFingerprint(
        hasWifi: Boolean,
        hasCellular: Boolean,
        hasEthernet: Boolean,
        interfaceName: String?,
        defaultGateways: Collection<String>,
        addresses: Collection<InetAddress>,
    ): NetworkFingerprintInfo {
        val ifaceType = classifyInterfaceType(hasWifi, hasCellular, hasEthernet)
        val gwHash = hashGatewayInputs(interfaceName, defaultGateways)
        val (hasV4, hasV6) = extractIpFamilies(addresses)
        return NetworkFingerprintInfo(
            interfaceType = ifaceType,
            gatewayHash = gwHash,
            hasV4 = hasV4,
            hasV6 = hasV6,
        )
    }

    /** Extract anonymized [NetworkFingerprintInfo] from Android's [NetworkCapabilities] + [LinkProperties]. */
    fun fromAndroidNetwork(
        caps: NetworkCapabilities?,
        linkProps: LinkProperties?,
    ): NetworkFingerprintInfo {
        val interfaceType = interfaceTypeFromCapabilities(caps)
        val gateways = linkProps?.routes
            .orEmpty()
            .filter { it.isDefaultRoute }
            .mapNotNull { it.gateway?.hostAddress?.takeIf { g -> g.isNotBlank() } }
        val addresses = linkProps?.linkAddresses
            .orEmpty()
            .mapNotNull { it.address }
        val (hasV4, hasV6) = extractIpFamilies(addresses)
        return NetworkFingerprintInfo(
            interfaceType = interfaceType,
            gatewayHash = hashGatewayInputs(linkProps?.interfaceName, gateways),
            hasV4 = hasV4,
            hasV6 = hasV6,
        )
    }
}

/**
 * Callback-thread-confined tracker coordinating Android's `onAvailable`, `onCapabilitiesChanged`,
 * `onLinkPropertiesChanged`, and `onLost` without triggering spurious reconnects on duplicate
 * capability updates (e.g. Wi-Fi RSSI / bandwidth fluctuations) while immediately emitting a new
 * [NetworkFingerprintInfo] on genuine switches, recovery after loss, gateway roams, or IP-family
 * changes. Pure — unit-tested.
 */
internal class NetworkChangeTracker<N>(
    initialFingerprint: NetworkFingerprintInfo? = null,
) {
    private val recovery = NetworkRecovery<N>()
    private var activeNetwork: N? = null
    private var lastReported: NetworkFingerprintInfo? = initialFingerprint

    /**
     * Handle `onAvailable(network)`. Returns the [NetworkFingerprintInfo] to push when this is a
     * genuine network switch or recovery after loss; returns `null` on initial registration or
     * duplicate availability of the same active network.
     */
    fun onAvailable(network: N, fingerprint: NetworkFingerprintInfo): NetworkFingerprintInfo? {
        activeNetwork = network
        val switchedOrRecovered = recovery.available(network)
        if (!switchedOrRecovered) {
            if (lastReported == null) lastReported = fingerprint
            return null
        }
        lastReported = fingerprint
        return fingerprint
    }

    /**
     * Handle `onCapabilitiesChanged` or `onLinkPropertiesChanged` for [network].
     *
     * Ignores stale callbacks for non-active networks and duplicate ticks whose anonymized
     * fingerprint matches [lastReported]; emits [fingerprint] whenever transport, gateway hash,
     * or IPv4/IPv6 availability actually changed (e.g. roaming routers or gaining IPv6).
     */
    fun onPropertiesUpdated(
        network: N,
        fingerprint: NetworkFingerprintInfo,
    ): NetworkFingerprintInfo? {
        if (activeNetwork != null && activeNetwork != network) return null
        val prev = lastReported
        if (prev == null) {
            lastReported = fingerprint
            return null
        }
        if (prev == fingerprint) return null
        lastReported = fingerprint
        return fingerprint
    }

    fun onLost(network: N) {
        recovery.lost(network)
        if (activeNetwork == network) activeNetwork = null
    }
}
