package dev.leshiy.data

import dev.leshiy.RouteApplyReport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import uniffi.leshiy_mobile.Status

/**
 * Single source of truth for live tunnel status, pushed from [dev.leshiy.LeshiyVpnService] and
 * observed by the UI. Process-scoped singleton (one VPN session per process).
 */
object TunnelRepository {
    private val _status = MutableStateFlow<Status?>(null)
    val status: StateFlow<Status?> = _status.asStateFlow()

    private val _running = MutableStateFlow(false)
    val running: StateFlow<Boolean> = _running.asStateFlow()

    private val _routeApplyReport = MutableStateFlow<RouteApplyReport?>(null)
    val routeApplyReport: StateFlow<RouteApplyReport?> = _routeApplyReport.asStateFlow()

    private val _decisions = MutableStateFlow<List<String>>(emptyList())
    val decisions: StateFlow<List<String>> = _decisions.asStateFlow()

    fun onStatus(s: Status) {
        _status.value = s
    }

    fun onDecisions(entries: List<String>) {
        if (_decisions.value != entries) {
            _decisions.value = entries
        }
    }

    fun onRouteApplyReport(report: RouteApplyReport) {
        _routeApplyReport.value = report
    }

    fun clearRouteApplyReport() {
        _routeApplyReport.value = null
    }

    fun setRunning(v: Boolean) {
        _running.value = v
        if (!v) _status.value = null
    }
}
