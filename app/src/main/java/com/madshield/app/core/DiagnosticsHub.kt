package com.madshield.app.core

import com.madshield.app.util.LogRedactor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Small in-memory meeting point between the services and the Diagnostics page.
 *
 *  - [lastExit]: why the engine last stopped on its own. Only the last few lines, already passed through
 *    [LogRedactor], kept in memory only (never written anywhere). It is the one deliberate exception to
 *    "everything is wiped on disconnect", so the cause of a crash survives the restart that follows it.
 *    A disconnect pressed by the user clears it again, like the rest of the log.
 *  - [engineCpuTicks]: how the page asks the running service for the engine's CPU time, only while the
 *    page is open. Set by the service while it runs, null otherwise.
 *  - [udpView]: same pattern for the UDP section (update20).
 */
object DiagnosticsHub {
    data class LastExit(val atMs: Long, val reason: String, val tail: List<String>)

    private const val MAX_TAIL = 30

    private val _lastExit = MutableStateFlow<LastExit?>(null)
    val lastExit = _lastExit.asStateFlow()

    @Volatile var engineCpuTicks: (() -> Long?)? = null

    /**
     * The tunnel engine in use (hev or sing-box TUN), set while a VPN service runs (update24). Null hooks = no VPN service.
     * [tunStats] is [txPackets, txBytes, rxPackets, rxBytes] with 0 for packets an engine does not count.
     */
    @Volatile var tunCounters: (() -> TunCounters?)? = null
    /** Usage of the current connection only (see [SessionTraffic]); null when no VPN service runs. */
    @Volatile var sessionTraffic: (() -> SessionBytes?)? = null
    @Volatile var tunRunning: (() -> Boolean?)? = null
    @Volatile var tunEngineId: (() -> TunEngineId?)? = null

    fun tunStats(): LongArray? = tunCounters?.invoke()?.let { longArrayOf(it.txPackets ?: 0L, it.txBytes, it.rxPackets ?: 0L, it.rxBytes) }

    /** What UDP is doing in the running tunnel: [udpCarried] (null = no front runs) and the counters. Set while a service runs. */
    class UdpView(val carried: Boolean?, val stats: UdpStats?)
    @Volatile var udpView: (() -> UdpView)? = null

    /** What the stability layer did in this connection (real counts, last failure, stage times); null hook = no service runs. */
    @Volatile var stabilityReport: (() -> List<String>)? = null

    /** The Foxy core's Go runtime numbers (raw JSON of GET /api/runtime), null when no Foxy connection runs. Blocking, short. */
    @Volatile var foxyRuntime: (() -> String?)? = null

    fun recordExit(reason: String, tail: List<String>) {
        _lastExit.value = LastExit(
            System.currentTimeMillis(),
            LogRedactor.redact(reason),
            LogRedactor.redactLines(tail.takeLast(MAX_TAIL))
        )
    }

    fun clear() {
        _lastExit.value = null
    }
}
