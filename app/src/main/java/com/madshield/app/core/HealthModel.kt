package com.madshield.app.core

/**
 * The layers a connection is made of, from the phone's VPN service down to a real page load through the tunnel. A
 * health check does not say "ok / not ok": it says which layer, so recovery can repair that layer and leave the rest.
 */
enum class HealthLayer { SERVICE, TUN, ENGINE, SOCKS, CHAIN, UPSTREAM, DNS, END_TO_END }

enum class LayerState { UNKNOWN, OK, DEGRADED, FAILED }

/** One hop of a proxy chain (the WARP tunnel, Psiphon, Tor, the custom link), by position. */
data class HopState(val name: String, val state: LayerState)

/** What each layer reported at one moment. A layer nobody checked is [LayerState.UNKNOWN], never assumed OK. */
data class HealthReport(
    val layers: Map<HealthLayer, LayerState>,
    val hops: List<HopState> = emptyList()
) {
    fun state(layer: HealthLayer): LayerState = layers[layer] ?: LayerState.UNKNOWN

    companion object {
        fun of(vararg pairs: Pair<HealthLayer, LayerState>, hops: List<HopState> = emptyList()) =
            HealthReport(pairs.toMap(), hops)
    }
}

enum class Health { HEALTHY, SUSPECT, BAD }

/** What the layers say together: how bad, where, what kind of failure, and whether one hop can be repaired alone. */
data class HealthVerdict(
    val health: Health,
    val layer: HealthLayer?,
    val kind: FailureKind?,
    val detail: String,
    /** Index into [HealthReport.hops] of the single failed hop, when exactly one failed and the rest are fine. */
    val failedHop: Int? = null,
    /** True for "everything the app can see is fine, but a real connection through the tunnel does not work". */
    val connectedButNoInternet: Boolean = false
) {
    /** A repair of just the failed hop is possible when exactly one hop failed. */
    val hopRepairable: Boolean get() = failedHop != null
}

object HealthJudge {
    /**
     * Reads the layers top-down; the first FAILED layer is the culprit. A layer below a failed one is not blamed (a dead
     * engine makes the SOCKS listener fail too, and the engine is the cause).
     *
     * "Connected but no internet": the cheap layers (service, TUN, engine, SOCKS, upstream) are fine and the end-to-end
     * check failed. The kind is DNS when the DNS layer failed too, otherwise an upstream timeout.
     */
    fun judge(r: HealthReport): HealthVerdict {
        val order = HealthLayer.entries
        val failed = order.firstOrNull { r.state(it) == LayerState.FAILED }
        if (failed == null) {
            val degraded = order.firstOrNull { r.state(it) == LayerState.DEGRADED }
            if (degraded != null) return HealthVerdict(Health.SUSPECT, degraded, kindOf(degraded), "${degraded.name.lowercase()} is slow or partly failing")
            return HealthVerdict(Health.HEALTHY, null, null, "all checked layers are fine")
        }
        if (failed == HealthLayer.END_TO_END) {
            val cheapOk = listOf(HealthLayer.SERVICE, HealthLayer.TUN, HealthLayer.ENGINE, HealthLayer.SOCKS, HealthLayer.UPSTREAM)
                .none { r.state(it) == LayerState.FAILED }
            val kind = if (r.state(HealthLayer.DNS) == LayerState.FAILED) FailureKind.DNS else FailureKind.UPSTREAM_TIMEOUT
            return HealthVerdict(Health.BAD, failed, kind, "connected, but no real connection goes through the tunnel", connectedButNoInternet = cheapOk)
        }
        val failedHops = r.hops.withIndex().filter { it.value.state == LayerState.FAILED }
        val single = if (failed == HealthLayer.CHAIN && failedHops.size == 1 && r.hops.size > 1) failedHops[0].index else null
        return HealthVerdict(Health.BAD, failed, kindOf(failed), "${failed.name.lowercase()} failed", failedHop = single)
    }

    private fun kindOf(layer: HealthLayer): FailureKind = when (layer) {
        HealthLayer.SERVICE -> FailureKind.UNKNOWN
        HealthLayer.TUN -> FailureKind.TUN
        HealthLayer.ENGINE -> FailureKind.UPSTREAM_TIMEOUT
        HealthLayer.SOCKS -> FailureKind.SOCKS
        HealthLayer.CHAIN -> FailureKind.INTERNAL_CHAIN
        HealthLayer.UPSTREAM -> FailureKind.REMOTE_UNAVAILABLE
        HealthLayer.DNS -> FailureKind.DNS
        HealthLayer.END_TO_END -> FailureKind.UPSTREAM_TIMEOUT
    }
}

/**
 * How deep the next health check goes. A healthy connection gets the cheapest check the loop already makes (engine alive,
 * SOCKS greeting); a suspect one adds ONE real connection through the tunnel; a bad one checks everything once. Deeper
 * checks are budgeted ([e2eMinGapMs]) so they never run back to back, and never while another runs.
 */
class HealthDepthPolicy(private val e2eMinGapMs: Long = E2E_MIN_GAP_MS) {
    companion object {
        const val E2E_MIN_GAP_MS = 60_000L
    }

    enum class Depth { MINIMAL, LIGHT, DEEP }

    private var lastE2eMs = Long.MIN_VALUE / 2
    private var e2eRunning = false

    /**
     * [failures] consecutive failed cheap probes, [halfOpenSuspected] from [HalfOpenDetector], [resumed] after a sleep/wake or
     * network change (one verifying check, because everything the app knew before is stale).
     */
    fun depth(failures: Int, halfOpenSuspected: Boolean, resumed: Boolean): Depth = when {
        failures >= 2 -> Depth.DEEP
        failures == 1 || halfOpenSuspected || resumed -> Depth.LIGHT
        else -> Depth.MINIMAL
    }

    /** Whether an end-to-end check may start now; if true the caller must call [e2eDone] when it ends. */
    @Synchronized fun tryBeginE2e(nowMs: Long, urgent: Boolean = false): Boolean {
        if (e2eRunning) return false
        if (!urgent && nowMs - lastE2eMs < e2eMinGapMs) return false
        e2eRunning = true
        lastE2eMs = nowMs
        return true
    }

    @Synchronized fun e2eDone() { e2eRunning = false }

    @Synchronized fun reset() { lastE2eMs = Long.MIN_VALUE / 2; e2eRunning = false }
}

/**
 * Half-open / stale tunnel detection from the packet counters the tunnel bridge already keeps: the phone keeps SENDING
 * (real traffic of real apps) and nothing comes BACK for [SUSPECT_AFTER_MS]. That is the "connected but dead" state a
 * SOCKS greeting never sees. No traffic of its own is made: when the phone is idle there is nothing to judge, so idle
 * stays idle (no wake-ups for the sake of checking).
 *
 * A counter that goes backwards (the bridge restarted) restarts the baseline. [resume] marks everything as stale after a
 * sleep or a network change: the next tick asks for one verifying check.
 */
class HalfOpenDetector(
    private val minTxBytes: Long = MIN_TX_BYTES,
    private val maxRxBytes: Long = MAX_RX_BYTES,
    private val suspectAfterMs: Long = SUSPECT_AFTER_MS
) {
    companion object {
        const val MIN_TX_BYTES = 2_048L
        const val MAX_RX_BYTES = 128L
        const val SUSPECT_AFTER_MS = 20_000L
    }

    enum class Verdict { FINE, HALF_OPEN, VERIFY_NOW }

    private var lastTx = -1L
    private var lastRx = -1L
    private var suspectSince = 0L
    private var stale = false

    @Synchronized fun resume() { stale = true; suspectSince = 0L }

    @Synchronized fun reset() { lastTx = -1L; lastRx = -1L; suspectSince = 0L; stale = false }

    /** One reading of the tunnel's byte counters (sent / received) at [nowMs]. */
    @Synchronized fun onCounters(txBytes: Long, rxBytes: Long, nowMs: Long): Verdict {
        if (lastTx < 0 || txBytes < lastTx || rxBytes < lastRx) {
            lastTx = txBytes; lastRx = rxBytes; suspectSince = 0L
            return if (stale) { stale = false; Verdict.VERIFY_NOW } else Verdict.FINE
        }
        val dTx = txBytes - lastTx
        val dRx = rxBytes - lastRx
        lastTx = txBytes; lastRx = rxBytes
        if (stale) { stale = false; suspectSince = 0L; return Verdict.VERIFY_NOW }
        if (dRx > maxRxBytes) { suspectSince = 0L; return Verdict.FINE }
        if (dTx >= minTxBytes) {
            if (suspectSince == 0L) suspectSince = nowMs
            return if (nowMs - suspectSince >= suspectAfterMs) Verdict.HALF_OPEN else Verdict.FINE
        }
        return Verdict.FINE // nothing was sent: nothing to judge, and the suspicion neither grows nor is cleared
    }
}
