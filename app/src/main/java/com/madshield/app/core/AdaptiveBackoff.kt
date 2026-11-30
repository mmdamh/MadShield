package com.madshield.app.core

/**
 * Per-failure-kind waiting before the next recovery attempt. It wraps [ReconnectPolicy] (which keeps its numbers and
 * its API) and only adds what that policy cannot know: WHY the last attempt failed.
 *
 *  - a kind that cannot be fixed by a quick retry gets a floor (a certificate error never retries within seconds);
 *  - "no network" has no timer at all: it waits for the system's network event ([Plan.waitForNetwork]);
 *  - a network change is retried at once, whatever the counter says;
 *  - [StormGuard] raises every delay to a cooldown when recoveries pile up, so two watchers and a health loop can never
 *    turn one broken network into a reconnect storm.
 *
 * Pure: the clock, the jitter and the screen state come from the caller.
 */
object AdaptiveBackoff {
    /** Tuning knobs; the defaults are starting values, not measured optima. */
    data class Tuning(
        val maxDelayMs: Long = 600_000L,
        val certificateFloorMs: Long = 60_000L,
        val certificatePersistentFloorMs: Long = 300_000L,
        val remoteFloorMs: Long = 15_000L,
        val tlsFloorMs: Long = 3_000L,
        val dnsFloorMs: Long = 2_000L,
        val protocolFloorMs: Long = 2_000L,
        val networkChangeDelayMs: Long = 500L,
        /** Consecutive failures of one kind after which it counts as persistent (certificates: [persistentAfterCert]). */
        val persistentAfter: Int = 3,
        val persistentAfterCert: Int = 2
    )

    data class Plan(
        val delayMs: Long,
        /** True: do not run a timer, wait for the system's "network is back" event. */
        val waitForNetwork: Boolean,
        /** True when [StormGuard] raised the delay. */
        val storm: Boolean,
        /** The attempt counter the caller should use next (a network change starts again at 1). */
        val attempt: Int
    )

    fun plan(
        kind: FailureKind,
        attempt: Int,
        screenOn: Boolean,
        jitter: Double = 0.0,
        storm: Boolean = false,
        consecutiveSameKind: Int = 1,
        tuning: Tuning = Tuning()
    ): Plan {
        if (kind == FailureKind.NETWORK_UNAVAILABLE) {
            return Plan(delayMs = if (screenOn) ReconnectPolicy.WAIT_SCREEN_ON_MS else ReconnectPolicy.WAIT_SCREEN_OFF_MS, waitForNetwork = true, storm = false, attempt = attempt)
        }
        if (kind == FailureKind.NETWORK_CHANGED) {
            return Plan(tuning.networkChangeDelayMs, waitForNetwork = false, storm = false, attempt = 1)
        }
        val base = ReconnectPolicy.delayMs(attempt, screenOn, jitter, chainFailure = kind == FailureKind.INTERNAL_CHAIN)
        var floor = when (kind) {
            FailureKind.CERTIFICATE ->
                if (consecutiveSameKind >= tuning.persistentAfterCert) tuning.certificatePersistentFloorMs else tuning.certificateFloorMs
            FailureKind.REMOTE_UNAVAILABLE -> tuning.remoteFloorMs
            FailureKind.TLS_HANDSHAKE -> tuning.tlsFloorMs
            FailureKind.DNS -> tuning.dnsFloorMs
            FailureKind.HTTP2, FailureKind.HTTP3_QUIC, FailureKind.HTTP11, FailureKind.UPSTREAM_TIMEOUT -> tuning.protocolFloorMs
            else -> 0L
        }
        val stormed = storm && floor < StormGuard.COOLDOWN_MS
        if (storm) floor = maxOf(floor, StormGuard.COOLDOWN_MS)
        val delay = maxOf(base, floor).coerceAtMost(tuning.maxDelayMs)
        return Plan(delay, waitForNetwork = false, storm = stormed, attempt = attempt)
    }
}

/**
 * Notices a reconnect storm: [MAX_IN_WINDOW] recovery starts within [WINDOW_MS]. While it holds, the caller raises every
 * delay to [COOLDOWN_MS]. Bounded memory (at most [MAX_IN_WINDOW] timestamps); no timer, no thread.
 */
class StormGuard(private val maxInWindow: Int = MAX_IN_WINDOW, private val windowMs: Long = WINDOW_MS) {
    companion object {
        const val MAX_IN_WINDOW = 4
        const val WINDOW_MS = 120_000L
        const val COOLDOWN_MS = 60_000L
    }

    private val starts = ArrayDeque<Long>()

    /** A recovery attempt starts now. */
    @Synchronized fun record(nowMs: Long) {
        starts.addLast(nowMs)
        while (starts.size > maxInWindow) starts.removeFirst()
    }

    /** True while the last [maxInWindow] recoveries all started within the window. */
    @Synchronized fun stormy(nowMs: Long): Boolean {
        if (starts.size < maxInWindow) return false
        return nowMs - starts.first() <= windowMs
    }

    /** A connection that held (or a user-requested connect) clears the history. */
    @Synchronized fun reset() { starts.clear() }
}

/**
 * Counts consecutive failures per kind, so "the same thing again" is visible: three TLS handshake failures in a row are
 * not three unrelated events, they are a pattern, and a certificate failure twice is already final enough to say so. A
 * success (or a network change) clears it. Also writes the one-line reason the UI shows once recovery is no longer fast.
 */
class FailureLedger(private val tuning: AdaptiveBackoff.Tuning = AdaptiveBackoff.Tuning()) {
    private var lastKind: FailureKind? = null
    private var run = 0
    private val totals = IntArray(FailureKind.entries.size)

    @Synchronized fun record(kind: FailureKind): Int {
        totals[kind.ordinal]++
        run = if (kind == lastKind) run + 1 else 1
        lastKind = kind
        return run
    }

    @Synchronized fun consecutive(kind: FailureKind): Int = if (kind == lastKind) run else 0

    @Synchronized fun total(kind: FailureKind): Int = totals[kind.ordinal]

    /** Persistent: it keeps failing the same way, so only a slow schedule makes sense. */
    @Synchronized fun isPersistent(kind: FailureKind): Boolean {
        val limit = if (kind == FailureKind.CERTIFICATE) tuning.persistentAfterCert else tuning.persistentAfter
        return kind.persistent && consecutive(kind) >= 1 || consecutive(kind) >= limit
    }

    /** Failures counted since the last [success] or [reset], as the numbers of the diagnostics card. */
    @Synchronized fun counts(): Map<FailureKind, Int> =
        FailureKind.entries.filter { totals[it.ordinal] > 0 }.associateWith { totals[it.ordinal] }

    @Synchronized fun success() { lastKind = null; run = 0 }

    /** A different network: the pattern of the old one says nothing about the new one. Totals stay for the report. */
    @Synchronized fun networkChanged() { lastKind = null; run = 0 }

    /** The final reason once recovery has gone slow: what failed, how often, and what the app does about it. */
    @Synchronized fun finalReason(kind: FailureKind): String {
        val n = consecutive(kind).coerceAtLeast(1)
        return when (kind) {
            FailureKind.CERTIFICATE ->
                "The server's certificate did not verify ($n times in a row). Retrying slowly; certificate checks are never turned off."
            FailureKind.REMOTE_UNAVAILABLE -> "The server is not available ($n times in a row). Retrying slowly."
            FailureKind.NETWORK_UNAVAILABLE -> "No network. Waiting for the network to return."
            FailureKind.DNS -> "Names could not be resolved ($n times in a row)."
            FailureKind.TLS_HANDSHAKE -> "The secure handshake keeps failing ($n times in a row)."
            FailureKind.TCP -> "The server could not be reached over TCP ($n times in a row)."
            FailureKind.UPSTREAM_TIMEOUT -> "The server stopped answering ($n times in a row)."
            else -> "${kind.label} failed ($n times in a row)."
        }
    }
}
