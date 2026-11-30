package com.madshield.app.core

/** How data reaches the server: HTTP/3 over QUIC, HTTP/2 over TCP, HTTP/1.1 over TCP. */
enum class WireTransport(val stored: String) {
    H3("h3"), H2("h2"), H1("http/1.1");

    companion object {
        /** The logical fallback order: each step down is a more widely allowed way through. */
        val LADDER = listOf(H3, H2, H1)
        fun fromStored(s: String?): WireTransport? = entries.firstOrNull { it.stored == s }
    }
}

/**
 * Decides which transport to use, and when to leave it, without flapping.
 *
 * Rules (all of them pure bookkeeping, no I/O):
 *  1. The user's choice is always tried first. A fallback is only ever a TEMPORARY detour with a reason and a way back
 *     ([Advice.retryUserAtMs]); the user's setting is never rewritten here.
 *  2. The ladder is H3 -> H2 -> H1.1. A transport that the engine does not support ([supported]) is skipped; today the
 *     Foxy core speaks H2 and H3 only, so H1.1 is modelled but never advised there.
 *  3. A failure counts against a transport only when it can be the transport's fault: HTTP/2 or HTTP/3 errors, or timeouts
 *     for H3 (UDP filtered). DNS, TCP, certificate and "no network" failures say nothing about the transport and change
 *     nothing. A bare timeout on H2 is NOT a reason to leave H2 (and never a reason to go to H1.1): the path is slow or
 *     down, and another HTTP version over the same path would time out the same way.
 *  4. [failuresToDemote] attributable failures in a row mark a transport unsuitable for [cooldownMs]; a success clears
 *     the count. Each repeat doubles the cooldown (up to [maxCooldownMs]), which is the anti-flapping.
 *  5. A fallback that works is kept (sticky). The way back to the user's transport is offered only after its cooldown ended
 *     AND the fallback has been in use for [minDwellMs].
 *  6. A network change clears every mark and count: a different network may allow what the last one did not.
 */
class TransportAdvisor(
    private val supported: Set<WireTransport>,
    private val failuresToDemote: Int = FAILURES_TO_DEMOTE,
    private val cooldownMs: Long = COOLDOWN_MS,
    private val maxCooldownMs: Long = MAX_COOLDOWN_MS,
    private val minDwellMs: Long = MIN_DWELL_MS
) {
    companion object {
        const val FAILURES_TO_DEMOTE = 3
        const val COOLDOWN_MS = 30 * 60_000L
        const val MAX_COOLDOWN_MS = 4 * 60 * 60_000L
        const val MIN_DWELL_MS = 10 * 60_000L
    }

    data class Advice(
        val transport: WireTransport,
        /** True when [transport] is not the user's choice. */
        val isFallback: Boolean,
        val reason: String,
        /** When the user's own transport may be tried again; null when it is in use or no way back is known. */
        val retryUserAtMs: Long? = null
    )

    private class State {
        var failures = 0
        var unsuitableUntil = 0L
        var demotions = 0
    }

    private val states = HashMap<WireTransport, State>()
    private var usedSince = 0L
    private var inUse: WireTransport? = null

    private fun st(t: WireTransport) = states.getOrPut(t) { State() }

    /** Can this failure, seen while using [t], be the transport's own fault? */
    private fun attributable(t: WireTransport, kind: FailureKind): Boolean = when (kind) {
        FailureKind.HTTP2 -> t == WireTransport.H2
        FailureKind.HTTP3_QUIC -> t == WireTransport.H3
        FailureKind.HTTP11 -> t == WireTransport.H1
        FailureKind.UPSTREAM_TIMEOUT -> t == WireTransport.H3 // UDP that goes nowhere looks like a timeout; TCP timeouts do not blame HTTP/2
        else -> false
    }

    /** A connection using [t] failed. @return true when this failure made [t] unsuitable (a switch will be advised). */
    @Synchronized fun onFailure(t: WireTransport, kind: FailureKind, nowMs: Long): Boolean {
        if (!attributable(t, kind)) return false
        val s = st(t)
        s.failures++
        if (s.failures < failuresToDemote) return false
        s.failures = 0
        s.demotions++
        val factor = 1L shl (s.demotions - 1).coerceAtMost(6)
        s.unsuitableUntil = nowMs + (cooldownMs * factor).coerceAtMost(maxCooldownMs)
        return true
    }

    /** A connection using [t] worked. */
    @Synchronized fun onSuccess(t: WireTransport, nowMs: Long) {
        val s = st(t)
        s.failures = 0
        s.demotions = 0
        s.unsuitableUntil = 0L
        if (inUse != t) { inUse = t; usedSince = nowMs }
    }

    /** The network is a different one: every mark was about the old one. */
    @Synchronized fun onNetworkChanged() {
        states.clear()
        inUse = null // the detour was about the old network: the user's transport is tried first again
        usedSince = 0L
    }

    @Synchronized fun isUnsuitable(t: WireTransport, nowMs: Long): Boolean = st(t).unsuitableUntil > nowMs

    /** The transport to use now, given the user's choice. */
    @Synchronized fun advise(user: WireTransport, nowMs: Long): Advice {
        val ladder = WireTransport.LADDER
        val chain = ladder.drop(ladder.indexOf(user)).filter { it in supported }
        if (chain.isEmpty()) return Advice(user, false, "no supported transport on the ladder; keeping the chosen one")
        val userUsable = user in supported && !isUnsuitable(user, nowMs)
        val current = inUse
        // Sticky: a working fallback stays until the user's transport may be tried again AND the fallback has had its dwell time.
        if (userUsable) {
            val onFallback = current != null && current != user && chain.contains(current) && !isUnsuitable(current, nowMs)
            if (onFallback && nowMs - usedSince < minDwellMs) {
                return Advice(current!!, true, "keeping ${current.stored} for now (stable)", retryUserAtMs = usedSince + minDwellMs)
            }
            return Advice(user, false, "the chosen transport")
        }
        val pick = chain.firstOrNull { !isUnsuitable(it, nowMs) }
        if (pick == null) {
            // Everything is marked: the user's own choice is the least surprising thing to keep trying, slowly.
            return Advice(user, false, "every transport failed recently; keeping the chosen one", retryUserAtMs = null)
        }
        val retryAt = st(user).unsuitableUntil.takeIf { it > nowMs }
        return Advice(pick, pick != user, "${user.stored} kept failing; using ${pick.stored} for now", retryUserAtMs = retryAt)
    }
}
