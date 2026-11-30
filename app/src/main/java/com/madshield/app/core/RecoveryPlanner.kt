package com.madshield.app.core

/**
 * The steps recovery can take, lightest first. Every step is bounded by [timeoutMs] and cancellable by its owner; none of
 * them releases the TUN or the Kill Switch (that stays the job of the service's existing outage code, which keeps the
 * firewall up while the engine is down): the ladder only decides WHICH repair to try, never how traffic is routed.
 */
enum class RecoveryStep(val timeoutMs: Long) {
    /** No network: nothing to repair, wait for the system's network event (no timer). */
    WAIT_NETWORK(0L),
    /** Drop the DNS caches and the DoH client's connection: a stale answer or a dead resolver connection is the usual cause. */
    DNS_RESET(2_000L),
    /** Wait a moment and run the cheap probe again: a blip heals itself, and a restart for it would cost far more. */
    REPROBE(4_000L),
    /** Re-attach the tunnel bridge to the TUN without touching the engine. */
    REATTACH_BRIDGE(8_000L),
    /** Restart one failed hop of a chain, where the chain can swap a link without a full start. */
    REPAIR_HOP(20_000L),
    /** Close the engine's upstream session so the next connection dials again (a new edge address, a new handshake); the process stays. */
    RECYCLE_UPSTREAM(15_000L),
    /** Use the transport the advisor chose (a restart of the engine with that transport; the user's setting is untouched). */
    SWITCH_TRANSPORT(45_000L),
    /** Full engine restart: only when nothing lighter applies or worked. */
    RESTART_ENGINE(60_000L),
    /** Nothing more to try quickly: keep the slow back-off schedule and say why. */
    BACKOFF(0L)
}

/**
 * What the architecture of the running connection allows. The planner never proposes a step that is not possible
 * (a "hop repair" on an engine that cannot restart a single hop would be a lie).
 */
data class RecoveryCaps(
    val canResetDns: Boolean = true,
    val canReattachBridge: Boolean = true,
    val canRepairHop: Boolean = false,
    val canRecycleUpstream: Boolean = false,
    val canSwitchTransport: Boolean = false
)

object RecoveryPlanner {
    /**
     * The ladder for one failure kind, in order. Always ends in either [RecoveryStep.RESTART_ENGINE] or, for kinds a restart
     * cannot fix, [RecoveryStep.BACKOFF]. Steps the architecture cannot do are left out.
     */
    fun ladder(kind: FailureKind, hopFailed: Boolean, caps: RecoveryCaps): List<RecoveryStep> {
        val out = ArrayList<RecoveryStep>(6)
        fun add(s: RecoveryStep, ok: Boolean = true) { if (ok) out.add(s) }
        when (kind) {
            FailureKind.NETWORK_UNAVAILABLE -> return listOf(RecoveryStep.WAIT_NETWORK)
            FailureKind.NETWORK_CHANGED, FailureKind.DNS -> {
                add(RecoveryStep.DNS_RESET, caps.canResetDns)
                add(RecoveryStep.REPROBE)
                add(RecoveryStep.RECYCLE_UPSTREAM, caps.canRecycleUpstream)
                add(RecoveryStep.RESTART_ENGINE)
            }
            FailureKind.TUN -> {
                add(RecoveryStep.REATTACH_BRIDGE, caps.canReattachBridge)
                add(RecoveryStep.RESTART_ENGINE)
            }
            FailureKind.INTERNAL_CHAIN -> {
                add(RecoveryStep.REPAIR_HOP, caps.canRepairHop && hopFailed)
                add(RecoveryStep.RESTART_ENGINE)
            }
            FailureKind.CERTIFICATE, FailureKind.REMOTE_UNAVAILABLE -> {
                // Persistent: a fresh upstream session may find another edge address that verifies; after that, only the slow schedule.
                add(RecoveryStep.RECYCLE_UPSTREAM, caps.canRecycleUpstream)
                add(RecoveryStep.BACKOFF)
            }
            FailureKind.HTTP2, FailureKind.HTTP3_QUIC, FailureKind.HTTP11 -> {
                add(RecoveryStep.RECYCLE_UPSTREAM, caps.canRecycleUpstream)
                add(RecoveryStep.SWITCH_TRANSPORT, caps.canSwitchTransport)
                add(RecoveryStep.RESTART_ENGINE)
            }
            FailureKind.TLS_HANDSHAKE, FailureKind.TCP, FailureKind.UPSTREAM_TIMEOUT, FailureKind.SOCKS, FailureKind.UNKNOWN -> {
                add(RecoveryStep.REPROBE)
                add(RecoveryStep.RECYCLE_UPSTREAM, caps.canRecycleUpstream)
                add(RecoveryStep.SWITCH_TRANSPORT, caps.canSwitchTransport && kind != FailureKind.SOCKS)
                add(RecoveryStep.RESTART_ENGINE)
            }
        }
        return out
    }
}

/**
 * One outage from first failure to recovery (or to the slow schedule). Hands out the next untried step, remembers what
 * failed, and ends in a safe place: when the ladder is used up the answer is [RecoveryStep.BACKOFF] or the full restart,
 * never "try the same thing again". The caller runs [next]'s step under its timeout and reports [succeeded] or [failed].
 */
class RecoveryEpisode(val kind: FailureKind, hopFailed: Boolean, caps: RecoveryCaps) {
    private val steps = RecoveryPlanner.ladder(kind, hopFailed, caps)
    private var index = 0
    var recovered = false
        private set

    /** The step to run now; null once recovered. After the ladder it stays on its last step ([RecoveryStep.RESTART_ENGINE] or [RecoveryStep.BACKOFF]). */
    fun next(): RecoveryStep? = if (recovered) null else steps[index.coerceAtMost(steps.lastIndex)]

    fun failed() { if (index < steps.lastIndex) index++ }

    fun succeeded() { recovered = true }

    /** The full ladder, for the log line that says what the plan is. */
    fun plan(): List<RecoveryStep> = steps

    /** True once only the final step is left (the caller is about to restart or to wait). */
    val exhausted: Boolean get() = index >= steps.lastIndex
}
