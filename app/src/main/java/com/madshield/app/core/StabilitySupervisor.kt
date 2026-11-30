package com.madshield.app.core

/**
 * The one object the connection services ask when something is wrong. It owns no thread and no timer: the service's
 * existing health loop calls it (event-driven, at the cadence [PowerPolicy] already sets), and it answers from the
 * pieces of the stability layer, so a single place decides:
 *
 *  - what KIND of failure it is ([FailureClassifier]) and how long to wait ([AdaptiveBackoff] + [StormGuard]);
 *  - whether a LIGHT repair can heal it without restarting the engine ([runLight], the ladder of [RecoveryPlanner]);
 *  - whether a quiet-but-sending tunnel is half-open ([HalfOpenDetector]) and an end-to-end check is justified;
 *  - which transport to use now ([TransportAdvisor]) and how stable each choice has been ([StabilityScore]).
 *
 * The Kill Switch and the routing are not here and are never touched by it: a light step only resets a DNS cache, waits
 * and probes again, or asks the core to open a new upstream session. Anything that stops the engine stays with the
 * service, which already keeps the TUN (and with it the firewall) up while the engine is down.
 *
 * Everything outside the clock and the two callbacks is pure, so the whole decision path is unit-tested without Android.
 */
class StabilitySupervisor(
    private val clock: () -> Long,
    sink: (String) -> Unit,
    val caps: RecoveryCaps = RecoveryCaps(),
    supportedTransports: Set<WireTransport> = setOf(WireTransport.H3, WireTransport.H2),
    debug: Boolean = false
) {
    val counters = StabilityCounters()
    val ledger = FailureLedger()
    val storm = StormGuard()
    val gate = RecoveryGate()
    val halfOpen = HalfOpenDetector()
    val depth = HealthDepthPolicy()
    val advisor = TransportAdvisor(supportedTransports)
    val score = StabilityScore()
    val stages = StageTimer(clock)
    val log = StabilityLog(sink, debug)

    @Volatile var lastKind: FailureKind? = null
        private set
    @Volatile var lastFinalReason: String? = null
        private set
    @Volatile var lastVerdict: HealthVerdict? = null
        private set
    @Volatile var currentTransport: WireTransport? = null
        private set

    // ------------------------------------------------------------------ failures and waiting

    /**
     * What kind of failure is this? [reason] is the engine's own words (may be null), [stalled] is "alive but no endpoint
     * found in several scans", [engineAlive] says the process still runs while its probe failed. With no words at all, an
     * engine that is alive and does not answer is a silent upstream, and one that is gone is unknown.
     */
    fun classify(reason: String?, stalled: Boolean, engineAlive: Boolean, chainFailure: Boolean = false): FailureKind {
        val k = FailureClassifier.classify(reason)
        if (k != FailureKind.UNKNOWN) return k
        if (stalled) return FailureKind.REMOTE_UNAVAILABLE
        if (chainFailure) return FailureKind.INTERNAL_CHAIN
        return if (engineAlive) FailureKind.UPSTREAM_TIMEOUT else FailureKind.UNKNOWN
    }

    /**
     * A failure the service is about to wait out and retry. Records it (ledger, storm guard, counters, log) and returns
     * the wait. [attempt] is the service's recovery counter; the plan says what the counter becomes next ([AdaptiveBackoff.Plan.attempt]).
     */
    fun plan(kind: FailureKind, attempt: Int, screenOn: Boolean, jitter: Double): AdaptiveBackoff.Plan {
        val now = clock()
        val run = ledger.record(kind)
        counters.failure(kind)
        counters.recoveriesStarted.incrementAndGet()
        lastKind = kind
        storm.record(now)
        val stormy = storm.stormy(now)
        val p = AdaptiveBackoff.plan(kind, attempt, screenOn, jitter, stormy, run)
        if (p.storm) counters.stormCooldowns.incrementAndGet()
        val persistent = ledger.isPersistent(kind)
        lastFinalReason = if (persistent) ledger.finalReason(kind) else null
        val wait = if (p.waitForNetwork) "waits for the network" else "retry in ${p.delayMs / 1000}s"
        log.log(
            if (persistent) LogLevel.WARN else LogLevel.INFO, "plan:${kind.name}",
            "${kind.label} failure #$run: $wait" + (if (p.storm) " (reconnect storm: slowed down)" else ""), now
        )
        if (persistent) log.log(LogLevel.WARN, "final:${kind.name}", ledger.finalReason(kind), now)
        return p
    }

    /** The connection is carrying traffic and has held long enough to count (the service calls this once per stable minute). */
    fun onStable(transportInUse: WireTransport?) {
        val now = clock()
        ledger.success()
        storm.reset()
        lastFinalReason = null
        if (transportInUse != null) {
            advisor.onSuccess(transportInUse, now)
            score.record("transport:${transportInUse.stored}", StabilityScore.Outcome.SUCCESS, now)
            currentTransport = transportInUse
        }
    }

    /** A different network (Wi-Fi to mobile, a new interface), or the network came back. */
    fun onNetworkChanged() {
        val now = clock()
        ledger.networkChanged()
        storm.reset()
        advisor.onNetworkChanged()
        halfOpen.resume()
        depth.reset()
        lastFinalReason = null
        log.log(LogLevel.INFO, "network-changed", "network changed: failure state reset, one verifying check follows", now)
    }

    /** The phone woke from sleep: what was known about the tunnel is stale, check it once. */
    fun onWake() { halfOpen.resume() }

    // ------------------------------------------------------------------ health

    /** One reading of the tunnel's counters (the service already reads them; this costs nothing extra). */
    fun onCounters(txBytes: Long, rxBytes: Long): HalfOpenDetector.Verdict {
        val v = halfOpen.onCounters(txBytes, rxBytes, clock())
        if (v == HalfOpenDetector.Verdict.HALF_OPEN) counters.halfOpenDetections.incrementAndGet()
        return v
    }

    /**
     * The tunnel is sending and nothing comes back, or everything known is stale after a wake: may ONE end-to-end check
     * run now? True means the caller must run it and then call [endToEndDone].
     */
    fun mayCheckEndToEnd(urgent: Boolean): Boolean {
        val ok = depth.tryBeginE2e(clock(), urgent)
        if (ok) counters.e2eChecks.incrementAndGet()
        return ok
    }

    fun endToEndDone(ok: Boolean) {
        depth.e2eDone()
        if (!ok) {
            val v = HealthVerdict(Health.BAD, HealthLayer.END_TO_END, FailureKind.UPSTREAM_TIMEOUT, "connected, but no real connection goes through the tunnel", connectedButNoInternet = true)
            lastVerdict = v
            log.log(LogLevel.WARN, "e2e-failed", "end-to-end check failed: connected, but no real connection goes through the tunnel", clock())
        } else lastVerdict = HealthVerdict(Health.HEALTHY, null, null, "end-to-end check passed")
    }

    fun cheapProbe() { counters.cheapProbes.incrementAndGet() }

    fun tick() { counters.healthTicks.incrementAndGet() }

    // ------------------------------------------------------------------ light recovery

    data class StepRun(val step: RecoveryStep, val ok: Boolean, val ms: Long)

    data class LightResult(
        /** A light step made the connection healthy again: nothing was restarted. */
        val recovered: Boolean,
        /** The step the service must take itself (restart, transport switch, back-off, wait); null when [recovered]. */
        val next: RecoveryStep?,
        val ran: List<StepRun>
    )

    private val lightSteps = setOf(RecoveryStep.DNS_RESET, RecoveryStep.REPROBE, RecoveryStep.REATTACH_BRIDGE, RecoveryStep.REPAIR_HOP, RecoveryStep.RECYCLE_UPSTREAM)

    /**
     * Runs the light steps of the ladder for [kind], one at a time, until one of them makes the connection healthy or the
     * ladder reaches a step only the service can take. [exec] runs one step (under its own timeout) and answers "healthy
     * now?"; [cancelled] is checked before every step. Only one recovery runs at a time ([gate]); a second caller gets
     * `LightResult(false, null, empty)` and its request is remembered (reported by [RecoveryGate.finish]).
     */
    fun runLight(
        kind: FailureKind,
        hopFailed: Boolean,
        source: RecoveryGate.Source,
        exec: (RecoveryStep) -> Boolean,
        cancelled: () -> Boolean
    ): LightResult {
        val ticket = gate.tryBegin(source, clock())
        if (ticket == null) {
            counters.coalescedTriggers.incrementAndGet()
            return LightResult(false, null, emptyList())
        }
        val ep = RecoveryEpisode(kind, hopFailed, caps)
        val ran = ArrayList<StepRun>(4)
        try {
            log.log(LogLevel.INFO, "ladder:${kind.name}", "recovering from ${kind.label}: ${ep.plan().joinToString(" > ") { it.name.lowercase() }}", clock())
            while (true) {
                val step = ep.next() ?: break
                if (step !in lightSteps) break
                if (cancelled() || ticket.cancelled) return LightResult(false, step, ran)
                val began = clock()
                counters.step(step)
                val ok = try { exec(step) } catch (e: Exception) { false }
                val took = (clock() - began).coerceAtLeast(0L)
                ran.add(StepRun(step, ok, took))
                stages.record("recovery ${step.name.lowercase()}", took)
                if (ok) {
                    ep.succeeded()
                    counters.recoveriesSucceeded.incrementAndGet()
                    log.log(LogLevel.INFO, "healed:${step.name}", "recovered without a restart: ${step.name.lowercase()} worked after ${took}ms", clock())
                    return LightResult(true, null, ran)
                }
                if (ep.exhausted) break // a ladder ends in a step only the service takes; this only guards against a light last step
                ep.failed()
            }
            val next = ep.next()
            if (next != null && next !in lightSteps) log.log(LogLevel.INFO, "heavy:${next.name}", "light recovery did not help: next is ${next.name.lowercase()}", clock())
            counters.recoveriesFailed.incrementAndGet()
            return LightResult(false, if (next != null && next in lightSteps) RecoveryStep.RESTART_ENGINE else next, ran)
        } finally {
            val fin = gate.finish(ticket, clock())
            if (fin.coalesced) counters.coalescedTriggers.incrementAndGet()
        }
    }

    // ------------------------------------------------------------------ transport

    /**
     * Which transport to use for the next engine start, given what the user chose. A fallback is a temporary detour: the
     * user's setting is not changed, and [TransportAdvisor.Advice.retryUserAtMs] says when the way back opens.
     */
    fun transportFor(user: WireTransport): TransportAdvisor.Advice {
        val a = advisor.advise(user, clock())
        if (a.isFallback && currentTransport != a.transport) {
            counters.transportSwitches.incrementAndGet()
            log.log(LogLevel.INFO, "transport:${a.transport}", "transport ${a.transport.stored} instead of ${user.stored}: ${a.reason}", clock())
        }
        currentTransport = a.transport
        return a
    }

    /** A failure seen while [transport] was in use; may demote it. Returns true when the advisor now wants another transport. */
    fun transportFailed(transport: WireTransport, kind: FailureKind): Boolean {
        val demoted = advisor.onFailure(transport, kind, clock())
        score.record("transport:${transport.stored}", if (kind == FailureKind.UPSTREAM_TIMEOUT) StabilityScore.Outcome.TIMEOUT else StabilityScore.Outcome.FAILURE, clock())
        return demoted
    }

    // ------------------------------------------------------------------ report

    /** Lines for the Diagnostics screen and the report: real counts, the last failure, the stage times. No figure is derived. */
    fun report(): List<String> {
        val out = ArrayList<String>()
        lastKind?.let { out.add("last failure: ${it.label}") }
        lastFinalReason?.let { out.add(it) }
        currentTransport?.let { out.add("transport: ${it.stored}") }
        lastVerdict?.let { out.add("health: ${it.detail}") }
        out.addAll(counters.lines())
        out.addAll(stages.lines())
        return out
    }
}
