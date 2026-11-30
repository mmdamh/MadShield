package com.madshield.app.core

import java.util.concurrent.atomic.AtomicLong

enum class LogLevel { DEBUG, INFO, WARN, ERROR }

/**
 * The stability layer's log: leveled, de-duplicated, and free of secrets. It writes through [sink] (the in-app ring log
 * in production), so nothing new is stored and the zero-log rule holds: the log is wiped with the connection.
 *
 *  - [LogLevel.DEBUG] lines are dropped unless [debug] is on, so a stable connection logs next to nothing;
 *  - the same [key] repeated within [windowMs] is counted, and one "(repeated N times)" line follows when the run ends;
 *  - every message goes through [redact] first: tokens, passwords, proxy credentials and URL user-info never reach the log.
 */
class StabilityLog(
    private val sink: (String) -> Unit,
    private val debug: Boolean = false,
    private val windowMs: Long = 30_000L
) {
    companion object {
        private val secretPairs = Regex("(?i)\\b(token|password|passwd|pass|secret|auth|authorization|apikey|api_key|session|cookie)\\b(\\s*[=:]\\s*)([^\\s,;&\"']+)")
        private val bearer = Regex("(?i)\\bbearer\\s+[A-Za-z0-9._~+/=-]+")
        private val userInfo = Regex("(?i)\\b([a-z][a-z0-9+.-]*://)[^/\\s@:]+:[^/\\s@]+@")
        private val longHex = Regex("\\b[0-9a-fA-F]{32,}\\b")

        /** Removes what must never be logged. Idempotent. */
        fun redact(text: String): String =
            text.replace(userInfo, "$1***@")
                .replace(bearer, "bearer ***")
                .replace(secretPairs) { m -> "${m.groupValues[1]}${m.groupValues[2]}***" }
                .replace(longHex, "***")
    }

    private var lastKey: String? = null
    private var lastMsg = ""
    private var lastLevel = LogLevel.INFO
    private var lastAt = 0L
    private var repeats = 0

    @Synchronized fun log(level: LogLevel, key: String, message: String, nowMs: Long) {
        if (level == LogLevel.DEBUG && !debug) return
        if (key == lastKey && nowMs - lastAt <= windowMs) {
            repeats++
            lastAt = nowMs
            return
        }
        flushLocked()
        lastKey = key; lastMsg = message; lastLevel = level; lastAt = nowMs; repeats = 0
        sink(format(level, message))
    }

    /** Writes the pending "repeated" line, if any (call before the connection ends and on a different event). */
    @Synchronized fun flush() = flushLocked()

    private fun flushLocked() {
        if (repeats > 0) sink(format(lastLevel, "$lastMsg (repeated $repeats more times)"))
        repeats = 0
        lastKey = null
    }

    private fun format(level: LogLevel, message: String): String =
        "[stability] ${if (level == LogLevel.INFO) "" else level.name.lowercase() + ": "}${redact(message)}"
}

/**
 * Plain counters of what the stability layer did. They are also the battery instrumentation: how many health probes and
 * end-to-end checks ran, how many recoveries and engine restarts, how many wake-ups of the health loop. A number here is
 * a COUNT of real events in this process; it is never an estimate, and no energy figure is derived from it.
 */
class StabilityCounters {
    private val failures = Array(FailureKind.entries.size) { AtomicLong() }
    private val steps = Array(RecoveryStep.entries.size) { AtomicLong() }
    val healthTicks = AtomicLong()
    val cheapProbes = AtomicLong()
    val e2eChecks = AtomicLong()
    val recoveriesStarted = AtomicLong()
    val recoveriesSucceeded = AtomicLong()
    val recoveriesFailed = AtomicLong()
    val engineRestarts = AtomicLong()
    val transportSwitches = AtomicLong()
    val stormCooldowns = AtomicLong()
    val coalescedTriggers = AtomicLong()
    val halfOpenDetections = AtomicLong()

    fun failure(kind: FailureKind) { failures[kind.ordinal].incrementAndGet() }
    fun step(step: RecoveryStep) { steps[step.ordinal].incrementAndGet() }
    fun failureCount(kind: FailureKind): Long = failures[kind.ordinal].get()
    fun stepCount(step: RecoveryStep): Long = steps[step.ordinal].get()

    /** One short line per non-zero counter, for the Diagnostics screen and the report. */
    fun lines(): List<String> {
        val out = ArrayList<String>()
        fun add(name: String, v: Long) { if (v > 0) out.add("$name: $v") }
        add("health loop ticks", healthTicks.get())
        add("cheap probes", cheapProbes.get())
        add("end-to-end checks", e2eChecks.get())
        add("recoveries started", recoveriesStarted.get())
        add("recoveries succeeded", recoveriesSucceeded.get())
        add("recoveries failed", recoveriesFailed.get())
        add("engine restarts", engineRestarts.get())
        add("transport switches", transportSwitches.get())
        add("storm cooldowns", stormCooldowns.get())
        add("coalesced triggers", coalescedTriggers.get())
        add("half-open detections", halfOpenDetections.get())
        for (k in FailureKind.entries) add("failures: ${k.label}", failureCount(k))
        for (s in RecoveryStep.entries) add("steps: ${s.name.lowercase()}", stepCount(s))
        return out
    }

    fun reset() {
        failures.forEach { it.set(0) }; steps.forEach { it.set(0) }
        healthTicks.set(0); cheapProbes.set(0); e2eChecks.set(0); recoveriesStarted.set(0); recoveriesSucceeded.set(0)
        recoveriesFailed.set(0); engineRestarts.set(0); transportSwitches.set(0); stormCooldowns.set(0)
        coalescedTriggers.set(0); halfOpenDetections.set(0)
    }
}

/**
 * Durations of the stages of one connection or recovery (engine start, bridge attach, first probe, a recovery step), kept
 * as the last value and the total per stage. Clock injected, so tests do not sleep. Bounded: one slot per stage name.
 */
class StageTimer(private val clock: () -> Long) {
    private val open = HashMap<String, Long>()
    private val last = LinkedHashMap<String, Long>()

    @Synchronized fun begin(stage: String) { open[stage] = clock() }

    /** @return the stage's duration in ms, or null when it was never begun. */
    @Synchronized fun end(stage: String): Long? {
        val start = open.remove(stage) ?: return null
        val d = (clock() - start).coerceAtLeast(0L)
        last[stage] = d
        return d
    }

    /** A duration measured elsewhere (a step that reports how long it took). */
    @Synchronized fun record(stage: String, ms: Long) { last[stage] = ms.coerceAtLeast(0L) }

    @Synchronized fun lastMs(stage: String): Long? = last[stage]

    @Synchronized fun lines(): List<String> = last.map { "${it.key}: ${it.value} ms" }

    @Synchronized fun clear() { open.clear(); last.clear() }
}
