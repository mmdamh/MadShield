package com.madshield.app.core

import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

/**
 * A 0..100 stability score for anything that can be chosen between: an edge address, a transport. Built only from what
 * really happened (successes, failures, timeouts, TLS failures, upstream failures, reconnects, the latency of successful
 * attempts); nothing is guessed and nothing is measured on purpose for it. No worker, no timer: old events fade when the
 * score is READ (exponential decay by the time passed), so an idle app costs nothing.
 *
 * Shape of the score:
 *  - reliability dominates (85%): decayed successes against decayed weighted failures, with a neutral prior so an
 *    unknown candidate starts in the middle, neither best nor worst;
 *  - reconnect events ("this one kept dropping") subtract a flap penalty, so a LOW-LATENCY candidate that flaps does not
 *    rank best;
 *  - latency is a bounded tie-breaker (15%): it can never outweigh reliability.
 *
 * [pick] adds hysteresis: the current choice stays unless a challenger is better by [margin] points, which is what
 * keeps two similar candidates from trading places every few minutes.
 */
class StabilityScore(
    private val halfLifeMs: Long = HALF_LIFE_MS,
    private val maxKeys: Int = MAX_KEYS
) {
    companion object {
        const val HALF_LIFE_MS = 15 * 60_000L
        const val MAX_KEYS = 64
        const val PICK_MARGIN = 8
        const val NEUTRAL = 50
        private const val LATENCY_BEST_MS = 80.0
        private const val LATENCY_WORST_MS = 2_000.0
    }

    enum class Outcome(val weight: Double) {
        SUCCESS(1.0), FAILURE(1.0), TIMEOUT(1.2), TLS_FAILURE(1.5), UPSTREAM_FAILURE(1.0)
    }

    private class Entry(var at: Long) {
        var ok = 0.0
        var bad = 0.0
        var flaps = 0.0
        var latency = -1.0 // EWMA of successful attempts, -1 = none yet
    }

    private val entries = LinkedHashMap<String, Entry>(16, 0.75f, true) // access order: eviction drops the least recently used

    private fun fade(e: Entry, now: Long) {
        val dt = now - e.at
        if (dt <= 0) return
        val f = 0.5.pow(dt.toDouble() / halfLifeMs)
        e.ok *= f; e.bad *= f; e.flaps *= f
        e.at = now
    }

    @Synchronized fun record(key: String, outcome: Outcome, nowMs: Long, latencyMs: Long? = null) {
        val e = entries.getOrPut(key) { Entry(nowMs) }
        fade(e, nowMs)
        if (outcome == Outcome.SUCCESS) {
            e.ok += 1.0
            if (latencyMs != null && latencyMs >= 0) e.latency = if (e.latency < 0) latencyMs.toDouble() else e.latency * 0.7 + latencyMs * 0.3
        } else e.bad += outcome.weight
        trim()
    }

    /** The connection that used [key] dropped (a reconnect followed). Counts against it more than a single failure. */
    @Synchronized fun recordFlap(key: String, nowMs: Long) {
        val e = entries.getOrPut(key) { Entry(nowMs) }
        fade(e, nowMs)
        e.flaps += 1.0
        trim()
    }

    private fun trim() {
        while (entries.size > maxKeys) {
            val it = entries.entries.iterator()
            it.next(); it.remove()
        }
    }

    /** 0..100; [NEUTRAL] for a key never seen. */
    @Synchronized fun score(key: String, nowMs: Long): Int {
        val e = entries[key] ?: return NEUTRAL
        fade(e, nowMs)
        val reliability = (e.ok + 1.0) / (e.ok + e.bad + 2.0) // prior: one imaginary success and one failure
        val flapPenalty = min(0.5, 0.15 * e.flaps)
        val lat = if (e.latency < 0) 0.5
        else 1.0 - min(1.0, max(0.0, (e.latency - LATENCY_BEST_MS) / (LATENCY_WORST_MS - LATENCY_BEST_MS)))
        val s = 100.0 * (0.85 * reliability * (1.0 - flapPenalty) + 0.15 * lat)
        return s.toInt().coerceIn(0, 100)
    }

    /** [candidates] best first; ties keep the caller's order (the user's, or the order of the list). */
    @Synchronized fun rank(candidates: List<String>, nowMs: Long): List<String> =
        candidates.withIndex().sortedWith(compareByDescending<IndexedValue<String>> { score(it.value, nowMs) }.thenBy { it.index }).map { it.value }

    /** The best candidate, but [current] keeps its place unless the best beats it by [margin] points. */
    @Synchronized fun pick(candidates: List<String>, current: String?, nowMs: Long, margin: Int = PICK_MARGIN): String? {
        val best = rank(candidates, nowMs).firstOrNull() ?: return null
        if (current == null || current !in candidates || best == current) return best
        return if (score(best, nowMs) - score(current, nowMs) >= margin) best else current
    }

    @Synchronized fun forget(key: String) { entries.remove(key) }

    @Synchronized fun clear() { entries.clear() }

    @Synchronized fun size(): Int = entries.size
}
