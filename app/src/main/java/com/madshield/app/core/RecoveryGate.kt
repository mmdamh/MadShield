package com.madshield.app.core

/**
 * The one door a recovery goes through. The health loop, the network watcher and the stability supervisor can all notice
 * a problem within the same second; without a door each would start its own recovery and they would tear down each
 * other's work (two engine restarts, a reconnect storm, a Kill Switch that flaps).
 *
 *  - [tryBegin] admits ONE recovery at a time. A second request while one runs is not lost: it is remembered as a
 *    coalesced trigger and [finish] reports it, so the caller can look again once instead of running twice.
 *  - A trigger that arrives within [minGapMs] of the end of the last recovery is a duplicate (the same network event
 *    delivered twice) and is dropped.
 *  - [cancel] ends the running recovery's [Ticket] (its [Ticket.cancelled] turns true); well-behaved steps check it.
 *
 * Pure bookkeeping: no threads, no timers, the clock is a parameter. Thread-safe.
 */
class RecoveryGate(private val minGapMs: Long = MIN_GAP_MS) {
    companion object {
        const val MIN_GAP_MS = 1_500L
    }

    enum class Source { HEALTH, NETWORK, SUPERVISOR, USER }

    class Ticket internal constructor(val id: Long, val source: Source, val startedMs: Long) {
        @Volatile var cancelled: Boolean = false
            internal set
    }

    data class Finished(val coalesced: Boolean, val strongest: Source?)

    private var seq = 0L
    private var running: Ticket? = null
    private var lastEndMs = Long.MIN_VALUE / 2
    private var pending: Source? = null

    /** @return a ticket when this caller may recover now, null when one already runs (this request is remembered) or it is a duplicate. */
    @Synchronized fun tryBegin(source: Source, nowMs: Long): Ticket? {
        if (running != null) {
            pending = strongest(pending, source)
            return null
        }
        // A user request always goes through; automatic ones that follow too closely are the same event twice.
        if (source != Source.USER && nowMs - lastEndMs < minGapMs) return null
        val t = Ticket(++seq, source, nowMs)
        running = t
        pending = null
        return t
    }

    /** The recovery ended (well or badly). @return whether other triggers arrived meanwhile. */
    @Synchronized fun finish(ticket: Ticket, nowMs: Long): Finished {
        if (running !== ticket) return Finished(false, null)
        running = null
        lastEndMs = nowMs
        val p = pending
        pending = null
        return Finished(p != null, p)
    }

    /** Ends the running recovery's ticket; the owner notices through [Ticket.cancelled]. */
    @Synchronized fun cancel() {
        running?.cancelled = true
    }

    @Synchronized fun active(): Boolean = running != null

    /** Back to the start (a new connection). */
    @Synchronized fun reset() {
        running?.cancelled = true
        running = null
        pending = null
        lastEndMs = Long.MIN_VALUE / 2
    }

    private fun strongest(a: Source?, b: Source): Source =
        if (a == null) b else if (rank(b) > rank(a)) b else a

    private fun rank(s: Source) = when (s) { Source.USER -> 3; Source.NETWORK -> 2; Source.SUPERVISOR -> 1; Source.HEALTH -> 0 }
}
