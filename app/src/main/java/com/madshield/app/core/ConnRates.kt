package com.madshield.app.core

/**
 * Bytes per second of each listed connection, worked out from two snapshots of the Connections page. Nothing runs
 * between snapshots: the page asks for one every two seconds while it is open, and this only subtracts the last
 * totals from the new ones. A connection that was not in the previous snapshot has no rate yet (shown as 0).
 *
 * Pure (the time comes in as an argument), so it is tested off-device.
 */
class ConnRates {
    data class Rate(val up: Long, val down: Long)

    private class Base(val up: Long, val down: Long)

    private var prev: Map<String, Base> = emptyMap()
    private var prevAtMs = 0L

    /** @return the rate of every row in [rows], by [key]. */
    fun update(rows: List<ConnView>, nowMs: Long): Map<String, Rate> {
        val dt = nowMs - prevAtMs
        val before = prev
        val out = HashMap<String, Rate>(rows.size * 2)
        val next = HashMap<String, Base>(rows.size * 2)
        for (c in rows) {
            val k = key(c)
            next[k] = Base(c.upBytes, c.downBytes)
            val b = before[k]
            out[k] = if (b == null || dt <= 0L) Rate(0, 0) else Rate(
                perSecond(c.upBytes - b.up, dt),
                perSecond(c.downBytes - b.down, dt)
            )
        }
        prev = next
        prevAtMs = nowMs
        return out
    }

    /** Forget the last snapshot (the page closed, or the tunnel restarted and every total began again). */
    fun reset() {
        prev = emptyMap()
        prevAtMs = 0L
    }

    private fun perSecond(delta: Long, dtMs: Long): Long = if (delta <= 0L) 0L else delta * 1000L / dtMs

    companion object {
        /** TCP and UDP ids are different counters, so the protocol is part of the key. */
        fun key(c: ConnView): String = (if (c.proto == ConnProto.UDP) "u" else "t") + c.id
    }
}
