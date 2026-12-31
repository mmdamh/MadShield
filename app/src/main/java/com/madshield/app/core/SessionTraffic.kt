package com.madshield.app.core

/** Bytes this connection has sent and received through the tunnel. */
data class SessionBytes(val up: Long = 0, val down: Long = 0)

/**
 * Turns a tunnel engine's raw byte counter into the usage of the CURRENT connection (the Home page's numbers).
 *
 * The raw counter cannot be shown as it is: the sing-box TUN engine reads the counter of the VPN interface, which can
 * hold everything since the phone booted, and hev's counter starts again from zero whenever the engine is restarted in
 * the middle of a connection. So only what the counter GREW while an engine was running is added up here.
 *
 * It owns no timer: it is fed from readings other code takes anyway, and once right before an engine is stopped.
 */
class SessionTraffic {
    private var prev: TunCounters? = null
    private var running = false
    private var up = 0L
    private var down = 0L
    private var counted = false

    /** A new connection: the totals start again from zero. */
    @Synchronized
    fun newConnection() {
        prev = null; running = false; up = 0; down = 0; counted = false
    }

    /**
     * An engine is running now. [startedFrom] is what its counter showed before it carried anything: zero for an engine
     * that counts from its own start, the reading taken just before for an interface counter, or null when that could not
     * be read (the first reading then only sets the baseline).
     */
    @Synchronized
    fun engineStarted(startedFrom: TunCounters?) {
        prev = startedFrom; running = true
        if (startedFrom != null) counted = true
    }

    /** The engine is about to be stopped: [last] is its final reading. Readings are ignored until the next start. */
    @Synchronized
    fun engineStopping(last: TunCounters?) {
        add(last)
        prev = null; running = false
    }

    /** Adds what [raw] grew since the previous reading. @return the totals, or null when nothing could ever be counted. */
    @Synchronized
    fun sample(raw: TunCounters?): SessionBytes? {
        add(raw)
        return if (counted) SessionBytes(up, down) else null
    }

    private fun add(raw: TunCounters?) {
        if (!running || raw == null) return
        val p = prev
        // A counter that went backwards was reset under our feet: start from the new value and add nothing, so a
        // since-boot number can never be added by mistake.
        if (p != null) {
            up += (raw.txBytes - p.txBytes).coerceAtLeast(0)
            down += (raw.rxBytes - p.rxBytes).coerceAtLeast(0)
        }
        prev = raw
        counted = true
    }
}
