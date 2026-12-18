package com.madshield.app.core

/**
 * How often the services poll while connected. Pattern from ZedSecure's PowerPolicy (which is how it
 * stopped heating phones): fast while the screen is on, slow while it is off, slower still once the
 * screen has been off and the tunnel quiet for a while ([IdleTracker]). Every poll wakes the CPU, and
 * with the screen off nothing is watching the result.
 */
object PowerPolicy {
    data class Cadence(val healthMs: Long, val logCountersEveryTicks: Int, val sampleCpu: Boolean)

    const val SCREEN_ON_HEALTH_MS = 5_000L
    const val SCREEN_OFF_HEALTH_MS = 30_000L

    /** Screen off AND quiet for [IdleTracker.IDLE_AFTER_MS]. Kept at 60 s: a dead engine is still noticed in ~2 min. */
    const val IDLE_HEALTH_MS = 60_000L

    fun cadence(screenOn: Boolean, idle: Boolean = false): Cadence = when {
        screenOn -> Cadence(SCREEN_ON_HEALTH_MS, 6, sampleCpu = true)
        idle -> Cadence(IDLE_HEALTH_MS, 0, sampleCpu = false)
        else -> Cadence(SCREEN_OFF_HEALTH_MS, 0, sampleCpu = false)
    }

    /** An outage needs ~2 failed probes on screen, but never less than this wall-clock time. */
    const val UNRESPONSIVE_RESTART_AFTER_MS = 60_000L

    /**
     * "No network" must last this long before the engine is paused. A Wi-Fi to mobile handover can report it
     * for a moment on some phones, and stopping the engine then would cost a full restart for nothing.
     */
    const val OFFLINE_GRACE_MS = 5_000L

    /**
     * While waiting for a network the system callback wakes the waiter at once. This slow poll is only a safety net
     * for phones where the callback never reports the loss or the return (one cheap system call per wake-up).
     * Screen on: [OFFLINE_POLL_MS]; screen off: [OFFLINE_POLL_SCREEN_OFF_MS], nobody is watching and every wake-up costs.
     */
    const val OFFLINE_POLL_MS = 30_000L
    const val OFFLINE_POLL_SCREEN_OFF_MS = 120_000L

    fun offlinePollMs(screenOn: Boolean): Long = if (screenOn) OFFLINE_POLL_MS else OFFLINE_POLL_SCREEN_OFF_MS

    /**
     * Timeouts of the health probe (loopback SOCKS5 greeting). The old 250/400 ms were fine for an idle core but a
     * core or Psiphon busy on a loaded phone can answer later, and one slow answer was counted as an outage. A
     * healthy engine still answers in microseconds, so the larger limits cost nothing; they only apply when it is slow.
     */
    const val HEALTH_CONNECT_TIMEOUT_MS = 500
    const val HEALTH_READ_TIMEOUT_MS = 1_500

    /**
     * Pause between two readiness polls while the engine is starting. Fast at first (a normal start is a second or
     * two), then slower: a chain such as Psiphon or Tor can take minutes, and 6 polls a second for that long only
     * keeps the CPU awake.
     */
    fun readyPollMs(elapsedMs: Long, baseMs: Long = 150L): Long = when {
        elapsedMs < 10_000L -> baseMs
        elapsedMs < 60_000L -> maxOf(baseMs, 500L)
        else -> maxOf(baseMs, 1_000L)
    }
}

/**
 * The "Battery saver" profile: engine settings that trade a little detection speed for far fewer radio wake-ups.
 * Pure and explicit so the exact values are visible and tested.
 *
 * - WireGuard health probe every [WG_HEALTH_SECS] s instead of ~3 s. The core only reads this variable when it was
 *   built with the update15 core patch (scripts/patch-core.py); an unpatched core ignores it and keeps its own 3 s.
 * - Stale limit [WG_STALE_SECS] s instead of 10 s. A limit shorter than a few probe intervals declares a working
 *   tunnel dead after one lost packet (the 4-5 minute reconnect cycle seen in field logs); it must stay well above
 *   the probe interval.
 * - WireGuard keepalive [WG_KEEPALIVE_SECS] s (the standard WireGuard value) instead of 5 s. Mobile NATs keep UDP
 *   mappings far longer than that.
 * - HTTP/2 keepalive [H2_KEEPALIVE_SECS] s instead of 15 s.
 * - HTTP/3 keepalive [H3_KEEPALIVE_SECS] s instead of 20 s, and the netstack's idle tick [IDLE_TICK_MS] ms instead
 *   of 250 ms (core variables added in update67; an older core ignores them and keeps its own values).
 */
object BatterySaver {
    const val WG_HEALTH_SECS = 10
    const val WG_STALE_SECS = 30
    const val WG_KEEPALIVE_SECS = 25
    const val H2_KEEPALIVE_SECS = 30
    const val H3_KEEPALIVE_SECS = 30
    const val IDLE_TICK_MS = 1000

    /** The stale limit must stay at least three probe intervals, or a single lost probe kills a good tunnel. */
    fun isConsistent(healthSecs: Int = WG_HEALTH_SECS, staleSecs: Int = WG_STALE_SECS): Boolean =
        staleSecs >= healthSecs * 3

    fun env(): Map<String, String> = linkedMapOf(
        "AETHER_WG_HEALTH_SECS" to WG_HEALTH_SECS.toString(),
        "AETHER_WG_STALE_SECS" to WG_STALE_SECS.toString(),
        "AETHER_WG_KEEPALIVE" to WG_KEEPALIVE_SECS.toString(),
        "AETHER_MASQUE_H2_KEEPALIVE_SECS" to H2_KEEPALIVE_SECS.toString(),
        "AETHER_MASQUE_H3_KEEPALIVE_SECS" to H3_KEEPALIVE_SECS.toString(),
        "AETHER_NETSTACK_IDLE_TICK_MS" to IDLE_TICK_MS.toString()
    )
}

/**
 * Decides when the phone is "idle": screen off and (almost) no traffic through the tunnel for
 * [IDLE_AFTER_MS]. Pure logic, fed from the health tick that already exists, so it adds no timer and
 * no wake-up of its own.
 *
 * Quiet means less than [QUIET_BYTES_PER_MIN] between two ticks (background apps always send a little,
 * so "exactly zero" would almost never happen). Once idle, only more than [BUSY_BYTES_PER_MIN] ends it;
 * the gap between the two numbers stops it flapping. Anything that says "something is happening"
 * ([wake]: screen on, network change, a failed probe) ends it at once.
 *
 * [totalBytes] is tx+rx of the tunnel bridge, or null where no counters exist (proxy-only mode). Then
 * traffic is unknown and only the screen decides.
 */
class IdleTracker {
    companion object {
        const val IDLE_AFTER_MS = 120_000L
        const val QUIET_BYTES_PER_MIN = 8L * 1024
        const val BUSY_BYTES_PER_MIN = 32L * 1024
    }

    var idle = false
        private set
    private var quietSinceMs = -1L
    private var lastBytes: Long? = null
    private var lastAtMs = 0L

    /** Call once per health tick. Returns whether the NEXT wait should use the idle cadence. */
    fun onTick(nowMs: Long, screenOn: Boolean, totalBytes: Long?): Boolean {
        if (screenOn) { wake(); lastBytes = null; return false }

        val prev = lastBytes
        val prevAt = lastAtMs
        lastBytes = totalBytes
        lastAtMs = nowMs

        // Rate in bytes per minute since the last tick; null when we cannot tell.
        val perMin: Double? = when {
            totalBytes == null -> null                       // no counters: traffic unknown
            prev == null || nowMs <= prevAt -> null          // first sample: nothing to compare yet
            totalBytes < prev -> Double.MAX_VALUE            // counter went back: tunnel restarted, treat as activity
            else -> (totalBytes - prev).toDouble() * 60_000.0 / (nowMs - prevAt)
        }

        val busy = perMin != null && perMin >= (if (idle) BUSY_BYTES_PER_MIN else QUIET_BYTES_PER_MIN).toDouble()
        if (busy) { wake(); return false }

        // Quiet, or unknown-but-screen-off. The very first sample only starts the clock.
        if (quietSinceMs < 0) quietSinceMs = if (prevAt > 0) prevAt else nowMs
        if (!idle && nowMs - quietSinceMs >= IDLE_AFTER_MS) idle = true
        return idle
    }

    /**
     * The engine cannot tell how much traffic there is (counters unavailable). [onTick] would read that as "quiet" and
     * drift into idle mode while the phone may be streaming, so the caller reports it here instead: normal cadence.
     */
    fun onUnknownCounters(): Boolean {
        wake()
        lastBytes = null
        return false
    }

    /** Screen on, network change, failed probe: back to the normal cadence right now. */
    fun wake() {
        idle = false
        quietSinceMs = -1L
    }
}

/** CPU use of a child process, from /proc/<pid>/stat (utime + stime, clock ticks). Pure parsing + maths. */
object CpuSampler {
    const val CLOCK_TICKS_PER_SEC = 100L // USER_HZ on Android/Linux

    /** utime+stime ticks from one /proc/<pid>/stat line, or null when it cannot be parsed. */
    fun parseTicks(stat: String): Long? {
        val rest = stat.substringAfterLast(')', "").trim()
        if (rest.isEmpty()) return null
        val f = rest.split(' ')
        // after ")" the fields start at #3 (state); utime is #14, stime #15 => indexes 11 and 12
        val u = f.getOrNull(11)?.toLongOrNull() ?: return null
        val s = f.getOrNull(12)?.toLongOrNull() ?: return null
        return u + s
    }

    /** Percent of ONE core used between two samples. */
    fun percent(ticksBefore: Long, ticksAfter: Long, elapsedMs: Long): Double {
        if (elapsedMs <= 0 || ticksAfter < ticksBefore) return 0.0
        val cpuSec = (ticksAfter - ticksBefore).toDouble() / CLOCK_TICKS_PER_SEC
        return cpuSec / (elapsedMs / 1000.0) * 100.0
    }
}

/** The core says "psiphon is ready;" / "tor is ready;" only when the chain really carries traffic. */
object ChainReady {
    fun isReadyLine(line: String): Boolean =
        line.contains("psiphon is ready;") || line.contains("tor is ready;")
}
