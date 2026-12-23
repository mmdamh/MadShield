package com.madshield.app.core

/**
 * update58: the text of the once-a-minute "[power]" CPU lines that name the process and relate CPU to traffic.
 * Pure, so the numbers (and the "not enough traffic to divide by" case) are tested.
 *
 * "CPU% per Mbps" = percent of ONE core / megabits per second carried by the tunnel in the same window. It is only
 * meaningful with real traffic: below [MIN_MBPS] the line says so instead of dividing by almost nothing.
 */
object CpuReport {
    const val MIN_MBPS = 0.1

    /** Process names in the order they are printed (they are the keys of [EngineProcessManager.cpuTicksByProcess]). */
    const val MASQUE_CORE = "masque-core"

    val ORDER = listOf("aether", "psiphon", "singbox", MASQUE_CORE, "singtun", "fxvpn", "masque2")

    /** Megabits per second for [bytes] moved in [ms], or null when the window is empty or the counter went backwards. */
    fun mbps(bytes: Long, ms: Long): Double? =
        if (bytes < 0 || ms <= 0) null else bytes * 8.0 / 1_000_000.0 / (ms / 1000.0)

    /** "aether 21.0%, singbox 30.5%" over the processes present in both samples, or null when none is. */
    fun byProcess(before: Map<String, Long>, after: Map<String, Long>, ms: Long): String? {
        val parts = ORDER.mapNotNull { name ->
            val b = before[name] ?: return@mapNotNull null
            val a = after[name] ?: return@mapNotNull null
            "%s %.1f%%".format(java.util.Locale.ROOT, name, CpuSampler.percent(b, a, ms))
        }
        return if (parts.isEmpty()) null else parts.joinToString(", ")
    }

    /** A screen-off stretch shorter than this says too little to be worth a line. */
    const val MIN_IDLE_MS = 5 * 60_000L

    /**
     * One line for a whole screen-off stretch, from the ticks read when it began and ended (nothing runs in between
     * for this): "42 min with the screen off, share of one core: masque2 1.20%, app 0.20%". Null when it was too
     * short or nothing can be compared.
     */
    fun whileIdle(before: Map<String, Long>, after: Map<String, Long>, appBefore: Long?, appAfter: Long?, ms: Long): String? {
        if (ms < MIN_IDLE_MS) return null
        fun part(name: String, b: Long, a: Long) = "%s %.2f%%".format(java.util.Locale.ROOT, name, CpuSampler.percent(b, a, ms))
        val parts = ORDER.mapNotNull { name ->
            val b = before[name] ?: return@mapNotNull null
            val a = after[name] ?: return@mapNotNull null
            // a process that was started again in between counts from zero: all it used since then
            part(name, if (a < b) 0L else b, a)
        } + listOfNotNull(if (appBefore != null && appAfter != null) part("app", appBefore, appAfter) else null)
        if (parts.isEmpty()) return null
        return "${ms / 60_000} min with the screen off, share of one core: " + parts.joinToString(", ")
    }

    /** "1.20 Mbps: engine 42.9, app 12.0, together 54.9 CPU% per Mbps", or a note when the tunnel carried too little. */
    fun perMbps(enginePct: Double?, appPct: Double?, mbps: Double?): String {
        if (mbps == null) return "traffic unknown (no tunnel counters)"
        if (mbps < MIN_MBPS) return "%.3f Mbps: too little traffic to divide by".format(java.util.Locale.ROOT, mbps)
        fun per(p: Double?) = if (p == null) "n/a" else "%.1f".format(java.util.Locale.ROOT, p / mbps)
        val both = if (enginePct != null && appPct != null) "%.1f".format(java.util.Locale.ROOT, (enginePct + appPct) / mbps) else "n/a"
        return "%.2f Mbps: engine %s, app %s, together %s CPU%% per Mbps".format(java.util.Locale.ROOT, mbps, per(enginePct), per(appPct), both)
    }
}
