package com.madshield.app.util

/**
 * update57: what the sing-box based engines print is mostly one error line per refused or failed flow
 * ("ERROR[1853] [1895538584 8ms] connection: open connection to host:443 using outbound/socks[upstream]: socks5: request
 * rejected, code=2"). Each flow has its own number, so the ring buffer's "identical lines" fold never applies and
 * a phone with background apps fills the log with them within minutes.
 *
 * With the Debug log off, those per-flow lines are counted and replaced by ONE summary line per [periodMs]; every other
 * line (start-up, the tunnel itself, anything that is not about a single flow) is passed through unchanged. With the
 * Debug log on, every line is passed through. Pure Kotlin (no Android types), covered by the pure tests.
 *
 * The summary deliberately avoids the words the Diagnostics scan looks for ("refused", "reset", "handshake"...), because a
 * flow that one app opened to an unreachable host is not by itself a sign that the tunnel is failing; the end-to-end
 * check lines, which are not per-flow, still are.
 */
class EngineLogFolder(
    private val tag: String,
    private val sink: (String) -> Unit,
    private val debug: () -> Boolean,
    private val now: () -> Long,
    private val periodMs: Long = 60_000L
) {
    private var folded = 0
    private var since = 0L

    @Synchronized
    fun offer(line: String) {
        if (debug() || !isPerFlow(line)) {
            sink("$tag $line")
            if (folded > 0) summarize()
            return
        }
        if (folded == 0) since = now()
        folded++
        if (now() - since >= periodMs) summarize()
    }

    /** Writes the pending summary, if any (call when the engine stops). */
    @Synchronized
    fun flush() {
        if (folded > 0) summarize()
    }

    private fun summarize() {
        val secs = ((now() - since) / 1000L).coerceAtLeast(1L)
        sink("$tag $folded per-connection error lines in ${secs}s were not listed (turn on the Debug log on this page to see each one)")
        folded = 0
    }

    companion object {
        // sing-box: LEVEL[seconds] [flow-id duration] connection: ...
        private val perFlow = Regex("^(ERROR|WARN)\\[\\d+] \\[\\d+ [^\\]]*] (connection|router): ")
        private val tagged = Regex("^\\[[a-z0-9-]+] ")

        /** True for the lines sing-box prints about one single flow. */
        fun isPerFlow(line: String): Boolean = perFlow.containsMatchIn(line)

        /** [isPerFlow] for a line as the log keeps it, with its "[singtun] " tag in front. */
        fun isPerFlowLogged(line: String): Boolean = isPerFlow(line.replaceFirst(tagged, ""))
    }
}
