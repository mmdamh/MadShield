package com.madshield.app.core

/**
 * The pure part of the SNI checker: which names are tried, and what the engine's report lines mean
 * (`--sni-check`, one real MASQUE connection per name). [SniChecker] runs the process.
 */
object SniCheck {
    /** The names the core's own "auto" picks from (sni.rs). */
    val POOL = listOf(
        "www.cloudflare.com", "cdnjs.cloudflare.com", "imagedelivery.net", "static.cloudflareinsights.com",
        "developers.cloudflare.com", "blog.cloudflare.com", "speed.cloudflare.com", "dash.cloudflare.com"
    )

    /** The pool, the WARP client's own name, and whatever the user wrote. */
    fun candidates(stored: String?): List<String> =
        (POOL + MasqueSni.WARP_CLIENT + MasqueSni.names(stored)).distinct()

    /** [ms] null = the name did not get through. */
    data class Result(val name: String, val ms: Long?)

    data class State(
        val running: Boolean = false,
        val total: Int = 0,
        val results: List<Result> = emptyList(),
        /** True once the engine reported the last name. */
        val finished: Boolean = false,
        /** Why the check could not run or ended early (the engine's own text). */
        val error: String? = null
    ) {
        /** Working names, fastest first, then the others. */
        val ranked: List<Result> get() = results.sortedWith(compareBy({ it.ms == null }, { it.ms ?: 0L }))
        val fastest: Result? get() = ranked.firstOrNull()?.takeIf { it.ms != null }
    }

    private val LINE = Regex("\\[sni-check] (start (\\d+)|ok (\\S+) (\\d+)|fail (\\S+)|done)\\s*$")

    /** The state after one more line of the engine's output; other lines change nothing. */
    fun feed(state: State, line: String): State {
        val m = LINE.find(line) ?: return state
        val (body, total, okName, ms, failName) = m.destructured
        return when {
            body == "done" -> state.copy(running = false, finished = true)
            total.isNotEmpty() -> state.copy(total = total.toIntOrNull() ?: 0)
            okName.isNotEmpty() -> state.copy(results = state.results + Result(okName, ms.toLongOrNull()))
            failName.isNotEmpty() -> state.copy(results = state.results + Result(failName, null))
            else -> state
        }
    }

    /** The environment of a check: the connect environment of [config] without everything that is not the handshake. */
    fun env(
        config: EngineConfig, configFilePath: String, tmpDirPath: String, secretEnv: Map<String, String>, names: List<String>
    ): Map<String, String> {
        val http2 = config.protocol == Protocol.MASQUE_H2 || (config.protocol == Protocol.GOOL && config.masqueHttp2)
        val plain = config.copy(
            protocol = if (http2) Protocol.MASQUE_H2 else Protocol.MASQUE_H3,
            privacyChain = PrivacyChain.NONE, handshakeVia = HandshakeVia.OFF, exitLoc = null, masqueSni = ""
        )
        val env = LinkedHashMap(
            EngineEnvironment.build(
                plain, configFilePath, tmpDirPath, routesFilePath = null, secretEnv = secretEnv,
                plan = FrontPlan.of(PrivacyChain.NONE, false, false, config.socksPort, true, false)
            )
        )
        env["AETHER_SNI_CHECK"] = names.joinToString(",")
        return env
    }
}
