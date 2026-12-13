package com.madshield.app.core

import android.content.Context
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File
import java.io.IOException

/**
 * Runs the engine once in its check mode and publishes what it reports. One check at a time; a connect cancels it
 * (the two would use the same WARP identity). Nothing is served and nothing keeps running afterwards.
 */
object SniChecker {
    private const val LIMIT_MS = 180_000L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(SniCheck.State())
    val state: StateFlow<SniCheck.State> = _state.asStateFlow()

    private var process: Process? = null
    private var watchdog: Job? = null
    private var run = 0

    @Synchronized
    fun start(context: Context, config: EngineConfig, secretEnv: Map<String, String>) {
        cancel()
        val id = ++run
        val app = context.applicationContext
        val bin = File(app.applicationInfo.nativeLibraryDir, EngineEnv.ENGINE_BIN)
        val env = SniCheck.env(
            config, File(app.filesDir, "aether.toml").absolutePath, app.cacheDir.absolutePath, secretEnv,
            SniCheck.candidates(config.masqueSni)
        )
        val pb = ProcessBuilder(bin.absolutePath).directory(app.filesDir).redirectErrorStream(true)
        pb.environment().apply {
            keys.removeAll { EngineEnvironment.isInherited(it) }
            putAll(env)
        }
        val started = try {
            pb.start()
        } catch (e: IOException) {
            _state.value = SniCheck.State(error = e.message ?: "the engine did not start")
            return
        }
        runCatching { started.outputStream.close() }
        process = started
        _state.value = SniCheck.State(running = true)
        watchdog = scope.launch {
            delay(LIMIT_MS)
            started.destroy()
        }
        scope.launch {
            var last = ""
            try {
                started.inputStream.bufferedReader().use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isNotBlank()) last = line
                        if (line.contains("[sni-check]") || RingLogBuffer.debug) RingLogBuffer.append(line)
                        synchronized(this@SniChecker) { if (id == run) _state.update { SniCheck.feed(it, line) } }
                    }
                }
            } catch (_: IOException) {
                // closed by cancel()
            }
            synchronized(this@SniChecker) {
                if (id != run) return@launch
                watchdog?.cancel()
                process = null
                _state.update { if (it.finished) it else it.copy(running = false, error = last.take(200)) }
            }
        }
    }

    /** Stops a running check and forgets its results when [clear] is set. */
    @Synchronized
    fun cancel(clear: Boolean = false) {
        run++
        watchdog?.cancel()
        watchdog = null
        process?.let { p ->
            p.destroy()
            scope.launch { CoreProcessGuard.stop(p, 750) }
        }
        process = null
        if (clear) _state.value = SniCheck.State() else _state.update { it.copy(running = false) }
    }
}
