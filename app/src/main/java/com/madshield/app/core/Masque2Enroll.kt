package com.madshield.app.core

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * update67: the one-tap way to get a MASQUE-2 account.
 *
 *  - [createNew]: asks the WARP core's own registration (`libaether.so --register masque`, which already knows the API
 *    fallbacks for blocked networks) to make a NEW device identity in a scratch file, reads the pieces the second engine
 *    needs out of it (`libmasque2.so --import-aether`), and deletes the scratch file. The key then lives only in the
 *    Keystore store.
 *  - [fromWarpEngine]: takes the identity the WARP engine already uses (when it has a MASQUE key), so both engines can
 *    run as the same device.
 *
 * Nothing here logs the key; the only text kept from a failed run is its last line, which holds no secret.
 */
object Masque2Enroll {
    sealed interface Result {
        data class Ok(val draft: Masque2Account) : Result
        data class Failed(val reason: String) : Result
    }

    private const val REGISTER_TIMEOUT_S = 90L
    private const val IMPORT_TIMEOUT_S = 10L

    suspend fun createNew(context: Context, name: String): Result = withContext(Dispatchers.IO) {
        val nativeDir = File(context.applicationInfo.nativeLibraryDir)
        val core = File(nativeDir, EngineEnv.ENGINE_BIN)
        if (!core.isFile) return@withContext Result.Failed("this build has no WARP engine for this CPU, so an account cannot be created here")
        val scratch = File(context.filesDir, "m2-enroll.toml")
        scratch.delete()
        try {
            val pb = ProcessBuilder(core.absolutePath, "--register", "masque")
                .directory(context.filesDir).redirectErrorStream(true)
            pb.environment().apply {
                keys.removeAll { EngineEnvironment.isInherited(it) }
                put("AETHER_CONFIG", File(context.filesDir, "aether.toml").absolutePath)
                put("AETHER_MASQUE_CONFIG", scratch.absolutePath)
            }
            val last = runForLastLine(pb, REGISTER_TIMEOUT_S) ?: return@withContext Result.Failed("the registration did not finish in ${REGISTER_TIMEOUT_S}s (is the network reachable?)")
            if (!scratch.isFile) return@withContext Result.Failed("the registration made no account" + last.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty())
            importFile(nativeDir, scratch, name)
        } finally {
            scratch.delete()
        }
    }

    suspend fun fromWarpEngine(context: Context, name: String): Result = withContext(Dispatchers.IO) {
        val identity = File(context.filesDir, "aether-masque.toml")
        if (!identity.isFile) return@withContext Result.Failed("the WARP engine has no MASQUE account yet (connect once with a MASQUE protocol, or create a new one)")
        importFile(File(context.applicationInfo.nativeLibraryDir), identity, name)
    }

    private fun importFile(nativeDir: File, file: File, name: String): Result {
        val m2 = File(nativeDir, EngineEnv.MASQUE2_BIN)
        if (!m2.isFile) return Result.Failed("this build has no MASQUE-2 engine for this CPU")
        val pb = ProcessBuilder(m2.absolutePath, "--import-aether", file.absolutePath).redirectErrorStream(false)
        val p = try { pb.start() } catch (t: Throwable) { return Result.Failed("could not run the engine: ${t.message}") }
        runCatching { p.outputStream.close() }
        val out = try { p.inputStream.bufferedReader().readText() } catch (t: Throwable) { "" }
        if (!p.waitFor(IMPORT_TIMEOUT_S, TimeUnit.SECONDS)) { p.destroy(); return Result.Failed("reading the account took too long") }
        return fromImportOutput(out, name)
    }

    private fun fromImportOutput(out: String, name: String): Result = when (val r = Masque2.fromImportOutput(out, name)) {
        is Masque2Import.Ok -> Result.Ok(r.account)
        is Masque2Import.Err -> Result.Failed(r.reason)
    }

    /** Runs [pb], returns its last output line, or null when it did not end in time (it is then killed). */
    private fun runForLastLine(pb: ProcessBuilder, seconds: Long): String? {
        val p = try { pb.start() } catch (t: Throwable) { return "could not run the engine: ${t.message}" }
        runCatching { p.outputStream.close() }
        var last = ""
        val reader = Thread {
            runCatching { p.inputStream.bufferedReader().forEachLine { if (it.isNotBlank()) last = it.take(200) } }
        }.also { it.isDaemon = true; it.start() }
        val done = p.waitFor(seconds, TimeUnit.SECONDS)
        if (!done) { p.destroyForcibly(); return null }
        reader.join(1_000)
        return last
    }
}
