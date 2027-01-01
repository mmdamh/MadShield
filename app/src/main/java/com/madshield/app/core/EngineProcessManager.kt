package com.madshield.app.core

import android.content.Context
import android.os.Build
import com.madshield.app.util.EngineLogFolder
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.*
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader

object EngineEnv {
    const val ENGINE_BIN = "libaether.so"
    const val PSIPHON_BIN = "libpsiphon.so"
    const val SINGBOX_BIN = "libsingbox.so"
    /** The experimental sing-box TUN tunnel engine (update24), started by vpn/SingBoxTunEngine, not by EngineProcessManager. */
    const val SINGTUN_BIN = "libsingtun.so"
    /** "1" makes the sing-box TUN engine tag its SOCKS logins (native/singbox-patches/source-tag). */
    const val SINGTUN_SOURCE_TAG = "MADSHIELD_SOURCE_TAG"
    /** The Foxy engine (update28), run by [FxCoreProcess]. */
    const val FXVPN_BIN = FxVpn.BIN
    const val MASQUE2_BIN = "libmasque2.so"
}

/** Thrown BEFORE the engine is launched when the shipped binary cannot possibly start. */
class EnginePreflightException(message: String) : IllegalStateException(message)

/**
 * Result of a live switch of the custom-chain link ([EngineProcessManager.swapChainLink]).
 * [ok] false + [restored] true: the new link did not work and the previous one is running again.
 * [ok] false + [restored] false: nothing was changed (bad link, no chain running) or the old link could not be restored either.
 */
data class SwapOutcome(val ok: Boolean, val restored: Boolean, val reason: String? = null)

/** How the last engine process ended, kept so the UI can show the real reason. */
data class EngineExit(val code: Int, val lastLines: List<String>)

/**
 * Launches Aether core v2.3.0 and supervises it. The environment it gets is
 * built by [EngineEnvironment]; this class owns the process lifecycle:
 *
 *  1. PRE-FLIGHT: the binary must be a valid ELF for this device and must not
 *     depend on a shared libc++ the APK does not carry. Otherwise Android's
 *     linker kills it instantly with "CANNOT LINK EXECUTABLE", which used to
 *     look like an endless "Connecting".
 *  2. CLEAN SLATE: leftover engine processes of ours are terminated and the
 *     SOCKS port must be free, so a new core can never be confused with an old one.
 *  3. SUPERVISION: output goes to the in-memory log only, and the exit code plus
 *     the last lines are remembered ([lastExit]) so a crash is explained.
 */
class EngineProcessManager(private val context: Context) {

    companion object {
        private const val HASH_ASSET = "native_hashes.properties"

        /**
         * What the custom-chain end-to-end check asks: a literal address (no name lookup), plain HTTP, port 80.
         * The FIRST is deliberately NOT Cloudflare: a VLESS/Trojan server that lives on Cloudflare Workers cannot open
         * connections to Cloudflare addresses (platform rule), so a probe made only of 1.1.1.1 / 1.0.0.1 could never succeed
         * for it and the link looked "never connecting" although it carried every other site. 13.107.4.52 is Microsoft's
         * long-lived connectivity-check address; the Cloudflare ones stay as fallbacks. One answer from any of them is enough.
         */
        private val E2E_TARGETS = listOf("13.107.4.52" to 80, "1.1.1.1" to 80, "1.0.0.1" to 80)
        private const val E2E_TARGET_TIMEOUT_MS = 6_000
        /** How long a switched link gets to prove itself before the previous one is restored. */
        private const val SWAP_VERIFY_MS = 25_000L
        /** How long one try of the experimental MASQUE core gets before it is given up. */
        private const val CORE_PROOF_MS = 20_000L
        private const val CORE_TRIES_FILE = "m2-core-tries"
        /** How long the chain waits for the core to accept connections before it gives up starting. */
        private const val CHAIN_CORE_WAIT_MS = 90_000L
        private const val HELPER_START_MS = 5_000L
        private const val CANCELLED = "\u0000cancelled"
        private const val E2E_EVERY_MS = 90_000L
        /** How long after [nudge] the chain's end-to-end check waits (the engine takes at most two checks of 4 s). */
        private const val NUDGE_SETTLE_MS = 10_000L
        /** The pause of the "wait a moment and probe again" recovery step. */
        private const val REPROBE_WAIT_MS = 1_500L
        /** Result of the integrity check of this process; null until the first engine start. */
        @Volatile var cachedIntegrity: BinaryIntegrity.Result? = null
            private set
    }

    @Volatile private var process: Process? = null
    @Volatile private var dying: Process? = null
    @Volatile var lastExit: EngineExit? = null
        private set

    /** True once the core announced that its Psiphon/Tor chain really carries traffic. */
    @Volatile var chainReady: Boolean = false
        private set

    // The experimental MASQUE core (sing-box). Unlike the app's own engines its SOCKS port answers long before the tunnel
    // is up, so "connected" needs a real request to have crossed it.
    @Volatile private var coreNeedsProof = false
    @Volatile private var coreProven = false
    @Volatile private var coreStartedAt = 0L
    @Volatile private var coreTarget = ""
    private var coreProofJob: Job? = null
    private var coreTryNumber = 0
    @Volatile private var coreRejected = false

    /** The experimental core is running but no request has gone through it: its local port answers, the tunnel does not. */
    val coreUnproven: Boolean get() = coreNeedsProof && !coreProven

    /** Whether "connected" must wait for more than the listening port (see [EngineConfig.needsReadyWait]). */
    fun needsReadyWait(config: EngineConfig): Boolean = config.needsReadyWait || coreNeedsProof

    @Volatile private var nativeDirPath: String? = null
    private var pumpJob: Job? = null
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val tail = ArrayDeque<String>()

    @Volatile private var front: RouteFront? = null

    // ---- Foxy engine (update28). Null unless the connection uses it; then the WARP fields above stay unused.
    @Volatile private var fx: FxCoreProcess? = null
    /** Login of the upstream listener for health probes (null for every other engine). */
    @Volatile var probeAuth: SocksAuth? = null
        private set
    /** Why the Firefox core could not be brought up (power-on failed or its API never answered); null when nothing is known. */
    @Volatile private var fxNote: String? = null
    /** The running Foxy connection's port gate, so Block <-> Direct can change without a restart. */
    @Volatile private var fxGate: PortGate? = null

    /** This connection runs the Foxy engine. */
    val isFirefox: Boolean get() = fx != null
    /** The last [start] was for the Foxy engine; stays true while that engine is down between restarts (unlike [isFirefox]). */
    @Volatile private var foxyConnection = false

    // ---- custom chain (sing-box), see SingBoxConfig. All null/false unless the chain is SINGBOX.
    @Volatile private var singbox: Process? = null
    @Volatile private var singboxExit: EngineExit? = null
    private var singboxPump: Job? = null
    private var singboxReadyJob: Job? = null
    /** Waits for the core's listener before sing-box starts (see [startChainWhenCoreIsUp]). */
    private var singboxStarter: Job? = null
    private val singboxTail = ArrayDeque<String>()
    @Volatile private var singboxPort: Int = 0
    /** The handshake helper (a second sing-box, see [SingBoxConfig.buildHelper]); not part of [isRunning]. */
    @Volatile private var helper: Process? = null
    /** Handshake from abroad for the experimental MASQUE core: our engine as the route only (`--relay`). */
    @Volatile private var relay: Process? = null
    private var relayPump: Job? = null
    /** How long the experimental core has to carry its first request. */
    @Volatile private var coreProofLimitMs = CORE_PROOF_MS
    private var helperPump: Job? = null

    // Live link switch (update18): what is needed to restart ONLY sing-box, and who may touch its fields.
    @Volatile private var singboxBinFile: File? = null
    @Volatile private var singboxCorePort: Int = 0
    @Volatile private var chainLinkRaw: String? = null
    /** update60: the WireGuard chain MTU of the running connection (0 = the link's own), kept for a link swap. */
    @Volatile private var chainWgMtu: Int = 0
    private val chainLock = Any()
    /** Bumped by every start() and stop(): a swap that sees it change knows the engine was restarted or stopped under it. */
    @Volatile private var generation = 0
    @Volatile private var swapInProgress = false
    @Volatile private var swapEndedAt = -1_000_000L

    /**
     * True while sing-box is being replaced, and for a few seconds after: the health loops skip their checks then (the
     * chain is down for a moment on purpose, and a probe that started inside that window must not count as a failure).
     */
    val swapping: Boolean
        get() = swapInProgress || android.os.SystemClock.elapsedRealtime() - swapEndedAt < 4_000L
    private var e2eFailures = 0
    private var nextE2eAt = 0L
    /** The stdin of a running MASQUE-2 engine, which takes one command per line after the settings. */
    @Volatile private var m2Commands: java.io.OutputStream? = null
    @Volatile private var e2eOk = true

    /** A custom chain is in use for the running engine. */
    val singboxActive: Boolean get() = singbox != null

    /** The custom chain stopped carrying traffic (two end-to-end checks failed in a row) while its processes are alive. */
    val chainBroken: Boolean get() = singboxActive && !e2eOk

    /** Counts failed WireGuard scans from the core's log; a new one for every engine start. */
    @Volatile private var stall = TunnelStallTracker()

    /** True when the core is up but has found no working WireGuard endpoint in several full scans in a row. */
    fun tunnelStalled(): Boolean = stall.stalled

    /**
     * The port that really belongs to the engine side (the core, or the chain), set by [start]. Health probes
     * must ask THIS port: RouteFront answers the SOCKS greeting on the public port by itself, even before the
     * core is ready or after it hung.
     */
    @Volatile var probePort: Int = TunnelConfig.SOCKS_PORT
        private set

    /** The core is alive and, with a custom chain, so is sing-box (a dead chain process means a dead chain). */
    val isRunning: Boolean
        get() = fx?.isAlive ?: (process?.isAlive == true && (singbox?.isAlive != false))

    /** What the MASQUE-2 engine reads from its environment: only timer settings (the account is sent on stdin). */
    private fun masque2Env(config: EngineConfig): Map<String, String> =
        if (config.powerSaver) mapOf("MASQUE2_IDLE_TICK_MS" to BatterySaver.IDLE_TICK_MS.toString()) else emptyMap()

    /** [chainLink] is the share link of the custom chain; only read when the chain is [PrivacyChain.SINGBOX]. */
    fun start(
        config: EngineConfig, ruleWriter: RuleFileWriter, secretEnv: Map<String, String>, chainLink: String? = null,
        handshake: HandshakeSecrets = HandshakeSecrets(), masque2: Masque2Account? = null
    ) {
        SniChecker.cancel() // same WARP identity, and on a connect the engine comes first
        stop()
        waitForPreviousToDie()
        chainReady = false
        coreNeedsProof = false
        coreProven = false
        coreRejected = false
        synchronized(chainLock) { generation++ }
        foxyConnection = config.engineKind == EngineKind.FIREFOX
        if (config.engineKind == EngineKind.FIREFOX) {
            startFirefox(config, ruleWriter)
            return
        }

        val nativeDir = File(context.applicationInfo.nativeLibraryDir)
        nativeDirPath = nativeDir.absolutePath
        // update67: the MASQUE-2 engine is its own program (not the WARP core) with the same SOCKS contract.
        val m2 = config.engineKind == EngineKind.MASQUE2
        // ... and a MASQUE-2 account may ask for the experimental second way of carrying it (sing-box's MASQUE client).
        val sbCore = m2 && masque2 != null && Masque2.cleanCore(masque2.core) == Masque2.CORE_SINGBOX
        val bin = File(nativeDir, if (sbCore) EngineEnv.SINGBOX_BIN else if (m2) EngineEnv.MASQUE2_BIN else EngineEnv.ENGINE_BIN)
        if (sbCore && !File(nativeDir, EngineEnv.MASQUE2_BIN).isFile) {
            throw EnginePreflightException("This build has no MASQUE-2 engine for this CPU (libmasque2.so missing). Choose the WARP engine, or update the app.")
        }
        if (sbCore && !bin.isFile) {
            throw EnginePreflightException("This build has no sing-box for this CPU (libsingbox.so missing). Choose the app's own MASQUE-2 core in the account.")
        }
        if (sbCore && masque2 != null && Masque2SingBox.addresses(masque2).isEmpty()) {
            throw EnginePreflightException("MASQUE-2: this account has no tunnel address, which the experimental core needs. Add one, or choose the app's own core.")
        }
        if (m2 && !bin.isFile) {
            throw EnginePreflightException("This build has no MASQUE-2 engine for this CPU (libmasque2.so missing). Choose the WARP engine, or update the app.")
        }
        if (m2 && masque2 == null) {
            throw EnginePreflightException("MASQUE-2 needs an account: open More, then MASQUE-2, and add or create one.")
        }
        if (m2 && masque2 != null && Masque2.endpointsFor(masque2).isEmpty()) {
            throw EnginePreflightException("MASQUE-2: this account is set to IPv6 only but has no IPv6 edge address. Add one, or set the address family back to Auto.")
        }
        preflight(bin, nativeDir)
        checkIntegrity(nativeDir)
        // The experimental core reads the device certificate from its configuration: our engine makes it from the key.
        val identity = if (sbCore && masque2 != null) coreIdentity(File(nativeDir, EngineEnv.MASQUE2_BIN), masque2, config) else null

        val chain = config.effectiveChain
        val psiphonBin = File(nativeDir, EngineEnv.PSIPHON_BIN)
        if (chain == PrivacyChain.PSIPHON && !psiphonBin.isFile) {
            throw EnginePreflightException(
                "This build has no Psiphon engine for this CPU (libpsiphon.so missing). " +
                    "Rebuild with the updated CI workflow, or turn the chain off in Settings."
            )
        }
        // Custom chain: everything that can be wrong with the link or the binary is reported BEFORE anything starts.
        val singboxBin = File(nativeDir, EngineEnv.SINGBOX_BIN)
        var singboxLink: LinkParse.Ok? = null
        if (chain == PrivacyChain.SINGBOX) {
            if (!singboxBin.isFile) {
                throw EnginePreflightException(
                    "This build has no sing-box engine for this CPU (libsingbox.so missing). " +
                        "Rebuild with the updated CI workflow, or turn the chain off in Settings."
                )
            }
            preflight(singboxBin, nativeDir)
            singboxLink = when (val r = ProxyLink.parse(chainLink ?: "")) {
                is LinkParse.Ok -> r
                is LinkParse.Err -> throw EnginePreflightException("Custom chain (sing-box): " + LinkMessages.english(r))
            }
        }
        // Handshake from abroad: the same rule, everything that can be wrong is reported before anything starts.
        val via = Handshake.effective(config)
        var helperLink: LinkParse.Ok? = null
        var proxyUrl: String? = null
        when (via) {
            HandshakeVia.OFF, HandshakeVia.NAT64 -> Unit
            HandshakeVia.PSIPHON -> if (!psiphonBin.isFile) {
                throw EnginePreflightException("Handshake from abroad: this build has no Psiphon engine for this CPU (libpsiphon.so missing).")
            }
            HandshakeVia.LINK -> {
                if (!singboxBin.isFile) {
                    throw EnginePreflightException("Handshake from abroad: this build has no sing-box engine for this CPU (libsingbox.so missing).")
                }
                preflight(singboxBin, nativeDir)
                helperLink = when (val r = ProxyLink.parse(handshake.link ?: "")) {
                    is LinkParse.Ok -> r
                    is LinkParse.Err -> throw EnginePreflightException("Handshake from abroad (your link): " + LinkMessages.english(r))
                }
            }
            HandshakeVia.PROXY -> proxyUrl = Handshake.normalizeProxy(handshake.proxy)
                ?: throw EnginePreflightException("Handshake from abroad: write a valid proxy first (socks5://host:port or http://host:port).")
        }
        // A MASQUE-2 connection can only move to this line over HTTP/3 (and the experimental core only over IPv4).
        if (m2 && masque2 != null && via != HandshakeVia.OFF) {
            if (Masque2.cleanTransport(masque2.transport) == Masque2.TR_H2) {
                throw EnginePreflightException("Handshake from abroad needs HTTP/3: set the MASQUE-2 account's connection type to Auto or HTTP/3, or turn the handshake off.")
            }
            if (sbCore && Masque2SingBox.targets(masque2, null, handshake = true).isEmpty()) {
                throw EnginePreflightException("Handshake from abroad: this account has no IPv4 edge address for the experimental core.")
            }
        }
        val chainDir = when (chain) {
            PrivacyChain.PSIPHON -> File(context.filesDir, "psiphon")
            PrivacyChain.TOR -> File(context.filesDir, "tor")
            PrivacyChain.NONE, PrivacyChain.SINGBOX -> null
        }?.also { it.mkdirs() }

        // Clean slate (pattern from AetherGUI): remove our own leftovers, then make
        // sure the port is really free before binding a new core to it.
        val reaped = CoreProcessGuard.reapOrphans(
            expectedExecutables = setOf(bin.absolutePath, psiphonBin.absolutePath, singboxBin.absolutePath, File(nativeDir, EngineEnv.MASQUE2_BIN).absolutePath),
            selfPid = android.os.Process.myPid(),
            appUid = android.os.Process.myUid(),
            kill = { android.os.Process.killProcess(it) },
            log = { RingLogBuffer.append(it) }
        )
        if (!SocksProbe.awaitPortFree(config.socksPort, if (reaped > 0) 3_000 else 1_500)) {
            throw IllegalStateException(
                "Port ${config.socksPort} is still in use by another process. " +
                    "Close the app that holds it, or change the SOCKS port in Settings."
            )
        }

        val routesFile = ruleWriter.writeRoutesFile(config.directRules, config.blockRules)
        // Who owns which port, and whether RouteFront runs at all (see FrontPlan). With a chain on and no local
        // DoH this is exactly update10: the front only exists when routing rules need it.
        val dohActive = config.dohActive
        val ruleMatcher = if (routesFile != null) RouteMatcher.fromFile(routesFile) else null
        val plan = FrontPlan.of(chain, dohActive, ruleMatcher != null && !ruleMatcher.isEmpty, config.socksPort, config.udpEffective, config.tunRejectsUdp, coreEnforcesRules = !m2)
        probePort = plan.upstreamPort

        // DoH resolvers are built BEFORE the engine is launched, so a bad setting can never leave a process behind.
        // UDP: the front carries it when the chain can (none / sing-box); with UDP off it only refuses ASSOCIATE.
        val udpCapable = chain == PrivacyChain.NONE || chain == PrivacyChain.SINGBOX
        val frontOptions: RouteFront.Options? = if (!plan.frontOn) null else if (!plan.localDoh) {
            RouteFront.Options(udpCapable = udpCapable, udpOn = config.udpEffective,
                // hev's fake addresses only exist in VPN mode (proxy-only has no hev)
                guardFakeIps = config.mode == ConnectionMode.VPN && config.mappedDnsActive)
        } else {
            val specs = DohSpec.parseList(config.dohResolvers.joinToString("\n")).valid
            if (specs.isEmpty()) {
                throw IllegalStateException("Local DoH is on but none of the resolvers is valid. Fix them in the DNS tab.")
            }
            RouteFront.Options(
                // update56: through a WireGuard chain the tunnel's own addresses decide whether AAAA is asked for.
                resolver = FrontResolver(DohTransports.create(specs, plan.upstreamPort),
                    SingBoxConfig.frontIpMode(config.ipMode, singboxLink), config.dohServeStale),
                directResolver = if (config.dohForDirect) {
                    FrontResolver(DohTransports.create(specs, null), config.ipMode, config.dohServeStale)
                } else null,
                udpCapable = udpCapable,
                udpOn = config.udpEffective,
                guardFakeIps = true,
                allowOnion = chain == PrivacyChain.TOR
            )
        }

        val env = if (sbCore) Chain.goEnv(true) + ("TMPDIR" to context.cacheDir.absolutePath) // the packet-heavy settings
        else if (m2) masque2Env(config) else EngineEnvironment.build(
            config = config,
            configFilePath = File(context.filesDir, "aether.toml").absolutePath,
            tmpDirPath = context.cacheDir.absolutePath,
            // With a chain the core never sees app traffic, so the rules are applied by RouteFront instead.
            routesFilePath = if (plan.coreGetsRoutes) routesFile?.absolutePath else null,
            secretEnv = secretEnv,
            chainBinPath = if (chain == PrivacyChain.PSIPHON) psiphonBin.absolutePath else null,
            chainDirPath = chainDir?.absolutePath,
            plan = plan,
            handshakeUrl = helperLink?.let { startHelper(singboxBin, it) } ?: proxyUrl,
            handshakePsiphonBin = psiphonBin.takeIf { via == HandshakeVia.PSIPHON || (Handshake.psiphonStandsBy(config) && it.isFile) }?.absolutePath
        )

        // Handshake from abroad with MASQUE-2: the same ways as WARP, handed to our engine (itself, or as the relay).
        val m2Handshake: String? = if (!m2) null
        else Handshake.envValue(config, helperLink?.let { startHelper(singboxBin, it) } ?: proxyUrl)

        // The experimental core's settings: one edge address, one transport and one server name per start.
        var relayAt: String? = null
        var coreConfig: String? = null
        var coreTry: Masque2SingBox.Target? = null
        val coreDir = File(context.cacheDir, "singbox-core")
        if (sbCore && masque2 != null && identity != null) {
            val memory = File(context.filesDir, "m2-last-endpoint")
            val all = Masque2SingBox.targets(masque2, runCatching { memory.readText() }.getOrNull(), handshake = m2Handshake != null)
            val key = "${masque2.id}:${config.masque2Rev}"
            val tries = File(context.filesDir, CORE_TRIES_FILE)
            val done = Masque2SingBox.triesDone(runCatching { tries.readText() }.getOrNull(), key)
            val target = all[done % all.size]
            coreTry = target
            coreTarget = target.label()
            coreTryNumber = done + 1
            runCatching { tries.writeText(Masque2SingBox.saveTries(key, done + 1)) }
            coreConfig = Masque2SingBox.build(
                masque2, target, identity, plan.corePort, config.effectiveMtu,
                if (config.powerSaver) BatterySaver.H3_KEEPALIVE_SECS else 20, config.dnsResolvers
            )
            coreDir.mkdirs()
            if (m2Handshake != null) {
                val at = "${SingBoxConfig.LISTEN_HOST}:${freeUdpPort()}"
                startRelay(
                    File(nativeDir, EngineEnv.MASQUE2_BIN),
                    Masque2.settingsJson(
                        masque2, at, if (config.powerSaver) BatterySaver.H3_KEEPALIVE_SECS else 20, config.effectiveMtu,
                        config.udpEffective, config.dnsResolvers, handshakeVia = m2Handshake, relayTo = target.endpoint
                    )
                )
                relayAt = at
            }
        }

        val pb = (if (sbCore) ProcessBuilder(bin.absolutePath, "run", "-c", "stdin", "-D", coreDir.absolutePath, "--disable-color")
            else ProcessBuilder(bin.absolutePath))
            .directory(if (sbCore) coreDir else context.filesDir)
            .redirectErrorStream(true)
        pb.environment().apply {
            keys.removeAll { EngineEnvironment.isInherited(it) }
            putAll(env)
            relayAt?.let { put("MADSHIELD_HANDSHAKE_RELAY", it) }
        }

        // Log the NON-secret part of the configuration only (MASQUE-2 gets its account on stdin, never here).
        if (sbCore) RingLogBuffer.append("[engine] starting ${bin.name} (experimental MASQUE core): $coreTarget, try $coreTryNumber")
        else if (m2) RingLogBuffer.append("[engine] starting ${bin.name} " + env.entries.joinToString(" ") { "${it.key}=${it.value}" })
        else RingLogBuffer.append(
            "[engine] starting ${bin.name} " +
                env.filterKeys { it.startsWith("AETHER_") && !it.contains("SECRET") && !it.contains("TOKEN") }
                    .entries.joinToString(" ") {
                        "${it.key}=${if (it.key == "AETHER_HANDSHAKE_VIA") Handshake.redact(it.value) else it.value}"
                    }
        )

        synchronized(tail) { tail.clear() }
        lastExit = null
        val p = try { pb.start() } catch (t: Throwable) { stopHelper(); throw t }
        if (sbCore) {
            // The configuration holds the device key: it goes in through STDIN and is never written to a file.
            try {
                p.outputStream.use { it.write(coreConfig!!.toByteArray(Charsets.UTF_8)) }
            } catch (t: Throwable) { p.destroy(); stopHelper(); throw IllegalStateException("Could not hand the settings to the experimental MASQUE core: ${t.message}") }
        } else if (m2 && masque2 != null) {
            // The account goes in as ONE line on stdin (never argv or environment); stdin then stays open: its end ends the engine.
            val line = Masque2.settingsJson(
                masque2, "127.0.0.1:${plan.corePort}", if (config.powerSaver) BatterySaver.H3_KEEPALIVE_SECS else 20,
                config.effectiveMtu, config.udpEffective, config.dnsResolvers,
                cacheFile = File(context.filesDir, "m2-last-endpoint").absolutePath, handshakeVia = m2Handshake
            )
            try {
                p.outputStream.write((line + "\n").toByteArray(Charsets.UTF_8))
                p.outputStream.flush()
                m2Commands = p.outputStream
            } catch (t: Throwable) { p.destroy(); stopHelper(); throw IllegalStateException("Could not hand the account to the MASQUE-2 engine: ${t.message}") }
        } else {
            runCatching { p.outputStream.close() } // closed stdin => EOF, never a blocked prompt
        }
        process = p

        if (frontOptions != null) {
            val f = RouteFront(config.socksPort, plan.upstreamPort, ruleMatcher ?: RouteMatcher.parse(""), frontOptions) { RingLogBuffer.append(it) }
            try {
                f.ownerOf = { AppOwner.uidOf(context, it) }
                f.start()
                front = f
            } catch (e: IOException) {
                frontOptions.resolver?.clear()
                frontOptions.directResolver?.clear()
                p.destroy()
                process = null
                dying = p
                stopHelper()
                throw IllegalStateException("Could not start the routing front on port ${config.socksPort}: ${e.message}")
            }
        }

        val sbLink = singboxLink
        chainWgMtu = config.wgMtu
        ActiveCore.port = plan.corePort
        if (sbCore && coreTry != null) {
            coreNeedsProof = true
            coreProofLimitMs = CORE_PROOF_MS + Handshake.allowanceMs(config)
            coreStartedAt = System.currentTimeMillis()
            proveCore(p, plan.corePort, coreTry, hasChain = sbLink != null)
        }
        if (sbLink != null) {
            // The chain starts only once the core accepts connections: before that, sing-box (WireGuard above all) dials a
            // port nobody listens on and fills the log with "connection refused" while it retries (update67).
            startChainWhenCoreIsUp(
                p, singboxBin, sbLink, chainLink ?: "", corePort = plan.corePort, listenPort = plan.chainPort ?: config.socksPort,
                waitMs = if (m2) ConnectPolicy.MASQUE2_PASS_MS + Handshake.allowanceMs(config) else CHAIN_CORE_WAIT_MS,
                coreUp = { !sbCore || coreProven }
            )
        }

        val stallTracker = TunnelStallTracker()
        stall = stallTracker
        pumpJob = scope.launch {
            val folder = LogNoiseFolder() // Psiphon's EOF line for every health probe of ours, see LogNoiseFolder
            // sing-box writes a line per failed connection: folded unless the Debug log is on
            val coreFolder = if (sbCore) EngineLogFolder("[masque]", { RingLogBuffer.append(it) }, { RingLogBuffer.debug }, android.os.SystemClock::elapsedRealtime) else null
            try {
                BufferedReader(InputStreamReader(p.inputStream)).use { reader ->
                    while (isActive) {
                        val line = reader.readLine() ?: break
                        if (ChainReady.isReadyLine(line)) chainReady = true
                        if (sbCore && !coreProven && Masque2SingBox.isRejectedEdge(line)) coreRejected = true
                        if (TunnelStallTracker.isRelevant(line)) stallTracker.feed(line)
                        if (coreFolder != null) coreFolder.offer(line)
                        else for (out in folder.feed(line)) RingLogBuffer.append(out) // memory only -- see RingLogBuffer
                        // The exit reason is read from the last lines: probe noise must not push them out.
                        if (!LogNoiseFolder.isNoise(line)) synchronized(tail) {
                            if (tail.size >= 20) tail.removeFirst()
                            tail.addLast(line)
                        }
                    }
                }
            } catch (_: IOException) {
                // pipe closed on stop()
            }
            coreFolder?.flush()
            // Output ended => the process is gone (or about to be). Record how.
            val code = try { p.waitFor() } catch (_: InterruptedException) { -1 }
            if (process === p) { // exited on its own, not because stop() was called
                val lines = synchronized(tail) { tail.toList() }
                lastExit = EngineExit(code, lines)
                RingLogBuffer.append("[engine] exited unexpectedly with code $code")
                // Keep the reason (redacted, in memory) before anything restarts the engine or clears the log.
                DiagnosticsHub.recordExit("engine exited unexpectedly with code $code", lines)
            }
        }
    }

    // ------------------------------------------------------------------------------------ Foxy engine

    /**
     * Starts the Foxy core and the routing front in front of it. The front is ALWAYS on here (the core's listener
     * needs a login, which only [RouteFront] and the DoH client carry; hev and the sing-box TUN engine send to the front
     * without one). The core carries TCP only, so UDP is refused by the front and DNS is hev's mapped DNS ([EngineConfig.udpEffective]).
     */
    private fun startFirefox(config: EngineConfig, ruleWriter: RuleFileWriter) {
        fxNote = null
        FxSession.stopForConnection() // the Foxy page's own core makes room: a connection needs its own login and ports
        val routesFile = ruleWriter.writeRoutesFile(config.directRules, config.blockRules)
        val ruleMatcher = if (routesFile != null) RouteMatcher.fromFile(routesFile) else null
        val plan = FrontPlan.of(PrivacyChain.NONE, config.dohActive, ruleMatcher != null && !ruleMatcher.isEmpty, config.socksPort, config.udpEffective)
        check(plan.frontOn) { "the Foxy engine always runs behind the routing front" }
        if (!SocksProbe.awaitPortFree(config.socksPort, 1_500)) {
            throw IllegalStateException(
                "Port ${config.socksPort} is still in use by another process. " +
                    "Close the app that holds it, or change the SOCKS port in Settings."
            )
        }
        // Mozilla's proxy carries only a few TCP ports: the rest is blocked or sent direct, as the user chose.
        val portGate = PortGate(FxVpn.ALLOWED_TCP_PORTS, config.fxPortPolicy.action)
        fxGate = portGate
        // DoH resolvers are built BEFORE anything is launched, so a bad setting can never leave a process behind.
        val options: RouteFront.Options = if (!plan.localDoh) {
            RouteFront.Options(udpCapable = false, udpOn = false, guardFakeIps = config.mode == ConnectionMode.VPN, portGate = portGate)
        } else {
            val specs = DohSpec.parseList(config.dohResolvers.joinToString("\n")).valid
            if (specs.isEmpty()) {
                throw IllegalStateException("Local DoH is on but none of the resolvers is valid. Fix them in the DNS tab.")
            }
            RouteFront.Options(
                resolver = FrontResolver(DohTransports.create(specs, plan.upstreamPort), config.ipMode, config.dohServeStale),
                directResolver = if (config.dohForDirect) FrontResolver(DohTransports.create(specs, null), config.ipMode, config.dohServeStale) else null,
                udpCapable = false, udpOn = false, guardFakeIps = true, portGate = portGate
            )
        }

        val proc = FxCoreProcess(context)
        val ep = proc.start(plan.corePort, FxVpn.DEFAULT_DNS) // throws EnginePreflightException before anything runs
        fx = proc
        FxRuntime.endpoint = ep
        UpstreamLogin.set(plan.corePort, ep.auth) // set before the front and the DoH client can dial the core
        probePort = plan.upstreamPort
        probeAuth = ep.auth
        nativeDirPath = File(context.applicationInfo.nativeLibraryDir).absolutePath

        val f = RouteFront(config.socksPort, plan.upstreamPort, ruleMatcher ?: RouteMatcher.parse(""), options) { RingLogBuffer.append(it) }
        try {
            f.ownerOf = { AppOwner.uidOf(context, it) }
            f.start()
            front = f
        } catch (e: IOException) {
            options.resolver?.clear(); options.directResolver?.clear()
            stopFirefox()
            throw IllegalStateException("Could not start the routing front on port ${config.socksPort}: ${e.message}")
        }

        // The core starts with its proxy OFF: wait for its API, then switch the proxy on (its own "connect" button). The SOCKS
        // listener appears only now, which is what the caller waits for next. A failure here is not thrown: the caller's
        // wait then ends with [fxNote] as the reason (or with the core's own exit reason).
        try {
            val deadline = System.currentTimeMillis() + FxVpn.START_ALLOWANCE_MS
            var last: IOException? = null
            var up = false
            while (System.currentTimeMillis() < deadline && proc.isAlive) {
                try { ep.client().status(); up = true; break } catch (e: IOException) { last = e }
                try { Thread.sleep(250) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break }
            }
            if (up) ep.client().power(true)
            else fxNote = "the Foxy core did not answer" + (last?.message?.let { ": $it" } ?: "")
        } catch (e: IOException) {
            fxNote = "the Foxy core refused to start its proxy: ${e.message}"
        }
        fxNote?.let { RingLogBuffer.append("[fxvpn] $it") }
    }

    /** Stops the Firefox core and forgets everything that pointed at it. Safe when none runs. */
    private fun stopFirefox() {
        val p = fx ?: return
        fx = null
        fxGate = null
        probeAuth = null
        UpstreamLogin.clear()
        if (FxRuntime.endpoint === p.endpoint) FxRuntime.endpoint = null
        p.stop()
    }

    /** Why the Firefox core did not come up while its process is alive (power-on failed, API silent); null when unknown. */
    fun firefoxNote(): String? = fxNote

    /**
     * After the proxy listens: asks the core to connect to Mozilla (its first use wakes it: server list, pass, session) and
     * runs its connection test through the new session. Blocking, up to [timeoutMs].
     * @return null when the Foxy carries traffic, otherwise the reason (or "cancelled").
     */
    fun awaitFirefoxReady(timeoutMs: Long, cancelled: () -> Boolean): String? {
        val ep = fx?.endpoint ?: return "the Foxy core is not running"
        val client = ep.client()
        val deadline = System.currentTimeMillis() + timeoutMs
        // Hard stops the core reports by itself (no account, quota, sign-in expired) end the wait at once.
        while (System.currentTimeMillis() < deadline) {
            if (cancelled()) return "cancelled"
            if (!isRunning) return failureReason() ?: "the Foxy core exited"
            val st = try { client.status() } catch (_: IOException) { null }
            if (st != null) {
                (FxProgress.fromStatus(st) as? FxVerdict.Failed)?.let { return FxErrors.english(it.code, it.detail) }
                if (st.proxyUp) break
            }
            try { Thread.sleep(300) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); return "cancelled" }
        }
        if (cancelled()) return "cancelled"
        return try {
            val t = client.test()
            when (val v = FxProgress.fromTest(t)) {
                FxVerdict.Ready -> {
                    RingLogBuffer.append("[fxvpn] connected through Mozilla (${t.exitCountry.ifEmpty { "?" }}, ${t.totalMs} ms)")
                    chainReady = true
                    null
                }
                is FxVerdict.Failed -> FxErrors.english(v.code, v.detail)
            }
        } catch (e: FxClient.ApiException) {
            FxErrors.english("", e.message ?: "")
        } catch (e: IOException) {
            if (!isRunning) failureReason() ?: "the Foxy core exited" else "the Foxy core did not answer the connection test (${e.message})"
        }
    }

    /**
     * With a chain on, the SOCKS port answers as soon as Psiphon/Tor's own local proxy is up, which is
     * BEFORE the chain is connected. Waits (up to [timeoutMs]) for the core's "is ready" announcement, so
     * the tunnel bridge is not attached to a chain that cannot carry anything yet.
     * @return null when ready, or a reason when the engine died / the time ran out / the user cancelled.
     */
    fun awaitChainReady(timeoutMs: Long, cancelled: () -> Boolean): String? {
        if (fx != null) return awaitFirefoxReady(timeoutMs, cancelled) // the Firefox engine's "ready" is Mozilla's connection test
        val startedAt = System.currentTimeMillis()
        val deadline = startedAt + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (chainReady) return null
            if (cancelled()) return "cancelled"
            if (!isRunning) return failureReason() ?: "the engine process exited"
            if (coreUnproven && (coreRejected || System.currentTimeMillis() - coreStartedAt >= coreProofLimitMs)) return coreSilent()
            // A chain can take minutes to start; poll slower the longer it takes instead of 6 times a second throughout.
            try { Thread.sleep(PowerPolicy.readyPollMs(System.currentTimeMillis() - startedAt)) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); return "cancelled" }
        }
        if (coreNeedsProof && !coreProven) return coreSilent()
        return if (singboxActive) {
            "the custom chain (sing-box) did not carry traffic in ${timeoutMs / 1000}s: check the link, and that the server is reachable" +
                (singboxLastLine()?.let { " [$it]" } ?: "")
        } else {
            "the privacy chain (Psiphon/Tor) did not become ready in ${timeoutMs / 1000}s"
        }
    }

    // ------------------------------------------------------------------------------------ experimental MASQUE core

    private fun coreSilent(): String {
        val last = synchronized(tail) { tail.lastOrNull() }?.takeIf { it.isNotBlank() && !it.contains("sing-box", ignoreCase = true) }
        val what = if (coreRejected) "this address presented a certificate that is not a MASQUE edge key"
        else "no connection in ${coreProofLimitMs / 1000}s"
        return "the experimental MASQUE core: $what ($coreTarget). The next try uses another address or protocol" +
            (last?.let { " [${it.take(160)}]" } ?: "")
    }

    /** Asks our own engine for the device certificate and key in the form the other core reads. Blocking, a moment. */
    private fun coreIdentity(engine: File, account: Masque2Account, config: EngineConfig): Masque2SingBox.Identity {
        fun fail(why: String): Nothing = throw EnginePreflightException("MASQUE-2: the experimental core could not get the device certificate: $why")
        val line = Masque2.settingsJson(account, "127.0.0.1:1", 20, config.effectiveMtu, config.udpEffective, emptyList())
        val pb = ProcessBuilder(engine.absolutePath, "--identity").redirectErrorStream(false)
        pb.environment().keys.removeAll { EngineEnvironment.isInherited(it) }
        val p = try { pb.start() } catch (e: IOException) { fail(e.message ?: "cannot start") }
        try {
            p.outputStream.use { it.write((line + "\n").toByteArray(Charsets.UTF_8)) }
            // the answer is under 2 KB, so it fits the pipe and waiting before reading cannot block the engine
            if (!p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) fail("no answer")
            val out = p.inputStream.bufferedReader().use { it.readText() }
            // the output holds the key: only the engine's own error line is ever shown
            return Masque2SingBox.parseIdentity(out)
                ?: fail(out.lineSequence().firstOrNull { it.startsWith("error=") }?.removePrefix("error=")?.take(160) ?: "unreadable answer")
        } catch (e: IOException) {
            fail(e.message ?: "cannot read it")
        } finally {
            p.destroy()
        }
    }

    /** Tries one real request through the core until one is answered, then remembers what worked. Ends by itself. */
    private fun proveCore(core: Process, port: Int, target: Masque2SingBox.Target, hasChain: Boolean) {
        val gen = generation
        coreProofJob?.cancel()
        coreProofJob = scope.launch {
            var pause = 500L
            while (isActive && gen == generation && core.isAlive) {
                if (e2eProbe(port)) {
                    if (gen != generation) return@launch
                    coreProven = true
                    File(context.filesDir, CORE_TRIES_FILE).delete() // the next connect starts with what worked
                    runCatching { File(context.filesDir, "m2-last-endpoint").writeText(target.remembered()) }
                    if (!hasChain) chainReady = true
                    RingLogBuffer.append("[masque] the experimental core carries traffic (${target.label()})")
                    return@launch
                }
                delay(pause)
                pause = minOf(pause * 2, 5_000L)
            }
        }
    }

    // ------------------------------------------------------------------------------------ custom chain

    /**
     * Starts the handshake helper and waits until it listens. It runs for the whole session: the core makes a new
     * handshake through it on every reconnect.
     * @return the address the core dials it on, with its one-time login.
     */
    private fun startHelper(bin: File, link: LinkParse.Ok): String {
        val port = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName(SingBoxConfig.LISTEN_HOST)).use { it.localPort }
        val random = java.security.SecureRandom()
        fun token() = ByteArray(16).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val user = token()
        val password = token()
        val json = SingBoxConfig.buildHelper(link, port, user, password, phoneDns())
        val dir = File(context.cacheDir, "singbox-helper").also { it.mkdirs() }
        val pb = ProcessBuilder(bin.absolutePath, "run", "-c", "stdin", "-D", dir.absolutePath, "--disable-color")
            .directory(dir)
            .redirectErrorStream(true)
        pb.environment().apply {
            keys.removeAll { EngineEnvironment.isInherited(it) }
            put("TMPDIR", context.cacheDir.absolutePath)
            putAll(Chain.goEnv(SingBoxConfig.isWireGuard(link)))
        }
        RingLogBuffer.append("[helper] starting ${link.summary} for the handshake only")
        val sp = pb.start()
        try {
            sp.outputStream.use { it.write(json.toByteArray(Charsets.UTF_8)) }
        } catch (e: IOException) {
            sp.destroy()
            throw IllegalStateException("Could not start the handshake helper (sing-box): ${e.message}")
        }
        helper = sp
        val last = java.util.concurrent.atomic.AtomicReference<String>()
        helperPump = scope.launch {
            try {
                BufferedReader(InputStreamReader(sp.inputStream)).use { reader ->
                    while (isActive) {
                        val line = reader.readLine() ?: break
                        last.set(line)
                        if (RingLogBuffer.debug) RingLogBuffer.append("[helper] $line")
                    }
                }
            } catch (_: IOException) {
                // pipe closed on stop()
            }
        }
        val deadline = System.currentTimeMillis() + HELPER_START_MS
        while (System.currentTimeMillis() < deadline && sp.isAlive) {
            val listens = runCatching {
                java.net.Socket().use { it.connect(java.net.InetSocketAddress(SingBoxConfig.LISTEN_HOST, port), 200) }
            }.isSuccess
            if (listens) return "socks5://$user:$password@${SingBoxConfig.LISTEN_HOST}:$port"
            Thread.sleep(100)
        }
        val why = last.get()?.take(160)
        stopHelper()
        throw IllegalStateException("The handshake helper (sing-box) did not start" + (why?.let { ": $it" } ?: ""))
    }

    /** A resolver of the network under the VPN (IPv4 first); 1.1.1.1 when the system names none. */
    private fun phoneDns(): String = runCatching {
        val cm = context.getSystemService(android.net.ConnectivityManager::class.java) ?: return@runCatching null
        val found = cm.allNetworks.filter { n ->
            val c = cm.getNetworkCapabilities(n)
            c != null && c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
        }.sortedByDescending { it == cm.activeNetwork }
            .flatMap { cm.getLinkProperties(it)?.dnsServers.orEmpty() }
        (found.firstOrNull { it is java.net.Inet4Address }
            ?: found.firstOrNull { !it.isLinkLocalAddress })?.hostAddress
    }.getOrNull() ?: SingBoxConfig.WG_DEFAULT_DNS

    private fun freeUdpPort(): Int =
        java.net.DatagramSocket(0, java.net.InetAddress.getByName(SingBoxConfig.LISTEN_HOST)).use { it.localPort }

    /**
     * Starts our engine as the handshake route of the experimental core and waits until its port is open. [settings]
     * holds the device key and goes in on stdin, which then stays open: its end ends the relay. It does nothing until
     * sing-box sends its handshake, and nothing again once the connection has moved away.
     */
    private fun startRelay(engine: File, settings: String) {
        fun fail(why: String?): Nothing {
            stopHelper()
            throw IllegalStateException("The handshake relay did not start" + (why?.let { ": ${it.take(160)}" } ?: ""))
        }
        val pb = ProcessBuilder(engine.absolutePath, "--relay").directory(context.filesDir).redirectErrorStream(true)
        pb.environment().keys.removeAll { EngineEnvironment.isInherited(it) }
        val rp = try { pb.start() } catch (e: IOException) { fail(e.message) }
        relay = rp
        try {
            rp.outputStream.write((settings + "\n").toByteArray(Charsets.UTF_8))
            rp.outputStream.flush()
        } catch (e: IOException) {
            fail(e.message)
        }
        val answered = java.util.concurrent.CountDownLatch(1)
        val listening = java.util.concurrent.atomic.AtomicBoolean(false)
        val last = java.util.concurrent.atomic.AtomicReference<String>()
        relayPump = scope.launch {
            try {
                BufferedReader(InputStreamReader(rp.inputStream)).use { reader ->
                    while (isActive) {
                        val line = reader.readLine() ?: break
                        if (line.startsWith("state=listening")) {
                            listening.set(true)
                            answered.countDown()
                        } else {
                            last.set(line)
                            RingLogBuffer.append("[handshake] $line")
                        }
                    }
                }
            } catch (_: IOException) {
                // pipe closed on stop()
            }
            answered.countDown()
        }
        answered.await(HELPER_START_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
        if (!listening.get()) fail(last.get())
    }

    /** Stops whatever carries a handshake: the link helper and the relay. */
    private fun stopHelper() {
        relayPump?.cancel()
        relayPump = null
        relay?.let { rp ->
            relay = null
            rp.destroy()
            scope.launch { CoreProcessGuard.stop(rp, 750) }
        }
        helperPump?.cancel()
        helperPump = null
        val sp = helper ?: return
        helper = null
        sp.destroy()
        scope.launch { CoreProcessGuard.stop(sp, 750) }
    }

    /**
     * Starts the chain after the core's SOCKS listener answers. Nothing is lost by waiting: the chain cannot carry anything
     * before the core does. If the core dies or this run is stopped meanwhile, sing-box is never started; if it cannot be
     * started the reason is kept like any other chain exit, so the connect attempt reports it.
     */
    private fun startChainWhenCoreIsUp(
        core: Process, bin: File, link: LinkParse.Ok, rawLink: String, corePort: Int, listenPort: Int, waitMs: Long,
        coreUp: () -> Boolean = { true }
    ) {
        singboxBinFile = bin
        singboxCorePort = corePort
        chainLinkRaw = rawLink
        val gen = generation
        singboxStarter?.cancel()
        singboxStarter = scope.launch {
            val since = System.currentTimeMillis()
            var wait = SocksProbe.awaitReady("127.0.0.1", corePort, waitMs, engineAlive = { core.isAlive }, cancelled = { gen != generation || !isActive })
            while (wait == SocksProbe.Wait.READY && !coreUp()) {
                wait = when {
                    gen != generation || !isActive -> SocksProbe.Wait.CANCELLED
                    !core.isAlive -> SocksProbe.Wait.ENGINE_DIED
                    System.currentTimeMillis() - since > waitMs -> SocksProbe.Wait.TIMEOUT
                    else -> { delay(250); SocksProbe.Wait.READY }
                }
            }
            when (wait) {
                SocksProbe.Wait.READY -> try {
                    launchSingBox(bin, link, corePort, listenPort, gen)
                } catch (t: Throwable) {
                    val why = "could not start sing-box: ${t.message}"
                    RingLogBuffer.append("[singbox] $why")
                    singboxExit = EngineExit(-1, listOf(why))
                }
                SocksProbe.Wait.TIMEOUT -> RingLogBuffer.append("[singbox] not started: the core did not accept connections in time")
                SocksProbe.Wait.ENGINE_DIED, SocksProbe.Wait.CANCELLED -> Unit
            }
        }
    }

    /**
     * Starts one sing-box process and its pump and readiness job. [gen] (swap only) is the generation the caller started
     * under: when start()/stop() ran meanwhile the new process is killed again and null is returned.
     */
    private fun launchSingBox(bin: File, link: LinkParse.Ok, corePort: Int, listenPort: Int, gen: Int?): Process? {
        val json = SingBoxConfig.build(link, corePort, listenPort, wgMtu = chainWgMtu)
        val dir = File(context.cacheDir, "singbox").also { it.mkdirs() }
        // The configuration (it holds your UUID / password) goes in through STDIN: it is never written to a file.
        val pb = ProcessBuilder(bin.absolutePath, "run", "-c", "stdin", "-D", dir.absolutePath, "--disable-color")
            .directory(dir)
            .redirectErrorStream(true)
        pb.environment().apply {
            keys.removeAll { EngineEnvironment.isInherited(it) }
            put("TMPDIR", context.cacheDir.absolutePath)
            // same caps as Psiphon (a burst must not spread over every big core); WireGuard also gets GOGC / a higher limit (update58)
            putAll(Chain.goEnv(SingBoxConfig.isWireGuard(link)))
        }
        RingLogBuffer.append("[singbox] starting ${SingBoxConfig.label(link, chainWgMtu)} through the core on 127.0.0.1:$corePort, listening on $listenPort")
        synchronized(singboxTail) { singboxTail.clear() }
        singboxExit = null
        e2eFailures = 0; e2eOk = true; nextE2eAt = 0L
        val sp = pb.start()
        try {
            sp.outputStream.use { it.write(json.toByteArray(Charsets.UTF_8)) } // closing it = EOF, which ends the config read
        } catch (e: IOException) {
            sp.destroy() // never leave a process behind that has no configuration
            throw e
        }
        synchronized(chainLock) {
            if (gen != null && gen != generation) {
                sp.destroy()
                return null
            }
            singbox = sp
            singboxPort = listenPort
        }

        val flowFolder = EngineLogFolder("[singbox]", { RingLogBuffer.append(it) }, { RingLogBuffer.debug }, android.os.SystemClock::elapsedRealtime)
        singboxPump = scope.launch {
            try {
                BufferedReader(InputStreamReader(sp.inputStream)).use { reader ->
                    while (isActive) {
                        val line = reader.readLine() ?: break
                        flowFolder.offer(line) // per-flow error lines are folded unless the Debug log is on (update57)
                        synchronized(singboxTail) {
                            if (singboxTail.size >= 20) singboxTail.removeFirst()
                            singboxTail.addLast(line)
                        }
                    }
                }
            } catch (_: IOException) {
            }
            val code = try { sp.waitFor() } catch (_: InterruptedException) { -1 }
            flowFolder.flush()
            if (singbox === sp) {
                val lines = synchronized(singboxTail) { singboxTail.toList() }
                singboxExit = EngineExit(code, lines)
                RingLogBuffer.append("[singbox] exited unexpectedly with code $code")
                DiagnosticsHub.recordExit("sing-box exited unexpectedly with code $code", lines)
            }
        }

        // "Ready" for a custom chain means data really flows end to end. sing-box's own SOCKS port answers at once,
        // long before the WARP tunnel is up or the server was ever contacted, so it proves nothing.
        singboxReadyJob = scope.launch {
            var pause = 1_500L
            while (isActive && singbox === sp && sp.isAlive) {
                if (e2eProbe(listenPort)) {
                    chainReady = true
                    RingLogBuffer.append("[singbox] the custom chain carries traffic end to end")
                    return@launch
                }
                delay(pause)
                pause = minOf(pause * 2, 10_000L)
            }
        }
        return sp
    }

    // ------------------------------------------------------------------------------------ live link switch

    /** The link sing-box is running with right now (null: no custom chain). Compared with the saved one by the swapper. */
    fun chainLinkInUse(): String? = if (singbox != null || swapInProgress) chainLinkRaw else null

    /**
     * Switches the custom chain to [newRaw] WITHOUT touching the core: only the sing-box process is replaced, so the
     * WARP tunnel, its endpoint and the TUN bridge stay exactly as they are. Connections that were open through the old
     * server drop (they have to: they belong to it); new ones go through the new server within a second or two.
     * The new link must carry traffic end to end within [SWAP_VERIFY_MS]; if it does not, the previous link is started
     * again and [SwapOutcome.restored] says so. Blocking: call from a background thread.
     */
    fun swapChainLink(newRaw: String): SwapOutcome {
        val bin = singboxBinFile
        val oldRaw = chainLinkRaw
        val old = singbox
        if (bin == null || oldRaw == null || old == null || process?.isAlive != true) {
            return SwapOutcome(false, false, "no custom chain is running")
        }
        val fresh = when (val r = ProxyLink.parse(newRaw)) {
            is LinkParse.Ok -> r
            is LinkParse.Err -> return SwapOutcome(false, false, "Custom chain (sing-box): " + LinkMessages.english(r))
        }
        if (newRaw == oldRaw) return SwapOutcome(true, false, null)
        val oldParsed = ProxyLink.parse(oldRaw) as? LinkParse.Ok
            ?: return SwapOutcome(false, false, "the running link cannot be read back")
        val gen = generation
        val port = singboxPort
        val corePort = singboxCorePort
        if (swapInProgress) return SwapOutcome(false, false, "a switch is already in progress")
        swapInProgress = true
        try {
            RingLogBuffer.append("[singbox] switching link without reconnecting: ${fresh.summary}")
            // 1. the old process goes away and frees the port (the core and WARP are not touched)
            if (!retireSingBox(old, port, gen)) return SwapOutcome(false, false, "cancelled")
            // 2. the new one starts and has to prove itself
            val failure = startAndVerify(bin, fresh, corePort, port, gen)
            if (failure == null) {
                chainLinkRaw = newRaw
                RingLogBuffer.append("[singbox] link switched; the tunnel stayed up")
                return SwapOutcome(true, false, null)
            }
            if (failure == CANCELLED) return SwapOutcome(false, false, "cancelled")
            // 3. it did not work: bring the previous link back
            RingLogBuffer.append("[singbox] the new link failed ($failure); restoring the previous one")
            val dead = singbox
            if (dead != null && !retireSingBox(dead, port, gen)) return SwapOutcome(false, false, "cancelled")
            val back = launchSingBox(bin, oldParsed, corePort, port, gen)
            return SwapOutcome(false, back != null, failure)
        } finally {
            swapEndedAt = android.os.SystemClock.elapsedRealtime()
            swapInProgress = false
        }
    }

    /** Detaches [sp] from the bookkeeping (so its exit is not reported as a crash), stops it and waits for the port. */
    private fun retireSingBox(sp: Process, port: Int, gen: Int): Boolean {
        synchronized(chainLock) {
            if (gen != generation) return false
            singboxReadyJob?.cancel(); singboxReadyJob = null
            singboxPump?.cancel(); singboxPump = null
            if (singbox === sp) singbox = null
        }
        sp.destroy()
        CoreProcessGuard.stop(sp, 1_500)
        SocksProbe.awaitPortFree(port, 3_000)
        return gen == generation
    }

    /** null = the new process carries traffic end to end; otherwise why not (or [CANCELLED]). */
    private fun startAndVerify(bin: File, link: LinkParse.Ok, corePort: Int, port: Int, gen: Int): String? {
        val sp = launchSingBox(bin, link, corePort, port, gen) ?: return CANCELLED
        val deadline = System.currentTimeMillis() + SWAP_VERIFY_MS
        while (System.currentTimeMillis() < deadline) {
            if (gen != generation) return CANCELLED
            if (!sp.isAlive) return "sing-box stopped" + (singboxLastLine()?.let { ": $it" } ?: "")
            if (e2eProbe(port)) return null
            try { Thread.sleep(700) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); return CANCELLED }
        }
        return "the new link did not carry traffic in ${SWAP_VERIFY_MS / 1000}s" + (singboxLastLine()?.let { " [$it]" } ?: "")
    }

    private fun e2eProbe(port: Int): Boolean =
        E2E_TARGETS.any { (host, p) -> SocksProbe.httpAnswersThrough(TunnelConfig.SOCKS_HOST, port, host, p, E2E_TARGET_TIMEOUT_MS) }

    // ---- Stability layer (update51): the light repairs and the real end-to-end check. None of them stops or starts a process.

    /** What the running engine allows the recovery ladder to do (a step the engine cannot do is never planned). */
    fun recoveryCaps(): RecoveryCaps = RecoveryCaps(
        canResetDns = front != null,
        canReattachBridge = false, // the health loop already re-attaches the bridge itself the moment the engine answers again
        canRepairHop = false, // a chain link is swapped by [swapChainLink] on the user's request only; no engine swaps one by itself
        canRecycleUpstream = fx != null, // the Foxy core opens a new upstream session on request; the Aether core has no such call here
        canSwitchTransport = fx != null // H2 <-> H3 is the Foxy core's choice
    )

    /** Drops the DNS caches and the DoH client's connection (the routing front's). False when there is no front. */
    fun resetDns(): Boolean { val f = front ?: return false; f.resetDns(); return true }

    /** Asks the Foxy core for a new upstream session (new address, new handshake) without restarting it. Blocking, up to ~20 s. */
    fun recycleUpstream(): Boolean {
        val ep = fx?.endpoint ?: return false
        return try { ep.client().reconnectUpstream() } catch (_: IOException) { false }
    }

    /** Tells the Foxy core the network changed ([up] false: no network). Best effort: the core also notices by itself. */
    fun networkChanged(up: Boolean) {
        val ep = fx?.endpoint ?: return
        try { ep.client().networkChanged(up) } catch (_: IOException) { /* the core's own watcher still applies */ }
    }

    /**
     * What the Foxy core itself says about its upstream (why the last connect was given up, or why it cannot reach Mozilla),
     * or null when it says nothing or this is not a Foxy connection. Blocking, short; call from a background thread.
     */
    fun upstreamNote(): String? {
        val ep = fx?.endpoint ?: return null
        return try {
            val st = ep.client().status()
            sequenceOf(st.connectFailure, st.wakeError, if (st.noNetwork) "no network" else "").firstOrNull { it.isNotBlank() }
        } catch (_: IOException) { null }
    }

    /**
     * ONE real end-to-end request through the engine's own listener, with its login. The caller decides when it may run
     * ([StabilitySupervisor.mayCheckEndToEnd]); this never schedules anything. Blocking, up to a few seconds per target.
     */
    fun endToEndNow(): Boolean {
        val auth = probeAuth
        val port = probePort
        return E2E_TARGETS.any { (host, p) ->
            SocksProbe.httpAnswersThrough(TunnelConfig.SOCKS_HOST, port, host, p, E2E_TARGET_TIMEOUT_MS, auth)
        }
    }

    /** The transport the running Foxy core uses now (the detour if one is set, else the user's), or null for other engines. */
    fun wireInUse(): WireTransport? {
        if (!foxyConnection) return null
        val t = FxTransportOverride.current() ?: FxTricks.transport(context)
        return t.wire
    }

    /**
     * Before an engine start: the advisor's transport for THIS start (a detour held in memory), or none when the user's own
     * is fine. The saved setting is never changed; the detour ends with the connection or when the way back opens.
     */
    fun applyTransportAdvice(sup: StabilitySupervisor) {
        if (!foxyConnection) return
        val user = FxTricks.transport(context).wire
        val advice = sup.transportFor(user)
        FxTransportOverride.set(
            if (!advice.isFallback) null else if (advice.transport == WireTransport.H3) FxTransport.H3 else FxTransport.H2
        )
    }

    /**
     * One light recovery step, bounded and blocking (the supervisor checks cancellation between steps). Answers "is the
     * connection healthy now?". None of them stops the engine, releases the TUN or changes the firewall.
     */
    fun lightStep(sup: StabilitySupervisor, step: RecoveryStep): Boolean {
        when (step) {
            RecoveryStep.DNS_RESET -> if (!resetDns()) return false
            RecoveryStep.REPROBE -> try { Thread.sleep(REPROBE_WAIT_MS) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); return false }
            RecoveryStep.RECYCLE_UPSTREAM -> if (!recycleUpstream()) return false
            else -> return false // heavier steps belong to the service
        }
        return healthyNow(sup)
    }

    /** The listener answers, and (where the listener alone cannot tell: Foxy, custom chain) one real request goes through. */
    fun healthyNow(sup: StabilitySupervisor): Boolean {
        if (!isRunning) return false
        val listener = SocksProbe.handshakeOk(
            TunnelConfig.SOCKS_HOST, probePort, PowerPolicy.HEALTH_CONNECT_TIMEOUT_MS, PowerPolicy.HEALTH_READ_TIMEOUT_MS, probeAuth
        )
        if (!listener) return false
        if (fx == null && !singboxActive) return true
        if (!sup.mayCheckEndToEnd(urgent = true)) return false
        val good = endToEndNow()
        sup.endToEndDone(good)
        return good
    }

    /** Last line sing-box printed (it does not log the UUID / password), for failure messages. */
    private fun singboxLastLine(): String? =
        synchronized(singboxTail) { singboxTail.lastOrNull { it.isNotBlank() } }?.take(160)

    /**
     * Called by the health loops. With a custom chain on, and ONLY while the screen is on (nobody is waiting for the
     * answer otherwise, and every check wakes the radio), it makes one end-to-end request about every 90 s. The chain
     * counts as broken after two failures in a row (the second comes 10 s after the first), so one slow moment
     * is not an outage. Always true when there is no custom chain.
     */
    fun chainStillWorks(screenOn: Boolean): Boolean {
        if (!singboxActive) return true
        if (!screenOn || !chainReady) return e2eOk
        val now = android.os.SystemClock.elapsedRealtime()
        if (now < nextE2eAt) return e2eOk
        val ok = e2eProbe(singboxPort)
        e2eFailures = if (ok) 0 else e2eFailures + 1
        e2eOk = e2eFailures < 2
        nextE2eAt = now + if (ok) E2E_EVERY_MS else 10_000L
        if (!ok) RingLogBuffer.append("[singbox] end-to-end check failed ($e2eFailures of 2)")
        return e2eOk
    }

    /** Cumulative CPU ticks (utime+stime) of the engine and its Psiphon child, or null when unavailable. */
    fun cpuTicks(): Long? = cpuTicksByProcess()?.values?.sum()

    /**
     * update58: the same ticks, per binary ("aether", "psiphon", "singbox", "singtun", "fxvpn"; only those running), so a CPU
     * complaint can be traced to the process. Null when nothing is running or the native folder is unknown.
     */
    fun cpuTicksByProcess(): Map<String, Long>? {
        val dir = nativeDirPath ?: return null
        val bins = linkedMapOf(
            "aether" to EngineEnv.ENGINE_BIN, "psiphon" to EngineEnv.PSIPHON_BIN, "singbox" to EngineEnv.SINGBOX_BIN,
            "singtun" to EngineEnv.SINGTUN_BIN, "fxvpn" to EngineEnv.FXVPN_BIN, "masque2" to EngineEnv.MASQUE2_BIN
        )
        val out = linkedMapOf<String, Long>()
        for ((name, bin) in bins) {
            val pids = CoreProcessGuard.findOwnPids(
                setOf(File(dir, bin).absolutePath), android.os.Process.myPid(), android.os.Process.myUid()
            )
            var total = 0L
            var seen = false
            for (pid in pids) {
                val text = try { File("/proc/$pid/stat").readText() } catch (_: IOException) { continue }
                val ticks = CpuSampler.parseTicks(text) ?: 0L
                // the experimental MASQUE core is the same program as the chain: its working folder tells them apart
                if (name == "singbox" && runCatching { File("/proc/$pid/cwd").canonicalFile.name }.getOrNull() == "singbox-core") {
                    out[CpuReport.MASQUE_CORE] = (out[CpuReport.MASQUE_CORE] ?: 0L) + ticks
                    continue
                }
                total += ticks
                seen = true
            }
            if (seen) out[name] = total
        }
        return if (out.isEmpty()) null else out
    }

    /** A one-line, human-readable reason the engine is not running, or null if there is none. */
    fun failureReason(): String? {
        fx?.let { f -> return f.failureReason() ?: fxNote }
        // The output pump records the exit a moment AFTER the process dies; give it a short
        // moment so the real reason is not missed. Call from a background thread only.
        if (lastExit == null && process?.isAlive == false) {
            val deadline = System.currentTimeMillis() + 1_500
            while (lastExit == null && System.currentTimeMillis() < deadline) {
                try { Thread.sleep(25) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break }
            }
        }
        // A custom chain that died while the core is fine is the more useful thing to report.
        if (singboxExit == null && singbox?.isAlive == false) {
            val deadline = System.currentTimeMillis() + 1_500
            while (singboxExit == null && System.currentTimeMillis() < deadline) {
                try { Thread.sleep(25) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break }
            }
        }
        singboxExit?.let { sb ->
            return "The custom chain (sing-box) stopped (exit code ${sb.code})" +
                (sb.lastLines.lastOrNull()?.takeIf { it.isNotBlank() }?.let { ": ${it.take(160)}" } ?: "")
        }
        val exit = lastExit ?: return null
        val joined = exit.lastLines.joinToString("\n")
        return when {
            joined.contains("libc++_shared.so") ->
                "The engine needs libc++_shared.so, which is missing from this build. " +
                    "Rebuild the APK with the updated CI workflow (static libc++)."
            joined.contains("ECH key", ignoreCase = true) ->
                "ECH is on but its key lookup failed (the ECH resolver is not reachable from this network). " +
                    "Turn ECH off in Settings or pick another ECH resolver in the DNS tab. " +
                    (exit.lastLines.lastOrNull()?.takeIf { it.isNotBlank() }?.let { "[${it.take(140)}]" } ?: "")
            joined.contains("psiphon needs the psiphon-tunnel-core", ignoreCase = true) ->
                "The Psiphon engine is missing from this build. Rebuild with the updated CI workflow or turn the chain off in Settings."
            joined.contains("no tor support", ignoreCase = true) ->
                "This build has no Tor support. Rebuild with the updated CI workflow or turn the chain off in Settings."
            joined.contains("psiphon did not come up", ignoreCase = true) ->
                "Psiphon could not connect through this network. Try another protocol underneath, or turn the chain off. " +
                    (exit.lastLines.lastOrNull()?.takeIf { it.isNotBlank() }?.let { "[${it.take(140)}]" } ?: "")
            joined.contains("CANNOT LINK EXECUTABLE") ->
                "Android could not load the engine binary: " +
                    (exit.lastLines.firstOrNull { it.contains("CANNOT LINK") } ?: "link error")
            else -> "The engine stopped (exit code ${exit.code})" +
                (exit.lastLines.lastOrNull()?.takeIf { it.isNotBlank() }?.let { ": ${it.take(160)}" } ?: "")
        }
    }

    /** Screen off and the tunnel quiet: lets the local DoH client drop its idle connection. Starts no timer. */
    fun onIdle() { front?.onIdle(); foxyIdle(true) }

    /** The phone stopped being idle (screen on or traffic again): the Foxy core PINGs its sessions at once. */
    fun onActive() { foxyIdle(false) }

    /** Fire-and-forget: the Foxy core's keepalive hint ([FxClient.idle]). A core that misses it keeps the 5-second PING. */
    private fun foxyIdle(idle: Boolean) {
        val ep = fx?.endpoint ?: return
        scope.launch { try { ep.client().idle(idle) } catch (_: IOException) { } }
    }

    /** The Foxy core's runtime numbers (raw JSON), or null when this is not a Foxy connection. Blocking, short. */
    fun foxyRuntime(): String? {
        val ep = fx?.endpoint ?: return null
        return try { ep.client().runtime() } catch (_: IOException) { null }
    }

    /**
     * UDP Support changed while connected. True = applied now (the front exists, so its relay is closed or opened
     * without touching TCP or the tunnel). False = no front is running (default setup: hev talks to the core
     * directly), so nothing here can refuse or carry UDP and the new value takes effect at the next connection.
     */
    fun applyUdpEnabled(on: Boolean): Boolean {
        val f = front ?: return false
        f.setUdpEnabled(on)
        return true
    }

    /**
     * Foxy: the policy for ports Mozilla does not carry changed while connected. True = applied now (the gate lives in the
     * routing front, so the next connection already follows it; nothing restarts). False = no Foxy connection runs.
     */
    fun applyFxPortPolicy(policy: FxPortPolicy): Boolean {
        val g = fxGate ?: return false
        g.otherwise = policy.action
        return true
    }

    /** What UDP is doing right now, for Diagnostics. Null when no front runs (UDP then goes hev -> upstream directly). */
    fun udpStats(): UdpStats? = front?.udpStats()

    /** True when the running front carries UDP, false when it refuses it; null without a front. */
    fun udpCarried(): Boolean? = front?.udpActive

    /**
     * hev may say which app socket each connection is only to OUR routing front: with no front, hev talks to the core or
     * chain itself, which knows no login. And only where Android can turn that into an app (see [AppOwner]).
     */
    val appTagsWanted: Boolean get() = front != null && AppOwner.supported

    // ---- Connections and Usage pages. All null / 0 when no front runs: only the front sees individual connections.

    /** The open connections and recently refused requests, or null when no front runs. */
    fun connectionsSnapshot(): ConnSnapshot? = front?.connections()

    fun closeConnection(id: Long) { front?.closeConnection(id) }

    fun closeAllConnections(): Int = front?.closeAllConnections() ?: 0

    /** Bytes by route so far in this engine run, or null when no front runs. */
    fun routeTotals(): RouteTotals? = front?.routeTotals()

    /**
     * Tells a running MASQUE-2 engine that the phone woke ([Masque2.WAKE]) or the network changed ([Masque2.REBIND]), so it
     * checks its connection now and does not wait for it to time out. Nothing happens with any other engine. Call off the
     * main thread.
     */
    fun nudge(command: String) {
        val pipe = m2Commands ?: return
        // a chain's end-to-end check waits a moment: the engine may be carrying the connection over right now
        e2eFailures = 0
        nextE2eAt = maxOf(nextE2eAt, android.os.SystemClock.elapsedRealtime() + NUDGE_SETTLE_MS)
        try {
            synchronized(pipe) {
                pipe.write((command + "\n").toByteArray(Charsets.UTF_8))
                pipe.flush()
            }
        } catch (_: IOException) { /* the engine is gone; the health loop sees that */ }
    }

    fun stop() {
        m2Commands = null
        pumpJob?.cancel()
        pumpJob = null
        coreProofJob?.cancel()
        coreProofJob = null
        coreNeedsProof = false
        val sbToStop: Process?
        synchronized(chainLock) {
            generation++ // a live link switch in progress sees this and gives up
            singboxStarter?.cancel(); singboxStarter = null
            singboxReadyJob?.cancel(); singboxReadyJob = null
            singboxPump?.cancel(); singboxPump = null
            sbToStop = singbox
            singbox = null
            chainLinkRaw = null
        }
        sbToStop?.let { sp ->
            RingLogBuffer.append("[singbox] stopping")
            sp.destroy()
            scope.launch { CoreProcessGuard.stop(sp, 750) }
        }
        stopHelper()
        front?.stop()
        front = null
        stopFirefox()
        val p = process ?: return
        process = null
        RingLogBuffer.append("[engine] stopping")
        dying = p
        p.destroy() // SIGTERM now, never block the caller (may be the main thread)
        scope.launch {
            // Escalate if it lingers; start() also waits for this before reusing the port.
            CoreProcessGuard.stop(p, 750)
        }
    }

    private fun waitForPreviousToDie() {
        val prev = dying ?: return
        if (prev.isAlive && !CoreProcessGuard.stop(prev, 1_000)) {
            throw IllegalStateException("The previous engine process has not shut down yet. Try again in a moment.")
        }
        dying = null
    }

    /**
     * Compares the installed native files with the hashes CI stamped into the APK (see [BinaryIntegrity]).
     * Done once per process: hashing a few MB is cheap, but not worth repeating on every reconnect.
     */
    private fun checkIntegrity(nativeDir: File) {
        val result = cachedIntegrity ?: run {
            val expected = runCatching {
                context.assets.open(HASH_ASSET).bufferedReader().use { NativeHashes.parse(it.readText()) }
            }.map { NativeHashes.forDevice(it, Build.SUPPORTED_ABIS.toList()) }.getOrDefault(emptyMap())
            BinaryIntegrity.verifyDir(nativeDir, expected).also {
                cachedIntegrity = it
                RingLogBuffer.append("[integrity] " + if (it.ok) "native files match the CI build (${expected.size} checked)"
                    else it.details.filter { d -> !d.endsWith(": ok") }.joinToString("; "))
            }
        }
        if (!result.ok) {
            throw EnginePreflightException(
                "A native file of this app does not match what the build produced " +
                    "(${result.details.filter { !it.endsWith(": ok") }.joinToString("; ")}). " +
                    "Reinstall the app from your own build."
            )
        }
    }

    /** See the class comment, step 1. */
    private fun preflight(bin: File, nativeDir: File) {
        if (!bin.isFile) {
            throw EnginePreflightException(
                "Engine binary not found at ${bin.absolutePath} -- the APK was built without the engine for this CPU."
            )
        }
        val info = try {
            ElfInspector.inspect(bin)
        } catch (e: IOException) {
            throw EnginePreflightException("The engine binary is not a valid executable (${e.message}).")
        }
        if (info.machineName !in Build.SUPPORTED_ABIS) {
            throw EnginePreflightException(
                "The engine was built for ${info.machineName}, but this device runs ${Build.SUPPORTED_ABIS.joinToString()}."
            )
        }
        val missing = info.needed.filter { it == "libc++_shared.so" && !File(nativeDir, it).isFile }
        if (missing.isNotEmpty()) {
            throw EnginePreflightException(
                "The engine needs libc++_shared.so, which is not included in this APK. " +
                    "Rebuild with the updated CI workflow (it links libc++ statically and fails the build otherwise)."
            )
        }
    }
}
