package com.madshield.app.vpn

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.madshield.app.MainActivity
import com.madshield.app.R
import com.madshield.app.core.*
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.File
import java.net.InetAddress

/**
 * Full-device VPN mode. Data path:
 *   apps -> Android TUN (this service) -> the tunnel engine ([TunEngine]: hev-socks5-tunnel through TProxyService, the default,
 *        or the experimental sing-box TUN process)
 *        -> 127.0.0.1:<socksPort> -> EngineProcessManager (aether core) -> internet
 *   (with a chain, or with local DoH, RouteFront owns <socksPort>; see FrontPlan)
 *
 * Connection logic follows the pattern of the field-tested AetherGUI reference
 * (re-implemented here, not copied):
 *  - The engine is only called "up" after a real SOCKS5 handshake succeeds, and
 *    the wait stops AT ONCE if the engine process dies (so a crash is reported
 *    with its real reason instead of an endless "Connecting").
 *  - Leftover engines are cleared and the port released before every start
 *    (see EngineProcessManager) -- the documented cause of "needs several
 *    Connect attempts".
 *  - Timeouts are generous (45 s per pass): the first scan/handshake on a
 *    filtered mobile network is slow, and giving up early is what made good
 *    connections look broken.
 *  - A dead engine is restarted automatically (bounded, with a debounce)
 *    when "quick reconnect" is on, and the TUN bridge is re-attached.
 *  - hev's native thread is waited for before it is started again, because
 *    starting while the old one is still alive is a silent no-op that would
 *    publish a tunnel carrying nothing.
 *
 * Two earlier bugs that stay fixed:
 *  1. CRASH: native-layer UnsatisfiedLinkError is an Error, not an Exception;
 *     every native call is wrapped with Throwable.
 *  2. "Connects but nothing loads": the TUN address and hev's tunnel.ipv4/ipv6
 *     must match exactly -- both come from TunnelConfig.
 *
 * Kill switch semantics (config.killSwitchEnabled):
 *   ON  -> the TUN interface is established FIRST, so traffic is captured
 *          (and held/dropped) while connecting or if the tunnel drops, instead
 *          of ever silently falling back to the raw network.
 *   OFF -> the TUN only exists while the tunnel is healthy; if it drops, the
 *          TUN is released so apps fall back to the normal network.
 * A START-UP failure (engine cannot even launch) always releases the TUN
 * either way: there was never a tunnel, and holding the phone offline for a
 * problem the user must fix in the app would just look like a broken phone.
 */
class AetherVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.madshield.app.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.madshield.app.vpn.DISCONNECT"
        private const val NOTIF_ID = 1
        private const val CHANNEL_ID = "tunnel_status"
        private const val HEALTH_CHECK_INTERVAL_MS = 5_000L
        private const val HARDENED_PASS_TIMEOUT_MS = 60_000L
        private const val RECOVERY_TIMEOUT_MS = 30_000L

        /** Re-attach attempts of the tunnel bridge while the engine is healthy, before giving up (no endless 5-second loop). */
        private const val MAX_BRIDGE_RETRIES = 3

        /** A health loop that slept this long before something woke it was idle (screen off): what it knew is stale. */
        private const val WAKE_STALE_AFTER_MS = 60_000L
        /** After a light ladder that did not heal, the next one waits at least this long (the back-off plan may say longer). */
        private const val LIGHT_RETRY_GAP_MS = 30_000L
        /** The network callback reports the current network once when it registers; that is not a change. */
        private const val NETWORK_EVENT_SETTLE_MS = 5_000L
    }

    private sealed interface Attempt {
        data object Ready : Attempt
        data class Failed(val reason: String) : Attempt
    }

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var connectJob: Job? = null
    @Volatile private var userRequestedStop = false
    /** update19: this start captured the traffic because the Kill Switch is on; a startup error must not hand it back. */
    @Volatile private var killSwitchHeld = false
    @Volatile private var standaloneWireGuardActive = false
    @Volatile private var wireGuardNetworkChanged = false
    @Volatile private var wireGuardStartedAt = 0L
    private var tunFd: ParcelFileDescriptor? = null
    /** The engine of THIS connection, chosen once in connect() from the settings snapshot (a change applies at the next connect). */
    @Volatile private var tunEngine: TunEngine? = null
    private var healthJob: Job? = null
    private lateinit var engine: EngineProcessManager
    private lateinit var ruleWriter: RuleFileWriter
    private lateinit var chainSwapper: ChainLinkSwapper

    /** The last failed start was the privacy chain (Psiphon/Tor), not the WARP tunnel: retry slowly, see [ReconnectPolicy]. */
    @Volatile private var lastFailureWasChain = false
    /** The stability layer of this connection (failure kinds, light recovery, transport advice, counters); null between connections. */
    @Volatile private var stability: StabilitySupervisor? = null
    @Volatile private var stabilityStartedAt = 0L
    private lateinit var settingsStore: SettingsStore
    private lateinit var netWatcher: NetworkWatcher
    private lateinit var screen: ScreenWatcher
    private var speedJob: Job? = null
    private var statusText: String = ""
    @Volatile private var speedText: String? = null
    @Volatile private var liveUpdate = false
    @Volatile private var chipText: String? = null
    /** Daily usage totals (update26). Fed from events only, see [sampleUsage]. */
    private lateinit var usage: UsageRecorder

    /**
     * Adds what the tunnel carried since the last sample to today's totals. Called on events (screen on/off, network
     * change, disconnect) and from the once-per-30-seconds counter read that already exists while the screen is on:
     * there is no timer for it. [force] writes the file now (screen off, disconnect); otherwise at most every 5 minutes.
     */
    private fun sampleUsage(force: Boolean) {
        runCatching {
            val c = tunEngine?.counters()
            usage.sample(
                java.time.LocalDate.now().toString(), android.os.SystemClock.elapsedRealtime(),
                c?.txBytes, c?.rxBytes, engine.routeTotals(), netWatcher.transport(), force
            )
        }
    }

    override fun onCreate() {
        super.onCreate()
        engine = EngineProcessManager(this)
        ruleWriter = RuleFileWriter(this)
        settingsStore = SettingsStore(this)
        netWatcher = NetworkWatcher(this)
        screen = ScreenWatcher(this)
        DiagnosticsHub.engineCpuTicks = { engine.cpuTicks() }
        DiagnosticsHub.tunCounters = { tunEngine?.counters() }
        DiagnosticsHub.tunRunning = { tunEngine?.let { e -> runCatching { e.isRunning() }.getOrNull() } }
        DiagnosticsHub.tunEngineId = { tunEngine?.id }
        DiagnosticsHub.udpView = { DiagnosticsHub.UdpView(engine.udpCarried(), engine.udpStats()) }
        // Connections and Usage pages (update26): they read through these hooks only while they are on screen.
        usage = UsageRecorder(UsageFile.read(filesDir)) { text -> UsageFile.write(filesDir, text) }
        InsightHub.connections = { engine.connectionsSnapshot() }
        InsightHub.closeConnection = { id -> engine.closeConnection(id) }
        InsightHub.closeAllConnections = { engine.closeAllConnections() }
        InsightHub.flushUsage = { sampleUsage(true) }
        // Screen on/off are the natural moments to add up usage (off: about to sleep, so write the file now).
        scope.launch { screen.screenOn.collect { on -> sampleUsage(!on) } }
        // UDP Support is applied live when a front runs (see EngineProcessManager.applyUdpEnabled); otherwise at the next connection.
        scope.launch { settingsStore.configFlow.map { it.udpEffective }.distinctUntilChanged().collect { engine.applyUdpEnabled(it) } }
        // Foxy: Block <-> Direct for the ports Mozilla does not carry is applied at once, without a reconnect.
        scope.launch { settingsStore.configFlow.map { it.fxPortPolicy }.distinctUntilChanged().collect { engine.applyFxPortPolicy(it) } }
        // Live switch between saved custom links: only sing-box is replaced, the tunnel stays up (see ChainLinkSwapper).
        chainSwapper = ChainLinkSwapper(engine, settingsStore)
        scope.launch { AetherController.linkSwapRequests.collect { chainSwapper.reconcile() } }
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            userRequestedStop = true
            teardownAndStop()
            return START_NOT_STICKY
        }
        userRequestedStop = false
        // A network change is announced AFTER it happened, and traffic is credited to the network of the previous sample:
        // sampling here puts the bytes before the switch on the old network.
        netWatcher.onChanged = { sampleUsage(false); screen.poke(); onNetworkEvent() }
        netWatcher.onOffline = { screen.poke() } // the health loop looks at the network at once, not at the next tick
        netWatcher.start()
        screen.start()
        // Must happen within seconds of startForegroundService(); do it here,
        // not later inside the coroutine.
        AetherController.setState(ConnectionState.Connecting)
        startForeground(NOTIF_ID, buildNotification(getString(R.string.notif_connecting)))
        startSpeedLoop()

        healthJob?.cancel()
        connectJob?.cancel()
        connectJob = scope.launch {
            try {
                connect()
            } catch (c: CancellationException) {
                throw c // a user cancel is not an error
            } catch (t: Throwable) {
                // Throwable on purpose: UnsatisfiedLinkError is an Error and would
                // otherwise take the whole process down.
                RingLogBuffer.append("[vpn] connect failed: ${t::class.java.simpleName}: ${t.message}")
                failStartup(t.message ?: getString(R.string.state_error))
            }
        }
        return START_STICKY
    }

    // ---------------------------------------------------------------- connect

    private suspend fun connect() {
        val baseConfig = settingsStore.configFlow.first()

        // A WireGuard profile is a standalone sing-box endpoint, not a proxy link behind the WARP SOCKS chain.
        val selectedProfile = settingsStore.loadLinkBook().active
        if (baseConfig.effectiveChain == PrivacyChain.SINGBOX && selectedProfile?.kind == LinkProfileKind.WIREGUARD) {
            val parsed = WireGuardConfigParser.parse(selectedProfile.link)
            val wg = (parsed as? WireGuardParseResult.Ok)?.config
                ?: throw IllegalStateException((parsed as? WireGuardParseResult.Error)?.reason ?: "Invalid WireGuard profile.")
            connectWireGuard(baseConfig, wg)
            return
        }

        // Which engine reads the TUN. hev (default) needs its JNI bridge; the experimental sing-box TUN engine needs its
        // binary. A missing one is an error with its reason, never a silent switch to the other engine.
        tunEngine = when (val sel = selectTunEngine(baseConfig.tunEngine, SingBoxTunEngine.isInBuild(this))) {
            is EngineSelection.Unavailable -> throw IllegalStateException(sel.reason)
            is EngineSelection.Use -> when (sel.id) {
                TunEngineId.HEV -> {
                    if (!TProxyService.available) {
                        throw IllegalStateException(
                            "native tunnel bridge unavailable: ${TProxyService.loadFailure ?: "unknown"}"
                        )
                    }
                    HevEngine(this)
                }
                TunEngineId.SINGBOX_TUN -> SingBoxTunEngine(this)
            }
        }
        RingLogBuffer.append("[vpn] tunnel engine: ${tunEngine?.id?.stored}")
        usage.newConnection() // the counters of a new connection start over: set a fresh baseline at the next sample
        // Android treats "allow only these apps" with an empty list as "allow every app". Starting anyway would
        // capture the whole phone although the user asked for a handful of apps (or none), so refuse with a reason.
        if (baseConfig.appSelectionMode == AppSelectionMode.INCLUDE_ONLY_SELECTED && baseConfig.selectedPackages.isEmpty()) {
            throw IllegalStateException(getString(R.string.err_include_only_empty))
        }

        killSwitchHeld = false
        if (baseConfig.killSwitchEnabled) {
            establishTun(baseConfig) // capture traffic immediately; nothing bridged yet
            killSwitchHeld = true
            reportLockdown()
        }

        // Connect in up to three steps, each only when the previous one failed:
        //  1. exactly what the user configured;
        //  2. the same without ECH, if the failure was the ECH key lookup (that
        //     lookup is blocked on many networks and makes the core refuse to start);
        //  3. with anti-DPI hardening (see EngineConfig.hardened()).
        var active = baseConfig
        var attempt = attemptConnect(active, ConnectPolicy.firstPassTimeoutMs(active))
        if (attempt is Attempt.Failed && active.ech && active.engineKind == EngineKind.WARP && EchFallback.isEchFailure(attempt.reason)) {
            RingLogBuffer.append("[vpn] ECH key lookup failed; retrying without ECH")
            engine.stop()
            active = active.copy(ech = false)
            attempt = attemptConnect(active, ConnectPolicy.firstPassTimeoutMs(active))
        }
        if (attempt is Attempt.Failed && ConnectPolicy.shouldTryGoolH2(active, attempt.reason)) {
            RingLogBuffer.append("[vpn] Gool over HTTP/3 did not connect (${attempt.reason}); trying the HTTP/2 (TCP) carrier")
            engine.stop()
            active = active.copy(masqueHttp2 = true)
            attempt = attemptConnect(active, ConnectPolicy.firstPassTimeoutMs(active))
        }
        if (attempt is Attempt.Failed && ConnectPolicy.shouldTryClassicGool(active, attempt.reason)) {
            RingLogBuffer.append("[vpn] Gool over MASQUE found no gateway (${attempt.reason}); trying classic Gool (no MASQUE gateway needed)")
            engine.stop()
            active = active.copy(protocol = Protocol.GOOL_CLASSIC)
            attempt = attemptConnect(active, ConnectPolicy.firstPassTimeoutMs(active))
        }
        if (attempt is Attempt.Failed && ConnectPolicy.shouldTryHardened(active, attempt.reason)) {
            RingLogBuffer.append("[vpn] first pass failed (${attempt.reason}); retrying with anti-DPI hardening")
            engine.stop()
            active = active.hardened()
            attempt = attemptConnect(active, HARDENED_PASS_TIMEOUT_MS + ConnectPolicy.chainAllowanceMs(active))
        }
        if (userRequestedStop) return

        if (attempt is Attempt.Failed) {
            RingLogBuffer.append("[vpn] engine did not become healthy: ${attempt.reason}")
            lastFailureWasChain = ConnectPolicy.isChainFailure(attempt.reason)
            // Nothing is bridged anyway; do not leave the WireGuard tunnel and a blocked Psiphon spinning through the wait.
            if (lastFailureWasChain) engine.stop()
            if (!baseConfig.killSwitchEnabled) {
                failStartup(attempt.reason)
                return
            }
            // Fail-closed: TUN stays up but nothing is bridged, so traffic is held.
            // The health loop keeps trying to bring the engine back; the user can
            // also press Disconnect, which releases everything.
            AetherController.setState(ConnectionState.Error(attempt.reason))
            updateNotification(getString(R.string.state_error))
        } else {
            if (!baseConfig.killSwitchEnabled) establishTun(baseConfig)
            if (bridgeTunToEngine(active)) markConnected(active)
        }

        startHealthLoop(active)
    }

    /**
     * Standalone WireGuard session. The Android VpnService remains the sole owner of the TUN fd;
     * sing-box handles both the TUN stack and its userspace WireGuard endpoint in one process.
     */
    private suspend fun connectWireGuard(base: EngineConfig, wg: WireGuardProfileConfig) {
        // Resolve peer hostnames on the underlying network BEFORE establishing the VPN TUN. Resolving them
        // inside the tunnel would recurse through the endpoint that is waiting for its own DNS lookup.
        if (!SingBoxTunEngine.isInBuild(this)) {
            throw IllegalStateException("This build does not contain the sing-box TUN engine required by WireGuard.")
        }
        if (base.appSelectionMode == AppSelectionMode.INCLUDE_ONLY_SELECTED && base.selectedPackages.isEmpty()) {
            throw IllegalStateException(getString(R.string.err_include_only_empty))
        }
        val resolvedWg = resolveWireGuardEndpoints(wg)
        standaloneWireGuardActive = false
        wireGuardNetworkChanged = false
        val active = base.copy(
            protocol = Protocol.WIREGUARD,
            privacyChain = PrivacyChain.NONE,
            engineKind = EngineKind.WARP,
            tunEngine = TunEngineId.SINGBOX_TUN,
            udpEnabled = true,
            dohOn = false,
            dohResolvers = emptyList(),
            mtuAuto = false,
            mtu = (resolvedWg.mtu ?: base.effectiveMtu).coerceIn(CoreChoices.MIN_MTU, CoreChoices.MAX_MTU),
            dnsResolvers = resolvedWg.dnsServers
        )
        // A reconnect may reuse this service instance. Stop the previous TUN reader/core before replacing it;
        // keep the Android TUN fd until the new engine is attached so an existing lockdown is never briefly released.
        stopBridge()
        runCatching { engine.stop() }
        tunEngine = SingBoxTunEngine(this)
        RingLogBuffer.append("[vpn] standalone WireGuard profile selected; sing-box endpoint mode")
        usage.newConnection()
        killSwitchHeld = false
        if (active.killSwitchEnabled) {
            establishTun(active, resolvedWg.dnsServers)
            killSwitchHeld = true
            reportLockdown()
        }
        val result = (tunEngine as SingBoxTunEngine).startWireGuard(
            tunFd ?: establishAndGetTun(active, resolvedWg.dnsServers),
            active,
            resolvedWg
        )
        if (result is StartResult.Failed) {
            failStartup(result.reason)
            return
        }
        if (userRequestedStop) return
        standaloneWireGuardActive = true
        wireGuardStartedAt = android.os.SystemClock.elapsedRealtime()
        markConnected(active, "WireGuard")
        startWireGuardHealthLoop(active, wg)
    }

    private fun resolveWireGuardEndpoints(config: WireGuardProfileConfig): WireGuardProfileConfig {
        val ipv4 = Regex("""\d{1,3}(?:\.\d{1,3}){3}""")
        val peers = config.peers.map { peer ->
            if (peer.endpointHost.contains(':') || peer.endpointHost.matches(ipv4)) {
                peer
            } else {
                val resolved = runCatching { InetAddress.getAllByName(peer.endpointHost).firstOrNull() }.getOrNull()
                    ?: throw IllegalStateException("Could not resolve WireGuard peer endpoint ${peer.endpointHost}.")
                peer.copy(endpointHost = resolved.hostAddress.substringBefore('%'))
            }
        }
        return config.copy(peers = peers)
    }

    private fun establishAndGetTun(config: EngineConfig, dns: List<String>): ParcelFileDescriptor {
        establishTun(config, dns)
        return tunFd ?: throw IllegalStateException("Android did not create the VPN TUN interface.")
    }

    /** Lightweight process/network supervision; no SOCKS probes or proxy-core restarts in WireGuard mode. */
    private fun startWireGuardHealthLoop(config: EngineConfig, wg: WireGuardProfileConfig) {
        healthJob?.cancel()
        healthJob = scope.launch {
            var failures = 0
            val wgEngine = tunEngine as? SingBoxTunEngine ?: return@launch
            while (isActive && !userRequestedStop) {
                delay(if (isScreenOn()) HEALTH_CHECK_INTERVAL_MS else 15_000L)
                if (wireGuardNetworkChanged) {
                    wireGuardNetworkChanged = false
                    stopBridge() // recreate the UDP peer socket on the newly active Android network
                    if (!config.killSwitchEnabled) releaseTun()
                    AetherController.setState(ConnectionState.Connecting)
                    updateNotification(getString(R.string.notif_connecting))
                }
                if (netWatcher.isOffline()) {
                    stopBridge()
                    if (!config.killSwitchEnabled) releaseTun()
                    AetherController.setState(ConnectionState.Error(getString(R.string.state_no_network)))
                    updateNotification(getString(R.string.notif_no_network))
                    netWatcher.awaitNetwork { PowerPolicy.offlinePollMs(isScreenOn()) }
                    ensureActive()
                    if (userRequestedStop) break
                    failures = 0
                }
                if (wgEngine.isRunning()) continue
                if (!config.quickReconnect) {
                    if (!config.killSwitchEnabled) releaseTun()
                    AetherController.setState(ConnectionState.Error("WireGuard engine stopped; quick reconnect is disabled."))
                    updateNotification(getString(R.string.state_error))
                    break
                }
                failures++
                AetherController.setState(ConnectionState.Connecting)
                updateNotification(getString(R.string.notif_connecting))
                delay((5_000L shl (failures - 1).coerceAtMost(4)).coerceAtMost(60_000L))
                ensureActive()
                val refreshedWg = try {
                    resolveWireGuardEndpoints(wg)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Throwable) {
                    AetherController.setState(ConnectionState.Error(failure.message ?: "Could not resolve WireGuard endpoint."))
                    updateNotification(getString(R.string.state_error))
                    if (!config.killSwitchEnabled) releaseTun()
                    continue
                }
                if (tunFd == null) establishTun(config, wg.dnsServers)
                val currentTun = tunFd ?: break
                when (val restarted = wgEngine.startWireGuard(currentTun, config, refreshedWg)) {
                    StartResult.Ok -> {
                        failures = 0
                        markConnected(config, "WireGuard")
                        RingLogBuffer.append("[vpn] WireGuard endpoint recovered")
                    }
                    is StartResult.Failed -> {
                        RingLogBuffer.append("[vpn] WireGuard recovery failed: ${restarted.reason}")
                        AetherController.setState(ConnectionState.Error(restarted.reason))
                        updateNotification(getString(R.string.state_error))
                        if (!config.killSwitchEnabled) releaseTun()
                    }
                }
            }
        }
    }

    private fun isScreenOn(): Boolean =
        runCatching { (getSystemService(POWER_SERVICE) as android.os.PowerManager).isInteractive }.getOrDefault(true)

    private fun markConnected(config: EngineConfig, endpoint: String = "${TunnelConfig.SOCKS_HOST}:${config.socksPort}") {
        if (userRequestedStop) return
        AetherController.setActive(config)
        AetherController.setState(ConnectionState.Connected(endpoint))
        updateNotification(getString(R.string.state_connected))
        sampleUsage(false) // sets the baseline of this connection's counters
    }

    /** Starts the engine with [config] and waits for a real SOCKS5 answer, up to [timeoutMs]. */
    private suspend fun attemptConnect(config: EngineConfig, timeoutMs: Long): Attempt =
        withContext(Dispatchers.IO) {
            // Keystore is read only when a Zero Trust team is set, and a Keystore failure means "no secret", never a crash.
            val secretEnv = settingsStore.secretEnvFor(config)
            val job = currentCoroutineContext()[Job]
            ensureActive() // never launch an engine after the user already pressed Disconnect
            // EnginePreflightException propagates on purpose: it cannot work no matter
            // how often we retry, so connect() surfaces it as-is.
            // engine.start() builds a NEW routing front whose byte totals start from zero. If the previous front is still
            // here (the engine process died on its own), credit what it carried first; then the recorder counts the new
            // one from zero. Only on a restart: at the first connect the tunnel bridge does not exist yet.
            if (engine.routeTotals() != null) sampleUsage(false)
            engine.start(config, ruleWriter, secretEnv, settingsStore.chainLinkFor(config))
            usage.routeRestarted()
            val deadlineMs = System.currentTimeMillis() + timeoutMs
            when (SocksProbe.awaitReady(
                host = TunnelConfig.SOCKS_HOST,
                // the engine side's own port: RouteFront (public port) greets before the core is ready
                port = engine.probePort,
                timeoutMs = timeoutMs,
                engineAlive = { engine.isRunning },
                cancelled = { job?.isActive == false },
                auth = engine.probeAuth // only the Foxy core has a login
            )) {
                SocksProbe.Wait.READY -> {
                    // With a chain on, the port answers before Psiphon/Tor are connected: wait for the
                    // core's own "is ready" announcement before the tunnel bridge is attached.
                    if (!config.needsReadyWait) Attempt.Ready
                    else {
                        val left = (deadlineMs - System.currentTimeMillis()).coerceAtLeast(10_000L)
                        engine.awaitChainReady(left) { job?.isActive == false }
                            ?.let { if (it == "cancelled") throw CancellationException("connect cancelled") else Attempt.Failed(it) }
                            ?: Attempt.Ready
                    }
                }
                SocksProbe.Wait.ENGINE_DIED ->
                    Attempt.Failed(engine.failureReason() ?: "the engine process exited")
                SocksProbe.Wait.TIMEOUT ->
                    Attempt.Failed(engine.firefoxNote() ?: "no answer from the engine after ${timeoutMs / 1000}s")
                SocksProbe.Wait.CANCELLED -> throw CancellationException("connect cancelled")
            }
        }

    /** Startup failed for good: release everything so the phone's normal internet works again. */
    private fun failStartup(reason: String) {
        if (userRequestedStop) return
        healthJob?.cancel()
        stopBridge()
        engine.stop()
        if (killSwitchHeld && tunFd != null) {
            // update19: Kill Switch ON. A startup error (missing or altered file, failed preflight) is NOT a reason to
            // give the raw network back: the engine attempts that fail already keep the TUN (see connect()), and this
            // path now does the same. Nothing runs here (no engine, no health loop, no polling), so it costs no battery.
            // The Error card offers Retry and Stop; Stop releases everything.
            RingLogBuffer.append("[vpn] startup failed ($reason); Kill Switch keeps traffic held until Retry or Stop")
            AetherController.setState(ConnectionState.Error(reason))
            updateNotification(getString(R.string.state_error))
            return
        }
        releaseTun()
        AetherController.setState(ConnectionState.Error(reason))
        updateNotification(getString(R.string.state_error))
        // The error stays visible in the UI (state lives in AetherController), so stop
        // the service without resetting it: onDestroy keeps an Error state.
        stopSelfSafely()
    }

    // -------------------------------------------------------------------- TUN

    private fun establishTun(config: EngineConfig, dnsOverride: List<String>? = null) {
        if (tunFd != null) return
        val builder = Builder()
            .setSession("MadShield")
            .setMtu(config.effectiveMtu)
            .addAddress(TunnelConfig.TUN_IPV4, TunnelConfig.TUN_IPV4_PREFIX)
            .addAddress(TunnelConfig.TUN_IPV6, TunnelConfig.TUN_IPV6_PREFIX)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .setBlocking(false)

        // DNS: the user's resolvers (bare IPs; the VPN API takes no port) or a safe default.
        // With a chain on (Psiphon/Tor carry TCP only) the only DNS server is hev's mapped DNS,
        // so name lookups are answered locally and resolved at the chain's exit over TCP.
        // With local DoH (update11) it is hev's mapped DNS in EVERY mode: apps get a fake address, RouteFront
        // receives the NAME and resolves it through DoH. With DoH off, behaviour is exactly update10.
        // update20: with UDP Support OFF hev's mapped DNS is used too: plain DNS is UDP and no UDP may leave, so hev
        // answers it locally (names are IPv4-only then) and the name travels over TCP.
        val dnsToUse = if (dnsOverride != null) {
            dnsOverride.mapNotNull { DnsConfig.vpnAddress(it) }.distinct().ifEmpty { TunnelConfig.DNS_SERVERS }
        } else if (config.mappedDnsActive) {
            listOf(Chain.MAPDNS_ADDRESS)
        } else {
            config.dnsResolvers.mapNotNull { DnsConfig.vpnAddress(it) }.distinct()
                .ifEmpty { TunnelConfig.DNS_SERVERS }
        }
        dnsToUse.forEach { runCatching { builder.addDnsServer(it) } }

        // Per-app split tunneling -- enforced HERE, at the OS VPN layer,
        // never by the engine (which cannot see per-app identity in tun mode).
        when (config.appSelectionMode) {
            AppSelectionMode.EXCLUDE_SELECTED -> config.selectedPackages.forEach {
                runCatching { builder.addDisallowedApplication(it) }
            }
            AppSelectionMode.INCLUDE_ONLY_SELECTED -> {
                var added = 0
                config.selectedPackages.forEach { if (runCatching { builder.addAllowedApplication(it) }.isSuccess) added++ }
                // Every selected app was uninstalled: an empty allow-list would capture ALL apps.
                if (added == 0) throw IllegalStateException(getString(R.string.err_include_only_empty))
            }
            AppSelectionMode.NONE -> {}
        }
        // Our own process (the engine child) must never be captured by its own tunnel.
        runCatching { builder.addDisallowedApplication(packageName) }

        tunFd = builder.establish()
            ?: throw IllegalStateException("Android could not create the VPN interface (permission revoked?)")
        RingLogBuffer.append("[vpn] TUN established (mtu=${config.effectiveMtu}, killSwitch=${config.killSwitchEnabled})")
    }

    /** One read per connect: tells the Settings page whether lockdown (Always-on + block without VPN) is on. */
    private fun reportLockdown() {
        val v = if (android.os.Build.VERSION.SDK_INT >= 29) runCatching { isLockdownEnabled }.getOrNull() else null
        AetherController.setLockdown(v)
        if (v == false) RingLogBuffer.append("[vpn] Android's \"Block connections without VPN\" is off: if Android kills this app, traffic can leave unprotected")
    }

    private fun releaseTun() {
        tunFd?.let { runCatching { it.close() } }
        tunFd = null
    }

    /** Stops the engine of this connection (each engine ignores the call when it is not running). */
    private fun stopBridge() {
        runCatching { tunEngine?.stop() }
    }

    /** @return true if the engine accepted the TUN fd. Sets the Error state itself on failure. */
    private suspend fun bridgeTunToEngine(config: EngineConfig): Boolean {
        val fd = tunFd ?: return false
        val e = tunEngine ?: return false
        return when (val r = e.start(fd, config)) {
            StartResult.Ok -> true
            is StartResult.Failed -> {
                AetherController.setState(ConnectionState.Error(r.reason))
                false
            }
        }
    }

    // ----------------------------------------------------------------- health

    private fun startHealthLoop(config: EngineConfig) {
        healthJob?.cancel()
        healthJob = scope.launch {
            var consecutiveFailures = 0
            var recoveries = 0
            var wasDown = false
            var tick = 0
            var lastCpuAt = 0L
            var lastCpuTicks = 0L
            var lastAppCpuAt = 0L
            var lastAppCpuTicks = 0L
            var firstFailAt = 0L
            var healthySince = 0L
            var bridgeRetries = 0
            val idleTracker = IdleTracker()
            var idle = false
            // The stability layer (update51): decides what KIND of failure this is, tries light repairs before the tunnel is
            // declared down, paces retries, and keeps real counters. It starts no thread and no timer of its own.
            val sup = StabilitySupervisor(
                clock = { android.os.SystemClock.elapsedRealtime() },
                sink = { RingLogBuffer.append(it) },
                caps = engine.recoveryCaps()
            )
            stability = sup
            stabilityStartedAt = android.os.SystemClock.elapsedRealtime()
            DiagnosticsHub.stabilityReport = { sup.report() }
            var stableReported = false
            var nextLightAt = 0L
            var holdUntil = 0L
            var lastStalled = false
            var verifyFailedOnce = false
            screen.drain()
            while (isActive) {
                // Sleep; a screen-on or a network change cuts the sleep short and ends idle mode at once.
                val sleepStart = android.os.SystemClock.elapsedRealtime()
                if (screen.sleep(PowerPolicy.cadence(isScreenOn(), idle).healthMs)) {
                    idleTracker.wake()
                    // Woken after a long quiet spell (screen was off): what is known about the tunnel is stale, check once.
                    if (android.os.SystemClock.elapsedRealtime() - sleepStart >= WAKE_STALE_AFTER_MS) sup.onWake()
                }
                sup.tick()
                if (engine.swapping) continue // the custom link is being switched on purpose: not an outage
                if (FxReauthGate.active()) continue // a person is answering Fastly's CAPTCHA in the core: do not restart it
                val screenNow = isScreenOn()
                // Traffic counters are only read with the screen off (that is when idle is decided).
                val idleCounters = if (screenNow) null else runCatching { tunEngine?.counters() }.getOrNull()
                val wasIdle = idle
                // An engine without counters (sing-box TUN on an Android where the interface cannot be read) must not drift
                // into idle mode: hev keeps its previous handling, where unknown meant quiet.
                idle = if (!screenNow && idleCounters == null && tunEngine?.id != TunEngineId.HEV) idleTracker.onUnknownCounters()
                else idleTracker.onTick(android.os.SystemClock.elapsedRealtime(), screenNow, idleCounters?.totalBytes)
                if (idle && !wasIdle) engine.onIdle() // screen off + quiet: the DoH client drops its idle connection
                val cadence = PowerPolicy.cadence(screenNow, idle)
                try {
                    // No network at all: nothing the engine does can work, and it would only keep scanning and
                    // failing. Stop it, keep the TUN as it is (Kill Switch unchanged), and start again when the
                    // system reports a network. Event-driven: no timer runs while it waits.
                    if (netWatcher.isOffline()) {
                        delay(PowerPolicy.OFFLINE_GRACE_MS) // a handover can say "no network" for a moment
                        if (netWatcher.isOffline()) {
                            RingLogBuffer.append("[vpn] no network: engine paused until the network returns")
                            if (!wasDown) {
                                wasDown = true
                                stopBridge()
                                if (!config.killSwitchEnabled) releaseTun() // same as any other outage: fail-open until it recovers
                            }
                            engine.stop()
                            AetherController.setState(ConnectionState.Error(getString(R.string.state_no_network)))
                            updateNotification(getString(R.string.notif_no_network))
                            idleTracker.wake(); idle = false
                            netWatcher.awaitNetwork { PowerPolicy.offlinePollMs(isScreenOn()) }
                            ensureActive()
                            RingLogBuffer.append("[vpn] network is back, restarting engine")
                            recoveries = 0; consecutiveFailures = 0; healthySince = 0L; bridgeRetries = 0
                            AetherController.setState(ConnectionState.Connecting)
                            updateNotification(getString(R.string.notif_connecting))
                            when (val r = attemptConnect(config, RECOVERY_TIMEOUT_MS + ConnectPolicy.chainAllowanceMs(config))) {
                                is Attempt.Ready -> lastFailureWasChain = false // the next healthy probe re-attaches the bridge
                                is Attempt.Failed -> {
                                    AetherController.setState(ConnectionState.Error(r.reason))
                                    lastFailureWasChain = ConnectPolicy.isChainFailure(r.reason)
                                    if (lastFailureWasChain) engine.stop()
                                }
                            }
                            continue
                        }
                    }
                    // Alive, but no WireGuard endpoint found in several full scans in a row: the local SOCKS port
                    // (Psiphon's, with a chain) would still answer, so the probe alone cannot see this outage.
                    val stalled = engine.isRunning && engine.tunnelStalled()
                    lastStalled = stalled
                    sup.cheapProbe()
                    val listenerOk = engine.isRunning && !stalled &&
                        SocksProbe.handshakeOk(
                            TunnelConfig.SOCKS_HOST, engine.probePort,
                            PowerPolicy.HEALTH_CONNECT_TIMEOUT_MS, PowerPolicy.HEALTH_READ_TIMEOUT_MS, engine.probeAuth
                        )
                    var ok = listenerOk &&
                        engine.chainStillWorks(screenNow) // custom chain only: a rare end-to-end check, screen on
                    if (!ok && engine.swapping) continue // a switch started while this probe was running
                    // The counters are read at the cadence this loop already had (about every 30 s with the screen on, every tick
                    // while it is off for the idle decision): the same reading feeds the half-open detector, so it costs nothing.
                    val wantCounters = ok && cadence.logCountersEveryTicks > 0 && tick++ % cadence.logCountersEveryTicks == 1
                    val counterRead = idleCounters ?: if (wantCounters) runCatching { tunEngine?.counters() }.getOrNull() else null
                    if (ok && counterRead != null) {
                        // Sending, and nothing comes back for a while (or everything is stale after a wake): ONE real end-to-end
                        // request decides. Budgeted by the supervisor: never concurrent, never more often than once a minute
                        // (a recovery may ask urgently).
                        val hv = sup.onCounters(counterRead.txBytes, counterRead.rxBytes)
                        if (hv != HalfOpenDetector.Verdict.FINE && sup.mayCheckEndToEnd(urgent = hv == HalfOpenDetector.Verdict.VERIFY_NOW)) {
                            val good = engine.endToEndNow()
                            sup.endToEndDone(good)
                            if (good) verifyFailedOnce = false
                            else if (hv == HalfOpenDetector.Verdict.HALF_OPEN || verifyFailedOnce) {
                                // Evidence from the counters, or a second failed check: connected, but nothing goes through.
                                RingLogBuffer.append("[vpn] connected, but no real connection goes through the tunnel (end-to-end check failed)")
                                ok = false
                            } else {
                                // After a wake or a network change one failed request alone is not an outage (a probe address
                                // can be blocked on one network); a second failed check decides.
                                verifyFailedOnce = true
                                RingLogBuffer.append("[vpn] verifying check failed once after a wake or network change; checking again")
                            }
                        }
                    }
                    if (ok) {
                        // Packet counters from the tunnel bridge, for diagnosing "connected but no traffic":
                        // all zero => nothing enters the tunnel; tx only => nothing comes back.
                        if (wantCounters) {
                            sampleUsage(false) // about every 30 s with the screen on; reuses this existing counter read cadence
                            val c = counterRead
                            if (c != null) {
                                val order = if (tunEngine?.id == TunEngineId.HEV) "hev order: tx pkts, tx bytes, rx pkts, rx bytes"
                                else "tx pkts, tx bytes, rx pkts, rx bytes; - = not counted"
                                RingLogBuffer.append("[vpn] tunnel counters: ${c.txPackets ?: "-"} / ${c.txBytes} B / ${c.rxPackets ?: "-"} / ${c.rxBytes} B ($order)")
                            }
                        }
                        // CPU use of the engine (and Psiphon), about once a minute, so heat/battery
                        // complaints can be traced to a process instead of guessed.
                        val now = android.os.SystemClock.elapsedRealtime()
                        // Screen off / idle: no CPU sampling at all, and the baseline is dropped so the next
                        // sample (screen on again) measures a clean window.
                        if (!cadence.sampleCpu) { lastCpuAt = 0L; lastAppCpuAt = 0L }
                        else if (now - lastCpuAt >= 60_000L) {
                            val ticks = engine.cpuTicks()
                            if (ticks != null && lastCpuAt != 0L) {
                                val pct = CpuSampler.percent(lastCpuTicks, ticks, now - lastCpuAt)
                                RingLogBuffer.append("[power] engine cpu %.1f%% of one core over the last %ds (screen %s)".format(
                                    pct, (now - lastCpuAt) / 1000, if (isScreenOn()) "on" else "off"))
                            }
                            // hev runs INSIDE this app process and the sing-box TUN engine in its own process: to compare the two
                            // engines, add this line to the one above (update24).
                            val appTicks = runCatching { CpuSampler.parseTicks(File("/proc/self/stat").readText()) }.getOrNull()
                            if (appTicks != null && lastAppCpuAt != 0L) {
                                val pct = CpuSampler.percent(lastAppCpuTicks, appTicks, now - lastAppCpuAt)
                                RingLogBuffer.append("[power] app cpu %.1f%% of one core over the last %ds (tunnel engine: %s)".format(
                                    pct, (now - lastAppCpuAt) / 1000, tunEngine?.id?.stored ?: "none"))
                            }
                            if (appTicks != null) { lastAppCpuTicks = appTicks; lastAppCpuAt = now }
                            if (ticks != null) { lastCpuTicks = ticks; lastCpuAt = now }
                        }
                        consecutiveFailures = 0
                        // Healthy for a full minute: the outage is over, so the next one starts the
                        // retry schedule from the beginning instead of continuing the slow phase.
                        if (healthySince == 0L) healthySince = now
                        else if (now - healthySince >= ReconnectPolicy.STABLE_AFTER_MS) {
                            recoveries = 0
                            nextLightAt = 0L; holdUntil = 0L
                            if (!stableReported) { stableReported = true; sup.onStable(engine.wireInUse()) } // once per stable run: failure state and transport marks reset
                        }
                        // The engine is fine, but is the bridge to the TUN still running? hev can end on its own (or
                        // never have started: the first attach in connect() failed), and nothing else ever noticed:
                        // the app stayed on "connected" (or "error") with no traffic until the user reconnected.
                        if (!wasDown && tunFd != null && !userRequestedStop &&
                            !runCatching { tunEngine?.isRunning() ?: true }.getOrDefault(true)) {
                            RingLogBuffer.append("[vpn] tunnel bridge is not running although the engine is healthy: re-attaching it")
                            stopBridge()
                            wasDown = true
                        }
                        if (wasDown && bridgeRetries < MAX_BRIDGE_RETRIES) { // came back (core replaced its tunnel, or we restarted it)
                            if (tunFd == null) establishTun(config)
                            if (bridgeTunToEngine(config)) {
                                wasDown = false
                                bridgeRetries = 0
                                markConnected(config)
                                RingLogBuffer.append("[vpn] tunnel recovered")
                            } else if (++bridgeRetries >= MAX_BRIDGE_RETRIES) {
                                RingLogBuffer.append("[vpn] the tunnel bridge would not start $MAX_BRIDGE_RETRIES times in a row: giving up until you reconnect")
                            }
                        }
                        continue
                    }
                    // One failed probe is a blip (the core may be swapping tunnels); two in a row is an outage.
                    healthySince = 0L
                    stableReported = false
                    idleTracker.wake(); idle = false // a failed probe: back to normal checking at once
                    if (++consecutiveFailures == 1) firstFailAt = android.os.SystemClock.elapsedRealtime()
                    if (consecutiveFailures < 2 && !stalled) continue // a stalled tunnel is already proven by several scans
                    if (engine.chainBroken) lastFailureWasChain = true // a dead custom link: retry on the slow chain schedule

                    // Light recovery FIRST, while the tunnel is still reported as connected: the engine is alive, so a stale DNS
                    // answer, a dead upstream session or a blip may heal without restarting anything (no bridge stop, no TUN
                    // change, no screen flicker). Nothing here touches the Kill Switch or the routing. The ladder runs at most
                    // once per back-off period, and never concurrently with another recovery.
                    var holdEngine = false
                    val nowMs = android.os.SystemClock.elapsedRealtime()
                    if (engine.isRunning && !stalled && config.quickReconnect && nowMs >= nextLightAt) {
                        val reason = engine.failureReason() ?: engine.upstreamNote()
                        val kind = sup.classify(reason, stalled, engineAlive = true, chainFailure = lastFailureWasChain)
                        val res = sup.runLight(
                            kind, hopFailed = engine.chainBroken, source = RecoveryGate.Source.HEALTH,
                            exec = { step -> engine.lightStep(sup, step) },
                            cancelled = { !isActive || userRequestedStop || netWatcher.isOffline() }
                        )
                        if (res.recovered) {
                            consecutiveFailures = 0; verifyFailedOnce = false
                            if (wasDown) RingLogBuffer.append("[vpn] the engine answers again: re-attaching the tunnel bridge")
                            continue // the next healthy tick (or this state) re-attaches the bridge if it was down
                        }
                        if (res.next == RecoveryStep.BACKOFF && listenerOk) {
                            // A kind a restart cannot fix (certificate, remote end) with a live engine: keep it, wait on the slow schedule.
                            val p = sup.plan(kind, recoveries + 1, isScreenOn(), kotlin.random.Random.nextDouble(-1.0, 1.0))
                            nextLightAt = nowMs + p.delayMs
                            holdUntil = nextLightAt
                            holdEngine = true
                        } else nextLightAt = nowMs + LIGHT_RETRY_GAP_MS
                    } else if (holdUntil > nowMs && listenerOk) holdEngine = true

                    if (!wasDown) {
                        wasDown = true
                        bridgeRetries = 0
                        RingLogBuffer.append("[vpn] health check failed, tunnel considered down")
                        AetherController.setState(
                            ConnectionState.Error(
                                engine.failureReason()
                                    ?: if (stalled) getString(R.string.state_no_endpoint)
                                    else if (engine.chainBroken) getString(R.string.state_chain_broken)
                                    else getString(R.string.state_error)
                            )
                        )
                        stopBridge()
                        if (!config.killSwitchEnabled) releaseTun() // fail-open until it recovers
                    }

                    // Stop the scanning core and retry on the back-off schedule below, instead of letting it
                    // scan non-stop (and Psiphon hammer a closed port) until a network happens to return.
                    if (stalled && config.quickReconnect) {
                        RingLogBuffer.append("[vpn] no WARP endpoint found in ${TunnelStallTracker.STALL_AFTER_SCANS} full scans in a row: stopping the engine, retrying on the back-off schedule")
                        engine.stop()
                    }

                    // An engine that is alive but has not answered for a full minute is hung.
                    if (engine.isRunning && config.quickReconnect && !holdEngine &&
                        android.os.SystemClock.elapsedRealtime() - firstFailAt >= PowerPolicy.UNRESPONSIVE_RESTART_AFTER_MS) {
                        RingLogBuffer.append("[vpn] engine unresponsive for 60s, restarting it")
                        engine.stop()
                    }

                    if (!engine.isRunning && config.quickReconnect) {
                        recoveries++
                        // The kind of failure decides the pause: increasing pauses (1, 2, 4, 8, 16, 30 s) then a slow waiting phase
                        // as before, raised for kinds a quick retry cannot fix (certificate, remote end, TLS) and during a
                        // reconnect storm. A network change ends the pause at once and starts the schedule again.
                        val kind = sup.classify(engine.failureReason(), lastStalled, engineAlive = false, chainFailure = lastFailureWasChain)
                        engine.wireInUse()?.let { sup.transportFailed(it, kind) } // one count per outage, for Foxy only
                        val plan = sup.plan(kind, recoveries, isScreenOn(), kotlin.random.Random.nextDouble(-1.0, 1.0))
                        recoveries = plan.attempt
                        val pause = plan.delayMs
                        val waiting = ReconnectPolicy.phase(recoveries) == ReconnectPolicy.Phase.WAITING || plan.delayMs >= ReconnectPolicy.WAIT_SCREEN_ON_MS
                        RingLogBuffer.append("[vpn] ${if (waiting) "waiting" else "retry"} #$recoveries in ${pause / 1000}s (${kind.label}; or when the network changes)")
                        if (waiting) {
                            AetherController.setState(ConnectionState.Error(getString(R.string.state_waiting_retry, (pause / 60_000L).coerceAtLeast(1L).toInt())))
                            updateNotification(getString(R.string.notif_waiting))
                        }
                        netWatcher.drain()
                        if (netWatcher.isOffline()) {
                            netWatcher.awaitNetwork { PowerPolicy.offlinePollMs(isScreenOn()) } // no network: a retry now could only fail
                            RingLogBuffer.append("[vpn] network is back, retrying now")
                            recoveries = 1
                        } else if (netWatcher.awaitChangeOrTimeout(pause)) {
                            RingLogBuffer.append("[vpn] network changed, retrying now")
                            recoveries = 1
                        }
                        ensureActive()
                        engine.applyTransportAdvice(sup) // a transport that kept failing is replaced for this start only; the setting is untouched
                        RingLogBuffer.append("[vpn] restarting engine (attempt $recoveries)")
                        sup.counters.engineRestarts.incrementAndGet()
                        AetherController.setState(ConnectionState.Connecting)
                        updateNotification(getString(R.string.notif_connecting))
                        when (val r = attemptConnect(config, RECOVERY_TIMEOUT_MS + ConnectPolicy.chainAllowanceMs(config))) {
                            is Attempt.Ready -> { consecutiveFailures = 0; lastFailureWasChain = false } // next healthy probe re-attaches the bridge
                            is Attempt.Failed -> {
                                AetherController.setState(ConnectionState.Error(r.reason))
                                lastFailureWasChain = ConnectPolicy.isChainFailure(r.reason)
                                if (lastFailureWasChain) engine.stop()
                            }
                        }
                    }
                } catch (c: CancellationException) {
                    throw c
                } catch (t: Throwable) {
                    // A crash in here must never take the process down.
                    RingLogBuffer.append("[vpn] health loop error: ${t::class.java.simpleName}: ${t.message}")
                    AetherController.setState(ConnectionState.Error(t.message ?: getString(R.string.state_error)))
                }
            }
        }
    }

    // ------------------------------------------------------------- stability layer (update51)

    /** The phone's network changed: forget what was learned about the old one, and tell the core so it does not learn it from a timeout. */
    private fun onNetworkEvent() {
        if (standaloneWireGuardActive) {
            if (android.os.SystemClock.elapsedRealtime() - wireGuardStartedAt < NETWORK_EVENT_SETTLE_MS) return
            wireGuardNetworkChanged = true
            return
        }
        val sup = stability ?: return
        if (android.os.SystemClock.elapsedRealtime() - stabilityStartedAt < NETWORK_EVENT_SETTLE_MS) return // the callback's first report on registering
        if (!engine.isRunning) return
        sup.onNetworkChanged()
        FxTransportOverride.set(null) // the detour was about the old network
        scope.launch(Dispatchers.IO) { engine.networkChanged(true) }
    }

    // --------------------------------------------------------------- teardown

    override fun onDestroy() {
        // Cancel first so an in-flight connect() cannot start an engine after we stop it.
        standaloneWireGuardActive = false
        wireGuardNetworkChanged = false
        wireGuardStartedAt = 0L
        healthJob?.cancel()
        connectJob?.cancel()
        speedJob?.cancel()
        scope.cancel()
        netWatcher.onChanged = null
        netWatcher.onOffline = null
        netWatcher.stop()
        screen.stop()
        DiagnosticsHub.engineCpuTicks = null
        DiagnosticsHub.tunCounters = null
        DiagnosticsHub.tunRunning = null
        DiagnosticsHub.tunEngineId = null
        DiagnosticsHub.udpView = null
        DiagnosticsHub.stabilityReport = null
        stability?.log?.flush()
        stability = null
        FxTransportOverride.set(null) // a detour never outlives its connection
        sampleUsage(true) // last totals of this connection, while the counters still exist
        InsightHub.clear()
        stopBridge()
        engine.stop()
        releaseTun()
        AetherController.setLockdown(null)
        RouteMatcher.clearCache()
        SleepTimer.cancel(this) // a sleep timer never outlives its connection
        // A startup failure stops the service on purpose and must leave its Error visible;
        // a user-requested stop (or a revoke) always returns to Idle.
        val keepError = !userRequestedStop && AetherController.state.value is ConnectionState.Error
        if (!keepError) AetherController.setState(ConnectionState.Idle)
        RingLogBuffer.append("[vpn] service destroyed, all state torn down")
        // Zero-log: nothing survives the session. The one exception is the log of a failed
        // start, kept in memory only, so the user can read why it failed.
        if (!keepError) { RingLogBuffer.clear(); DiagnosticsHub.clear() }
        super.onDestroy()
    }

    override fun onRevoke() {
        userRequestedStop = true
        stopSelfSafely()
        super.onRevoke()
    }

    /**
     * User pressed Disconnect. Tears everything down itself and then reports Idle
     * explicitly, instead of relying only on onDestroy() running: the UI must never
     * be left on "Disconnecting". Runs off the main thread so a slow step cannot freeze the app.
     */
    private fun teardownAndStop() {
        standaloneWireGuardActive = false
        wireGuardNetworkChanged = false
        wireGuardStartedAt = 0L
        speedJob?.cancel()
        healthJob?.cancel()
        connectJob?.cancel()
        Thread {
            sampleUsage(true) // last totals of this connection, while the counters still exist
            stopBridge()
            runCatching { engine.stop() }
            runCatching { releaseTun() }
            AetherController.setLockdown(null)
            AetherController.setState(ConnectionState.Idle)
            RingLogBuffer.clear()
            DiagnosticsHub.clear()
            stopSelf()
            // Nothing is connected now: the automatic storage clean-up may run (at most once a day, and only when switched on).
            runCatching { runBlocking { StorageAuto.runIfDue(applicationContext, settingsStore) } }
        }.start()
    }

    private fun stopSelfSafely() {
        Thread { stopSelf() }.start()
    }

    // ----------------------------------------------------------- notification

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, getString(R.string.notif_channel_tunnel), NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        statusText = text
        return buildNotification()
    }

    private fun buildNotification(): Notification {
        val speed = speedText
        return StatusNotification.build(
            this, CHANNEL_ID,
            text = speed ?: statusText,
            subText = if (speed != null) statusText else null,
            stopIntent = Intent(this, AetherVpnService::class.java).setAction(ACTION_DISCONNECT),
            live = liveUpdate,
            chip = chipText
        )
    }

    private fun updateNotification(text: String) {
        statusText = text
        // The speed line is NOT cleared here: [startSpeedLoop] owns it (a "0 B/s" line while not connected, like sing-box).
        postNotification()
    }

    private fun postNotification() {
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification())
    }

    private enum class SpeedMode { OFF, ZERO, LIVE }

    /**
     * sing-box style speed line in the notification. sing-box counts the bytes in the core and keeps the line while
     * the service is up, so an outage simply reads "0 B/s" and the numbers return by themselves. Same here:
     *  - LIVE: connected, screen on, wanted: real rates, read from the tunnel bridge every 2 s.
     *  - ZERO: wanted and screen on, but not connected (no network, retrying, connecting): a fixed "0 B/s" line,
     *    no polling at all. The status ("Waiting for network...") shows as the sub text.
     *  - OFF: screen off or switched off in the settings: no line, and no timer (the job is just suspended).
     */
    private fun startSpeedLoop() {
        speedJob?.cancel()
        speedJob = scope.launch {
            val wantSpeed = settingsStore.configFlow.map { it.notifSpeed }.distinctUntilChanged()
            val wantLive = settingsStore.configFlow.map { it.liveUpdate && LiveUpdate.supported() }.distinctUntilChanged()
            combine(screen.screenOn, wantSpeed, AetherController.state, wantLive) { on, want, st, live ->
                val mode = when {
                    !on || !want -> SpeedMode.OFF
                    st is ConnectionState.Connected -> SpeedMode.LIVE
                    else -> SpeedMode.ZERO
                }
                mode to live
            }.distinctUntilChanged().collectLatest { (mode, live) ->
                val liveChanged = live != liveUpdate
                liveUpdate = live
                if (mode == SpeedMode.LIVE) {
                    if (liveChanged) postNotification()
                    runLiveSpeed()
                } else if (mode == SpeedMode.ZERO) {
                    speedText = NotificationText.speedLine(0L, 0L)
                    chipText = NotificationText.chip(0L)
                    postNotification()
                } else if (speedText != null || liveChanged) {
                    speedText = null
                    chipText = null
                    postNotification()
                }
            }
        }
    }

    /** Runs until the collector cancels it (state, screen or setting changed). */
    private suspend fun runLiveSpeed() {
        var prev: TunCounters? = null
        var prevAt = 0L
        while (true) {
            val s = runCatching { tunEngine?.counters() }.getOrNull()
            val now = android.os.SystemClock.elapsedRealtime()
            if (s != null) {
                val p = prev
                if (p != null) {
                    val upBps = NotificationText.bps(p.txBytes, s.txBytes, now - prevAt)
                    val downBps = NotificationText.bps(p.rxBytes, s.rxBytes, now - prevAt)
                    val line = NotificationText.speedLine(upBps, downBps)
                    chipText = NotificationText.chip(downBps)
                    // Same text as before (an idle tunnel reads "0 B/s" again and again): do not re-post it.
                    if (line != speedText) {
                        speedText = line
                        postNotification()
                    }
                }
                prev = s; prevAt = now
            }
            delay(2_000)
        }
    }
}
