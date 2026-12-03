package com.madshield.app.core

import android.content.Context
import android.net.VpnService
import com.madshield.app.util.RingLogBuffer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/**
 * Experimental OpenVPN underlay owner.
 *
 * Starts OpenVPN 3 in-process, then starts Aether's existing smoltcp stack in
 * its dedicated --openvpn-upstream mode. The two exchange raw IP packets over
 * a loopback-only UDP IPC bridge. The resulting SOCKS5 endpoint is suitable
 * only for engines which explicitly support an upstream SOCKS dialer.
 *
 * AetherVpnService owns this process when openVpnUpstreamEnabled is set.
 * It remains experimental until the device-level university Wi-Fi test passes.
 */
class OpenVpnUpstreamProcess(
    private val context: Context,
    private val vpnService: VpnService
) {
    companion object {
        const val PACKET_PORT = 19000
        const val SOCKS_PORT = 1820
        private const val CONNECT_TIMEOUT_MS = 120_000L
        private const val STACK_TIMEOUT_MS = 15_000L

        @Volatile private var activeProxy: String? = null
        @Volatile private var activeAddress: String? = null
        @Volatile private var activeUsername: String? = null
        @Volatile private var activePassword: String? = null

        fun activeSocksUrl(): String? = activeProxy
        fun activeSocksAddress(): String? = activeAddress
        fun activeSocksUsername(): String? = activeUsername
        fun activeSocksPassword(): String? = activePassword

        private fun randomHex(byteCount: Int): String {
            val bytes = ByteArray(byteCount)
            SecureRandom().nextBytes(bytes)
            return bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val nativeLock = Any()
    @Volatile private var nativeHandle = 0L
    @Volatile private var stackProcess: Process? = null
    @Volatile private var outputJob: Job? = null
    @Volatile private var eventJob: Job? = null
    @Volatile private var openVpnConnected = false

    val isRunning: Boolean
        get() = openVpnConnected && nativeHandle != 0L && stackProcess?.isAlive == true

    /**
     * Connects the supplied OpenVPN profile and starts the smoltcp-backed
     * loopback SOCKS endpoint. This does not start any MadShield engine.
     */
    suspend fun start(profile: String, username: String = "", password: String = ""): String =
        withContext(Dispatchers.IO) {
            stopInternal()
            currentCoroutineContext().ensureActive()

            val parsed = OpenVpnProfileParser.parse(profile)
            if (parsed !is OpenVpnProfileResult.Valid) {
                throw IllegalArgumentException((parsed as OpenVpnProfileResult.Invalid).reason)
            }
            if (parsed.profile.requiresUsernamePassword && (username.isBlank() || password.isBlank())) {
                throw IllegalArgumentException("This OpenVPN profile requires a username and password.")
            }

            val nativeDir = File(context.applicationInfo.nativeLibraryDir)
            val aetherBinary = File(nativeDir, EngineEnv.ENGINE_BIN)
            if (!aetherBinary.isFile) {
                throw EnginePreflightException("The Aether core is missing; the OpenVPN userspace stack cannot start.")
            }

            val handle = synchronized(nativeLock) {
                val created = OpenVpn3Native.nativeCreate(vpnService)
                nativeHandle = created
                created
            }
            if (handle == 0L) throw IllegalStateException("OpenVPN 3 native session could not be created.")

            try {
                currentCoroutineContext().ensureActive()
                val started = synchronized(nativeLock) {
                    nativeHandle == handle && OpenVpn3Native.nativeStart(handle, profile, username, password)
                }
                if (!started) {
                    throw IllegalArgumentException("OpenVPN 3 rejected the profile or credentials before connecting.")
                }

                awaitOpenVpnConnected(handle)
                currentCoroutineContext().ensureActive()
                openVpnConnected = true
                val rawConfig = pollNativeTunnelConfig(handle)
                    ?: throw IllegalStateException("OpenVPN 3 did not return tunnel configuration.")
                val tunnel = parseTunnelConfig(rawConfig)
                validateTunnel(tunnel)

                val packetToken = randomHex(16)
                val socksUsername = randomHex(8)
                val socksPassword = randomHex(16)
                val builder = ProcessBuilder(aetherBinary.absolutePath, "--openvpn-upstream")
                    .directory(context.filesDir)
                    .redirectErrorStream(true)
                builder.environment().apply {
                    keys.removeAll { EngineEnvironment.isInherited(it) }
                    putAll(
                        mapOf(
                            "AETHER_OPENVPN_IPV4" to tunnel.ipv4,
                            "AETHER_OPENVPN_IPV6" to tunnel.ipv6,
                            "AETHER_OPENVPN_GATEWAY4" to tunnel.gateway4,
                            "AETHER_OPENVPN_GATEWAY6" to tunnel.gateway6,
                            "AETHER_OPENVPN_MTU" to tunnel.mtu.toString(),
                            "AETHER_OPENVPN_DEFAULT4" to if (tunnel.default4) "1" else "0",
                            "AETHER_OPENVPN_DEFAULT6" to if (tunnel.default6) "1" else "0",
                            "AETHER_OPENVPN_PACKET_ADDR" to ("127.0.0.1:" + PACKET_PORT),
                            "AETHER_OPENVPN_PACKET_TOKEN" to packetToken,
                            "AETHER_OPENVPN_SOCKS" to ("127.0.0.1:" + SOCKS_PORT),
                            "AETHER_OPENVPN_SOCKS_USER" to socksUsername,
                            "AETHER_OPENVPN_SOCKS_PASS" to socksPassword
                        )
                    )
                    if (tunnel.dns.isNotBlank()) put("AETHER_DNS", tunnel.dns)
                }

                currentCoroutineContext().ensureActive()
                val process = builder.start()
                stackProcess = process
                runCatching { process.outputStream.close() }
                outputJob = scope.launch {
                    runCatching {
                        BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                            while (true) {
                                val line = reader.readLine() ?: break
                                RingLogBuffer.append("[openvpn-stack] " + line)
                            }
                        }
                    }
                    if (stackProcess === process) {
                        activeProxy = null
                        activeAddress = null
                        activeUsername = null
                        activePassword = null
                        RingLogBuffer.append("[openvpn-stack] userspace stack process exited")
                    }
                }

                awaitSocksReady(socksUsername, socksPassword)
                currentCoroutineContext().ensureActive()
                if (!attachNativePacketRelay(handle, PACKET_PORT, packetToken)) {
                    throw IllegalStateException("OpenVPN packet relay could not attach to the smoltcp stack.")
                }

                currentCoroutineContext().ensureActive()
                activeAddress = "127.0.0.1:" + SOCKS_PORT
                activeUsername = socksUsername
                activePassword = socksPassword
                activeProxy = "socks5h://" + socksUsername + ":" + socksPassword + "@" + activeAddress
                monitorOpenVpnSession(handle)
                RingLogBuffer.append(
                    "[openvpn-upstream] packet bridge active; IPv4=" + tunnel.ipv4.isNotBlank() +
                        " IPv6=" + tunnel.ipv6.isNotBlank() + " MTU=" + tunnel.mtu +
                        " DNS=" + tunnel.dns.split(',').count { it.isNotBlank() }
                )
                activeProxy!!
            } catch (error: Throwable) {
                stopInternal()
                throw error
            }
        }

    suspend fun stop() = withContext(Dispatchers.IO) { stopInternal() }

    /** Synchronous teardown for the owning VpnService's background stop path. */
    fun stopImmediately() = stopInternal()

    private suspend fun awaitOpenVpnConnected(handle: Long) {
        withTimeout(CONNECT_TIMEOUT_MS) {
            while (true) {
                if (nativeHandle != handle) throw CancellationException("OpenVPN session stopped")
                val event = pollNativeEvent(handle)
                if (event != null) {
                    RingLogBuffer.append("[openvpn] " + event.take(240))
                    if (event.startsWith("EVENT\tCONNECTED")) return@withTimeout
                    if (event.startsWith("ERROR\t") ||
                        event.startsWith("CONNECT_ERROR\t") ||
                        event.startsWith("PROFILE_ERROR\t") ||
                        event.startsWith("CREDENTIAL_ERROR\t") ||
                        event.startsWith("NATIVE_ERROR\t") ||
                        event.startsWith("CONNECT_EXIT\t")
                    ) {
                        throw IllegalStateException("OpenVPN connection failed: " + event.substringAfter('\t').take(200))
                    }
                }
                delay(100)
            }
        }
    }

    /**
     * OpenVPN teardown replaces its private packet endpoint. Until a full
     * re-establish/rebind state machine exists, any disconnect or relay failure
     * disables the upstream and tears down the userspace stack. Engines keep
     * their SOCKS upstream configured, so failure is closed rather than direct.
     */
    private fun monitorOpenVpnSession(handle: Long) {
        eventJob?.cancel()
        eventJob = scope.launch {
            while (nativeHandle == handle) {
                val event = pollNativeEvent(handle)
                if (event != null) {
                    RingLogBuffer.append("[openvpn] " + event.take(200))
                    val failed = event.startsWith("ERROR\t") ||
                        event.startsWith("EVENT\tDISCONNECTED") ||
                        event.startsWith("CONNECT_ERROR\t") ||
                        event.startsWith("PACKET_RELAY_ERROR\t") ||
                        event == "PACKET_RELAY_STOPPED"
                    if (failed) {
                        openVpnConnected = false
                        activeProxy = null
                        activeAddress = null
                        activeUsername = null
                        activePassword = null
                        RingLogBuffer.append("[openvpn-upstream] upstream lost; fail-closed, reconnect required")
                        stackProcess?.destroy()
                        return@launch
                    }
                }
                delay(100)
            }
        }
    }

    private suspend fun awaitSocksReady(username: String, password: String) {
        withTimeout(STACK_TIMEOUT_MS) {
            while (true) {
                val ready = runCatching {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 250)
                        socket.soTimeout = 500
                        socket.getOutputStream().write(byteArrayOf(5, 1, 2))
                        socket.getOutputStream().flush()
                        val version = socket.getInputStream().read()
                        val method = socket.getInputStream().read()
                        if (version != 5 || method != 2) return@use false
                        val user = username.toByteArray(Charsets.UTF_8)
                        val pass = password.toByteArray(Charsets.UTF_8)
                        socket.getOutputStream().write(byteArrayOf(1, user.size.toByte()) + user + byteArrayOf(pass.size.toByte()) + pass)
                        socket.getOutputStream().flush()
                        socket.getInputStream().read() == 1 && socket.getInputStream().read() == 0
                    }
                }.getOrDefault(false)
                if (ready) return@withTimeout
                val process = stackProcess
                if (process?.isAlive == false) {
                    throw IllegalStateException("Aether smoltcp upstream process exited before its SOCKS5 listener was ready.")
                }
                delay(100)
            }
        }
    }

    private fun stopInternal() {
        activeProxy = null
        activeAddress = null
        activeUsername = null
        activePassword = null
        openVpnConnected = false
        eventJob?.cancel()
        eventJob = null
        outputJob?.cancel()
        outputJob = null

        synchronized(nativeLock) {
            val handle = nativeHandle
            nativeHandle = 0L
            if (handle != 0L) {
                runCatching { OpenVpn3Native.nativeStop(handle) }
                runCatching { OpenVpn3Native.nativeDestroy(handle) }
            }
        }

        val process = stackProcess
        stackProcess = null
        if (process != null) {
            runCatching { process.destroy() }
            runCatching {
                if (!process.waitFor(750, TimeUnit.MILLISECONDS)) process.destroyForcibly()
            }
        }
    }

    private fun pollNativeEvent(handle: Long): String? = synchronized(nativeLock) {
        if (nativeHandle != handle) null else OpenVpn3Native.nativePollEvent(handle)
    }

    private fun pollNativeTunnelConfig(handle: Long): String? = synchronized(nativeLock) {
        if (nativeHandle != handle) null else OpenVpn3Native.nativeGetTunnelConfig(handle)
    }

    private fun attachNativePacketRelay(handle: Long, port: Int, token: String): Boolean =
        synchronized(nativeLock) {
            nativeHandle == handle && OpenVpn3Native.nativeAttachPacketRelay(handle, port, token)
        }

    private data class TunnelConfig(
        val ipv4: String,
        val ipv6: String,
        val gateway4: String,
        val gateway6: String,
        val mtu: Int,
        val dns: String,
        val default4: Boolean,
        val default6: Boolean
    )

    private fun parseTunnelConfig(raw: String): TunnelConfig {
        val fields = raw.split(';').mapNotNull { item ->
            val at = item.indexOf('=')
            if (at <= 0) null else item.substring(0, at) to item.substring(at + 1)
        }.toMap()
        return TunnelConfig(
            ipv4 = fields["ipv4"].orEmpty(),
            ipv6 = fields["ipv6"].orEmpty(),
            gateway4 = fields["gateway4"].orEmpty(),
            gateway6 = fields["gateway6"].orEmpty(),
            mtu = fields["mtu"]?.toIntOrNull() ?: 1400,
            dns = fields["dns"].orEmpty(),
            default4 = fields["default4"] == "1",
            default6 = fields["default6"] == "1"
        )
    }

    private fun validateTunnel(tunnel: TunnelConfig) {
        if (tunnel.ipv4.isBlank() && tunnel.ipv6.isBlank()) {
            throw IllegalStateException("OpenVPN connected without an IPv4 or IPv6 tunnel address.")
        }
        if (!tunnel.default4 && !tunnel.default6) {
            throw IllegalStateException("This OpenVPN profile does not install a default route; it cannot be used as a full upstream.")
        }
        if (tunnel.default4 && tunnel.ipv4.isBlank()) {
            throw IllegalStateException("OpenVPN requested an IPv4 default route without an IPv4 tunnel address.")
        }
        if (tunnel.default6 && tunnel.ipv6.isBlank()) {
            throw IllegalStateException("OpenVPN requested an IPv6 default route without an IPv6 tunnel address.")
        }
        if (tunnel.mtu !in 576..9000) {
            throw IllegalStateException("OpenVPN supplied an unsupported MTU.")
        }
    }
}
