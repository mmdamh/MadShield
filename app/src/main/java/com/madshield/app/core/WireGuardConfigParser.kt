package com.madshield.app.core

import java.net.Inet6Address
import java.net.InetAddress
import java.util.Base64

/**
 * Strict, side-effect-free parser for WireGuard .conf files.
 *
 * It deliberately never executes wg-quick hooks. PreUp/PostUp/PreDown/PostDown are ignored,
 * and only the data-plane fields understood by sing-box are retained.
 */
data class WireGuardPeer(
    val publicKey: String,
    val endpointHost: String,
    val endpointPort: Int,
    val allowedIps: List<String>,
    val presharedKey: String? = null,
    val keepaliveSeconds: Int = 0,
    val reserved: List<Int> = listOf(0, 0, 0)
)

data class WireGuardProfileConfig(
    val privateKey: String,
    val addresses: List<String>,
    val dnsServers: List<String>,
    val mtu: Int?,
    val listenPort: Int?,
    val peers: List<WireGuardPeer>
) {
    val displayEndpoint: String get() = peers.firstOrNull()?.let { hostPort(it.endpointHost, it.endpointPort) } ?: "WireGuard"
    val displaySummary: String get() = "WireGuard · $displayEndpoint · ${peers.size} peer(s)"

    private fun hostPort(host: String, port: Int) = if (host.contains(':')) "[$host]:$port" else "$host:$port"
}

sealed interface WireGuardParseResult {
    data class Ok(val config: WireGuardProfileConfig) : WireGuardParseResult
    data class Error(val reason: String) : WireGuardParseResult
}

object WireGuardConfigParser {
    private const val MAX_CONFIG_CHARS = 128 * 1024
    private const val MAX_PEERS = 16
    // RFC 4648 base64 for 32 bytes: 43 data characters and one trailing '='.
    private val keyRegex = Regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")

    fun parse(raw: String): WireGuardParseResult {
        if (raw.isBlank()) return WireGuardParseResult.Error("Configuration is empty.")
        if (raw.length > MAX_CONFIG_CHARS) return WireGuardParseResult.Error("Configuration is too large.")
        return try {
            val sections = linkedMapOf<String, MutableMap<String, String>>()
            var section = ""
            raw.removePrefix("\uFEFF").lineSequence().forEachIndexed { index, original ->
                val line = original.substringBefore('#').substringBefore(';').trim()
                if (line.isEmpty()) return@forEachIndexed
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line.substring(1, line.length - 1).trim().lowercase()
                    if (section != "interface" && section != "peer") {
                        throw IllegalArgumentException("Unsupported section at line ${index + 1}.")
                    }
                    if (section == "peer") {
                        if (sections.keys.count { it.startsWith("peer#") } >= MAX_PEERS) {
                            throw IllegalArgumentException("At most $MAX_PEERS peers are supported.")
                        }
                        section = "peer#${sections.keys.count { it.startsWith("peer#") } + 1}"
                    } else if (sections.containsKey("interface")) {
                        throw IllegalArgumentException("Only one [Interface] section is allowed.")
                    }
                    sections[section] = linkedMapOf()
                    return@forEachIndexed
                }
                if (section.isEmpty()) throw IllegalArgumentException("A key appears before any section at line ${index + 1}.")
                val split = line.indexOf('=')
                if (split <= 0) throw IllegalArgumentException("Malformed line ${index + 1}.")
                val key = line.substring(0, split).trim().lowercase()
                val value = line.substring(split + 1).trim()
                if (key.isEmpty() || value.isEmpty()) throw IllegalArgumentException("Empty key or value at line ${index + 1}.")
                val target = sections.getValue(section)
                if (target.put(key, value) != null) throw IllegalArgumentException("Duplicate '$key' at line ${index + 1}.")
            }

            val iface = sections["interface"] ?: throw IllegalArgumentException("Missing [Interface] section.")
            val privateKey = requiredKey(iface, "privatekey")
            val addresses = csv(iface["address"]).also {
                if (it.isEmpty()) throw IllegalArgumentException("[Interface] Address is required.")
                it.forEach(::validateCidr)
            }
            val dns = (iface["dns"] ?: "").split(',', ' ', '\t').map(String::trim).filter(String::isNotEmpty).distinct()
            dns.forEach(::validateIpLiteral)
            val mtu = iface["mtu"]?.toIntOrNull()?.also {
                if (it !in 576..9000) throw IllegalArgumentException("MTU must be between 576 and 9000.")
            } ?: if (iface.containsKey("mtu")) throw IllegalArgumentException("MTU must be an integer.") else null
            val listenPort = iface["listenport"]?.toIntOrNull()?.also {
                if (it !in 1..65535) throw IllegalArgumentException("ListenPort must be between 1 and 65535.")
            } ?: if (iface.containsKey("listenport")) throw IllegalArgumentException("ListenPort must be an integer.") else null
            val allowedInterfaceKeys = setOf("privatekey", "address", "dns", "mtu", "listenport", "table", "saveconfig",
                "preup", "postup", "predown", "postdown")
            val unknownInterface = iface.keys - allowedInterfaceKeys
            if (unknownInterface.isNotEmpty()) throw IllegalArgumentException("Unsupported Interface option: ${unknownInterface.first()}.")

            val peers = sections.filterKeys { it.startsWith("peer#") }.values.map { peer ->
                val publicKey = requiredKey(peer, "publickey")
                val endpoint = parseEndpoint(peer["endpoint"] ?: throw IllegalArgumentException("Peer Endpoint is required."))
                val allowed = csv(peer["allowedips"])
                if (allowed.isEmpty()) throw IllegalArgumentException("Peer AllowedIPs is required.")
                allowed.forEach(::validateCidr)
                val psk = peer["presharedkey"]?.let { validateKey(it, "PresharedKey") }
                val keepalive = peer["persistentkeepalive"]?.toIntOrNull()
                    ?: if (peer.containsKey("persistentkeepalive")) throw IllegalArgumentException("PersistentKeepalive must be an integer.") else 0
                if (keepalive !in 0..65535) throw IllegalArgumentException("PersistentKeepalive is out of range.")
                val reserved = peer["reserved"]?.let(::parseReserved) ?: listOf(0, 0, 0)
                val unknown = peer.keys - setOf("publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive", "reserved")
                if (unknown.isNotEmpty()) throw IllegalArgumentException("Unsupported Peer option: ${unknown.first()}.")
                WireGuardPeer(publicKey, endpoint.first, endpoint.second, allowed, psk, keepalive, reserved)
            }
            if (peers.isEmpty()) throw IllegalArgumentException("At least one [Peer] section is required.")
            if (peers.map { it.publicKey }.distinct().size != peers.size) {
                throw IllegalArgumentException("Each WireGuard peer must have a unique PublicKey.")
            }
            if (peers.flatMap { it.allowedIps }.none { it == "0.0.0.0/0" }) {
                throw IllegalArgumentException("This VPN mode requires an IPv4 full-tunnel AllowedIPs route (0.0.0.0/0).")
            }
            WireGuardParseResult.Ok(WireGuardProfileConfig(privateKey, addresses, dns, mtu, listenPort, peers))
        } catch (e: IllegalArgumentException) {
            WireGuardParseResult.Error(e.message ?: "Invalid WireGuard configuration.")
        } catch (_: Throwable) {
            WireGuardParseResult.Error("Invalid WireGuard configuration.")
        }
    }

    private fun requiredKey(values: Map<String, String>, key: String): String =
        validateKey(values[key] ?: throw IllegalArgumentException("Missing ${key.replaceFirstChar(Char::uppercase)}."), key)

    private fun validateKey(value: String, label: String): String {
        val decoded = runCatching { Base64.getDecoder().decode(value) }.getOrNull()
            ?: throw IllegalArgumentException("$label is not valid base64.")
        if (decoded.size != 32 || !keyRegex.matches(value)) throw IllegalArgumentException("$label must encode exactly 32 bytes.")
        return value
    }

    private fun csv(value: String?): List<String> =
        value.orEmpty().split(',', ' ', '\t').map(String::trim).filter(String::isNotEmpty).distinct()

    private fun validateCidr(value: String) {
        val parts = value.split('/')
        if (parts.size != 2) throw IllegalArgumentException("Invalid IP prefix: $value")
        validateIpLiteral(parts[0])
        val bits = parts[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid prefix length: $value")
        val max = if (parts[0].contains(':')) 128 else 32
        if (bits !in 0..max) throw IllegalArgumentException("Invalid prefix length: $value")
    }

    private fun validateIpLiteral(value: String) {
        if (value.isBlank() || value.any { it !in "0123456789abcdefABCDEF:." }) {
            throw IllegalArgumentException("Only literal IPv4/IPv6 addresses are supported: $value")
        }
        val valid = if (value.contains(':')) {
            runCatching { InetAddress.getByName(value) is Inet6Address }.getOrDefault(false)
        } else {
            val p = value.split('.')
            p.size == 4 && p.all { part ->
                part.toIntOrNull()?.let { number -> number in 0..255 && (part == "0" || !part.startsWith('0')) } == true
            }
        }
        if (!valid) throw IllegalArgumentException("Invalid IP address: $value")
    }

    private fun parseEndpoint(value: String): Pair<String, Int> {
        val host: String
        val portText: String
        if (value.startsWith("[")) {
            val close = value.indexOf(']')
            if (close <= 1 || close + 1 >= value.length || value[close + 1] != ':') {
                throw IllegalArgumentException("Invalid IPv6 Endpoint.")
            }
            host = value.substring(1, close)
            portText = value.substring(close + 2)
            validateIpLiteral(host)
            if (!host.contains(':')) throw IllegalArgumentException("Bracketed Endpoint must be IPv6.")
        } else {
            val colon = value.lastIndexOf(':')
            if (colon <= 0 || value.substring(0, colon).contains(':')) throw IllegalArgumentException("Endpoint must be host:port or [IPv6]:port.")
            host = value.substring(0, colon)
            portText = value.substring(colon + 1)
            if (host.isBlank() || host.any { it.isWhitespace() || it == '/' || it == '[' || it == ']' }) {
                throw IllegalArgumentException("Invalid Endpoint host.")
            }
            if (host.matches(Regex("""\d+(?:\.\d+){3}"""))) validateIpLiteral(host)
        }
        val port = portText.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: throw IllegalArgumentException("Endpoint port must be between 1 and 65535.")
        return host to port
    }

    private fun parseReserved(value: String): List<Int> {
        // Reserved is a fixed-width byte tuple: unlike AllowedIPs/DNS, repeated
        // values are meaningful and must not be collapsed by the generic CSV helper.
        val parts = value.split(',', ' ', '\t').map(String::trim).filter(String::isNotEmpty)
        val bytes = parts.map { it.toIntOrNull()?.takeIf { n -> n in 0..255 }
            ?: throw IllegalArgumentException("Reserved must contain three bytes.") }
        if (bytes.size != 3) throw IllegalArgumentException("Reserved must contain exactly three bytes.")
        return bytes
    }
}
