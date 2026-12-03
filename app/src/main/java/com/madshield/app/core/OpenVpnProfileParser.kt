package com.madshield.app.core

/** Experimental .ovpn preflight only. This does not start a VPN or establish a tunnel. */
data class ValidatedOpenVpnProfile internal constructor(
    val source: String,
    val remotes: List<OpenVpnRemote>,
    val protocol: String,
    val hasInlineCa: Boolean,
    val hasInlineClientCertificate: Boolean,
    val hasInlinePrivateKey: Boolean,
    val hasInlineTlsAuth: Boolean,
    val hasInlineTlsCrypt: Boolean,
    val requiresUsernamePassword: Boolean
)

data class OpenVpnRemote(val host: String, val port: Int, val protocol: String?)

sealed interface OpenVpnProfileResult {
    data class Valid(val profile: ValidatedOpenVpnProfile) : OpenVpnProfileResult
    data class Invalid(val reason: String) : OpenVpnProfileResult
}

/**
 * Conservative Android profile preflight. The native OpenVPN parser remains authoritative.
 * Store the original profile only in Keystore-backed encrypted storage; never log it.
 */
object OpenVpnProfileParser {
    private val forbiddenDirectives = setOf(
        "plugin", "management", "up", "down", "route-up", "route-pre-down",
        "ipchange", "client-connect", "client-disconnect", "learn-address",
        "tls-verify", "auth-user-pass-verify", "script-security", "config", "include", "askpass",
        "pkcs12", "pkcs11-id", "pkcs11-providers", "external-pki", "management-external-key",
        "management-external-cert", "static-challenge", "http-proxy", "socks-proxy",
        "http-proxy-user-pass", "cryptoapicert", "engine", "providers", "route-noexec",
        "dh", "secret"
    )
    private val inlineBlocks = setOf("ca", "cert", "key", "tls-auth", "tls-crypt", "extra-certs")
    private val supportedProtocols = setOf("udp", "udp4", "udp6", "tcp-client", "tcp4-client", "tcp6-client")

    fun parse(source: String): OpenVpnProfileResult {
        if (source.isBlank()) return invalid("The profile is empty.")
        if (source.length > MAX_PROFILE_CHARS) return invalid("The profile is too large.")
        if ('\u0000' in source) return invalid("The profile contains a NUL character.")

        val remotes = mutableListOf<OpenVpnRemote>()
        val blocks = mutableMapOf<String, Int>()
        val directives = mutableListOf<Pair<String, List<String>>>()
        var activeBlock: String? = null

        source.lineSequence().forEachIndexed { index, raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) return@forEachIndexed
            val lower = line.lowercase()

            if (activeBlock != null) {
                if (lower == "</${activeBlock!!}>") activeBlock = null
                return@forEachIndexed
            }
            if (Regex("^</([a-z0-9-]+)>$", RegexOption.IGNORE_CASE).matches(line)) {
                return invalid("Unexpected closing block at line ${index + 1}.")
            }
            val open = Regex("^<([a-z0-9-]+)>$", RegexOption.IGNORE_CASE).matchEntire(line)
            if (open != null) {
                val name = open.groupValues[1].lowercase()
                if (name !in inlineBlocks) return invalid("Unsupported inline block <$name>.")
                blocks[name] = (blocks[name] ?: 0) + 1
                activeBlock = name
                return@forEachIndexed
            }

            val tokens = line.substringBefore(" #").trim().split(Regex("\\s+")).filter(String::isNotBlank)
            if (tokens.isEmpty()) return@forEachIndexed
            val key = tokens.first().lowercase()
            val args = tokens.drop(1)
            if (key in forbiddenDirectives) return invalid("Unsafe directive '$key' at line ${index + 1}.")
            directives += key to args

            when (key) {
                "remote" -> {
                    if (args.isEmpty() || args[0].isBlank() || args[0].any { it.isWhitespace() }) return invalid("A remote directive has no valid host.")
                    val port = args.getOrNull(1)?.toIntOrNull() ?: DEFAULT_PORT
                    if (port !in 1..65535) return invalid("A remote directive has an invalid port.")
                    remotes += OpenVpnRemote(args[0], port, args.getOrNull(2)?.lowercase())
                }
                "ca", "cert", "key", "tls-auth", "tls-crypt", "extra-certs" ->
                    return invalid("External '$key' file paths are not accepted; embed the material in the profile.")
                "dev" -> if (args.firstOrNull()?.lowercase() != "tun") {
                    return invalid("Only 'dev tun' profiles are supported.")
                }
                "auth-user-pass" -> if (args.isNotEmpty()) return invalid("External auth-user-pass files are not accepted; credentials must be entered separately.")
                "proto" -> if (args.firstOrNull()?.lowercase() !in supportedProtocols) {
                    return invalid("Unsupported OpenVPN transport protocol.")
                }
            }
        }

        if (activeBlock != null) return invalid("Inline <$activeBlock> block is not closed.")
        if (remotes.isEmpty()) return invalid("No 'remote host [port]' endpoint was found.")
        if (directives.none { it.first == "client" }) return invalid("The profile must contain 'client'.")
        if (directives.none { it.first == "dev" && it.second.firstOrNull()?.lowercase() == "tun" }) {
            return invalid("The profile must explicitly declare 'dev tun'.")
        }
        val proto = directives.lastOrNull { it.first == "proto" }?.second?.firstOrNull()?.lowercase() ?: "udp"
        if (proto !in supportedProtocols) return invalid("Unsupported OpenVPN transport protocol.")
        if (blocks.values.any { it > 1 }) return invalid("Duplicate inline credential blocks are not accepted.")
        if ((blocks["tls-auth"] ?: 0) > 0 && (blocks["tls-crypt"] ?: 0) > 0) {
            return invalid("Use either tls-auth or tls-crypt, not both.")
        }

        fun present(name: String) = (blocks[name] ?: 0) > 0
        return OpenVpnProfileResult.Valid(
            ValidatedOpenVpnProfile(
                source, remotes, proto, present("ca"), present("cert"), present("key"),
                present("tls-auth"), present("tls-crypt"),
                directives.any { it.first == "auth-user-pass" }
            )
        )
    }

    private fun invalid(reason: String) = OpenVpnProfileResult.Invalid(reason)
    private const val DEFAULT_PORT = 1194
    private const val MAX_PROFILE_CHARS = 512 * 1024
}
