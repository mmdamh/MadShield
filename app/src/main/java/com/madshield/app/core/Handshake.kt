package com.madshield.app.core

/**
 * "Handshake from abroad" (the core's AETHER_HANDSHAKE_VIA): the HTTP/3 handshake leaves through a helper outside the
 * country, then the same connection moves to the phone's own line. Cloudflare tags the exit country by where the
 * handshake came from, and the traffic afterwards goes direct, at full speed.
 *
 *   NAT64    a public NAT64 gateway abroad, no server and nothing to set up
 *   LINK     the user's own saved link, run by a second sing-box that only carries the handshake
 *   PSIPHON  Psiphon in the chosen country (the core starts it)
 *   PROXY    any SOCKS5 / HTTP proxy the user writes
 *
 * WireGuard can use it too, with one difference: its handshake is UDP. So only a helper that relays UDP will do: the
 * user's link, a SOCKS5 proxy that relays UDP, or NAT64 dialled from the phone's own IPv6. Psiphon and an HTTP proxy
 * carry TCP only. The helper and the phone's line must reach the same Cloudflare datacenter (FRA, say).
 */
enum class HandshakeVia {
    OFF, NAT64, LINK, PSIPHON, PROXY;

    companion object {
        fun fromStored(name: String?): HandshakeVia = name?.let { n -> entries.firstOrNull { it.name == n } } ?: OFF
    }
}

/** Whether the gateway's certificate is checked. AUTO leaves it to the core (checked only with a Zero Trust team). */
enum class CertCheck {
    AUTO, ON, OFF;

    fun env(): Map<String, String> = when (this) {
        AUTO -> emptyMap()
        ON -> mapOf("AETHER_TLS_VERIFY" to "1")
        OFF -> mapOf("AETHER_TLS_VERIFY" to "0", "AETHER_INSECURE" to "1")
    }

    companion object {
        fun fromStored(name: String?): CertCheck = name?.let { n -> entries.firstOrNull { it.name == n } } ?: AUTO
    }
}

/** What goes ahead of each HTTP/3 handshake (AETHER_OPENER). */
object Opener {
    const val AUTO = "auto"
    val CHOICES = listOf(AUTO, "stun", "quic-v2", "off")
    fun orDefault(v: String?): String = v?.takeIf { it in CHOICES } ?: AUTO

    /** Only HTTP/3 has a UDP flow to open. SMART may pick it. */
    fun appliesTo(protocol: Protocol, masqueHttp2: Boolean): Boolean =
        protocol == Protocol.SMART || protocol == Protocol.MASQUE_H3 || (protocol == Protocol.GOOL && !masqueHttp2)
}

/** How Gool reaches its inner WireGuard hop (AETHER_NAT64): through a public NAT64, so the exit is that country. */
object GoolNat64 {
    const val AUTO = "auto"
    const val OFF = "off"
    /** The countries of the core's own public list. */
    val COUNTRIES = listOf("NL", "GB", "FI", "US")
    val CHOICES = listOf(AUTO) + COUNTRIES + OFF
    fun orDefault(v: String?): String = v?.takeIf { it in CHOICES } ?: AUTO
}

object Handshake {
    /** Countries of the core's public NAT64 list for a handshake. "Any" in the core never picks US or SI. */
    val NAT64_COUNTRIES = listOf("DE", "NL", "FI", "GB", "US", "SI")
    /** Far from the lines this is for (US) or a test lab (SI): offered, with a warning. */
    val NAT64_UNSURE = setOf("US", "SI")
    const val DEFAULT_REGION = "DE"

    fun nat64CountryOrAuto(v: String?): String = v?.takeIf { it in NAT64_COUNTRIES } ?: ""

    /**
     * Germany has only two public NAT64s, so with that choice the core is also given Psiphon: when both fail it makes
     * the handshake through Psiphon in Germany instead.
     */
    fun psiphonStandsBy(c: EngineConfig): Boolean =
        c.protocol != Protocol.WIREGUARD && effective(c) == HandshakeVia.NAT64 && nat64CountryOrAuto(c.handshakeNat64) == "DE"

    /** One WARP hop that can move: MASQUE over HTTP/3, Gool whose outer hop is HTTP/3, or WireGuard (UDP, it roams). */
    fun supported(protocol: Protocol, masqueHttp2: Boolean): Boolean =
        protocol == Protocol.MASQUE_H3 || protocol == Protocol.WIREGUARD || (protocol == Protocol.GOOL && !masqueHttp2)

    /** The ways that can carry this protocol's handshake: WireGuard's is UDP, which Psiphon does not carry. */
    fun viaOptions(protocol: Protocol): List<HandshakeVia> =
        if (protocol == Protocol.WIREGUARD) listOf(HandshakeVia.OFF, HandshakeVia.NAT64, HandshakeVia.LINK, HandshakeVia.PROXY)
        else HandshakeVia.entries

    /** What really runs: OFF for the Foxy engine, for every protocol that cannot move a connection, and for a way it cannot use. */
    fun effective(c: EngineConfig): HandshakeVia =
        if (c.engineKind == EngineKind.WARP && supported(c.protocol, c.masqueHttp2) && c.handshakeVia in viaOptions(c.protocol)) c.handshakeVia
        else HandshakeVia.OFF

    /** The written proxy as the core takes it for this protocol: WireGuard needs SOCKS5, an HTTP proxy has no UDP. */
    fun proxyFor(c: EngineConfig, raw: String?): String? =
        normalizeProxy(raw)?.takeIf { c.protocol != Protocol.WIREGUARD || it.startsWith("socks") }

    /** Extra time a first connection needs: the helper has to come up before the handshake can start. */
    fun allowanceMs(c: EngineConfig): Long = when (effective(c)) {
        HandshakeVia.OFF -> 0L
        HandshakeVia.NAT64 -> if (psiphonStandsBy(c)) ConnectPolicy.PSIPHON_ALLOWANCE_MS + 60_000L else 60_000L
        HandshakeVia.LINK, HandshakeVia.PROXY -> 45_000L
        HandshakeVia.PSIPHON -> ConnectPolicy.PSIPHON_ALLOWANCE_MS
    }

    /**
     * The value of AETHER_HANDSHAKE_VIA, or null when it must not be set. [url] is the helper for LINK (the local
     * sing-box) and PROXY (what the user wrote).
     */
    fun envValue(c: EngineConfig, url: String?): String? = when (effective(c)) {
        HandshakeVia.OFF -> null
        HandshakeVia.NAT64 -> nat64CountryOrAuto(c.handshakeNat64).let { if (it.isEmpty()) "nat64" else "nat64:$it" }
        HandshakeVia.PSIPHON -> Chain.normalizeRegion(c.handshakeRegion) ?: DEFAULT_REGION
        HandshakeVia.LINK, HandshakeVia.PROXY -> url
    }

    /**
     * A proxy the core accepts: `[socks5://|http://][user:password@]host:port`, a bare host:port meaning SOCKS5.
     * Returns it trimmed with an explicit scheme, or null. `https://` is refused: the core would speak plain HTTP to it.
     */
    fun normalizeProxy(raw: String?): String? {
        val text = raw?.trim().orEmpty()
        if (text.isEmpty() || text.length > 512 || text.any { it.isWhitespace() || it.isISOControl() }) return null
        val sep = text.indexOf("://")
        val scheme = if (sep < 0) "socks5" else text.substring(0, sep).lowercase()
        if (scheme !in setOf("socks5", "socks5h", "socks", "http")) return null
        val rest = (if (sep < 0) text else text.substring(sep + 3)).trimEnd('/')
        val at = rest.lastIndexOf('@')
        val endpoint = rest.substring(at + 1)
        val colon = endpoint.lastIndexOf(':')
        if (colon <= 0) return null
        val host = endpoint.substring(0, colon)
        val port = endpoint.substring(colon + 1)
        if (port.isEmpty() || port.length > 5 || !port.all { it in '0'..'9' } || port.toInt() !in 1..65535) return null
        val bracketed = host.startsWith("[") && host.endsWith("]") && host.length > 2
        if (!bracketed && (host.contains(':') || host.contains('/') || host.contains('['))) return null
        return "$scheme://$rest"
    }

    /** For logs and reports: the value with any user name and password taken out. */
    fun redact(value: String): String {
        val sep = value.indexOf("://")
        val at = value.lastIndexOf('@')
        return if (sep >= 0 && at > sep) value.substring(0, sep + 3) + "***" + value.substring(at) else value
    }
}

/** The secrets a handshake needs: the saved link (LINK) or the written proxy (PROXY). */
data class HandshakeSecrets(val link: String? = null, val proxy: String? = null) {
    override fun toString(): String = "HandshakeSecrets(link=${link != null}, proxy=${proxy != null})"
}
