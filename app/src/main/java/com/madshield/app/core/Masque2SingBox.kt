package com.madshield.app.core

/**
 * The experimental second way to carry a MASQUE-2 account: sing-box's own MASQUE client instead of this app's engine
 * (native/masque2). Pure Kotlin, covered by tests/pure; the configurations written here are also handed to the real
 * `sing-box check` in CI.
 *
 * It listens on the same loopback port as the engine it replaces, so the routing front, DoH and the custom chain sit in
 * front of it unchanged. It has no address race of its own: one edge address, one transport and one server name per
 * start, and a start that carried nothing moves to the next combination.
 */
object Masque2SingBox {
    /** One thing to try: [h2] = TCP, otherwise HTTP/3 over UDP. */
    data class Target(val h2: Boolean, val endpoint: String, val sni: String) {
        /** The line the engine's own memory of "what worked" is written in, so both cores learn from each other. */
        fun remembered(): String = "${if (h2) "h2" else "h3"} $endpoint $sni"
        fun label(): String = "${if (h2) "HTTP/2" else "HTTP/3"} $endpoint sni=$sni"
    }

    /** What the engine's `--identity` prints. [key] is secret: never logged, never stored. */
    data class Identity(val cert: String, val key: String, val pins: List<String>)

    val SERVER_NAMES = listOf("www.cloudflare.com", "yahoo.com", "consumer-masque.cloudflareclient.com")
    const val AUTHORITY = "cloudflareaccess.com"
    private const val PROTOCOL = "cf-connect-ip"
    private const val TAG = "proxy"
    private const val DNS_TAG = "dns-tunnel"
    private const val DEFAULT_DNS_V4 = "1.1.1.1"
    private const val DEFAULT_DNS_V6 = "2606:4700:4700::1111"

    /** The server at this address answered with a certificate that is not one of the pinned ones: waiting longer cannot help. */
    fun isRejectedEdge(line: String): Boolean = "unrecognized peer certificate" in line

    /**
     * How many combinations were already tried for [key] (the account and its revision), from the line saved by [saveTries].
     * It is kept on disk because a disconnect ends the service: without it every connect would start at the first one.
     */
    fun triesDone(saved: String?, key: String): Int {
        val line = saved?.trim().orEmpty()
        if (line.substringBeforeLast(' ', "") != key) return 0
        return line.substringAfterLast(' ').toIntOrNull()?.coerceAtLeast(0) ?: 0
    }

    fun saveTries(key: String, done: Int): String = "$key $done"

    fun parseIdentity(output: String): Identity? {
        val line = output.trim().lineSequence().lastOrNull { it.isNotBlank() } ?: return null
        val m = MiniJson.parseObject(line) ?: return null
        val cert = m["cert"] as? String ?: return null
        val key = m["key"] as? String ?: return null
        val pins = (m["pins"] as? List<*>).orEmpty().mapNotNull { it as? String }
        if ("BEGIN CERTIFICATE" !in cert || "PRIVATE KEY" !in key || pins.isEmpty()) return null
        return Identity(cert, key, pins)
    }

    /** The remembered "h3 1.2.3.4:443 name" (or a bare address, read as HTTP/3); null when it is neither. */
    fun parseRemembered(text: String?): Target? {
        val p = text?.trim()?.split(Regex("\\s+")).orEmpty()
        val (via, addr, sni) = when (p.size) {
            1 -> Triple("h3", p[0], "")
            3 -> Triple(p[0], p[1], p[2])
            else -> return null
        }
        if (via != "h3" && via != "h2") return null
        val endpoint = Masque2.normalizeEndpoint(addr) ?: return null
        return Target(via == "h2", endpoint, sni)
    }

    /**
     * Every combination to try, best first: what worked last time, then the account's addresses in order, both
     * transports per address (unless the account fixes one), and then the same again under the next server name.
     * With a [handshake] from abroad only HTTP/3 over IPv4 can move to this line; the list is empty when the account
     * allows neither.
     */
    fun targets(a: Masque2Account, remembered: String?, handshake: Boolean = false): List<Target> {
        fun movable(t: Target) = !handshake || (!t.h2 && !Masque2.isIpv6Endpoint(t.endpoint))
        val allowed = Masque2.endpointsFor(a)
        val mode = Masque2.cleanIpMode(a.ipMode)
        val transport = Masque2.cleanTransport(a.transport)
        val last = parseRemembered(remembered)?.takeIf {
            !Masque2.isWireGuardEdge(it.endpoint) &&
                (mode == Masque2.IP_AUTO || Masque2.isIpv6Endpoint(it.endpoint) == (mode == Masque2.IP_V6)) &&
                (Masque2.cleanEndpointMode(a.endpointMode) != Masque2.EP_CUSTOM || it.endpoint in allowed) &&
                (transport == Masque2.TR_AUTO || it.h2 == (transport == Masque2.TR_H2))
        }
        val transports = when (transport) {
            Masque2.TR_H3 -> listOf(false)
            Masque2.TR_H2 -> listOf(true)
            else -> if (last?.h2 == true) listOf(true, false) else listOf(false, true)
        }
        val names = a.sni.trim().takeIf { it.isNotEmpty() }?.let { listOf(it) }
            ?: (listOfNotNull(last?.sni?.takeIf { it.isNotEmpty() }) + SERVER_NAMES).distinct()
        val endpoints = (listOfNotNull(last?.endpoint) + allowed).distinct()
        val all = names.flatMap { sni -> endpoints.flatMap { e -> transports.map { Target(it, e, sni) } } }
        val first = last?.let { Target(it.h2, it.endpoint, names.first()) }
        return (listOfNotNull(first) + all).distinct().filter(::movable)
    }

    private fun hostAndPort(endpoint: String): Pair<String, Int> {
        val colon = endpoint.lastIndexOf(':')
        return endpoint.substring(0, colon).removePrefix("[").removeSuffix("]") to endpoint.substring(colon + 1).toInt()
    }

    /** The tunnel addresses of the account as prefixes; empty when it has none (then it cannot be used here). */
    fun addresses(a: Masque2Account): List<String> = listOfNotNull(
        a.addr4.takeIf { it.isNotEmpty() }?.let { "$it/32" },
        a.addr6.takeIf { it.isNotEmpty() }?.let { "$it/128" }
    )

    /** The whole configuration. It holds the device key: it goes to sing-box on its standard input and nowhere else. */
    fun build(
        a: Masque2Account, target: Target, identity: Identity, listenPort: Int, mtu: Int, keepaliveSecs: Int,
        dns: List<String>, logLevel: String = "warn"
    ): String {
        require(listenPort in 1..65535) { "bad port" }
        val address = addresses(a)
        require(address.isNotEmpty()) { "no tunnel address" }
        val (host, port) = hostAndPort(target.endpoint)
        val v4 = a.addr4.isNotEmpty()
        val server = dns.map { it.trim() }.firstOrNull { if (v4) Masque2.isIpv4(it) else Masque2.isIpv6(it) }
            ?: if (v4) DEFAULT_DNS_V4 else DEFAULT_DNS_V6

        val headers = linkedMapOf<String, Any?>("Host" to AUTHORITY)
        if (target.h2) { // this flavour is a plain CONNECT: the protocol is named in a header
            headers["Cf-Connect-Proto"] = PROTOCOL
            headers["Pq-Enabled"] = "false"
        }
        val tls = linkedMapOf<String, Any?>(
            "enabled" to true, "server_name" to target.sni,
            "certificate_public_key_sha256" to identity.pins,
            "client_certificate" to listOf(identity.cert), "client_key" to listOf(identity.key)
        )
        if (target.h2) tls["alpn"] = listOf("h2")

        val endpoint = linkedMapOf<String, Any?>(
            "type" to "masque-client", "tag" to TAG, "server" to host, "server_port" to port,
            "protocol" to PROTOCOL, "path" to "/", "headers" to headers,
            "version" to if (target.h2) 2 else 3, "disable_version_fallback" to true
        )
        if (target.h2) {
            endpoint["http2_connect_mode"] = "plain"
            endpoint["capsule_include_context_id"] = false
        }
        endpoint["tls"] = tls
        endpoint["address"] = address
        endpoint["mtu"] = mtu.coerceIn(Masque2.MIN_MTU, Masque2.MAX_MTU)
        endpoint["keep_alive_period"] = "${keepaliveSecs.coerceIn(5, 120)}s"

        val root = linkedMapOf<String, Any?>(
            "log" to linkedMapOf("level" to logLevel, "timestamp" to false),
            "dns" to linkedMapOf(
                "servers" to listOf(linkedMapOf<String, Any?>("type" to "udp", "tag" to DNS_TAG, "server" to server, "detour" to TAG)),
                "final" to DNS_TAG,
                "strategy" to when { !v4 -> "ipv6_only"; a.addr6.isEmpty() -> "ipv4_only"; else -> "prefer_ipv4" }
            ),
            "inbounds" to listOf(
                linkedMapOf<String, Any?>(
                    "type" to "socks", "tag" to "in", "listen" to SingBoxConfig.LISTEN_HOST, "listen_port" to listenPort
                )
            ),
            "endpoints" to listOf(endpoint),
            "route" to linkedMapOf("final" to TAG)
        )
        return MiniJson.write(root) + "\n"
    }
}
