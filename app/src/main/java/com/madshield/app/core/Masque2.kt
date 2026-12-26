package com.madshield.app.core

/**
 * update67: the accounts of the second MASQUE engine (native/masque2). Pure Kotlin, so every rule is covered by tests/pure.
 *
 * An account is a device key plus the addresses that go with it, and a list of edge addresses to try. It is secret
 * material (the key): it lives in the Keystore-backed store, the page shows only [Masque2.summary], and nothing here logs
 * the key. The engine gets it as one line on its standard input, never in the command line or the environment.
 */
data class Masque2Account(
    val id: String,
    val name: String,
    /** PEM, or base64 of the key's DER or of its 32 raw bytes: the engine reads all three. Secret. */
    val privateKey: String,
    /** Optional: the edge's public key (PEM or base64) when it is not one of the built-in ones. */
    val peerPublicKey: String = "",
    val addr4: String = "",
    val addr6: String = "",
    /** ip:port candidates, tried in this order; empty = the built-in list ([Masque2.DEFAULT_ENDPOINTS]). */
    val endpoints: List<String> = emptyList(),
    /** Server name in the handshake; "" = the engine's default. */
    val sni: String = "",
    /** Tunnel MTU, 1280..1400; 0 = the engine's default (1280). */
    val mtu: Int = 0,
    /** Which address family the edge is dialled on: [Masque2.IP_AUTO] (both), [Masque2.IP_V4] or [Masque2.IP_V6]. */
    val ipMode: String = Masque2.IP_AUTO,
    /** How the edge is reached: [Masque2.TR_AUTO] (HTTP/3, then HTTP/2 when UDP gets no answer), [Masque2.TR_H3] or [Masque2.TR_H2]. */
    val transport: String = Masque2.TR_AUTO,
    /** HTTP/3 sender: [Masque2.CC_CUBIC] (default), [Masque2.CC_RENO] or [Masque2.CC_BBR]. Ignored over HTTP/2. */
    val congestion: String = Masque2.CC_CUBIC,
    /** [Masque2.EP_AUTO] (the engine also samples the edge's own address ranges) or [Masque2.EP_CUSTOM] (only the list above). */
    val endpointMode: String = Masque2.EP_AUTO,
    /** Which program carries the tunnel: [Masque2.CORE_OWN] (this app's engine, default) or [Masque2.CORE_SINGBOX] (experimental). */
    val core: String = Masque2.CORE_OWN
)

data class Masque2Book(val items: List<Masque2Account> = emptyList(), val activeId: String? = null) {
    val active: Masque2Account? get() = items.firstOrNull { it.id == activeId }
}

sealed interface Masque2Import {
    data class Ok(val account: Masque2Account) : Masque2Import
    data class Err(val reason: String) : Masque2Import
}

sealed interface Masque2Add {
    data class Added(val book: Masque2Book, val account: Masque2Account) : Masque2Add
    data class Duplicate(val existing: Masque2Account) : Masque2Add
    object Full : Masque2Add
    data class Invalid(val reason: String) : Masque2Add
}

object Masque2 {
    const val MAX_ACCOUNTS = 8
    const val MAX_NAME = 32
    /** The engine's commands (one line on its stdin): the phone woke, the network changed. */
    const val WAKE = "wake"
    const val REBIND = "rebind"
    const val MIN_MTU = 1280
    const val MAX_MTU = 1400
    /** The two addresses the edge answers on; used after the account's own list, so a stale one never leaves nothing to try. */
    val DEFAULT_ENDPOINTS = listOf("162.159.198.1:443", "162.159.198.2:443")
    /** Used only when an account is set to IPv6 only. Not checked from a network that has IPv6, so the list may need a correction. */
    val DEFAULT_ENDPOINTS_V6 = listOf("[2606:4700:103::2]:443")

    const val EP_AUTO = "auto"
    const val EP_CUSTOM = "custom"
    val EP_MODES = listOf(EP_AUTO, EP_CUSTOM)
    fun cleanEndpointMode(s: String?): String = s?.trim()?.lowercase()?.takeIf { it in EP_MODES } ?: EP_AUTO

    const val CORE_OWN = "own"
    const val CORE_SINGBOX = "singbox"
    val CORES = listOf(CORE_OWN, CORE_SINGBOX)
    fun cleanCore(s: String?): String = s?.trim()?.lowercase()?.takeIf { it in CORES } ?: CORE_OWN

    const val IP_AUTO = "auto"
    const val IP_V4 = "v4"
    const val IP_V6 = "v6"
    val IP_MODES = listOf(IP_AUTO, IP_V4, IP_V6)
    fun cleanIpMode(s: String?): String = s?.trim()?.lowercase()?.takeIf { it in IP_MODES } ?: IP_AUTO

    const val TR_AUTO = "auto"
    const val TR_H3 = "h3"
    const val TR_H2 = "h2"
    val TRANSPORTS = listOf(TR_AUTO, TR_H3, TR_H2)
    fun cleanTransport(s: String?): String = s?.trim()?.lowercase()?.takeIf { it in TRANSPORTS } ?: TR_AUTO

    const val CC_CUBIC = "cubic"
    const val CC_RENO = "reno"
    const val CC_BBR = "bbr"
    val CONGESTION = listOf(CC_CUBIC, CC_RENO, CC_BBR)
    fun cleanCongestion(s: String?): String = s?.trim()?.lowercase()?.takeIf { it in CONGESTION } ?: CC_CUBIC

    /** Names the engine can present in the handshake besides its built-in rotation (shown as one-tap choices). */
    val SNI_PRESETS = listOf("yahoo.com", "www.cloudflare.com")

    // The address blocks of Cloudflare's WireGuard gateways. They answer on UDP 443 too, but they are not MASQUE gateways: an
    // account's "assigned endpoint" often points there, and trying it first costs a failed handshake on every connect.
    private val WG_V4 = listOf("162.159.192.", "162.159.193.", "162.159.195.", "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.")
    private val WG_V6 = listOf("2606:4700:d0:", "2606:4700:d1:", "2606:4700:100:")

    /** True when [endpoint] ("ip:port", as [normalizeEndpoint] writes it) lies in a WireGuard gateway block. */
    fun isWireGuardEdge(endpoint: String): Boolean {
        val e = endpoint.trim().lowercase()
        return if (e.startsWith("[")) WG_V6.any { e.startsWith("[$it") } else WG_V4.any { e.startsWith(it) }
    }

    /** "[..]:port" is IPv6, anything else is IPv4. */
    fun isIpv6Endpoint(endpoint: String) = endpoint.trim().startsWith("[")

    private val ID_OK = Regex("^[a-z0-9]{4,16}$")

    fun cleanName(raw: String): String = raw.replace(Regex("\\s+"), " ").trim().filter { !it.isISOControl() }.take(MAX_NAME).trim()

    // ------------------------------------------------------------------------------------------------ addresses

    private val V4 = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")

    fun isIpv4(s: String) = V4.matches(s)
    fun isIpv6(s: String): Boolean =
        s.contains(':') && s.length <= 45 && s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' } &&
            s.count { it == ':' } in 2..7 && s.split("::").size <= 2
    fun isIp(s: String) = isIpv4(s) || isIpv6(s)

    /** "1.2.3.4", "1.2.3.4:443", "[::1]:443" or a bare IPv6 address -> "ip:port" (443 when no port). Names are refused: the engine dials addresses only. */
    fun normalizeEndpoint(raw: String): String? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        fun port(p: String): Int? = p.toIntOrNull()?.takeIf { it in 1..65535 }
        if (s.startsWith("[")) {
            val close = s.indexOf(']')
            if (close < 0) return null
            val host = s.substring(1, close)
            if (!isIpv6(host)) return null
            val rest = s.substring(close + 1)
            val p = if (rest.isEmpty()) 443 else if (rest.startsWith(":")) port(rest.drop(1)) ?: return null else return null
            return "[$host]:$p"
        }
        if (isIpv6(s)) return "[$s]:443"
        val colon = s.lastIndexOf(':')
        val (host, p) = if (colon < 0) s to 443 else s.substring(0, colon) to (port(s.substring(colon + 1)) ?: return null)
        return if (isIpv4(host)) "$host:$p" else null
    }

    /** Endpoints written one per line (or separated by commas or spaces). [invalid] are the pieces that were not addresses. */
    fun parseEndpoints(text: String): Pair<List<String>, List<String>> {
        val ok = linkedSetOf<String>()
        val bad = mutableListOf<String>()
        for (piece in text.split(Regex("[\\s,;]+")).filter { it.isNotBlank() }) {
            val n = normalizeEndpoint(piece)
            if (n == null) bad += piece else ok += n
        }
        return ok.toList().take(16) to bad
    }

    /**
     * What the engine tries, in order: the account's own list, then the built-in ones (without repeats), without the
     * WireGuard gateway blocks, and only the family the account is set to. Never empty in practice: each family has a built-in address.
     */
    fun endpointsFor(a: Masque2Account): List<String> {
        val mode = cleanIpMode(a.ipMode)
        val defaults = if (mode == IP_V6) DEFAULT_ENDPOINTS_V6 else DEFAULT_ENDPOINTS
        val all = (a.endpoints + defaults).distinct().filterNot(::isWireGuardEdge)
        return when (mode) {
            IP_V4 -> all.filterNot(::isIpv6Endpoint)
            IP_V6 -> all.filter(::isIpv6Endpoint)
            else -> all
        }
    }

    /**
     * The account's own addresses for the automatic mode: its list without the WireGuard gateway blocks and only of the
     * family it is set to. No built-in addresses are added: the engine brings its own ranges.
     */
    fun listedFor(a: Masque2Account): List<String> {
        val own = a.endpoints.distinct().filterNot(::isWireGuardEdge)
        return when (cleanIpMode(a.ipMode)) {
            IP_V4 -> own.filterNot(::isIpv6Endpoint)
            IP_V6 -> own.filter(::isIpv6Endpoint)
            else -> own
        }
    }

    // ------------------------------------------------------------------------------------------------ key check

    /** Cheap sanity check only; the engine reads the key for real and says why when it cannot. */
    fun looksLikeKey(raw: String): Boolean {
        val s = raw.trim()
        if (s.startsWith("-----BEGIN") && s.contains("PRIVATE KEY-----") && s.contains("-----END")) return true
        val body = s.replace(Regex("\\s+"), "")
        return body.length >= 43 && body.all { it.isLetterOrDigit() || it in "+/=_-" }
    }

    // ------------------------------------------------------------------------------------------------ import

    /**
     * Reads an account from text: a JSON file (the common `private_key` / `endpoint_v4` / `endpoint_v6` / `ipv4` / `ipv6` /
     * `endpoint_pub_key` layout) or a `masque://` link (`?privatekey=` `publickey=` `address=` `sni=`, `#name`).
     */
    fun parseImport(text: String, fallbackName: String = "WARP", makeId: () -> String): Masque2Import {
        val t = text.trim()
        if (t.isEmpty()) return Masque2Import.Err("nothing to import")
        val account = when {
            t.startsWith("{") -> fromJson(t, fallbackName, makeId)
            t.startsWith("masque://", ignoreCase = true) -> fromLink(t, fallbackName, makeId)
            else -> return Masque2Import.Err("not a MASQUE account (expected a JSON file or a masque:// link)")
        } ?: return Masque2Import.Err("no usable key in it")
        return if (looksLikeKey(account.privateKey)) Masque2Import.Ok(account) else Masque2Import.Err("the key is not in a form the engine can read")
    }

    private fun addrOf(s: String): String = s.trim().substringBefore('/')

    private fun fromJson(t: String, name: String, makeId: () -> String): Masque2Account? {
        val m = MiniJson.parseObject(t) ?: return null
        fun str(k: String) = (m[k] as? String)?.trim().orEmpty()
        val key = str("private_key").ifEmpty { str("key_pem") }
        if (key.isEmpty()) return null
        val eps = listOf(str("endpoint_v4"), str("endpoint_v6"), str("endpoint")).mapNotNull { normalizeEndpoint(it) }
        val a4 = addrOf(str("ipv4").ifEmpty { str("addr4") }).takeIf { isIpv4(it) }.orEmpty()
        val a6 = addrOf(str("ipv6").ifEmpty { str("addr6") }).takeIf { isIpv6(it) }.orEmpty()
        return Masque2Account(makeId(), cleanName(name).ifEmpty { "WARP" }, key, str("endpoint_pub_key"), a4, a6, eps.distinct())
    }

    private fun urlDecode(s: String): String = runCatching { java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrDefault(s)

    private fun fromLink(link: String, name: String, makeId: () -> String): Masque2Account? {
        var rest = link.substring("masque://".length)
        val frag = rest.substringAfter('#', "").let { urlDecode(it) }
        rest = rest.substringBefore('#')
        val query = rest.substringAfter('?', "")
        val authority = rest.substringBefore('?').substringAfterLast('@')
        val params = query.split('&').filter { it.contains('=') }.associate { it.substringBefore('=') to urlDecode(it.substringAfter('=')) }
        val key = params["privatekey"].orEmpty().trim()
        if (key.isEmpty()) return null
        val endpoint = normalizeEndpoint(authority)
        val addrs = params["address"].orEmpty().split(',').map { addrOf(it) }
        return Masque2Account(
            makeId(), cleanName(frag).ifEmpty { cleanName(name).ifEmpty { "WARP" } }, key, params["publickey"].orEmpty().trim(),
            addrs.firstOrNull { isIpv4(it) }.orEmpty(), addrs.firstOrNull { isIpv6(it) }.orEmpty(),
            listOfNotNull(endpoint), params["sni"].orEmpty().trim()
        )
    }

    /** What the engine's `--import-aether` printed (one JSON line, or `error=...`) -> a draft account (id still empty). */
    fun fromImportOutput(out: String, name: String): Masque2Import {
        val line = out.trim().lineSequence().lastOrNull { it.isNotBlank() } ?: return Masque2Import.Err("the engine printed nothing")
        if (line.startsWith("error=")) return Masque2Import.Err(line.removePrefix("error=").trim().take(200))
        val m = MiniJson.parseObject(line) ?: return Masque2Import.Err("the engine's answer was not readable")
        fun s(k: String) = (m[k] as? String)?.trim().orEmpty()
        val key = s("private_key")
        if (!looksLikeKey(key)) return Masque2Import.Err("the account has no usable key")
        return Masque2Import.Ok(
            Masque2Account(
                id = "", name = cleanName(name).ifEmpty { "WARP" }, privateKey = key,
                addr4 = addrOf(s("addr4")).takeIf { isIpv4(it) }.orEmpty(),
                addr6 = addrOf(s("addr6")).takeIf { isIpv6(it) }.orEmpty(),
                endpoints = listOfNotNull(normalizeEndpoint(s("endpoint"))).filterNot(::isWireGuardEdge)
            )
        )
    }

    // ------------------------------------------------------------------------------------------------ what the engine reads

    /** The one settings line for the engine's standard input. Holds the key: never log it. */
    fun settingsJson(
        a: Masque2Account, socks: String, keepaliveSecs: Int, mtu: Int, udp: Boolean, dns: List<String>, cacheFile: String? = null,
        handshakeVia: String? = null, relayTo: String? = null
    ): String {
        val m = linkedMapOf<String, Any?>(
            "socks" to socks,
            "private_key" to a.privateKey.trim(),
            "endpoint_mode" to cleanEndpointMode(a.endpointMode),
            "family" to cleanIpMode(a.ipMode),
            "endpoints" to if (cleanEndpointMode(a.endpointMode) == EP_CUSTOM) endpointsFor(a) else listedFor(a),
            "addr4" to a.addr4,
            "addr6" to a.addr6,
            "mtu" to mtu.coerceIn(MIN_MTU, MAX_MTU),
            "keepalive_secs" to keepaliveSecs.coerceIn(5, 120),
            "udp" to udp,
            "transport" to cleanTransport(a.transport),
            "congestion" to cleanCongestion(a.congestion)
        )
        if (a.peerPublicKey.isNotBlank()) m["peer_public_key"] = a.peerPublicKey.trim()
        if (a.sni.isNotBlank()) m["sni"] = a.sni.trim()
        if (!cacheFile.isNullOrBlank()) m["cache_file"] = cacheFile
        // handshake from abroad (it may hold a proxy's password: like the key, it only goes in on stdin)
        if (!handshakeVia.isNullOrBlank()) m["handshake_via"] = handshakeVia
        if (!relayTo.isNullOrBlank()) m["relay_to"] = relayTo
        val resolvers = dns.map { it.trim() }.filter { isIp(it) }
        if (resolvers.isNotEmpty()) m["dns"] = resolvers
        return MiniJson.write(m, indent = 0).replace(Regex("\\s*\\n\\s*"), "")
    }

    /** What the page may show: no key, no full addresses of the account. */
    fun summary(a: Masque2Account): String {
        val fam = listOfNotNull("IPv4".takeIf { a.addr4.isNotEmpty() }, "IPv6".takeIf { a.addr6.isNotEmpty() }).joinToString(" + ")
        val custom = cleanEndpointMode(a.endpointMode) == EP_CUSTOM
        val n = endpointsFor(a).size
        val only = when (cleanIpMode(a.ipMode)) { IP_V4 -> "IPv4 edge"; IP_V6 -> "IPv6 edge"; else -> null }
        val via = when (cleanTransport(a.transport)) { TR_H3 -> "HTTP/3"; TR_H2 -> "HTTP/2"; else -> null }
        val core = "sing-box".takeIf { cleanCore(a.core) == CORE_SINGBOX }
        return listOfNotNull(fam.ifEmpty { null }, if (custom) "$n endpoints" else "auto endpoints", only, via, core).joinToString(" · ")
    }

    // ------------------------------------------------------------------------------------------------ list

    fun add(book: Masque2Book, draft: Masque2Account): Masque2Add {
        if (!looksLikeKey(draft.privateKey)) return Masque2Add.Invalid("key")
        book.items.firstOrNull { it.privateKey.trim() == draft.privateKey.trim() }?.let { return Masque2Add.Duplicate(it) }
        if (book.items.size >= MAX_ACCOUNTS) return Masque2Add.Full
        val taken = book.items.map { it.id }.toSet()
        var id = draft.id
        if (!ID_OK.matches(id) || id in taken) id = Setups.newId(taken) { System.nanoTime() xor java.util.Random().nextLong() }
        val acc = draft.copy(id = id, name = uniqueName(book, cleanName(draft.name).ifEmpty { "WARP" }))
        val next = book.items + acc
        return Masque2Add.Added(Masque2Book(next, book.activeId?.takeIf { a -> next.any { it.id == a } } ?: acc.id), acc)
    }

    /** Replaces the account with the same id (an edit). Keeps names unique. */
    fun replace(book: Masque2Book, edited: Masque2Account): Masque2Book {
        if (book.items.none { it.id == edited.id } || !looksLikeKey(edited.privateKey)) return book
        val others = book.copy(items = book.items.filter { it.id != edited.id })
        val clean = edited.copy(
            name = uniqueName(others, cleanName(edited.name).ifEmpty { "WARP" }),
            mtu = if (edited.mtu == 0) 0 else edited.mtu.coerceIn(MIN_MTU, MAX_MTU)
        )
        return book.copy(items = book.items.map { if (it.id == edited.id) clean else it })
    }

    fun delete(book: Masque2Book, id: String): Masque2Book {
        val rest = book.items.filter { it.id != id }
        return Masque2Book(rest, book.activeId?.takeIf { a -> rest.any { it.id == a } } ?: rest.firstOrNull()?.id)
    }

    fun activate(book: Masque2Book, id: String): Masque2Book = if (book.items.any { it.id == id }) book.copy(activeId = id) else book

    private fun uniqueName(book: Masque2Book, name: String): String {
        val taken = book.items.map { it.name.lowercase() }.toSet()
        if (name.lowercase() !in taken) return name
        var n = 2
        while (true) {
            val suffix = " $n"
            val c = name.take(MAX_NAME - suffix.length).trimEnd() + suffix
            if (c.lowercase() !in taken) return c
            n++
        }
    }

    // ------------------------------------------------------------------------------------------------ storage text (Keystore store)

    fun encode(book: Masque2Book): String = MiniJson.write(
        linkedMapOf<String, Any?>(
            "v" to 1, "active" to book.activeId,
            "items" to book.items.map {
                linkedMapOf<String, Any?>(
                    "id" to it.id, "name" to it.name, "key" to it.privateKey, "peer" to it.peerPublicKey, "a4" to it.addr4, "a6" to it.addr6,
                    "eps" to it.endpoints, "sni" to it.sni, "mtu" to it.mtu, "ip" to cleanIpMode(it.ipMode),
                    "tr" to cleanTransport(it.transport), "cc" to cleanCongestion(it.congestion), "em" to cleanEndpointMode(it.endpointMode),
                    "core" to cleanCore(it.core)
                )
            }
        )
    )

    /** Never throws: damaged or missing text gives an empty book. */
    fun decode(text: String?): Masque2Book {
        if (text.isNullOrBlank()) return Masque2Book()
        val root = MiniJson.parseObject(text) ?: return Masque2Book()
        val items = (root["items"] as? List<*>).orEmpty().mapNotNull { raw ->
            val m = raw as? Map<*, *> ?: return@mapNotNull null
            fun s(k: String) = (m[k] as? String)?.trim().orEmpty()
            val id = s("id")
            val key = s("key")
            if (!ID_OK.matches(id) || !looksLikeKey(key)) return@mapNotNull null
            Masque2Account(
                id, cleanName(s("name")).ifEmpty { "WARP" }, key, s("peer"),
                s("a4").takeIf { isIpv4(it) }.orEmpty(), s("a6").takeIf { isIpv6(it) }.orEmpty(),
                (m["eps"] as? List<*>).orEmpty().mapNotNull { (it as? String)?.let(::normalizeEndpoint) }.filterNot(::isWireGuardEdge).distinct().take(16),
                s("sni"), ((m["mtu"] as? Number)?.toInt() ?: 0).let { if (it == 0) 0 else it.coerceIn(MIN_MTU, MAX_MTU) },
                cleanIpMode(s("ip")), cleanTransport(s("tr")), cleanCongestion(s("cc")), cleanEndpointMode(s("em")), cleanCore(s("core"))
            )
        }.distinctBy { it.id }.take(MAX_ACCOUNTS)
        return Masque2Book(items, (root["active"] as? String)?.takeIf { a -> items.any { it.id == a } } ?: items.firstOrNull()?.id)
    }
}
