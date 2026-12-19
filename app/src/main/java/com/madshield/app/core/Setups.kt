package com.madshield.app.core

/**
 * Setups (update67): a named snapshot of the tunnel settings that can be put back with one tap or from a tile.
 *
 * A setup holds the choices that decide HOW the tunnel is built: protocol, engine, chain (and WHICH saved link it
 * uses, by id), DNS and DoH, direct/block rules, MTU, anti-DPI and handshake options, battery saver. It never holds:
 * - the Kill Switch (a safety setting, global: no setup can weaken it),
 * - any secret (the link, the helper proxy, the Zero Trust secret): a setup only points at a saved link by its id,
 * - appearance, notification and storage options, per-app split lists, the local SOCKS port, the debug log.
 *
 * Applying a setup goes through the same [EngineConfig] and the same single store transaction as any manual change,
 * so the existing "Reconnect now / Later" logic ([RestartKey]) decides whether a running tunnel must restart.
 *
 * Pure Kotlin (no Android types): every rule here is covered by tests/pure.
 */
data class Setup(
    val id: String,
    val name: String,
    /** Flat text values by field name. Missing or unreadable fields keep the current setting when applied. */
    val values: Map<String, String>,
    /** The saved link this setup uses (a [LinkProfile.id]); null when it does not use the custom chain. */
    val linkId: String? = null
)

data class SetupBook(val items: List<Setup> = emptyList(), val activeId: String? = null) {
    val active: Setup? get() = items.firstOrNull { it.id == activeId }
}

sealed interface SetupApply {
    /** [config] is the settings to store; [linkId] is the saved link to make active (null = leave the links alone). */
    data class Ready(val config: EngineConfig, val linkId: String?) : SetupApply
    /** The setup uses a saved link that no longer exists. Nothing is changed and nothing connects. */
    data object LinkMissing : SetupApply
    data object NotFound : SetupApply
    /** The saved link could not be made active (Keystore failure). Nothing is changed. */
    data object StoreFailed : SetupApply
}

sealed interface SetupAdd {
    data class Added(val book: SetupBook, val setup: Setup) : SetupAdd
    data object Full : SetupAdd
    data object EmptyName : SetupAdd
}

object Setups {
    const val MAX_SETUPS = 12
    const val MAX_NAME = 24

    private const val LIST_SEP = "\n"

    /** The id of a setup that Android shortcuts and the second tile refer to must stay valid text. */
    private val ID_OK = Regex("^[a-z0-9]{4,16}$")

    fun cleanName(raw: String): String =
        raw.replace(Regex("\\s+"), " ").trim().filter { !it.isISOControl() }.take(MAX_NAME).trim()

    /** A short random id that is not in [taken]. [random] is injected so tests are deterministic. */
    fun newId(taken: Set<String>, random: () -> Long): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        repeat(32) {
            var n = random() and Long.MAX_VALUE
            val sb = StringBuilder()
            repeat(8) { sb.append(alphabet[(n % alphabet.length).toInt()]); n /= alphabet.length }
            val id = sb.toString()
            if (id !in taken) return id
        }
        // 32 collisions in a row on a 36^8 space cannot happen; this keeps the function total anyway.
        return "s" + (taken.size + 1).toString(36).padStart(7, '0')
    }

    // --------------------------------------------------------------------------------------------- capture / apply

    /** The settings that make up a setup, from [cfg]. */
    fun capture(cfg: EngineConfig): Map<String, String> = linkedMapOf(
        "mode" to cfg.mode.name,
        "engine" to cfg.engineKind.stored,
        // which MASQUE-2 account (its id only, never the key); applying it switches the active account in the Keystore store
        "m2" to cfg.masque2Rev.substringBefore(':'),
        "protocol" to cfg.protocol.name,
        "chain" to cfg.privacyChain.name,
        "psiphonRegion" to (cfg.psiphonRegion ?: ""),
        "dns" to cfg.dnsResolvers.joinToString(LIST_SEP),
        "direct" to cfg.directRules.joinToString(LIST_SEP),
        "block" to cfg.blockRules.joinToString(LIST_SEP),
        "mtu" to cfg.mtu.toString(),
        "mtuAuto" to bit(cfg.mtuAuto),
        "foxyMtu" to cfg.foxyMtu.toString(),
        "wgMtu" to cfg.wgMtu.toString(),
        "http2" to bit(cfg.masqueHttp2),
        "udp" to bit(cfg.udpEnabled),
        "perf" to cfg.perfProfile,
        "powerSaver" to bit(cfg.powerSaver),
        "scan" to cfg.scanMode,
        "ip" to cfg.ipMode,
        "noize" to cfg.noizeProfile,
        "fragment" to bit(cfg.fragment),
        "ech" to bit(cfg.ech),
        "echDns" to (cfg.echDns ?: ""),
        "exitLoc" to (cfg.exitLoc ?: ""),
        "sni" to cfg.masqueSni,
        "tls" to cfg.tlsPreset.name,
        "hsVia" to cfg.handshakeVia.name,
        "hsNat64" to cfg.handshakeNat64,
        "hsRegion" to cfg.handshakeRegion,
        "goolNat64" to cfg.goolNat64,
        "opener" to cfg.opener,
        "certCheck" to cfg.certCheck.name,
        "quickReconnect" to bit(cfg.quickReconnect),
        "dohOn" to bit(cfg.dohOn),
        "doh" to cfg.dohResolvers.joinToString(LIST_SEP),
        "dohViaTor" to bit(cfg.dohViaTor),
        "dohStale" to bit(cfg.dohServeStale),
        "dohDirect" to bit(cfg.dohForDirect)
    )

    /**
     * [cfg] with the setup's values written over it. Anything unreadable keeps [cfg]'s value. The Kill Switch and
     * every other field outside [capture] are never touched. The store validates and clamps again on write.
     */
    fun applyTo(cfg: EngineConfig, setup: Setup): EngineConfig {
        val v = setup.values
        fun s(k: String, cur: String) = v[k] ?: cur
        fun b(k: String, cur: Boolean) = when (v[k]) { "1" -> true; "0" -> false; else -> cur }
        fun i(k: String, cur: Int) = v[k]?.toIntOrNull() ?: cur
        fun list(k: String, cur: List<String>) = v[k]?.let { t -> t.split(LIST_SEP).map { it.trim() }.filter { it.isNotEmpty() } } ?: cur
        return cfg.copy(
            mode = v["mode"]?.let { n -> ConnectionMode.entries.firstOrNull { it.name == n } } ?: cfg.mode,
            engineKind = v["engine"]?.let { n -> EngineKind.entries.firstOrNull { it.stored == n } } ?: cfg.engineKind,
            protocol = v["protocol"]?.let { n -> Protocol.entries.firstOrNull { it.name == n } } ?: cfg.protocol,
            privacyChain = v["chain"]?.let { n -> PrivacyChain.entries.firstOrNull { it.name == n } } ?: cfg.privacyChain,
            psiphonRegion = v["psiphonRegion"]?.takeIf { it.isNotBlank() } ?: if ("psiphonRegion" in v) null else cfg.psiphonRegion,
            dnsResolvers = list("dns", cfg.dnsResolvers),
            directRules = list("direct", cfg.directRules),
            blockRules = list("block", cfg.blockRules),
            mtu = i("mtu", cfg.mtu),
            mtuAuto = b("mtuAuto", cfg.mtuAuto),
            foxyMtu = i("foxyMtu", cfg.foxyMtu),
            wgMtu = i("wgMtu", cfg.wgMtu),
            masqueHttp2 = b("http2", cfg.masqueHttp2),
            udpEnabled = b("udp", cfg.udpEnabled),
            perfProfile = s("perf", cfg.perfProfile),
            powerSaver = b("powerSaver", cfg.powerSaver),
            scanMode = s("scan", cfg.scanMode),
            ipMode = s("ip", cfg.ipMode),
            noizeProfile = s("noize", cfg.noizeProfile),
            fragment = b("fragment", cfg.fragment),
            ech = b("ech", cfg.ech),
            echDns = v["echDns"]?.takeIf { it.isNotBlank() } ?: if ("echDns" in v) null else cfg.echDns,
            exitLoc = v["exitLoc"]?.takeIf { it.isNotBlank() } ?: if ("exitLoc" in v) null else cfg.exitLoc,
            masqueSni = s("sni", cfg.masqueSni),
            tlsPreset = v["tls"]?.let { n -> TlsPreset.entries.firstOrNull { it.name == n } } ?: cfg.tlsPreset,
            handshakeVia = v["hsVia"]?.let { n -> HandshakeVia.entries.firstOrNull { it.name == n } } ?: cfg.handshakeVia,
            handshakeNat64 = s("hsNat64", cfg.handshakeNat64),
            handshakeRegion = s("hsRegion", cfg.handshakeRegion),
            goolNat64 = s("goolNat64", cfg.goolNat64),
            opener = s("opener", cfg.opener),
            certCheck = v["certCheck"]?.let { n -> CertCheck.entries.firstOrNull { it.name == n } } ?: cfg.certCheck,
            quickReconnect = b("quickReconnect", cfg.quickReconnect),
            dohOn = b("dohOn", cfg.dohOn),
            dohResolvers = list("doh", cfg.dohResolvers),
            dohViaTor = b("dohViaTor", cfg.dohViaTor),
            dohServeStale = b("dohStale", cfg.dohServeStale),
            dohForDirect = b("dohDirect", cfg.dohForDirect)
        )
    }

    /**
     * What to do to switch to [id]. A setup that uses the custom chain but whose saved link was deleted is refused
     * (fail closed): nothing changes, so the running tunnel and the Kill Switch are exactly as they were.
     */
    fun resolve(book: SetupBook, id: String, current: EngineConfig, links: LinkProfileBook): SetupApply {
        val setup = book.items.firstOrNull { it.id == id } ?: return SetupApply.NotFound
        val next = applyTo(current, setup)
        if (next.effectiveChain == PrivacyChain.SINGBOX) {
            val linkId = setup.linkId
            if (linkId != null && links.profiles.none { it.id == linkId }) return SetupApply.LinkMissing
            if (linkId == null && links.active == null) return SetupApply.LinkMissing
        }
        return SetupApply.Ready(next, setup.linkId?.takeIf { next.effectiveChain == PrivacyChain.SINGBOX })
    }

    /**
     * True when the live settings (or the active link) differ from what the active setup holds: the pill then shows
     * "modified" and offers to save the change into the setup. Compared through [capture] so that a value the store
     * normalises (a clamped MTU, say) does not look like a change.
     */
    fun isModified(book: SetupBook, current: EngineConfig, activeLinkId: String?): Boolean {
        val setup = book.active ?: return false
        if (capture(current) != capture(applyTo(current, setup))) return true
        val usesLink = current.effectiveChain == PrivacyChain.SINGBOX
        return usesLink && setup.linkId != null && setup.linkId != activeLinkId
    }

    // -------------------------------------------------------------------------------------------- list operations

    fun add(book: SetupBook, rawName: String, current: EngineConfig, linkId: String?, random: () -> Long): SetupAdd {
        val name = cleanName(rawName)
        if (name.isEmpty()) return SetupAdd.EmptyName
        if (book.items.size >= MAX_SETUPS) return SetupAdd.Full
        val setup = Setup(
            id = newId(book.items.map { it.id }.toSet(), random),
            name = uniqueName(book, name),
            values = capture(current),
            linkId = linkId?.takeIf { current.effectiveChain == PrivacyChain.SINGBOX }
        )
        return SetupAdd.Added(SetupBook(book.items + setup, setup.id), setup)
    }

    /** Overwrites a setup with the current settings (the "Save changes" action). */
    fun overwrite(book: SetupBook, id: String, current: EngineConfig, linkId: String?): SetupBook =
        book.copy(items = book.items.map {
            if (it.id == id) it.copy(values = capture(current), linkId = linkId?.takeIf { current.effectiveChain == PrivacyChain.SINGBOX }) else it
        })

    fun rename(book: SetupBook, id: String, rawName: String): SetupBook {
        val name = cleanName(rawName)
        if (name.isEmpty()) return book
        val others = book.copy(items = book.items.filter { it.id != id })
        return book.copy(items = book.items.map { if (it.id == id) it.copy(name = uniqueName(others, name)) else it })
    }

    fun duplicate(book: SetupBook, id: String, random: () -> Long): SetupBook {
        val src = book.items.firstOrNull { it.id == id } ?: return book
        if (book.items.size >= MAX_SETUPS) return book
        val copy = src.copy(id = newId(book.items.map { it.id }.toSet(), random), name = copyName(book, src.name))
        return book.copy(items = book.items + copy)
    }

    fun delete(book: SetupBook, id: String): SetupBook =
        SetupBook(book.items.filter { it.id != id }, book.activeId?.takeIf { it != id })

    fun activate(book: SetupBook, id: String): SetupBook =
        if (book.items.any { it.id == id }) book.copy(activeId = id) else book

    /** Moves a setup one place up (-1) or down (+1) in the list. */
    fun move(book: SetupBook, id: String, delta: Int): SetupBook {
        val from = book.items.indexOfFirst { it.id == id }
        val to = from + delta
        if (from < 0 || to !in book.items.indices) return book
        val list = book.items.toMutableList()
        list.add(to, list.removeAt(from))
        return book.copy(items = list)
    }

    /** Names are unique (case-insensitive) inside the book so the picker and the shortcuts never show two alike. */
    /** "Home" -> "Home 2", and "Home 2" -> "Home 3" when "Home 2" exists: the number is counted up, not stacked. */
    private fun copyName(book: SetupBook, name: String): String =
        uniqueName(book, cleanName(name.replace(Regex(" \\d+$"), "")))

    private fun uniqueName(book: SetupBook, name: String): String {
        val taken = book.items.map { it.name.lowercase() }.toSet()
        if (name.lowercase() !in taken) return name
        var n = 2
        while (true) {
            val suffix = " $n"
            val candidate = name.take(MAX_NAME - suffix.length).trimEnd() + suffix
            if (candidate.lowercase() !in taken) return candidate
            n++
        }
    }

    // ------------------------------------------------------------------------------------------------ storage text

    fun encode(book: SetupBook): String = MiniJson.write(
        linkedMapOf<String, Any?>(
            "v" to 1,
            "active" to book.activeId,
            "items" to book.items.map {
                linkedMapOf<String, Any?>("id" to it.id, "name" to it.name, "link" to it.linkId, "values" to it.values)
            }
        )
    )

    /** Never throws: damaged or missing text gives an empty book. Unknown fields are dropped, bad entries skipped. */
    fun decode(text: String?): SetupBook {
        if (text.isNullOrBlank()) return SetupBook()
        val root = MiniJson.parseObject(text) ?: return SetupBook()
        val items = (root["items"] as? List<*>).orEmpty().mapNotNull { raw ->
            val m = raw as? Map<*, *> ?: return@mapNotNull null
            val id = (m["id"] as? String)?.trim().orEmpty()
            if (!ID_OK.matches(id)) return@mapNotNull null
            val name = cleanName((m["name"] as? String).orEmpty())
            if (name.isEmpty()) return@mapNotNull null
            val values = (m["values"] as? Map<*, *>).orEmpty().entries
                .mapNotNull { (k, value) -> (k as? String)?.let { key -> (value as? String)?.let { key to it } } }
                .filter { (k, _) -> k in KNOWN }
                .toMap()
            Setup(id, name, values, (m["link"] as? String)?.trim()?.takeIf { it.isNotEmpty() })
        }.distinctBy { it.id }.take(MAX_SETUPS)
        val active = (root["active"] as? String)?.takeIf { a -> items.any { it.id == a } }
        return SetupBook(items, active)
    }

    private val KNOWN: Set<String> = capture(EngineConfig()).keys

    private fun bit(b: Boolean) = if (b) "1" else "0"
}
