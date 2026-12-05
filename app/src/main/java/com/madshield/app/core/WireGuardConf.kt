package com.madshield.app.core

/**
 * update55: a WireGuard `.conf` file (the text the official apps import, e.g. what Proton VPN gives you) turned
 * into ONE `wireguard://` link, so it is stored, backed up, de-duplicated and switched exactly like every other link
 * of the chain ([LinkProfiles] keeps a single string per profile). [ProxyLink] then checks that link like any other.
 *
 * Read the way wg-quick reads it: `#` starts a comment anywhere on a line (so a commented-out alternative
 * `# Endpoint = ...` is ignored), keys are case-insensitive, `Address` may be given more than once or as a
 * comma-separated list. Only the first `[Peer]` is used: the chain sends everything to one server.
 * The `DNS` line is kept: sing-box resolves names inside the tunnel with it (see [SingBoxConfig]).
 * `AllowedIPs` is not: the chain always sends everything through the tunnel.
 *
 * Pure Kotlin, never logs anything: the text holds the private key.
 */
object WireGuardConf {

    /** True when [text] looks like a `.conf` file (it has an `[Interface]` section). */
    fun looksLike(text: String): Boolean =
        text.lineSequence().any { it.substringBefore('#').trim().equals("[Interface]", ignoreCase = true) }

    /**
     * The `wireguard://` link for [text], or null when [text] is not a `.conf` file. A file with a missing key or
     * endpoint still gives a link: [ProxyLink.parse] then says what is missing. [name] blank = the first comment
     * line of the `[Peer]` section that is not a setting (Proton writes the server's name there, "# CH-FREE#10").
     */
    fun toUri(text: String, name: String = ""): String? {
        if (!looksLike(text)) return null
        val iface = linkedMapOf<String, MutableList<String>>()
        val peer = linkedMapOf<String, MutableList<String>>()
        var section: MutableMap<String, MutableList<String>>? = null
        var peers = 0
        var peerComment = ""
        for (rawLine in text.lineSequence()) {
            val comment = rawLine.substringAfter('#', "").trim()
            val line = rawLine.substringBefore('#').trim()
            if (line.startsWith("[") && line.endsWith("]")) {
                section = when (line.drop(1).dropLast(1).trim().lowercase()) {
                    "interface" -> iface
                    "peer" -> { peers++; if (peers == 1) peer else null }
                    else -> null
                }
                continue
            }
            if (line.isEmpty()) {
                if (section === peer && peerComment.isEmpty() && comment.isNotEmpty() && !comment.contains('=')) peerComment = comment
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0 || section == null) continue
            val key = line.substring(0, eq).trim().lowercase()
            val value = line.substring(eq + 1).trim()
            if (value.isNotEmpty()) section.getOrPut(key) { mutableListOf() }.add(value)
        }

        fun all(m: Map<String, List<String>>, key: String): List<String> =
            m[key].orEmpty().flatMap { it.split(',') }.map { it.trim() }.filter { it.isNotEmpty() }
        fun first(m: Map<String, List<String>>, key: String): String = m[key]?.firstOrNull().orEmpty()

        val endpoint = first(peer, "endpoint")
        val params = linkedMapOf(
            "publickey" to first(peer, "publickey"),
            "presharedkey" to first(peer, "presharedkey"),
            "address" to all(iface, "address").joinToString(","),
            "mtu" to first(iface, "mtu"),
            "keepalive" to first(peer, "persistentkeepalive"),
            "dns" to all(iface, "dns").joinToString(",")
        ).filterValues { it.isNotEmpty() }

        val sb = StringBuilder("wireguard://").append(enc(first(iface, "privatekey"))).append('@').append(endpoint)
        if (params.isNotEmpty()) sb.append('?').append(params.entries.joinToString("&") { "${it.key}=${enc(it.value)}" })
        val label = name.trim().ifEmpty { peerComment }
        if (label.isNotEmpty()) sb.append('#').append(enc(label))
        return sb.toString()
    }

    /** Percent-encoding of everything but the unreserved characters (a key's '+', '/' and '=' included). */
    private fun enc(s: String): String = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20")
}
