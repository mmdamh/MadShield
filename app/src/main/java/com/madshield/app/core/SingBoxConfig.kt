package com.madshield.app.core

/**
 * The sing-box configuration for the "custom link" chain. Written against sing-box v1.15.0-beta.4
 * (native/singbox.pin): option names checked in that source's option/ directory (the .go files), and the golden files in
 * tests/pure/golden/ are validated by the real `sing-box check` in CI.
 *
 * Shape (the same idea as Psiphon on top of WARP):
 *
 *   apps -> [front] -> 127.0.0.1:<listenPort> (sing-box SOCKS inbound)
 *        -> "proxy" outbound (your VLESS / VMess / Trojan / Shadowsocks server; for WireGuard an ENDPOINT, update55)
 *             dialled THROUGH the "warp" outbound = the Aether core's own SOCKS on 127.0.0.1:<corePort>
 *        -> WARP tunnel -> your server -> internet
 *
 * Details that matter:
 *  - `detour` makes sing-box hand the server address to the core still unresolved, so the server's NAME is
 *    looked up at the WARP exit (not by this phone's own resolver) and the first hop of your link is carried by
 *    the tunnel too.
 *  - `certificate.store = mozilla` uses the root list built into sing-box. A plain Linux Go binary does not know
 *    where Android keeps its roots, and without this every TLS server would fail verification.
 *  - No TUN, no rules: sing-box here is only a protocol converter. Routing rules and DoH stay in the app. No DNS
 *    either, except for WireGuard, which must resolve names itself (see wireGuardDns).
 *  - The configuration is given to sing-box on STDIN (`run -c stdin`): the link's credential is never written to disk.
 */
object SingBoxConfig {
    const val PROXY_TAG = "proxy"
    const val WARP_TAG = "warp"
    const val LISTEN_HOST = "127.0.0.1"

    /** update55, WireGuard only: the DNS servers (see wireGuardDns). */
    const val DNS_TUNNEL_TAG = "dns-tunnel"
    const val DNS_WARP_TAG = "dns-warp"
    /** Used inside the WireGuard tunnel when the link names no DNS server. */
    const val WG_DEFAULT_DNS = "1.1.1.1"

    fun isWireGuard(link: LinkParse.Ok): Boolean = link.outbound["type"] == "wireguard"

    /**
     * The link's label for the log, with the MTU that is really used. The label made when the link was read shows the
     * link's own, capped value; the MTU set in the settings replaces it in [build], so the log must say that one.
     */
    fun label(link: LinkParse.Ok, wgMtu: Int): String =
        if (isWireGuard(link) && wgMtu > 0) {
            link.summary.replace(Regex("MTU \\d+"), "MTU ${wgMtu.coerceIn(CoreChoices.WG_MTU_MIN, CoreChoices.WG_MTU_MAX)}")
        } else link.summary

    /** update56: a WireGuard link whose tunnel has an IPv6 address, so sites can be reached over IPv6 through it. */
    fun carriesIpv6(link: LinkParse.Ok): Boolean =
        isWireGuard(link) && (link.outbound["address"] as? List<*>).orEmpty().any { it.toString().contains(':') }

    /**
     * update56: the record types the app's own DoH ([FrontResolver]) asks for when the custom chain is on. With a
     * WireGuard link the TUNNEL decides, not the WARP engine's IP setting: with an IPv6 address "both" (A first, AAAA
     * when a name has no A record, so IPv6-only sites open), or "v6" if the user chose IPv6 first; without one "v4"
     * (an AAAA answer could not be reached). Every other link keeps [ipMode] exactly as before.
     */
    fun frontIpMode(ipMode: String, link: LinkParse.Ok?): String = when {
        link == null || !isWireGuard(link) -> ipMode
        carriesIpv6(link) -> if (ipMode == "v6") "v6" else "both"
        else -> "v4"
    }

    /** [wgMtu] > 0 replaces the MTU of a WireGuard link (update60); 0 keeps the link's own, already capped value. */
    fun build(link: LinkParse.Ok, corePort: Int, listenPort: Int, logLevel: String = "warn", wgMtu: Int = 0): String {
        require(corePort in 1..65535 && listenPort in 1..65535) { "bad port" }
        val wireGuard = isWireGuard(link)
        val proxy = linkedMapOf<String, Any?>("type" to link.outbound["type"], "tag" to PROXY_TAG)
        for ((k, v) in link.outbound) if (k != "type") proxy[k] = v
        proxy["detour"] = WARP_TAG
        // update58: the endpoint's packet workers, written out (the default is GOMAXPROCS, which is the same 2) so it never
        // silently follows a change of the process cap.
        if (isWireGuard(link)) proxy["workers"] = Chain.GO_MAX_PROCS.toInt()
        if (isWireGuard(link) && wgMtu > 0) proxy["mtu"] = wgMtu.coerceIn(CoreChoices.WG_MTU_MIN, CoreChoices.WG_MTU_MAX)

        // A server NAME in a WireGuard link is looked up through WARP too, never by this phone's own resolver.
        if (wireGuard) proxy["domain_resolver"] = DNS_WARP_TAG
        val warp = linkedMapOf<String, Any?>(
            "type" to "socks", "tag" to WARP_TAG, "server" to LISTEN_HOST, "server_port" to corePort, "version" to "5"
        )

        val root = linkedMapOf<String, Any?>(
            "log" to linkedMapOf("level" to logLevel, "timestamp" to false),
            "certificate" to linkedMapOf("store" to "mozilla")
        )
        if (wireGuard) root["dns"] = wireGuardDns(link)
        root["inbounds"] = listOf(
            linkedMapOf<String, Any?>(
                "type" to "socks", "tag" to "in", "listen" to LISTEN_HOST, "listen_port" to listenPort
            )
        )
        // sing-box 1.13+ has no WireGuard OUTBOUND: WireGuard is an endpoint, and an endpoint can be route.final.
        if (wireGuard) {
            root["endpoints"] = listOf(proxy)
            root["outbounds"] = listOf(warp)
        } else {
            root["outbounds"] = listOf(proxy, warp)
        }
        root["route"] = linkedMapOf("final" to PROXY_TAG)
        return MiniJson.write(root) + "\n"
    }

    /** The phone network's own DNS server, used by the helper when the link names its server by domain. */
    const val DNS_DIRECT_TAG = "dns-direct"

    /**
     * The handshake helper (see [Handshake], LINK): the same link, dialled from this phone's own line (no WARP under
     * it, it is what opens WARP), behind a SOCKS inbound that only the engine can use ([user] / [password] are new for
     * each start, so another app on the phone cannot borrow the link). [systemDns] resolves a server NAME: a plain
     * Linux Go binary finds no resolver on Android by itself. A WireGuard keepalive is dropped, the helper only carries
     * one handshake.
     */
    fun buildHelper(
        link: LinkParse.Ok, listenPort: Int, user: String, password: String, systemDns: String, logLevel: String = "warn"
    ): String {
        require(listenPort in 1..65535) { "bad port" }
        require(user.isNotEmpty() && password.isNotEmpty()) { "no login" }
        val wireGuard = isWireGuard(link)
        val proxy = linkedMapOf<String, Any?>("type" to link.outbound["type"], "tag" to PROXY_TAG)
        for ((k, v) in link.outbound) if (k != "type") proxy[k] = v
        if (wireGuard) {
            proxy["workers"] = 1
            proxy["peers"] = (link.outbound["peers"] as? List<*>).orEmpty().map { peer ->
                (peer as? Map<*, *>)?.filterKeys { it != "persistent_keepalive_interval" } ?: peer
            }
        }
        proxy["domain_resolver"] = DNS_DIRECT_TAG

        val root = linkedMapOf<String, Any?>(
            "log" to linkedMapOf("level" to logLevel, "timestamp" to false),
            "certificate" to linkedMapOf("store" to "mozilla")
        )
        val servers = ArrayList<Map<String, Any?>>()
        if (wireGuard) {
            // The endpoint resolves destinations itself; this keeps that inside the tunnel (see wireGuardDns).
            val inner = link.dns?.takeIf { carriesIpv6(link) || !it.contains(':') } ?: WG_DEFAULT_DNS
            servers.add(linkedMapOf<String, Any?>("type" to "udp", "tag" to DNS_TUNNEL_TAG, "server" to inner, "detour" to PROXY_TAG))
        }
        servers.add(linkedMapOf<String, Any?>("type" to "udp", "tag" to DNS_DIRECT_TAG, "server" to systemDns))
        root["dns"] = linkedMapOf("servers" to servers, "final" to if (wireGuard) DNS_TUNNEL_TAG else DNS_DIRECT_TAG)
        root["inbounds"] = listOf(
            linkedMapOf<String, Any?>(
                "type" to "socks", "tag" to "in", "listen" to LISTEN_HOST, "listen_port" to listenPort,
                "users" to listOf(linkedMapOf("username" to user, "password" to password))
            )
        )
        if (wireGuard) root["endpoints"] = listOf(proxy) else root["outbounds"] = listOf(proxy)
        root["route"] = linkedMapOf("final" to PROXY_TAG)
        return MiniJson.write(root) + "\n"
    }

    /**
     * update55. Unlike every other protocol here, sing-box's WireGuard endpoint looks a site's name up ITSELF
     * (protocol/wireguard/endpoint.go DialContext) before it sends anything into the tunnel. With no `dns` section
     * that lookup would use the system resolver, outside every tunnel: a DNS leak. So:
     *  - [DNS_TUNNEL_TAG] (the default): the link's DNS server (the .conf DNS line) or 1.1.1.1, asked INSIDE the
     *    WireGuard tunnel, so the WireGuard provider resolves, as with its own app.
     *  - [DNS_WARP_TAG]: only for the WireGuard server's own name, when the link has a name instead of an IP. It
     *    cannot be asked inside the tunnel it is needed to open, so it goes through WARP (TCP via the core's SOCKS).
     * IPv4 only when the tunnel has no IPv6 address: an AAAA answer could not be reached through it anyway.
     */
    private fun wireGuardDns(link: LinkParse.Ok): Map<String, Any?> {
        val hasV6 = carriesIpv6(link)
        val server = link.dns?.takeIf { hasV6 || !it.contains(':') } ?: WG_DEFAULT_DNS
        return linkedMapOf(
            "servers" to listOf(
                linkedMapOf<String, Any?>("type" to "udp", "tag" to DNS_TUNNEL_TAG, "server" to server, "detour" to PROXY_TAG),
                linkedMapOf<String, Any?>("type" to "tcp", "tag" to DNS_WARP_TAG, "server" to WG_DEFAULT_DNS, "detour" to WARP_TAG)
            ),
            "final" to DNS_TUNNEL_TAG,
            "strategy" to if (hasV6) "prefer_ipv4" else "ipv4_only"
        )
    }
}

/** Why a custom link cannot be used, in words for the UI (the tests check every [LinkError] has one). */
object LinkMessages {
    fun english(e: LinkParse.Err): String {
        val d = if (e.detail.isNotEmpty()) " (${e.detail})" else ""
        return when (e.error) {
            LinkError.EMPTY -> "Paste a link first."
            LinkError.SCHEME -> "This kind of link is not supported$d. Supported: vless://, vmess://, trojan://, ss://, wireguard:// and WireGuard .conf files."
            LinkError.MALFORMED -> "The link is damaged$d."
            LinkError.PORT -> "The link has no valid port."
            LinkError.CREDENTIAL -> "The link has no valid user id or password$d."
            LinkError.XHTTP -> "XHTTP is not supported by the official sing-box. Use a link with ws, grpc, httpupgrade or tcp."
            LinkError.TRANSPORT -> "This transport is not supported$d."
            LinkError.SECURITY -> "This security setting is not supported$d."
            LinkError.METHOD -> "This cipher is not supported$d."
            LinkError.PLUGIN -> "Shadowsocks plugins are not supported$d."
            LinkError.ENCRYPTION -> "VLESS encryption other than none is not supported$d."
            LinkError.WIREGUARD -> "The WireGuard settings are not complete or not valid$d."
        }
    }
}
