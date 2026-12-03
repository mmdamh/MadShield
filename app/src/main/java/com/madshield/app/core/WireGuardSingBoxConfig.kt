package com.madshield.app.core

/**
 * Builds a standalone sing-box TUN configuration for a WireGuard profile.
 * This intentionally does not create a SOCKS outbound or use the proxy chain.
 */
object WireGuardSingBoxConfig {
    const val TUN_TAG = "tun-in"
    const val ENDPOINT_TAG = "wireguard-endpoint"
    const val DNS_TAG = "wireguard-dns"

    fun render(config: WireGuardProfileConfig, tunMtu: Int): String {
        require(tunMtu in 1280..9000) { "TUN MTU must be between 1280 and 9000." }
        val hasDomainEndpoint = config.peers.any { peer ->
            !peer.endpointHost.contains(':') && !peer.endpointHost.matches(Regex("""\d{1,3}(?:\.\d{1,3}){3}"""))
        }
        require(!hasDomainEndpoint) { "WireGuard peer hostnames must be resolved before rendering the tunnel config." }
        val endpoint = linkedMapOf<String, Any?>(
            "type" to "wireguard",
            "tag" to ENDPOINT_TAG,
            "system" to false,
            "mtu" to (config.mtu ?: tunMtu).coerceIn(1280, tunMtu),
            "address" to config.addresses,
            "private_key" to config.privateKey,
            "peers" to config.peers.map { peer ->
                linkedMapOf<String, Any?>(
                    "address" to peer.endpointHost,
                    "port" to peer.endpointPort,
                    "public_key" to peer.publicKey,
                    "allowed_ips" to peer.allowedIps,
                    "persistent_keepalive_interval" to peer.keepaliveSeconds,
                    "reserved" to peer.reserved
                ).apply { peer.presharedKey?.let { put("pre_shared_key", it) } }
            }
        )
        config.listenPort?.let { endpoint["listen_port"] = it }

        val root = linkedMapOf<String, Any?>(
            "log" to linkedMapOf("level" to "warn", "timestamp" to false),
            "inbounds" to listOf(
                linkedMapOf<String, Any?>(
                    "type" to "tun", "tag" to TUN_TAG,
                    "address" to listOf(
                        "${TunnelConfig.TUN_IPV4}/${TunnelConfig.TUN_IPV4_PREFIX}",
                        "${TunnelConfig.TUN_IPV6}/${TunnelConfig.TUN_IPV6_PREFIX}"
                    ),
                    "mtu" to tunMtu,
                    "auto_route" to false
                )
            ),
            "endpoints" to listOf(endpoint)
        )
        if (config.dnsServers.isNotEmpty()) {
            root["dns"] = linkedMapOf<String, Any?>(
                "servers" to config.dnsServers.mapIndexed { i, server ->
                    linkedMapOf<String, Any?>("type" to "udp", "tag" to "$DNS_TAG-$i", "server" to server)
                },
                "final" to "$DNS_TAG-0",
                "strategy" to "prefer_ipv4"
            )
            root["route"] = linkedMapOf<String, Any?>(
                "rules" to listOf(linkedMapOf<String, Any?>("action" to "hijack-dns")),
                "final" to ENDPOINT_TAG
            )
        } else {
            root["route"] = linkedMapOf("final" to ENDPOINT_TAG)
        }
        return MiniJson.write(root) + "\n"
    }
}
