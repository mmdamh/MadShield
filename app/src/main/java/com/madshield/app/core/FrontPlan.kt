package com.madshield.app.core

/**
 * Which ports and helpers a connection uses. Pure, so the topology can be checked without a phone.
 *
 *   front OFF   (update10 behaviour, no routing front)
 *       no chain:  hev -> core on the PUBLIC port
 *       chain:     hev -> Psiphon/Tor on the PUBLIC port, core on UNDERLAY_PORT
 *   front ON    ([RouteFront] owns the PUBLIC port; the core ALWAYS sits on UNDERLAY_PORT)
 *       no chain:  hev -> front -> core (UNDERLAY_PORT)                  UDP goes through [UdpRelay] (per-datagram rules)
 *       sing-box:  hev -> front -> sing-box (CHAIN_PORT) -> core         UDP goes through [UdpRelay] (per-datagram rules)
 *       Psiphon/Tor: hev -> front -> chain (CHAIN_PORT) -> core          UDP is refused (these chains carry TCP only)
 *
 * The front is on when local DoH is active (it must see every name), when a chain is on and routing rules exist
 * (the core would otherwise never see app traffic), or when UDP is switched OFF with the hev engine (only the front can
 * refuse a UDP ASSOCIATE; hev has no "no UDP" mode. The sing-box TUN engine refuses UDP itself, update61).
 */
data class FrontPlan(
    val frontOn: Boolean,
    /** Port of the core's own SOCKS listener (AETHER_SOCKS). */
    val corePort: Int,
    /** Port Psiphon/Tor bind to, or null without a chain. */
    val chainPort: Int?,
    /** Where the front sends proxied connections and where DoH connects: the chain, or the core without one. */
    val upstreamPort: Int,
    /**
     * The front carries UDP itself ([UdpRelay]): UDP is on, the front is on and the chain can carry UDP (none, or
     * sing-box). False with the front on means every UDP ASSOCIATE is refused (UDP off, or Psiphon/Tor).
     */
    val udpRelay: Boolean,
    /**
     * hev answers DNS itself (mapped DNS, names instead of fake IPs). It is the only DNS that does not need UDP
     * through the proxy, so it is forced on when UDP is off. Names are IPv4-only then (no HTTPS/AAAA records).
     */
    val mappedDns: Boolean,
    /** The core gets AETHER_ROUTES_FILE. See [of] for why that also holds with the front on and no chain. */
    val coreGetsRoutes: Boolean,
    /** Names are resolved by the local DoH client. */
    val localDoh: Boolean
) {
    companion object {
        /**
         * [engineRejectsUdp] (update61): the tunnel engine itself refuses UDP (the sing-box TUN engine has a reject rule), so
         * switching UDP off does not need the front to answer ASSOCIATE with code 7. Only the hev engine needs that.
         */
        fun of(
            chain: PrivacyChain, dohActive: Boolean, rulesNonEmpty: Boolean, publicPort: Int, udpEnabled: Boolean = true,
            engineRejectsUdp: Boolean = false,
            /**
             * update67: false for an engine that has no routing rules of its own (MASQUE-2). Then the front is the only rule
             * engine even without a chain, so domain rules, DoH and FakeIP work exactly as they do with a chain.
             */
            coreEnforcesRules: Boolean = true
        ): FrontPlan {
            val front = dohActive || ((chain != PrivacyChain.NONE || !coreEnforcesRules) && rulesNonEmpty) || (!udpEnabled && !engineRejectsUdp)
            val corePort = if (chain == PrivacyChain.NONE && !front) publicPort else Chain.UNDERLAY_PORT
            val chainPort = when {
                chain == PrivacyChain.NONE -> null
                front -> Chain.CHAIN_PORT
                else -> publicPort
            }
            return FrontPlan(
                frontOn = front,
                corePort = corePort,
                chainPort = chainPort,
                upstreamPort = chainPort ?: corePort,
                udpRelay = front && udpEnabled && (chain == PrivacyChain.NONE || chain == PrivacyChain.SINGBOX),
                mappedDns = dohActive || chain != PrivacyChain.NONE || !udpEnabled,
                // Without a chain the core still sees the UDP the front relays and every IP the front connects to,
                // so it keeps enforcing block/direct for UDP and for IP-based rules, exactly as in update10.
                // With a chain the core never sees app traffic and the front is the only rule engine.
                coreGetsRoutes = coreEnforcesRules && (chain == PrivacyChain.NONE || !front),
                localDoh = dohActive
            )
        }
    }
}

/**
 * Destinations the front must never forward when hev's mapped DNS is in use (see [FrontPlan.localDoh]).
 * Pure address tests on the raw bytes of a SOCKS request.
 */
object FrontGuard {
    enum class Verdict { OK, STALE_FAKE_IP, RESERVED }

    /** The pool the engines hand fake addresses out of ([FakeIp.POOL_CIDR]). */
    fun inMapNetwork(a: ByteArray): Boolean = FakeIp.inPool(a)

    /** 198.18.0.0/15: benchmarking block that holds the mapped DNS address (198.18.0.2); the pool is inside it. */
    fun inDnsRange(a: ByteArray): Boolean = FakeIp.inBlock(a)

    /**
     * A fake address that reaches the front as an IP means hev no longer remembers its name (hev was
     * restarted): the connection is refused instead of being sent anywhere. 198.18.0.0/15 is refused at once
     * so Android's Private DNS probe (DoT on 198.18.0.2:853) gives up immediately and falls back to UDP 53.
     */
    fun check(a: ByteArray): Verdict = when {
        inMapNetwork(a) -> Verdict.STALE_FAKE_IP
        inDnsRange(a) -> Verdict.RESERVED
        else -> Verdict.OK
    }

    /** SOCKS5 reply code to send for a refused destination. */
    fun replyCode(v: Verdict): Int = when (v) {
        Verdict.OK -> 0x00
        Verdict.STALE_FAKE_IP -> 0x04 // host unreachable
        Verdict.RESERVED -> 0x05      // connection refused
    }
}
