package com.madshield.app.core

/**
 * The mapped ("fake IP") DNS the tunnel engines share, defined in ONE place. Both engines answer an A query to
 * [DNS_ADDRESS] with an address from [POOL_CIDR] and remember which name it stands for (hev's `mapdns`, sing-box's
 * `fakeip` server); the connection that follows carries that NAME to the SOCKS front, which applies DoH and the domain
 * rules. [FrontGuard] and [UdpGuard] refuse the pool when it arrives as a plain IP: its name is gone.
 *
 * The pool is 198.19.0.0/16, inside the benchmarking block 198.18.0.0/15 that nothing routes on the internet. It used
 * to be 100.64.0.0/10, which is the carrier-grade NAT range: real hosts live there (a mobile carrier's own services, a
 * Tailscale peer), and sing-box treats EVERY address in its pool as fake, so a connection to a real one failed with
 * "missing fakeip record". 198.18.0.0/16 keeps the DNS address (198.18.0.2), so the pool and the resolver can never meet.
 * 65 534 names fit; both engines recycle the oldest.
 */
object FakeIp {
    const val DNS_ADDRESS = "198.18.0.2"
    const val POOL_NETWORK = "198.19.0.0"
    const val POOL_PREFIX = 16
    const val POOL_NETMASK = "255.255.0.0"
    const val POOL_CIDR = "$POOL_NETWORK/$POOL_PREFIX"

    /** [a] is the four bytes of an IPv4 address. */
    fun inPool(a: ByteArray): Boolean =
        a.size == 4 && (a[0].toInt() and 0xff) == 198 && (a[1].toInt() and 0xff) == 19

    /** 198.18.0.0/15, the whole block: the DNS address lives here and nothing has a reason to dial it. */
    fun inBlock(a: ByteArray): Boolean =
        a.size == 4 && (a[0].toInt() and 0xff) == 198 && (a[1].toInt() and 0xfe) == 18

    /**
     * How long sing-box tells apps a fake address stays valid (its `DefaultDNSTTL`). Apps and the system keep using an
     * address that long after the VPN was stopped and started again, so the records must outlive a restart of the
     * SERVICE by more than this, not only a restart of the engine.
     */
    const val DNS_TTL_SECONDS = 600L

    /** A record file older than this belongs to a session no app still holds addresses of: three times the TTL. */
    const val CACHE_MAX_AGE_MS = 30 * 60 * 1000L

    fun cacheIsStale(lastModifiedMs: Long, nowMs: Long): Boolean = nowMs - lastModifiedMs > CACHE_MAX_AGE_MS
}
