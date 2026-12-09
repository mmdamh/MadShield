package com.madshield.app.core

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom

/**
 * The port of the Aether core of the running connection (set by [EngineProcessManager] at start, 0 when none). The
 * MTU test talks to this port, not to the public one, so it measures the WARP hop alone and not a chain behind it.
 */
object ActiveCore {
    @Volatile var port: Int = 0
}

/**
 * update60: "what is the biggest UDP datagram the WARP tunnel really carries?", measured, not guessed. Run only when the
 * user taps it (Diagnostics > MTU).
 *
 * How: SOCKS5 UDP ASSOCIATE on the core's own port, then DNS queries to a public resolver (by IP) padded with an EDNS0
 * option to an exact size. A query that gets its answer back crossed the tunnel at that size, so a binary search between
 * a size that works and the largest size the tunnel can hold finds the biggest one. Only the UPLOAD direction is
 * measured (a padded answer cannot be made big enough); the tunnel is symmetric in practice but that is not proven here.
 *
 * What it cannot see: the tunnel's own MTU setting is a ceiling (the core's userspace stack drops anything larger), so
 * when the search reaches that ceiling the answer is "at least this much" ([Result.ceiling]), and the way to look higher
 * is to raise the WARP MTU and test again.
 */
object MtuProbe {
    enum class Kind { OK, REFUSED, NO_UDP, NOT_PADDABLE, ERROR }

    class Result(
        val kind: Kind,
        /** Largest DNS message (= UDP payload) that came back answered. */
        val maxPayload: Int = 0,
        /** The search stopped at its own ceiling: the real limit is this or higher. */
        val ceiling: Boolean = false,
        val tunnelMtu: Int = 0,
        val code: Int = 0,
        val detail: String = ""
    ) {
        /** The WireGuard MTU this result supports, or 0 when there is no usable measurement. */
        val wgMtu: Int get() = if (kind == Kind.OK) wgMtuFor(maxPayload) else 0

        fun line(): String = when (kind) {
            Kind.OK -> "MTU test: a ${maxPayload}-byte datagram crosses the tunnel" +
                (if (ceiling) " (the tunnel's own limit of ${tunnelMtu - 28} was reached, the real limit may be higher)" else "") +
                "; WireGuard MTU that fits: $wgMtu (WARP MTU now $tunnelMtu)"
            Kind.REFUSED -> "MTU test: UDP ASSOCIATE refused (code $code)"
            Kind.NO_UDP -> "MTU test: even a plain DNS query got no answer, UDP does not cross the tunnel"
            Kind.NOT_PADDABLE -> "MTU test: plain DNS works but the resolvers do not answer padded queries, so sizes cannot be measured this way"
            Kind.ERROR -> "MTU test could not run: $detail"
        }
    }

    const val BASE_SIZE = 600
    const val STEP = 4
    private const val OPT_PADDING = 12
    private const val OPT_LOCAL = 65001
    /** Largest UDP payload a 1500-byte IPv4 packet holds (1500 - 20 - 8). */
    const val MAX_PAYLOAD = 1472
    /** WireGuard adds 16 bytes of header and 16 of tag to every inner packet. */
    const val WG_OVERHEAD = 32
    /** Room for an IPv6 outer header (+20): WireGuard's own default of 1420 assumes the same. */
    const val IPV6_MARGIN = 20

    private val random = SecureRandom()

    /** Largest datagram the tunnel can hold at all, from its MTU (an IPv4/UDP header is 28 bytes). */
    fun limitFor(tunnelMtu: Int): Int = minOf(MAX_PAYLOAD, tunnelMtu - 28)

    /** The WireGuard MTU that fits a tunnel that carries [maxPayload]-byte datagrams, rounded down to 10, 0 when it is below the floor. */
    fun wgMtuFor(maxPayload: Int): Int {
        val v = ((maxPayload - WG_OVERHEAD - IPV6_MARGIN) / 10) * 10
        return if (v < CoreChoices.WG_MTU_MIN) 0 else minOf(v, CoreChoices.WG_MTU_MAX)
    }

    /**
     * A DNS query for [name] of exactly [total] bytes: the question plus an EDNS0 OPT record whose option ([option]) is
     * filled with zeros. [total] is raised to the smallest possible size when it is below it.
     */
    fun paddedQuery(name: String, id: Int, total: Int, option: Int = OPT_PADDING): ByteArray {
        val plain = DnsProbe.buildQuery(name, id)
        val fixed = plain.size + 11 + 4          // OPT RR header (11) and the option header (4)
        val pad = maxOf(0, total - fixed)
        val out = ByteArrayOutputStream()
        out.write(plain, 0, plain.size)
        val bytes = out.toByteArray()
        bytes[11] = 1                             // ARCOUNT = 1
        out.reset()
        out.write(bytes)
        out.write(0)                              // root name
        out.write(0); out.write(41)               // type OPT
        out.write(0x10); out.write(0x00)          // UDP payload size 4096
        out.write(0); out.write(0); out.write(0); out.write(0)  // extended rcode, version, flags
        out.write((pad + 4) shr 8); out.write((pad + 4) and 0xff)
        out.write(option shr 8); out.write(option and 0xff)
        out.write(pad shr 8); out.write(pad and 0xff)
        out.write(ByteArray(pad))
        return out.toByteArray()
    }

    /**
     * The largest size in [lo]..[hi] for which [passes] is true, assuming sizes up to some point pass and larger ones do
     * not. [lo] is taken as passing without being asked. If [hi] itself passes it is returned at once (a ceiling).
     */
    fun search(lo: Int, hi: Int, step: Int = STEP, passes: (Int) -> Boolean): Int {
        if (hi <= lo) return lo
        if (passes(hi)) return hi
        var good = lo
        var bad = hi
        while (bad - good > step) {
            val mid = good + (bad - good) / 2
            if (passes(mid)) good = mid else bad = mid
        }
        return good
    }

    /** Blocking; call from a background thread. [host]:[port] is the core's SOCKS port ([ActiveCore.port]). */
    fun run(host: String, port: Int, tunnelMtu: Int, auth: SocksAuth? = null, replyTimeoutMs: Int = 1_200): Result {
        val limit = limitFor(tunnelMtu)
        if (limit < BASE_SIZE + STEP) return Result(Kind.ERROR, tunnelMtu = tunnelMtu, detail = "the tunnel MTU $tunnelMtu is too small to test")
        try {
            Socket().use { control ->
                control.connect(InetSocketAddress(host, port), 1_500)
                control.soTimeout = 3_000
                val cin = control.getInputStream()
                val cout = control.getOutputStream()
                try { Socks5Handshake.greet(cin, cout, auth) } catch (e: IOException) { return Result(Kind.ERROR, detail = "greeting failed") }
                cout.write(UdpProbe.associateRequest()); cout.flush()
                val head = ByteArray(4)
                UdpProbe.readFully(cin, head)
                if (head[0].toInt() != 5) return Result(Kind.ERROR, detail = "not a SOCKS5 reply")
                val code = head[1].toInt() and 0xff
                val restLen = when (head[3].toInt() and 0xff) { 1 -> 6; 4 -> 18; 3 -> cin.read().also { if (it < 0) throw IOException("eof") } + 2; else -> 6 }
                val rest = ByteArray(restLen)
                UdpProbe.readFully(cin, rest)
                if (code != 0) return Result(Kind.REFUSED, code = code)
                val relay = UdpProbe.relayAddress(head + rest, host) ?: return Result(Kind.ERROR, detail = "no relay address in the reply")
                DatagramSocket().use { sock ->
                    sock.soTimeout = replyTimeoutMs
                    // size 0 = the plain, unpadded query
                    fun ask(ipText: String, size: Int, option: Int): Boolean {
                        val ip = InetAddress.getByName(ipText).address
                        repeat(2) {
                            val id = random.nextInt(0x10000)
                            val query = if (size == 0) DnsProbe.buildQuery("cloudflare.com", id) else paddedQuery("cloudflare.com", id, size, option)
                            val dgram = UdpProbe.datagram(ip, 53, query)
                            sock.send(DatagramPacket(dgram, dgram.size, relay))
                            val buf = ByteArray(1600)
                            val deadline = System.nanoTime() + replyTimeoutMs * 1_000_000L
                            while (System.nanoTime() < deadline) {
                                val p = DatagramPacket(buf, buf.size)
                                try { sock.receive(p) } catch (_: SocketTimeoutException) { break }
                                val payload = UdpProbe.payloadOf(buf, p.length) ?: continue
                                if (DnsProbe.isUsableAnswer(payload, payload.size, id)) return true
                            }
                        }
                        return false
                    }
                    var chosen: Pair<String, Int>? = null
                    var plainWorks = false
                    for (ipText in UdpProbe.RESOLVERS) {
                        if (!plainWorks && ask(ipText, 0, 0)) plainWorks = true
                        for (option in intArrayOf(OPT_PADDING, OPT_LOCAL)) {
                            if (ask(ipText, BASE_SIZE, option)) { chosen = ipText to option; break }
                        }
                        if (chosen != null) break
                    }
                    val (ipText, option) = chosen ?: return Result(if (plainWorks) Kind.NOT_PADDABLE else Kind.NO_UDP, tunnelMtu = tunnelMtu)
                    val best = search(BASE_SIZE, limit) { ask(ipText, it, option) }
                    return Result(Kind.OK, maxPayload = best, ceiling = best >= limit, tunnelMtu = tunnelMtu)
                }
            }
        } catch (e: IOException) {
            return Result(Kind.ERROR, detail = e.javaClass.simpleName)
        }
    }
}
