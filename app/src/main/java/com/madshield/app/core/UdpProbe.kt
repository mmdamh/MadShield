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
 * update59: an end-to-end UDP check, run only when the user taps it (Diagnostics > UDP). It does exactly what the TUN
 * engine does for every UDP flow of the phone: SOCKS5 UDP ASSOCIATE on the tunnel's public port, then one DNS query
 * (a real A query for a well-known name, sent to a public resolver by IP) inside a SOCKS5 UDP datagram. If an answer
 * with the same transaction id comes back, UDP really crosses the tunnel; the round trip is timed.
 *
 * The result says WHERE it stopped, because that is what tells the cases apart:
 *  - [Kind.REFUSED]: the port answered the ASSOCIATE with a failure code (7 = "command not supported": UDP is off, or the
 *    chain cannot carry it), so no app's UDP will work either;
 *  - [Kind.NO_REPLY]: the ASSOCIATE was accepted and the datagrams were sent, but no answer came back: the datagram
 *    is lost somewhere after the front (the chain, the core, the resolver), or this resolver is blocked there;
 *  - [Kind.ERROR]: the port did not answer at all (not connected, or the greeting failed).
 * One resolver that does not answer is not proof, so two different public resolvers are tried, two datagrams each.
 */
object UdpProbe {
    enum class Kind { OK, REFUSED, NO_REPLY, ERROR }

    class Result(val kind: Kind, val millis: Long = 0L, val code: Int = 0, val resolver: String = "", val detail: String = "") {
        /** One short line for the log and the screen. Never contains an address of the user's. */
        fun line(): String = when (kind) {
            Kind.OK -> "UDP works: DNS answer from $resolver in $millis ms"
            Kind.REFUSED -> "UDP ASSOCIATE refused (code $code${if (code == 7) ", command not supported: UDP is off or the chain cannot carry it" else ""})"
            Kind.NO_REPLY -> "UDP accepted but no answer: $detail"
            Kind.ERROR -> "UDP check could not run: $detail"
        }
    }

    /** Resolvers asked by IP, so no name lookup is involved. */
    val RESOLVERS = listOf("1.1.1.1", "8.8.8.8")
    private val random = SecureRandom()

    /** SOCKS5 UDP ASSOCIATE request with "any" as the announced address (what hev sends). */
    fun associateRequest(): ByteArray = byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)

    /** A SOCKS5 UDP datagram (RSV 0 0, FRAG 0, IPv4 target) carrying [payload]. */
    fun datagram(ip: ByteArray, port: Int, payload: ByteArray): ByteArray {
        require(ip.size == 4) { "IPv4 only" }
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0, 0, 0, 1))
        out.write(ip)
        out.write(port shr 8); out.write(port and 0xff)
        out.write(payload)
        return out.toByteArray()
    }

    /** The payload of a SOCKS5 UDP datagram, or null when it is fragmented or malformed. */
    fun payloadOf(buf: ByteArray, len: Int): ByteArray? {
        if (len < 10 || buf[0].toInt() != 0 || buf[1].toInt() != 0 || buf[2].toInt() != 0) return null
        val head = when (buf[3].toInt() and 0xff) {
            1 -> 4 + 4 + 2
            4 -> 4 + 16 + 2
            3 -> if (len < 5) return null else 4 + 1 + (buf[4].toInt() and 0xff) + 2
            else -> return null
        }
        return if (len < head) null else buf.copyOfRange(head, len)
    }

    /** The UDP relay address announced in an ASSOCIATE reply: [host]'s own address when the reply says "any". */
    fun relayAddress(reply: ByteArray, fallbackHost: String): InetSocketAddress? {
        if (reply.size < 10 || reply[3].toInt() != 1) return null
        val addr = reply.copyOfRange(4, 8)
        val port = ((reply[8].toInt() and 0xff) shl 8) or (reply[9].toInt() and 0xff)
        if (port == 0) return null
        val host = if (addr.all { it.toInt() == 0 }) fallbackHost else InetAddress.getByAddress(addr).hostAddress
        return InetSocketAddress(host, port)
    }

    /** Blocking; call from a background thread. [host]:[port] is the tunnel's public SOCKS port. */
    fun run(host: String, port: Int, auth: SocksAuth? = null, replyTimeoutMs: Int = 2_500): Result {
        try {
            Socket().use { control ->
                control.connect(InetSocketAddress(host, port), 1_500)
                control.soTimeout = 3_000
                val cin = control.getInputStream()
                val cout = control.getOutputStream()
                try {
                    Socks5Handshake.greet(cin, cout, auth)
                } catch (e: IOException) {
                    return Result(Kind.ERROR, detail = "greeting failed")
                }
                cout.write(associateRequest()); cout.flush()
                val head = ByteArray(4)
                readFully(cin, head)
                if (head[0].toInt() != 5) return Result(Kind.ERROR, detail = "not a SOCKS5 reply")
                val code = head[1].toInt() and 0xff
                // the rest of the reply must be consumed whatever the code is
                val restLen = when (head[3].toInt() and 0xff) { 1 -> 6; 4 -> 18; 3 -> cin.read().also { if (it < 0) throw IOException("eof") } + 2; else -> 6 }
                val rest = ByteArray(restLen)
                readFully(cin, rest)
                if (code != 0) return Result(Kind.REFUSED, code = code)
                val relay = relayAddress(head + rest, host) ?: return Result(Kind.ERROR, detail = "no relay address in the reply")
                DatagramSocket().use { sock ->
                    sock.soTimeout = replyTimeoutMs
                    for (ipText in RESOLVERS) {
                        val ip = InetAddress.getByName(ipText).address
                        repeat(2) {
                            val id = random.nextInt(0x10000)
                            val dgram = datagram(ip, 53, DnsProbe.buildQuery("cloudflare.com", id))
                            val start = System.nanoTime()
                            sock.send(DatagramPacket(dgram, dgram.size, relay))
                            val buf = ByteArray(1500)
                            val deadline = start + replyTimeoutMs * 1_000_000L
                            while (System.nanoTime() < deadline) {
                                val p = DatagramPacket(buf, buf.size)
                                try { sock.receive(p) } catch (_: SocketTimeoutException) { break }
                                val payload = payloadOf(buf, p.length) ?: continue
                                if (DnsProbe.isUsableAnswer(payload, payload.size, id)) {
                                    return Result(Kind.OK, millis = (System.nanoTime() - start) / 1_000_000L, resolver = ipText)
                                }
                            }
                        }
                    }
                }
                return Result(Kind.NO_REPLY, detail = "${RESOLVERS.size} resolvers x 2 datagrams, no usable DNS answer in ${replyTimeoutMs} ms each")
            }
        } catch (e: IOException) {
            return Result(Kind.ERROR, detail = e.javaClass.simpleName)
        }
    }

    internal fun readFully(input: java.io.InputStream, buf: ByteArray) {
        var got = 0
        while (got < buf.size) {
            val n = input.read(buf, got, buf.size - got)
            if (n < 0) throw IOException("eof")
            got += n
        }
    }
}
