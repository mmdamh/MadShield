package com.madshield.app.core

/**
 * Which app socket a connection to the routing front stands for: the address pair the app itself used on the tunnel.
 * The front only sees hev's loopback port, so hev (patched in CI, native/hev-patches) sends this pair as the SOCKS
 * user name. Android turns the pair into the app's uid (ConnectivityManager.getConnectionOwnerUid), which the
 * Connections page shows as the app's icon. It stays in memory with the connection and is written nowhere.
 *
 * Any app on the phone can reach the loopback port and send whatever it likes: the only effect is the icon of its own
 * row. Addresses are still accepted ONLY as number literals, so that a made-up text can never start a DNS lookup.
 */
data class FlowTag(val udp: Boolean, val srcIp: String, val srcPort: Int, val dstIp: String, val dstPort: Int) {
    companion object {
        private const val PREFIX = "ms1"
        private const val MAX_IP = 45
        private val V4 = Regex("""(\d{1,3}\.){3}\d{1,3}""")
        private val V6 = Regex("""[0-9a-fA-F.]*:[0-9a-fA-F:.]*""")

        /** "ms1|t|10.0.0.2|40000|1.1.1.1|443" (t = TCP, u = UDP), or null for anything else. */
        fun parse(user: String): FlowTag? {
            val p = user.split('|')
            if (p.size != 6 || p[0] != PREFIX || (p[1] != "t" && p[1] != "u")) return null
            if (!isLiteral(p[2]) || !isLiteral(p[4])) return null
            val sp = p[3].toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            val dp = p[5].toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            return FlowTag(p[1] == "u", p[2], sp, p[4], dp)
        }

        private fun isLiteral(s: String): Boolean =
            s.length <= MAX_IP && (V6.matches(s) || (V4.matches(s) && s.split('.').all { it.toInt() <= 255 }))
    }
}
