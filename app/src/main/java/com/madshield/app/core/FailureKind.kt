package com.madshield.app.core

/**
 * What kind of thing went wrong, as far as the text of an error can tell. One enum for the whole stability layer: the
 * back-off ([AdaptiveBackoff]), the recovery ladder ([RecoveryPlanner]), the transport advisor ([TransportAdvisor]) and
 * the log all speak it, so a "TLS handshake" is the same thing everywhere.
 *
 * [persistent] kinds do not get better by trying again quickly (a certificate that does not verify, a server that
 * answers 451): they retry on a slow schedule from the start. [needsNetwork] kinds wait for the system's "network is
 * back" event instead of a timer.
 */
enum class FailureKind(val persistent: Boolean = false, val needsNetwork: Boolean = false) {
    DNS,
    TCP,
    TLS_HANDSHAKE,
    CERTIFICATE(persistent = true),
    HTTP2,
    HTTP3_QUIC,
    HTTP11,
    UPSTREAM_TIMEOUT,
    SOCKS,
    INTERNAL_CHAIN,
    TUN,
    NETWORK_UNAVAILABLE(needsNetwork = true),
    NETWORK_CHANGED,
    REMOTE_UNAVAILABLE(persistent = true),
    UNKNOWN;

    /** Short wording for the log and the Diagnostics card (English; the UI maps it to a string resource). */
    val label: String
        get() = when (this) {
            DNS -> "name lookup (DNS)"
            TCP -> "TCP connection"
            TLS_HANDSHAKE -> "TLS handshake"
            CERTIFICATE -> "server certificate"
            HTTP2 -> "HTTP/2"
            HTTP3_QUIC -> "HTTP/3 (QUIC)"
            HTTP11 -> "HTTP/1.1"
            UPSTREAM_TIMEOUT -> "upstream timeout"
            SOCKS -> "SOCKS"
            INTERNAL_CHAIN -> "privacy chain"
            TUN -> "TUN interface"
            NETWORK_UNAVAILABLE -> "no network"
            NETWORK_CHANGED -> "network change"
            REMOTE_UNAVAILABLE -> "remote server unavailable"
            UNKNOWN -> "unknown"
        }

    /** True for the kinds that say something about the transport (HTTP/2, HTTP/3, HTTP/1.1) and not about the path. */
    val isProtocol: Boolean get() = this == HTTP2 || this == HTTP3_QUIC || this == HTTP11
}

/**
 * Reads an error message or a log line and says what kind of failure it is. Pure text matching, ordered from the most
 * specific to the most general: a certificate error also contains "tls", a "dial tcp ... i/o timeout" also contains
 * "timeout", so the first rule that fits wins. Never throws; empty text is [FailureKind.UNKNOWN].
 *
 * It does not look at secrets: only the words of an error are read, and nothing is stored here.
 */
object FailureClassifier {
    private val tunWord = Regex("\\btun\\b|vpnservice|tun device|tun fd|file descriptor|tunnel bridge|establish\\(\\)", RegexOption.IGNORE_CASE)
    private val chainWord = Regex("\\b(psiphon|tor|sing-box|meek|custom link|privacy chain)\\b", RegexOption.IGNORE_CASE)
    private val httpStatusUnavailable = Regex("\\b(451|502|503|504)\\b")

    fun classify(text: String?): FailureKind {
        if (text.isNullOrBlank()) return FailureKind.UNKNOWN
        val t = text.lowercase()
        fun has(vararg words: String) = words.any { t.contains(it) }

        // The phone has no usable network: nothing else in the message matters.
        if (has("network is unreachable", "no network", "enetunreach", "network unreachable", "no route to host", "network is down")) {
            return FailureKind.NETWORK_UNAVAILABLE
        }
        if (has("network changed", "network change", "interface changed")) return FailureKind.NETWORK_CHANGED
        // A certificate that does not verify: never the same as "the handshake failed", and never retried fast.
        if (has("x509", "certificate", "unknown authority", "cert verify", "hostname mismatch", "not valid for", "doesn't contain any ip sans", "bad certificate")) {
            return FailureKind.CERTIFICATE
        }
        if (has("no such host", "nxdomain", "server misbehaving", "dns ", " dns", "lookup ", "name resolution", "could not resolve", "resolve ")) {
            return FailureKind.DNS
        }
        if (has("quic", "http3", "http/3", "h3 ", "h3:", "application error 0x", "no recent network activity")) {
            return FailureKind.HTTP3_QUIC
        }
        if (has("http2", "http/2", "h2:", "goaway", "protocol_error", "rst_stream", "stream error", "alpn", "frame too large")) {
            return FailureKind.HTTP2
        }
        if (has("http/1.", "http1", "bad status", "malformed http")) return FailureKind.HTTP11
        if (has("tls:", "tls handshake", "handshake", "alert ", "remote error", "tls ")) return FailureKind.TLS_HANDSHAKE
        if (chainWord.containsMatchIn(t)) return FailureKind.INTERNAL_CHAIN
        if (tunWord.containsMatchIn(t)) return FailureKind.TUN
        if (has("socks", "general socks server failure", "command not supported")) return FailureKind.SOCKS
        if (has("no usable wireguard endpoint", "no usable masque gateway", "scan failed", "gateway scan", "server unavailable", "unavailable", "no usable endpoint") ||
            httpStatusUnavailable.containsMatchIn(t)
        ) return FailureKind.REMOTE_UNAVAILABLE
        // "dial tcp ...: i/o timeout" is a connection that never completed: TCP. A bare deadline is the upstream being silent.
        if (has("dial tcp", "connection refused", "connection reset", "broken pipe", "connect:", "eof", "closed network connection")) {
            return FailureKind.TCP
        }
        if (has("timeout", "timed out", "deadline exceeded", "no answer from the engine", "did not answer", "unresponsive")) {
            return FailureKind.UPSTREAM_TIMEOUT
        }
        if (has("engine process exited", "process exited", "exited")) return FailureKind.UNKNOWN
        return FailureKind.UNKNOWN
    }

    /** The most telling kind among several lines: the first that is not [FailureKind.UNKNOWN] reading from the newest. */
    fun classifyRecent(linesOldestFirst: List<String>): FailureKind {
        for (i in linesOldestFirst.indices.reversed()) {
            val k = classify(linesOldestFirst[i])
            if (k != FailureKind.UNKNOWN) return k
        }
        return FailureKind.UNKNOWN
    }
}
