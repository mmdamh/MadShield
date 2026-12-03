package com.madshield.app.core

/** Download routes: while a tunnel SOCKS port is active, never fall back to the direct network. */
object RuleDownloadRoutes {
    fun ports(viaSocksPort: Int?): List<Int?> =
        if (viaSocksPort != null) listOf(viaSocksPort) else listOf(null)
}
