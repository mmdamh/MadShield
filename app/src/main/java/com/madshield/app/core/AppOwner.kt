package com.madshield.app.core

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.system.OsConstants
import java.net.InetAddress
import java.net.InetSocketAddress

/** Which app owns a socket on the tunnel. Android answers only the app that runs the active VPN, from Android 10. */
object AppOwner {
    val supported: Boolean get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

    /** The uid behind [tag], or -1 when it cannot be told (old Android, socket already gone, no VPN). One binder call. */
    fun uidOf(context: Context, tag: FlowTag): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return -1
        return runCatching {
            cm.getConnectionOwnerUid(
                if (tag.udp) OsConstants.IPPROTO_UDP else OsConstants.IPPROTO_TCP,
                // both are number literals (FlowTag.parse), so this looks nothing up
                InetSocketAddress(InetAddress.getByName(tag.srcIp), tag.srcPort),
                InetSocketAddress(InetAddress.getByName(tag.dstIp), tag.dstPort)
            )
        }.getOrDefault(-1)
    }
}
