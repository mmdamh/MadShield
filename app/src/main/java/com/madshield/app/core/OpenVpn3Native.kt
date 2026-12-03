package com.madshield.app.core

import android.net.VpnService

/**
 * Low-level OpenVPN 3 Core binding.
 *
 * This API is intentionally not wired into AetherVpnService yet. The native
 * core owns a private packet socketpair; it must only be enabled after the
 * userspace IP stack and engine dialer are connected to the packet endpoint.
 */
object OpenVpn3Native {
    init {
        System.loadLibrary("madshield_openvpn")
    }

    /** Creates a native session and retains the VpnService only for protect(fd). */
    @JvmStatic external fun nativeCreate(service: VpnService): Long

    /** Starts OpenVPN asynchronously. Returns false if profile validation/start fails. */
    @JvmStatic external fun nativeStart(
        handle: Long,
        profile: String,
        username: String,
        password: String
    ): Boolean

    /** Returns the negotiated tunnel addresses, gateways, DNS servers, MTU and default-route flags. */
    @JvmStatic external fun nativeGetTunnelConfig(handle: Long): String?

    /** Starts the local UDP packet bridge to the Aether smoltcp process. */
    @JvmStatic external fun nativeAttachPacketRelay(handle: Long, port: Int, packetToken: String): Boolean

    /** Returns a duplicated packet endpoint FD for diagnostics only. */
    @JvmStatic external fun nativeGetPacketFd(handle: Long): Int

    /** Returns one queued event/log record, or null when the queue is empty. */
    @JvmStatic external fun nativePollEvent(handle: Long): String?

    @JvmStatic external fun nativeStop(handle: Long)

    @JvmStatic external fun nativeDestroy(handle: Long)
}
