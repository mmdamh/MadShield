# OpenVPN upstream adapter for the pinned Aether core

This patch reuses Aether's existing `smoltcp` userspace TCP/IP stack and
SOCKS5 implementation. It does not add a second IP stack.

The new `--openvpn-upstream` mode:
- receives complete IP packets over a loopback-only UDP IPC endpoint;
- feeds them into `netstack::spawn` (smoltcp);
- returns generated packets to the JNI/OpenVPN packet relay;
- exposes a loopback-only SOCKS5 listener backed by the same stack;
- uses DNS servers and tunnel addresses supplied by the OpenVPN session.

The gateway override variables are scoped to this process and preserve the
existing heuristic for normal Aether operation when they are absent.

This patch is applied only to the exact source pin in `native/aether-core.pin`.
It must fail closed if upstream source anchors drift. It does not enable the
feature in the app by itself; the JNI packet relay and engine upstream
configuration must also be active.
