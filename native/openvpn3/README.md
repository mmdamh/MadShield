# OpenVPN 3 userspace upstream for MadShield

OpenVPN 3 is fetched from the official `OpenVPN/openvpn3` repository at the
exact commit in `native/openvpn3.pin`. The source is not forked or edited;
MadShield adds only the local CMake target through the overlay.

## Packet and routing path

```
Android apps
  -> the existing MadShield VpnService TUN
  -> existing HEV / sing-box TUN bridge
  -> selected MadShield engine
       Aether: AETHER_UPSTREAM=socks5h://127.0.0.1:1820
       Foxy:   network.upstream_proxy=127.0.0.1:1820
  -> local Aether smoltcp SOCKS5 listener (RFC 1929 auth + per-session packet token)
  -> smoltcp IP stack
  -> loopback UDP packet IPC (random per-session token, hello/ack + bounded queues)
  -> private AF_UNIX/SOCK_DGRAM socketpair
  -> OpenVPN 3 Core
  -> protected outer OpenVPN socket
  -> university OpenVPN gateway
```

The Android service remains the only Android VPN owner. OpenVPN 3 owns one end
of a private packet socketpair; it never receives the Android TUN descriptor.
The JNI relay requires a successful token-authenticated loopback hello/ack before it reports ready. The local SOCKS5 listener also requires random per-session RFC 1929 credentials; neither credential is logged or persisted. The Foxy core receives these
credentials through its process environment and keeps them in memory only;
its config persistence path strips the ephemeral proxy fields.
Aether's existing smoltcp stack consumes and produces complete IPv4/IPv6
packets. Its default routes follow the families negotiated by OpenVPN; the
existing WARP route heuristic is retained only for normal Aether mode.

## Supported engine routes (experimental)

- Aether MASQUE over HTTP/2 (TCP).
- Aether GOOL only when its carrier is explicitly HTTP/2.
- Foxy through its existing SOCKS5 upstream-proxy facility; the core selects
  HTTP/2 automatically because a SOCKS5 upstream cannot carry QUIC.

Direct-routing rules are suppressed while the underlay is active; block rules remain in force. This is intentional:
a "Direct" rule would bypass the underlay and could leak app traffic onto the university Wi-Fi.

The following are deliberately rejected while this upstream is active:
WireGuard/UDP, MASQUE HTTP/3, automatic transport selection, and Aether's
Tor/Psiphon/sing-box privacy chains. Those paths are not yet composed with the
OpenVPN underlay and must never silently fall back to the physical network.

## Remaining acceptance work

The AetherVpnService lifecycle is wired behind the encrypted
`openVpnUpstreamEnabled` setting and an encrypted saved profile. The profile
import/selection UI is not exposed yet, so the setting/profile store currently
has no user-facing control. The parser is only a conservative
preflight; OpenVPN 3's native profile parser remains authoritative. Before exposing this feature, test a real
university `.ovpn` profile on Android ARM64, verify TCP and DNS through the
OpenVPN tunnel, verify fail-closed behavior on disconnect, and capture packets
to prove no engine-side direct egress occurs.

External PKI callbacks, TAP, script directives, external credential files,
split-route profiles, and automatic reconnect/rebind are not supported by this
experimental integration.


## Licensing and attribution

OpenVPN 3 is dual-licensed upstream under AGPL-3.0-only or MPL-2.0. This
integration selects **MPL-2.0** for the OpenVPN 3 Core component; the complete
license text is shipped in
`app/src/main/assets/third_party_licenses/OpenVPN-3-MPL-2.0.txt`. The source
is pinned to the official OpenVPN repository commit recorded in
`native/openvpn3.pin`; no upstream OpenVPN source files are modified.

The existing Aether core source pinned in `native/aether-core.pin` is licensed
under AGPL-3.0. Its license text is shipped in
`app/src/main/assets/third_party_licenses/Aether-AGPL-3.0.txt`. MadShield's
repository currently declares GPL-3.0. AGPLv3 has a compatibility provision
for GPLv3, but distribution of the combined application may require conveying
the combined work under AGPLv3. Review the project-level license and source
offer before publishing APKs. This note is a technical attribution, not legal
advice.
