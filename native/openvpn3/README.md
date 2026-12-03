# OpenVPN 3 Core integration

The official OpenVPN 3 source is fetched by `scripts/fetch-openvpn3.sh` at the exact
commit in `native/openvpn3.pin`. Do not edit the fetched source or replace it with
an unreviewed fork.

## Current native boundary

`app/src/main/cpp/openvpn3_jni.cpp` wraps the official `ClientAPI::OpenVPNClient`.
Its `TunBuilderBase` implementation creates a private `AF_UNIX/SOCK_DGRAM`
socketpair. OpenVPN owns one endpoint; the other is exposed as a duplicated packet
FD for a future userspace IP stack.

This is deliberately NOT the Android `VpnService` TUN FD. The Android service
remains the only system VPN owner. The OpenVPN socket-protection callback delegates
to the existing `VpnService.protect(fd)` API to keep the OpenVPN transport socket
outside the system VPN route and prevent recursion.

## Not yet an enabled feature

The packet endpoint is not itself a TCP/IP stack. No engine is allowed to use this
upstream until all of the following are implemented and tested:

1. A userspace IP stack consumes and produces complete IPv4/IPv6 packets on the
   packet FD, including TCP, UDP, DNS, MTU and fragmentation handling.
2. Engine-specific dialers route their outbound sockets through that stack. A
   generic SOCKS setting or sharing the Android TUN FD is not equivalent.
3. The route is fail-closed and verified with packet captures / DNS leak tests.

The Kotlin API is a low-level integration boundary and is not wired into the
connection UI or service yet. Do not report a successful connection based solely
on OpenVPN's CONNECTED event; require the engine-side end-to-end probe.

## Licensing

OpenVPN 3 files carry their own SPDX licensing notices. Review the pinned
upstream `LICENSE.md` and preserve all notices when distributing the binary.
