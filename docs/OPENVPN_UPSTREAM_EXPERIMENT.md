# Experimental OpenVPN upstream transport — design boundary

Status: **foundation only; not a usable OpenVPN connection yet**.

This experiment adds conservative .ovpn preflight validation without changing the existing VPN service, engine startup order, routing, or user settings. It does not bundle an OpenVPN implementation or pretend that parsing a profile establishes a tunnel.

## Intended packet path

Physical Wi-Fi network → OpenVPN control/data sockets bound to the physical network → OpenVPN userspace tunnel adapter → MadShield downstream engine sockets → Foxy / WARP / Psiphon / Tor / custom chain → Internet.

MadShield's existing AetherVpnService must remain the only Android VpnService. Do not launch OpenVPN Connect or add a second Android VPN service.

## Required native integration before enabling the feature

1. Select and pin a maintained OpenVPN 3 Core (or another explicitly licensed userspace implementation) and document its Android/JNI API, ABI, licensing, and update process.
2. Determine how the core exports decrypted IP packets. The integration must bridge those packets to MadShield's existing packet/TUN architecture; sharing one TUN file descriptor between unrelated readers is not a valid design.
3. Bind/protect OpenVPN sockets to the underlying physical Wi-Fi network so its own packets cannot recurse into MadShield.
4. Route all downstream engine sockets through the OpenVPN packet path. A SOCKS detour alone is insufficient unless the OpenVPN adapter actually exposes a compatible local proxy.
5. Keep DNS bootstrap for the OpenVPN remote on the physical network; prevent downstream DNS from escaping that path.
6. On OpenVPN loss, block downstream traffic immediately. Never fall back to direct Wi-Fi. Recover OpenVPN first, then restart/release downstream engines.
7. Preserve IPv4/IPv6 policy, MTU/fragmentation handling, Android lockdown behavior, network handover, and process-death recovery.

## Profile handling

- OpenVpnProfileParser is a conservative preflight only. The native OpenVPN parser remains authoritative.
- Import via Android document picker using a content URI; do not assume a filesystem path.
- Keep the original profile and credentials in Keystore-backed encrypted storage. Do not put profile text, private keys, auth passwords, or certificate bodies in logs, backups, crash reports, or plain preferences.
- Do not silently discard unsupported directives. Reject and explain them.
- Remote DNS resolution must happen against the physical network before the tunnel is marked ready.

## Connection state contract

The future coordinator should expose DISABLED → VALIDATING → STARTING → CONNECTED, with FAILED and STOPPING transitions. Downstream startup is allowed only in CONNECTED. A lost OpenVPN transport must synchronously close the downstream egress gate before asynchronous recovery begins.

## Explicit non-goals of this commit

- No new VpnService.
- No change to existing Foxy/WARP/Psiphon/Tor startup.
- No UI toggle that implies a working tunnel.
- No native OpenVPN binary or JNI bridge yet.
- No claim of successful end-to-end routing until packet-path and leak tests run on a device.
