#!/usr/bin/env python3
"""Apply a deterministic OpenVPN userspace-stack patch to the pinned Aether source."""
from pathlib import Path
import shutil
import sys

root = Path(sys.argv[1]).resolve()
repo_root = Path(__file__).resolve().parents[3]
patch_root = repo_root / "native" / "aether-core-patches" / "openvpn-upstream"

def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"refusing patch: expected one match in {path}, found {count}")
    path.write_text(text.replace(old, new))

lib = root / "aether" / "src" / "lib.rs"
main = root / "aether" / "src" / "main.rs"
netstack = root / "aether" / "src" / "netstack.rs"
module = root / "aether" / "src" / "openvpn_upstream.rs"

if not all(path.is_file() for path in (lib, main, netstack)):
    raise SystemExit("unexpected Aether source layout; refusing to patch")

shutil.copyfile(patch_root / "openvpn_upstream.rs", module)

lib_text = lib.read_text()
if "pub mod openvpn_upstream;" not in lib_text:
    replace_once(lib, "pub mod netstack;\n", "pub mod netstack;\npub mod openvpn_upstream;\n")

replace_once(
    main,
    "    let result = runtime.block_on(aether::run());",
    """    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = if args.first().is_some_and(|arg| arg == "--openvpn-upstream") {
        runtime.block_on(aether::openvpn_upstream::run())
    } else {
        runtime.block_on(aether::run_with(args))
    };""",
)

# Honor the negotiated route families exactly in OpenVPN mode. With an IP
# medium smoltcp does not perform ARP/ND; an unspecified next-hop is valid for
# point-to-point TUNs when OpenVPN did not provide an explicit gateway. Outside
# this mode, preserve Aether's original WARP route heuristic.
replace_once(
    netstack,
    """        let o = ip.octets();
        let host = if o[3] == 1 { 2 } else { 1 };
        let gw = Ipv4Address::new(o[0], o[1], o[2], host);
        let _ = iface.routes_mut().add_default_ipv4_route(gw);""",
    """        if let Ok(enabled) = std::env::var("AETHER_OPENVPN_DEFAULT4") {
            if enabled == "1" {
                let gw = std::env::var("AETHER_OPENVPN_GATEWAY4")
                    .ok()
                    .and_then(|value| value.parse::<Ipv4Addr>().ok())
                    .map(Ipv4Address::from)
                    .unwrap_or_else(|| Ipv4Address::new(0, 0, 0, 0));
                let _ = iface.routes_mut().add_default_ipv4_route(gw);
            }
        } else {
            let o = ip.octets();
            let host = if o[3] == 1 { 2 } else { 1 };
            let gw = Ipv4Address::new(o[0], o[1], o[2], host);
            let _ = iface.routes_mut().add_default_ipv4_route(gw);
        }""",
)

replace_once(
    netstack,
    """        let mut o = ip.octets();
        o[15] = if o[15] == 1 { 2 } else { 1 };
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::from(o));""",
    """        if let Ok(enabled) = std::env::var("AETHER_OPENVPN_DEFAULT6") {
            if enabled == "1" {
                let gw = std::env::var("AETHER_OPENVPN_GATEWAY6")
                    .ok()
                    .and_then(|value| value.parse::<Ipv6Addr>().ok())
                    .map(Ipv6Address::from)
                    .unwrap_or_else(|| Ipv6Address::from([0; 16]));
                let _ = iface.routes_mut().add_default_ipv6_route(gw);
            }
        } else {
            let mut o = ip.octets();
            o[15] = if o[15] == 1 { 2 } else { 1 };
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::from(o));
        }""",
)

print("OpenVPN userspace-stack patch applied to pinned Aether source")
