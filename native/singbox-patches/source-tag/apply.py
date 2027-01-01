#!/usr/bin/env python3
"""Lets the SOCKS outbound tell the app's front whose connection each SOCKS session is.

Why: the Connections page shows which app opened a connection. With the sing-box TUN engine the front only sees
sing-box's own loopback socket, so the app's address pair (what Android needs to name the owner) has to come from
sing-box. The same as native/hev-patches/0001-source-tag.patch does for hev, in the same format (core/FlowTag.kt):
    SOCKS5 username "ms1|t|<source ip>|<source port>|<destination ip>|<destination port>"  (t = TCP, u = UDP), password "-".
The destination is the address the app really dialed: with fakeip that is the fake address, not the name.

Behaviour: only when the environment variable MADSHIELD_SOURCE_TAG is "1" (the app sets it only while its own front
is the SOCKS server), the outbound is SOCKS5 and no login of its own is configured. Otherwise nothing changes.
A flow without a numeric source or destination goes out untagged.

Safety: every target text must occur EXACTLY as often as expected or the script exits non-zero and the build fails.

usage: apply.py <sing-box source dir>
"""
import sys, pathlib

root = pathlib.Path(sys.argv[1])
target = root / "protocol" / "socks" / "outbound.go"
s = target.read_text()
if "madshield" in s:
    sys.exit("already patched")

def replace(text, old, new, count=1):
    found = text.count(old)
    if found != count:
        sys.exit(f"ERROR: expected {count} match(es) of {old!r} in {target}, found {found}; the pinned sing-box changed, re-check this patch")
    return text.replace(old, new)

# Remember what a per-connection client needs.
s = replace(s, "\t\tresolve:   version == socks.Version4,\n\t}\n",
    "\t\tresolve:   version == socks.Version4,\n\t}\n"
    "\t// MadShield: see native/singbox-patches/source-tag/apply.py.\n"
    "\tif madshieldTagging(version, options.Username) {\n"
    "\t\toutbound.madshieldDialer = outboundDialer\n"
    "\t\toutbound.madshieldServer = options.ServerOptions.Build()\n"
    "\t}\n")
s = replace(s, "\tuotClient *uot.Client\n}\n",
    "\tuotClient *uot.Client\n"
    "\tmadshieldDialer N.Dialer // MadShield: set only when flows are tagged\n"
    "\tmadshieldServer M.Socksaddr\n}\n")

# The client is chosen from the flow's metadata BEFORE ExtendContext below overwrites the destination in its copy.
s = replace(s, "func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {\n",
    "func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {\n"
    "\tclient := h.madshieldClient(ctx, network, destination) // MadShield\n")
s = replace(s, "func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {\n",
    "func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {\n"
    "\tclient := h.madshieldClient(ctx, N.NetworkUDP, destination) // MadShield\n")
s = replace(s, "N.DialSerial(ctx, h.client, network,", "N.DialSerial(ctx, client, network,")
s = replace(s, "return h.client.DialContext(ctx, network, destination)", "return client.DialContext(ctx, network, destination)")
s = replace(s, "N.ListenSerial(ctx, h.client, destination,", "N.ListenSerial(ctx, client, destination,")
s = replace(s, "return h.client.ListenPacket(ctx, destination)", "return client.ListenPacket(ctx, destination)")
target.write_text(s)

GO = '''package socks

import (
	"context"
	"os"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// MadShield: see native/singbox-patches/source-tag/apply.py.
func madshieldTagging(version socks.Version, username string) bool {
	return os.Getenv("MADSHIELD_SOURCE_TAG") == "1" && version == socks.Version5 && username == ""
}

// madshieldClient is the SOCKS client for one flow: h.client, or one that logs in with the flow's tag.
func (h *Outbound) madshieldClient(ctx context.Context, network string, destination M.Socksaddr) *socks.Client {
	if h.madshieldDialer == nil {
		return h.client
	}
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		return h.client
	}
	target := metadata.OriginDestination // the fake address the app dialed
	if !target.IsValid() {
		target = destination
	}
	source := metadata.Source
	if !source.Addr.IsValid() || !target.Addr.IsValid() {
		return h.client
	}
	kind := "t"
	if N.NetworkName(network) == N.NetworkUDP {
		kind = "u"
	}
	tag := "ms1|" + kind + "|" + source.Addr.Unmap().String() + "|" + strconv.Itoa(int(source.Port)) +
		"|" + target.Addr.Unmap().String() + "|" + strconv.Itoa(int(target.Port))
	return socks.NewClient(h.madshieldDialer, h.madshieldServer, socks.Version5, tag, "-")
}
'''
(root / "protocol" / "socks" / "madshield_tag.go").write_text(GO)
print("patched", target, "and added madshield_tag.go")
