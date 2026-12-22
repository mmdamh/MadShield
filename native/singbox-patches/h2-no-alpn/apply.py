#!/usr/bin/env python3
"""Lets an HTTP client that may only speak HTTP/2 carry on when the server picks no ALPN protocol
(transport/http/client_h2.go).

Why: sing-box treats a TLS handshake without a negotiated "h2" as "no HTTP/2 here". The HTTP/2 flavour of the edge the
experimental MASQUE core talks to does not always pick an ALPN protocol, so the tunnel would never open. With version
fallback switched off there is nothing to fall back to: HTTP/2 is the only thing that can work, so it is tried. A server
that picks another protocol is still refused, and nothing changes for clients that are allowed to fall back.

Safety: the target text must occur EXACTLY once or the script exits non-zero and the build fails.

usage: apply.py <sing-box source dir>
"""
import sys, pathlib

root = pathlib.Path(sys.argv[1])
f = root / "transport" / "http" / "client_h2.go"
s = f.read_text()
if "MadShield: no ALPN" in s:
    sys.exit("already patched")
old = '\tif conn.ConnectionState().NegotiatedProtocol != "h2" {\n'
new = ('\t// MadShield: no ALPN picked and no other version allowed means HTTP/2 (native/singbox-patches/h2-no-alpn)\n'
       '\tif negotiated := conn.ConnectionState().NegotiatedProtocol; negotiated != "h2" && !(negotiated == "" && c.disableVersionFallback) {\n')
if s.count(old) != 1:
    sys.exit(f"ERROR: expected exactly one match in {f}, found {s.count(old)}; the pinned sing-box changed, re-check this patch")
f.write_text(s.replace(old, new, 1))
print("patched", f)
