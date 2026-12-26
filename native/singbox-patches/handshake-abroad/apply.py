#!/usr/bin/env python3
"""Adds "handshake from abroad" to sing-box's HTTP/3 client (transport/http), used by the experimental MASQUE core.

With MADSHIELD_HANDSHAKE_RELAY set, the QUIC handshake and the CONNECT request go to a local relay of the app (which
sends them through another route), and the connection then migrates to this line. Without the variable nothing changes.
The new code is madshield_handoff.go, beside this script; this script only hooks it in.

Safety: every target text must occur EXACTLY once or the script exits non-zero and the build fails.

usage: apply.py <sing-box source dir> [--with-test]
"""
import sys, pathlib, shutil

here = pathlib.Path(__file__).resolve().parent
root = pathlib.Path(sys.argv[1])
folder = root / "transport" / "http"
f = folder / "client_h3.go"
s = f.read_text()
if "madshield" in s:
    sys.exit("already patched")

edits = [
    ('\tstreams  int\n\trotateAt time.Time\n}\n',
     '\tstreams  int\n\trotateAt time.Time\n\t// MadShield: set while the connection still has to move off the handshake relay\n'
     '\tmadshield *madshieldHandoff\n}\n'),
    ('\trawConn, err := c.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, c.server)\n\tif err == nil {\n',
     '\tvar handoff *madshieldHandoff\n\tvar rawConn net.Conn\n\tvar err error\n'
     '\tif relay := madshieldRelay(); relay != "" {\n'
     '\t\tquicConn, handoff, err = c.madshieldDial(ctx, relay)\n'
     '\t} else if rawConn, err = c.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, c.server); err == nil {\n'),
    ('\tc.conn = &http3Conn{ClientConn: c.transport.NewClientConn(quicConn), streams: 1}\n',
     '\tc.conn = &http3Conn{ClientConn: c.transport.NewClientConn(quicConn), streams: 1, madshield: handoff}\n'),
    ('\t\treturn nil, nil, statusError(response)\n\t}\n\treturn stream, conn, nil\n',
     '\t\treturn nil, nil, statusError(response)\n\t}\n'
     '\tif extendedConnect && conn.madshield != nil {\n'
     '\t\t// MadShield: the server took the tunnel where the handshake came from; now bring the connection here\n'
     '\t\tif err = conn.madshield.move(ctx); err != nil {\n'
     '\t\t\tstream.CancelRead(0)\n\t\t\tstream.Close()\n\t\t\tconn.CloseWithError(0, "")\n\t\t\tc.release(conn, keepSession)\n'
     '\t\t\treturn nil, nil, E.Cause1(ErrHTTP3Unavailable, err)\n'
     '\t\t}\n\t}\n'
     '\treturn stream, conn, nil\n'),
]
for old, new in edits:
    if s.count(old) != 1:
        sys.exit(f"ERROR: expected exactly one match of {old.strip().splitlines()[-1]!r} in {f}, found {s.count(old)}; "
                 "the pinned sing-box changed, re-check this patch")
    s = s.replace(old, new, 1)

f.write_text(s)
shutil.copyfile(here / "madshield_handoff.go", folder / "madshield_handoff.go")
if "--with-test" in sys.argv[2:]:
    shutil.copyfile(here / "madshield_handoff_test.go", folder / "madshield_handoff_test.go")
print("patched", f)
