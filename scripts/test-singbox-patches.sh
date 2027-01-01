#!/usr/bin/env bash
# Checks the sing-box patches against the pinned sources: both apply, a second run refuses, and a drifted tree is
# refused. Needs git and python3; with GO=<go binary> it also compiles the patched tun package for linux/arm64.
# usage: scripts/test-singbox-patches.sh [path to a sing-box checkout at native/singbox-tun.pin]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if [ $# -ge 1 ]; then
  cp -r "$1" "$work/sb"
else
  pin="$(tr -d '[:space:]' < "$ROOT/native/singbox-tun.pin")"
  mkdir "$work/sb"; git -C "$work/sb" init -q
  git -C "$work/sb" fetch -q --depth 1 https://github.com/SagerNet/sing-box "$pin"
  git -C "$work/sb" checkout -q FETCH_HEAD
fi
sb="$work/sb"
python3 "$ROOT/native/singbox-patches/no-netlink/apply.py" "$sb"
python3 "$ROOT/native/singbox-patches/tun-fd/apply.py" "$sb"
grep -q "madshieldOpenTun(&tunOptions)" "$sb/protocol/tun/inbound.go"
if python3 "$ROOT/native/singbox-patches/tun-fd/apply.py" "$sb" 2>/dev/null; then echo "FAIL: second run was accepted"; exit 1; fi
cp -r "$sb" "$work/drift"
sed -i 's/madshieldOpenTun(&tunOptions)/tun.New(tunOptions)/; s/tun.New(tunOptions)/tun.NewX(tunOptions)/' "$work/drift/protocol/tun/inbound.go"
rm -f "$work/drift/protocol/tun/madshield_fd_"*.go
if python3 "$ROOT/native/singbox-patches/tun-fd/apply.py" "$work/drift" 2>/dev/null; then echo "FAIL: a drifted tree was accepted"; exit 1; fi
echo "OK: patches apply once and refuse drift"

# source-tag (TUN engine): applies once, refuses a second run and a drifted tree.
cp -r "$sb" "$work/drift4"
python3 "$ROOT/native/singbox-patches/source-tag/apply.py" "$sb"
grep -q "client.DialContext(ctx, network, destination)" "$sb/protocol/socks/outbound.go"
if python3 "$ROOT/native/singbox-patches/source-tag/apply.py" "$sb" 2>/dev/null; then echo "FAIL: second run was accepted"; exit 1; fi
sed -i 's/return h.client.DialContext(ctx, network, destination)/return h.client.DialContext(ctx, "x", destination)/' "$work/drift4/protocol/socks/outbound.go"
if python3 "$ROOT/native/singbox-patches/source-tag/apply.py" "$work/drift4" 2>/dev/null; then echo "FAIL: a drifted tree was accepted"; exit 1; fi
echo "OK: source-tag patch applies once and refuses drift"

# h2-no-alpn (experimental MASQUE core): applies once, refuses a second run and a drifted tree.
python3 "$ROOT/native/singbox-patches/h2-no-alpn/apply.py" "$sb"
grep -q 'negotiated == "" && c.disableVersionFallback' "$sb/transport/http/client_h2.go"
if python3 "$ROOT/native/singbox-patches/h2-no-alpn/apply.py" "$sb" 2>/dev/null; then echo "FAIL: second run was accepted"; exit 1; fi
cp -r "$sb" "$work/drift2"
sed -i 's/.*MadShield: no ALPN.*//; s/negotiated != "h2"/negotiated != "h9"/' "$work/drift2/transport/http/client_h2.go"
if python3 "$ROOT/native/singbox-patches/h2-no-alpn/apply.py" "$work/drift2" 2>/dev/null; then echo "FAIL: a drifted tree was accepted"; exit 1; fi
echo "OK: h2-no-alpn patch applies once and refuses drift"

# handshake-abroad (experimental MASQUE core): applies once, refuses a second run and a drifted tree.
cp -r "$sb" "$work/drift3"
python3 "$ROOT/native/singbox-patches/handshake-abroad/apply.py" "$sb"
grep -q "c.madshieldDial(ctx, relay)" "$sb/transport/http/client_h3.go"
if python3 "$ROOT/native/singbox-patches/handshake-abroad/apply.py" "$sb" 2>/dev/null; then echo "FAIL: second run was accepted"; exit 1; fi
sed -i 's/return stream, conn, nil/return stream, conn, error(nil)/' "$work/drift3/transport/http/client_h3.go"
if python3 "$ROOT/native/singbox-patches/handshake-abroad/apply.py" "$work/drift3" 2>/dev/null; then echo "FAIL: a drifted tree was accepted"; exit 1; fi
echo "OK: handshake-abroad patch applies once and refuses drift"

# wireguard-go patch (update58): applies once to the module version named in go.mod, refuses a second run.
wg="$(grep -E 'github.com/sagernet/wireguard-go ' "$sb/go.mod" | head -1 | awk '{print $2}' || true)"
if [ -n "$wg" ]; then
  # Take the module zip from the Go module proxy: the same source the build gets with "go mod download", and it stays
  # available when the upstream branch is rewritten (its dev branch was, which made a git fetch of this commit fail).
  curl -fsSL --retry 3 -o "$work/wg.zip" "https://proxy.golang.org/github.com/sagernet/wireguard-go/@v/$wg.zip"
  python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$work/wg.zip" "$work/wgzip"
  mv "$work/wgzip/github.com/sagernet/wireguard-go@$wg" "$work/wg"
  python3 "$ROOT/native/singbox-patches/wireguard-segment/apply.py" "$work/wg"
  grep -q "MaxSegmentSize                = 1600" "$work/wg/device/queueconstants_default.go"
  if python3 "$ROOT/native/singbox-patches/wireguard-segment/apply.py" "$work/wg" 2>/dev/null; then echo "FAIL: wireguard patch ran twice"; exit 1; fi
  echo "OK: wireguard-go patch applies once and refuses a second run"
fi
if [ -n "${GO:-}" ]; then
  (cd "$sb" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$GO" vet -tags "badlinkname,tfogo_checklinkname0" ./protocol/tun/ ./protocol/socks/ && echo "OK: protocol/tun and protocol/socks compile for linux/arm64")
fi
