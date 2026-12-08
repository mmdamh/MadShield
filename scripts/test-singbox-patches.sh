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

# wireguard-go patch (update58): applies once to the module version named in go.mod, refuses a second run.
wg="$(grep -E 'github.com/sagernet/wireguard-go ' "$sb/go.mod" | head -1 | awk '{print $2}' || true)"
if [ -n "$wg" ]; then
  ver_sha="${wg##*-}"
  mkdir "$work/wg"; git -C "$work/wg" init -q
  # the go.mod version carries only a 12-character commit id, which git cannot fetch directly: take the recent history of its dev branch
  git -C "$work/wg" fetch -q --shallow-since="$(date -u -d '90 days ago' +%Y-%m-%d)" https://github.com/SagerNet/wireguard-go dev
  git -C "$work/wg" checkout -q "$ver_sha"
  python3 "$ROOT/native/singbox-patches/wireguard-segment/apply.py" "$work/wg"
  grep -q "MaxSegmentSize                = 1600" "$work/wg/device/queueconstants_default.go"
  if python3 "$ROOT/native/singbox-patches/wireguard-segment/apply.py" "$work/wg" 2>/dev/null; then echo "FAIL: wireguard patch ran twice"; exit 1; fi
  echo "OK: wireguard-go patch applies once and refuses a second run"
fi
if [ -n "${GO:-}" ]; then
  (cd "$sb" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 "$GO" vet -tags "badlinkname,tfogo_checklinkname0" ./protocol/tun/ && echo "OK: protocol/tun compiles for linux/arm64")
fi
