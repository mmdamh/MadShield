#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN="$(tr -d '[:space:]' < "$ROOT/native/openvpn3.pin")"
DEST="$ROOT/native/openvpn3"
OVERLAY="$ROOT/native/openvpn3-overlay/CMakeLists.txt"

[[ "$PIN" =~ ^[0-9a-f]{40}$ ]] || { echo "Invalid OpenVPN 3 pin" >&2; exit 1; }
rm -rf "$DEST"
mkdir -p "$DEST"
git -C "$DEST" init -q
git -C "$DEST" remote add origin https://github.com/OpenVPN/openvpn3.git
git -C "$DEST" fetch -q --depth 1 origin "$PIN"
git -C "$DEST" checkout -q --detach FETCH_HEAD
test "$(git -C "$DEST" rev-parse HEAD)" = "$PIN"

# Keep upstream source pristine except for this deterministic build hook.
if ! grep -Fq 'MADSHIELD_OPENVPN_OVERLAY' "$DEST/CMakeLists.txt"; then
    cat >> "$DEST/CMakeLists.txt" <<'CMAKE'

# MADSHIELD_OPENVPN_OVERLAY: local JNI target; upstream sources remain pinned/unmodified.
if (DEFINED ENV{MADSHIELD_OPENVPN_OVERLAY})
    add_subdirectory("$ENV{MADSHIELD_OPENVPN_OVERLAY}" "${CMAKE_BINARY_DIR}/madshield-openvpn")
endif()
CMAKE
fi

echo "OpenVPN 3 source verified at $PIN"
