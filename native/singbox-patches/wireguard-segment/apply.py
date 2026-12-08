#!/usr/bin/env python3
"""Shrinks wireguard-go's per-packet buffer (device/queueconstants_*.go) for the sing-box chain binary.

Why: the pinned SagerNet wireguard-go sizes every packet buffer for the largest possible UDP datagram
(MaxSegmentSize = 65535, about 64 KiB per packet). In sing-box the WireGuard bind and the TUN side both hand over ONE packet
at a time (BatchSize() == 1), so each packet costs a ~64 KiB slab and the 1024-deep queues can hold tens of MiB.
Under the app's GOMEMLIMIT the Go GC then runs far more often than the traffic needs. This app's packets are at most about
1232 bytes (WireGuard MTU 1280 inside WARP), so 1600 is plenty: MaxContentSize = 1600 - 32 - 8 = 1560 > 1500.
The same fork already uses 1700 for iOS. Only the chain binary is built with this (not the TUN engine).

Safety: each target text must occur EXACTLY once in each file, otherwise nothing is changed and the exit code is non-zero.

usage: apply.py <wireguard-go source dir>
"""
import sys
from pathlib import Path

OLD = "MaxSegmentSize                = (1 << 16) - 1 // largest possible UDP datagram"
NEW = "MaxSegmentSize                = 1600 // MadShield: packets here are <= ~1232 bytes, see native/singbox-patches/wireguard-segment"
FILES = ("queueconstants_default.go", "queueconstants_android.go")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    base = Path(sys.argv[1]) / "device"
    texts = {}
    for name in FILES:
        f = base / name
        s = f.read_text(encoding="utf-8")
        if "MadShield: packets here" in s:
            print(f"ERROR: {f} is already patched")
            return 1
        n = s.count(OLD)
        if n != 1:
            print(f"ERROR: expected the MaxSegmentSize line exactly once in {f}, found {n}. "
                  "The pinned wireguard-go changed: review the patch by hand.")
            return 1
        texts[f] = s
    for f, s in texts.items():
        f.write_text(s.replace(OLD, NEW), encoding="utf-8")
        print(f"patched {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
