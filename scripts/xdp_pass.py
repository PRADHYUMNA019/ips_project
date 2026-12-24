#!/usr/bin/env python3
"""Attach a do-nothing XDP program to the gateway interfaces (baseline for the cost of generic XDP itself).

sudo python3 scripts/xdp_pass.py --ready-file /tmp/ready   # detaches on SIGTERM / Ctrl-C
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading

PROGRAM = """
#include <uapi/linux/bpf.h>
int xdp_pass_prog(struct xdp_md *ctx) { return XDP_PASS; }
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dev", action="append", default=None)
    ap.add_argument("--ready-file")
    args = ap.parse_args()
    devs = args.dev or ["v-lan-gw", "v-wan-gw"]

    from bcc import BPF

    bpf = BPF(text=PROGRAM)
    fn = bpf.load_func("xdp_pass_prog", BPF.XDP)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    attached = []
    try:
        for dev in devs:
            # same attach order as the engine: native first, generic as fallback
            try:
                bpf.attach_xdp(dev, fn, 0)
                attached.append((dev, 0))
            except Exception:
                bpf.attach_xdp(dev, fn, BPF.XDP_FLAGS_SKB_MODE)
                attached.append((dev, BPF.XDP_FLAGS_SKB_MODE))
        print(f"[*] XDP_PASS attached: {attached}", flush=True)
        if args.ready_file:
            with open(args.ready_file, "w", encoding="utf-8") as f:
                f.write("ready\n")
        stop.wait()
    finally:
        for dev, flags in attached:
            bpf.remove_xdp(dev, flags)
    return 0


if __name__ == "__main__":
    sys.exit(main())
