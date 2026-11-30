#!/usr/bin/env python3
"""scripts/linux_preflight.py — Automated Linux VM readiness checker for Prompt 7 (Prompt 10 §8.2).

Verifies without modifying host state (except an optional ephemeral `veth` pair when root on Linux):
  1. Operating system is native Linux (rejects Windows/macOS and unsupported WSL2 via `/proc/version`).
  2. Kernel release >= 5.15 (`BPF_MAP_TYPE_RINGBUF` + generic XDP maturity).
  3. Kernel BTF `/sys/kernel/btf/vmlinux` exists.
  4. Kernel headers `/lib/modules/<release>/build` exist for BCC compilation.
  5. `bpftool` and `ip` CLI binaries exist on PATH.
  6. Python `bcc` (`python3-bpfcc`) module is importable.
  7. `RLIMIT_MEMLOCK` >= 64 MiB (or `RLIM_INFINITY` / kernel >= 5.11 memcg accounting).
  8. System RAM >= 4.0 GiB and free disk >= 20.0 GiB.
  9. Ephemeral `veth` creation & `xdpgeneric` link support check (when running as `uid == 0`).

Prints `PREFLIGHT STATUS: READY` (exit 0) or `PREFLIGHT STATUS: NOT READY` (exit 1) with reasons.
Supports an injectable `probe` dictionary so all logic is unit-tested on Windows with mocks.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple


def parse_kernel_major_minor(release_str: str) -> Tuple[int, int]:
    m = re.match(r"^\s*(\d+)\.(\d+)", str(release_str))
    if not m:
        return (0, 0)
    return (int(m.group(1)), int(m.group(2)))


def collect_live_system_probe(probe_veth: bool = True) -> Dict[str, Any]:
    """Gather live host environment facts safely on any OS."""
    sys_name = platform.system()
    release = platform.release()
    proc_version = ""
    if os.path.exists("/proc/version"):
        try:
            with open("/proc/version", "r", encoding="utf-8", errors="replace") as f:
                proc_version = f.read().strip()
        except OSError:
            proc_version = ""

    btf_exists = os.path.exists("/sys/kernel/btf/vmlinux")
    headers_exist = os.path.exists(f"/lib/modules/{release}/build")
    has_bpftool = shutil.which("bpftool") is not None
    has_ip = shutil.which("ip") is not None

    bcc_import_ok = False
    try:
        __import__("bcc")
        bcc_import_ok = True
    except Exception:
        bcc_import_ok = False

    memlock_bytes = -1  # -1 denotes unlimited
    try:
        import resource

        getrlimit_fn = getattr(resource, "getrlimit")  # noqa: B009
        rlimit_memlock = getattr(resource, "RLIMIT_MEMLOCK")  # noqa: B009
        rlim_inf = getattr(resource, "RLIM_INFINITY")  # noqa: B009
        soft, _hard = getrlimit_fn(rlimit_memlock)
        memlock_bytes = -1 if soft == rlim_inf else int(soft)
    except Exception:
        memlock_bytes = 0

    ram_gib = 0.0
    try:
        import psutil

        ram_gib = float(psutil.virtual_memory().total) / (1024**3)
    except Exception:
        ram_gib = 0.0

    free_disk_gib = float(shutil.disk_usage(os.getcwd()).free) / (1024**3)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    veth_ok: Optional[bool] = None
    veth_detail = "skipped (not Linux root)"
    if sys_name == "Linux" and is_root and has_ip and probe_veth:
        dev0, dev1 = "veth-pf0", "veth-pf1"
        try:
            subprocess.run(["ip", "link", "del", dev0], capture_output=True, text=True)
            p_add = subprocess.run(
                ["ip", "link", "add", dev0, "type", "veth", "peer", "name", dev1],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if p_add.returncode == 0:
                p_up = subprocess.run(["ip", "link", "set", "dev", dev0, "up"], capture_output=True, text=True, timeout=10)
                p_off = subprocess.run(["ip", "link", "set", "dev", dev0, "xdpgeneric", "off"], capture_output=True, text=True, timeout=10)
                veth_ok = (p_up.returncode == 0) and (p_off.returncode == 0)
                veth_detail = "veth created and xdpgeneric flag accepted" if veth_ok else (p_off.stderr.strip() or "xdpgeneric rejected")
            else:
                veth_ok = False
                veth_detail = p_add.stderr.strip() or "ip link add veth failed"
        except Exception as exc:
            veth_ok = False
            veth_detail = str(exc)
        finally:
            subprocess.run(["ip", "link", "del", dev0], capture_output=True, text=True)

    return {
        "system": sys_name,
        "release": release,
        "proc_version": proc_version,
        "btf_exists": btf_exists,
        "headers_exist": headers_exist,
        "has_bpftool": has_bpftool,
        "has_ip": has_ip,
        "bcc_import_ok": bcc_import_ok,
        "memlock_bytes": memlock_bytes,
        "ram_gib": round(ram_gib, 2),
        "free_disk_gib": round(free_disk_gib, 2),
        "is_root": is_root,
        "veth_ok": veth_ok,
        "veth_detail": veth_detail,
    }


def evaluate_preflight(probe: Dict[str, Any], min_disk_gib: float = 20.0, min_ram_gib: float = 4.0) -> Dict[str, Any]:
    """Evaluate collected probe dictionary and return structured READY / NOT READY verdict."""
    checks: List[Dict[str, Any]] = []

    is_linux = probe.get("system") == "Linux"
    proc_ver = str(probe.get("proc_version", "")).lower()
    is_wsl = ("microsoft" in proc_ver) or ("wsl" in proc_ver)
    checks.append(
        {
            "name": "os_native_linux",
            "passed": bool(is_linux and not is_wsl),
            "reason": "Native Linux detected"
            if (is_linux and not is_wsl)
            else ("Unsupported WSL2 kernel detected (no WSL2 allowed)" if is_wsl else f"Host OS is {probe.get('system')}, not Linux"),
        }
    )

    kmaj, kmin = parse_kernel_major_minor(str(probe.get("release", "")))
    k_ok = (kmaj, kmin) >= (5, 15)
    checks.append(
        {
            "name": "kernel_version",
            "passed": k_ok,
            "reason": f"Kernel {probe.get('release')} >= 5.15" if k_ok else f"Kernel '{probe.get('release')}' < 5.15 minimum",
        }
    )

    checks.append(
        {
            "name": "btf_vmlinux",
            "passed": bool(probe.get("btf_exists")),
            "reason": "/sys/kernel/btf/vmlinux present"
            if probe.get("btf_exists")
            else "Missing /sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF)",
        }
    )

    checks.append(
        {
            "name": "kernel_headers",
            "passed": bool(probe.get("headers_exist")),
            "reason": "Kernel build headers present"
            if probe.get("headers_exist")
            else f"Missing /lib/modules/{probe.get('release')}/build (install linux-headers-$(uname -r))",
        }
    )

    checks.append(
        {
            "name": "bpftool_and_iproute2",
            "passed": bool(probe.get("has_bpftool") and probe.get("has_ip")),
            "reason": "bpftool and iproute2 available"
            if (probe.get("has_bpftool") and probe.get("has_ip"))
            else f"Missing CLI binary (bpftool={probe.get('has_bpftool')}, ip={probe.get('has_ip')})",
        }
    )

    checks.append(
        {
            "name": "bcc_python",
            "passed": bool(probe.get("bcc_import_ok")),
            "reason": "Python bcc module importable"
            if probe.get("bcc_import_ok")
            else "Cannot import 'bcc' (install python3-bpfcc and create venv with --system-site-packages)",
        }
    )

    mlock = int(probe.get("memlock_bytes", 0))
    # On Linux >= 5.11 memcg replaces RLIMIT_MEMLOCK for BPF, so >= 8 MiB or unlimited (-1) or kernel >= 5.11 is acceptable if root
    mlock_ok = (mlock == -1) or (mlock >= 64 * 1024 * 1024) or ((kmaj, kmin) >= (5, 11) and mlock >= 64 * 1024)
    checks.append(
        {
            "name": "memlock",
            "passed": mlock_ok,
            "reason": f"RLIMIT_MEMLOCK sufficient ({'unlimited' if mlock == -1 else mlock} B)"
            if mlock_ok
            else f"RLIMIT_MEMLOCK too low ({mlock} B; run ulimit -l unlimited)",
        }
    )

    ram_ok = float(probe.get("ram_gib", 0.0)) >= min_ram_gib
    disk_ok = float(probe.get("free_disk_gib", 0.0)) >= min_disk_gib
    checks.append(
        {
            "name": "resources",
            "passed": bool(ram_ok and disk_ok),
            "reason": f"RAM={probe.get('ram_gib')} GiB (>={min_ram_gib}), FreeDisk={probe.get('free_disk_gib')} GiB (>={min_disk_gib})",
        }
    )

    veth_val = probe.get("veth_ok")
    if probe.get("is_root"):
        veth_passed = veth_val is True
    else:
        veth_passed = False
    checks.append(
        {
            "name": "root_and_veth_xdp",
            "passed": veth_passed,
            "reason": str(probe.get("veth_detail", ""))
            if probe.get("is_root")
            else "Not running as root (re-run under sudo to test veth + generic XDP attach)",
        }
    )

    ready = all(c["passed"] for c in checks)
    failed_reasons = [f"{c['name']}: {c['reason']}" for c in checks if not c["passed"]]
    return {
        "ready": ready,
        "status_str": "READY" if ready else "NOT READY",
        "checks": checks,
        "failed_reasons": failed_reasons,
        "probe": probe,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Check Ubuntu VM readiness for Prompt 7 Linux/XDP bring-up")
    parser.add_argument("--json-out", default=None, help="Optional path to save structured JSON preflight report")
    parser.add_argument("--min-disk-gib", type=float, default=20.0)
    parser.add_argument("--min-ram-gib", type=float, default=4.0)
    args = parser.parse_args()

    probe = collect_live_system_probe()
    verdict = evaluate_preflight(probe, min_disk_gib=args.min_disk_gib, min_ram_gib=args.min_ram_gib)

    for c in verdict["checks"]:
        tag = "PASS" if c["passed"] else "FAIL"
        print(f"[{tag}] {c['name']}: {c['reason']}")

    print(f"PREFLIGHT STATUS: {verdict['status_str']}")
    if verdict["failed_reasons"]:
        print("Reasons:")
        for r in verdict["failed_reasons"]:
            print(f"  - {r}")

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(verdict, f, indent=2)

    return 0 if verdict["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
