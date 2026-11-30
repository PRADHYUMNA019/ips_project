#!/usr/bin/env python3
"""tests/test_linux_preflight.py — Mocked V1 unit tests for scripts/linux_preflight.py (Prompt 10 §8.2)."""

from __future__ import annotations

from scripts.linux_preflight import evaluate_preflight, parse_kernel_major_minor


def test_parse_kernel_major_minor():
    assert parse_kernel_major_minor("6.8.0-45-generic") == (6, 8)
    assert parse_kernel_major_minor("5.15.0-122-generic") == (5, 15)
    assert parse_kernel_major_minor("10.0.22631") == (10, 0)
    assert parse_kernel_major_minor("invalid") == (0, 0)


def test_preflight_ready_on_valid_ubuntu_vm_mock():
    probe = {
        "system": "Linux",
        "release": "6.8.0-48-generic",
        "proc_version": "Linux version 6.8.0-48-generic (buildd@lcy02-amd64-010)",
        "btf_exists": True,
        "headers_exist": True,
        "has_bpftool": True,
        "has_ip": True,
        "bcc_import_ok": True,
        "memlock_bytes": -1,
        "ram_gib": 6.0,
        "free_disk_gib": 85.0,
        "is_root": True,
        "veth_ok": True,
        "veth_detail": "veth created and xdpgeneric flag accepted",
    }
    res = evaluate_preflight(probe)
    assert res["ready"] is True
    assert res["status_str"] == "READY"
    assert res["failed_reasons"] == []


def test_preflight_rejects_unsupported_wsl2_old_kernel_and_missing_deps():
    # Case 1: Unsupported WSL2 kernel must be rejected
    wsl_probe = {
        "system": "Linux",
        "release": "5.15.153.1-microsoft-standard",
        "proc_version": "Linux version 5.15.153.1-microsoft-standard (unsupported WSL2)",
        "btf_exists": False,
        "headers_exist": False,
        "has_bpftool": False,
        "has_ip": True,
        "bcc_import_ok": False,
        "memlock_bytes": 65536,
        "ram_gib": 8.0,
        "free_disk_gib": 50.0,
        "is_root": True,
        "veth_ok": False,
        "veth_detail": "xdpgeneric rejected",
    }
    res_wsl = evaluate_preflight(wsl_probe)
    assert res_wsl["ready"] is False
    assert res_wsl["status_str"] == "NOT READY"
    assert any("os_native_linux" in r for r in res_wsl["failed_reasons"])
    assert any("btf_vmlinux" in r for r in res_wsl["failed_reasons"])
    assert any("bcc_python" in r for r in res_wsl["failed_reasons"])

    # Case 2: Old kernel < 5.15 and insufficient disk/RAM/non-root
    old_probe = {
        "system": "Linux",
        "release": "5.4.0-150-generic",
        "proc_version": "Linux version 5.4.0-150-generic",
        "btf_exists": True,
        "headers_exist": True,
        "has_bpftool": True,
        "has_ip": True,
        "bcc_import_ok": True,
        "memlock_bytes": 16384,
        "ram_gib": 2.0,
        "free_disk_gib": 8.0,
        "is_root": False,
        "veth_ok": None,
        "veth_detail": "skipped",
    }
    res_old = evaluate_preflight(old_probe)
    assert res_old["ready"] is False
    failed_names = {c["name"] for c in res_old["checks"] if not c["passed"]}
    assert {"kernel_version", "memlock", "resources", "root_and_veth_xdp"}.issubset(failed_names)
