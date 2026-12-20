#!/usr/bin/env python3
"""datasets/download_trackb.py — Resumable, SHA-256-logged downloader for Track B datasets (Prompt 13 B1).

Downloads official processed flow CSVs/binetflows only (never raw 220 GB pcaps):
- CSE-CIC-IDS2018 (9 non-Thuesday daily CSVs from AWS S3 anonymous HTTPS, ~2.83 GB)
- CTU-13 (6 distinct botnet-family .binetflow files from CTU Prague Stratosphere, ~556 MB)

Enforces:
- Strict HTTPS scheme validation (Bandit B310).
- Disk free-space gate (>= 3x total planned download size).
- Total download cap (<= 10 GB per Prompt 13 Rule R6).
- Writes SHA-256 digests and exact byte sizes to demo/evidence/track_b/download_manifest.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
MAX_TOTAL_BYTES = 10 * 1024 * 1024 * 1024  # 10 GiB Prompt 13 R6 cap

CIC_S3_BASE = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/"
CIC_FILES: list[tuple[str, str]] = [
    ("Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv", "2018-02-14"),
    ("Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv", "2018-02-15"),
    ("Friday-16-02-2018_TrafficForML_CICFlowMeter.csv", "2018-02-16"),
    ("Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv", "2018-02-21"),
    ("Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv", "2018-02-22"),
    ("Friday-23-02-2018_TrafficForML_CICFlowMeter.csv", "2018-02-23"),
    ("Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv", "2018-02-28"),
    ("Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv", "2018-03-01"),
    ("Friday-02-03-2018_TrafficForML_CICFlowMeter.csv", "2018-03-02"),
]

CTU_FILES: list[dict[str, str]] = [
    {
        "scenario": "S2_Neris",
        "family": "Neris",
        "filename": "capture20110811.binetflow",
        "url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-43/detailed-bidirectional-flow-labels/capture20110811.binetflow",
    },
    {
        "scenario": "S4_Rbot",
        "family": "Rbot",
        "filename": "capture20110815.binetflow",
        "url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/detailed-bidirectional-flow-labels/capture20110815.binetflow",
    },
    {
        "scenario": "S5_Virut",
        "family": "Virut",
        "filename": "capture20110815-2.binetflow",
        "url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/detailed-bidirectional-flow-labels/capture20110815-2.binetflow",
    },
    {
        "scenario": "S6_Menti",
        "family": "Menti",
        "filename": "capture20110816.binetflow",
        "url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/detailed-bidirectional-flow-labels/capture20110816.binetflow",
    },
    {
        "scenario": "S7_Sogou",
        "family": "Sogou",
        "filename": "capture20110816-2.binetflow",
        "url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-48/detailed-bidirectional-flow-labels/capture20110816-2.binetflow",
    },
    {
        "scenario": "S12_NSIS",
        "family": "NSIS.ay",
        "filename": "capture20110819.binetflow",
        "url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-53/detailed-bidirectional-flow-labels/capture20110819.binetflow",
    },
]


def _validate_https(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Refusing non-HTTPS URL: {url!r}")


def _head_size(url: str) -> int:
    _validate_https(url)
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ips-project-trackb/1.0"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
        return int(resp.headers.get("Content-Length", "0"))


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_file(url: str, dest: Path, expected_size: int) -> tuple[int, str]:
    _validate_https(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and expected_size > 0 and dest.stat().st_size == expected_size:
        return dest.stat().st_size, _sha256(dest)

    part = dest.with_suffix(dest.suffix + ".part")
    existing = part.stat().st_size if part.exists() else 0
    headers = {"User-Agent": "ips-project-trackb/1.0"}
    mode = "wb"
    if existing > 0 and (expected_size == 0 or existing < expected_size):
        headers["Range"] = f"bytes={existing}-"
        mode = "ab"
    else:
        existing = 0

    req = urllib.request.Request(url, headers=headers)  # noqa: S310
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
        status = getattr(resp, "status", 200)
        if mode == "ab" and status != 206:
            mode = "wb"
            existing = 0
        with part.open(mode) as fout:
            shutil.copyfileobj(resp, fout, length=1024 * 1024)

    os.replace(part, dest)
    size = dest.stat().st_size
    if expected_size > 0 and size != expected_size:
        raise RuntimeError(f"Size mismatch for {dest.name}: got {size}, expected {expected_size}")
    return size, _sha256(dest)


def get_data_root() -> Path:
    env_root = os.environ.get("IPS_DATA_ROOT")
    if env_root:
        return Path(env_root)
    if os.path.exists("D:\\"):
        return Path("D:/ips_data")
    return REPO_ROOT / "datasets" / "raw"


def main() -> int:
    parser = argparse.ArgumentParser(description="Download Track B datasets (CIC-IDS2018 subset + CTU-13 binetflows)")
    parser.add_argument("--out-dir", default=None, help="Base dir (default: $IPS_DATA_ROOT/track_b)")
    parser.add_argument("--check-only", action="store_true", help="Print sizes and exit")
    parser.add_argument("--only", choices=["all", "cic", "ctu"], default="all")
    args = parser.parse_args()

    out_dir = Path(args.out_dir) if args.out_dir else get_data_root() / "track_b"
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_out = REPO_ROOT / "demo" / "evidence" / "track_b" / "download_manifest.json"
    manifest_out.parent.mkdir(parents=True, exist_ok=True)

    tasks: list[dict[str, Any]] = []
    if args.only in {"all", "cic"}:
        for fname, day in CIC_FILES:
            url = CIC_S3_BASE + fname
            tasks.append({"dataset": "CIC-IDS2018", "day_or_scenario": day, "filename": fname, "url": url, "subdir": "cic_ids2018"})
    if args.only in {"all", "ctu"}:
        for item in CTU_FILES:
            tasks.append(
                {
                    "dataset": "CTU-13",
                    "day_or_scenario": item["scenario"],
                    "family": item["family"],
                    "filename": item["filename"],
                    "url": item["url"],
                    "subdir": "ctu13",
                }
            )

    total_bytes = 0
    for t in tasks:
        t["expected_bytes"] = _head_size(t["url"])
        total_bytes += t["expected_bytes"]
        print(f"  [{t['dataset']}] {t['filename']}: {t['expected_bytes'] / 1e6:7.1f} MB")

    free_bytes = shutil.disk_usage(out_dir).free
    print(f"TOTAL planned: {total_bytes / 1e9:.3f} GB | Free on {out_dir}: {free_bytes / 1e9:.2f} GB")
    if total_bytes > MAX_TOTAL_BYTES:
        print(f"ERROR: exceeds 10 GiB cap ({total_bytes} > {MAX_TOTAL_BYTES})", file=sys.stderr)
        return 2
    if free_bytes < total_bytes * 3:
        print(f"ERROR: need >= 3x free space ({3 * total_bytes / 1e9:.2f} GB), got {free_bytes / 1e9:.2f} GB", file=sys.stderr)
        return 3
    if args.check_only:
        return 0

    records: list[dict[str, Any]] = []
    for t in tasks:
        dest = out_dir / t["subdir"] / t["filename"]
        print(f"[*] Downloading {t['dataset']}/{t['filename']} ...", flush=True)
        size, digest = _download_file(t["url"], dest, t["expected_bytes"])
        print(f"    [OK] {size:,} B  sha256={digest[:16]}...", flush=True)
        rec = {
            "dataset": t["dataset"],
            "day_or_scenario": t["day_or_scenario"],
            "filename": t["filename"],
            "url": t["url"],
            "bytes": size,
            "sha256": digest,
        }
        if "family" in t:
            rec["family"] = t["family"]
        records.append(rec)

    manifest = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "out_dir": str(out_dir),
        "total_bytes": sum(r["bytes"] for r in records),
        "files": records,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    manifest_out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[DONE] Saved manifest ({len(records)} files, {manifest['total_bytes'] / 1e9:.3f} GB) -> {manifest_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
