#!/usr/bin/env python3
"""datasets/download_cesnet.py — Documented, size-checked downloader for CESNET-TLS-Year22 (Prompt 10 §4.2).

Zenodo Record: 10608607 (https://zenodo.org/records/10608607, CC BY 4.0)
Paper: Hynek et al., "CESNET-TLS-Year22: A year-spanning TLS network traffic dataset from backbone lines",
       Scientific Data 11:1156 (2024), DOI: 10.1038/s41597-024-03927-4.

IMPORTANT PROMPT-10 STATUS (NOT EXECUTED ON WINDOWS HOST):
  Querying `https://zenodo.org/api/records/10608607` shows only two files:
    - `CESNET-TLS-Year22.zip`: 30,491,069,912 bytes (28.397 GiB)
    - `servicemap.csv`: service-name lookup table (no flow records)
  No <= 3 GiB sample or single-week archive exists on Zenodo 10608607.
  Per Prompt 10 Rule R6/R8 and §4.2, downloading 28.4 GiB is refused by default (`--max-gb 3.0`)
  and deferred to the Linux VM (`--max-gb 35.0` when >= 100 GB disk is available).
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
from typing import Any, Dict, List

ZENODO_RECORD_ID = "10608607"
ZENODO_API_URL = f"https://zenodo.org/api/records/{ZENODO_RECORD_ID}"


def get_data_root() -> str:
    env_root = os.environ.get("IPS_DATA_ROOT")
    if env_root:
        return env_root
    if os.path.exists("D:\\"):
        return "D:\\ips_data"
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "raw"))


def fetch_zenodo_manifest(api_url: str = ZENODO_API_URL) -> List[Dict[str, Any]]:
    parsed = urllib.parse.urlparse(api_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Refusing non-HTTPS URL: {api_url!r}")
    req = urllib.request.Request(api_url, headers={"User-Agent": "ips-project-cesnet-checker/1.0"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        payload = json.loads(resp.read().decode("utf-8"))
    out: List[Dict[str, Any]] = []
    for f in payload.get("files", []):
        out.append(
            {
                "key": str(f.get("key", "")),
                "size_bytes": int(f.get("size", 0)),
                "checksum": str(f.get("checksum", "")),
                "url": f"https://zenodo.org/records/{ZENODO_RECORD_ID}/files/{f.get('key', '')}?download=1",
            }
        )
    return out


def verify_md5(path: str, expected_md5: str) -> bool:
    h = hashlib.md5()  # noqa: S324 (used strictly to verify upstream Zenodo MD5 manifest)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower() == expected_md5.lower()


def main() -> int:
    parser = argparse.ArgumentParser(description="Size-checked downloader for CESNET-TLS-Year22 (Zenodo 10608607)")
    parser.add_argument("--out-dir", default=None, help="Destination folder (default: $IPS_DATA_ROOT/cesnet)")
    parser.add_argument("--max-gb", type=float, default=3.0, help="Maximum allowed single-file size in GiB (default: 3.0)")
    parser.add_argument("--check-only", action="store_true", help="Print Zenodo file sizes and exit without downloading")
    args = parser.parse_args()

    out_dir = args.out_dir or os.path.join(get_data_root(), "cesnet")
    files = fetch_zenodo_manifest()
    print(f"[*] Zenodo {ZENODO_RECORD_ID} (CESNET-TLS-Year22, CC BY 4.0) manifest:")
    for item in files:
        gib = item["size_bytes"] / (1024**3)
        print(f"  - {item['key']}: {item['size_bytes']:,} bytes ({gib:.3f} GiB) [{item['checksum']}]")

    if args.check_only:
        return 0

    max_bytes = int(args.max_gb * (1024**3))
    oversized = [it for it in files if it["key"].endswith(".zip") and it["size_bytes"] > max_bytes]
    if oversized:
        for it in oversized:
            gib = it["size_bytes"] / (1024**3)
            print(
                f"[HOLD] {it['key']} is {gib:.3f} GiB > --max-gb={args.max_gb:.2f} GiB limit. "
                "Deferred to Linux VM (pass --max-gb 35.0 on a machine with >= 100 GB free disk).",
                file=sys.stderr,
            )
        return 2

    os.makedirs(out_dir, exist_ok=True)
    free_bytes = shutil.disk_usage(out_dir).free
    total_needed = sum(it["size_bytes"] for it in files)
    if free_bytes < total_needed * 2:
        print(f"[ERROR] Insufficient free space in {out_dir}: {free_bytes / 1024**3:.2f} GiB free.", file=sys.stderr)
        return 1

    for item in files:
        dest = os.path.join(out_dir, item["key"])
        parsed = urllib.parse.urlparse(item["url"])
        if parsed.scheme != "https":
            raise ValueError(f"Non-HTTPS URL refused: {item['url']}")
        req = urllib.request.Request(item["url"], headers={"User-Agent": "ips-project-cesnet-checker/1.0"})  # noqa: S310
        with urllib.request.urlopen(req, timeout=120) as resp, open(dest + ".part", "wb") as fout:  # noqa: S310
            shutil.copyfileobj(resp, fout, length=1024 * 1024)
        os.replace(dest + ".part", dest)
        if item["checksum"].startswith("md5:"):
            exp = item["checksum"].split(":", 1)[1]
            if not verify_md5(dest, exp):
                raise RuntimeError(f"MD5 mismatch on {dest}")
        print(f"  [PASS] {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
