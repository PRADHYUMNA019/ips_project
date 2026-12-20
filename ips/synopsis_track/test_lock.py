"""Track B test-split access lock (Rule R5): logs every test read to results/real/TEST_ACCESS.log."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TEST_LOG_PATH = REPO_ROOT / "results" / "real" / "TEST_ACCESS.log"


def load_trackb_test_split(parquet_path: Path, purpose: str, log_path: Path | None = None) -> pd.DataFrame:
    """Load a frozen Track B test split and append an immutable audit log entry."""
    if not parquet_path.exists():
        raise FileNotFoundError(f"Track B test split missing: {parquet_path}")
    h = hashlib.sha256()
    with parquet_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    target_log = log_path or TEST_LOG_PATH
    target_log.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with target_log.open("a", encoding="utf-8", newline="\n") as f:
        f.write(f"{ts} | track_b_test | purpose={purpose} | file={parquet_path.name} | sha256={digest}\n")
    return pd.read_parquet(parquet_path)
