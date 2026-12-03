#!/usr/bin/env python3
"""audit/check_s6c_events.py — Per-flow-instance checkpoint count auditor for Stage S6c (Prompt 11 Item 3f).

Reads kernel EARLY_FLOW events JSONL and configs/system.yaml:
- By ebpf/ips_engine.c:357-437, each flow instance increments `valid_len` on payload packets 1..EARLY_N
  and sets `emitted_mask |= (1U << ckpt_hit)` at checkpoints CKPT_0 < CKPT_1 < ... < CKPT_{K-1} ([4, 8, 16]).
- Therefore, for a flow instance whose final observed `max_valid_len` is L:
    * If L >= EARLY_N (16): it MUST emit exactly K (3) distinct checkpoints (0..K-1).
    * If L < EARLY_N (e.g., generator exited after 6 payload packets): it legitimately emits
      expected_k = sum(1 for c in checkpoints if L >= c) events — reported as `short flow`, NOT an event storm.
    * Any flow instance emitting > K events, duplicate checkpoint_idx, or != expected_k events is a bug/storm.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def audit_s6c_jsonl(
    events_jsonl: Path,
    csv_out: Path,
    config_yaml: Path | None = None,
) -> Dict[str, Any]:
    cfg_path = config_yaml or (REPO_ROOT / "configs" / "system.yaml")
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    checkpoints: List[int] = sorted(int(x) for x in cfg.get("system", {}).get("checkpoints", [4, 8, 16]))
    early_n = int(cfg.get("system", {}).get("early_n", max(checkpoints)))
    num_ckpts = len(checkpoints)

    # Group into flow instances: advance instance on a 5-tuple if checkpoint_idx resets or first_ts_ns changes
    active_inst: Dict[str, Dict[str, Any]] = {}
    instances: List[Dict[str, Any]] = []

    with open(events_jsonl, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            ev = json.loads(line)
            fk = f"{ev['ip_a']}:{ev['port_a']}<->{ev['ip_b']}:{ev['port_b']}/{ev['proto']}"
            c_idx = int(ev.get("checkpoint_idx", 0))
            vlen = int(ev.get("valid_len", 0))
            first_ts = int(ev.get("first_ts_ns", 0))

            cur = active_inst.get(fk)
            if cur is not None:
                # Same flow instance unless first_ts_ns changed (reinit) or checkpoint_idx regressed (< prev)
                # Note: duplicate checkpoint_idx with identical first_ts_ns is an EVENT STORM on the SAME instance!
                is_new_instance = (first_ts != 0 and cur["first_ts_ns"] != 0 and first_ts != cur["first_ts_ns"]) or (
                    c_idx < cur["last_ckpt"]
                )
                if is_new_instance:
                    instances.append(cur)
                    cur = None

            if cur is None:
                cur = {
                    "flow_key": fk,
                    "instance": sum(1 for x in instances if x["flow_key"] == fk) + (1 if fk in active_inst else 0),
                    "first_ts_ns": first_ts,
                    "events": 0,
                    "ckpt_indices": [],
                    "max_valid_len": 0,
                    "last_ckpt": -1,
                }
                active_inst[fk] = cur

            cur["events"] += 1
            cur["ckpt_indices"].append(c_idx)
            cur["max_valid_len"] = max(cur["max_valid_len"], vlen)
            cur["last_ckpt"] = c_idx

    for cur in active_inst.values():
        instances.append(cur)

    csv_out.parent.mkdir(parents=True, exist_ok=True)
    completed_flows = 0
    short_flows = 0
    storms: List[str] = []
    rows: List[Dict[str, Any]] = []

    for inst in instances:
        fk_label = f"{inst['flow_key']}#{inst['instance']}"
        ev_cnt = inst["events"]
        max_vlen = inst["max_valid_len"]
        ckpts_seen = inst["ckpt_indices"]
        has_dup_ckpt = len(ckpts_seen) != len(set(ckpts_seen))
        expected_cnt = sum(1 for c in checkpoints if max_vlen >= c)

        if ev_cnt > num_ckpts or has_dup_ckpt:
            status = "EVENT_STORM"
            storms.append(f"{fk_label}: events={ev_cnt} ckpts={ckpts_seen} (max allowed={num_ckpts})")
        elif max_vlen >= early_n:
            if ev_cnt == num_ckpts:
                status = "completed"
                completed_flows += 1
            else:
                status = "MISSED_CHECKPOINT"
                storms.append(f"{fk_label}: max_valid_len={max_vlen}>={early_n} expected {num_ckpts} events, got {ev_cnt}")
        else:
            if ev_cnt == expected_cnt and expected_cnt > 0:
                status = "short flow"
                short_flows += 1
            else:
                status = "SHORT_MISMATCH"
                storms.append(f"{fk_label}: short flow max_valid_len={max_vlen} expected {expected_cnt} events, got {ev_cnt}")

        rows.append(
            {
                "flow": fk_label,
                "events": ev_cnt,
                "max_valid_len": max_vlen,
                "status": status,
            }
        )

    with open(csv_out, "w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=["flow", "events", "max_valid_len", "status"])
        writer.writeheader()
        writer.writerows(rows)

    passed = (len(instances) > 0) and (completed_flows >= 1) and (len(storms) == 0)
    return {
        "total_instances": len(instances),
        "total_events": sum(r["events"] for r in rows),
        "completed_flows": completed_flows,
        "short_flows": short_flows,
        "storms": storms,
        "passed": passed,
        "csv_path": str(csv_out),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit S6c per-flow checkpoint emission counts")
    parser.add_argument("--events", required=True, help="Path to s6c_events.jsonl")
    parser.add_argument("--csv", required=True, help="Output CSV path (flow,events,max_valid_len,status)")
    parser.add_argument("--config", default=None, help="Optional configs/system.yaml override")
    args = parser.parse_args()

    res = audit_s6c_jsonl(
        Path(args.events),
        Path(args.csv),
        Path(args.config) if args.config else None,
    )
    print(
        f"S6c summary: events={res['total_events']} instances={res['total_instances']} "
        f"completed={res['completed_flows']} short_flows={res['short_flows']} storms={len(res['storms'])} "
        f"csv={res['csv_path']}"
    )
    if not res["passed"]:
        for err in res["storms"]:
            print(f"ERROR: {err}", file=sys.stderr)
        if res["total_instances"] == 0:
            print("ERROR: Zero flow instances recorded in S6c!", file=sys.stderr)
        elif res["completed_flows"] < 1:
            print("ERROR: Zero completed (>=16 payload pkts) flows recorded in S6c!", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
