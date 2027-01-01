#!/usr/bin/env python3
"""Delivered and stopped bytes for one scripts/run_enforcement_leakage.py run (docs/PREREG_ENFORCEMENT.md)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.eval.linux_pack import load_jsonl, percentile  # noqa: E402
from ips.eval.live_detection import ATTACKER_IP  # noqa: E402
from traffic.replay_flows import load_profiles, select_profiles  # noqa: E402

PASSES = {"control": 20000, "rep1": 22000, "rep2": 24000, "rep3": 26000}
CONTROL_MIN = 0.95
DROP_TTL_S = 60.0  # system.drop_ttl_s: a connection open longer than this may pass data again


def after_split(profile: dict, k: int, server_rx: int, client_rx: int) -> tuple[int, int]:
    """(bytes in packets after packet k, how many of them arrived). TCP delivers each direction in order."""
    after = got = 0
    for side, rx in ((0, server_rx), (1, client_rx)):  # side 0 sends, the server receives
        before = sum(s for s, d in zip(profile["sizes"][:k], profile["dirs"][:k]) if d == side)
        rest = sum(s for s, d in zip(profile["sizes"][k:], profile["dirs"][k:]) if d == side)
        after += rest
        got += min(rest, max(0, rx - before))
    return after, got


def completeness_problems(run: Path, name: str, expected: set[int]) -> list[str]:
    """Reasons why a pass is not complete. An empty list means every flow is accounted for."""
    files = [run / f"{name}_client.json", run / f"{name}_server_rx.jsonl", run / f"{name}_telemetry.jsonl"]
    missing = [f.name for f in files if not f.exists()]
    if missing:
        return [f"{name}: missing {', '.join(missing)}"]
    client = [f["idx"] for f in json.loads(files[0].read_text(encoding="utf-8"))["flows"]]
    server = load_jsonl(files[1])
    started = [r["idx"] for r in server if r["event"] == "start"]
    ended = [r["idx"] for r in server if r["event"] == "end"]
    problems = []
    if len(started) != len(set(started)) or len(ended) != len(set(ended)):
        problems.append(f"{name}: duplicate server records")
    done = {f["idx"] for f in json.loads(files[0].read_text(encoding="utf-8"))["flows"] if f.get("completed")}
    if done - set(ended):
        problems.append(f"{name}: {len(done - set(ended))} flows completed on the client have no server record")
    if len(client) != len(set(client)) or set(client) != expected:
        problems.append(f"{name}: client has {len(set(client))} of {len(expected)} selected flows")
    if sorted(started) != sorted(ended):
        problems.append(f"{name}: {len(started)} server connections started, {len(ended)} ended")
    if name != "control" and not load_jsonl(files[2]):
        problems.append(f"{name}: the engine recorded no decision")
    return problems


def receiver_benefit(passes: dict) -> dict:
    """1 - bytes delivered in enforce / bytes delivered in the control pass, per class. Negative values are kept."""
    out: dict[str, dict[str, float | None]] = {}
    for name, classes in passes.items():
        if name == "control" or "control" not in passes:
            continue
        out[name] = {}
        for label, r in classes.items():
            base = passes["control"][label]["bytes_delivered"]
            out[name][label] = 1 - r["bytes_delivered"] / base if base else None
    return out


def analyse_pass(
    profiles: list[dict], server_rx: dict[int, int], client_rx: dict[int, int], decisions: list[dict], base: int,
    seconds: dict[int, float] | None = None,
) -> dict:  # fmt: skip
    drops: dict[int, dict] = {}
    for dec in decisions:
        port = dec.get("initiator_port")
        if dec.get("verdict_written") == "DROP" and dec.get("initiator_ip") == ATTACKER_IP and port is not None:
            idx = int(port) - base
            if idx not in drops or dec["checkpoint_n"] < drops[idx]["checkpoint_n"]:
                drops[idx] = dec

    out = {}
    for label, cls in (("c2", 1), ("benign", 0)):
        group = [p for p in profiles if p["is_attack"] == cls]
        total = delivered = after = after_got = with_rest = leaked = full = 0
        verdict_ms, next_gap_ms, by_k = [], [], {}
        up_total = up_got = outlived = 0
        for p in group:
            i = p["idx"]
            size = sum(p["sizes"])
            got = server_rx.get(i, 0) + client_rx.get(i, 0)
            total += size
            delivered += min(size, got)
            full += got >= size
            up = sum(s for s, d in zip(p["sizes"], p["dirs"]) if d == 0)  # client to server
            up_total += up
            up_got += min(up, server_rx.get(i, 0))
            if i not in drops:
                continue
            k = int(drops[i]["checkpoint_n"])
            by_k[str(k)] = by_k.get(str(k), 0) + 1
            outlived += (seconds or {}).get(i, 0.0) > DROP_TTL_S
            rest, rest_got = after_split(p, k, server_rx.get(i, 0), client_rx.get(i, 0))
            after += rest
            after_got += rest_got
            with_rest += rest > 0
            leaked += rest_got > 0
            if drops[i].get("kernel_to_verdict_ms") is not None:
                verdict_ms.append(float(drops[i]["kernel_to_verdict_ms"]))
            if len(p["sizes"]) > k:
                next_gap_ms.append(float(p["gaps_ms"][k - 1]))
        out[label] = {
            "flows": len(group),
            "flows_fully_delivered": full,
            "bytes_total": total,
            "bytes_delivered": delivered,
            "client_to_server_total": up_total,
            "client_to_server_delivered": up_got,
            "server_to_client_total": total - up_total,
            "server_to_client_delivered": delivered - up_got,
            "dropped_flows_open_longer_than_drop_entry": outlived,
            "delivered_share": delivered / total if total else None,
            "flows_dropped": sum(by_k.values()),
            "dropped_at_checkpoint": dict(sorted(by_k.items())),
            "dropped_flows_with_packets_left": with_rest,
            "of_those_leaked": leaked,
            "after_bytes": after,
            "after_delivered": after_got,
            "stopped_share": 1 - after_got / after if after else None,
            "kernel_to_verdict_ms_p50": percentile(verdict_ms, 50) if verdict_ms else None,
            "kernel_to_verdict_ms_p95": percentile(verdict_ms, 95) if verdict_ms else None,
            "next_gap_ms_p50": percentile(next_gap_ms, 50) if next_gap_ms else None,
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run", type=Path)
    ap.add_argument("--profiles", default=str(REPO / "results" / "replay" / "profiles.json"))
    args = ap.parse_args()
    manifest = json.loads((args.run / "manifest.json").read_text(encoding="utf-8"))
    profiles = select_profiles(load_profiles(args.profiles), manifest.get("limit", 0))

    result = {"evidence": "SMOKE (limited run)" if manifest.get("limit") else "live testbed run", "passes": {}}
    problems = []
    if (args.run / "ERROR.txt").exists():
        problems.append("the run wrote ERROR.txt")
    for name, base in PASSES.items():
        found = completeness_problems(args.run, name, {p["idx"] for p in profiles})
        problems += found
        client_path = args.run / f"{name}_client.json"
        if not client_path.exists() or not (args.run / f"{name}_server_rx.jsonl").exists():
            continue
        if not (args.run / f"{name}_telemetry.jsonl").exists():
            continue
        client = json.loads(client_path.read_text(encoding="utf-8"))
        client_rx = {f["idx"]: f.get("rx_bytes", 0) for f in client["flows"]}
        server_rx = {r["idx"]: r["rx_bytes"] for r in load_jsonl(args.run / f"{name}_server_rx.jsonl") if r["event"] == "end"}
        result["passes"][name] = analyse_pass(
            profiles,
            server_rx,
            client_rx,
            load_jsonl(args.run / f"{name}_telemetry.jsonl"),
            base,
            {f["idx"]: f.get("seconds", 0.0) for f in client["flows"]},
        )

    recorded = manifest.get("profiles_sha256")
    if recorded and hashlib.sha256(Path(args.profiles).read_bytes()).hexdigest() != recorded:
        problems.append("the profiles file is not the one the run used")
    control = result["passes"].get("control")
    share = None
    if control:
        share = sum(control[c]["flows_fully_delivered"] for c in control) / max(1, sum(control[c]["flows"] for c in control))
    result["control_full_share"] = share
    result["receiver_benefit"] = receiver_benefit(result["passes"])
    result["completeness_problems"] = problems
    result["valid"] = share is not None and share >= CONTROL_MIN and manifest.get("status") == "PASS" and not problems
    (args.run / "enforcement_summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    print(f"[*] {result['evidence']}; control delivered fully: {share}; valid: {result['valid']}")
    for problem in problems:
        print(f"    INCOMPLETE: {problem}")
    for name, classes in result["receiver_benefit"].items():
        print(f"    {name} prevented compared with control: {classes}")
    for name, classes in result["passes"].items():
        for label, r in classes.items():
            print(f"    {name} {label}: delivered {r['bytes_delivered']}/{r['bytes_total']} bytes, "
                  f"dropped {r['flows_dropped']} flows, after-drop bytes {r['after_bytes']} of which arrived {r['after_delivered']}")  # fmt: skip
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
