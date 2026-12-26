"""ips/eval/linux_pack.py — parse the artifacts written by scripts/run_all_experiments.sh (P16).

Pure-Python, no root and no Linux required, so every parser is unit-testable with synthetic fixtures.
All numbers produced here come from files written by a real VM run; nothing is simulated.
Labels: results are USER-REPORTED-VM only once the user has pasted/ingested a real run.

Inputs per phase (see run_all_experiments.sh):
  E2/telemetry.jsonl                 engine decision records for the benign fleet
  E3/<family>_telemetry.jsonl        engine decisions for one attack family (attacker = 10.0.1.4)
  E5/iperf3_{detached,attached}.json, E5/ping_{detached,attached}.txt
  E6/<profile>_telemetry.jsonl, E6/<profile>_qdisc.txt
  E8/profile_<S|M|L>.cgroup.txt, E8/telemetry_<S|M|L>.jsonl
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

ATTACKER_IP = "10.0.1.4"
ATTACK_FAMILIES = ("a1_flood", "a2_slowloris", "a3_c2_beacon", "a4_exfiltration", "a5_bruteforce")
NETEM_PROFILES = ("clean", "mild_wifi", "mod_jitter", "high_jitter", "severe_wan")
CGROUP_PROFILES = ("S", "M", "L", "S512")
DROP_VERDICTS = ("DROP", "DROP_STICKY")


def wilson_ci(successes: int, total: int, z: float = 1.959964) -> tuple[float, float]:
    """95% Wilson score interval for a binomial proportion (0,0 when total == 0)."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    """Read a JSONL file; missing file -> []; malformed/truncated lines are skipped (and counted by callers if needed)."""
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                rows.append(obj)
    return rows


def percentile(values: list[float], q: float) -> float | None:
    """Linear-interpolated percentile (q in [0,100]); None for an empty list."""
    if not values:
        return None
    xs = sorted(values)
    if len(xs) == 1:
        return float(xs[0])
    pos = (len(xs) - 1) * (q / 100.0)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(xs[lo])
    return float(xs[lo] + (xs[hi] - xs[lo]) * (pos - lo))


def _flow_key(dec: dict[str, Any]) -> tuple[Any, ...]:
    # first_ts_ns separates two connections that reused the same ports
    five = (dec.get("ip_a"), dec.get("port_a"), dec.get("ip_b"), dec.get("port_b"), dec.get("proto", "TCP"))
    return (*five, dec.get("first_ts_ns"))


def summarize_decisions(decisions: list[dict[str, Any]], attacker_ip: str | None = None) -> dict[str, Any]:
    """Aggregate engine decision records into per-flow outcomes.

    A flow is one connection: the engine's canonical 5-tuple plus its first packet time. If attacker_ip is given, only flows initiated by that IP are
    counted (the attack run); otherwise every flow is counted (the benign run).
    A flow is FLAGGED if any of its decisions has is_anomaly=True, DROPPED if any verdict_written is DROP/DROP_STICKY.
    Only flows that reached at least one checkpoint have a decision; shorter flows are not evaluated by design.
    """
    flows: dict[tuple[Any, ...], dict[str, Any]] = {}
    ttv: list[float] = []
    infer: list[float] = []
    scores: list[float] = []
    thresholds: list[float] = []
    for dec in decisions:
        if "ip_a" not in dec:  # watchdog or unrelated record
            continue
        if attacker_ip is not None and dec.get("initiator_ip") != attacker_ip:
            continue
        key = _flow_key(dec)
        f = flows.setdefault(key, {"flagged": False, "dropped": False, "first_flag_payload_pkts": None})
        if dec.get("is_anomaly"):
            if not f["flagged"]:
                f["first_flag_payload_pkts"] = dec.get("payload_packets_at_verdict")
            f["flagged"] = True
        if str(dec.get("verdict_written", "")) in DROP_VERDICTS:
            f["dropped"] = True
        if isinstance(dec.get("time_to_verdict_ms"), (int, float)):
            ttv.append(float(dec["time_to_verdict_ms"]))
        if isinstance(dec.get("inference_ms"), (int, float)):
            infer.append(float(dec["inference_ms"]))
        if isinstance(dec.get("score"), (int, float)):
            scores.append(float(dec["score"]))
        if isinstance(dec.get("threshold"), (int, float)):
            thresholds.append(float(dec["threshold"]))

    n = len(flows)
    flagged = sum(1 for f in flows.values() if f["flagged"])
    dropped = sum(1 for f in flows.values() if f["dropped"])
    leak = [
        float(f["first_flag_payload_pkts"])
        for f in flows.values()
        if f["flagged"] and isinstance(f["first_flag_payload_pkts"], (int, float))
    ]
    fl_lo, fl_hi = wilson_ci(flagged, n)
    dr_lo, dr_hi = wilson_ci(dropped, n)
    return {
        "decisions": len(decisions),
        "evaluated_flows": n,
        "flagged_flows": flagged,
        "flagged_rate": (flagged / n) if n else None,
        "flagged_rate_wilson_95": [round(fl_lo, 4), round(fl_hi, 4)],
        "dropped_flows": dropped,
        "dropped_rate": (dropped / n) if n else None,
        "dropped_rate_wilson_95": [round(dr_lo, 4), round(dr_hi, 4)],
        "payload_packets_before_flag_median": percentile(leak, 50),
        "time_to_verdict_ms_p50": percentile(ttv, 50),
        "time_to_verdict_ms_p95": percentile(ttv, 95),
        "inference_ms_p50": percentile(infer, 50),
        "inference_ms_p95": percentile(infer, 95),
        # Diagnostic only (never used to pick thresholds): how far scores sit from the frozen threshold.
        "score_p50": percentile(scores, 50),
        "score_p95": percentile(scores, 95),
        "score_max": max(scores) if scores else None,
        "threshold_p50": percentile(thresholds, 50),
    }


_RTT_RE = re.compile(r"rtt min/avg/max/(?:mdev|stddev)\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms")
_LOSS_RE = re.compile(r"([\d.]+)%\s+packet loss")


def parse_ping(text: str) -> dict[str, float | None]:
    """Parse the summary lines of `ping` output."""
    m = _RTT_RE.search(text)
    loss = _LOSS_RE.search(text)
    return {
        "rtt_min_ms": float(m.group(1)) if m else None,
        "rtt_avg_ms": float(m.group(2)) if m else None,
        "rtt_max_ms": float(m.group(3)) if m else None,
        "rtt_mdev_ms": float(m.group(4)) if m else None,
        "loss_pct": float(loss.group(1)) if loss else None,
    }


def parse_iperf3_mbps(path: Path) -> float | None:
    """Receiver-side throughput in Mbit/s from an `iperf3 -J` file, or None if unreadable/errored."""
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return round(float(data["end"]["sum_received"]["bits_per_second"]) / 1e6, 2)
    except (ValueError, KeyError, TypeError):
        return None


def summarize_perf(e5_dir: Path) -> dict[str, Any]:
    det = parse_iperf3_mbps(e5_dir / "iperf3_detached.json")
    att = parse_iperf3_mbps(e5_dir / "iperf3_attached.json")
    ping_det = (
        parse_ping((e5_dir / "ping_detached.txt").read_text(encoding="utf-8", errors="replace"))
        if (e5_dir / "ping_detached.txt").exists()
        else {}
    )
    ping_att = (
        parse_ping((e5_dir / "ping_attached.txt").read_text(encoding="utf-8", errors="replace"))
        if (e5_dir / "ping_attached.txt").exists()
        else {}
    )
    overhead = None
    if det and att is not None and det > 0:
        overhead = round((det - att) / det * 100.0, 2)
    rtt_delta = None
    if ping_det.get("rtt_avg_ms") is not None and ping_att.get("rtt_avg_ms") is not None:
        rtt_delta = round(float(ping_att["rtt_avg_ms"]) - float(ping_det["rtt_avg_ms"]), 4)  # type: ignore[arg-type]
    return {
        "iperf3_detached_mbps": det,
        "iperf3_attached_mbps": att,
        "throughput_overhead_pct": overhead,
        "ping_detached": ping_det,
        "ping_attached": ping_att,
        "rtt_avg_delta_ms": rtt_delta,
        "note": "generic (SKB-mode) XDP on veth inside a VM; not native-driver XDP and not an embedded device",
    }


def parse_cgroup_snapshot(text: str) -> dict[str, Any]:
    """Parse the sampler file written by phase E8 (cpu.stat / memory.peak / memory.events / engine_exit_rc)."""
    out: dict[str, Any] = {
        "cpu_usage_s": None,
        "throttled_s": None,
        "nr_throttled": None,
        "memory_peak_mb": None,
        "oom_kill": None,
        "engine_exit_rc": None,
    }
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("## "):
            section = line[3:]
            continue
        if line.startswith("engine_exit_rc="):
            try:
                out["engine_exit_rc"] = int(line.split("=", 1)[1])
            except ValueError:
                pass
            continue
        parts = line.split()
        if section == "cpu.stat" and len(parts) == 2 and parts[1].isdigit():
            if parts[0] == "usage_usec":
                out["cpu_usage_s"] = round(int(parts[1]) / 1e6, 3)
            elif parts[0] == "throttled_usec":
                out["throttled_s"] = round(int(parts[1]) / 1e6, 3)
            elif parts[0] == "nr_throttled":
                out["nr_throttled"] = int(parts[1])
        elif section == "memory.peak" and len(parts) == 1 and parts[0].isdigit():
            out["memory_peak_mb"] = round(int(parts[0]) / (1024 * 1024), 2)
        elif section == "memory.events" and len(parts) == 2 and parts[0] == "oom_kill" and parts[1].isdigit():
            out["oom_kill"] = int(parts[1])
    return out


def summarize_cgroups(e8_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for prof in CGROUP_PROFILES:
        snap = e8_dir / f"profile_{prof}.cgroup.txt"
        if not snap.exists():
            continue
        entry = parse_cgroup_snapshot(snap.read_text(encoding="utf-8", errors="replace"))
        tel = summarize_decisions(load_jsonl(e8_dir / f"telemetry_{prof}.jsonl"))
        failure = e8_dir / f"profile_{prof}.failure.txt"
        # engine_exit_rc != 0 with no decisions = the engine could not start/run under this cap (a finding).
        entry["engine_start_failed"] = bool(
            failure.exists() or (entry.get("engine_exit_rc") not in (None, 0) and tel["evaluated_flows"] == 0)
        )
        entry["failure_evidence_file"] = failure.name if failure.exists() else None
        entry["evaluated_flows"] = tel["evaluated_flows"]
        entry["inference_ms_p50"] = tel["inference_ms_p50"]
        entry["inference_ms_p95"] = tel["inference_ms_p95"]
        result[prof] = entry
    return result


def summarize_attacks(e3_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for fam in ATTACK_FAMILIES:
        tel = e3_dir / f"{fam}_telemetry.jsonl"
        if not tel.exists():
            continue
        s = summarize_decisions(load_jsonl(tel), attacker_ip=ATTACKER_IP)
        manifest = e3_dir / f"{fam}_manifest.csv"
        s["manifest_present"] = manifest.exists() and manifest.stat().st_size > 0
        result[fam] = s
    return result


def summarize_netem(e6_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for prof in NETEM_PROFILES:
        tel = e6_dir / f"{prof}_telemetry.jsonl"
        if not tel.exists():
            continue
        s = summarize_decisions(load_jsonl(tel))
        qd = e6_dir / f"{prof}_qdisc.txt"
        qtext = qd.read_text(encoding="utf-8", errors="replace") if qd.exists() else ""
        s["netem_active"] = "netem" in qtext and "no netem" not in qtext
        result[prof] = s
    return result


def flow_max_scores(decisions: list[dict[str, Any]], attacker_ip: str | None = None) -> list[float]:
    """Per-flow maximum anomaly score across checkpoints (diagnostic input for separability)."""
    best: dict[tuple[Any, ...], float] = {}
    for dec in decisions:
        if "ip_a" not in dec or not isinstance(dec.get("score"), (int, float)):
            continue
        if attacker_ip is not None and dec.get("initiator_ip") != attacker_ip:
            continue
        key = _flow_key(dec)
        best[key] = max(best.get(key, float("-inf")), float(dec["score"]))
    return list(best.values())


def auroc(positives: list[float], negatives: list[float]) -> float | None:
    """Mann-Whitney AUROC (ties count 0.5). DIAGNOSTIC on live data; never used to choose a threshold."""
    if not positives or not negatives:
        return None
    wins = 0.0
    for p in positives:
        for n in negatives:
            wins += 1.0 if p > n else (0.5 if p == n else 0.0)
    return wins / (len(positives) * len(negatives))


def summarize_separability(e2_tel: Path, e3_dir: Path) -> dict[str, Any]:
    """AUROC of attacker-flow max scores vs benign-fleet max scores from the same live run (diagnostic only)."""
    benign = flow_max_scores(load_jsonl(e2_tel))
    result: dict[str, Any] = {"benign_flows": len(benign)}
    for fam in ATTACK_FAMILIES:
        tel = e3_dir / f"{fam}_telemetry.jsonl"
        if not tel.exists():
            continue
        atk = flow_max_scores(load_jsonl(tel), attacker_ip=ATTACKER_IP)
        a = auroc(atk, benign)
        result[fam] = {"attack_flows": len(atk), "auroc_vs_benign": None if a is None else round(a, 4)}
    return result


def summarize_inline(exp_dir: Path) -> dict[str, Any]:
    """Collect every parseable live measurement under an experiment directory."""
    out: dict[str, Any] = {}
    e2 = exp_dir / "E2" / "telemetry.jsonl"
    if e2.exists():
        out["E2_benign_fleet"] = summarize_decisions(load_jsonl(e2))
    if (exp_dir / "E3").exists():
        out["E3_attacks"] = summarize_attacks(exp_dir / "E3")
        if e2.exists():
            out["E3_separability"] = summarize_separability(e2, exp_dir / "E3")
    if (exp_dir / "E5").exists():
        out["E5_perf"] = summarize_perf(exp_dir / "E5")
    if (exp_dir / "E6").exists():
        out["E6_netem"] = summarize_netem(exp_dir / "E6")
    if (exp_dir / "E8").exists():
        out["E8_cgroups"] = summarize_cgroups(exp_dir / "E8")
    return out
