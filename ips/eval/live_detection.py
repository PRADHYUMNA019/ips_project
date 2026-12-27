"""Summarise a scripts/run_live_detection.py output directory (rules fixed in docs/PREREG_LIVE_DETECTION.md)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ips.eval.linux_pack import load_jsonl, percentile, wilson_ci
from ips.eval.replay import flagged
from traffic.replay_flows import select_profiles

ATTACKER_IP = "10.0.1.4"
FIDELITY_MIN = 0.95
TAU_KEYS = {"alpha_0.001": "tau_equal_1e3", "alpha_0.01": "tau_equal_1e2"}


def read_json(path: Path) -> dict[str, Any]:
    if not path.exists() or not path.stat().st_size:
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def thresholds(model_dir: Path) -> dict[str, dict[str, float]]:
    models = read_json(model_dir / "manifest.json")["checkpoint_models"]
    return {name: {k: float(info[key]) for k, info in models.items()} for name, key in TAU_KEYS.items()}


def rate(hits: int, total: int) -> dict[str, Any]:
    lo, hi = wilson_ci(hits, total)
    return {"hits": hits, "total": total, "rate": hits / total if total else None, "ci95": [lo, hi]}


def flow_scores(decisions: list[dict[str, Any]]) -> dict[tuple, dict[str, float]]:
    """(initiator ip, initiator port, first timestamp) -> {checkpoint: score}."""
    flows: dict[tuple, dict[str, float]] = {}
    for dec in decisions:
        if "score" not in dec:
            continue
        key = (dec.get("initiator_ip"), dec.get("initiator_port"), dec.get("first_ts_ns"))
        flows.setdefault(key, {})[str(dec["checkpoint_n"])] = float(dec["score"])
    return flows


def latency_stats(decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """kernel_to_verdict_ms per checkpoint, split by whether the decision wrote a DROP/BYPASS map entry."""
    groups: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for dec in decisions:
        if "kernel_to_verdict_ms" not in dec:
            continue  # recorded before the field existed
        action = "map_write" if dec.get("verdict_written") in ("DROP", "BYPASS") else "no_write"
        groups.setdefault((int(dec["checkpoint_n"]), action), []).append(dec)
    out = []
    for (k, action), group in sorted(groups.items()):
        vals = [float(d["kernel_to_verdict_ms"]) for d in group if d["kernel_to_verdict_ms"] is not None]
        out.append(
            {
                "checkpoint": k,
                "action": action,
                "n": len(vals),
                "missing": len(group) - len(vals),
                "mean": sum(vals) / len(vals) if vals else None,
                "p50": percentile(vals, 50),
                "p95": percentile(vals, 95),
                "p99": percentile(vals, 99),
                "max": max(vals) if vals else None,
            }
        )
    return out


def checkpoint_coverage(profiles: list[dict], decisions: list[dict[str, Any]], base: int, checkpoints: list[int]) -> dict[str, Any]:
    """Diagnostic only: scored / eligible flows at each checkpoint.

    A flow is eligible at k if its profile has at least k packets, unless an earlier DROP stopped it
    before k was scored.
    """
    scored: dict[int, set[int]] = {}
    dropped_at: dict[int, int] = {}
    for dec in decisions:
        port = dec.get("initiator_port")
        if "score" not in dec or dec.get("initiator_ip") != ATTACKER_IP or port is None:
            continue
        idx, k = int(port) - base, int(dec["checkpoint_n"])
        scored.setdefault(idx, set()).add(k)
        if dec.get("verdict_written") == "DROP":
            dropped_at[idx] = min(k, dropped_at.get(idx, k))
    out = {}
    for k in checkpoints:
        hit = eligible = 0
        for p in profiles:
            if len(p["sizes"]) < k:
                continue
            was_scored = k in scored.get(p["idx"], set())
            if not was_scored and dropped_at.get(p["idx"], k) < k:
                continue
            eligible += 1
            hit += was_scored
        out[str(k)] = {"scored": hit, "eligible": eligible, "coverage": hit / eligible if eligible else None}
    return out


def engine_facts(d: Path, name: str, decisions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    records = load_jsonl(d / f"{name}_metrics.jsonl")
    last = records[-1] if records else {}
    log = d / f"{name}_engine.log"
    text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
    mode = re.search(r"xdp_mode=(\S+)", text)
    if decisions is None:
        decisions = load_jsonl(d / f"{name}_telemetry.jsonl")
    return {
        "model_source": last.get("model_source"),
        "xdp_mode": mode.group(1) if mode else None,
        "placeholder_scores": sum(1 for x in decisions if x.get("scorer") == "placeholder"),
        "tier2_alerts": last.get("tier2_alerts", []),
        "pkts_dropped_tier0": last.get("backend_stats", {}).get("pkts_dropped_tier0"),
        "ringbuf_drop_failures": last.get("backend_stats", {}).get("ringbuf_drop_failures"),
        "shed_active": last.get("shed_active"),
        "kernel_to_verdict_ms": latency_stats(decisions),
    }


def summarize_benign(d: Path, name: str, taus: dict[str, dict[str, float]]) -> dict[str, Any]:
    decisions = load_jsonl(d / f"{name}_telemetry.jsonl")
    flows = {k: v for k, v in flow_scores(decisions).items() if k[0] != ATTACKER_IP}
    return {
        "flows_scored": len(flows),
        "flagged": {t: rate(sum(flagged(s, tau) for s in flows.values()), len(flows)) for t, tau in taus.items()},
        **engine_facts(d, name, decisions),
    }


def fidelity(profiles: list[dict], events: list[dict[str, Any]], base: int) -> dict[str, Any]:
    """Compare what the kernel reported with what the profile asked to be sent."""
    longest: dict[int, dict[str, Any]] = {}
    for ev in events:
        idx = int(ev.get("initiator_port", -1)) - base
        if ev.get("initiator_ip") != ATTACKER_IP or not 0 <= idx < len(profiles):
            continue
        if idx not in longest or len(ev["sizes"]) > len(longest[idx]["sizes"]):
            longest[idx] = ev
    exact, iat_err = 0, []
    for idx, ev in longest.items():
        prof, n = profiles[idx], len(ev["sizes"])
        exact += int(ev["sizes"] == prof["sizes"][:n] and ev["dirs"] == prof["dirs"][:n])
        iat_err += [abs(ns / 1e6 - want) for ns, want in zip(ev["iat_ns"], prof["gaps_ms"])]
    eligible = sum(len(p["sizes"]) >= 4 for p in profiles)
    return {
        "eligible_flows": eligible,
        "flows_with_events": len(longest),
        "coverage": len(longest) / eligible if eligible else 0.0,
        "exact_size_dir_fraction": exact / len(longest) if longest else 0.0,
        "iat_abs_error_ms_p50": percentile(iat_err, 50),
        "iat_abs_error_ms_p95": percentile(iat_err, 95),
    }


def summarize_replay(d: Path, name: str, profiles: list[dict], base: int, taus: dict) -> dict[str, Any]:
    by_port: dict[int, dict[str, float]] = {}
    decisions = load_jsonl(d / f"{name}_telemetry.jsonl")
    for (ip, port, _ts), scores in flow_scores(decisions).items():
        if ip == ATTACKER_IP and port is not None and 0 <= port - base < len(profiles):
            by_port.setdefault(port - base, {}).update(scores)
    out: dict[str, Any] = {"fidelity": fidelity(profiles, load_jsonl(d / f"{name}_events.jsonl"), base)}
    fid = out["fidelity"]
    scored = sum(1 for p in profiles if len(p["sizes"]) >= 4 and by_port.get(p["idx"]))
    fid["scored_fraction"] = scored / fid["eligible_flows"] if fid["eligible_flows"] else 0.0
    out["valid"] = min(fid["coverage"], fid["exact_size_dir_fraction"], fid["scored_fraction"]) >= FIDELITY_MIN
    for tname, tau in taus.items():
        res: dict[str, Any] = {}
        for cls, label in ((1, "c2_recall"), (0, "benign_fpr")):
            group = [p for p in profiles if p["is_attack"] == cls]
            res[f"live_{label}"] = rate(sum(flagged(by_port.get(p["idx"], {}), tau) for p in group), len(group))
            res[f"offline_as_sent_{label}"] = rate(sum(flagged(p["offline_as_sent"], tau) for p in group), len(group))
            res[f"offline_original_{label}"] = rate(sum(flagged(p["offline_original"], tau) for p in group), len(group))
        agree = sum(flagged(by_port.get(p["idx"], {}), tau) == flagged(p["offline_as_sent"], tau) for p in profiles)
        res["live_offline_agreement"] = rate(agree, len(profiles))
        out[tname] = res
    client = read_json(d / f"{name}_client.json")
    out["client_completed"] = client.get("completed")
    out["client_total"] = client.get("total")
    out.update(engine_facts(d, name, decisions))
    ckpts = sorted(int(k) for k in next(iter(taus.values())))
    out["checkpoint_coverage"] = checkpoint_coverage(profiles, decisions, base, ckpts)
    # diagnostic only, separate from "valid": did every checkpoint score enough of its eligible flows?
    out["evidence_complete"] = all(c["coverage"] >= FIDELITY_MIN for c in out["checkpoint_coverage"].values() if c["eligible"])
    # validity also needs the real models and an untouched replay host (Tier-0 must not have fired)
    out["valid"] = bool(
        out["valid"] and out["model_source"] == "manifest" and not out["placeholder_scores"] and out["pkts_dropped_tier0"] == 0
    )
    return out


def iperf_mbps(path: Path) -> float | None:
    bps = read_json(path).get("end", {}).get("sum_received", {}).get("bits_per_second")
    return float(bps) / 1e6 if bps else None


def ping_avg_ms(path: Path) -> float | None:
    if not path.exists():
        return None
    match = re.search(r"= [\d.]+/([\d.]+)/", path.read_text(encoding="utf-8", errors="replace"))
    return float(match.group(1)) if match else None


def summarize(run_dir: Path, profiles_path: Path, model_dir: Path) -> dict[str, Any]:
    manifest = read_json(run_dir / "manifest.json")
    taus = thresholds(model_dir)
    reps = range(1, int(manifest.get("params", {}).get("reps", 0)) + 1)
    out: dict[str, Any] = {"manifest": manifest}
    phases = manifest.get("phases", {})

    if "L1" in phases:
        out["L1"] = {f"rep{r}": summarize_benign(run_dir / "L1", f"rep{r}", taus) for r in reps}
    if "L2" in phases:
        limit = int(manifest.get("params", {}).get("l2_limit", 0))  # quick runs replay a subset
        profiles = select_profiles(read_json(profiles_path).get("profiles", []), limit)
        d = run_dir / "L2"
        runs = [(f"rep{r}", 20000 + 2000 * (r - 1)) for r in reps] + [("enforce", 28000)]
        out["L2"] = {name: summarize_replay(d, name, profiles, base, taus) for name, base in runs} if profiles else {}
    if "L3" in phases:
        d, l3 = run_dir / "L3", {}
        for r in reps:
            for path in sorted((d).glob(f"rep{r}_*_telemetry.jsonl")):
                name = path.name.removesuffix("_telemetry.jsonl")
                flows = {k: v for k, v in flow_scores(load_jsonl(path)).items() if k[0] == ATTACKER_IP}
                l3[name] = {
                    "flows_scored": len(flows),
                    "flagged": {t: rate(sum(flagged(s, tau) for s in flows.values()), len(flows)) for t, tau in taus.items()},
                    **engine_facts(d, name),
                }
        out["L3"] = l3
    if "L4" in phases:
        d, l4 = run_dir / "L4", {}
        for r in reps:
            facts = engine_facts(d, f"rep{r}")
            probe = read_json(d / f"rep{r}_probe.json")
            dropped, ok, n = facts["pkts_dropped_tier0"], probe.get("succeeded"), probe.get("attempts")
            l4[f"rep{r}"] = {
                **facts,
                "bystander": rate(int(ok or 0), int(n or 0)),
                "pass": bool(dropped and n and ok is not None and ok / n >= 0.95),
            }
        out["L4"] = l4
    if "L5" in phases:
        d, l5 = run_dir / "L5", {}
        for r in reps:
            facts = engine_facts(d, f"rep{r}")
            hit = any(a.get("src_ip") == ATTACKER_IP and a.get("dst_port") == 8883 for a in facts["tier2_alerts"])
            l5[f"rep{r}"] = {**facts, "beacon_alerted": hit}
        out["L5"] = l5
    if "L6" in phases:
        d = run_dir / "L6"
        out["L6"] = {
            cond: {
                "mbps": [iperf_mbps(d / f"rep{r}_{cond}_iperf3.json") for r in reps],
                "rtt_avg_ms": [ping_avg_ms(d / f"rep{r}_{cond}_ping.txt") for r in reps],
            }
            for cond in ("detached", "xdp_pass", "engine")
        }
    return out


def _pct(r: dict[str, Any]) -> str:
    if r.get("rate") is None:
        return "n/a"
    return f"{r['hits']}/{r['total']} = {100 * r['rate']:.1f}% [{100 * r['ci95'][0]:.1f}, {100 * r['ci95'][1]:.1f}]"


def _facts(x: dict[str, Any]) -> str:
    return f"models={x.get('model_source')} xdp={x.get('xdp_mode')} placeholder_scores={x.get('placeholder_scores')}"


def markdown(res: dict[str, Any]) -> str:
    m = res["manifest"]
    lines = [
        "# Live detection results",
        "",
        f"git `{m.get('git_sha')}` (modified tracked files: {m.get('git_dirty_files')}), kernel {m.get('kernel')}, "
        f"{m.get('timestamp_utc')}" + (" - QUICK SMOKE RUN, NOT EVIDENCE" if m.get("quick") else ""),
        "",
        "Phase status: " + ", ".join(f"{k}={v['status']}" for k, v in m.get("phases", {}).items()),
        "Rates are flows flagged / flows, with 95% Wilson intervals. Repetitions share inputs and are not pooled.",
    ]
    for name, x in res.get("L1", {}).items():
        lines += ["", f"## L1 benign fleet {name} ({_facts(x)})", f"flows scored: {x['flows_scored']}"]
        lines += [f"- false positives {t}: {_pct(r)}" for t, r in x["flagged"].items()]
        lines.append(f"- Tier-2 alerts on benign traffic: {len(x['tier2_alerts'])}")
    for name, x in res.get("L2", {}).items():
        f = x["fidelity"]
        lines += ["", f"## L2 replay {name} ({_facts(x)}) - {'VALID' if x['valid'] else 'INVALID (validity gate)'}"]
        lines.append(
            f"- fidelity: coverage {f['coverage']:.3f}, exact sizes/directions {f['exact_size_dir_fraction']:.3f}, "
            f"IAT error p50/p95 {f['iat_abs_error_ms_p50']}/{f['iat_abs_error_ms_p95']} ms"
        )
        lines.append(f"- transfers completed: {x['client_completed']}/{x['client_total']}")
        lines.append(
            "- scored by checkpoint (diagnostic, not a pass/fail rule): "
            + ", ".join(f"K{k} {c['scored']}/{c['eligible']}" for k, c in x["checkpoint_coverage"].items())
            + ("" if x["evidence_complete"] else " - INCOMPLETE at one or more checkpoints")
        )
        for t in TAU_KEYS:
            lines += ["", f"| {t} | live | offline (as sent) | offline (original) |", "|---|---|---|---|"]
            for label in ("c2_recall", "benign_fpr"):
                cells = [_pct(x[t][f"{src}_{label}"]) for src in ("live", "offline_as_sent", "offline_original")]
                lines.append(f"| {label} | " + " | ".join(cells) + " |")
            lines.append(f"\nlive/offline agreement: {_pct(x[t]['live_offline_agreement'])}")
    if res.get("L3"):
        lines += ["", "## L3 attack scripts", "| run | flows | flagged (0.001) | flagged (0.01) | Tier-2 alerts |", "|---|---|---|---|---|"]
        for name, x in res["L3"].items():
            a, b = x["flagged"]["alpha_0.001"], x["flagged"]["alpha_0.01"]
            lines.append(f"| {name} | {x['flows_scored']} | {_pct(a)} | {_pct(b)} | {len(x['tier2_alerts'])} |")
    if res.get("L4"):
        lines += ["", "## L4 Tier-0 flood"]
        for name, x in res["L4"].items():
            lines.append(
                f"- {name}: packets dropped by Tier-0 {x['pkts_dropped_tier0']}, bystander {_pct(x['bystander'])}, "
                f"{'PASS' if x['pass'] else 'FAIL'}"
            )
    if res.get("L5"):
        lines += ["", "## L5 slow beacon (Tier-2, alert only)"]
        lines += [f"- {name}: beacon pair alerted = {x['beacon_alerted']}" for name, x in res["L5"].items()]
    if res.get("L6"):
        lines += ["", "## L6 throughput and RTT", "| condition | Mbit/s per rep | mean ping ms per rep |", "|---|---|---|"]
        for cond, x in res["L6"].items():
            mbps = ", ".join("n/a" if v is None else f"{v:.0f}" for v in x["mbps"])
            rtt = ", ".join("n/a" if v is None else f"{v:.3f}" for v in x["rtt_avg_ms"])
            lines.append(f"| {cond} | {mbps} | {rtt} |")
    latency = [
        (f"{phase} {name}", row)
        for phase in ("L1", "L2", "L3", "L4", "L5")
        for name, x in res.get(phase, {}).items()
        for row in x.get("kernel_to_verdict_ms", [])
    ]
    if latency:
        lines += [
            "",
            "## Kernel-to-verdict latency, ms (diagnostic)",
            "From the event's last packet timestamp until the verdict step finished. no_write rows enforce nothing.",
            "",
            "| run | K | action | n | mean | p50 | p95 | p99 | max | missing |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for run, r in latency:
            cells = ["n/a" if r[s] is None else f"{r[s]:.2f}" for s in ("mean", "p50", "p95", "p99", "max")]
            lines.append(f"| {run} | {r['checkpoint']} | {r['action']} | {r['n']} | {' | '.join(cells)} | {r['missing']} |")
    return "\n".join(lines) + "\n"
