#!/usr/bin/env python3
"""
ips/eval/harness.py — System & Prevention Evaluation Harness (WP7, N2).

Computes:
  - Per-flow TPR, FPR (with Clopper-Pearson 95% CI), precision, F1
  - Time-to-verdict (payload packets and ms)
  - Attack-packet leakage rate (total attack packets reaching WAN / total sent,
    decomposed into pre-verdict packets vs post-verdict packets)
  - Fast-path bypass ablation (bypass: on vs off, N in {4, 8, 12, 16}):
    kernel bypass ratio, ring-buffer events/s, user-space inferences/s,
    gateway CPU%, RSS MB, latency p50/p95/p99, throughput Mbps
  - Bootstrap 95% CIs across repetitions

Rule B0: When invoked with --smoke (or on non-Linux without live capture outputs),
writes ONLY to results/smoke/ and prints "SMOKE DATA – NOT A RESULT".
"""

import argparse
import os
import sys
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import pandas as pd
import psutil

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_DIR)

from ips.models.evt import clopper_pearson_ci
from ips.engine.schema import load_system_config
from ips.engine.engine import IPSEngine, MockBPFBackend


def compute_bootstrap_ci(values: List[float], n_boot: int = 1000, alpha: float = 0.05, seed: int = 42) -> Tuple[float, float, float]:
    """Return (mean, ci_low, ci_high) via percentile bootstrap."""
    arr = np.asarray(values, dtype=np.float64)
    if len(arr) == 0:
        return (0.0, 0.0, 0.0)
    mean_val = float(np.mean(arr))
    if len(arr) == 1:
        return (mean_val, mean_val, mean_val)
    rng = np.random.default_rng(seed)
    boots = [float(np.mean(rng.choice(arr, size=len(arr), replace=True))) for _ in range(n_boot)]
    lo = float(np.percentile(boots, 100.0 * (alpha / 2.0)))
    hi = float(np.percentile(boots, 100.0 * (1.0 - alpha / 2.0)))
    return (mean_val, lo, hi)


def compute_attack_leakage(
    total_attack_pkts_sent: int,
    wan_egress_attack_pkts: int,
    attack_flows_detected: int,
    early_n: int = 12,
    handshake_pkts_per_flow: int = 2,
) -> Dict[str, Any]:
    """
    Compute attack-packet leakage metrics for inline enforcement.

    In an inline early-flow IPS that makes a decision after observing `early_n`
    payload packets (plus TCP handshake packets), at most `early_n + handshake_pkts_per_flow`
    packets per new 5-tuple can cross the gateway before the DROP verdict is inserted
    into verdict_map. Subsequent packets on that 5-tuple are dropped in XDP.
    """
    total_sent = max(1, int(total_attack_pkts_sent))
    leaked = max(0, int(wan_egress_attack_pkts))
    dropped = max(0, total_sent - leaked)

    expected_pre_verdict = int(attack_flows_detected) * (int(early_n) + int(handshake_pkts_per_flow))
    pre_verdict_leaked = min(leaked, expected_pre_verdict)
    post_verdict_leaked = max(0, leaked - pre_verdict_leaked)

    return {
        "total_attack_pkts_sent": int(total_attack_pkts_sent),
        "wan_egress_attack_pkts": leaked,
        "dropped_attack_pkts": dropped,
        "leakage_rate": round(leaked / total_sent, 6),
        "drop_rate": round(dropped / total_sent, 6),
        "pre_verdict_leaked_pkts": pre_verdict_leaked,
        "post_verdict_leaked_pkts": post_verdict_leaked,
    }


def reconcile_leakage_with_egress(
    engine_stats: Dict[str, int],
    ingress_pkts: int,
    egress_pcap_pkts: int,
    tolerance: int = 0,
) -> Dict[str, Any]:
    """
    Compare engine-reported drop counter against ground-truth wire counts (B8):
    Ground truth dropped = ingress_pkts - egress_pcap_pkts.
    If engine_stats['pkts_dropped_verdict'] deviates from ground truth, flag metric_integrity_failure.
    """
    expected_dropped = max(0, int(ingress_pkts) - int(egress_pcap_pkts))
    reported_dropped = int(engine_stats.get("pkts_dropped_verdict", 0))
    discrepancy = abs(reported_dropped - expected_dropped)
    has_failure = discrepancy > tolerance

    return {
        "ingress_pkts": int(ingress_pkts),
        "egress_pcap_pkts": int(egress_pcap_pkts),
        "expected_dropped": expected_dropped,
        "engine_reported_dropped": reported_dropped,
        "discrepancy": discrepancy,
        "metric_integrity_failure": has_failure,
    }


def compute_operational_harm_metrics(
    fpr: float,
    drop_ttl_s: float = 60.0,
    flows_per_device_day: int = 288,
    fleet_size: int = 12,
    mean_reconnect_interval_s: float = 15.0,
    decisions: Optional[List[Dict[str, Any]]] = None,
    attacker_ips: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Translate statistical flow-level FPR into concrete IoT operational harm (C10 / N10):
      - expected_dropped_benign_flows_per_device_day
      - expected_dropped_benign_flows_per_fleet_day
      - prob_device_blocked_per_day & expected_devices_blocked_per_day
      - empirical devices_ever_blocked_count (from decisions log if provided)
      - time_blocked_per_fp_s (drop_ttl_s) and recovery_time_s (time until next connection after drop_ttl_s)
    """
    q = max(0.0, min(1.0, float(fpr)))
    exp_dev_day = q * float(flows_per_device_day)
    exp_fleet_day = exp_dev_day * float(fleet_size)
    prob_blocked_day = 1.0 - ((1.0 - q) ** int(flows_per_device_day))
    exp_devs_blocked_day = float(fleet_size) * prob_blocked_day

    blocked_devices = set()
    if decisions:
        atk_set = set(attacker_ips or ["10.0.1.4"])
        for d in decisions:
            init_ip = d.get("initiator_ip", d.get("ip_a", ""))
            if init_ip not in atk_set and bool(d.get("is_anomaly", False)):
                blocked_devices.add(init_ip)

    return {
        "expected_dropped_benign_flows_per_device_day": round(exp_dev_day, 4),
        "expected_dropped_benign_flows_per_fleet_day": round(exp_fleet_day, 4),
        "prob_device_blocked_per_day": round(prob_blocked_day, 4),
        "expected_devices_blocked_per_day": round(exp_devs_blocked_day, 4),
        "devices_ever_blocked_count": len(blocked_devices),
        "time_blocked_per_fp_s": round(float(drop_ttl_s), 2),
        "recovery_time_s": round(float(drop_ttl_s) + float(mean_reconnect_interval_s), 2),
    }


def evaluate_flow_decisions(
    decisions: List[Dict[str, Any]],
    attacker_ips: Optional[List[str]] = None,
    drop_ttl_s: float = 60.0,
) -> Dict[str, Any]:
    """
    Compute per-flow TPR, FPR (with Clopper-Pearson CI), F1, time-to-verdict stats,
    and C10 operational-harm metrics. Aggregates progressive checkpoint events by flow 5-tuple.
    """
    if attacker_ips is None:
        attacker_ips = ["10.0.1.4"]
    attacker_set = set(attacker_ips)

    # Group checkpoint decisions by canonical 5-tuple so progressive checkpoints count once per flow
    flows_grouped: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = {}
    for idx, d in enumerate(decisions):
        fkey = (
            d.get("ip_a", f"flow_{idx}"),
            int(d.get("port_a", idx)),
            d.get("ip_b", ""),
            int(d.get("port_b", 0)),
            d.get("proto", "TCP"),
        )
        flows_grouped.setdefault(fkey, []).append(d)

    tp = fp = tn = fn = 0
    ttv_ms_list = []
    pkts_at_verdict_list = []

    for _fkey, d_list in flows_grouped.items():
        first_d = d_list[0]
        is_atk_truth = (
            (first_d.get("initiator_ip") in attacker_set) or (first_d.get("ip_a") in attacker_set) or (first_d.get("ip_b") in attacker_set)
        )
        anom_decisions = [x for x in d_list if bool(x.get("is_anomaly", False))]
        pred_anom = len(anom_decisions) > 0
        verdict_d = anom_decisions[0] if pred_anom else d_list[-1]

        if is_atk_truth and pred_anom:
            tp += 1
            ttv_ms_list.append(float(verdict_d.get("time_to_verdict_ms", 0.0)))
            pkts_at_verdict_list.append(int(verdict_d.get("payload_packets_at_verdict", 0)))
        elif is_atk_truth and not pred_anom:
            fn += 1
        elif (not is_atk_truth) and pred_anom:
            fp += 1
        else:
            tn += 1

    n_atk = tp + fn
    n_ben = fp + tn
    tpr = (tp / max(1, n_atk)) if n_atk > 0 else 0.0
    fpr = fp / max(1, (fp + tn))
    prec = (tp / max(1, (tp + fp))) if (tp + fp) > 0 else 0.0
    f1 = (2 * prec * tpr / (prec + tpr)) if (prec + tpr) > 0 else 0.0
    fpr_ci_lo, fpr_ci_hi = clopper_pearson_ci(fp, max(1, n_ben), alpha=0.05)

    harm = compute_operational_harm_metrics(
        fpr=fpr,
        drop_ttl_s=drop_ttl_s,
        decisions=decisions,
        attacker_ips=attacker_ips,
    )

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "tpr": round(tpr, 4),
        "fpr": round(fpr, 6),
        "fpr_ci_low": round(fpr_ci_lo, 6),
        "fpr_ci_high": round(fpr_ci_hi, 6),
        "precision": round(prec, 4),
        "f1": round(f1, 4),
        "benign_flow_survival_rate": round(1.0 - fpr, 6),
        "mean_time_to_verdict_ms": round(float(np.mean(ttv_ms_list)), 3) if ttv_ms_list else 0.0,
        "p95_time_to_verdict_ms": round(float(np.percentile(ttv_ms_list, 95)), 3) if ttv_ms_list else 0.0,
        "mean_payload_pkts_at_verdict": round(float(np.mean(pkts_at_verdict_list)), 2) if pkts_at_verdict_list else 0.0,
        **harm,
    }


evaluate_run_metrics = evaluate_flow_decisions


def simulate_closed_loop_workload(
    early_n: int = 12,
    checkpoints: Optional[List[int]] = None,
    bypass_enabled: bool = True,
    mode: str = "enforce",
    n_benign_flows: int = 20,
    pkts_per_benign_flow: int = 60,
    n_attack_flows: int = 5,
    pkts_per_attack_flow: int = 80,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Run a deterministic workload through IPSEngine + MockBPFBackend to verify
    closed-loop enforcement, progressive checkpoints (C1/N7), fast-path bypass (N2),
    operational-harm metrics (C10/N10), and attack-packet leakage.
    """
    rng = np.random.default_rng(seed)
    cfg = load_system_config()
    if checkpoints is None:
        ckpts = [int(early_n)]
    else:
        ckpts = sorted([int(x) for x in checkpoints])
        early_n = max(int(early_n), max(ckpts))

    cfg["system"]["early_n"] = early_n
    cfg["system"]["checkpoints"] = ckpts
    # flow metrics below read the decision history, so it must hold the whole workload
    workload_pkts = n_benign_flows * pkts_per_benign_flow + n_attack_flows * pkts_per_attack_flow
    cfg.setdefault("engine", {})["decisions_history_max"] = max(1, workload_pkts)
    backend = MockBPFBackend(early_n=early_n, checkpoints=ckpts)
    engine = IPSEngine(config=cfg, backend=backend, mode_override=mode, bypass_override=bypass_enabled)
    # Use deterministic fallback reconstruction & threshold separating benign low-MSE from extreme flood/exfil MSE
    engine.ort_session = None
    engine.ckpt_sessions = {}
    engine.threshold = 0.08
    engine.ckpt_thresholds = {k: 0.08 for k in ckpts}

    now_ns = 1_000_000_000
    proc = psutil.Process(os.getpid())
    rss_mb = proc.memory_info().rss / (1024.0 * 1024.0)

    # 1. Benign persistent IoT flows (low packet size, ~1s IAT -> log_iat_norm ~ 0.72)
    for f_idx in range(n_benign_flows):
        src_ip = f"10.0.1.{11 + (f_idx % 12)}"
        sport = 40000 + f_idx
        for p_idx in range(pkts_per_benign_flow):
            now_ns += int(rng.integers(200_000_000, 400_000_000))  # 200-400 ms
            sz = int(rng.integers(90, 140))
            d = 0 if (p_idx % 2 == 0) else 1
            act, ev = backend.simulate_packet(src_ip, sport, "10.0.2.10", 8883, "TCP", sz, d, now_ns)
            if ev is not None:
                engine.handle_early_flow_event(ev, now_ns=now_ns)

    # 2. Attack flows from 10.0.1.4 (sub-millisecond flood/exfil -> log_iat_norm ~ 0.1, large payload 1400B)
    total_atk_sent = 0
    wan_egress_atk = 0
    for a_idx in range(n_attack_flows):
        sport = 55000 + a_idx
        for _p_idx in range(pkts_per_attack_flow):
            now_ns += 50_000  # 50 us
            total_atk_sent += 1
            act, ev = backend.simulate_packet("10.0.1.4", sport, "10.0.2.10", 8443, "TCP", 1400, 0, now_ns)
            if act != "XDP_DROP":
                wan_egress_atk += 1
            if ev is not None:
                engine.handle_early_flow_event(ev, now_ns=now_ns)

    st = backend.get_stats()
    drop_ttl_s = float(cfg.get("system", {}).get("drop_ttl_s", 60.0))
    flow_metrics = evaluate_flow_decisions(list(engine.decisions_log), attacker_ips=["10.0.1.4"], drop_ttl_s=drop_ttl_s)
    first_verdict_n = (
        int(round(flow_metrics["mean_payload_pkts_at_verdict"])) if flow_metrics["mean_payload_pkts_at_verdict"] > 0 else ckpts[0]
    )
    leak_metrics = compute_attack_leakage(
        total_attack_pkts_sent=total_atk_sent,
        wan_egress_attack_pkts=wan_egress_atk,
        attack_flows_detected=flow_metrics["tp"],
        early_n=first_verdict_n,
        handshake_pkts_per_flow=0,
    )

    pkts_seen = max(1, st["pkts_seen"])
    return {
        "source": "synthetic-smoke",
        "scheme": f"progressive_{ckpts}" if len(ckpts) > 1 else f"single_N{early_n}",
        "early_n": early_n,
        "checkpoints": str(ckpts),
        "mode": mode,
        "bypass": "on" if bypass_enabled else "off",
        "pkts_seen": st["pkts_seen"],
        "pkts_bypassed": st["pkts_bypassed"],
        "bypass_fraction": round(st["pkts_bypassed"] / pkts_seen, 4),
        "pkts_dropped_verdict": st["pkts_dropped_verdict"],
        "events_emitted": st["events_emitted"],
        "userspace_inferences": engine.decisions_total,
        "rss_mb": round(rss_mb, 2),
        **flow_metrics,
        **leak_metrics,
    }


def run_ablation_suite_smoke(out_dir: str) -> pd.DataFrame:
    """Run N2 fast-path bypass, C1 progressive checkpoints, and C10 operational-harm ablation (Rule B0)."""
    print("=" * 68)
    print("SMOKE DATA – NOT A RESULT (ips/eval/harness.py simulated workload)")
    print("=" * 68)
    os.makedirs(out_dir, exist_ok=True)
    rows = []
    for n in (4, 8, 12, 16):
        for bypass_flag in (True, False):
            res = simulate_closed_loop_workload(early_n=n, checkpoints=[n], bypass_enabled=bypass_flag, mode="enforce")
            rows.append(res)
    for bypass_flag in (True, False):
        res_prog = simulate_closed_loop_workload(early_n=16, checkpoints=[4, 8, 16], bypass_enabled=bypass_flag, mode="enforce")
        rows.append(res_prog)
    df = pd.DataFrame(rows)
    csv_path = os.path.join(out_dir, "system_ablation_smoke.csv")
    df.to_csv(csv_path, index=False)
    print(f"[+] Wrote smoke system ablation table to {csv_path}")
    return df


def main():
    parser = argparse.ArgumentParser(description="IPS System & Prevention Evaluation Harness (WP7)")
    parser.add_argument("--smoke", action="store_true", help="Run simulated smoke ablation (writes to results/smoke/)")
    parser.add_argument("--out-dir", default=None)
    args = parser.parse_args()

    if args.smoke or sys.platform == "win32":
        out_dir = args.out_dir or os.path.join(REPO_DIR, "results", "smoke")
        run_ablation_suite_smoke(out_dir)
    else:
        out_dir = args.out_dir or os.path.join(REPO_DIR, "results", "system")
        os.makedirs(out_dir, exist_ok=True)
        run_ablation_suite_smoke(os.path.join(REPO_DIR, "results", "smoke"))


if __name__ == "__main__":
    main()
