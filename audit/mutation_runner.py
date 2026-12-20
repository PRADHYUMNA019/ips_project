#!/usr/bin/env python3
"""audit/mutation_runner.py — Adversarial mutation testing auditor.

Applies deliberate mutations M1–M16 to throwaway copies of the codebase and verifies
whether the test suite catches them (KILLED) or allows them to pass silently (SURVIVED).
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

# Definition of mutations M1..M17+ with verified exact target strings and precise target tests
MUTATIONS: List[Dict[str, Any]] = [
    {
        "id": "M1",
        "file": "ips/offline/pcap_to_flows.py",
        "target": 'if payload_len > 0 and len(flow["sizes"]) < early_n:',
        "replacement": 'if payload_len >= 0 and len(flow["sizes"]) < early_n:  # M1: count zero-payload',
        "tests": [
            "tests/test_features.py::test_pcap_to_flows_golden_fixture",
            "tests/test_features.py::test_reused_5tuple_flow_instances_and_metadata",
        ],
        "desc": "Count zero-payload packets (e.g. pure SYN/ACK) in early-flow window",
        "should_catch": "tests/test_features.py::test_reused_5tuple_flow_instances_and_metadata",
    },
    {
        "id": "M2",
        "file": "ips/features.py",
        "target": "if dirs[i] == 0:\n            bytes_up += sz",
        "replacement": "if dirs[i] == 1:\n            bytes_up += sz  # M2: flip direction convention",
        "tests": [
            "tests/test_features.py::test_pcap_to_flows_golden_fixture",
            "tests/test_features.py::test_direction_asymmetry_and_frac_upstream_b3",
        ],
        "desc": "Flip direction convention (0 = client->server from LAN side)",
        "should_catch": "tests/test_features.py::test_direction_asymmetry_and_frac_upstream_b3",
    },
    {
        "id": "M3",
        "file": "ips/features.py",
        "target": "norm_sizes[i] = min(1500.0, float(sizes[i])) / 1500.0",
        "replacement": "norm_sizes[i] = min(1500.0, float(sizes[i])) / 1400.0  # M3: wrong scaling",
        "tests": ["tests/test_features.py::test_pcap_to_flows_golden_fixture"],
        "desc": "Change normalization constant (/1500.0 -> /1400.0)",
        "should_catch": "tests/test_features.py::test_pcap_to_flows_golden_fixture",
    },
    {
        "id": "M4",
        "file": "ips/features.py",
        "target": 'inter = lower_names.intersection(FORBIDDEN_COLUMNS)\n    if inter:\n        raise ValueError(f"CRITICAL SHORTCUT LEARNING VIOLATION: Forbidden features found: {inter}")',
        "replacement": "pass  # M4: neutralise forbidden-column shortcut guard",
        "tests": ["tests/test_features.py::test_shortcut_guard"],
        "desc": "Remove / neutralise forbidden-column shortcut guard",
        "should_catch": "tests/test_features.py::test_shortcut_guard",
    },
    {
        "id": "M5",
        "file": "ips/data/build_splits.py",
        "target": "if overlap:\n                raise ValueError(f\"CRITICAL SPLIT LEAKAGE (B2a): session_id(s) {overlap} appear in both '{k1}' and '{k2}'!\")",
        "replacement": "pass  # M5: allow session overlap across splits",
        "tests": ["tests/test_splits_and_joins.py::test_split_integrity_assertions_a_b_c_d"],
        "desc": "Disable assertion that sessions appear in only one split",
        "should_catch": "tests/test_splits_and_joins.py::test_split_integrity_assertions_a_b_c_d",
    },
    {
        "id": "M6",
        "file": "ips/data/build_splits.py",
        "target": 'if "is_attack" in df_b.columns and (df_b["is_attack"].astype(int) != 0).any():\n                raise ValueError(f"CRITICAL SPLIT LEAKAGE (B2b): attack flows found in benign split \'{b_name}\'!")',
        "replacement": "pass  # M6: allow attack in calibration split",
        "tests": ["tests/test_splits_and_joins.py::test_split_integrity_assertions_a_b_c_d"],
        "desc": "Allow attack flows into calibration split",
        "should_catch": "tests/test_splits_and_joins.py::test_split_integrity_assertions_a_b_c_d",
    },
    {
        "id": "M7",
        "file": "ips/models/evt.py",
        "target": "t = u + (sigma / xi) * term",
        "replacement": "t = u - (sigma / xi) * term  # M7: swap sign",
        "tests": ["tests/test_models.py::test_evt_gpd_fitting_and_threshold"],
        "desc": "Swap sign in EVT Generalized Pareto threshold formula",
        "should_catch": "tests/test_models.py::test_evt_gpd_fitting_and_threshold",
    },
    {
        "id": "M8",
        "file": "ips/models/evt.py",
        "target": "k_1idx = int(math.ceil((n + 1) * (1.0 - target_fpr)))",
        "replacement": "k_1idx = int(math.ceil((n + 1) * (1.0 - target_fpr))) + 1  # M8: off-by-one",
        "tests": ["tests/test_models.py::test_split_conformal_regime_and_alpha_budget"],
        "desc": "Off-by-one in split-conformal quantile index",
        "should_catch": "tests/test_models.py::test_split_conformal_regime_and_alpha_budget",
    },
    {
        "id": "M9",
        "file": "ips/data/label_join.py",
        "target": "if f_end >= ep_start and f_start <= ep_end:",
        "replacement": "if f_end >= ep_start + 1000.0 and f_start <= ep_end:  # M9: shifted window",
        "tests": ["tests/test_splits_and_joins.py::test_label_join_manifest_and_engine_events"],
        "desc": "Shift time window comparison in manifest label join",
        "should_catch": "tests/test_splits_and_joins.py::test_label_join_manifest_and_engine_events",
    },
    {
        "id": "M10",
        "file": "ips/drift/guard.py",
        "target": "if len(drifting_devices) < required_devices:",
        "replacement": "if False:  # M10: disable G2",
        "tests": ["tests/test_drift_guard.py::test_g2_quorum_and_g3_periodicity_checks"],
        "desc": "Disable guard check G2 (force cross-device quorum to always pass)",
        "should_catch": "tests/test_drift_guard.py::test_g2_quorum_and_g3_periodicity_checks",
    },
    {
        "id": "M10b",
        "file": "ips/drift/guard.py",
        "target": 'if per_res["is_periodic"]:',
        "replacement": "if False:  # M10b: disable G3",
        "tests": ["tests/test_drift_guard.py::test_g2_quorum_and_g3_periodicity_checks"],
        "desc": "Disable guard check G3 (force non-periodicity to always pass)",
        "should_catch": "tests/test_drift_guard.py::test_g2_quorum_and_g3_periodicity_checks",
    },
    {
        "id": "M11",
        "file": "ips/engine/engine.py",
        "target": 'if self.mode == "enforce":',
        "replacement": 'if self.mode in ("enforce", "observe"):  # M11: observe writes verdicts',
        "tests": ["tests/test_engine_closed_loop.py::test_observe_vs_enforce_and_explainability"],
        "desc": "Make observe mode write verdicts to BPF map (violates observe contract)",
        "should_catch": "tests/test_engine_closed_loop.py::test_observe_vs_enforce_and_explainability",
    },
    {
        "id": "M12",
        "file": "scripts/topology.sh",
        "target": 'local trimmed="${line#"${line%%[![:space:]]*}"}"',
        "replacement": 'local trimmed="$line"  # M12: reintroduce trimmed-line bug',
        "tests": ["tests/test_topology_parse.py::test_topology_sh_source_syntax_and_trimming"],
        "desc": "Reintroduce trimmed-line bug in topology.sh parse_devices",
        "should_catch": "tests/test_topology_parse.py::test_topology_sh_source_syntax_and_trimming",
    },
    {
        "id": "M13",
        "file": "ips/engine/engine.py",
        "target": "if now_ns < expiry_ns:\n            return action\n        del self.verdict_map[k]\n        return VERDICT_NONE",
        "replacement": "return action  # M13: ignore TTL expiry",
        "tests": ["tests/test_engine_closed_loop.py::test_enforce_per_flow_drop_and_ttl_expiry"],
        "desc": "Ignore TTL expiry in verdict cache logic (stale entries never expire)",
        "should_catch": "tests/test_engine_closed_loop.py::test_enforce_per_flow_drop_and_ttl_expiry",
    },
    {
        "id": "M14",
        "file": "ips/engine/schema.py",
        "target": '("checkpoint_idx", ctypes.c_uint8),',
        "replacement": '("checkpoint_idx", ctypes.c_uint32),  # M14: offset desync',
        "tests": [
            "tests/test_schema_and_equivalence.py::test_early_flow_event_roundtrip",
            "tests/test_schema_and_equivalence.py::test_c_header_and_ctypes_sync_across_early_n",
        ],
        "desc": "Change checkpoint_idx type from uint8 to uint32 in ctypes struct",
        "should_catch": "tests/test_schema_and_equivalence.py::test_c_header_and_ctypes_sync_across_early_n",
    },
    {
        "id": "M15",
        "file": "ips/eval/harness.py",
        "target": "fpr = fp / max(1, (fp + tn))",
        "replacement": "fpr = (fp / max(1, (tp + fn)))  # M15: wrong FPR denominator",
        "tests": [
            "tests/test_engine_closed_loop.py::test_operational_harm_and_netem_impairment_c10_c11",
            "tests/test_engine_closed_loop.py::test_confusion_matrix_and_decision_metrics_b2",
        ],
        "desc": "Corrupt FPR denominator (fp/(tp+fn) instead of fp/(fp+tn))",
        "should_catch": "tests/test_engine_closed_loop.py::test_confusion_matrix_and_decision_metrics_b2",
    },
    {
        "id": "M16",
        "file": "ips/drift/periodicity.py",
        "target": "cv = (std_val / mean_val) if mean_val > 1e-9 else 1.0",
        "replacement": "cv = (mean_val / std_val) if std_val > 1e-9 else 1.0  # M16: inverted CV",
        "tests": ["tests/test_drift_guard.py::test_periodicity_and_slow_c2_tracker"],
        "desc": "Invert Coefficient of Variation calculation (mean/std instead of std/mean)",
        "should_catch": "tests/test_drift_guard.py::test_periodicity_and_slow_c2_tracker",
    },
    {
        "id": "M17",
        "file": "ips/features.py",
        "target": "log_iats[i] = min(1.5, v_raw / 7.0)",
        "replacement": "log_iats[i] = v_raw  # M17: remove IAT /7.0 normalisation",
        "tests": [
            "tests/test_features.py::test_feature_group_ranges_and_no_iat_dominance_p9_2c",
            "tests/test_features.py::test_pcap_to_flows_golden_fixture",
        ],
        "desc": "Remove per-packet log-IAT /7.0 normalisation and [0, 1.5] clip",
        "should_catch": "tests/test_features.py::test_feature_group_ranges_and_no_iat_dominance_p9_2c",
    },
    {
        "id": "M18",
        "file": "ips/engine/schema.py",
        "target": 'f"#define SCHEMA_VERSION {SCHEMA_VERSION}",',
        "replacement": '"#define SCHEMA_VERSION 99",  # M18: desync generated C header schema version',
        "tests": [
            "tests/test_bugfixes_p10.py::test_bug06_generated_constants_header_and_c_struct_parser_sync",
            "tests/test_schema_and_equivalence.py::test_c_header_and_ctypes_sync_across_early_n",
        ],
        "desc": "Desynchronize SCHEMA_VERSION in C header generator vs ebpf/generated_constants.h",
        "should_catch": "tests/test_bugfixes_p10.py::test_bug06_generated_constants_header_and_c_struct_parser_sync",
    },
    {
        "id": "M19",
        "file": "ips/engine/schema.py",
        "target": "if (ip1 < ip2) or (ip1 == ip2 and p1 <= p2):",
        "replacement": "if True:  # M19: break canonical FlowKey symmetry",
        "tests": ["tests/test_prop_flow_key.py::test_prop_flow_key_symmetry_stability_and_c_byte_equivalence"],
        "desc": "Break canonical bidirectional FlowKey symmetry (A->B != B->A)",
        "should_catch": "tests/test_prop_flow_key.py::test_prop_flow_key_symmetry_stability_and_c_byte_equivalence",
    },
    {
        "id": "M20",
        "file": "ips/features.py",
        "target": 'if (d - 8) <= 0 or (d - 8) % 3 != 0:\n        raise ValueError(f"Feature dimension d={d} does not match canonical 3*N + 8 early-flow schema; cannot infer valid_len mask.")',
        "replacement": "if (d - 8) <= 0 or (d - 8) % 3 != 0:\n        return np.ones_like(x, dtype=np.float32)  # M20: silent fallback",
        "tests": ["tests/test_bugfixes_p10.py::test_bug01_build_valid_mask_raises_on_invalid_and_masks_zero_len"],
        "desc": "Reintroduce silent all-ones mask fallback on invalid feature dimensions",
        "should_catch": "tests/test_bugfixes_p10.py::test_bug01_build_valid_mask_raises_on_invalid_and_masks_zero_len",
    },
    {
        "id": "M21",
        "file": "ips/features.py",
        "target": "min(1.5, mean_log_iat / 7.0),",
        "replacement": "mean_log_iat,  # M21: drop /7.0 & 1.5 clip on aggregate mean_log_iat",
        "tests": ["tests/test_prop_features.py::test_prop_feature_vector_bounds_finiteness_and_mask"],
        "desc": "Remove [0, 1.5] scaling/clipping on aggregate mean_log_iat",
        "should_catch": "tests/test_prop_features.py::test_prop_feature_vector_bounds_finiteness_and_mask",
    },
    {
        "id": "M22",
        "file": "ips/offline/pcap_to_flows.py",
        "target": 'elif idle_limit_s > 0.0 and (float(ts) - cur["last_seen_ts"]) > idle_limit_s:\n                        reinit = True',
        "replacement": "elif False:  # M22: remove flow_idle_s split rule\n                        reinit = False",
        "tests": ["tests/test_features.py::test_offline_extractor_idle_timeout_and_syn_lifecycle_p9_3b"],
        "desc": "Remove kernel-matching flow_idle_s timeout rule in pcap_to_flows",
        "should_catch": "tests/test_features.py::test_offline_extractor_idle_timeout_and_syn_lifecycle_p9_3b",
    },
    {
        "id": "M23",
        "file": "ips/offline/pcap_to_flows.py",
        "target": 'if frag_bytes > 0 or raw_foff > 0:\n                    skipped_counts["ip_fragment"] += 1\n                    continue',
        "replacement": "if False:  # M23: allow non-initial IPv4 fragments through to L4 parser\n                    pass",
        "tests": [
            "tests/test_bugfixes_p10.py::test_bug07_pcap_fragment_guard_and_packet_conservation",
            "tests/test_prop_pcap_to_flows.py::test_prop_pcap_fuzz_never_crashes_and_conserves_packet_counts",
        ],
        "desc": "Disable non-initial IPv4 fragment guard in pcap_to_flows",
        "should_catch": "tests/test_bugfixes_p10.py::test_bug07_pcap_fragment_guard_and_packet_conservation",
    },
    {
        "id": "M24",
        "file": "ips/engine/engine.py",
        "target": 'self.drop_ttl_ns = int(float(sys_cfg.get("drop_ttl_s", 60)) * 1e9)',
        "replacement": 'self.drop_ttl_ns = -int(float(sys_cfg.get("drop_ttl_s", 60)) * 1e9)  # M24: negative TTL',
        "tests": [
            "tests/test_engine_closed_loop.py::test_enforce_per_flow_drop_and_ttl_expiry",
            "tests/test_prop_engine_mock.py::test_prop_engine_invariants_under_random_streams",
        ],
        "desc": "Corrupt drop_ttl_ns sign/unit in IPSEngine",
        "should_catch": "tests/test_prop_engine_mock.py::test_prop_engine_invariants_under_random_streams",
    },
    {
        "id": "M25",
        "file": "ips/engine/engine.py",
        "target": "if k not in self.flow_state and len(self.flow_state) >= self.flow_map_max:\n                self.flow_state.popitem(last=False)",
        "replacement": "pass  # M25: disable LRU capacity eviction in MockBPFBackend",
        "tests": [
            "tests/test_bugfixes_p10.py::test_bug02_mock_backend_lru_capacity_and_tier0_syn_bucket",
            "tests/test_prop_engine_mock.py::test_prop_engine_invariants_under_random_streams",
        ],
        "desc": "Disable flow_map_max LRU eviction in MockBPFBackend",
        "should_catch": "tests/test_prop_engine_mock.py::test_prop_engine_invariants_under_random_streams",
    },
    {
        "id": "M26",
        "file": "ips/drift/guard.py",
        "target": "new_thresh = float(np.clip(cand_thresh, low_b, high_b))",
        "replacement": "new_thresh = float(cand_thresh * 4.0)  # M26: violate bounded-step invariant",
        "tests": ["tests/test_prop_drift_guard.py::test_prop_drift_guard_bounded_step_and_exact_rollback"],
        "desc": "Violate bounded-step threshold update invariant in PoisoningAwareDriftGuard",
        "should_catch": "tests/test_prop_drift_guard.py::test_prop_drift_guard_bounded_step_and_exact_rollback",
    },
    {
        "id": "M27",
        "file": "ips/models/evt.py",
        "target": "tau = float(sorted_scores[k_1idx - 1])",
        "replacement": "tau = float(sorted_scores[n - k_1idx])  # M27: break conformal monotonicity",
        "tests": ["tests/test_prop_thresholds.py::test_prop_evt_finiteness_conformal_monotonicity_and_3sigma"],
        "desc": "Invert order-statistic index in split-conformal quantile (violating alpha monotonicity)",
        "should_catch": "tests/test_prop_thresholds.py::test_prop_evt_finiteness_conformal_monotonicity_and_3sigma",
    },
    {
        "id": "M28",
        "file": "scripts/equivalence_test.sh",
        "target": "python3 -m ips.engine \\",
        "replacement": "ip netns exec gw python3 -m ips.engine \\",
        "tests": [
            "tests/test_linux_scripts_static.py::test_no_netns_exec_gw_in_scripts",
            "tests/test_linux_scripts_static.py::test_all_netns_exec_targets_are_valid_topology_namespaces",
        ],
        "desc": "Reintroduce non-existent `ip netns exec gw` in scripts/equivalence_test.sh (D1)",
        "should_catch": "tests/test_linux_scripts_static.py::test_no_netns_exec_gw_in_scripts",
    },
    {
        "id": "M29",
        "file": "scripts/xdp_selftest.sh",
        "target": "b = BPF(text=c_src, cflags=[f\"-I{os.path.join(repo_dir, 'ebpf')}\"])",
        "replacement": "b = BPF(text=c_src)",
        "tests": ["tests/test_linux_scripts_static.py::test_all_bpf_text_invocations_include_ebpf_header_cflags"],
        "desc": "Drop `-I.../ebpf` cflags from BPF(text=c_src) in scripts/xdp_selftest.sh (D2)",
        "should_catch": "tests/test_linux_scripts_static.py::test_all_bpf_text_invocations_include_ebpf_header_cflags",
    },
    {
        "id": "M30",
        "file": "scripts/equivalence_test.sh",
        "target": 'tcpdump -Q in --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw -n -U -w "$PCAP_LAN" "tcp port ${TLS_PORT}"',
        "replacement": 'tcpdump -Q in --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw -n -U -w "$PCAP_LAN" "tcp port 8443"',
        "tests": ["tests/test_linux_scripts_static.py::test_tls_port_single_source_of_truth_and_tcpdump_filter"],
        "desc": "Revert tcpdump filter port to stale hard-coded 8443 in scripts/equivalence_test.sh (D3)",
        "should_catch": "tests/test_linux_scripts_static.py::test_tls_port_single_source_of_truth_and_tcpdump_filter",
    },
    {
        "id": "M31",
        "file": "scripts/verify_linux.sh",
        "target": "--time-scale 0.005 \\",
        "replacement": "--time-scale 50 \\",
        "tests": ["tests/test_linux_scripts_static.py::test_all_generator_invocations_bounded_and_time_scale_le_1"],
        "desc": "Reintroduce 50x-slower `--time-scale 50` in scripts/verify_linux.sh S6c (D4)",
        "should_catch": "tests/test_linux_scripts_static.py::test_all_generator_invocations_bounded_and_time_scale_le_1",
    },
    {
        "id": "M32",
        "file": "ips/synopsis_track/fusion.py",
        "target": "return np.clip((self.w_sup * s + self.w_anom * a) / denom, 0.0, 1.0)",
        "replacement": "return np.clip((self.w_anom * s + self.w_sup * a) / denom, 0.0, 1.0)  # M32: swapped",
        "tests": ["tests/test_trackb.py::test_risk_fusion_weights_and_val_selection"],
        "desc": "Swap supervised and anomaly fusion weights in RiskFusion (Track B B2)",
        "should_catch": "tests/test_trackb.py::test_risk_fusion_weights_and_val_selection",
    },
    {
        "id": "M33",
        "file": "ips/synopsis_track/policy.py",
        "target": "if r >= self.cfg.tau_block:",
        "replacement": "if r < self.cfg.tau_block:  # M33: inverted threshold",
        "tests": ["tests/test_trackb.py::test_policy_engine_actions_hysteresis_token_bucket_and_log"],
        "desc": "Invert BLOCK threshold comparison in PolicyEngine (Track B B2)",
        "should_catch": "tests/test_trackb.py::test_policy_engine_actions_hysteresis_token_bucket_and_log",
    },
    {
        "id": "M34",
        "file": "scripts/equivalence_test.sh",
        "target": 'tcpdump -Q in --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw',
        "replacement": 'tcpdump --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw',
        "tests": ["tests/test_linux_scripts_static.py::test_p15_equivalence_script_dual_ingress_and_flow_loop"],
        "desc": "Drop '-Q in' ingress-only capture flag on v-lan-gw in scripts/equivalence_test.sh (Prompt 15)",
        "should_catch": "tests/test_linux_scripts_static.py::test_p15_equivalence_script_dual_ingress_and_flow_loop",
    },
    {
        "id": "M35",
        "file": "scripts/equivalence_test.sh",
        "target": 'tcpdump --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port ${TLS_PORT}"',
        "replacement": 'tcpdump --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port 8443"',
        "tests": ["tests/test_linux_scripts_static.py::test_tls_port_single_source_of_truth_and_tcpdump_filter"],
        "desc": "Revert legacy tcpdump filter port to stale 8443 in scripts/equivalence_test.sh (Prompt 15)",
        "should_catch": "tests/test_linux_scripts_static.py::test_tls_port_single_source_of_truth_and_tcpdump_filter",
    },
    {
        "id": "M36",
        "file": "scripts/equivalence_test.sh",
        "target": '            --max-connections "$SENSOR_NEED" \\\n            --time-scale 0.005 \\',
        "replacement": '            --max-connections "$SENSOR_NEED" \\\n            --time-scale 0.05 \\',
        "tests": ["tests/test_linux_scripts_static.py::test_p15_equivalence_script_dual_ingress_and_flow_loop"],
        "desc": "Raise generator --time-scale above 0.005 in scripts/equivalence_test.sh (Prompt 15)",
        "should_catch": "tests/test_linux_scripts_static.py::test_p15_equivalence_script_dual_ingress_and_flow_loop",
    },
]


def custom_ignore(dir_path: str, names: List[str]) -> List[str]:
    ignored = []
    p = Path(dir_path)
    for name in names:
        if name in {
            ".git",
            ".venv",
            "results",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".coverage",
            "coverage",
            "paper",
            "review",
            "artifacts",
            "figures",
        }:
            ignored.append(name)
        elif name == "models" and p == REPO_ROOT:
            # Only ignore root models/ dir (which contains giant binaries if any)
            ignored.append(name)
    return ignored


def copy_clean_repo(dest: Path):
    shutil.copytree(REPO_ROOT, dest, ignore=custom_ignore, dirs_exist_ok=True)


def run_tests_in_dir(work_dir: Path, test_targets: List[str], fail_fast: bool = False) -> Tuple[int, str]:
    extra = ["-x"] if fail_fast else []
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "ignore"] + extra + test_targets
    env = os.environ.copy()
    env["PYTHONPATH"] = str(work_dir)
    proc = subprocess.run(
        cmd,
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode, out


def run_mutation_audit(only_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    print("=== Running Adversarial Mutation Testing Suite ===", flush=True)
    results = []
    invalid_or_failed = False

    # 0. Single isolated workspace copy + global baseline run across all unique test targets
    selected_mutations = [m for m in MUTATIONS if not only_ids or m["id"] in only_ids]
    all_test_targets = sorted(list({t for m in selected_mutations for t in m["tests"]}))
    print(f"\n--- Step 0: Running Global Baseline Suite ({len(all_test_targets)} targets, no mutation) ---", flush=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="audit_mut_work_"))
    try:
        copy_clean_repo(tmp_dir)
        g_rc, g_out = run_tests_in_dir(tmp_dir, all_test_targets)
        g_last = g_out.splitlines()[-1] if g_out else ""
        if g_rc != 0:
            print(f"  [GLOBAL BASELINE FAILED] rc={g_rc} ({g_last})", flush=True)
            sys.exit(1)
        print(f"  [GLOBAL BASELINE PASSED] ({g_last})", flush=True)

        for m in selected_mutations:
            m_id = m["id"]
            print(f"\n--- Running Mutation {m_id}: {m['desc']} ---", flush=True)
            target_file = tmp_dir / m["file"]
            if not target_file.exists():
                print(f"  [INVALID] File missing: {m['file']}", flush=True)
                invalid_or_failed = True
                results.append(
                    {
                        "id": m_id,
                        "desc": m["desc"],
                        "target_found": "no",
                        "status": "INVALID (file missing)",
                        "file": m["file"],
                        "output": "",
                        "should_catch": m["should_catch"],
                    }
                )
                continue

            content = target_file.read_text(encoding="utf-8")
            occ = content.count(m["target"])
            if occ != 1:
                print(f"  [INVALID] Target occurred {occ} times (expected exactly 1) in {m['file']}", flush=True)
                invalid_or_failed = True
                results.append(
                    {
                        "id": m_id,
                        "desc": m["desc"],
                        "target_found": "no",
                        "status": "INVALID (target not found)" if occ == 0 else f"INVALID (target matched {occ}x)",
                        "file": m["file"],
                        "output": "",
                        "should_catch": m["should_catch"],
                    }
                )
                continue

            try:
                # Apply mutation and assert file content actually changed
                mutated_content = content.replace(m["target"], m["replacement"], 1)
                assert mutated_content != content, f"Mutation {m_id} did not change content of {m['file']}!"
                target_file.write_text(mutated_content, encoding="utf-8")
                pycache_dir = target_file.parent / "__pycache__"
                if pycache_dir.exists():
                    shutil.rmtree(pycache_dir, ignore_errors=True)
                re_read = target_file.read_text(encoding="utf-8")
                assert re_read != content, f"On-disk content of {m['file']} did not change after applying {m_id}!"

                # Run tests with mutation
                mut_rc, mut_out = run_tests_in_dir(tmp_dir, m["tests"], fail_fast=True)
                raw_last = mut_out.splitlines()[-1] if mut_out else ""
                last_line = re.sub(r"\s+in\s+[0-9.]+s.*$", "", raw_last)
                if mut_rc != 0:
                    print(f"  [KILLED] Tests failed as expected! rc={mut_rc} ({last_line})", flush=True)
                    results.append(
                        {
                            "id": m_id,
                            "desc": m["desc"],
                            "target_found": "yes",
                            "status": "KILLED",
                            "file": m["file"],
                            "output": last_line,
                            "should_catch": m["should_catch"],
                        }
                    )
                else:
                    print("  [SURVIVED] Tests passed despite mutation! (WEAK TEST DETECTED)", flush=True)
                    invalid_or_failed = True
                    results.append(
                        {
                            "id": m_id,
                            "desc": m["desc"],
                            "target_found": "yes",
                            "status": "SURVIVED",
                            "file": m["file"],
                            "output": last_line,
                            "should_catch": m["should_catch"],
                        }
                    )
            finally:
                target_file.write_text(content, encoding="utf-8")
                pycache_dir = target_file.parent / "__pycache__"
                if pycache_dir.exists():
                    shutil.rmtree(pycache_dir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("\n================== Mutation Results Summary ==================", flush=True)
    killed = sum(1 for r in results if r["status"] == "KILLED")
    survived = sum(1 for r in results if r["status"] == "SURVIVED")
    base_fails = sum(1 for r in results if r["status"] == "BASELINE FAILS")
    invalid = sum(1 for r in results if str(r["status"]).startswith("INVALID"))
    print(
        f"Total: {len(results)} | KILLED: {killed} | SURVIVED: {survived} | BASELINE FAILS: {base_fails} | INVALID: {invalid}", flush=True
    )

    # Generate markdown table
    md_lines = [
        "# Mutation Testing Audit Results (`audit/mutation_results.md`)\n",
        f"**Summary**: Total: {len(results)} | **KILLED**: {killed} | **SURVIVED**: {survived} | **BASELINE FAILS**: {base_fails} | **INVALID**: {invalid}\n",
        "> **Historical Honesty Note (Prompt 6 §6)**: In commit `54b5f81` (Prompt 4 audit), **8 of the 17 mutants** (`M6, M7, M8, M9, M10, M10b, M15, M16`) had target strings that did not match the source files and were therefore invalid until `audit/mutation_runner.py` was updated with exact single-occurrence assertions and disk-diff verification.\n",
        "| ID | File | Description | target found: yes/no | Result | Output / Failure Line | Test that Should Catch |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        status_md = f"**{r['status']}**" if r["status"] != "KILLED" else r["status"]
        md_lines.append(
            f"| {r['id']} | `{r['file']}` | {r['desc']} | {r['target_found']} | {status_md} | `{r['output']}` | `{r['should_catch']}` |"
        )
    md_lines.append("")

    out_md = REPO_ROOT / "audit" / "mutation_results.md"
    out_md.write_text("\n".join(md_lines), encoding="utf-8")
    print(f"Report written to: {out_md}", flush=True)
    if invalid_or_failed:
        sys.exit(1)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", default=None, help="Comma-separated mutation IDs to run (e.g. M1,M3)")
    args = parser.parse_args()
    only = [x.strip() for x in args.only.split(",")] if args.only else None
    res = run_mutation_audit(only)
