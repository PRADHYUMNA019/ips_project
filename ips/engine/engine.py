#!/usr/bin/env python3
"""
ips/engine/engine.py — Closed-Loop User-Space IPS Engine v2 (WP7).

Responsibilities:
  - Compiles & attaches ebpf/ips_engine.c to v-lan-gw and v-wan-gw via BCC
    (or uses MockBPFBackend for V1 unit testing and offline simulation).
  - Consumes EARLY_FLOW events from the kernel ring buffer.
  - Computes 3N+8 normalized early-flow features via ips.features.build_early_vector.
  - Runs INT8 ONNX Runtime inference and compares MSE against EVT-calibrated threshold.
  - Logs top-3 contributing features (explain_anomaly), time_to_verdict_ms, and
    payload_packets_at_verdict (B1).
  - Writes per-5-tuple BYPASS or DROP entries with monotonic TTL into verdict_map
    when mode == "enforce" (respecting bypass: on|off ablation for N2).
  - Runs the 1 Hz Watchdog / Load Shedder that toggles cfg_map[0].shed = 1 on
    ring-buffer pressure or high lag and recovers after cooldown_s.
"""

import argparse
from array import array
import ctypes
import json
import logging
import os
import signal
import socket
import sys
import time
from collections import OrderedDict, deque
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import yaml

logger = logging.getLogger(__name__)

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_DIR)

from ips.drift.periodicity import SlowC2Tracker
from ips.engine.qualification import check as check_qualification
from ips.engine.qualification import settings_problem as qualification_settings_problem
from ips.features import build_early_vector, get_feature_names, build_valid_mask_matrix
from ips.explain import explain_anomaly
from ips.engine.schema import (
    SCHEMA_VERSION,
    VERDICT_NONE,
    VERDICT_BYPASS,
    VERDICT_DROP,
    load_system_config,
    generate_c_header,
    make_ctypes_schemas,
    make_flow_key,
    flow_key_to_canonical_tuple,
    event_to_dict,
)

try:
    import onnxruntime as ort
except ImportError:
    ort = None


HISTORY_MAX = 10_000  # records kept in memory by each long-running history


class SchemaVersionMismatchError(ValueError):
    """Raised when an event carries an unsupported kernel/user schema_version."""


class MockBPFBackend:
    """
    Pure-Python simulation of the XDP fast path maps and packet/event processing
    for deterministic V1 unit testing without Linux root/BCC.
    """

    def __init__(
        self,
        early_n: int = 16,
        checkpoints: Optional[List[int]] = None,
        flow_map_max: int = 4096,
        verdict_map_max: int = 4096,
        tier0_map_max: int = 1024,
    ):
        if checkpoints is not None and len(checkpoints) > 0:
            self.checkpoints = sorted([int(x) for x in checkpoints])
            self.early_n = max(int(early_n), max(self.checkpoints))
        else:
            self.early_n = int(early_n)
            self.checkpoints = [self.early_n]
        self.flow_map_max = max(1, int(flow_map_max))
        self.verdict_map_max = max(1, int(verdict_map_max))
        self.tier0_map_max = max(1, int(tier0_map_max))
        self.schemas = make_ctypes_schemas(self.early_n)
        self.xdp_mode = "mock-userspace"
        self.verdict_map: OrderedDict[bytes, Tuple[int, int]] = OrderedDict()  # key_bytes -> (action, expiry_ns)
        self.flow_state: OrderedDict[bytes, Dict[str, Any]] = OrderedDict()
        self.tier0_map: OrderedDict[str, Dict[str, int]] = OrderedDict()
        self.cfg = {
            "lan_ifindex": 1,
            "shed": 0,
            "debug": 0,
            "tier0_enabled": 1,
            "tier0_rate": 50,
            "tier0_capacity": 100,
        }
        self.stats = {
            "pkts_seen": 0,
            "pkts_bypassed": 0,
            "pkts_dropped_verdict": 0,
            "pkts_dropped_tier0": 0,
            "events_emitted": 0,
            "ringbuf_drop_failures": 0,
            "flow_insert_failures": 0,
            "ckpt_retry": 0,
            "ckpt_skipped_shed": 0,
        }
        self.simulate_ringbuf_full = False
        self.flow_idle_ns = 120 * 1_000_000_000
        self.tier0_block_ttl_ns = 30 * 1_000_000_000

    def set_verdict(self, fk, action: int, expiry_ns: int):
        k = bytes(fk)
        if k in self.verdict_map:
            self.verdict_map.move_to_end(k)
        elif len(self.verdict_map) >= self.verdict_map_max:
            self.verdict_map.popitem(last=False)
        self.verdict_map[k] = (int(action), int(expiry_ns))

    def get_verdict(self, fk, now_ns: int) -> int:
        k = bytes(fk)
        if k not in self.verdict_map:
            return VERDICT_NONE
        action, expiry_ns = self.verdict_map[k]
        if now_ns < expiry_ns:
            return action
        del self.verdict_map[k]
        return VERDICT_NONE

    def check_tier0_syn(self, src_ip: str, now_ns: int) -> bool:
        """Mirror ebpf/ips_engine.c::check_tier0_syn per-source SYN token bucket."""
        rate = int(self.cfg.get("tier0_rate", 50)) or 50
        cap = int(self.cfg.get("tier0_capacity", 100)) or 100
        cap_fp = cap * 1000

        if src_ip not in self.tier0_map:
            if len(self.tier0_map) >= self.tier0_map_max:
                self.tier0_map.popitem(last=False)
            self.tier0_map[src_ip] = {
                "last_ts_ns": int(now_ns),
                "blocked_until_ns": 0,
                "tokens_fp": (cap - 1) * 1000 if cap > 1 else 0,
            }
            return False

        self.tier0_map.move_to_end(src_ip)
        b = self.tier0_map[src_ip]
        if b["blocked_until_ns"] > now_ns:
            self.stats["pkts_dropped_tier0"] += 1
            return True

        elapsed_ns = max(0, int(now_ns) - b["last_ts_ns"])
        add_fp = (elapsed_ns * rate) // 1_000_000
        new_tokens = min(cap_fp, b["tokens_fp"] + add_fp)
        b["last_ts_ns"] = int(now_ns)

        if new_tokens < 1000:
            b["tokens_fp"] = 0
            b["blocked_until_ns"] = int(now_ns) + self.tier0_block_ttl_ns
            self.stats["pkts_dropped_tier0"] += 1
            return True

        b["tokens_fp"] = int(new_tokens - 1000)
        return False

    def set_shed(self, shed: int):
        self.cfg["shed"] = int(shed)

    def get_stats(self) -> Dict[str, int]:
        return dict(self.stats)

    def simulate_packet(
        self,
        src_ip: str,
        sport: int,
        dst_ip: str,
        dport: int,
        proto: str,
        payload_len: int,
        direction: int,
        now_ns: int,
        tcp_flags: int = 0,
        is_syn_only: bool = False,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """
        Simulate XDP packet processing through verdict_map and flow_state.
        Returns (xdp_action_str, emitted_early_flow_dict_or_None).
        """
        self.stats["pkts_seen"] += 1
        fk = make_flow_key(src_ip, sport, dst_ip, dport, proto)
        v = self.get_verdict(fk, now_ns)
        if v == VERDICT_BYPASS and is_syn_only:  # a new connection on a reused 5-tuple is inspected again
            del self.verdict_map[bytes(fk)]
            v = VERDICT_NONE
        if v == VERDICT_DROP:
            self.stats["pkts_dropped_verdict"] += 1
            return ("XDP_DROP", None)
        if v == VERDICT_BYPASS:
            self.stats["pkts_bypassed"] += 1
            return ("XDP_PASS_BYPASS", None)

        if is_syn_only and int(self.cfg.get("tier0_enabled", 1)) == 1:
            if self.check_tier0_syn(src_ip, now_ns):
                return ("XDP_DROP", None)

        k = bytes(fk)
        tup = flow_key_to_canonical_tuple(fk)
        reinit = False
        if k in self.flow_state:
            rec_prev = self.flow_state[k]
            if is_syn_only and (((rec_prev.get("flags_seen", 0) & 0x05) != 0) or len(rec_prev["sizes"]) > 0):
                reinit = True
            elif (now_ns - rec_prev.get("last_seen_ns", rec_prev["last_ts_ns"])) > self.flow_idle_ns:
                reinit = True

        if k not in self.flow_state or reinit:
            if k not in self.flow_state and len(self.flow_state) >= self.flow_map_max:
                self.flow_state.popitem(last=False)
            self.flow_state[k] = {
                "schema_version": SCHEMA_VERSION,
                "ip_a": tup[0],
                "port_a": tup[1],
                "ip_b": tup[2],
                "port_b": tup[3],
                "proto": tup[4],
                "initiator_ip": src_ip,
                "initiator_port": sport,
                "first_ts_ns": now_ns,
                "last_ts_ns": now_ns,
                "last_seen_ns": now_ns,
                "total_pkts": 0,
                "total_bytes": 0,
                "flags_seen": int(tcp_flags),
                "sizes": [],
                "dirs": [],
                "iat_ns": [],
                "emitted_mask": 0,
            }

        self.flow_state.move_to_end(k)
        rec = self.flow_state[k]
        rec["total_pkts"] += 1
        rec["total_bytes"] += payload_len + 40
        rec["flags_seen"] = rec.get("flags_seen", 0) | int(tcp_flags)
        rec["last_seen_ns"] = now_ns
        if payload_len > 0 and len(rec["sizes"]) < self.early_n:
            if len(rec["sizes"]) > 0:
                rec["iat_ns"].append(max(0, now_ns - rec["last_ts_ns"]))
            rec["sizes"].append(int(payload_len))
            rec["dirs"].append(int(direction))
            rec["last_ts_ns"] = now_ns

        cur_vlen = len(rec["sizes"])
        ckpt_0 = self.checkpoints[0]
        ckpt_1 = self.checkpoints[1] if len(self.checkpoints) >= 2 else self.early_n
        ckpt_2 = self.checkpoints[2] if len(self.checkpoints) >= 3 else self.early_n
        num_ckpts = len(self.checkpoints)

        # Mirror ebpf/ips_engine.c lines 419-484 line-by-line:
        ckpt_hit = -1
        if cur_vlen >= ckpt_0 and not (rec["emitted_mask"] & (1 << 0)):
            ckpt_hit = 0
        elif num_ckpts >= 2 and cur_vlen >= ckpt_1 and not (rec["emitted_mask"] & (1 << 1)):
            ckpt_hit = 1
        elif num_ckpts >= 3 and cur_vlen >= ckpt_2 and not (rec["emitted_mask"] & (1 << 2)):
            ckpt_hit = 2
        elif cur_vlen >= self.early_n and not (rec["emitted_mask"] & (1 << (num_ckpts - 1))):
            ckpt_hit = num_ckpts - 1

        if ckpt_hit >= 0:
            if self.cfg["shed"] == 1:
                self.stats["ckpt_skipped_shed"] = self.stats.get("ckpt_skipped_shed", 0) + 1
                return ("XDP_PASS", None)
            if getattr(self, "simulate_ringbuf_full", False):
                self.stats["ringbuf_drop_failures"] += 1
                self.stats["ckpt_retry"] = self.stats.get("ckpt_retry", 0) + 1
                return ("XDP_PASS", None)

            ev = dict(rec)
            ev["sizes"] = list(rec["sizes"])
            ev["dirs"] = list(rec["dirs"])
            ev["iat_ns"] = list(rec["iat_ns"])
            ev["valid_len"] = cur_vlen
            ev["checkpoint_idx"] = ckpt_hit
            self.stats["events_emitted"] += 1
            rec["emitted_mask"] |= 1 << ckpt_hit
            return ("XDP_PASS", ev)

        return ("XDP_PASS", None)

    def close(self):
        pass


class BCCKernelBackend:
    """Real Linux BCC XDP backend attaching ebpf/ips_engine.c to gateway interfaces."""

    def __init__(self, config: Dict[str, Any], lan_dev: str = "v-lan-gw", wan_dev: str = "v-wan-gw"):
        from bcc import BPF

        self.BPF = BPF
        self.config = config
        self.early_n = int(config.get("system", {}).get("early_n", 12))
        self.schemas = make_ctypes_schemas(self.early_n)
        self.lan_dev = lan_dev
        self.wan_dev = wan_dev
        self.attached_devs = []
        self.xdp_mode = "unknown"

        ebpf_dir = os.path.join(REPO_DIR, "ebpf")
        c_path = os.path.join(ebpf_dir, "ips_engine.c")
        with open(c_path, "r", encoding="utf-8") as f:
            c_src = generate_c_header(config) + "\n" + f.read()

        self.bpf = BPF(text=c_src, cflags=[f"-I{ebpf_dir}"])
        self.fn = self.bpf.load_func("xdp_ips_prog", BPF.XDP)

        for dev in (lan_dev, wan_dev):
            try:
                self.bpf.attach_xdp(dev, self.fn, 0)
                self.xdp_mode = "native-or-driver"
                self.attached_devs.append((dev, 0))
            except Exception:
                self.bpf.attach_xdp(dev, self.fn, BPF.XDP_FLAGS_SKB_MODE)
                self.xdp_mode = "generic-skb"
                self.attached_devs.append((dev, BPF.XDP_FLAGS_SKB_MODE))

        lan_ifindex = socket.if_nametoindex(lan_dev)
        wan_ifindex = socket.if_nametoindex(wan_dev)
        self.lan_ifindex = int(lan_ifindex)
        self.wan_ifindex = int(wan_ifindex)
        t0 = config.get("engine", {}).get("tier0", {})
        self.cfg_entry = self.schemas.CfgEntry(
            lan_ifindex=lan_ifindex,
            shed=0,
            debug=0,
            tier0_enabled=1 if t0.get("enabled", True) else 0,
            pad=0,
            tier0_rate=int(t0.get("bucket_refill_rate", 50)),
            tier0_capacity=int(t0.get("bucket_capacity", 100)),
        )
        cfg_map = self.bpf.get_table("cfg_map")
        cfg_map[ctypes.c_int(0)] = self.cfg_entry
        self.verdict_map = self.bpf.get_table("verdict_map")
        self.stats_map = self.bpf.get_table("stats_map")

    def set_verdict(self, fk, action: int, expiry_ns: int):
        ve = self.schemas.VerdictEntry(action=int(action), expiry_ns=int(expiry_ns))
        self.verdict_map[fk] = ve

    def get_verdict(self, fk, now_ns: int) -> int:
        """Read the live kernel verdict for a flow key (mirrors MockBPFBackend.get_verdict).

        Returns VERDICT_NONE when the key is absent or its TTL has expired. Expired entries are left for the
        kernel LRU / lazy-expiry path in ebpf/ips_engine.c to delete (user space never deletes here).
        """
        try:
            ve = self.verdict_map[fk]
        except (KeyError, IndexError):
            return VERDICT_NONE
        except Exception as exc:  # pragma: no cover - defensive: map read errors must not kill the ring-buffer callback
            logger.warning("verdict_map lookup failed: %s", exc)
            return VERDICT_NONE
        if int(now_ns) >= int(ve.expiry_ns):
            return VERDICT_NONE
        return int(ve.action)

    def set_shed(self, shed: int):
        self.cfg_entry.shed = int(shed)
        cfg_map = self.bpf.get_table("cfg_map")
        cfg_map[ctypes.c_int(0)] = self.cfg_entry

    def get_stats(self) -> Dict[str, int]:
        totals = {
            "pkts_seen": 0,
            "pkts_bypassed": 0,
            "pkts_dropped_verdict": 0,
            "pkts_dropped_tier0": 0,
            "events_emitted": 0,
            "ringbuf_drop_failures": 0,
            "flow_insert_failures": 0,
            "ckpt_retry": 0,
            "ckpt_skipped_shed": 0,
        }
        try:
            per_cpu = self.stats_map[ctypes.c_int(0)]
            for cpu_st in per_cpu:
                for k in totals:
                    totals[k] += int(getattr(cpu_st, k, 0))
        except Exception as exc:
            logger.warning("Failed to read stats_map: %s", exc)
        return totals

    def close(self):
        for dev, flags in self.attached_devs:
            try:
                self.bpf.remove_xdp(dev, flags)
            except Exception as exc:
                logger.warning("Failed to detach XDP from %s: %s", dev, exc)
        self.attached_devs.clear()


class IPSEngine:
    """User-space closed-loop inference, verdict manager, and load-shedding watchdog."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        backend: Optional[Any] = None,
        mode_override: Optional[str] = None,
        bypass_override: Optional[bool] = None,
    ):
        self.config = config if config is not None else load_system_config()
        sys_cfg = self.config.get("system", {})
        eng_cfg = self.config.get("engine", {})
        wd_cfg = eng_cfg.get("watchdog", {})

        raw_ckpts = sys_cfg.get("checkpoints", None)
        early_n_cfg = sys_cfg.get("early_n", None)
        if (
            backend is not None
            and hasattr(backend, "checkpoints")
            and backend.checkpoints == [backend.early_n]
            and early_n_cfg == backend.early_n
        ):
            self.early_n = int(backend.early_n)
            self.checkpoints = list(backend.checkpoints)
        elif raw_ckpts and len(raw_ckpts) > 0:
            self.checkpoints = sorted([int(x) for x in raw_ckpts])
            self.early_n = max(int(early_n_cfg) if early_n_cfg is not None else max(self.checkpoints), max(self.checkpoints))
        else:
            self.early_n = int(early_n_cfg) if early_n_cfg is not None else 12
            self.checkpoints = [self.early_n]

        self.alpha_spending = str(eng_cfg.get("alpha_spending", sys_cfg.get("alpha_spending", "equal")))
        self.target_fpr_key = str(eng_cfg.get("target_fpr_key", sys_cfg.get("target_fpr_key", "001")))
        self.mode = mode_override if mode_override is not None else str(eng_cfg.get("mode", sys_cfg.get("mode", "observe")))
        if bypass_override is not None:
            self.bypass_enabled = bool(bypass_override)
        else:
            b_val = sys_cfg.get("bypass", True)
            self.bypass_enabled = b_val if isinstance(b_val, bool) else (str(b_val).lower() in ("on", "true", "1"))

        self.bypass_ttl_ns = int(float(sys_cfg.get("bypass_ttl_s", 300)) * 1e9)
        self.drop_ttl_ns = int(float(sys_cfg.get("drop_ttl_s", 60)) * 1e9)
        self.feature_names = get_feature_names(self.early_n)

        # Watchdog parameters
        self.max_ringbuf_failures_per_s = int(wd_cfg.get("max_ringbuf_failures_per_s", 100))
        self.max_event_rate_per_s = int(wd_cfg.get("max_event_rate_per_s", 10000))
        self.max_engine_lag_ms = float(wd_cfg.get("max_engine_lag_ms", 500.0))
        self.cooldown_s = float(wd_cfg.get("cooldown_s", 30.0))

        self.shed_active = False
        self.shed_activated_at_s: float = 0.0
        self.last_watchdog_s: float = 0.0
        self.last_stats: Dict[str, int] = {}
        self.last_lag_ms: float = 0.0

        self.backend = (
            backend
            if backend is not None
            else MockBPFBackend(
                early_n=self.early_n,
                checkpoints=self.checkpoints,
                flow_map_max=int(sys_cfg.get("flow_map_max", 4096)),
                verdict_map_max=int(sys_cfg.get("verdict_map_max", 4096)),
            )
        )
        history = max(1, int(eng_cfg.get("decisions_history_max", 10000)))
        self.decisions_log: deque = deque(maxlen=history)  # recent decisions only; totals are counted below
        self.decisions_total = 0
        self.inference_ms_all = array("d")  # 8 bytes per decision, so full-run percentiles stay exact
        self.anomalies_total = 0
        self.verdict_counts: Dict[str, int] = {}
        self.watchdog_log: deque = deque(maxlen=HISTORY_MAX)
        self.load_warnings: List[str] = []
        self.schema_mismatch_reasons: deque = deque(maxlen=100)  # the count stays exact
        self.schema_mismatch_count = 0
        self.dedup_cache_max = max(64, int(eng_cfg.get("dedup_cache_max", 16384)))
        self._seen_flow_checkpoints: OrderedDict[Tuple[bytes, int, int], int] = OrderedDict()
        self.dedup_skipped_count = 0

        # Load model card & ONNX Runtime sessions (global + per-checkpoint) if available
        self.threshold = 0.25
        self._loaded_threshold = 0.25
        self.ckpt_thresholds: Dict[int, float] = {k: 0.25 for k in self.checkpoints}
        self.ckpt_sessions: Dict[int, Any] = {}
        self.per_class_thresholds: Dict[str, float] = {}
        self.ip_to_class: Dict[str, str] = {}
        self.ort_session = None
        self.model_source = "placeholder"

        # Tier-2 host-pair beacon tracker: ALERT-ONLY, never writes verdicts (offline it false-alarms on periodic benign IoT).
        t2 = eng_cfg.get("tier2", {}) or {}
        self.tier2_mode = str(t2.get("mode", "off")).lower()
        if self.tier2_mode in ("false", "none"):
            self.tier2_mode = "off"
        if self.tier2_mode not in ("off", "alert"):
            raise ValueError(f"engine.tier2.mode must be 'off' or 'alert', got {self.tier2_mode!r}")
        self.tier2_max_pairs = max(1, int(t2.get("max_pairs", 4096)))
        self.tier2_tracker = SlowC2Tracker(
            min_connections=int(t2.get("min_connections", 8)),
            cv_threshold=float(t2.get("cv_threshold", 0.35)),
            spectral_threshold=float(t2.get("spectral_threshold", 3.5)),
        )
        self.tier2_log: deque = deque(maxlen=HISTORY_MAX)
        self._tier2_seen_flows: OrderedDict[Tuple[bytes, int], None] = OrderedDict()
        self._tier2_pairs: OrderedDict[Tuple[str, str, int], bool] = OrderedDict()

        self._load_device_registry(sys_cfg.get("devices_path", "configs/devices.yaml"))
        self._load_model_and_thresholds(sys_cfg.get("model_path", "models/autoencoder_int8.onnx"))
        self._loaded_threshold = self.threshold
        self.adapter: Any = None
        self._setup_adaptation()

    def _setup_adaptation(self) -> None:
        """Optional live threshold adaptation (engine.adaptation in the config, or --adapt). Off by default."""
        opts = self.config.get("engine", {}).get("adaptation", {}) or {}
        mode = str(opts.get("mode", "off")).lower()
        if mode in ("off", "false", "none"):
            return
        if self.model_source != "manifest":
            raise ValueError("adaptation needs a model directory with manifest.json and calibration scores")
        from ips.drift.live import LiveDriftAdapter, load_anchor, load_canary

        model_dir = self.config["engine"]["model_dir"]
        base = model_dir if os.path.isabs(model_dir) else os.path.join(REPO_DIR, model_dir)
        canary = opts.get("canary")
        self.adapter = LiveDriftAdapter(
            mode,
            self.ckpt_thresholds,
            load_anchor(base, self.checkpoints),
            self.ip_to_class,
            load_canary(canary) if canary else None,
            target_fpr={"001": 0.001, "01": 0.01}[self.target_fpr_key],
            window=int(opts.get("window", 8)),
        )

    def _load_device_registry(self, devices_rel_path: str):
        path = os.path.join(REPO_DIR, devices_rel_path) if not os.path.isabs(devices_rel_path) else devices_rel_path
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            for dev in data.get("devices", []):
                if "ip" in dev and "class" in dev:
                    self.ip_to_class[str(dev["ip"])] = str(dev["class"])

    def _load_model_and_thresholds(self, model_rel_path: str):
        eng_cfg = self.config.get("engine", {})
        sys_cfg = self.config.get("system", {})
        model_dir = eng_cfg.get("model_dir")
        if model_dir:
            self._load_manifest_models(model_dir)
            return
        cfg_card = eng_cfg.get("model_card") or sys_cfg.get("model_card")
        if cfg_card:
            card_path = os.path.join(REPO_DIR, cfg_card) if not os.path.isabs(cfg_card) else cfg_card
        else:
            card_path = os.path.join(REPO_DIR, "models", "model_card.json")
        card_global_onnx = None
        if os.path.exists(card_path):
            try:
                with open(card_path, "r", encoding="utf-8") as f:
                    card = json.load(f)
                card_global_onnx = card.get("onnx_int8_path", card.get("onnx_fp32_path"))
                if int(card.get("early_n", self.early_n)) == self.early_n:
                    self.threshold = float(card.get("evt_calibration", {}).get("threshold", self.threshold))
                    for cls_name, info in card.get("per_class_models", {}).items():
                        if "evt_001" in info:
                            self.per_class_thresholds[cls_name] = float(info["evt_001"])
                tau_prefix = "tau_front_" if self.alpha_spending == "front_loaded" else "tau_equal_"
                tau_key = f"{tau_prefix}{self.target_fpr_key}"
                for k_str, cinfo in card.get("checkpoint_models", {}).items():
                    k_int = int(k_str)
                    if k_int in self.checkpoints:
                        self.ckpt_thresholds[k_int] = float(cinfo.get(tau_key, cinfo.get("tau_equal_001", self.threshold)))
                        c_onnx = cinfo.get("onnx_int8_path", cinfo.get("onnx_fp32_path", ""))
                        if ort is not None and c_onnx and os.path.exists(c_onnx):
                            try:
                                self.ckpt_sessions[k_int] = ort.InferenceSession(c_onnx, providers=["CPUExecutionProvider"])
                                self.model_source = "model_card"
                            except Exception as exc:
                                msg = f"Failed to load checkpoint ONNX {c_onnx}: {exc}"
                                logger.warning(msg)
                                self.load_warnings.append(msg)
            except Exception as exc:
                msg = f"Failed to load model card {card_path}: {exc}"
                logger.warning(msg)
                self.load_warnings.append(msg)

        explicit_model = eng_cfg.get("model_path") or sys_cfg.get("model_path")
        if explicit_model:
            onnx_path = os.path.join(REPO_DIR, explicit_model) if not os.path.isabs(explicit_model) else explicit_model
        elif card_global_onnx:
            onnx_path = os.path.join(REPO_DIR, card_global_onnx) if not os.path.isabs(card_global_onnx) else card_global_onnx
        else:
            onnx_path = os.path.join(REPO_DIR, model_rel_path) if not os.path.isabs(model_rel_path) else model_rel_path
        if ort is not None and onnx_path and os.path.exists(onnx_path):
            try:
                sess = ort.InferenceSession(onnx_path, providers=["CPUExecutionProvider"])
                in_shape = sess.get_inputs()[0].shape
                if len(in_shape) >= 2 and in_shape[1] == (3 * self.early_n + 8):
                    self.ort_session = sess
            except Exception as exc:
                msg = f"Failed to load global ONNX {onnx_path}: {exc}"
                logger.warning(msg)
                self.load_warnings.append(msg)
                self.ort_session = None

    def _load_manifest_models(self, model_dir: str) -> None:
        """Load the frozen per-checkpoint INT8 models and thresholds described by <model_dir>/manifest.json."""
        base = model_dir if os.path.isabs(model_dir) else os.path.join(REPO_DIR, model_dir)
        # configured target_fpr_key uses the model-card spelling: "001" = 0.001, "01" = 0.01
        suffix = {"001": "1e3", "01": "1e2"}.get(self.target_fpr_key)
        prefix = "tau_front_" if self.alpha_spending == "front_loaded" else "tau_equal_"
        try:
            if ort is None:
                raise RuntimeError("onnxruntime is not installed")
            if suffix is None:
                raise ValueError(f"unsupported target_fpr_key {self.target_fpr_key!r} (use '001' or '01')")
            with open(os.path.join(base, "manifest.json"), "r", encoding="utf-8") as f:
                models = json.load(f)["checkpoint_models"]
            thresholds: Dict[int, float] = {}
            sessions: Dict[int, Any] = {}
            for k in self.checkpoints:
                info = models[str(k)]
                thresholds[k] = float(info[prefix + suffix])
                path = os.path.join(base, info["onnx_int8_file"])
                sessions[k] = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
        except Exception as exc:
            msg = f"Failed to load model directory {base}: {exc!r}"
            logger.warning(msg)
            self.load_warnings.append(msg)
            return
        self.ckpt_thresholds.update(thresholds)
        self.ckpt_sessions.update(sessions)
        self.model_source = "manifest"

    def models_complete(self) -> bool:
        """True when every checkpoint has a real ONNX session (i.e. no placeholder scoring can happen)."""
        return all(k in self.ckpt_sessions for k in self.checkpoints)

    def observe_tier2(self, ev_dict: Dict[str, Any], fk) -> Optional[Dict[str, Any]]:
        """Register one connection per new flow with the Tier-2 tracker. Returns an alert record on first detection per pair."""
        if self.tier2_mode != "alert" or "initiator_ip" not in ev_dict:
            return None
        first_ts_ns = int(ev_dict.get("first_ts_ns", 0))
        flow_id = (bytes(fk), first_ts_ns)
        if flow_id in self._tier2_seen_flows:
            return None
        self._tier2_seen_flows[flow_id] = None
        if len(self._tier2_seen_flows) > self.dedup_cache_max:
            self._tier2_seen_flows.popitem(last=False)

        src = str(ev_dict["initiator_ip"])
        a = (str(ev_dict["ip_a"]), int(ev_dict["port_a"]))
        b = (str(ev_dict["ip_b"]), int(ev_dict["port_b"]))
        a_is_initiator = a[0] == src and a[1] == int(ev_dict.get("initiator_port", a[1]))
        dst, dport = b if a_is_initiator else a
        pair = (src, dst, dport)

        already = self._tier2_pairs.get(pair, False)
        self._tier2_pairs[pair] = already
        self._tier2_pairs.move_to_end(pair)
        if len(self._tier2_pairs) > self.tier2_max_pairs:
            old_pair, _ = self._tier2_pairs.popitem(last=False)
            self.tier2_tracker.conn_times.pop(old_pair, None)

        res = self.tier2_tracker.record_connection(src, dst, dport, first_ts_ns / 1e9)
        if not res["is_c2_beacon"] or already:
            return None
        self._tier2_pairs[pair] = True
        alert = {
            "type": "TIER2_BEACON_ALERT",
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": dport,
            "connections_observed": int(res["connections_observed"]),
            "cv": float(res["cv"]),
            "mean_interval_s": float(res.get("mean_interval_s", 0.0)),
            "first_ts_ns": first_ts_ns,
        }
        self.tier2_log.append(alert)
        logger.warning("Tier-2 beacon alert (alert-only, not blocked): %s", alert)
        return alert

    def score_vector(self, vec: np.ndarray, ckpt_n: Optional[int] = None) -> Tuple[float, np.ndarray, float]:
        """
        Score a single normalized early-flow vector (1D float32 array of length 3N+8).
        Uses the checkpoint-specific ONNX session when available, or deterministic fallback,
        computing masked MSE strictly over positions < valid_len (C1).
        Returns (mse_score, recon_vector, inference_ms).
        """
        t0 = time.perf_counter()
        n_win = int(ckpt_n) if ckpt_n is not None else self.early_n
        mask = build_valid_mask_matrix(vec)
        vec_masked = vec.astype(np.float32) * mask
        x = vec_masked.reshape(1, -1).astype(np.float32)

        sess = self.ckpt_sessions.get(n_win, None)
        if sess is None and n_win == self.early_n and self.ort_session is not None and len(vec) == (3 * self.early_n + 8):
            sess = self.ort_session

        if sess is not None:
            inp_name = sess.get_inputs()[0].name
            recon = sess.run(None, {inp_name: x})[0][0]
        else:
            # Deterministic fallback reconstruction when ONNX model file is not present
            recon = np.copy(vec_masked)
            recon[:n_win] = 0.08
            recon[2 * n_win : 3 * n_win - 1] = 5.4 / 7.0
            agg_start = 3 * n_win - 1
            recon[agg_start + 0] = 0.04  # bytes_up
            recon[agg_start + 1] = 0.04  # bytes_down
            recon[agg_start + 5] = 0.77  # mean_log_iat / 7.0
            recon[agg_start + 7] = 0.08  # first_payload_size
        sq_err = ((vec_masked - recon) ** 2) * mask
        mse = float(np.sum(sq_err) / max(1.0, float(np.sum(mask))))
        infer_ms = (time.perf_counter() - t0) * 1000.0
        return mse, recon, infer_ms

    def parse_ringbuf_event(self, data, size: int, strict: bool = False) -> Optional[Dict[str, Any]]:
        """
        Safely unpack and validate a ringbuffer event from XDP fast path (B1 / DEF-04 / P10.5).
        Validates size >= ctypes.sizeof(EarlyFlowEvent) and ev.schema_version == SCHEMA_VERSION.
        If invalid, increments schema_mismatch (and raises SchemaVersionMismatchError when strict=True);
        if schema_mismatch > 10, triggers fail-open load shedding.
        """
        expected_size = ctypes.sizeof(self.backend.schemas.EarlyFlowEvent)
        if size < expected_size:
            msg = f"Refused truncated ringbuf event: Buffer size {size} < expected {expected_size}"
            self._handle_schema_mismatch(msg)
            if strict:
                raise SchemaVersionMismatchError(msg)
            return None

        ev_struct = ctypes.cast(data, ctypes.POINTER(self.backend.schemas.EarlyFlowEvent)).contents
        if ev_struct.schema_version != SCHEMA_VERSION:
            msg = f"Refused unknown schema_version={ev_struct.schema_version}: engine expects SCHEMA_VERSION={SCHEMA_VERSION}"
            self._handle_schema_mismatch(msg)
            if strict:
                raise SchemaVersionMismatchError(msg)
            return None

        return event_to_dict(ev_struct)

    def _handle_schema_mismatch(self, reason: str):
        self.schema_mismatch_count += 1
        self.schema_mismatch_reasons.append(reason)
        logger.warning("Ring-buffer schema mismatch (#%d): %s", self.schema_mismatch_count, reason)
        if hasattr(self.backend, "stats") and "schema_mismatch" in self.backend.stats:
            self.backend.stats["schema_mismatch"] += 1
        if self.schema_mismatch_count > 10:
            if not self.shed_active:
                self.shed_active = True
                self.backend.set_shed(1)

    def handle_early_flow_event(self, ev_dict: Dict[str, Any], now_ns: Optional[int] = None) -> Dict[str, Any]:
        """
        Process one EARLY_FLOW event dictionary across progressive checkpoints (C1 / N7):
          1. Determine checkpoint window k_win (e.g., 4, 8, or 16) and extract 3*k_win+8 feature vector
          2. Run inference & compute top-3 feature attribution
          3. Apply 'Early DROP, Late BYPASS':
               - If score > tau_k at ANY checkpoint k: write VERDICT_DROP immediately
               - Else if k == final checkpoint N_K and bypass_enabled: write VERDICT_BYPASS
               - Else (intermediate checkpoint k < N_K with benign score): write nothing ('CONTINUE')
          4. Record time_to_verdict_ms and payload_packets_at_verdict (B1)
        """
        live = now_ns is None  # only then is now_ns on the same clock as the kernel timestamps
        if now_ns is None:
            now_ns = time.monotonic_ns()

        if "schema_version" in ev_dict and int(ev_dict["schema_version"]) != SCHEMA_VERSION:
            msg = f"Refused event with unsupported schema_version={ev_dict['schema_version']} (expected SCHEMA_VERSION={SCHEMA_VERSION})"
            self._handle_schema_mismatch(msg)
            raise SchemaVersionMismatchError(msg)

        sizes = ev_dict["sizes"]
        dirs = ev_dict["dirs"]
        iat_ns = ev_dict.get("iat_ns", [])
        vlen = int(ev_dict.get("valid_len", len(sizes)))
        # A retried checkpoint arrives with more packets than its window (e.g. index 0 with 5 packets), so the
        # kernel's checkpoint index, not the packet count, selects the model.
        idx = int(ev_dict.get("checkpoint_idx", -1))
        if 0 <= idx < len(self.checkpoints) and vlen >= self.checkpoints[idx]:
            ckpt_idx, k_win = idx, self.checkpoints[idx]
        else:
            k_win = vlen if vlen in self.checkpoints else self.early_n
            ckpt_idx = int(ev_dict.get("checkpoint_idx", self.checkpoints.index(k_win) if k_win in self.checkpoints else 0))

        fk = make_flow_key(
            ev_dict["ip_a"],
            ev_dict["port_a"],
            ev_dict["ip_b"],
            ev_dict["port_b"],
            ev_dict.get("proto", "TCP"),
        )
        dedup_first_ts = int(ev_dict.get("first_ts_ns", 0))
        dedup_key = (bytes(fk), dedup_first_ts, ckpt_idx)
        if dedup_key in self._seen_flow_checkpoints:
            self.dedup_skipped_count += 1
            self._seen_flow_checkpoints.move_to_end(dedup_key)
            return {
                "timestamp_ns": now_ns,
                "status": "DUPLICATE_EVENT_SKIPPED",
                "verdict_written": "DEDUP_SKIPPED",
                "checkpoint_idx": ckpt_idx,
                "checkpoint_n": k_win,
                "is_duplicate": True,
            }
        if len(self._seen_flow_checkpoints) >= self.dedup_cache_max:
            self._seen_flow_checkpoints.popitem(last=False)
        self._seen_flow_checkpoints[dedup_key] = now_ns

        iat_ms = [float(x) / 1e6 for x in iat_ns[: max(0, k_win - 1)]]
        vec = build_early_vector(sizes[:k_win], dirs[:k_win], iat_ms, early_n=k_win)
        feat_names_k = get_feature_names(k_win)

        score, recon, infer_ms = self.score_vector(vec, ckpt_n=k_win)
        init_ip = ev_dict.get("initiator_ip", ev_dict["ip_a"])
        dev_class = self.ip_to_class.get(init_ip, "global")
        # If self.threshold was explicitly overridden after init by caller/test, honour it; else use ckpt_thresholds
        thresh = self.ckpt_thresholds.get(k_win, self.threshold) if self.threshold == self._loaded_threshold else self.threshold

        if self.adapter is not None:
            thresh = self.adapter.threshold(init_ip, k_win)
        is_anomaly = bool(score > thresh)
        is_final_checkpoint = k_win >= self.checkpoints[-1]
        first_ts = int(ev_dict.get("first_ts_ns", now_ns))
        last_ts = int(ev_dict.get("last_ts_ns", now_ns))
        flow_observation_ms = max(0.0, (last_ts - first_ts) / 1e6)
        time_to_verdict_ms = flow_observation_ms + infer_ms
        self.last_lag_ms = max(0.0, (now_ns - last_ts) / 1e6)

        verdict_written = "NONE"
        if self.mode == "enforce":
            current_v = self.backend.get_verdict(fk, now_ns)
            if current_v == VERDICT_DROP:
                # DROP is sticky (C2): once dropped, subsequent checkpoints cannot overwrite with BYPASS
                verdict_written = "DROP_STICKY"
            elif is_anomaly:
                self.backend.set_verdict(fk, VERDICT_DROP, now_ns + self.drop_ttl_ns)
                verdict_written = "DROP"
            elif is_final_checkpoint and self.bypass_enabled:
                self.backend.set_verdict(fk, VERDICT_BYPASS, now_ns + self.bypass_ttl_ns)
                verdict_written = "BYPASS"
            elif not is_final_checkpoint:
                verdict_written = "CONTINUE"

        # Everything below runs after the verdict is in the kernel map.
        lat_ms = (time.monotonic_ns() - last_ts) / 1e6 if live and "last_ts_ns" in ev_dict else -1.0
        self.observe_tier2(ev_dict, fk)
        top_features = explain_anomaly((vec - recon) ** 2, feat_names_k, top_k=3)

        decision = {
            "kernel_to_verdict_ms": round(lat_ms, 3) if 0.0 <= lat_ms < 60_000.0 else None,
            "timestamp_ns": now_ns,
            "ip_a": ev_dict["ip_a"],
            "port_a": int(ev_dict["port_a"]),
            "ip_b": ev_dict["ip_b"],
            "port_b": int(ev_dict["port_b"]),
            "proto": ev_dict.get("proto", "TCP"),
            "initiator_ip": init_ip,
            "initiator_port": int(ev_dict.get("initiator_port", 0)),
            "first_ts_ns": first_ts,
            "scorer": "onnx" if k_win in self.ckpt_sessions else "placeholder",
            "device_class": dev_class,
            "checkpoint_idx": ckpt_idx,
            "checkpoint_n": k_win,
            "is_final_checkpoint": is_final_checkpoint,
            "score": round(score, 6),
            "threshold": round(thresh, 6),
            "is_anomaly": is_anomaly,
            "mode": self.mode,
            "verdict_written": verdict_written,
            "payload_packets_at_verdict": vlen,
            "total_packets_at_verdict": int(ev_dict.get("total_pkts", len(sizes))),
            "flow_observation_ms": round(flow_observation_ms, 3),
            "inference_ms": round(infer_ms, 3),
            "time_to_verdict_ms": round(time_to_verdict_ms, 3),
            "top_3_features": top_features,
        }
        if self.adapter is not None:
            change = self.adapter.observe(init_ip, k_win, score, first_ts)
            if change:
                decision["adaptation"] = change
                logger.warning("Drift adaptation: %s", change)
        self.decisions_log.append(decision)
        self.decisions_total += 1
        self.inference_ms_all.append(decision["inference_ms"])
        self.anomalies_total += int(is_anomaly)
        self.verdict_counts[verdict_written] = self.verdict_counts.get(verdict_written, 0) + 1
        return decision

    def step_watchdog(self, now_s: Optional[float] = None) -> Dict[str, Any]:
        """
        Evaluate 1 Hz watchdog telemetry and toggle kernel load-shedding (cfg.shed)
        if ring-buffer drop failures, event rate, or lag exceed configured bounds.
        """
        if now_s is None:
            now_s = time.monotonic()

        cur_stats = self.backend.get_stats()
        dt = max(1e-3, now_s - self.last_watchdog_s) if self.last_watchdog_s > 0 else 1.0

        rb_fails_delta = cur_stats.get("ringbuf_drop_failures", 0) - self.last_stats.get("ringbuf_drop_failures", 0)
        events_delta = cur_stats.get("events_emitted", 0) - self.last_stats.get("events_emitted", 0)

        rb_fail_rate = rb_fails_delta / dt
        event_rate = events_delta / dt

        overload = (
            rb_fail_rate > self.max_ringbuf_failures_per_s
            or event_rate > self.max_event_rate_per_s
            or self.last_lag_ms > self.max_engine_lag_ms
        )

        action = "STEADY"
        if overload and not self.shed_active:
            self.shed_active = True
            self.shed_activated_at_s = now_s
            self.backend.set_shed(1)
            action = "WATCHDOG_SHED_ON"
        elif overload and self.shed_active:
            self.shed_activated_at_s = now_s  # reset cooldown timer while still overloaded
        elif not overload and self.shed_active:
            if (now_s - self.shed_activated_at_s) >= self.cooldown_s:
                self.shed_active = False
                self.backend.set_shed(0)
                action = "WATCHDOG_SHED_OFF"

        self.last_watchdog_s = now_s
        self.last_stats = dict(cur_stats)
        lag_ms, self.last_lag_ms = self.last_lag_ms, 0.0  # shedding stops events, so a stale lag must not persist

        entry = {
            "timestamp_s": round(now_s, 3),
            "shed_active": self.shed_active,
            "action": action,
            "rb_fail_rate_per_s": round(rb_fail_rate, 2),
            "event_rate_per_s": round(event_rate, 2),
            "last_lag_ms": round(lag_ms, 2),
            "stats": cur_stats,
        }
        self.watchdog_log.append(entry)
        return entry

    def export_metrics_jsonl(self, out_path: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Export structured user-space + fast-path engine metrics as a JSON Lines record (P10.5 §5.1)."""
        infer_vals = np.asarray(self.inference_ms_all)
        record: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "timestamp_ns": time.monotonic_ns(),
            "mode": self.mode,
            "bypass_enabled": self.bypass_enabled,
            "checkpoints": list(self.checkpoints),
            "shed_active": self.shed_active,
            "decisions_count": self.decisions_total,
            "anomalies_detected": self.anomalies_total,
            "verdict_counts": dict(self.verdict_counts),
            "dedup_skipped_count": self.dedup_skipped_count,
            "schema_mismatch_count": self.schema_mismatch_count,
            "mean_inference_ms": round(float(np.mean(infer_vals)), 4) if infer_vals.size else 0.0,
            "p95_inference_ms": round(float(np.percentile(infer_vals, 95)), 4) if infer_vals.size else 0.0,
            "backend_stats": self.backend.get_stats(),
            "model_source": self.model_source,
            "ckpt_thresholds": {str(k): v for k, v in sorted(self.ckpt_thresholds.items())},
            "tier2_mode": self.tier2_mode,
            "tier2_alerts": list(self.tier2_log),
            "adaptation_mode": self.adapter.mode if self.adapter else "off",
            "adaptation_log": list(self.adapter.log) if self.adapter else [],
            "adaptation_windows": dict(self.adapter.status_counts) if self.adapter else {},
        }
        if extra:
            record["extra"] = extra

        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        return record


DEFAULT_MODEL_DIR = os.path.join("artifacts", "models_v1")


def apply_default_model_dir(cfg: Dict[str, Any], cli_model_dir: Optional[str] = None) -> None:
    """Pick the model source for a CLI run: --model-dir, then config, then a local model card, then artifacts/models_v1."""
    eng_cfg = cfg.setdefault("engine", {})
    if cli_model_dir:
        eng_cfg["model_dir"] = os.path.abspath(cli_model_dir)
        return
    if eng_cfg.get("model_dir") or eng_cfg.get("model_card") or cfg.get("system", {}).get("model_card"):
        return
    if not os.path.exists(os.path.join(REPO_DIR, "models", "model_card.json")):
        eng_cfg["model_dir"] = DEFAULT_MODEL_DIR


def run_cli():
    parser = argparse.ArgumentParser(description="IPS Closed-Loop User-Space Engine v2")
    parser.add_argument("--config", default=os.path.join(REPO_DIR, "configs", "system.yaml"))
    parser.add_argument("--mode", choices=["observe", "enforce"], default=None)
    parser.add_argument("--bypass", choices=["on", "off"], default=None)
    parser.add_argument("--events-out", default=None, help="Write raw kernel EARLY_FLOW events to JSONL")
    parser.add_argument("--telemetry-out", default=os.path.join(REPO_DIR, "results", "logs", "engine_v2.jsonl"))
    parser.add_argument("--duration", type=float, default=0.0, help="Run duration in seconds (0 = until interrupted)")
    parser.add_argument("--mock", action="store_true", help="Use MockBPFBackend instead of BCC")
    parser.add_argument("--dry-run", action="store_true", help="Validate config, schema, and model loading without root/BCC")
    parser.add_argument("--metrics", default=None, help="Optional path to export JSONL engine metrics on exit")
    parser.add_argument("--model-dir", default=None, help="Directory with manifest.json and ONNX models (frozen thresholds)")
    parser.add_argument("--adapt", choices=["off", "unguarded", "guarded"], default=None, help="Live threshold adaptation")
    parser.add_argument("--canary", default=None, help="canary.json from scripts/build_canary.py (used by --adapt guarded)")
    parser.add_argument(
        "--allow-placeholder-scorer",
        action="store_true",
        help="Debug only: start even when the ONNX models cannot be loaded (scores are then meaningless)",
    )
    parser.add_argument(
        "--qualification",
        default=None,
        help="File from scripts/qualify_site.py; if these models did not pass, enforce falls back to observe",
    )
    args = parser.parse_args()

    cfg = load_system_config(args.config)
    apply_default_model_dir(cfg, args.model_dir)
    if args.adapt or args.canary:
        opts = cfg.setdefault("engine", {}).setdefault("adaptation", {})
        if args.adapt:
            opts["mode"] = args.adapt
        if args.canary:
            opts["canary"] = os.path.abspath(args.canary)
    bypass_ovr = None if args.bypass is None else (args.bypass == "on")
    if args.qualification:
        problem = qualification_settings_problem(cfg)
        if problem:
            qualified, reason = False, problem
        else:
            qualified, reason = check_qualification(args.qualification, os.path.join(REPO_DIR, cfg["engine"]["model_dir"]))
        print(f"[*] qualification: {reason}", file=sys.stderr)
        if not qualified:
            args.mode = "observe"  # score and alert, never block

    if args.dry_run:
        mock_b = MockBPFBackend(early_n=int(cfg["system"]["early_n"]), checkpoints=cfg["system"].get("checkpoints"))
        eng = IPSEngine(config=cfg, backend=mock_b, mode_override=args.mode, bypass_override=bypass_ovr)
        if args.metrics:
            eng.export_metrics_jsonl(args.metrics)
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "status": "OK",
                    "early_n": int(cfg["system"]["early_n"]),
                    "checkpoints": list(cfg["system"]["checkpoints"]),
                    "mode": eng.mode,
                    "ckpt_sessions_loaded": sorted(int(k) for k in eng.ckpt_sessions.keys()),
                    "model_source": eng.model_source,
                    "ckpt_thresholds": {str(k): v for k, v in sorted(eng.ckpt_thresholds.items())},
                    "tier2_mode": eng.tier2_mode,
                    "fallback_session_loaded": eng.ort_session is not None,
                }
            )
        )
        return

    if args.mock:
        backend = MockBPFBackend(early_n=int(cfg["system"]["early_n"]), checkpoints=cfg["system"].get("checkpoints"))
    else:
        backend = BCCKernelBackend(cfg)

    engine = IPSEngine(config=cfg, backend=backend, mode_override=args.mode, bypass_override=bypass_ovr)
    if not engine.models_complete() and not (args.mock or args.allow_placeholder_scorer):
        backend.close()
        for warning in engine.load_warnings:
            print(f"[!] {warning}", file=sys.stderr)
        print(
            "ERROR: ONNX models are not loaded for every checkpoint; refusing to run with the placeholder scorer. "
            "Check onnxruntime and --model-dir, or pass --allow-placeholder-scorer for debugging.",
            file=sys.stderr,
        )
        sys.exit(2)
    os.makedirs(os.path.dirname(os.path.abspath(args.telemetry_out)), exist_ok=True)
    if args.events_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.events_out)), exist_ok=True)
    ev_fp = None
    tel_fp = open(args.telemetry_out, "w", encoding="utf-8")

    if not args.mock:

        def _ringbuf_cb(_ctx, data, size):
            ev_dict = engine.parse_ringbuf_event(data, size)
            if ev_dict is None:
                return 0
            lan_idx = int(getattr(backend, "lan_ifindex", 0))
            wan_idx = int(getattr(backend, "wan_ifindex", 0))
            if lan_idx > 0 or wan_idx > 0:
                ev_dict["lan_ifindex"] = lan_idx
                ev_dict["wan_ifindex"] = wan_idx
                ev_dict["ingress_ifindexes"] = [lan_idx if int(d) == 0 else wan_idx for d in ev_dict.get("dirs", [])]
            dec = engine.handle_early_flow_event(ev_dict)  # verdict is written before any logging
            if ev_fp:
                ev_fp.write(json.dumps(ev_dict) + "\n")
                ev_fp.flush()
            tel_fp.write(json.dumps(dec) + "\n")
            tel_fp.flush()
            return 0

        backend.bpf["events"].open_ring_buffer(_ringbuf_cb)

    print(
        f"[*] models={engine.model_source} thresholds={ {k: round(v, 6) for k, v in sorted(engine.ckpt_thresholds.items())} } "
        f"tier2={engine.tier2_mode}",
        flush=True,
    )

    stop_requested = False

    def _handle_sigterm(_signum, _frame):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_sigterm)

    if args.events_out:
        # Open events_out only after BCC compile, XDP attach, ring-buffer setup and the SIGTERM handler:
        # scripts/run_live_detection.py treats this file as the "ready" signal
        ev_fp = open(args.events_out, "w", encoding="utf-8")

    print(
        f"[*] IPS Engine v2 started | mode={engine.mode} | bypass={engine.bypass_enabled} | xdp_mode={backend.xdp_mode}",
        flush=True,
    )

    t_start = time.monotonic()
    last_wd = t_start
    try:
        while not stop_requested:
            if not args.mock:
                backend.bpf.ring_buffer_poll(timeout=100)
            else:
                time.sleep(0.1)
            now = time.monotonic()
            if (now - last_wd) >= 1.0:
                engine.step_watchdog(now)
                last_wd = now
            if args.duration > 0 and (now - t_start) >= args.duration:
                break
        if not args.mock:
            backend.bpf.ring_buffer_poll(timeout=50)  # handle events still queued before closing the logs
    except KeyboardInterrupt:
        pass
    finally:
        if ev_fp:
            ev_fp.close()
        tel_fp.close()
        if args.metrics:
            # read kernel counters before the program is detached
            engine.export_metrics_jsonl(args.metrics)
        backend.close()
        print("[*] IPS Engine v2 stopped cleanly.")


if __name__ == "__main__":
    run_cli()
