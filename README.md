# Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks

> **Scope note (evaluation):** All inline gateway measurements are designed for an emulated resource-constrained Linux gateway (network namespaces + `veth`/bridge + cgroups; XDP in generic mode; no physical embedded hardware). On `2026-12-03` (`USER-REPORTED VM`, Ubuntu `7.0.0-38-generic`), stage-level XDP attach (`S4`) and verdict-map packet drop (`S6e`) passed (`V2`), whereas `S6` kernel-vs-offline equivalence matched `sizes`/`dirs` (`100%`) but **FAILED pre-registered timing tail targets**, `S6c` awaits re-run, and **end-to-end live Linux detection, throughput/latency, and testbed attack experiments have NOT run (`docs/LINUX_EVIDENCE.md`, overall completion ~58.5% in `docs/COMPLETION_STATUS.md`)**. Current detection metrics come strictly from **lab-emulated, one C2 family (Merlin), 4 test captures, offline** public pcaps (`TQH-C2 D`) plus `IoT-23` benign shift. Title wording is pending guide approval (`TITLE_DECISION_PENDING`).

## Overview

A two-tier encrypted-traffic Intrusion Prevention System research prototype:

- **Tier-1 Fast Path (`ebpf/ips_engine.c`, XDP/eBPF):** canonical bidirectional 5-tuple tracking (`flow_state`, `BPF_MAP_TYPE_LRU_HASH`), progressive early-flow checkpoint emission (`k = 4, 8, 16` payload packets via `BPF_RINGBUF_OUTPUT`), monotonic-TTL `verdict_map` enforcement (`BYPASS` / sticky `DROP`), Tier-0 SYN rate token bucket, and fail-open load shedding.
- **Tier-2 Slow Path (`ips/`, Python + INT8 ONNX):** masked early-flow `3N+8` metadata representation (`FEATURE_SCHEMA_VERSION = 2`), quantized autoencoder scoring, POT/GPD Extreme Value Theory + split-conformal threshold calibration, poisoning-aware drift guard (`G1–G4` + bounded step + canary rollback), and cross-connection `SlowC2Tracker`.

## Current Verification Status (Honest V1 / V2 / V3 Breakdown)

| Component | Status | Verification Class & Evidence |
|---|---|---|
| Shared `3N+8` feature extractor & streaming `pcap_to_flows` | ✅ Verified | **V1**: unit + Hypothesis fuzz tests (`tests/test_features.py`, `tests/test_prop_features.py`, `tests/test_prop_pcap_to_flows.py`) |
| Progressive `[4, 8, 16]` INT8 AE + EVT / conformal calibration | ✅ Verified | **V1**: unit + quantization rank tests (`tests/test_models.py`, `tests/test_prop_thresholds.py`, `tests/test_prop_onnx_quantization.py`) |
| Poisoning-aware drift guard (`G1–G4`) & `SlowC2Tracker` | ✅ Verified | **V1**: unit + bounded-step/rollback property tests (`tests/test_drift_guard.py`, `tests/test_prop_drift_guard.py`) |
| User-space `IPSEngine`, `MockBPFBackend` & C↔Python ABI sync | ✅ Verified | **V1**: `ebpf/generated_constants.h` + `ips/engine/c_struct_parser.py` + 50-trace C-model parity (`tests/test_kernel_source_invariants.py`) |
| Kernel fast path (`ebpf/ips_engine.c`, `S4` & `S6e`) | ✅ Stage-level attach & drop (`USER-REPORTED VM`) | **V2 (`USER-REPORTED VM`, `docs/LINUX_EVIDENCE.md`)**: clang/BCC load + verifier pass + `v-lan-gw`/`v-wan-gw` generic XDP attach (`S4`) + canonical `verdict_map` drop `2->3` (`S6e`); `S6c` lifecycle re-run pending |
| Kernel-vs-offline equivalence (`S6`) | ⚠️ Partial **FAIL** on timing tail | **V2 (`USER-REPORTED VM`, `docs/EQUIVALENCE_ANALYSIS.md`)**: `sizes=100%`, `dirs=100%`, `IAT p50=4.45 us` (`n=11`), **FAIL on `p95=1277 us` / `p99=2003 us` / `max_vec_diff=0.209`**; 3x diagnostic run pending |
| Offline public-dataset evaluation (`TQH-C2 D`, `IoT-23`) | ✅ Offline real data (scoped) | **V1 / V3-offline**: **lab-emulated, one C2 family (Merlin), 4 test captures, offline** (`docs/RESULTS_OFFLINE.md`, `docs/DATASET_AUDIT.md`) |
| Live Linux closed-loop ML detection, `A1–A5`, latency & cgroups | ❌ Pending Prompt 7 (`0%`) | **V2 / V3 — NOT DONE**: scripts hardened (`P11.1–P11.7`), no end-to-end live detection or throughput numbers yet (`docs/COMPLETION_STATUS.md`) |

## Python Version & Quick Start

Requires **Python `>=3.10,<3.15`** (verified on **Python `3.12.3`**).

### Windows PowerShell (V1 unit tests, audits & smoke pipeline — no root / no Linux VM needed)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
.\scripts\setup.ps1
.\scripts\audit.ps1
.\scripts\test.ps1
.\scripts\smoke.ps1
```

Or run the complete V1 verification suite in one command:
```powershell
.\scripts\reproduce_all.ps1
```

### Linux / macOS (CPU-only Python verification via `Makefile`)

```bash
python3 -m venv .venv
source .venv/bin/activate
make setup
make audit
make test
make smoke
```

*(For full Linux kernel/XDP bring-up inside an Ubuntu 22.04/24.04/26.04 VM — no WSL2 — see [`docs/LINUX_RUNBOOK.md`](docs/LINUX_RUNBOOK.md).)*

## Repository Layout

```text
ebpf/        XDP/eBPF C programs (ips_engine.c, xdp_v1.c, generated_constants.h, static-check stubs/)
ips/         Core Python library (features, models, engine, drift guard, offline pcap extractor, eval)
datasets/    Public dataset adapters & resumable SHA-256 downloaders (TQH-C2, IoT-23, CESNET, Kitsune)
configs/     Single-source-of-truth YAML configs (system.yaml, devices.yaml, drift.yaml)
scripts/     Windows PowerShell (*.ps1) & Linux bash (*.sh) entrypoints
audit/       Claims/title/schema consistency checker & 32-mutant adversarial mutation runner
demo/        Deterministic smoke pipeline, real-data offline scripts, figures & evidence logs
tests/       Unit, regression, and Hypothesis property/fuzz test suites
docs/        Specifications, audit reports, limitations, consistency & reproducibility docs
```

## Licensing & Honesty Policy

Code is released under the [MIT License](LICENSE); external datasets remain under their verified upstream licences ([`DATA_CARD.md`](DATA_CARD.md)). Synthetic smoke outputs carry visible watermarks and are never reported as empirical findings. See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) and [`docs/KNOWN_ISSUES.md`](docs/KNOWN_ISSUES.md) for all known architectural and verification boundaries.
