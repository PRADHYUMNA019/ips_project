# Frozen Track A Final Offline Evaluation Protocol (`docs/EVAL_PROTOCOL_FINAL.md`)

> **Pre-Registration Freeze (Rule R5)**: Committed **BEFORE** running `python -m ips.reproduce_offline --real` for Prompt 13 `C1`. Extends `docs/EXPERIMENT_PLAN.md` (`v1.0`, commit `2db779a`) with 1,000-resample capture- & flow-level bootstrap CIs, full 12-capture Leave-One-Capture-Out (LOCO) CV, `reduce_range=True` INT8 vs FP32 quantization comparison, all 6 ablations, and Windows CPU cost profiling.
> **Scope Covenant**: All results are **lab-emulated, one C2 family (Merlin HTTP/2-over-TLS), offline** Python evaluation (`REAL PUBLIC DATA — V1/V3-offline`). CPU cost is measured on an **x86 Windows host (NOT on-device)**. Zero test-set tuning is allowed.

---

## 1. Splits & Seed Discipline

- **Primary Holdout (`TQH-C2 D` capture-disjoint splits from `D:\ips_data\processed\`):**
  - `train`: `3,027` benign flows (`D_i30_j0`, `D_i300_j0`, `D_i1800_j0`, `D_i3600_j30`)
  - `calibration`: `2,511` benign flows (`D_i30_j30`, `D_i1800_j70`, `D_i3600_j70`)
  - `validation`: `639` flows (`D_i300_j30`: `524` benign, `115` C2 — diagnostics only)
  - `test`: `3,589` flows (`D_i30_j70`, `D_i300_j70`, `D_i1800_j30`, `D_i3600_j0`: `3,020` benign, `569` C2; loaded through `TEST_ACCESS.log`)
- **Cross-Domain Benign Holdout:** `Aposemat IoT-23` (`4-1` Hue, `5-1` Echo, `7-1` Somfy — `1,447` benign flows, `72.7%` UDP, zero retuning).
- **LOCO-CV (12 Folds):** Each of the 12 `TQH-C2 D` captures serves once as the held-out test capture; the remaining 11 captures' **benign flows only** are split deterministically (`75%` train / `25%` calibration) by capture/hash order so held-out capture flows never enter training or threshold calibration.
- **Seeds:** `seed = 42` for bootstrap resampling (`B = 1,000`), training seed `42` (plus reference to 5-seed `42–46` results in `docs/RESULTS_OFFLINE.md`).

---

## 2. Exact Required Outputs (`demo/evidence/real/final_offline/`)

1. **`bootstrap_cis.csv`**: `1,000`-resample **both capture-level and flow-level** 95% CIs (`seed = 42`) for `AUROC` and `recall@FPR ∈ {0.1%, 1.0%, 5.0%}` at checkpoints `k = 4, 8, 16` (`reach_k`) and progressive `[4, 8, 16]` (`equal` $\alpha/3$ budget).
2. **`loco_cv.csv`**: All 12 captures held out in turn (`AUROC`, `recall@FPR=1%`, `achieved_FPR`, `n_benign`, `n_c2`).
3. **`quantization_calibration_rr.csv`**: `Autoencoder_FP32` vs `Autoencoder_INT8 (reduce_range=False)` vs `Autoencoder_INT8 (reduce_range=True)` across `EVT (POT/GPD)`, `Split-Conformal`, and `Mean + 3σ` at nominal $\alpha \in \{0.001, 0.01, 0.05\}$ — reporting nominal vs achieved FPR and TPR.
4. **`ablations_6way.csv`**:
   - (a) Progressive `[4, 8, 16]` vs single fixed `k = 4, 8, 16`
   - (b) Masked MSE (`build_valid_mask_matrix`) vs unmasked MSE (on `all_flows` at `k = 16`)
   - (c) With vs without `/ 7.0` `log_iat` normalization (`k = 8`)
   - (d) With vs without `G1–G4` poisoning drift guard (`Real_S3` & `Real_S4` canary recall from `results_drift_replay.csv`)
   - (e) `INT8 (reduce_range=True)` vs `FP32`
   - (f) Threshold method (`EVT` vs `Split-Conformal` vs `Mean + 3σ`)
5. **`windows_cpu_cost.json`**: Batch-1 p50/p99 latency, throughput, serialized KB, labelled *"x86 Windows host, NOT on-device"*.
6. **`cross_domain_final.csv`**: Zero-shot `TQH-C2 D -> IoT-23` per-capture (`Hue`, `Echo`, `Somfy`, `Combined`) FPR at `α = 0.01` and KS statistic vs `TQH-C2` benign.
7. **`docs/RESULTS_TRACKA_FINAL.md`**: Human-readable consolidated summary + runtime.
