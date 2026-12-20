# Prompt 14 Reconciliation & Realism Report (`docs/P14_REPORT.md`)

> **Branch:** `p13-complete` (base `43f99ac`, **not pushed**, never merged to `main`).
> **Constraints kept:** `ebpf/ips_engine.c` and `ebpf/xdp_v1.c` untouched (`git diff 0020372 -- ebpf/ips_engine.c ebpf/xdp_v1.c` empty); **no thresholds changed**; **no test-based architecture tuning** (Rule R5).
> **Evidence Class:** `REAL PUBLIC DATA — OFFLINE / SIMULATED` (x86 Windows host, **NOT** on-device, **NOT** live Linux XDP).

---

## Commits (1 per item, unpushed)

| Commit | Item | Summary |
| --- | --- | --- |
| `797102e` | `P14.1` | 5-seed reconciliation of Track A `k=4` (`0.9658` vs `0.7487`); `ips/reproduce_offline.py` aligned to canonical P10 `train_autoencoder()`. |
| `a4e8122` | `P14.2` | Track B natural-prevalence resampling + exact FPR on ALL raw benign test flows (`527,641` CIC-IDS2018, `10,124` CTU-13). |
| `836bba4` | `P14.3` | Replaced coarse `time.process_time()` with repeated `time.perf_counter_ns()` (`>= 250 ms`); diagnosed `CIC-IDS2018` AE / `"drift NONE"` & zero-row `Sogou` fold. |
| `3187b6b` | `P14.4` | Documented `CTU-13` chronology–class confound in `docs/EVAL_PROTOCOL_SYNOPSIS.md` §6 (post-hoc addendum) & `docs/RESULTS_TRACKB.md` §6b. |
| *(this commit)* | `P14.5` | Full auditors, `pytest`, `34/34` mutation runner, refreshed `paper/main.{md,tex,pdf}`, `docs/RTM.md`, `docs/REMAINING_WORK.md`, `docs/COMPLETION_STATUS.md`, `docs/P14_REPORT.md`. |

---

## Before / After Numbers (Including Everything That Got Worse)

### 1. Track A `reproduce_offline.py --real` (`P14.1`, seed `42`, raw 5-seed CSV: `demo/evidence/real/p14_k4_reconciliation.csv`)

Root cause: splits, labels, and feature matrices matched exactly (`max_abs_diff = 0.00000000`); P13 duplicated training with `epochs=20, batch_size=128, lr=3e-3, wd=0` (`480` steps, `D->32->8->32->D`) instead of canonical P10 `train_autoencoder()` (`epochs=50, batch_size=64, lr=4e-3, wd=1e-5`, `2,400` steps, val early stopping, `D->32->16->8->16->32->D`). Five-seed `k=4` INT8: P10 `0.9658 ± 0.0059` vs old P13 `0.8551 ± 0.0725` (seed 42 unlucky: `0.7487`). Toggling `epochs=50 + batch_size=64` on P13 recovered `0.9672 ± 0.0042`. (`D->32->8->32->D` @ 50 epochs hit `0.9862 ± 0.0083`, **not** adopted after seeing test results.)

| Metric | Before (Old P13) | After (Canonical P10 Trainer) | Direction |
| --- | ---: | ---: | --- |
| `k=4` AUROC (seed 42) | `0.7487` | `0.9680` | **Improved** |
| `k=4` Recall@0.1% FPR | `0.005` | `0.000` | **WORSE** |
| `k=8` AUROC (seed 42) | `0.9951` | `0.9965` | **Improved** |
| `k=8` Recall@0.1% FPR | `0.316` | `0.625` | **Improved** |
| `k=16` AUROC (seed 42) | `1.0000` | `1.0000` | Same |
| `progressive_4_8_16_equal` AUROC / FPR | `0.9656` / `0.01656` | `0.9710` / `0.00695` | **Improved** |
| `progressive_4_8_16_equal` Recall@1% | `0.928` | `0.937` | **Improved** |
| `k=16` all-flows masked MSE AUROC / FPR | `0.96308` / `0.14437` | `0.94146` / `0.19834` | **WORSE** |
| `k=16` all-flows unmasked MSE AUROC / FPR | `0.98520` / `0.15762` | `0.96123` / `0.20430` | **WORSE** |
| `k=16` `Mean3Sigma` achieved FPR (`α=0.01`) | `0.00834` | `0.02294` | **WORSE** |
| `k=16` `EVT` achieved FPR (`α=0.01`) | `0.00834` | `0.01001` | Closer to `0.010` |
| Zero-shot `IoT-23` `k=8` FPR / KS | `0.9858` / `0.9781` | `1.0000` / `0.9960` | **WORSE** |
| `k=16` INT8 / FP32 size (KB) | `9.59` / `17.57` | `14.82` / `21.57` | **WORSE (larger)** |
| `k=4` INT8 / FP32 size (KB) | `7.20` / `8.42` | `12.43` / `12.43` | **WORSE (larger)** |
| LOCO-CV `k=8` AUROC range (12 folds) | `0.9929–0.9994` | `0.9948–0.9999` | **Improved** |

### 2. Track B Balanced Subsample vs. Natural Prevalence (`P14.2`, `seed = 42`, `demo/evidence/track_b/natural_prevalence_*.csv`)

| Dataset | Model | Cached Subsample PR-AUC / F1 | Natural-Prev PR-AUC / F1 | All-Benign Test FPR (`n`) | Direction |
| --- | --- | --- | --- | ---: | --- |
| `cic_ids2018` | `SmallNN_INT8` | `0.9715` / `0.9188` | `0.9707` / `0.9324` | `0.00663` (`527,641`) | Stable (`0.66%` FPR) |
| `cic_ids2018` | `Fused` | `0.9718` / `0.9188` | `0.9708` / `0.9324` | `0.00664` (`527,641`) | Stable |
| `cic_ids2018` | `Autoencoder_INT8` | `0.5222` / `0.7019` | `0.4692` / `0.7051` | **`0.35376`** (`527,641`) | **WORSE (PR-AUC −0.053, 35.4% FPR)** |
| `cic_ids2018` | `IsolationForest` | `0.4888` / `0.5453` | `0.4575` / `0.5510` | **`0.53205`** (`527,641`) | **WORSE (PR-AUC −0.031, 53.2% FPR)** |
| `ctu13` | `RandomForest` | `0.9959` / `0.9552` | `0.9947` / `0.9473` | **`0.04870`** (`10,124`) | **Slightly worse** |
| `ctu13` | `Fused` | `0.9957` / `0.9538` | `0.9945` / `0.9458` | **`0.05057`** (`10,124`) | **Slightly worse** |
| `ctu13` | `Autoencoder_INT8` | `0.9499` / `0.8879` | `0.9373` / `0.8681` | **`0.07596`** (`10,124`) | **WORSE (F1 −0.020)** |
| `ctu13` | `IsolationForest` | `0.8674` / `0.8809` | `0.8632` / `0.8647` | **`0.06450`** (`10,124`) | **WORSE (F1 −0.016)** |

*Note:* `CTU-13` raw `.binetflow` files contain `95%–99.8%` unlabeled `Background` flows (`prev_incl_bg = 0.055%–1.158%`); natural-prevalence resampling matches the labeled `Normal + Botnet` ratio (`35.9%` pooled). `CIC-IDS2018` `2018-02-14` raw CSV contains an epoch timestamp artifact (`1970-01-05 03:01:17`).

### 3. Track B Energy Timing, `CIC-IDS2018` `"drift NONE"`, `Sogou`, & `CTU-13` Confound (`P14.3`, `P14.4`)

- **Energy timing fixed (`perf_counter_ns` repeated `>= 250 ms`):** All six `0.0` entries eliminated (`ESTIMATE`, `15 W` assumed TDP, x86 Windows host): `cic_ids2018`: `LinearSVM 1.162 µs / 17.43 µJ`, `SmallNN_INT8 0.123 µs / 1.84 µJ`, `Autoencoder_INT8 0.218 µs / 3.26 µJ`; `ctu13`: `LinearSVM 0.522 µs / 7.83 µJ`, `SmallNN_INT8 0.089 µs / 1.34 µJ`, `Autoencoder_INT8 0.116 µs / 1.73 µJ`. Note: single-flow batch-1 p50 latency for `Autoencoder_INT8` measured higher on this pass (`48.8 -> 74.0 µs` on CIC; `49.2 -> 72.6 µs` on CTU-13), while `SmallNN_INT8` dropped (`41.3 -> 21.6 µs`).
- **`CIC-IDS2018` flat AE / `"drift NONE"`:** Not reconstruction collapse (`X_te std = 2.314`, `recon std = 2.293`, `67/79` active features). Heavy-tailed benign MSE (`p99 = 2.5115` vs attack `p95 = 0.2704`) pins calibrated probabilities in `[0.0489, 0.1027]` across all 15 windows (`750` points fed), so neither `ADWIN` nor `PageHinkley` triggers; `tp = 0` in `11/15` windows including `w14` -> `final_metric = 0.0000`.
- **`CTU-13` `Sogou` LOAO fold:** All `63` botnet rows finish by relative capture time `0.422` (`train=63, val=0, test=0`); marked `UNABLE_TO_EVALUATE_ZERO_TEST_ROWS` in `loao_results.csv`.
- **`CTU-13` chronology–class confound:** Botnet bursts cluster unevenly (`S7_Sogou: 63/0/0`, `S4_Rbot: 676/710/1,194`, `S5_Virut: 156/254/491`, `S12_NSIS: 1,545/179/444`, `S2_Neris: 13,178/3,932/3,831`, `S6_Menti: 2,746/1,364/520`), confounding chronological splits and drift windows with class/family shifts.

### 4. Verification Summary (`P14.5`)

- `docs/COMPLETION_STATUS.md` header typo corrected (`76.00% -> 67.97%`, exact table sum).
- `ruff check .` = `0`, `yamllint` = `0`, `mypy` (`73` files) = `0`, `check_claims.py` = `0`, `check_netns_refs.py` = `0`, `check_rtm.py` = `0` (`56` rows: `DONE=39, PARTIAL=11, MISSING=2, SUPERSEDED-BY-DESIGN=4`), `check_paper_claims.py` = `0`, `check_numbers_traceable.py` = `0` (after `paper/fill_numbers.py`).
- `audit/mutation_runner.py` (full single pass): **`34 / 34 KILLED`, `0 SURVIVED`, `0 BASELINE FAILS`, `0 INVALID`**.
- `python -m pytest -q`: **`163 passed, 7 warnings in 111.72s`** (up from `159 passed` in Prompt 13; `0` failed; `tests/test_natural_prevalence.py` + `test_profile_model_inference_nonzero_energy_p14_3` added).
