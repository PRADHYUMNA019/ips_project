# Track B Results — Synopsis/Review-1 Complete Evaluation (`docs/RESULTS_TRACKB.md`)

> **Evidence Class:** `REAL PUBLIC DATA — OFFLINE / SIMULATED` (flow-statistic datasets; frozen protocol `docs/EVAL_PROTOCOL_SYNOPSIS.md` committed in `262db61` BEFORE any model ran).
> **Honesty Boundary:** Track B CSV/binetflow results are **NOT** evidence about the eBPF/XDP fast path (`docs/SCOPE_AND_TRACKS.md`). Resource figures are measured on an **x86 Windows host, NOT the target device**; energy figures are **`ESTIMATE`**.
> **Terminology:** Leave-one-attack-class-out (LOAO) evaluates **unseen attack classes**, NOT true CVE zero-day exploits.

## 1a. Balanced / Capped Subsample Model Comparison (Selected on Validation Balanced Accuracy — Never Test)

| Dataset | Model | Kind | Val BA | Test Prec | Test Rec | Test F1 | Test BA | AUROC | FPR@TPR90 | Size (KB) | Lat b1 p50 (µs) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cic_ids2018` | `RandomForest` | `supervised` | 0.8909 | 0.9335 | 0.8417 | 0.8843 | 0.8955 | 0.9665 | 0.1325 | 9117.9 | 13817.0 |
| `cic_ids2018` | `LinearSVM` | `supervised` | 0.8916 | 0.9333 | 0.8749 | 0.9032 | 0.9119 | 0.9477 | 0.1306 | 3.5 | 827.1 |
| `cic_ids2018` | `HoeffdingTree` | `supervised` | 0.8965 | 0.9792 | 0.8473 | 0.9085 | 0.9163 | 0.9036 | 0.4960 | 6295.9 | 63.5 |
| `cic_ids2018` | `SmallNN_INT8` | `supervised` | 0.9046 | 0.9848 | 0.8601 | 0.9182 | 0.9246 | 0.9706 | 0.1021 | 6.9 | 41.3 |
| `cic_ids2018` | `IsolationForest` | `anomaly` | 0.5709 | 0.4882 | 0.6376 | 0.5529 | 0.5453 | 0.5612 | 0.7999 | 1242.8 | 5187.4 |
| `cic_ids2018` | `Autoencoder_INT8` | `anomaly` | 0.6298 | 0.6049 | 0.6763 | 0.6383 | 0.6583 | 0.6575 | 0.6387 | 9.7 | 48.8 |
| `cic_ids2018` | `Fused(weighted:SmallNN_INT8+Autoencoder_INT8)` | `fused` | 0.9051 | 0.9784 | 0.8612 | 0.9161 | 0.9229 | 0.9707 | 0.0956 | 0.0 | 0.0 |
| `ctu13` | `RandomForest` | `supervised` | 0.9679 | 0.9356 | 0.9795 | 0.9570 | 0.9702 | 0.9972 | 0.0011 | 4514.7 | 25503.1 |
| `ctu13` | `LinearSVM` | `supervised` | 0.9118 | 0.8804 | 0.9175 | 0.8986 | 0.9226 | 0.9716 | 0.0602 | 2.0 | 1034.0 |
| `ctu13` | `HoeffdingTree` | `supervised` | 0.8400 | 0.9672 | 0.8363 | 0.8970 | 0.9099 | 0.9436 | 0.1531 | 1503.2 | 17.2 |
| `ctu13` | `SmallNN_INT8` | `supervised` | 0.9465 | 0.9450 | 0.9294 | 0.9371 | 0.9490 | 0.9861 | 0.0156 | 5.0 | 43.8 |
| `ctu13` | `IsolationForest` | `anomaly` | 0.9014 | 0.9081 | 0.8603 | 0.8835 | 0.9049 | 0.9458 | 0.1548 | 1146.8 | 4697.7 |
| `ctu13` | `Autoencoder_INT8` | `anomaly` | 0.9055 | 0.8996 | 0.8693 | 0.8839 | 0.9064 | 0.9636 | 0.1039 | 6.6 | 49.2 |
| `ctu13` | `Fused(logistic:RandomForest+Autoencoder_INT8)` | `fused` | 0.9684 | 0.9371 | 0.9786 | 0.9574 | 0.9703 | 0.9971 | 0.0007 | 0.0 | 0.0 |

## 1b. Natural-Prevalence & Full Raw Benign Test FPR (`REAL PUBLIC DATA`, `seed = 42`, P14.2)

> Computed by `python -m ips.synopsis_track.natural_prevalence` without re-tuning thresholds (thresholds remain chosen strictly on `val`). Each capture's test split is resampled to its **raw attack prevalence**, and **ALL** clean raw benign test flows strictly after `val_max_ts` are scored with **no subsampling cap** (`CIC-IDS2018`: `527,641` benign flows; `CTU-13`: `10,124` Normal flows). Raw CSVs: [`natural_prevalence_counts.csv`](../demo/evidence/track_b/natural_prevalence_counts.csv), [`natural_prevalence_metrics.csv`](../demo/evidence/track_b/natural_prevalence_metrics.csv), [`natural_prevalence_per_capture.csv`](../demo/evidence/track_b/natural_prevalence_per_capture.csv).
> **Caveat on CTU-13 `Background`:** Raw `.binetflow` files contain `95%–99.8%` unlabeled `Background` flows (`prev_incl_bg = 0.055%–1.158%`), excluded per Garcia et al. (2014). Natural-prevalence resampling below matches the **labeled** `Normal + Botnet` ratio (`35.9%` pooled; `36.1%` achieved across test scenarios with both classes; `S7_Sogou` has `0` test botnet rows).
> **Timestamp artifact noted:** `CIC-IDS2018` `2018-02-14` raw CSV contains `ts_min = 1970-01-05 03:01:17`.

| Dataset | Capture | Raw Benign | Raw Attack | Raw BG Excl. | Raw Prev (Labeled) | Raw Prev (incl. BG) | Cached Test Prev |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `cic_ids2018` | `2018-02-14` | 667,626 | 380,949 | 0 | 36.33% | 36.33% | 37.71% |
| `cic_ids2018` | `2018-02-16` | 446,772 | 601,802 | 0 | 57.39% | 57.39% | 56.21% |
| `cic_ids2018` | `2018-02-21` | 360,833 | 687,742 | 0 | 65.59% | 65.59% | 33.17% |
| `cic_ids2018` | `2018-03-01` | 238,037 | 93,063 | 0 | 28.11% | 28.11% | 40.46% |
| `cic_ids2018` | `2018-03-02` | 762,384 | 286,191 | 0 | 27.29% | 27.29% | 57.52% |
| `ctu13` | `S2_Neris` | 9,120 | 20,941 | 1,778,061 | 69.66% | 1.16% | 50.31% |
| `ctu13` | `S4_Rbot` | 25,268 | 2,580 | 1,093,228 | 9.26% | 0.23% | 40.84% |
| `ctu13` | `S5_Virut` | 4,679 | 901 | 124,252 | 16.15% | 0.69% | 44.00% |
| `ctu13` | `S6_Menti` | 7,494 | 4,630 | 546,795 | 38.19% | 0.83% | 21.20% |
| `ctu13` | `S7_Sogou` | 1,677 | 63 | 112,337 | 3.62% | 0.06% | 0.00% |
| `ctu13` | `S12_NSIS` | 7,628 | 2,168 | 315,675 | 22.13% | 0.67% | 22.65% |

| Dataset | Model | Nat Prev | Nat PR-AUC | Nat F1 | Nat Bal Acc | Nat AUROC | All-Benign Test n | All-Benign FP | All-Benign FPR |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cic_ids2018` | `RandomForest` | 42.35% | 0.9527 | 0.8829 | 0.8959 | 0.9563 | 527,641 | 9,577 | 0.01815 |
| `cic_ids2018` | `LinearSVM` | 42.35% | 0.9287 | 0.9049 | 0.9171 | 0.9439 | 527,641 | 25,197 | 0.04775 |
| `cic_ids2018` | `HoeffdingTree` | 42.35% | 0.9226 | 0.9220 | 0.9292 | 0.9275 | 527,641 | 10,513 | 0.01992 |
| `cic_ids2018` | `SmallNN_INT8` | 42.35% | 0.9707 | 0.9324 | 0.9376 | 0.9701 | 527,641 | 3,497 | 0.00663 |
| `cic_ids2018` | `IsolationForest` | 42.35% | 0.4575 | 0.5510 | 0.5655 | 0.5891 | 527,641 | 280,734 | 0.53205 |
| `cic_ids2018` | `Autoencoder_INT8` | 42.35% | 0.4692 | 0.7051 | 0.7193 | 0.6451 | 527,641 | 186,660 | 0.35376 |
| `cic_ids2018` | `Fused(logistic:SmallNN_INT8+Autoencoder_INT8)` | 42.35% | 0.9708 | 0.9324 | 0.9376 | 0.9701 | 527,641 | 3,501 | 0.00664 |
| `ctu13` | `RandomForest` | 36.05% | 0.9947 | 0.9473 | 0.9647 | 0.9965 | 10,124 | 493 | 0.04870 |
| `ctu13` | `LinearSVM` | 36.05% | 0.9555 | 0.8886 | 0.9153 | 0.9666 | 10,124 | 811 | 0.08011 |
| `ctu13` | `HoeffdingTree` | 36.05% | 0.9149 | 0.8776 | 0.8943 | 0.9301 | 10,124 | 181 | 0.01788 |
| `ctu13` | `SmallNN_INT8` | 36.05% | 0.9809 | 0.9322 | 0.9448 | 0.9850 | 10,124 | 323 | 0.03190 |
| `ctu13` | `IsolationForest` | 36.05% | 0.8632 | 0.8647 | 0.8918 | 0.9369 | 10,124 | 653 | 0.06450 |
| `ctu13` | `Autoencoder_INT8` | 36.05% | 0.9373 | 0.8681 | 0.8970 | 0.9539 | 10,124 | 769 | 0.07596 |
| `ctu13` | `Fused(logistic:RandomForest+Autoencoder_INT8)` | 36.05% | 0.9945 | 0.9458 | 0.9639 | 0.9963 | 10,124 | 512 | 0.05057 |

*Key honesty observation:* On `CIC-IDS2018`, unsupervised anomaly detectors collapse under natural prevalence and full benign evaluation (`IsolationForest` PR-AUC `0.4575`, all-benign FPR `53.2%`; `Autoencoder_INT8` PR-AUC `0.4692`, all-benign FPR `35.4%`), whereas `SmallNN_INT8` and `Fused` remain strong (`0.66%` FPR on `527,641` benign flows). On `CTU-13`, `RandomForest` and `Fused` retain high PR-AUC (`0.9947` / `0.9945`), but full-benign FPR rises to `4.87%` / `5.06%` (`493` / `512` false alarms out of `10,124` Normal flows).

## 2. Leave-One-Attack-Class-Out (LOAO — Unseen Attack Classes, 1,000-Bootstrap 95% CI)

| Dataset | Withheld Class | Model | n | Rec@FPR=0.1% [CI] | Rec@FPR=1% [CI] | Rec@FPR=5% [CI] |
| --- | --- | --- | ---: | --- | --- | --- |
| `cic_ids2018` | `Bot` | `RandomForest` | 2761 | 0.009 [0.005,0.012] | 0.735 [0.718,0.754] | 0.999 [0.998,1.000] |
| `cic_ids2018` | `Bot` | `IsolationForest` | 2761 | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] | 0.001 [0.000,0.002] |
| `cic_ids2018` | `Bot` | `Fused` | 2761 | 0.009 [0.005,0.012] | 0.735 [0.718,0.754] | 0.999 [0.998,1.000] |
| `cic_ids2018` | `BruteForce` | `RandomForest` | 1810 | 0.000 [0.000,0.000] | 0.591 [0.569,0.613] | 0.737 [0.718,0.758] |
| `cic_ids2018` | `BruteForce` | `IsolationForest` | 1810 | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] |
| `cic_ids2018` | `BruteForce` | `Fused` | 1810 | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] | 0.737 [0.718,0.758] |
| `cic_ids2018` | `DDoS` | `RandomForest` | 1592 | 0.064 [0.053,0.077] | 0.872 [0.856,0.888] | 0.982 [0.975,0.988] |
| `cic_ids2018` | `DDoS` | `IsolationForest` | 1592 | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] |
| `cic_ids2018` | `DDoS` | `Fused` | 1592 | 0.064 [0.053,0.077] | 0.877 [0.862,0.893] | 0.982 [0.975,0.988] |
| `cic_ids2018` | `DoS` | `RandomForest` | 2698 | 0.000 [0.000,0.000] | 0.173 [0.160,0.188] | 0.372 [0.356,0.390] |
| `cic_ids2018` | `DoS` | `IsolationForest` | 2698 | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] |
| `cic_ids2018` | `DoS` | `Fused` | 2698 | 0.000 [0.000,0.000] | 0.175 [0.162,0.190] | 0.373 [0.356,0.391] |
| `cic_ids2018` | `Infiltration` | `RandomForest` | 1942 | 0.007 [0.003,0.011] | 0.035 [0.027,0.043] | 0.161 [0.144,0.178] |
| `cic_ids2018` | `Infiltration` | `IsolationForest` | 1942 | 0.002 [0.000,0.004] | 0.014 [0.009,0.020] | 0.143 [0.127,0.157] |
| `cic_ids2018` | `Infiltration` | `Fused` | 1942 | 0.007 [0.003,0.011] | 0.035 [0.027,0.043] | 0.137 [0.123,0.151] |
| `ctu13` | `Menti` | `RandomForest` | 514 | 0.951 [0.932,0.969] | 0.992 [0.984,0.998] | 0.992 [0.984,0.998] |
| `ctu13` | `Menti` | `IsolationForest` | 514 | 0.000 [0.000,0.000] | 0.000 [0.000,0.000] | 0.951 [0.932,0.969] |
| `ctu13` | `Menti` | `Fused` | 514 | 0.951 [0.932,0.969] | 0.992 [0.984,0.998] | 0.992 [0.984,0.998] |
| `ctu13` | `NSIS.ay` | `RandomForest` | 444 | 0.020 [0.009,0.034] | 0.374 [0.331,0.423] | 0.513 [0.464,0.563] |
| `ctu13` | `NSIS.ay` | `IsolationForest` | 444 | 0.004 [0.000,0.011] | 0.500 [0.451,0.545] | 0.951 [0.928,0.969] |
| `ctu13` | `NSIS.ay` | `Fused` | 444 | 0.027 [0.013,0.043] | 0.417 [0.374,0.464] | 0.960 [0.939,0.978] |
| `ctu13` | `Neris` | `RandomForest` | 2125 | 0.712 [0.692,0.731] | 0.770 [0.753,0.788] | 0.851 [0.836,0.866] |
| `ctu13` | `Neris` | `IsolationForest` | 2125 | 0.000 [0.000,0.000] | 0.003 [0.001,0.005] | 0.785 [0.768,0.802] |
| `ctu13` | `Neris` | `Fused` | 2125 | 0.713 [0.694,0.732] | 0.771 [0.753,0.789] | 0.848 [0.832,0.863] |
| `ctu13` | `Rbot` | `RandomForest` | 1191 | 0.992 [0.987,0.997] | 0.994 [0.990,0.998] | 0.997 [0.993,0.999] |
| `ctu13` | `Rbot` | `IsolationForest` | 1191 | 0.000 [0.000,0.000] | 0.001 [0.000,0.003] | 0.953 [0.941,0.964] |
| `ctu13` | `Rbot` | `Fused` | 1191 | 0.992 [0.987,0.997] | 0.994 [0.990,0.998] | 0.996 [0.992,0.999] |
| `ctu13` | `Sogou` | `ALL` | 0 | N/A (`UNABLE_TO_EVALUATE_ZERO_TEST_ROWS: train=63, val=0, test=0`) | N/A | N/A |
| `ctu13` | `Virut` | `RandomForest` | 491 | 0.658 [0.617,0.701] | 0.731 [0.690,0.770] | 0.878 [0.847,0.908] |
| `ctu13` | `Virut` | `IsolationForest` | 491 | 0.008 [0.002,0.016] | 0.063 [0.043,0.086] | 0.853 [0.821,0.884] |
| `ctu13` | `Virut` | `Fused` | 491 | 0.656 [0.615,0.699] | 0.758 [0.719,0.796] | 0.886 [0.857,0.914] |

## 3. Drift Monitoring (ADWIN & Page-Hinkley, Unguarded vs. Guarded Controlled Review)

| Dataset | Detector | Guarded | Delay (win / flows) | False Alarms | Accepted | Held Review | Recovery (win) | Final F1 |
| --- | --- | --- | --- | ---: | ---: | ---: | --- | ---: |
| `cic_ids2018` | `ADWIN` | `False` | NONE / NONE | 0 | 0 | 0 | NONE | 0.0000 |
| `cic_ids2018` | `ADWIN` | `True` | NONE / NONE | 0 | 0 | 0 | NONE | 0.0000 |
| `cic_ids2018` | `PageHinkley` | `False` | NONE / NONE | 0 | 0 | 0 | NONE | 0.0000 |
| `cic_ids2018` | `PageHinkley` | `True` | NONE / NONE | 0 | 0 | 0 | NONE | 0.0000 |
| `ctu13` | `ADWIN` | `False` | 2 / 2916 | 0 | 2 | 0 | 7 | 0.8448 |
| `ctu13` | `ADWIN` | `True` | 2 / 2916 | 0 | 1 | 1 | 2 | 0.8448 |
| `ctu13` | `PageHinkley` | `False` | 1 / 1944 | 0 | 2 | 0 | 8 | 1.0000 |
| `ctu13` | `PageHinkley` | `True` | 1 / 1944 | 0 | 1 | 1 | 1 | 0.8448 |

### 3b. P14.3 Root-Cause Diagnostic: `CIC-IDS2018` Flat AE / `"drift NONE"` & Zero-Row `Sogou` LOAO Fold

- **`CIC-IDS2018` `Autoencoder_INT8` + `"drift NONE"` (raw evidence: [`p14_cic_drift_diag.json`](../demo/evidence/track_b/p14_cic_drift_diag.json)):**
  - **Not reconstruction collapse:** `X_te std = 2.3141` vs `recon std = 2.2930` (`67 / 79` features active with `std > 0.1`).
  - **Heavy-tailed benign MSE pins the calibrator sigmoid flat:** On `val` benign, raw MSE is `p50 = 0.0337`, `p95 = 0.6911`, **`p99 = 2.5115`**, `max = 9.3665` (`cal_center = 2.5115`, `cal_scale = 0.8260`). Meanwhile `95%` of `CIC-IDS2018` test attack flows have raw MSE **`<= 0.2704`** (`p50 = 0.1138`, `p95 = 0.2704`, `p99 = 2.5060`), *lower* than benign `p90` (`0.4616`). That puts almost all test scores deep in the sigmoid lower tail (`benign med = 0.0478`, `attack med = 0.0520`; same pattern in `IsolationForest`: `0.0526` vs `0.0654`).
  - **Why `0` alarms (`NONE`) and `final_metric = 0.0000`:** Across the `15` chronological windows (`50` subsampled flows fed per window = `750` total), window-mean calibrated score stays compressed in **`[0.0489, 0.1027]`** (max shift `0.0538`). Neither `ADWIN(delta=0.002)` nor `PageHinkley(delta=0.005, threshold=25.0)` fires on a `0.05` swing. At `base_tau = p99(val benign) = 0.5000`, overall test attack recall is **`0.0099`** (`ben_fpr = 0.0103`), producing `tp = 0` (`F1 = 0.0000`) in `11 / 15` windows including the final window `w14` (`2018-03-02#2`: `tp=0, fp=13, fn=851`). **No thresholds were changed.**
- **`CTU-13` `Sogou` LOAO fold (`UNABLE_TO_EVALUATE_ZERO_TEST_ROWS`):** All `63` `Sogou` botnet rows in `S7_Sogou` (`capture20110816-2.binetflow`, `1,274 s` span) occur at relative capture time **`0.088–0.422`** (`ts_epoch 1313502796..1313503222`). Under the frozen chronological `60/20/20` split, **`train = 63, val = 0, test = 0`**. Therefore `Sogou` **cannot be evaluated** in the chronological test split; it is now explicitly emitted as `UNABLE_TO_EVALUATE_ZERO_TEST_ROWS` in `loao_results.csv` instead of being silently skipped.

## 4. Event-Driven Simulator (`ALLOW` / `THROTTLE` / `BLOCK`, Seed `42`)

| Dataset | Flows | Prec | Rec | F1 | Bal Acc | FP-Block Rate | Allow / Throttle / Block | Rate-Limit Drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| `cic_ids2018` | 24000 | 0.9677 | 0.8720 | 0.9174 | 0.9241 | 0.00758 | 14266 / 404 / 9330 | 1 |
| `ctu13` | 12989 | 0.9662 | 0.9603 | 0.9633 | 0.9704 | 0.00523 | 8253 / 187 / 4549 | 18 |

## 5. Resource Profiling (`x86 Windows host, NOT target device`; Energy = `ESTIMATE`, `perf_counter_ns` repeated `>= 250 ms` on `val` batch `2,000`, P14.3)

| Dataset | Model | Size (KB) | Params | Lat p50 / p99 (µs) | Throughput (flows/s) | Peak RAM (KB) | Wall (µs/dec) | Energy EST (µJ/dec) |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| `cic_ids2018` | `RandomForest` | 8955.8 | 114300 | 13225.5 / 13803.5 | 83376 | 295.9 | 11.994 | 179.91 |
| `cic_ids2018` | `LinearSVM` | 3.5 | 80 | 634.9 / 992.7 | 860695 | 1314.2 | 1.162 | 17.43 |
| `cic_ids2018` | `HoeffdingTree` | 6295.9 | 27 | 55.6 / 141.9 | 22696 | 32.0 | 44.061 | 660.91 |
| `cic_ids2018` | `SmallNN_INT8` | 6.9 | 3105 | 21.6 / 135.9 | 8148014 | 617.7 | 0.123 | 1.84 |
| `cic_ids2018` | `IsolationForest` | 1234.5 | 13244 | 2764.6 / 3584.4 | 187746 | 123.0 | 5.326 | 79.90 |
| `cic_ids2018` | `Autoencoder_INT8` | 9.7 | 4311 | 74.0 / 92.3 | 4594580 | 2469.3 | 0.218 | 3.26 |
| `ctu13` | `RandomForest` | 4498.2 | 57246 | 12806.2 / 13573.2 | 141819 | 294.4 | 7.051 | 105.77 |
| `ctu13` | `LinearSVM` | 2.0 | 19 | 653.6 / 937.8 | 1914694 | 360.9 | 0.522 | 7.83 |
| `ctu13` | `HoeffdingTree` | 1503.6 | 23 | 10.2 / 38.0 | 104676 | 32.1 | 9.553 | 143.30 |
| `ctu13` | `SmallNN_INT8` | 5.0 | 1153 | 21.6 / 34.1 | 11191158 | 141.2 | 0.089 | 1.34 |
| `ctu13` | `IsolationForest` | 1168.3 | 13032 | 2794.6 / 3563.6 | 207197 | 123.0 | 4.826 | 72.39 |
| `ctu13` | `Autoencoder_INT8` | 6.6 | 1322 | 72.6 / 93.0 | 8654273 | 563.1 | 0.116 | 1.73 |

*Note (P14.3 before/after):* Replacing single-batch `time.process_time()` (15.6 ms Windows tick) with repeated `time.perf_counter_ns()` (`>= 250 ms`, `5–1,399` reps) eliminated all six `0.0` CPU/energy entries (`LinearSVM`, `SmallNN_INT8`, `Autoencoder_INT8` on both datasets). Energy remains an analytical **`ESTIMATE`** (`wall_s_per_decision × 15 W assumed CPU TDP`, x86 Windows host).

## 6. Dataset Cleaning & Selection Notes

- **`cic_ids2018`**: total retained `120000` (`train=72000`, `val=24000`, `test=24000`); families `{'Benign': 60000, 'BruteForce': 12000, 'DoS': 12000, 'DDoS': 12000, 'Infiltration': 12000, 'Bot': 12000}`; best model selected on **val**: **`Fused(weighted:SmallNN_INT8+Autoencoder_INT8)`**.
- **`ctu13`**: total retained `64940` (`train=38963`, `val=12988`, `test=12989`); families `{'Benign': 42598, 'Neris': 12000, 'Menti': 4630, 'Rbot': 2580, 'NSIS.ay': 2168, 'Virut': 901, 'Sogou': 63}`; best model selected on **val**: **`Fused(logistic:RandomForest+Autoencoder_INT8)`**.

### 6b. CTU-13 Chronology–Class Confound (`P14.4`)

In `CTU-13`, each scenario corresponds to one botnet family whose execution bursts cluster in specific time segments, so **elapsed time (chronology) and class / botnet family are confounded** under both the `60 / 20 / 20` chronological split and the drift-window stream:

| Scenario | Family | Raw Span (s) | Botnet Rel. Time `[min, p50, max]` | Normal Rel. Time `[min, p50, max]` | Raw 60/20/20 Botnet (`tr / va / te`) | Raw 60/20/20 Normal (`tr / va / te`) |
| --- | --- | ---: | --- | --- | --- | --- |
| `S2_Neris` | `Neris` | 15,086 | `[0.150, 0.312, 0.978]` | `[0.000, 0.403, 1.000]` | `13,178 / 3,932 / 3,831` | `4,857 / 2,079 / 2,184` |
| `S4_Rbot` | `Rbot` | 15,069 | `[0.000, 0.709, 0.999]` | `[0.000, 0.536, 1.000]` | `676 / 710 / 1,194` | `16,032 / 4,823 / 4,413` |
| `S5_Virut` | `Virut` | 1,804 | `[0.316, 0.712, 0.983]` | `[0.000, 0.451, 1.000]` | `156 / 254 / 491` | `3,190 / 862 / 627` |
| `S6_Menti` | `Menti` | 7,749 | `[0.003, 0.527, 0.995]` | `[0.000, 0.514, 1.000]` | `2,746 / 1,364 / 520` | `4,521 / 1,059 / 1,914` |
| `S7_Sogou` | `Sogou` | 1,274 | `[0.088, 0.247, 0.422]` | `[0.000, 0.496, 1.000]` | `63 / 0 / 0` | `981 / 347 / 349` |
| `S12_NSIS` | `NSIS.ay` | 4,409 | `[0.139, 0.238, 0.988]` | `[0.000, 0.291, 1.000]` | `1,545 / 179 / 444` | `4,331 / 1,781 / 1,516` |

*Implication:* `ADWIN` / `Page-Hinkley` alarms reported in Section 3 for `CTU-13` reflect transitions across scenarios/bursts (`S2 -> S4 -> S5 -> S6 -> S7 -> S12`, where class ratio and botnet family shift simultaneously) — **not** pure benign concept drift. Likewise, `S7_Sogou` yields `0` test botnet flows strictly because all `63` botnet flows ended by `42.2%` of the capture. See the dated post-hoc addendum in `docs/EVAL_PROTOCOL_SYNOPSIS.md` §6.

![Track B Comparison](../demo/figures/track_b/fig_trackb_comparison.png)
