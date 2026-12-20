# Track B Results — Synopsis/Review-1 Complete Evaluation (`docs/RESULTS_TRACKB.md`)

> **Evidence Class:** `REAL PUBLIC DATA — OFFLINE / SIMULATED` (flow-statistic datasets; frozen protocol `docs/EVAL_PROTOCOL_SYNOPSIS.md` committed in `262db61` BEFORE any model ran).
> **Honesty Boundary:** Track B CSV/binetflow results are **NOT** evidence about the eBPF/XDP fast path (`docs/SCOPE_AND_TRACKS.md`). Resource figures are measured on an **x86 Windows host, NOT the target device**; energy figures are **`ESTIMATE`**.
> **Terminology:** Leave-one-attack-class-out (LOAO) evaluates **unseen attack classes**, NOT true CVE zero-day exploits.

## 1. Model Comparison (Selected on Validation Balanced Accuracy — Never Test)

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

## 4. Event-Driven Simulator (`ALLOW` / `THROTTLE` / `BLOCK`, Seed `42`)

| Dataset | Flows | Prec | Rec | F1 | Bal Acc | FP-Block Rate | Allow / Throttle / Block | Rate-Limit Drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| `cic_ids2018` | 24000 | 0.9677 | 0.8720 | 0.9174 | 0.9241 | 0.00758 | 14266 / 404 / 9330 | 1 |
| `ctu13` | 12989 | 0.9662 | 0.9603 | 0.9633 | 0.9704 | 0.00523 | 8253 / 187 / 4549 | 18 |

## 5. Resource Profiling (`x86 Windows host, NOT target device`; Energy = `ESTIMATE`)

| Dataset | Model | Size (KB) | Params | Lat p50 / p99 (µs) | Throughput (flows/s) | Peak RAM (KB) | CPU (µs/dec) | Energy EST (µJ/dec) |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| `cic_ids2018` | `RandomForest` | 9117.9 | 116376 | 13817.0 / 59245.8 | 53505 | 294.5 | 15.6 | 234.4 |
| `cic_ids2018` | `LinearSVM` | 3.5 | 80 | 827.1 / 1656.7 | 312280 | 1314.1 | 0.0 | 0.0 |
| `cic_ids2018` | `HoeffdingTree` | 6295.9 | 27 | 63.5 / 427.6 | 3104 | 32.0 | 304.7 | 4570.3 |
| `cic_ids2018` | `SmallNN_INT8` | 6.9 | 3105 | 41.3 / 107.4 | 2834467 | 617.8 | 0.0 | 0.0 |
| `cic_ids2018` | `IsolationForest` | 1242.8 | 13340 | 5187.4 / 6342.3 | 49059 | 123.0 | 23.4 | 351.6 |
| `cic_ids2018` | `Autoencoder_INT8` | 9.7 | 4311 | 48.8 / 92.1 | 1970638 | 2469.4 | 0.0 | 0.0 |
| `ctu13` | `RandomForest` | 4514.7 | 57458 | 25503.1 / 28744.4 | 37305 | 291.7 | 31.2 | 468.8 |
| `ctu13` | `LinearSVM` | 2.0 | 19 | 1034.0 / 1722.2 | 329224 | 361.0 | 0.0 | 0.0 |
| `ctu13` | `HoeffdingTree` | 1503.2 | 23 | 17.2 / 72.5 | 12827 | 32.1 | 78.1 | 1171.9 |
| `ctu13` | `SmallNN_INT8` | 5.0 | 1153 | 43.8 / 79.2 | 3225286 | 141.2 | 0.0 | 0.0 |
| `ctu13` | `IsolationForest` | 1146.8 | 12782 | 4697.7 / 5523.8 | 51268 | 123.0 | 23.4 | 351.6 |
| `ctu13` | `Autoencoder_INT8` | 6.6 | 1322 | 49.2 / 72.2 | 3386386 | 563.1 | 0.0 | 0.0 |

## 6. Dataset Cleaning & Selection Notes

- **`cic_ids2018`**: total retained `120000` (`train=72000`, `val=24000`, `test=24000`); families `{'Benign': 60000, 'BruteForce': 12000, 'DoS': 12000, 'DDoS': 12000, 'Infiltration': 12000, 'Bot': 12000}`; best model selected on **val**: **`Fused(weighted:SmallNN_INT8+Autoencoder_INT8)`**.
- **`ctu13`**: total retained `64940` (`train=38963`, `val=12988`, `test=12989`); families `{'Benign': 42598, 'Neris': 12000, 'Menti': 4630, 'Rbot': 2580, 'NSIS.ay': 2168, 'Virut': 901, 'Sogou': 63}`; best model selected on **val**: **`Fused(logistic:RandomForest+Autoencoder_INT8)`**.

![Track B Comparison](../demo/figures/track_b/fig_trackb_comparison.png)
