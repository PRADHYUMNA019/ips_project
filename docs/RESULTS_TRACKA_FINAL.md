# Track A Final Offline Reproduction (`docs/RESULTS_TRACKA_FINAL.md`)

> **Command:** `python -m ips.reproduce_offline --real` | **Runtime:** `63.47 s` | **Protocol:** `docs/EVAL_PROTOCOL_FINAL.md` (`956317e`).
> **Evidence Class:** `REAL PUBLIC DATA — lab-emulated, one C2 family (Merlin), offline` (`V1/V3-offline`). CPU latency measured on **x86 Windows host (NOT on-device)**.

## 1. 1,000-Resample Bootstrap 95% CIs (`seed = 42`)

| Checkpoint | Level | AUROC [95% CI] | Recall@0.1% / @1% / @5% |
| --- | --- | --- | --- |
| `k=4` | `flow` | 0.7487 [0.7331, 0.7642] | 0.005 [0.000,0.012] / 0.005 [0.000,0.012] / 0.005 [0.000,0.012] |
| `k=4` | `capture` | 0.7487 [0.7327, 0.7681] | 0.005 [0.000,0.023] / 0.005 [0.000,0.023] / 0.005 [0.000,0.023] |
| `k=8` | `flow` | 0.9951 [0.9931, 0.9969] | 0.316 [0.278,0.356] / 0.958 [0.941,0.974] / 0.995 [0.988,1.000] |
| `k=8` | `capture` | 0.9951 [0.9926, 0.9979] | 0.316 [0.298,0.341] / 0.958 [0.907,0.976] / 0.995 [0.977,1.000] |
| `k=16` | `flow` | 1.0000 [1.0000, 1.0000] | 1.000 [1.000,1.000] / 1.000 [1.000,1.000] / 1.000 [1.000,1.000] |
| `k=16` | `capture` | 1.0000 [1.0000, 1.0000] | 1.000 [1.000,1.000] / 1.000 [1.000,1.000] / 1.000 [1.000,1.000] |
| `progressive_4_8_16_equal` | `flow` | 0.9656 [0.9522, 0.9780] | prog@1%: 0.928 [0.906,0.948] |
| `progressive_4_8_16_equal` | `capture` | 0.9656 [0.9569, 0.9944] | prog@1%: 0.928 [0.916,0.983] |

## 2. 12-Capture Leave-One-Capture-Out (LOCO) CV (`k = 8`, `INT8 reduce_range=True`)

| Held-Out Capture | n Benign | n C2 | AUROC | Recall@EVT(0.01) | Achieved FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| `D_i1800_j0` | 762 | 36 | 0.9976 | 0.8611 | 0.0158 |
| `D_i1800_j30` | 757 | 35 | 0.9929 | 0.8857 | 0.0172 |
| `D_i1800_j70` | 759 | 27 | 0.9977 | 0.9630 | 0.0132 |
| `D_i300_j0` | 529 | 134 | 0.9982 | 0.9552 | 0.0151 |
| `D_i300_j30` | 524 | 115 | 0.9977 | 0.9478 | 0.0057 |
| `D_i300_j70` | 536 | 99 | 0.9990 | 0.9899 | 0.0112 |
| `D_i30_j0` | 651 | 539 | 0.9972 | 0.9629 | 0.0092 |
| `D_i30_j30` | 657 | 467 | 0.9980 | 0.9529 | 0.0122 |
| `D_i30_j70` | 630 | 396 | 0.9993 | 0.9722 | 0.0048 |
| `D_i3600_j0` | 1097 | 24 | 0.9961 | 1.0000 | 0.0246 |
| `D_i3600_j30` | 1085 | 24 | 0.9956 | 0.9167 | 0.0083 |
| `D_i3600_j70` | 1095 | 23 | 0.9994 | 1.0000 | 0.0082 |

## 3. INT8 (`reduce_range=True/False`) vs FP32 & Threshold Calibration (`k = 16`, `α = 0.01`)

| Quant | Size (KB) | Method | Nominal α | Achieved FPR | Achieved TPR | AUROC |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| `FP32` | 17.57 | `EVT` | 0.010 | 0.00709 | 1.0000 | 1.00000 |
| `FP32` | 17.57 | `SplitConformal` | 0.010 | 0.00667 | 1.0000 | 1.00000 |
| `FP32` | 17.57 | `Mean3Sigma` | 0.010 | 0.01126 | 1.0000 | 1.00000 |
| `INT8_rr_True` | 9.59 | `EVT` | 0.010 | 0.00834 | 1.0000 | 1.00000 |
| `INT8_rr_True` | 9.59 | `SplitConformal` | 0.010 | 0.00792 | 1.0000 | 1.00000 |
| `INT8_rr_True` | 9.59 | `Mean3Sigma` | 0.010 | 0.00834 | 1.0000 | 1.00000 |
| `INT8_rr_False` | 9.59 | `EVT` | 0.010 | 0.00709 | 1.0000 | 1.00000 |
| `INT8_rr_False` | 9.59 | `SplitConformal` | 0.010 | 0.00667 | 1.0000 | 1.00000 |
| `INT8_rr_False` | 9.59 | `Mean3Sigma` | 0.010 | 0.01418 | 1.0000 | 1.00000 |

## 4. Six-Way Ablation Summary

| Ablation | Variant | AUROC | FPR@α=0.01 | Canary TPR |
| --- | --- | ---: | ---: | ---: |
| `log_iat_norm` | `with_div7_norm_k8` | 0.99507 | 0.01887 | — |
| `log_iat_norm` | `without_div7_norm_k8` | 0.92515 | 0.01060 | — |
| `masking` | `masked_MSE_all_flows_k16` | 0.96308 | 0.14437 | — |
| `masking` | `unmasked_MSE_all_flows_k16` | 0.98520 | 0.15762 | — |
| `quantization` | `FP32_k16` | 1.00000 | 0.00709 | — |
| `quantization` | `INT8_reduce_range_True_k16` | 1.00000 | 0.00834 | — |
| `threshold_method` | `EVT_k16_alpha0p01` | 1.00000 | 0.00834 | — |
| `threshold_method` | `SplitConformal_k16_alpha0p01` | 1.00000 | 0.00792 | — |
| `threshold_method` | `Mean3Sigma_k16_alpha0p01` | 1.00000 | 0.00834 | — |
| `early_exit` | `progressive_4_8_16_equal` | 0.96564 | 0.01656 | — |
| `drift_guard` | `Real_S3_SingleDevice_Poison:plain_adwin_retrain` | — | 0.00000 | 0.1043 |
| `drift_guard` | `Real_S3_SingleDevice_Poison:guarded_G1_G4` | — | 0.22140 | 1.0000 |
| `drift_guard` | `Real_S4_Coordinated_Poison:plain_adwin_retrain` | — | 0.04290 | 0.2000 |
| `drift_guard` | `Real_S4_Coordinated_Poison:guarded_G1_G4` | — | 0.23570 | 1.0000 |

## 5. Cross-Domain Zero-Shot (`TQH-C2 D -> IoT-23`, `k = 8, 16`)

| Checkpoint | Capture | n | FPR@α=0.01 | KS vs TQH Benign | Median Score |
| --- | --- | ---: | ---: | ---: | ---: |
| `k=8` | `Combined` | 141 | 0.9858 | 0.9781 | 0.0774 |
| `k=8` | `CTU-Honeypot-Capture-4-1` | 3 | 1.0000 | 1.0000 | 0.1979 |
| `k=8` | `CTU-Honeypot-Capture-5-1` | 105 | 0.9809 | 0.9781 | 0.0701 |
| `k=8` | `CTU-Honeypot-Capture-7-1` | 33 | 1.0000 | 0.9990 | 0.1340 |
| `k=16` | `Combined` | 87 | 1.0000 | 0.9996 | 0.1696 |
| `k=16` | `CTU-Honeypot-Capture-4-1` | 2 | 1.0000 | 1.0000 | 0.1986 |
| `k=16` | `CTU-Honeypot-Capture-5-1` | 64 | 1.0000 | 0.9996 | 0.1677 |
| `k=16` | `CTU-Honeypot-Capture-7-1` | 21 | 1.0000 | 0.9996 | 0.2705 |

## 6. Windows CPU Cost (`x86 Windows host, NOT on-device`)

| Checkpoint | Params | INT8 KB | FP32 KB | b1 p50 (µs) | b1 p99 (µs) | Throughput (flows/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `k=4` | 1884 | 7.20 | 8.42 | 45.4 | 97.2 | 1510183 |
| `k=8` | 2664 | 8.00 | 11.47 | 42.9 | 55.2 | 1469331 |
| `k=16` | 4224 | 9.59 | 17.57 | 54.1 | 431.8 | 1346915 |
