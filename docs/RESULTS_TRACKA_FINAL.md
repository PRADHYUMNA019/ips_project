# Track A Final Offline Reproduction (`docs/RESULTS_TRACKA_FINAL.md`)

> **Command:** `python -m ips.reproduce_offline --real` | **Runtime:** `174.03 s` | **Protocol:** `docs/EVAL_PROTOCOL_FINAL.md` (`956317e`).
> **Evidence Class:** `REAL PUBLIC DATA — lab-emulated, one C2 family (Merlin), offline` (`V1/V3-offline`). CPU latency measured on **x86 Windows host (NOT on-device)**.

## 1. 1,000-Resample Bootstrap 95% CIs (`seed = 42`)

| Checkpoint | Level | AUROC [95% CI] | Recall@0.1% / @1% / @5% |
| --- | --- | --- | --- |
| `k=4` | `flow` | 0.9680 [0.9621, 0.9740] | 0.000 [0.000,0.000] / 0.005 [0.000,0.012] / 1.000 [1.000,1.000] |
| `k=4` | `capture` | 0.9680 [0.9616, 0.9795] | 0.000 [0.000,0.000] / 0.005 [0.000,0.023] / 1.000 [1.000,1.000] |
| `k=8` | `flow` | 0.9965 [0.9949, 0.9978] | 0.625 [0.582,0.661] / 0.964 [0.948,0.980] / 0.998 [0.994,1.000] |
| `k=8` | `capture` | 0.9965 [0.9951, 0.9990] | 0.625 [0.599,0.729] / 0.964 [0.953,0.984] / 0.998 [0.977,1.000] |
| `k=16` | `flow` | 1.0000 [0.9999, 1.0000] | 1.000 [1.000,1.000] / 1.000 [1.000,1.000] / 1.000 [1.000,1.000] |
| `k=16` | `capture` | 1.0000 [0.9999, 1.0000] | 1.000 [1.000,1.000] / 1.000 [1.000,1.000] / 1.000 [1.000,1.000] |
| `progressive_4_8_16_equal` | `flow` | 0.9710 [0.9579, 0.9832] | prog@1%: 0.937 [0.916,0.956] |
| `progressive_4_8_16_equal` | `capture` | 0.9710 [0.9620, 0.9991] | prog@1%: 0.937 [0.924,0.983] |

## 2. 12-Capture Leave-One-Capture-Out (LOCO) CV (`k = 8`, `INT8 reduce_range=True`)

| Held-Out Capture | n Benign | n C2 | AUROC | Recall@EVT(0.01) | Achieved FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| `D_i1800_j0` | 762 | 36 | 0.9998 | 1.0000 | 0.0026 |
| `D_i1800_j30` | 757 | 35 | 0.9960 | 0.9714 | 0.0277 |
| `D_i1800_j70` | 759 | 27 | 0.9999 | 1.0000 | 0.0145 |
| `D_i300_j0` | 529 | 134 | 0.9978 | 0.9851 | 0.0189 |
| `D_i300_j30` | 524 | 115 | 0.9999 | 1.0000 | 0.0191 |
| `D_i300_j70` | 536 | 99 | 0.9998 | 1.0000 | 0.0093 |
| `D_i30_j0` | 651 | 539 | 0.9995 | 0.9685 | 0.0061 |
| `D_i30_j30` | 657 | 467 | 0.9987 | 0.9657 | 0.0076 |
| `D_i30_j70` | 630 | 396 | 0.9990 | 0.9950 | 0.0016 |
| `D_i3600_j0` | 1097 | 24 | 0.9948 | 1.0000 | 0.0273 |
| `D_i3600_j30` | 1085 | 24 | 0.9996 | 1.0000 | 0.0055 |
| `D_i3600_j70` | 1095 | 23 | 0.9991 | 1.0000 | 0.0037 |

## 3. INT8 (`reduce_range=True/False`) vs FP32 & Threshold Calibration (`k = 16`, `α = 0.01`)

| Quant | Size (KB) | Method | Nominal α | Achieved FPR | Achieved TPR | AUROC |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| `FP32` | 21.57 | `EVT` | 0.010 | 0.00959 | 1.0000 | 0.99998 |
| `FP32` | 21.57 | `SplitConformal` | 0.010 | 0.01001 | 1.0000 | 0.99998 |
| `FP32` | 21.57 | `Mean3Sigma` | 0.010 | 0.02002 | 1.0000 | 0.99998 |
| `INT8_rr_True` | 14.82 | `EVT` | 0.010 | 0.01001 | 1.0000 | 0.99998 |
| `INT8_rr_True` | 14.82 | `SplitConformal` | 0.010 | 0.00959 | 1.0000 | 0.99998 |
| `INT8_rr_True` | 14.82 | `Mean3Sigma` | 0.010 | 0.02294 | 1.0000 | 0.99998 |
| `INT8_rr_False` | 14.82 | `EVT` | 0.010 | 0.01001 | 1.0000 | 0.99998 |
| `INT8_rr_False` | 14.82 | `SplitConformal` | 0.010 | 0.01001 | 1.0000 | 0.99998 |
| `INT8_rr_False` | 14.82 | `Mean3Sigma` | 0.010 | 0.01918 | 1.0000 | 0.99998 |

## 4. Six-Way Ablation Summary

| Ablation | Variant | AUROC | FPR@α=0.01 | Canary TPR |
| --- | --- | ---: | ---: | ---: |
| `log_iat_norm` | `with_div7_norm_k8` | 0.99648 | 0.02053 | — |
| `log_iat_norm` | `without_div7_norm_k8` | 0.97081 | 0.01291 | — |
| `masking` | `masked_MSE_all_flows_k16` | 0.94146 | 0.19834 | — |
| `masking` | `unmasked_MSE_all_flows_k16` | 0.96123 | 0.20430 | — |
| `quantization` | `FP32_k16` | 0.99998 | 0.00959 | — |
| `quantization` | `INT8_reduce_range_True_k16` | 0.99998 | 0.01001 | — |
| `threshold_method` | `EVT_k16_alpha0p01` | 0.99998 | 0.01001 | — |
| `threshold_method` | `SplitConformal_k16_alpha0p01` | 0.99998 | 0.00959 | — |
| `threshold_method` | `Mean3Sigma_k16_alpha0p01` | 0.99998 | 0.02294 | — |
| `early_exit` | `progressive_4_8_16_equal` | 0.97102 | 0.00695 | — |
| `drift_guard` | `Real_S3_SingleDevice_Poison:plain_adwin_retrain` | — | 0.00000 | 0.1043 |
| `drift_guard` | `Real_S3_SingleDevice_Poison:guarded_G1_G4` | — | 0.22140 | 1.0000 |
| `drift_guard` | `Real_S4_Coordinated_Poison:plain_adwin_retrain` | — | 0.04290 | 0.2000 |
| `drift_guard` | `Real_S4_Coordinated_Poison:guarded_G1_G4` | — | 0.23570 | 1.0000 |

## 5. Cross-Domain Zero-Shot (`TQH-C2 D -> IoT-23`, `k = 8, 16`)

| Checkpoint | Capture | n | FPR@α=0.01 | KS vs TQH Benign | Median Score |
| --- | --- | ---: | ---: | ---: | ---: |
| `k=8` | `Combined` | 141 | 1.0000 | 0.9960 | 0.1011 |
| `k=8` | `CTU-Honeypot-Capture-4-1` | 3 | 1.0000 | 1.0000 | 0.1713 |
| `k=8` | `CTU-Honeypot-Capture-5-1` | 105 | 1.0000 | 0.9960 | 0.0953 |
| `k=8` | `CTU-Honeypot-Capture-7-1` | 33 | 1.0000 | 0.9993 | 0.1426 |
| `k=16` | `Combined` | 87 | 1.0000 | 0.9996 | 0.1857 |
| `k=16` | `CTU-Honeypot-Capture-4-1` | 2 | 1.0000 | 1.0000 | 0.2202 |
| `k=16` | `CTU-Honeypot-Capture-5-1` | 64 | 1.0000 | 0.9996 | 0.1713 |
| `k=16` | `CTU-Honeypot-Capture-7-1` | 21 | 1.0000 | 1.0000 | 0.2813 |

## 6. Windows CPU Cost (`x86 Windows host, NOT on-device`)

| Checkpoint | Params | INT8 KB | FP32 KB | b1 p50 (µs) | b1 p99 (µs) | Throughput (flows/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `k=4` | 2684 | 12.43 | 12.43 | 34.5 | 52.4 | 1749046 |
| `k=8` | 3464 | 13.23 | 15.48 | 37.2 | 66.0 | 1651113 |
| `k=16` | 5024 | 14.82 | 21.57 | 34.3 | 63.3 | 1428423 |

## 7. P14.1 Reconciliation: Why P13 `k=4` (`0.7487`) Differed from P10 (`0.9658`)

See raw 5-seed (`42..46`) ablation evidence in [`demo/evidence/real/p14_k4_reconciliation.csv`](../demo/evidence/real/p14_k4_reconciliation.csv).

- **Splits, labels, and feature matrices:** Identical (`max_abs_diff = 0.00000000` for `k=4, 8, 16`).
- **Root cause (under-optimization regression in P13):** `ips/reproduce_offline.py` previously duplicated training with `epochs=20`, `batch_size=128`, `lr=3e-3`, `weight_decay=0.0` (`480` optimizer steps, no val early stopping, `D->32->8->32->D`), whereas canonical P10 `ips.models.train.train_autoencoder()` uses `epochs=50`, `batch_size=64`, `lr=4e-3`, `weight_decay=1e-5` (`2,400` optimizer steps — 5× more updates, early stopping on `val_benign`, `D->32->16->8->16->32->D`).
- **5-seed comparison (`k=4`, `INT8`):** Exact P10 = `0.9658 ± 0.0059` (seed 42: `0.9684`) vs old P13 = `0.8551 ± 0.0725` (seed 42: `0.7487` — unlucky seed under 480 steps). Loss reduction (`per_flow` vs `global`), input masking, and quantization (`reduce_range`) had near-zero effect (`0.8497–0.8551`). Toggling `epochs=50 + batch_size=64` on P13 immediately recovered `0.9672 ± 0.0042`.
- **Fix applied (no test-based architecture tuning):** `ips/reproduce_offline.py` now reuses canonical `ips.models.train.train_autoencoder()` and `export_to_onnx()`. Although `D->32->8->32->D` at 50 epochs scored `0.9862 ± 0.0083`, architecture was **not** changed after seeing test scores (Rule R5). Before/after single-seed (`42`) comparison against old P13 (tables above show new canonical P10-aligned values): **improved** `k=4` AUROC `0.7487 -> 0.9680`, `k=8` AUROC `0.9951 -> 0.9965` (Recall@0.1% `0.316 -> 0.625`), `progressive` AUROC `0.9656 -> 0.9710` (FPR `0.01656 -> 0.00695`); **worse** `k=4` Recall@0.1% `0.005 -> 0.000`, `k=16` all-flows masked AUROC `0.96308 -> 0.94146` (FPR `0.14437 -> 0.19834`), `k=16` `Mean3Sigma` FPR `0.00834 -> 0.02294`, zero-shot `IoT-23` `k=8` FPR `0.9858 -> 1.0000`, and `k=16` INT8 size `9.59 -> 14.82 KB`.
