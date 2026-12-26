# Model Card — Progressive Early-Flow INT8 Autoencoders (`artifacts/models_v1/MODEL_CARD.md`)

## 1. Model Summary & Provenance
- **Architecture**: Three progressive checkpoint `EarlyFlowAutoencoder` MLPs (`3k+8 -> 32 -> 16 -> 8 -> 16 -> 32 -> 3k+8` with masked MSE over active slots `< valid_len`), exported to ONNX (`opset 17`) and dynamically quantized to `QUInt8` (`INT8`).
  - `ae_ckpt_k4_int8.onnx`: `k = 4`, `input_dim = 20` (`12.43 KiB`)
  - `ae_ckpt_k8_int8.onnx`: `k = 8`, `input_dim = 32` (`13.23 KiB`)
  - `ae_ckpt_k16_int8.onnx`: `k = 16`, `input_dim = 56` (`14.82 KiB`)
- **Feature Schema**: `ips/features.py` (`FEATURE_SCHEMA_VERSION = 2`); strictly excludes IP addresses, ports, DNS/SNI, JA3, and JA4 (`assert_no_forbidden_features`).
- **Training Date & Environment**: `2026-11-30` on Windows 11 (`Python 3.12.3`, `PyTorch 2.15.0+cpu`, `ONNX Runtime 1.31.1`, `OMP_NUM_THREADS=4`).
- **Training & Calibration Data (`CC BY 4.0`)**:
  - **Train (`is_attack == 0` benign ONLY)**: `3,027` benign flows from 4 capture-disjoint `TQH-C2 v1.2.0 Testbed D` pcaps (`D_i30_j0`, `D_i300_j0`, `D_i1800_j0`, `D_i3600_j30`).
  - **Calibration (`is_attack == 0` benign ONLY)**: `2,511` benign flows (`1,952` reaching `k = 16`) from 3 capture-disjoint pcaps (`D_i30_j30`, `D_i1800_j70`, `D_i3600_j70`), calibrated via POT/GPD `EVT` (`tail_quantile = 0.90`).
  - **Validation (`is_attack == 0` early-stopping)**: `524` benign flows from `D_i300_j30`.
- **Seeds**: Exported weights in this folder correspond to canonical `seed = 42` (`epochs = 50`, `batch_size = 64`, `lr = 0.004`, `weight_decay = 1e-5`); 5-seed (`42–46`) mean ± SD metrics are recorded in `demo/evidence/real/results_main.csv`.

## 2. Pre-Registered Offline Evaluation Metrics (`TQH-C2 D` Held-Out Test, `3,589` Flows)
- **Single-Checkpoint (`reach_k`, 5-seed mean ± SD, `unseen-by-the-model, trained on benign only`)**:
  - `k = 4`: `AUROC = 0.9658 ± 0.0059`, `AUPRC = 0.6580 ± 0.0293`, `TPR@α=0.01 = 0.0054` (`achieved FPR = 0.01934`)
  - `k = 8`: `AUROC = 0.9967 ± 0.0005`, `AUPRC = 0.9639 ± 0.0064`, `TPR@α=0.01 = 0.9852 ± 0.0113` (`achieved FPR = 0.01417`)
  - `k = 16`: `AUROC = 0.9999 ± 0.0000`, `AUPRC = 0.9994 ± 0.0004`, `TPR@α=0.001 = 0.9944 ± 0.0068` (`achieved FPR = 0.00092`), `TPR@α=0.01 = 1.0000` (`achieved FPR = 0.01084`)
- **Progressive `[4, 8, 16]` (`equal` $\alpha/3$ budget, end-to-end across all `3,589` test flows)**:
  - `TPR = 0.9497 ± 0.0066`, `achieved benign FPR = 0.01192`, `mean leaked C2 payload packets = 8.15` (`6.86` saved vs. `single_k16`), `median C2 TTV = 0.016 s`.
- **Inference Latency (`Windows laptop, not an embedded target`)**: `44.8 µs` (`k=4`), `44.2 µs` (`k=8`), `44.1 µs` (`k=16`) median (`batch_size = 1`).

## 3. Intended Use & Explicit Out-of-Scope Limitations
- **Intended Use**: Reproducible research benchmarking on `TQH-C2 Testbed D` and reference `INT8` ONNX session integration testing for Prompt 7 (`ips/engine/engine.py`).
- **Critical Cross-Domain Warning (`DO NOT deploy zero-shot on other networks`)**: Because these weights were trained solely on `TQH-C2`'s synthetic HTTPS client traffic (`100%` TLS), zero-shot evaluation on UDP-heavy consumer IoT hardware (`Aposemat IoT-23`, `72.7%` UDP) produces **`81.8%–100.0%` false positives** (`docs/RESULTS_OFFLINE.md` §3). Any new network or emulated testbed **must** train and calibrate its own benign baseline before enabling `enforce` mode.
- **Short-Flow Invocation Rule**: Each checkpoint model `k` is trained on flows with `raw_valid_len >= k` and must **only** be invoked when a flow reaches `k` payload packets (as enforced by `ebpf/ips_engine.c` and `IPSEngine`).
