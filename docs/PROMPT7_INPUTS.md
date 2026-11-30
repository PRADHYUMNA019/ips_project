# Reusable Phase 4–5 Inputs for Prompt 7 (`docs/PROMPT7_INPUTS.md`)

> **Purpose (Prompt 10 §8.3)**: Lists every processed dataset table, exported `INT8` ONNX model, calibration array, and configuration file already produced and verified in Phases 4–5 so **Prompt 7 inside the Ubuntu VM reuses them directly without re-downloading `2.22 GiB` of raw archives**.

---

## 1. Processed Feature Tables on Windows Host (`D:\ips_data\processed\`, `4.25 MiB` Total)

Copy these 6 Parquet files into `~/ips_data/processed/` (`export IPS_DATA_ROOT="$HOME/ips_data"`) inside the Ubuntu VM:

| Filename | Rows | Size (Bytes) | Exact SHA-256 Digest | Role |
|---|---:|---:|---|---|
| `iot23_benign_flows.parquet` | `1,447` | `167,789` | `9b6a1e7e53a9424cf2d8ab4b1c8fc5eeb033f7e481af522a04daff9647ef8578` | Cross-domain real IoT benign flows (`Hue`, `Echo`, `Somfy`) |
| `tqh_c2_d_flows.parquet` | `11,046` | `2,226,791` | `bcd260a8c2b62c50929ca5cbeeb0d4cd2b418a69222da4a80e746d071dfeb72b` | Full 12-cell extracted `TQH-C2 Testbed D` table (`100%` exact join) |
| `tqh_c2_d_train.parquet` | `3,027` | `626,607` | `0ac3ce45bd1a520853497ee60a2a7e626fb7b396b9c98b0365e4405f` | Capture-disjoint benign training split (`4` captures) |
| `tqh_c2_d_calib.parquet` | `2,511` | `526,793` | `cae382d3d6ad8b95555cc3aaa3ca84be8237581ab6665d2edf9c686a2edb907e` | Capture-disjoint benign calibration split (`3` captures) |
| `tqh_c2_d_val.parquet` | `639` | `160,738` | `06d291769a4c853dce5ed2dff6c6e8061883f2fe7980d9094dc0513013f6a78f` | Capture-disjoint validation split (`D_i300_j30`) |
| `tqh_c2_d_test.parquet` | `3,589` | `747,005` | `757bb6be97e18c7745f2c0c9a8fd4a67077aa76914fd1e7c0fca0fb482158ead` | Frozen held-out test split (`4` captures; access ONLY via `load_test_split`) |

### Copy & Verify Commands (`Windows -> Ubuntu VM`)

**Option A — Via `scp` from Windows PowerShell (`4.25 MiB`, `< 2 seconds`)**:
```powershell
scp D:\ips_data\processed\*.parquet <vm_user>@<vm_ip>:~/ips_data/processed/
```

**Option B — Via VirtualBox Shared Folder (`ips_data` -> `D:\ips_data`)**:
```bash
mkdir -p ~/ips_data/processed
sudo mount -t vboxsf ips_data /mnt/ips_data
cp /mnt/ips_data/processed/*.parquet ~/ips_data/processed/
```

**Verify Inside Ubuntu VM**:
```bash
export IPS_DATA_ROOT="$HOME/ips_data"
python -m pytest tests/test_real_pipeline_contract.py -q
```

---

## 2. Committed Models, Thresholds & Calibration Arrays (`artifacts/models_v1/`, `125.1 KiB` Total)

Already committed directly in git on branch `p10-complete` (`git clone` brings them automatically — no manual copy needed):

| File in `artifacts/models_v1/` | Size (Bytes) | SHA-256 Digest | Description |
|---|---:|---|---|
| `ae_ckpt_k4_int8.onnx` | `12,729` | `9c2311f1189d3df10ea85c29b73fb32c95d189ccad09a95cc85e66c94addab0c` | Dynamic `INT8` early-flow autoencoder (`k = 4`, `input_dim = 20`) |
| `ae_ckpt_k8_int8.onnx` | `13,547` | `1957fae69548dc01966901d8bfbcbd33df4d466cd6958da2bf1325e3fe290749` | Dynamic `INT8` early-flow autoencoder (`k = 8`, `input_dim = 32`) |
| `ae_ckpt_k16_int8.onnx` | `15,179` | `35f84bfe6d2679a33bc69bbf5a9c8292c55da80066788be76d2a7cb52c86352c` | Dynamic `INT8` early-flow autoencoder (`k = 16`, `input_dim = 56`) |
| `ae_ckpt_k4_fp32.onnx` | `12,729` | `a50ea49053713e8a0b60b7b2b8be76faae08de83684478db8cebe6ec0cca3193` | Reference `FP32` ONNX model (`k = 4`) |
| `ae_ckpt_k8_fp32.onnx` | `15,851` | `826b6419b4db9dff69fbf9962636352bd9e9f67b834bed25d48abff62df99ae7` | Reference `FP32` ONNX model (`k = 8`) |
| `ae_ckpt_k16_fp32.onnx` | `22,092` | `8e5bb0b1e6711404de670061cff73562ae7e0ad624a99d813bad88d2308ab73d` | Reference `FP32` ONNX model (`k = 16`) |
| `calib_scores_k4.npy` | `10,172` | `a6c2a7746c01681809a58c8182f3ed1af0e502049fad8f4c11c32fc774f93243` | Held-out `TQH-C2 D` benign calibration scores (`k = 4`, `n = 2,511`) |
| `calib_scores_k8.npy` | `10,172` | `bae74c8ae18ba207814141477b53900e8a63d80a6b691896748dfb4b9c23bc81` | Held-out `TQH-C2 D` benign calibration scores (`k = 8`, `n = 2,511`) |
| `calib_scores_k16.npy` | `7,936` | `b1364f9080accd2cad4dfd9d4bad53a688458a1db6beb98093416bf821b3e71d` | Held-out `TQH-C2 D` benign calibration scores (`k = 16`, `n = 1,952`) |
| `manifest.json` | `7,647` | `681c3070aa2366fb5745b81f004bfc3a6c5e2c79bff0c66236bb4977488e425c` | Calibrated `EVT` / `equal` / `front_loaded` thresholds & train feature mean/std |
| `MODEL_CARD.md` | — | — | Model provenance, metrics, intended scope, and cross-domain limitations |

---

## 3. Canonical Configurations & Kernel Source Ready for Prompt 7

- `configs/system.yaml` (`SCHEMA_VERSION = 4`, `early_n = 16`, `checkpoints = [4, 8, 16]`, `flow_idle_s = 120`, `drop_ttl_s = 60`, `bypass_ttl_s = 300`, `flow_map_max = 4096`, `verdict_map_max = 4096`).
- `configs/devices.yaml` (`12` emulated IoT devices across `sensor`, `smart_plug`, `thermostat`, `camera` in `10.0.1.0/24`).
- `ips/drift/guard.py` (`GuardConfig` parameters `G1–G4`, bounded step $\gamma = 1.30$, rollback `0.35`).
- `ebpf/generated_constants.h` + `ebpf/ips_engine.c` (`V2-compile` verified with `0` warnings; ready for `BCCKernelBackend` in `ips/engine/engine.py`).
- **Note for Live Emulated Testbed (`scripts/verify_linux.sh`)**: As shown in `docs/RESULTS_OFFLINE.md` §3, anomaly models must be calibrated on the target network's benign baseline. For the 12-device Linux `ip netns` testbed in Prompt 7, reuse `artifacts/models_v1/` for offline `TQH-C2` benchmarks and train/calibrate a testbed-specific model card (`models/model_card.json`) on clean `traffic/benign_*.py` captures before measuring inline `enforce` mode.
