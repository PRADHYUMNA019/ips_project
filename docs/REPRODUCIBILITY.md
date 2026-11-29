# Reproducibility Guide (`docs/REPRODUCIBILITY.md`)

> **Verification Scope (Rules R1 & R2)**:
> - **V1 (`Windows 11` / CPU-only Python)**: All unit, property, fuzz, mutation, static-analysis, synthetic-smoke, and offline public-dataset pipelines run deterministically on Windows or Linux without root.
> - **V2-compile (`Static C/eBPF`)**: `ebpf/ips_engine.c` and `ebpf/xdp_v1.c` compile to eBPF ELF bytecode via `zig cc -target bpfel-freestanding` (`0` warnings), but **have NOT been loaded into a Linux kernel BPF verifier or executed on live testbed packets yet (`V2`, deferred to Prompt 7)**.

---

## 1. Reference Hardware & Software Environment

- **Development Machine**: Windows 11 (`win32`), 12 logical CPUs, 15.7 GB RAM, Python `3.12.3` (supported range: `>=3.10,<3.15`).
- **Thread & Memory Caps (Rule R6)**: All training/evaluation scripts enforce `OMP_NUM_THREADS=4`, `MKL_NUM_THREADS=4`, `torch.set_num_threads(4)`, small minibatches, and streaming `dpkt` pcap iteration.
- **Data Root**: `IPS_DATA_ROOT=D:\ips_data` (raw pcaps and processed Parquet tables live strictly outside git).
- **Pinned Dependencies**:
  - Runtime: [`requirements.txt`](../requirements.txt) (`PyYAML==6.0.3`, `numpy==2.4.6`, `pandas==2.2.3`, `fastparquet==2026.9.0`, `scipy==1.15.1`, `scikit-learn==1.6.1`, `torch==2.15.0+cpu`, `onnx==1.23.2`, `onnxruntime==1.31.1`, `river==0.26.1`, `dpkt==1.9.8`, `psutil==7.0.0`, `matplotlib==3.10.0`, `pytest==9.2.0`, `paho-mqtt==2.2.0`, `cryptography==50.0.2`).
  - Dev/Audit: [`requirements-dev.txt`](../requirements-dev.txt) and [`constraints.txt`](../constraints.txt).
- **Docker Image**: [`Dockerfile`](../Dockerfile) (`python:3.12-slim`, CPU-only Python side). *Status*: **not built here** (`docker` CLI is not installed on the Windows 11 development host).

---

## 2. One-Command V1 Reproduction (`Windows PowerShell` & `Linux Make`)

### Windows PowerShell (no GNU `make` required)
```powershell
# 1. Create & activate virtual environment, install pinned dependencies
python -m venv .venv
.\.venv\Scripts\Activate.ps1
.\scripts\setup.ps1

# 2. Run end-to-end V1 verification (compileall, ruff, mypy, check_claims, pytest, 2x smoke determinism)
.\scripts\reproduce_all.ps1
```

Individual Windows entrypoints:
- `.\scripts\test.ps1` — runs `pytest -q` (`~95 s`, `106+` tests)
- `.\scripts\audit.ps1` — runs `ruff`, `mypy`, `check_netns_refs.py`, `check_canonical_key.py`, `check_claims.py` (`~12 s`)
- `.\scripts\smoke.ps1` — runs `demo/run_smoke_pipeline.py --check-determinism` (`~45 s`)
- `.\scripts\demo.ps1` — runs `demo/run_demo.ps1` (`~75 s`)
- `.\scripts\real_offline.ps1` — runs pre-registered real-data offline experiments (`demo/run_real_offline_p10.py`)
- `.\scripts\build_paper.ps1` — fills traceable `{{key}}` numbers in `paper/` (`paper/fill_numbers.py`)
- `.\scripts\clean.ps1` — removes temporary caches

### Linux / macOS (`Makefile`)
```bash
python3 -m venv .venv
source .venv/bin/activate
make setup
make audit && make test && make smoke
```

---

## 3. Seeds & Expected Deterministic Smoke SHA-256 Digests (`SYNTHETIC SMOKE — NOT A RESULT`)

Running `python demo/run_smoke_pipeline.py --check-determinism --seed 42 --epochs 50` executes two independent passes into `results/smoke/p8_run1` and `results/smoke/p8_run2` and verifies **10 / 10 deterministic artefacts are byte-for-byte identical** (`demo/evidence/smoke/smoke_pipeline_summary.json`):

| Artefact (`SYNTHETIC SMOKE`) | Expected SHA-256 (`seed=42, epochs=50`) |
|---|---|
| `smoke_train.csv` | `20fec7841eb167bc5de938f77509f79f29a3acac200cbc9c110c33f3c5232877` |
| `smoke_calib.csv` | `a2aa61b473aded5fd93bcf79e66ab8b9d0b4fb71cbd829d84cb63816ab5b3a48` |
| `smoke_test.csv` | `8c1e4372cd84dfa45f7292dd6dcaa7d215fe5a5f6ed9cf4e6c9bda78d81dbb19` |
| `eval_models.csv` | `42c3a44207f5e6a383c1ad2f9d191a17a951f52b27e528ca0bcec6d940067995` |
| `calibration_curve.csv` | `f9a900c5978a6096d3f90a786be7441f22bfdb1d859e95a887e51193f2c9725d` |
| `progressive_pareto.csv` | `edff222ef0c2ec5d3c75b12c2db3d4127870d251be8e6d88597d24e922ed257a` |
| `mock_closed_loop.json` | `b1d2648a9f97227c21bb59d610b24bbbf52ec8d4892ec3f6bbfae5b511df127a` |
| `drift_metrics.csv` | `6b72a80e9ac4ff1cdfde7db1c6117ea5d90b34a19a5146a5d36136995825477a` |
| `drift_traces_static_vs_guarded.json` | `b3fb84d6db37206f19721fcb99ad9e27089b1a1840c82edd669d12ebbcbd6f12` |
| `evasion_cost_curve.csv` | `b021dfa6e0344f9ff0e9909f84d1d6ea9c777897da7e191f23e83009092a70dc` |

*(Note: ONNX graph metadata timestamps can vary across OS/CPU platforms, while CSV/JSON predictions and thresholds remain deterministic per OS/Python/CPU build for fixed seed `42`.)*

---

## 4. Real Public Dataset Downloads & Verified SHA-256 Checksums (`D:\ips_data`)

Set `$env:IPS_DATA_ROOT = "D:\ips_data"` before running dataset downloaders:

1. **TQH-C2 v1.2.0 Testbed D (Zenodo `21523144`, CC BY 4.0)** — `python datasets/download_tqh_c2_win.py`:
   - `README_v120.md`: `aa0dd75211670ca87b17d0097a39f52bca0aa849deb494600b20843f182f23f5`
   - `TQH-C2_features_D.zip` (`1.22 MB`): `5f1c6c26329f2d68079514b3cfc926931f4fcfe34284862b2681bf213d11a412`
   - `TQH-C2_labels_D.zip` (`0.79 MB`): `b91e9ebe36a94cf8ffc5b4209a2670443e1e0b45b0215147f20487f60f1777e6`
   - `TQH-C2_pcap_D_merlin_h2.zip` (`~1.82 GB`): `24373cccdea15318703fdbb52cacbc100eda2ffff9bbdcd407324fe1767e1f27`
2. **Aposemat IoT-23 Benign Honeypot Captures (Stratosphere / Zenodo `4743746`, CC BY 4.0)** — `python datasets/download_iot23_win.py`:
   - `CTU-Honeypot-Capture-4-1/2018-10-25-14-06-32-192.168.1.132.pcap` (`4.59 MB`): `3fb775c0391b6ad313a3f7845e634a277b07c3f6377346c2486ba63e1c22e90c`
   - `CTU-Honeypot-Capture-5-1/2018-09-21-capture.pcap` (`381.38 MB`): `f6c2a4808a3fc3d7c01ae7656f1b341a1c7338bcd4d5a371f96280035efcbf79`
   - `CTU-Honeypot-Capture-7-1/Somfy-01_2019-07-03-15-15-47-first_start_somfy_gateway.pcap`: `0ec756ff0e26fc6c7d985178a35206bd7bc5b8a33cc5c7a23d6bb0b103db2a2a`
   - `CTU-Honeypot-Capture-7-1/Somfy-02_2019-07-03-16-41-09-192.168.1.158.pcap`: `2a32158374fce6635272ff8fc0ff39b88e1e759100a6384b9a2c8b14ad5dc7b6`
   - `CTU-Honeypot-Capture-7-1/Somfy-03_2019-07-04-16-41-10-192.168.1.158.pcap`: `1096e452a9749eb915503a58f23d997649563b6d36a2184367467a77239ba247`
   - `CTU-Honeypot-Capture-7-1/Somfy-04_2019-07-05-16-41-14-192.168.1.158.pcap`: `b7e06c6dbd9cc731b13c741cb6244a36de0f181eeb884c409704f1d5bb991738`
   - `CTU-Honeypot-Capture-7-1/Somfy-05_2019-07-06-16-41-17-192.168.1.158.pcap`: `34727a2ce14ed4b842dd14d7aa89373f5aad6f100decc4ab11b445663087ab98`
   - `CTU-Honeypot-Capture-7-1/Somfy-06_2019-07-07-16-41-19-192.168.1.158.pcap`: `c2ff3ec3b1c6865b225479de3aeb6017af273ce65160664bcd61a149c301534c`

---

## 5. Offline Experiment Seeds
- Synthetic smoke determinism: `seed = 42`.
- Pre-registered real-data offline experiments (`docs/EXPERIMENT_PLAN.md`): 5 independent training seeds `42, 43, 44, 45, 46`, with capture-level bootstrap `95%` confidence intervals (`B = 1000`, `seed = 42`).
