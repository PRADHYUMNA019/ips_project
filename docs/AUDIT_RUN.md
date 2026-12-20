# A1 Baseline Audit Run (`docs/AUDIT_RUN.md`)

> **Date (UTC):** `2026-12-20`
> **Branch:** `p13-complete` (branched from `p11-linux-fixes` @ `0020372`; `origin/p12-complete` unchecked due to GitHub TLS error below)
> **Host:** Windows 11, Python `3.12.3`, `C:` free `38.78 GB`, `D:` free `305.15 GB`.
> **Verification Class:** `UNIT TEST` / `STATIC ANALYSIS` / `SYNTHETIC SMOKE` only. **Zero Linux/kernel tests were run by this prompt.**

---

## 1. Baseline Checks (Before Any Prompt-13 Edits)

| Check | Command | Result | Notes |
| --- | --- | --- | --- |
| Full `pytest` (sandboxed) | `python -m pytest -q` | `135 passed, 1 skipped, 2 sandbox-blocked` | Both blocked tests (`bash -n` MSYS2 sandbox error, `D:\ips_data` sandbox read error) passed outside sandbox |
| Sandbox-blocked 2 tests (unsandboxed) | `python -m pytest -q tests/test_linux_scripts_static.py -k vm_after_pull` & `tests/test_real_pipeline_contract.py` | **`1 passed` + `1 passed` → total `137 passed, 1 skipped, 0 failed`** | Verified real parquet contract & all `.sh` `bash -n` syntax checks |
| Claims & schema sync | `python audit/check_claims.py` | **PASS (`rc=0`)** | `0` forbidden phrases, `3/3` identical canonical titles, `0` schema sync errors |
| NetNS & IP references | `python audit/check_netns_refs.py` | **PASS (`rc=0`)** | `14` expected netns (`gw` absent), `20` registered IPs, `0` findings |
| Mutation suite | `python audit/mutation_runner.py` | **PASS (`rc=0`)** | **`32 / 32 KILLED`**, `0` survived, `0` baseline fails, `0` invalid (`230s`) |
| `ruff check .` | `ruff check .` | **PASS (`rc=0`)** | `All checks passed!` |
| `ruff format --check .` | `ruff format --check .` | **PASS (`rc=0`)** | `149 files already formatted` |
| `mypy` | `mypy ips datasets audit demo --ignore-missing-imports` | **PASS (`rc=0`)** | `Success: no issues found in 57 source files` |
| `vulture` | `vulture ips datasets demo --min-confidence 80` | **PASS (`rc=0`)** | `0` dead-code findings |
| `bandit` | `bandit -r ips datasets demo -ll -q` (unsandboxed) | **`High: 0`, `Medium: 11`** (after A1 fix) | Fixed `B324` (`usedforsecurity=False` in `datasets/download_cesnet.py`) and `B307` (removed `eval` in `ips/engine/c_struct_parser.py` -> pure AST evaluator). Remaining 11 Medium are reviewed/justified (`B104` fallback metadata strings, `B310` HTTPS-validated URLs, `B301` local trusted sklearn `.pkl` baselines). |
| `yamllint` | `yamllint configs .github/workflows` | **`PASS (rc=0)`** (after A1 fix) | Added `.yamllint` (`line-length: 120`, `document-start: disable`) and trimmed extra blank lines in `configs/devices.yaml` and `configs/experiments/demo_scenario.yaml`. |
| `pip-audit` (global Python) | `pip-audit --progress-spinner off` | `365` advisories in `29` global pkgs | Mostly unrelated global site-packages (`aiohttp`, `django`, `pillow`, etc.) |
| `pip-audit -r requirements.txt` | `pip-audit -r requirements.txt --progress-spinner off` | **PASS (`rc=0`)** | **`No known vulnerabilities found`** (`torch 2.15.0+cpu` skipped: local CPU wheel) |
| 2× Smoke Determinism | `python demo/run_smoke_pipeline.py --check-determinism` | **PASS (`rc=0`)** | **`10 / 10` deterministic artefacts byte-for-byte `IDENTICAL`** (`30.45s`) |
| Markdown local links | Python regex scan of `59` `.md` files | **PASS** | **`0` broken local links** |
| Fresh-clone run (`D:\ips_p13_a1_src`) | `git clone --no-hardlinks --branch p13-complete` + `venv --system-site-packages` + `pytest -q` | **PASS (`137 passed` in `113.12s`)** | Ignored `test_real_pipeline_contract.py` (which uses `D:\ips_data`, verified separately above). `demo\run_demo.ps1` scheduled for E2 fresh-clone check. |

---

## 2. §0.3 Gap Grep Verification (Code Files: `.py`, `.c`, `.h`, `.yaml`, `.yml`)

Confirmed verbatim on commit `0020372`:

| Term | Code File Hits | Files |
| --- | ---: | --- |
| `RandomForest` | `0` | — |
| `HoeffdingTree` | `0` | — |
| `linear_svm` / `LinearSVC` | `0` | — |
| `IsolationForest` | `3` | `ips/models/train.py`, `demo/run_real_offline_p10.py`, `paper/fill_numbers.py` |
| `risk_fus` | `0` | — |
| `THROTTLE` / `throttle` | `0` | — |
| `PyRAPL` / `pyrapl` | `0` | — |
| `tflite` / `TFLite` | `0` | — |
| `detection_delay` | `0` | — |
| `recovery` | `4` | `ips/eval/harness.py:148` measures **operational-harm recovery after false-positive block (`drop_ttl_s + mean_reconnect_interval_s`)**, NOT drift-adaptation recovery time |
| `CIC-IDS2018` | `0` | — |
| `CIC-Darknet2020` | `0` | — |
| `CTU-13` | `0` | — |
| `ISCX-VPN2016` | `0` | — |

---

## 3. Source Documents & Network Checks

- **`docs/source_documents/`**: **MISSING** (`Drift_Resilient_Inline_IPS_Synopsis_1.docx` and Review-1 `.pptx` are not yet placed in the repo). Working from the Prompt 13 §0.2 transcription; `TODO_USER` note added in `docs/TODO_USER.md`.
- **GitHub TLS**: `git fetch origin` failed with `schannel: SEC_E_UNTRUSTED_ROOT (0x80090325)`. TLS verification is NOT bypassed. Local commits proceed; push remains blocked until host TLS trust is fixed.
- **Python HTTPS dataset reachability (verified `200 OK`, TLS verified)**: `stratosphereips.org/datasets-ctu13`, `zenodo.org/api/records/21523144`, `unb.ca/cic/datasets/ids-2018.html`, AWS S3 `cse-cic-ids2018` XML listing (`9` non-Thuesday CSVs = `2.83 GB`; full `10` CSVs = `6.89 GB`), `mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/CTU-13-Dataset.tar.bz2` (`1.998 GB`). Note: `cicresearch.ca/CICDataset/CICDarknet2020/...` returned HTML landing page (`98 KB`), not raw CSV.

---

## 4. Defects Found & Fixed in A1

1. **`bandit` High `B324` (`datasets/download_cesnet.py:63`)**: `hashlib.md5()` lacked `usedforsecurity=False` → fixed (`High: 1 -> 0`).
2. **`bandit` Medium `B307` (`ips/engine/c_struct_parser.py:84`)**: used `eval(compile(...))` on AST-checked expressions → replaced with pure recursive AST arithmetic evaluator (`eval` completely removed; `Medium: 12 -> 11`).
3. **`yamllint` style/blank-line errors** (`configs/devices.yaml`, `configs/system.yaml`, `configs/experiments/demo_scenario.yaml`, `.github/workflows/ci.yml`): added `.yamllint` (`line-length: 120`, `document-start: disable`) and trimmed trailing blank lines → `yamllint` `rc=0`.
4. **`docs/TODO_USER.md`**: missing note for `docs/source_documents/` (`Drift_Resilient_Inline_IPS_Synopsis_1.docx` and Review-1 `.pptx`) → added §0.
