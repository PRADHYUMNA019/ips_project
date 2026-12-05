# Commands Run & Observed Outputs (`demo/evidence/COMMANDS.md`)

> **Rule R8**: Every claim in the Prompt 8 Guide-Review Evidence Pack is backed by an exact command actually executed in this Windows session and its verbatim output lines.
> **Scope**: Windows-only (`UNIT TEST`, `SYNTHETIC SMOKE`, `REAL PUBLIC DATA`). **No Linux/kernel/real-testbed result exists yet.**

---

## Phase 1 — Unit Tests, Syntax Check, Claims Audit & Mutation Testing (`UNIT TEST`)

- **Cleanup & branch creation**:
  - Command: `Remove-Item -Force BLOCKERS.md; git checkout -- tests/test_kernel_source_invariants.py; git checkout -b p8-demo`
  - Output: `Switched to a new branch 'p8-demo'` (base commit `3b3050f`)
- **Disk check (R6)**:
  - Command: `python -c "import os, shutil; print('C free GB:', round(shutil.disk_usage('C:/').free/1024**3,2)); print('D exists:', os.path.exists('D:/'), 'D free GB:', round(shutil.disk_usage('D:/').free/1024**3,2))"`
  - Output: `C free GB: 21.46` / `D exists: True D free GB: 286.4`
- **Unit tests (`demo/evidence/logs/pytest.log`)**:
  - Command: `python -m pytest -q`
  - Output: `68 passed, 18 warnings in 70.67s (0:01:10)` (exit code `0`)
- **Python syntax check (`demo/evidence/logs/compileall.log`)**:
  - Command: `python -m compileall -q .`
  - Output: `(no errors, exit code 0)`
- **Claims & title consistency audit (`demo/evidence/logs/check_claims.log`)**:
  - Command: `python audit/check_claims.py`
  - Output: `1. Explicit Forbidden Phrases Found: 0` / `3. Title Consistency Check (Rule R4): 3/3 match` (exit code `0`)
- **Adversarial mutation runner (`demo/evidence/logs/mutation_runner.log`)**:
  - Command: `python audit/mutation_runner.py`
  - Output: `Total: 17 | KILLED: 17 | SURVIVED: 0 | BASELINE FAILS: 0 | INVALID: 0` (exit code `0`)

---

## Phase 2 — End-to-End Synthetic Smoke Pipeline & Watermarked Figures (`SYNTHETIC SMOKE`)

- **End-to-end smoke pipeline + determinism check**:
  - Command: `python demo/run_smoke_pipeline.py --check-determinism`
  - Output: `[DETERMINISM CHECK] 10/10 deterministic artefacts byte-for-byte IDENTICAL.` / `[+] Wrote smoke pipeline summary to demo/evidence/smoke/smoke_pipeline_summary.json`
- **PowerShell demo runner from external working directory (`C:\Users\Dell`)**:
  - Command: `Push-Location C:\Users\Dell; powershell -ExecutionPolicy Bypass -File C:\Users\Dell\finalyr_project\demo\run_demo.ps1`
  - Output: `FINAL DEMO SUMMARY (Total: 71.1s)` / `OVERALL: PASS (UNIT TEST + SYNTHETIC SMOKE ONLY — No Linux/kernel/real-testbed result)` (exit code `0`)

---

## Phase 3 — Real Public Data Downloads, Adapter Verification & Dataset Audit (`REAL PUBLIC DATA`)

- **Zenodo API verification for TQH-C2 (record `21523144`)**:
  - Command: `python -c "... urllib.request.urlopen('https://zenodo.org/api/records/21523144') ..."`
  - Output: `title: TQH-C2: An Encrypted Command-and-Control Traffic Dataset Across Protocols and Encryption Layers` / `license: {'id': 'cc-by-4.0'}` / `TQH-C2_features_D.zip 1222048` / `TQH-C2_labels_D.zip 791480`
- **TQH-C2 Testbed D small-file download & SHA-256 verification**:
  - Command: `python datasets/download_tqh_c2_win.py`
  - Output: `[PASS] README_v120.md` / `[PASS] TQH-C2_features_D.zip` / `[PASS] TQH-C2_labels_D.zip` (all 3 SHA-256 matched `SHA256SUMS_v120.txt` in `D:\ips_data\tqh_c2`)
- **TQH-C2 Testbed D real Parquet audit & CC-BY-4.0 fixture test**:
  - Command: `python -m pytest tests/test_dataset_adapters.py -v`
  - Output: `7 passed in 1.05s` (including `test_tqh_verified_parquet_summary_fixture` with 0 `UNVERIFIED SCHEMA` warnings)
  - Audit summary (`demo/evidence/real/tqh_c2_audit.csv`): `11,528` total rows (`9,564` benign, `1,964` `malicious_c2`), `100.0% / 98.1% / 97.7%` of C2 flows reach estimated ≥ 4 / 8 / 16 payload packets (median duration `31.02 s`).
- **IoT-23 benign honeypot downloads (`CTU-Honeypot-Capture-4-1`, `5-1`, `7-1`)**:
  - Command: `python datasets/download_iot23_win.py` (via Windows Schannel `curl.exe` into `D:\ips_data\iot23`)
  - Output: 8 pcaps totaling `512.97 MB` (`4-1`: 4.38 MB decompressed, `5-1`: 363.71 MB, `7-1`: 144.88 MB across `Somfy-01..06`).
- **IoT-23 benign streaming `dpkt` pcap audit (`demo/evidence/real/iot23_benign_audit.csv`)**:
  - Command: `python demo/audit_iot23_real.py`
  - Output: `1,254` total flows (`4-1`: 353, `5-1`: 761, `7-1`: 140), `139` TLS (`11.08%`), reaching checkpoints `k=4/8/16`: `22.01% / 10.13% / 6.54%`.

---

## Phase 4 — Exploratory Real Cross-Device Benign Experiment (`REAL PUBLIC DATA — EXPLORATORY`)

- **IoT-23 cross-device benign transfer (`demo/evidence/real/exploratory_results.csv`, seeds 42, 43, 44)**:
  - Command: `python demo/run_exploratory_p8.py`
  - Output: `Echo->Hue_cal->Somfy_test`: FPR@0.05 = `0.9452–0.9476` (`KS = 0.921–0.928`, top shift `log_iat_1 +8.2..+10.9`); `Echo->Somfy_cal->Hue_test`: FPR@0.05 = `0.0028–0.0057` (`KS = 0.921–0.928`). TQH-C2 D TPR explicitly skipped per §4.3 (no per-packet sequences in `TQH-C2_features_D.zip`).

---

## Phase 5 — Final Claims Audit & Unit Test Gate (`UNIT TEST`)

- **Final claims & title consistency check**:
  - Command: `python audit/check_claims.py`
  - Output: `1. Explicit Forbidden Phrases Found: 0` / `3. Title Consistency Check (Rule R4): 3/3 match` (exit code `0`)
- **Final unit test verification (after all P8 edits)**:
  - Command: `python -m pytest -q`
  - Output: `69 passed, 18 warnings` (exit code `0`)

---

## Prompt 9 — Review Fixes & Re-Verification (`branch p9-fixes`)

- **Branch creation from `p8-demo` (`31da19b`)**:
  - Command: `git checkout -b p9-fixes`
  - Output: `Switched to a new branch 'p9-fixes'`
- **Item 1 (`P9.1:`) — RED → GREEN tests & smoke determinism (`SYNTHETIC SMOKE` / `UNIT TEST`)**:
  - RED: `python -m pytest tests/test_models.py -k p9_1d -v ; python -m pytest tests/test_engine_closed_loop.py -k p9_1e -v` → `2 failed` (`score_onnx_model` unmasked mismatch `0.0305 vs 0.0884`; `IPSEngine` ignoring `model_card`).
  - GREEN + determinism: `python demo/run_smoke_pipeline.py --check-determinism` → `[DETERMINISM CHECK] 10/10 deterministic artefacts byte-for-byte IDENTICAL.` (`offline_int8_auroc`: `0.3213 -> 1.0`, `benign_sensor_1`: `BYPASS`).
- **Item 2 (`P9.2:`) — Per-packet `log_iat / 7.0` normalisation, `M17` mutant & exploratory re-run**:
  - RED → GREEN: `python -m pytest tests/test_features.py -k p9_2c -v` → `FAILED (max=9.5563 > 1.5)` before fix; `PASSED` after fix.
  - Mutation suite: `python audit/mutation_runner.py` → `Total: 18 | KILLED: 18 | SURVIVED: 0 | BASELINE FAILS: 0 | INVALID: 0` (`M17` KILLED).
  - Exploratory re-run: `python demo/run_exploratory_p8.py` → `Hue->Somfy` `k=4` FPR@0.05 `0.9476 -> 0.0572` (`k=8,16`: `0.6214, 0.6738`).
- **Item 3 (`P9.3:`) — Offline extractor `flow_idle_s = 120 s` & `FIN/RST + SYN` lifecycle parity**:
  - RED → GREEN: `python -m pytest tests/test_features.py -k p9_3b -v` → `FAILED (got 1 flow for 121s gap)` before fix; `PASSED` after fix.
  - Real IoT-23 re-audit: `python demo/audit_iot23_real.py` → `1,447` flows (`4-1`: `353`, `5-1`: `844`, `7-1`: `250`); Somfy `ttv_k8_p95_ms`: `43,901,593.91 -> 54,766.80`; Hue `ttv_k4_p95_ms`: `8,679,347.33 -> 212.11`.
  - Post-split exploratory run: `python demo/run_exploratory_p8.py` → `Hue->Somfy` FPR@0.05 `0.1560 / 0.1747 / 0.2040`; `Somfy->Hue` FPR@0.05 `0.0718 / 0.0953 / 0.0349`.
- **Item 4 (`P9.4:`) — Real TQH-C2 D benign host-pair CV baseline & claims audit**:
  - Command: `python demo/audit_tqh_c2_real.py`
  - Output: `[TOTALS] C2 pairs >=8 conns: 71/71 flagged (CV<=0.35) | Benign pairs >=8 conns: 0/157 flagged by CV<=0.35 (0/157 by full SlowC2Tracker)`
- **Item 5 & Final Gate (`P9.5:`) — Informative Figure D, PNG/SVG diagrams, determinism & full demo runner**:
  - Diagram export: `python demo/render_architecture_diagrams.py` → `[+] Rendered 4 PNG + 4 SVG architecture diagrams into demo/figures/diagrams`
  - Final verification suite:
    - `python -m pytest -q` → `73 passed`
    - `python audit/check_claims.py` → `0` forbidden phrases, `3/3` titles identical
    - `python audit/mutation_runner.py` → `Total: 18 | KILLED: 18 | SURVIVED: 0 | BASELINE FAILS: 0 | INVALID: 0`
    - `python demo/run_smoke_pipeline.py --check-determinism` → `10/10 deterministic artefacts byte-for-byte IDENTICAL`
    - `powershell -ExecutionPolicy Bypass -File demo\run_demo.ps1` → `OVERALL: PASS`

---

## Prompt 10 — Pre-Kernel Completion (`branch p10-complete`)

### Phase 1 (`P10.1:`) — Static Analysis, Property/Fuzz Suites, C-Header Generator & 28-Mutant Audit
- **Ruff, Mypy, Vulture & Claims Audit**:
  - Command: `python -m ruff check . ; python -m ruff format --check . ; python -m mypy ips datasets audit demo --ignore-missing-imports --explicit-package-bases ; python -m vulture ips datasets demo --min-confidence 80 ; python audit/check_claims.py`
  - Output: `All checks passed!` / `108 files already formatted` / `Success: no issues found in 52 source files` / `4. Docs, Configs & C/Python Schema Sync Errors: 0`
- **Branch Coverage (`demo/evidence/logs/p10_coverage_final.log`)**:
  - Command: `python -m pytest -q --cov=ips --cov=datasets --cov-branch --cov-report=term-missing --cov-report=html:demo/evidence/coverage`
  - Output: `96 passed, 1 skipped` (`TOTAL 84%`, all core `ips/` & adapter modules `81%–97%`)
- **Expanded 28-Mutant Adversarial Suite (`demo/evidence/logs/p10_mutation_final.log`)**:
  - Command: `python audit/mutation_runner.py`
  - Output: `Total: 28 | KILLED: 28 | SURVIVED: 0 | BASELINE FAILS: 0 | INVALID: 0`

### Phase 2 (`P10.2:`) — Static C/eBPF Compilation (`V2-compile`), 9-Rule Verifier Guard & CI Validation
- **Local `zig cc` BPF Bytecode Compilation (`demo/evidence/logs/p10_zig_cc.log`)**:
  - Command: `python -m ziglang cc -target bpfel-freestanding -O2 -g -Wall -Wextra -Wsign-compare -DIPS_STANDALONE_BPF_BUILD -Iebpf -Iebpf/stubs -include ebpf/stubs/bcc_standalone_shim.h -c ebpf/ips_engine.c -o results/zig_cache/ips_engine.o`
  - Output: `EXIT_BPF_IPS_ENGINE=0` (`ips_engine.o 57760` bytes, `xdp_v1.o 13288` bytes, `0` warnings)
- **GitHub Actions YAML Validation (`demo/evidence/logs/p10_ci_yaml_check.log`)**:
  - Command: `python -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml', encoding='utf-8')); print('YAML_SAFE_LOAD_OK')" ; python -m yamllint -d "{extends: default, rules: {line-length: {max: 160}}}" .github/workflows/ci.yml`
  - Output: `YAML_SAFE_LOAD_OK` (exit code `0`, `0` yamllint warnings/errors)
- **Full Pytest Suite (with 9 BPF source rules + 50-trace C↔Mock equivalence)**:
  - Command: `python -m pytest -q`
  - Output: `106 passed, 1 skipped` (exit code `0`)

### Phase 3 (`P10.3:`) — Reproducibility, Pinned Dependencies, Fresh-Venv Quickstart & `reproduce_all.ps1`
- **One-Command V1 Reproduction (`demo/evidence/logs/p10_reproduce_all_phase3.log`)**:
  - Command: `powershell -ExecutionPolicy Bypass -File scripts\reproduce_all.ps1`
  - Output: `1..6 PASS (compileall, ruff, mypy, check_claims, pytest 106 passed 1 skipped, smoke determinism 10/10 IDENTICAL)` / `OVERALL: PASS`
- **Fresh Temporary Virtual Environment Quickstart (`demo/evidence/logs/p10_fresh_venv_quickstart.log`)**:
  - Command: `python -m venv "$env:TEMP\ips_p10_venv_test" ; & "$env:TEMP\ips_p10_venv_test\Scripts\python.exe" -m pip install -r requirements.txt -c constraints.txt ; & "$env:TEMP\ips_p10_venv_test\Scripts\python.exe" audit/check_claims.py ; & "$env:TEMP\ips_p10_venv_test\Scripts\python.exe" -m pytest tests/test_features.py tests/test_schema_and_equivalence.py -q`
  - Output: `PIP_EXIT=0` / `CLAIMS_EXIT=0` / `PYTEST_EXIT=0` (`19 passed`)

### Phase 4 (`P10.4:`) — Pre-Registered Real-Data Download, Streaming Pcap Extraction & Offline `RQ1`–`RQ4` Evaluation
- **Resumable Download & SHA-256 Verification of `TQH-C2_pcap_D_merlin_h2.zip` (`demo/evidence/logs/p10_download_tqh_pcap.log`)**:
  - Command: `python -u datasets/download_tqh_c2_win.py --include-pcap --dest D:\ips_data\tqh_c2`
  - Output: `[OK] Downloaded & verified TQH-C2_pcap_D_merlin_h2.zip (1,823,494,055 bytes, SHA-256 24373cccdea15318703fdbb52cacbc100eda2ffff9bbdcd407324fe1767e1f27)`
- **Zenodo API Size Check for `CESNET-TLS-Year22` (`demo/evidence/logs/p10_cesnet_check.log`)**:
  - Command: `python datasets/download_cesnet.py --check-only`
  - Output: `CESNET-TLS-Year22.zip: 28.397 GiB (exceeds <= 3.0 GiB single-file limit; deferred to Linux VM)`
- **Streaming Raw-Pcap Feature Extraction & Exact Label Join (`demo/evidence/logs/p10_extract_real_flows.log`)**:
  - Command: `python -u datasets/extract_real_flows_p10.py`
  - Output: `Extracted 11046 TQH-C2 D flows (exact_5tuple_matches=11046, unmatched=0, capture_overlap=0) and 1447 IoT-23 benign flows in 26.2s`
- **Pre-Registered Offline `RQ1`–`RQ4` Suite (`demo/evidence/logs/p10_real_offline_run.log`)**:
  - Command: `python -u demo/run_real_offline_p10.py --epochs 50`
  - Output: `Loaded splits: train=3027, calib=2511, val_benign=524, test=3589 (C2=569, benign=3020), iot23_benign=1447` / `[DONE] Wrote all RQ1–RQ4 CSVs and Figures 1–5 in 221.9s`
- **Real-Pipeline Parquet Schema Contract Test**:
  - Command: `python -m pytest tests/test_real_pipeline_contract.py -q`
  - Output: `1 passed` (exit code `0`)

### Phase 5 (`P10.5:`) — Engine Hardening, Real `S1–S5` + Adaptive Guard, White-Box Evasion Curve & Resource Model
- **Real-Model Studies & Resource Model Generation (`demo/evidence/logs/p10_phase5_studies.log`)**:
  - Command: `python -u demo/run_phase5_studies_p10.py`
  - Output: `[*] Engine JSONL metrics exported: decisions=319, mean_infer_ms=0.6566` / `[+] Completed Phase 5 real-model studies and wrote docs/RESOURCE_MODEL.md`
- **Phase 5 Engine & Guard Unit Tests**:
  - Command: `python -m pytest tests/test_phase5_gaps_p10.py -q`
  - Output: `4 passed` (exit code `0`)

### Phase 6 (`P10.6:`) — Traceable Research Paper Build & Citation / Placeholder Integrity Suite
- **Build `paper/main.md` & `paper/main.tex` from Real CSV/JSON Artefacts (`demo/evidence/logs/p10_build_paper.log`)**:
  - Command: `powershell -ExecutionPolicy Bypass -File scripts\build_paper.ps1`
  - Output: `[+] Built paper/main.md and paper/main.tex (240 data keys filled, 17 Prompt-7 PENDING markers)`
- **Paper Number Traceability & Citation Verification Tests**:
  - Command: `python -m pytest tests/test_paper_numbers_p10.py -q`
  - Output: `3 passed` (exit code `0`)

### Phase 7 (`P10.7:`) — Guide & Panel Review Materials (`Marp` + `.pptx`, Speaking Script, 42 Q&As)
- **Render Review Slides / Script & Build 15-Slide PowerPoint Deck (`demo/evidence/logs/p10_build_pptx.log`)**:
  - Command: `python scripts/build_review_pptx.py`
  - Output: `[+] Built review/REVIEW_SLIDES.md, review/SPEAKING_SCRIPT.md, and 15-slide deck C:\Users\Dell\finalyr_project\review\review_slides.pptx`

### Phase 8 (`P10.8:`) — Linux VM Readiness Pack, Preflight Gate & `artifacts/models_v1/` Export
- **Live Windows Host Execution of `linux_preflight.py` (`demo/evidence/logs/p10_linux_preflight_win.log`)**:
  - Command: `python scripts/linux_preflight.py`
  - Output: `[FAIL] os_native_linux: Host OS is Windows, not Linux` / `PREFLIGHT STATUS: NOT READY` (expected non-zero exit `1` on Windows)
- **Mocked Ubuntu VM & Unsupported WSL2 Rejection Unit Tests**:
  - Command: `python -m pytest tests/test_linux_preflight.py -q`
  - Output: `3 passed` (exit code `0`)

### Phase 9 (`P10.9:`) — Clean-Clone Verification Suite (`demo/evidence/logs/p10_clean_clone_check.log`)
- **Isolated Clean `git clone` 5-Step Verification (`reproduce_all.ps1`, `pytest --cov`, `check_claims.py`, `mutation_runner.py`, `run_demo.ps1`)**:
  - Command: `git clone c:\Users\Dell\finalyr_project <temp_clean_clone> ; powershell -ExecutionPolicy Bypass -File scripts\reproduce_all.ps1 ; python -m pytest -q --cov=ips --cov=datasets --cov-branch ; python audit/check_claims.py ; python audit/mutation_runner.py ; powershell -ExecutionPolicy Bypass -File demo\run_demo.ps1`
  - Output:
    - `reproduce_all.ps1`: `OVERALL: PASS` (`118 passed, 1 skipped`, `10/10 IDENTICAL` smoke determinism, real offline contract `1 passed`)
    - `pytest --cov`: `TOTAL 5006 stmts / 1004 miss, 1600 branches / 239 partial -> 78% combined (80.0% line, 85.1% branch; >=81% across all core ips/ modules)`
    - `audit/check_claims.py`: `Explicit Forbidden Phrases: 0` / `Schema Sync Errors: 0`
    - `audit/mutation_runner.py`: `Total: 28 | KILLED: 28 | SURVIVED: 0 | BASELINE FAILS: 0 | INVALID: 0`
    - `demo\run_demo.ps1`: `OVERALL: PASS` / `CLEAN_CLONE_ALL_5_CHECKS_PASSED`

---

## Prompt 11 (`p11-linux-fixes`) — First Real Linux VM Run Defect Fixes (`V1` Windows Execution)

> **Log Hygiene Note (`P11.5c` & `P11.6d`)**: Raw `.log` files under `demo/evidence/logs/*.log` (38 files), `audit/mutation_results.md`, and `demo/evidence/smoke/smoke_pipeline_summary.json` were untracked (`git rm --cached`) and added to `.gitignore` so running tests/audits on Windows or a Linux VM never dirties the git working tree (`TEST_ACCESS.log` remains tracked).

- **Item 1 (`P11.1:`) — `RED -> GREEN` Static Script Checks & Mutants `M28–M31`**:
  - Command: `python -m pytest tests/test_linux_scripts_static.py -v` -> `6 passed` (`RED` on `2cc90b3`: `gw=10, netns=13, bpf_cflags=2, tls_port=1, gen_invoc=8`).
  - Command: `python audit/mutation_runner.py --only M28,M29,M30,M31` -> `Total: 4 | KILLED: 4 | SURVIVED: 0`.
- **Item 2 (`P11.2:`) — Generator Sleep Cap, `--max-runtime`, & `REAL` Windows Loopback Measurement**:
  - Command: `python -m pytest tests/test_generator.py -k "test_p11_2c" -v` -> `3 passed` (`RED` on `2cc90b3`: `still_hung_at_4.6s=True`).
  - Command: 18 s local TLS loopback run (`127.0.0.1`, `sensor-01` + `plug-01`, `--legacy-echo --connection reconnect --max-msgs-per-conn 8 --time-scale 0.005`) -> **`REAL` Windows loopback**: `sensor-01 (42 conns, 336 msgs, 18.00s) + plug-01 (15 conns, 116 msgs, 18.00s) = 57 TLS connections, 452 msgs in 18.02s`.
- **Items 3–7 (`P11.3:`–`P11.7:`) & Final Gate**:
  - Commands: `python -m pytest -q` (`138 passed`), `python audit/check_claims.py` (`0` forbidden phrases, `0` sync errors), `python audit/check_netns_refs.py` (`Total findings: 0`), `python audit/mutation_runner.py` (`32/32 KILLED`), `python demo/run_smoke_pipeline.py --epochs 10 --check-determinism` (`10/10 IDENTICAL`), Git-for-Windows `bash -n` across all `25` `.sh` scripts (`0` syntax errors — syntax check only, not Linux evidence).
