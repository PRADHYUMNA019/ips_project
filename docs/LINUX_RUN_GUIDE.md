# Beginner Step-by-Step Linux VM Run Guide (`docs/LINUX_RUN_GUIDE.md`)

> **Important:** Run inside an **Ubuntu 22.04 / 24.04 / 26.04 VM** (`>= 4` vCPUs, `>= 8 GB` RAM, `>= 100 GB` disk, **no WSL2**). This guide covers everything from fresh pull to handing outputs back to the repo.

---

## Step 1 — Pull Branch & Verify Python/Kernel Environment (~5 min)

```bash
cd ~/ips-project
git fetch origin
git checkout p13-complete
git pull
bash scripts/setup_linux_venv.sh
source .venv/bin/activate
sudo .venv/bin/python scripts/linux_preflight.py
```

*What success looks like:* `PREFLIGHT STATUS: READY`.
*If APT packages are missing:* follow the `sudo apt-get install` command printed by `linux_preflight.py`.

---

## Step 2 — Run Post-Pull Kernel Verification (`S4, S6e, S6c, S6` ×3, ~3–5 min)

```bash
sudo env "PATH=$PATH" bash scripts/vm_after_pull.sh
```

*Outputs created:* `vm_after_pull_<timestamp>.txt`, `results/verify/REPORT.md`, `results/equivalence/diagnostics.json`.

---

## Step 3 — Run Full Experiment Pack (`E1–E8`)

### Quick sanity run (`< 15 min`):
```bash
sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --quick
```

### Full dissertation run (`~60–90 min`, recommended inside `tmux`):
```bash
tmux new -s ips_exp
sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --full
```

*Outputs created:* `results/linux_experiments/<UTC_TS>/` (`manifest.json`, `E1..E8`, `SUMMARY.md`).

---

## Step 4 — Analyze Results & Fill Paper Tables (~1 min)

```bash
LATEST=$(ls -dt results/linux_experiments/*/ | head -n 1)
python3 scripts/analyze_linux_results.py "$LATEST"
python3 paper/fill_numbers.py --linux-results paper/results_linux.json
```

*(Note: `fill_numbers.py` refuses any directory whose `manifest.json` says `synthetic: true`.)*

---

## Step 5 — What to Copy Back into Windows Repo (`docs/VM_RESULTS_INBOX/`)

Copy these files into `c:\Users\Dell\finalyr_project\docs\VM_RESULTS_INBOX\`:
1. `vm_after_pull_<timestamp>.txt`
2. `results/verify/REPORT.md`
3. `results/equivalence/diagnostics.json` (from each E1 run if available)
4. `results/linux_experiments/<UTC_TS>/SUMMARY.md` & `manifest.json`

Then on Windows run:
```powershell
python scripts/ingest_vm_results.py docs/VM_RESULTS_INBOX/vm_after_pull_<timestamp>.txt docs/VM_RESULTS_INBOX/REPORT.md
```

---

## How Failures Look & How to Clean Up Namespaces

- **`FAIL(timeout)`**: A stage exceeded its hard timeout; `verify_linux.sh` automatically prints the last 30 log lines and tears down namespaces.
- **`Cannot open network namespace`**: Run cleanup and retry:
  ```bash
  sudo bash scripts/topology.sh teardown
  sudo pkill -f "benign_iot_generator.py|tls_server.py|https_server.py" || true
  ```
- **`'generated_constants.h' file not found`**: Confirm you are on branch `p13-complete` and ran `python3 -m ips.engine.schema` once.
- **`S6` timing tail still FAIL**: Do **not** edit thresholds! Paste `diagnostics.json` into `docs/VM_RESULTS_INBOX/` so the decision rule in `docs/EQUIVALENCE_ANALYSIS.md` diagnoses jitter vs. systematic skew.
