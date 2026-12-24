# Prompt 13 Handoff Register (`docs/HANDOFF.md`)

> **Start here (2026-12-24):** the next VM step is the live detection protocol in `docs/LINUX_RUNBOOK.md` (last section). Earlier live detection numbers are withdrawn (placeholder scorer).

> **Branch:** `p13-complete` | **Candidate Tag:** `v0.9-p13-candidate` (DO NOT merge to `main` yet)
> **Scope Reminder:** *"No Linux/kernel/real-testbed result was produced by this prompt; Linux evidence is only what `docs/LINUX_EVIDENCE.md` lists as USER-REPORTED."*

---

## List A — USER ON UBUNTU VM (No WSL2; ≥4 vCPU, ≥8 GB RAM, ≥100 GB disk)

Run these commands verbatim after pulling `p13-complete` (full beginner walkthrough in `docs/LINUX_RUN_GUIDE.md`):

```bash
cd ~/ips-project
git fetch origin && git checkout p13-complete && git pull
bash scripts/setup_linux_venv.sh && source .venv/bin/activate
sudo .venv/bin/python scripts/linux_preflight.py

# 1. Re-run S4, S6e, S6c, and 3x S6 diagnostics (~5 min)
sudo env "PATH=$PATH" bash scripts/vm_after_pull.sh

# 2. Quick end-to-end E1-E8 check (< 15 min)
sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --quick

# 3. Full E1-E8 run inside tmux (~60-90 min)
tmux new -s ips_exp
sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --full

# 4. Analyze & fill the 17 [PENDING — Prompt 7] paper cells (refuses synthetic=true)
LATEST=$(ls -dt results/linux_experiments/*/ | head -n 1)
python3 scripts/analyze_linux_results.py "$LATEST"
python3 paper/fill_numbers.py --linux-results paper/results_linux.json
```

Copy `vm_after_pull_*.txt`, `results/verify/REPORT.md`, `diagnostics.json`, `SUMMARY.md`, and `manifest.json` into `docs/VM_RESULTS_INBOX/` and ingest on Windows:

```powershell
python scripts/ingest_vm_results.py docs/VM_RESULTS_INBOX/vm_after_pull_<ts>.txt docs/VM_RESULTS_INBOX/REPORT.md
```

---

## List B — USER / GUIDE DECISIONS & ADMINISTRATIVE ITEMS

1. **Send `docs/SCOPE_CHANGE_MEMO.md` to Dr. Rachaita Dutta** and record `YES/NO` answers to **Q1–Q6** (title option `A/B/C` vs. registered title, dual-track structure, `THROTTLE` scope, dataset waiver for `CIC-Darknet2020`/`ISCX-VPN2016`, `"unseen attack classes"` wording, ONNX-only + energy `ESTIMATE`).
2. **Choose software licence** from `LICENSE_DECISION.md` (currently MIT at repo root; note eBPF bytecode uses `"GPL"`).
3. **Upload originals into `docs/source_documents/`** (`Drift_Resilient_Inline_IPS_Synopsis_1.docx` and Review-1 `.pptx`) and cross-check synopsis table rows 10–13 against `docs/SYNOPSIS_FIXES.md`.
4. **Apply official Amrita School of Computing Word template** (cover, signed certificate, declaration, acknowledgement, fonts/margins) to `report/ProjectReport.docx`.
5. **Review `paper/main.pdf`, `paper/abstract_onepage.pdf`, and `review/review_slides.pptx`** and schedule Review-2.
6. **Restore host GitHub HTTPS TLS trust** (error: `schannel: SEC_E_UNTRUSTED_ROOT`), then push branch & tag: `git push -u origin p13-complete && git push origin v0.9-p13-candidate`.

---

## List C — Unfinished Items & Exact Reasons

| Item | Reason Unfinished | Pointer / Fallback |
| --- | --- | --- |
| `S6` equivalence (`FAIL`, `USER-REPORTED-VM` `2026-12-20`, commit `4a93dd6`) | Kernel path matches the offline reference on content in the observed runs (45/45 flows, 135-136/135-136 events, sizes/dirs 100% in 4 of 5 runs; 97.79% in 1); timing tails are NOT within the pre-registered bound under VirtualBox (p95 764-4129 us, p99 3256-10126 us, max feature diff 0.38-0.48 vs targets <500/<1000 us/<0.05). S6 = FAIL (`USER-REPORTED-VM`, commit `4a93dd6`, `ingress_both`; `docs/S6_DIAGNOSIS.md` §6). | Bare-metal / CPU-pinned repeat; fixed-gap packet train; analyse run-1 `mismatches.csv` if supplied (`docs/S6_DIAGNOSIS.md` §6.6) |
| Live Linux `E1–E8` (`S4`/`S6e`/`S6c` PASS on `2026-12-20` VM; `E1–E8` pending) | No Linux kernel / VM available in this Windows session (`Rule R3`) | List A above (`scripts/run_all_experiments.sh`) |
| `CESNET-TLS-Year22` (`28.397 GiB`) | Exceeds `10 GB` Prompt-13 `R6` download cap | Deferred to Linux VM (`datasets/download_cesnet.py`) |
| `CIC-Darknet2020` & `ISCX-VPN2016` | Direct HTTP returns UNB HTML landing page (`Darknet2020`); raw `ISCX-VPN2016` is ~28 GB (>10 GB cap) | Recorded in `docs/DATA_PROVENANCE.md` & `SCOPE_CHANGE_MEMO.md` Q4 |
| `CIC-IDS2018` remaining 4 days (`15-02, 22-02, 23-02, 28-02`) + `Thuesday-20-02` (`4.05 GB`) | `core5` (`1.48 GB`, 5 distinct families) chosen before any model run due to `0.06 MB/s` single-stream S3 speed | `--subset all9` supported in `datasets/download_trackb.py` |
| `TFLite` export | Optional per synopsis (`"TFLite or ONNX"`); heavy TensorFlow install avoided | ONNX Runtime INT8 used across Track A & Track B |
| `git push` to `origin/p13-complete` | Windows `schannel: SEC_E_UNTRUSTED_ROOT (0x80090325)` proxy/root cert error; TLS verification NOT bypassed | Push once host network/CA trust is restored (`docs/RELEASE_HOWTO.md`) |
| `PyRAPL` hardware energyWatts | Requires Linux Intel RAPL MSR/sysfs (unavailable on Windows & most VirtualBox VMs) | Windows `ESTIMATE` + `scripts/measure_energy_vm.py` hook |
