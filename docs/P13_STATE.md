# Prompt 13 Execution State (`docs/P13_STATE.md`)

- **Branch:** `p13-complete` (branched from `p11-linux-fixes` @ `0020372`; `origin/p12-complete` could not be checked because `git fetch origin` failed with TLS error below)
- **Last commit SHA:** `cd01f59` (`P13.A3`)
- **Current phase / item:** `B1` — Frozen protocol committed; Track B datasets downloading in background; building `ips/synopsis_track/` (`B2`)
- **Next exact step:** Finish `ips/synopsis_track/` (`features.py`, `models.py`, `fusion.py`, `policy.py`, `test_lock.py`, `simulator.py`, `eval_trackb.py`) + unit tests + mutants (`M32`, `M33`), then run Track B once downloads complete.
- **Open blockers:**
  1. `git fetch origin` / `git push` HTTPS TLS error: `schannel: SEC_E_UNTRUSTED_ROOT (0x80090325)` (system/proxy cert chain untrusted; TLS verification is NOT bypassed). Local commits proceed; push pending network TLS fix.
  2. `docs/source_documents/` is absent (`Drift_Resilient_Inline_IPS_Synopsis_1.docx` and Review-1 `.pptx` not placed in repo) — working from Prompt 13 §0.2 transcription (`TODO_USER` noted).
  3. No Linux kernel / VM available in this Windows session (all Linux/XDP runtime verification stays `NEEDS-LINUX` / `USER-REPORTED-VM`).

## Phase Checklist (P0 first per R0)

| Item | Priority | Status | Commit | Notes |
| --- | --- | --- | --- | --- |
| A1 Bootstrap & baseline | P0 | DONE | `f4a4331` | 137 passed + 1 skip, 32/32 mutants, ruff/mypy/vulture/yamllint/pip-audit -r PASS, bandit High 1->0, Med 12->11, 10/10 smoke identical, 0 broken links, fresh clone 137 passed |
| A2 RTM (`docs/RTM.md`, `rtm.csv`, `check_rtm.py`) | P0 | DONE | `cc6ff2f` | 56 rows (`DONE=14`, `PARTIAL=24`, `MISSING=16`, `SUPERSEDED-BY-DESIGN=2`); 4/4 `tests/test_rtm.py` PASS |
| A3 Remaining-work register | P0 | DONE | `cd01f59` | `docs/REMAINING_WORK.md` generated (`42` open items) via `audit/gen_remaining_work.py` |
| B1 Track B datasets & frozen protocol | P0 | IN PROGRESS | pending-sha | Protocol frozen before any model run; `CIC-IDS2018` (2.83 GB) + `CTU-13` (556 MB) downloading |
| B2 Track B models, fusion, policy engine | P0 | DONE | pending-sha | `ips/synopsis_track/` (6 models, calibrated fusion, ALLOW/THROTTLE/BLOCK + token bucket + JSONL, drift ADWIN/PageHinkley + controlled review, simulator), `7/7` tests PASS, `M32/M33 KILLED` |
| B3 Track B LOAO, drift, simulator | P0 | IN PROGRESS | — | Code complete in `ips/synopsis_track/`; waiting for dataset downloads to execute on real data |
| B5 Track B comparison table & figure | P0 | PENDING | — | |
| B7 Scope-change memo for guide | P0 | DONE | pending-sha | `docs/SCOPE_CHANGE_MEMO.md` with 8-row Promised-vs-Delivered table + 6 Y/N guide questions |
| C1 Track A final offline evaluation | P0 | DONE | pending-sha | `ips/reproduce_offline.py --real` (`63.47s`): 1k bootstrap CIs, 12-fold LOCO CV (`0.9929-0.9994`), 6 ablations, `reduce_range=True/False` vs FP32, Windows CPU cost, IoT-23 cross-domain |
| C3 Linux experiment pack & analyzer | P0 | DONE | pending-sha | `run_all_experiments.sh` E1-E8, `analyze_linux_results.py`, `measure_energy_vm.py`, RFC1918 guard in all attack scripts, `fill_numbers.py` refuses `synthetic: true`, `LINUX_RUN_GUIDE.md`, 12/12 tests PASS |
| C4 Stage-label correction (`LINUX-TESTBED`) | P0 | DONE | pending-sha | `S2, S3, S8b` renamed to `LINUX-TESTBED`; `KERNEL-LIVE` kept for `S4, S6, S6c, S6e` only |
| C6 VM-results ingestion script | P0 | DONE | pending-sha | `scripts/ingest_vm_results.py`, `docs/VM_RESULTS_INBOX/README.md`, `tests/test_ingest_vm_results.py` PASS |
| D1 Full claim-tagged paper draft & build | P0 | PENDING | — | |
| D2 `report/ProjectReport.docx` | P0 | PENDING | — | |
| B4 Resource profiling & energy estimate | P1 | PENDING | — | After all P0s |
| B6 `docs/SCOPE_AND_TRACKS.md` | P1 | PENDING | — | After all P0s |
| C2 System gaps, threat model, limitations | P1 | PENDING | — | After all P0s |
| C5 S6 timing decision rules | P1 | PENDING | — | After all P0s |
| D3 Slides & demo guide | P1 | PENDING | — | After all P0s |
| D4 Hygiene, README, CI, release tag | P1 | PENDING | — | After all P0s |
| E1 Hostile self-review & leakage check | P0 | PENDING | — | |
| E2 Fresh-clone re-run & updated RTM/completion | P0 | PENDING | — | |
| E3 `docs/HANDOFF.md` & final report | P0 | PENDING | — | |
