# Remaining Work Register (`docs/REMAINING_WORK.md`)

> **Auto-generated from `docs/rtm.csv` via `python audit/gen_remaining_work.py`.**
> **Open items (non-DONE):** `42` / `56` total RTM rows.

## Summary by Owner & Priority

| Owner | P0 | P1 | P2 | Total Open |
| --- | ---: | ---: | ---: | ---: |
| `ANTIGRAVITY` | 26 | 3 | 0 | **29** |
| `USER-VM` | 10 | 1 | 0 | **11** |
| `GUIDE` | 2 | 0 | 0 | **2** |
| `USER-INPUT` | 0 | 0 | 0 | **0** |

## Owner: `ANTIGRAVITY` (29 items)

| Priority | Effort | ID | Verdict | Evidence | Gap | Exact Closing Action / Command |
| --- | --- | --- | --- | --- | --- | --- |
| `P0` | `L` | `CLM-PAPER` | `PARTIAL` | `REAL-offline` | Missing Track B results, <!-- E:... --> tags, check_paper_claims.py, check_numbers_traceable.py, PDF/DOCX build | Complete D1 paper + auditors + build |
| `P0` | `S` | `CLM-S2S3` | `MISSING` | `UNIT` | S2, S3, S8b are currently mislabelled KERNEL-LIVE | Rename S2, S3, S8b to LINUX-TESTBED and update tests/docs (C4) |
| `P0` | `S` | `R1-S10a` | `PARTIAL` | `REAL-offline` | Track A reports AUROC/AUPRC/TPR/FPR; missing F1 and balanced accuracy table | Report precision, recall, F1, balanced accuracy in Track B (B3, B5) and Track A notes (C1) |
| `P0` | `L` | `R1-S10b` | `MISSING` | `NONE` | Track A has single attack family (Merlin) | Compute LOAO withheld-class recall with bootstrap CIs in B3 |
| `P0` | `M` | `R1-S10c` | `MISSING` | `NONE` | harness.py recovery_time_s measures FP block TTL recovery, not drift recovery | Implement drift detection delay and recovery time in B3 |
| `P0` | `S` | `R1-S10d` | `PARTIAL` | `SMOKE` | Only smoke harness exists; no real-data Track B FP-blocking rate or live Linux testbed rate | Report in Track B simulator (B3) and Linux E2/E4 (C3) |
| `P0` | `L` | `SPEC-DOC` | `MISSING` | `NONE` | No report/ProjectReport.docx or docs/SYNOPSIS_FIXES.md exists yet | Build report/ProjectReport.docx and docs/SYNOPSIS_FIXES.md (D2) |
| `P0` | `S` | `SYN-DS1` | `MISSING` | `NONE` | Deferred in DATASET_PLAN.md; 0 code references | Download subset of official AWS S3 processed CSVs in B1 (check size, licence, CICFlowMeter flaws) |
| `P0` | `S` | `SYN-DS2` | `MISSING` | `NONE` | Deferred in DATASET_PLAN.md; UNB direct link returned HTML landing page | Verify accessibility in B1; use as hard negatives or document blocker + substitution in SCOPE_CHANGE_MEMO |
| `P0` | `S` | `SYN-DS3` | `MISSING` | `NONE` | Deferred in DATASET_PLAN.md; raw PCAPs ~28 GB (>10 GB cap) | Document size/access in docs/DATA_PROVENANCE.md and flag in SCOPE_CHANGE_MEMO (B1, B7) |
| `P0` | `L` | `SYN-DS4` | `MISSING` | `NONE` | 0 code references; not downloaded or evaluated | Download official CTU-13-Dataset.tar.bz2 (1.998 GB) for LOAO botnet families (B1, B3) |
| `P0` | `M` | `SYN-ETH1` | `PARTIAL` | `UNIT` | No unit-tested RFC1918/testbed destination guard enforced in attack generator Python code | Add destination guard + unit test in C3 |
| `P0` | `M` | `SYN-M1` | `PARTIAL` | `REAL-offline` | Track A uses per-packet 3N+8 sizes/dirs/IATs+9 aggregates (no QUIC, no raw TCP flags in vector); Track B flow-stat policy absent | Implement Track B metadata-only feature policy in docs/FEATURE_POLICY.md (B1) and mark QUIC out of scope in B7 |
| `P0` | `M` | `SYN-M2` | `PARTIAL` | `REAL-offline` | Track A splits by capture session (non-chronological); no chronological Track B split exists | Implement chronological day/window splits in docs/EVAL_PROTOCOL_SYNOPSIS.md (B1) |
| `P0` | `L` | `SYN-M3` | `MISSING` | `NONE` | TQH-C2 D has only 1 attack family (Merlin); LOAO impossible on Track A alone | Implement multi-family LOAO across CIC-IDS2018 and CTU-13 (B3) |
| `P0` | `S` | `SYN-M4` | `PARTIAL` | `REAL-offline` | Track A replays 12-window synthetic/real score shifts; no Track B chronological gradual-shift run with Page-Hinkley delay metrics | Run ADWIN + Page-Hinkley on real chronological later windows and gradual shift (B3) |
| `P0` | `L` | `SYN-M5a` | `MISSING` | `NONE` | Only OneClassSVM in Track A; no linear SVM classifier | Implement LinearSVC in ips/synopsis_track/ (B2, B5) |
| `P0` | `L` | `SYN-M5b` | `MISSING` | `NONE` | 0 hits in codebase | Implement RandomForestClassifier in ips/synopsis_track/ (B2, B5) |
| `P0` | `L` | `SYN-M5c` | `MISSING` | `NONE` | 0 hits in codebase (River used only for ADWIN/PageHinkley) | Implement River HoeffdingTreeClassifier in ips/synopsis_track/ (B2, B5) |
| `P0` | `M` | `SYN-M7` | `MISSING` | `NONE` | 0 hits for risk fusion; Track A uses benign-only autoencoder | Implement calibrated risk fusion (val-only fit) in ips/synopsis_track/ (B2) |
| `P0` | `L` | `SYN-M9` | `PARTIAL` | `UNIT` | Engine logs JSONL metrics for Track A mock backend; no Track B time-ordered simulator | Build ips/synopsis_track/simulator.py with JSONL decision + update logs (B2, B3) |
| `P0` | `L` | `SYN-O2a` | `MISSING` | `NONE` | No supervised known-attack classifier (RF/SVM/HT/small NN) exists on p11-linux-fixes | Implement Track B classifiers in ips/synopsis_track/ (B2, B5) |
| `P0` | `L` | `SYN-O2b` | `PARTIAL` | `REAL-offline` | Evaluated only on 1 C2 family (Merlin, TQH-C2 D); not true CVE zero-day; no LOAO across >=3 attack families | Add multi-family LOAO evaluation on CTU-13/CIC-IDS2018 (B1, B3) and clarify wording in B7 |
| `P0` | `M` | `SYN-O3` | `PARTIAL` | `REAL-offline` | No explicit drift detection-delay metric or drift recovery time metric (harness.py recovery_time_s is FP block TTL recovery) | Add detection delay, false alarms, and drift recovery metrics in B3 |
| `P0` | `L` | `SYN-O4` | `PARTIAL` | `UNIT` | Only DROP/BYPASS/ALLOW exist; THROTTLE action and event-driven Track B simulator absent | Add ALLOW/THROTTLE/BLOCK policy engine and simulator.py (B2, B3) |
| `P0` | `L` | `SYN-PLAN` | `PARTIAL` | `UNIT` | No formal 15-week Plan-vs-Actual Gantt chapter in report yet | Add 15-week Plan-vs-Actual Gantt chapter in report/ProjectReport.docx (D2) |
| `P1` | `M` | `R1-S10e` | `PARTIAL` | `REAL-offline` | Missing peak RAM, throughput under constrained profiles, CPU load, energy estimate | Profile in B4 (Windows host labelled) and E5/E8 on Linux VM |
| `P1` | `M` | `SPEC-LIC` | `PARTIAL` | `UNIT` | MIT LICENSE exists on p11-linux-fixes; LICENSE_DECISION.md options doc absent | Create LICENSE_DECISION.md in D4 (do not modify existing LICENSE without user confirmation) |
| `P1` | `M` | `SYN-M10` | `PARTIAL` | `REAL-offline` | Model size & Windows latency measured; missing peak RAM tracemalloc/psutil benchmark and energy ESTIMATE/RAPL hook | Add B4 profiling + energy ESTIMATE + scripts/measure_energy_vm.py |

## Owner: `USER-VM` (11 items)

| Priority | Effort | ID | Verdict | Evidence | Gap | Exact Closing Action / Command |
| --- | --- | --- | --- | --- | --- | --- |
| `P0` | `M` | `CLM-C1` | `PARTIAL` | `REAL-offline` | Real offline TQH-C2 D verified (0.6309->0.9497); live Linux XDP progressive testbed pending | Add bootstrap CIs + LOCO-CV in C1; run E1-E5 on Linux VM |
| `P0` | `M` | `CLM-S4` | `PARTIAL` | `USER-VM` | USER-REPORTED VM 2026-12-03 PASS; needs post-P11 re-run with vm_after_pull.sh | Run vm_after_pull.sh on VM and ingest via scripts/ingest_vm_results.py (C6) |
| `P0` | `M` | `CLM-S6` | `PARTIAL` | `USER-VM` | USER-REPORTED VM: sizes/dirs 100%, p50=4.45us PASS, p95=1277us/p99=2003us/diff=0.209 FAIL | Add pre-registered decision rule (C5); run 3x S6 diagnostics on VM |
| `P0` | `M` | `CLM-S6c` | `MISSING` | `USER-VM` | Hung pre-P11 (--time-scale 50); P11.2 fix not yet verified on VM | Run vm_after_pull.sh on VM and ingest (C6) |
| `P0` | `M` | `CLM-S6e` | `PARTIAL` | `USER-VM` | USER-REPORTED VM 2026-12-03 PASS (2->3); re-verify post-P11 | Run vm_after_pull.sh on VM and ingest (C6) |
| `P0` | `M` | `SPEC-ATK` | `MISSING` | `NONE` | Scripts written; 0 live Linux testbed attack captures executed | Add RFC1918 guard (C3), run E3 on VM, ingest via C6 |
| `P0` | `S` | `SPEC-FO` | `PARTIAL` | `UNIT` | Tested in MockBPFBackend; live kernel cfg.shed=1 under flood unmeasured | Run E4 on Linux VM (C3) |
| `P0` | `L` | `TITLE-3` | `PARTIAL` | `USER-VM` | Stage S4 attach and S6e drop passed (USER-REPORTED VM 2026-12-03), but live ML closed-loop inline run pending | Run scripts/run_all_experiments.sh on VM and ingest via C6 |
| `P0` | `M` | `TITLE-4` | `PARTIAL` | `USER-VM` | S6e dropped static UDP rule (pkts_dropped_verdict 2->3); ML-driven inline drop unmeasured | Run E3/E4 on Linux VM and ingest results (C3, C6) |
| `P0` | `S` | `TITLE-6` | `PARTIAL` | `UNIT` | Cgroup profiles S/M/L defined but not yet executed on Linux VM | Run E8 cgroup S/M/L sweep on Linux VM (C3) |
| `P1` | `M` | `SYN-O5` | `PARTIAL` | `REAL-offline` | Only Windows laptop INT8 latency + analytical Cortex-A72 estimate; no Track B profiling or live cgroup S/M/L run | Add Track B profiling (B4) and run E8 cgroup profiles on Linux VM (C3) |

## Owner: `GUIDE` (2 items)

| Priority | Effort | ID | Verdict | Evidence | Gap | Exact Closing Action / Command |
| --- | --- | --- | --- | --- | --- | --- |
| `P0` | `S` | `TITLE-2` | `SUPERSEDED-BY-DESIGN` | `NONE` | Emulated via Linux namespaces + systemd cgroups on x86 VM; no physical Raspberry Pi/ARM hardware measured (disclosed in TITLE_DECISION.md and SCOPE_CHANGE_MEMO) | Submit title options to guide in docs/SCOPE_CHANGE_MEMO.md (B7) |
| `P0` | `S` | `TITLE-7` | `SUPERSEDED-BY-DESIGN` | `REAL-offline` | Evaluated against unseen-by-the-model attack families (benign-only AE / LOAO), not novel CVE zero-days in the wild | Request guide approval of 'Unseen Attacks' wording in SCOPE_CHANGE_MEMO.md (B7) |
