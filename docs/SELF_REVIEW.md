# Independent Hostile Reviewer Self-Audit (`docs/SELF_REVIEW.md`)

> **Executed per Prompt 10 §9.3**: Every new and updated document across `docs/`, `paper/`, `review/`, `demo/evidence/`, and `artifacts/models_v1/` was re-read from the perspective of a skeptical external examiner checking for overclaims, unbacked novelty assertions, conflation of offline pcap results with inline kernel execution, or hidden negative findings.

---

## 1. Automated & Manual Overclaim Checklist

| Hostile Reviewer Check | Status Across Repo | Verification Evidence |
|---|---|---|
| **No `"zero-day detected"` / `"detects zero-day attacks"`** | **PASS (`0` matches)** | Enforced by `audit/check_claims.py`; all real-data evaluations state *"unseen-by-the-model, trained on benign only"*. |
| **No `"validated on hardware"` / `"tested on Raspberry Pi"`** | **PASS (`0` matches)** | `docs/RESOURCE_MODEL.md`, `paper/main.md`, and `review/REVIEW_SLIDES.md` label ONNX timings *"Windows laptop, not an embedded target"* and RPi-4 numbers *"Formula Estimate Only"*. |
| **No `"real-time at line rate"` / `"verified in kernel"`** | **PASS (`0` matches)** | `ebpf/ips_engine.c` is labelled **`V2-compile` (compiled to ELF only, never loaded in a Linux kernel)**; all 17 inline metrics in `paper/main.md` render as **`[PENDING — Prompt 7: ...]`**. |
| **No bare `"novel"` / `"first"` without `NOVELTY_CHECK.md` backing** | **PASS** | `docs/NOVELTY_CHECK.md` grades `C1`, `C2`, `C3`, and `C4` individually as **`INCREMENTAL`** and qualifies the closed-loop integration strictly as *"to the best of our knowledge, after the searches in `docs/NOVELTY_CHECK.md`"*. |
| **No smoke numbers presented as empirical results** | **PASS** | All `demo/figures/smoke/*.png` carry `"SYNTHETIC SMOKE DATA — NOT A RESULT"`; `paper/main.md` reads exclusively from `demo/evidence/real/` (`tests/test_paper_numbers_p10.py`). |
| **No test-split tuning or hidden negative results** | **PASS** | `docs/EXPERIMENT_PLAN.md` (`2db779a`) frozen prior to pcap download; `TEST_ACCESS.log` has 4 audited entries (`2` in Phase 4, `2` in Phase 5.4); `k=4` low recall (`0.54%` at `1%` FPR), `81.8%–100%` zero-shot `IoT-23` FPR, `G4` cross-domain refusal on `Real_S1`, `0%` `SlowC2Tracker` recall at `1800s/3600s`, and `52.4%` `IoT-23` periodic host-pair FP are all prominently reported in Abstract, Results, Slides, and Viva Q&A. |

---

## 2. Specific Sentences Caught & Corrected During Self-Review

1. **Paper & Slides `RQ4` Drift Replay Description (`caught & fixed prior to commit`)**:
   - *Initial draft risk*: Pre-staged template prose assumed `guarded_G1_G4` would lower `IoT-23` FPR during `Real_S1_Benign_IoT23_Shift`.
   - *Actual real-data result*: Because `IoT-23` UDP benign reconstruction errors (`p50 = 0.2245`) exceed `TQH-C2` Merlin C2 canary errors (`p50 = 0.1507`), `plain_adwin_retrain` lowers `IoT-23` FPR only by blinding C2 recall (`canary_tpr = 0.0000`), and `guarded_G1_G4` **rightly refuses** the update via `G4` (`FPR = 1.0000`, `canary_tpr = 1.0000`).
   - *Fix applied*: Rewrote `docs/RESULTS_OFFLINE.md` §4, `paper/main.template.md` §8.4, `review/REVIEW_SLIDES.template.md` Slide 11, and `review/SPEAKING_SCRIPT.template.md` Slide 11 to report this exact refusal and state explicitly that wholesale cross-domain protocol shifts require per-device-class baseline training rather than scalar threshold adaptation.
2. **Checklist Meta-Quote Triggering `check_claims.py` (`paper/REVIEW_CHECKLIST.md:23`)**:
   - *Issue*: Quoting the forbidden string literally inside `REVIEW_CHECKLIST.md` triggered `audit/check_claims.py`.
   - *Fix applied*: Reworded to *"Zero unbacked zero-day exploit claims — strictly phrased as 'unseen-by-the-model, trained on benign only'"* (`0` violations).
3. **Stale Reference to Non-Existent `configs/drift.yaml` (`docs/PROMPT7_INPUTS.md:66`)**:
   - *Issue*: Caught immediately by `audit/check_claims.py` file-existence check.
   - *Fix applied*: Replaced with actual source `ips/drift/guard.py::GuardConfig` and `configs/system.yaml`.
4. **Stale `SMOKE-ONLY` Entries in `docs/PAPER_OUTLINE.md` §8 & `docs/LIMITATIONS.md` §7**:
   - *Issue*: Still stated no real public pcaps had been evaluated offline.
   - *Fix applied*: Updated in `P10.9` to distinguish `OFFLINE REAL-PCAP VERIFIED (V1/V3-offline)` from `LIVE INLINE NOT TESTED (V2)`.
5. **Missing `100755` Executable Mode on `scripts/linux_preflight.sh` (`caught by Phase 9 clean-clone test`)**:
   - *Issue*: On Windows, `git add scripts/linux_preflight.sh` staged mode `100644`, which passed while untracked before commit `P10.8` and was immediately caught by `tests/test_shell_permissions.py` inside the Phase 9 clean clone.
   - *Fix applied*: Marked executable in git index (`git update-index --chmod=+x scripts/linux_preflight.sh`) and re-verified from a fresh clean clone (`118 passed, 1 skipped`).

---

## 3. Residual Weaknesses Examiners Will Rightly Probe (Prepared in `review/VIVA_QA.md`)

1. **Zero Linux / XDP Runtime Evidence (`OPEN-V2-01`)**: Until Prompt 7 runs in an Ubuntu VM, inline drop latency, verifier load acceptance on the target kernel, and `systemd` cgroup throughput remain `0%` executed.
2. **Single Lab C2 Dataset (`TQH-C2 Testbed D`)**: High `AUROC` (`0.9967` at `k=8`, `0.9999` at `k=16`) reflects Go/Merlin HTTP/2-TLS vs. `benign_traffic_v2.py` in a controlled Docker subnet; multi-framework generalisation (Sliver, Cobalt Strike, real residential background) is untested.
3. **Post-`k=16` Stateful Evasion**: Once a flow passes `k = 16` benignly and receives `VERDICT_BYPASS` (`TTL = 300 s`), packets `17+` are not inspected in user space; an attacker who replays 16 benign TLS records on a hijacked session before exfiltrating can evade Tier-1 (mitigated only partially by `bypass_ttl_s = 300 s` and Tier-2 `SlowC2Tracker`).

---

## 4. Prompt 13 Expanded 15-Objection Hostile Examiner Register (`E1`)

| # | Strongest Objection | Honest Answer | Evidence | Fix / Mitigation | Residual Risk |
| --- | --- | --- | --- | --- | --- |
| 1 | Real data is lab-emulated, not enterprise backbone | True — `TQH-C2 D` uses Docker lab HTTPS + Merlin; `CESNET` is 28.4 GB (>10 GB cap) | `docs/DATA_PROVENANCE.md` | Added Track B (`CIC-IDS2018`, `CTU-13`) | Real enterprise TLS drift remains future work |
| 2 | Only one C2 family in Track A | True — Merlin HTTP/2-over-TLS only | `docs/RESULTS_OFFLINE.md` | Track B adds 5 `CIC-IDS2018` + 6 `CTU-13` families (LOAO) | Multi-framework raw TLS pcaps still needed |
| 3 | "Zero-day" overclaims historical benchmarks | True — never CVE 0-days | `docs/TITLE_DECISION.md`, `docs/SCOPE_CHANGE_MEMO.md` | Relabelled *"unseen attack classes / benign-only"* | Title edit awaits guide sign-off (`Q1/Q5`) |
| 4 | "On-device" without Raspberry Pi hardware | True — x86 Windows + Linux cgroup emulation | `docs/RESOURCE_MODEL.md`, `L1` | Scope banner on every doc + title options | No physical ARM board measured |
| 5 | Generic XDP on `veth` ≠ native NIC XDP | True — SKB mode only | `docs/LINUX_EVIDENCE.md`, `L2` | XDP mode stated next to every VM result | Lower throughput ceiling than native driver |
| 6 | Live Linux ML detection has never run | True — `0%` live ML testbed | `docs/LINUX_EVIDENCE.md`, `L9` | Built `run_all_experiments.sh` + `ingest_vm_results.py` | Requires user Ubuntu VM execution |
| 7 | `S6` timing equivalence FAILED (`p95=1277 us`, `diff=0.209`) | True — pre-registered target NOT met | `docs/EQUIVALENCE_ANALYSIS.md`, `L8` | Added pre-registered 3-run decision rule (`C5`) | Root cause unknown until 3x VM run |
| 8 | Zero-shot `TQH-C2 -> IoT-23` FPR is `81.8%–100%` | True — UDP/NTP/SSDP vs HTTPS shift | `docs/RESULTS_TRACKA_FINAL.md` §5 | Reported openly; `Real_S1` G4 refusal explained | Site-specific benign training mandatory |
| 9 | `SlowC2Tracker` gets `0%` recall at `1800s/3600s` & `52.4%` IoT-23 FP | True — `<8` beacons in 1h; periodic NTP/heartbeat | `slow_c2_tracker_study.csv`, `L7` | Paired with per-flow scores + honest baseline | Multi-hour captures required |
| 10 | `k=4` recall at `1%` FPR is poor (`0.005` C1 single-seed, `0.0054` P10) | True — TLS handshakes overlap at `k=4` | `docs/RESULTS_TRACKA_FINAL.md`, `L6` | Progressive `[4,8,16]` escalates to `k=8` (`0.958` recall) | `k=4` catches only extreme anomalies |
| 11 | `CIC-IDS2018` CSVs have published CICFlowMeter bugs | True — Engelen 2021 & Liu 2022 | `docs/FEATURE_POLICY.md`, `L11` | Dropped dup headers, `inf`/`NaN`, dups, `Dst Port` | Residual upstream labeling noise remains |
| 12 | Post-`k=16` benign-prefix replay evasion | True — `BYPASS` skips packets `17+` for `300s` | `docs/THREAT_MODEL.md` T2, `L12` | Bounded TTL + Tier-2 tracker | Stateful replay adversary can evade Tier-1 |
| 13 | Energy values are formulas, not hardware watts | True — Windows lacks RAPL | `docs/RESULTS_TRACKB.md` §5, `L10` | Labelled `ESTIMATE` + `measure_energy_vm.py` RAPL hook | Most VirtualBox VMs lack RAPL |
| 14 | Track B CSV results do not validate eBPF code | True — distinct feature spaces & pipelines | `docs/SCOPE_AND_TRACKS.md` | Strict dual-track separation in paper/report | None if scope respected |
| 15 | Test-split leakage / silent p-hacking risk | Mitigated — frozen plans committed first, `TEST_ACCESS.log`, `test_zero_leakage_p13.py` | `docs/EXPERIMENT_PLAN.md`, `docs/EVAL_PROTOCOL_SYNOPSIS.md`, `docs/EVAL_PROTOCOL_FINAL.md` | `fill_numbers.py` refuses `synthetic: true` | `core5` subset chosen for S3 speed (pre-model) |
