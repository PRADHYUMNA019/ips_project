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
