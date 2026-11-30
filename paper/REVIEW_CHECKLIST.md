# Paper Self-Verification Checklist (`paper/REVIEW_CHECKLIST.md`)

> Executed per Prompt 10 §6.5 before committing `P10.6`.

## 1. Claim-to-Evidence & Status Audit

| Claim / Section | Backing Repository File / Table / Figure | Honest Verification Status |
|---|---|---|
| **C1: Progressive `[4, 8, 16]` early-drop / late-bypass + $\alpha$-spending** | `ebpf/ips_engine.c`, `ips/engine/engine.py`, `demo/evidence/real/results_delay.csv`, `demo/figures/real/fig2_real_progressive_delay_pareto.png` | Offline real-pcap delay & FPR verified (`V1 / V3-offline`); C fast path statically compiled (`V2-compile`); live Linux XDP drop latency marked **`[PENDING — Prompt 7]`**. |
| **C2: Poisoning-Aware Drift Guard (`G1–G4` + bounded step + rollback)** | `ips/drift/guard.py`, `demo/evidence/real/results_drift_replay.csv`, `demo/evidence/real/adaptive_poisoning_study.csv`, `demo/figures/real/fig4_real_cross_domain_and_drift_replay.png`, `fig_p5_adaptive_guard.png` | Offline real-feature replay + adaptive attacker boundary verified (`V1`); live gateway netns drift marked **`[PENDING — Prompt 7]`**. |
| **C3: Two-Tier Detection (`[4,8,16]` + `SlowC2Tracker`) & White-Box Evasion Curve (`Q=200`)** | `ips/drift/periodicity.py`, `demo/evidence/real/real_evasion_cost_curve.csv`, `demo/evidence/real/slow_c2_tracker_study.csv`, `demo/figures/real/fig_p5_real_evasion_curve.png`, `fig5_real_interval_jitter_breakdown.png` | Real INT8 model white-box evasion curve & `SlowC2Tracker` TP/FP + `>=1800s` limitation verified (`V1 / V3-offline`). |
| **C4: Cross-Domain Benign Generalisation (`TQH-C2 <-> IoT-23`) + EVT vs. Split-Conformal Calibration** | `demo/evidence/real/results_main.csv`, `results_threshold_calibration.csv`, `demo/figures/real/fig3_real_threshold_calibration.png` | Verified offline on real `TQH-C2 D` + `IoT-23` pcaps (`V1 / V3-offline`); live testbed netem/inline metrics marked **`[PENDING — Prompt 7]`**. |

---

## 2. Mandatory Quality & Integrity Gates

- [x] **Every result number in `paper/main.md` and `paper/main.tex` comes from `paper/fill_numbers.py` (`{{key}}` template)** — enforced by `tests/test_paper_numbers_p10.py` (`0` untemplated result numbers).
- [x] **Every unmeasured Linux/testbed metric renders explicitly as `**[PENDING — Prompt 7: <what>]**`** — never guessed, extrapolated as measured, or omitted silently.
- [x] **Every figure (`Fig. 1`–`Fig. 7`) and table (`Tables I`–`VII`) is explicitly referenced in the main prose**.
- [x] **100% of cited references (`34 / 34`) are verified in `paper/references_status.csv` (`verified = yes`)** with real titles, authors, venues, years, and DOIs/URLs.
- [x] **Novelty claims strictly match `docs/NOVELTY_CHECK.md`** — individual components labelled `INCREMENTAL`; architectural combination qualified as *"to the best of our knowledge, after the searches in `docs/NOVELTY_CHECK.md`"*; zero bare `"first"` claims.
- [x] **Zero unbacked zero-day exploit claims** — strictly phrased as *"unseen-by-the-model, trained on benign only"*.
- [x] **All 7 working-title terms audited** and 3 scope-appropriate title alternatives documented in `docs/TITLE_DECISION.md` while keeping the official title verbatim in `README.md`, `docs/spec.md`, and `docs/PAPER_OUTLINE.md` (`TITLE_DECISION_PENDING`).
