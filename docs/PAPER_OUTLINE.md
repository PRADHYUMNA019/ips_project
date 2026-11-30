# Paper Outline & Claim-to-Evidence Map (`docs/PAPER_OUTLINE.md`)

**Working Title**: *Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks*

> **Scope note (evaluation):** All measurements are obtained on an emulated resource-constrained gateway (Linux network namespaces on a laptop/VM; user-space engine limited by cgroups; XDP in generic mode, unconstrained). No physical embedded device was measured. Title wording is pending guide approval (TITLE_DECISION_PENDING).

---

## 1. Strictly Four Claimed Paper Contributions (`C1–C4`)

> **Contribution Discipline (Prompt 3 Part C)**: The paper claims **strictly 4 primary contributions (`C1, C2, C3, C4`)** in §1 and proves them deeply. Supporting methodological and engineering rigour (`C9` Split-Conformal vs EVT, `C10` Operational-Harm Metrics, `C11` Netem Impairment Robustness, `C12` Training-Set Contamination & Trimmed Loss, `N5` INT8 Quantization, `N6` Kernel-to-Offline Equivalence) are placed in §5 as evaluation/ablation subsections — never inflated into a 12-bullet contribution list.

1. **Claim C1 — Progressive Multi-Checkpoint XDP Inference + Per-5-Tuple Verdict Caching (`C1/N7 + N2`)**:
   - Instead of waiting for a single fixed window $N$, the XDP fast path (`ebpf/ips_engine.c`) emits `EARLY_FLOW` events at progressive checkpoints $N_1 < N_2 < \dots < N_K$ (`checkpoints: [4, 8, 16]`), paired with an **"early drop, late bypass"** verdict policy and a flow-level false-positive budget $\alpha = \sum_k \alpha_k$ (`equal` and `front_loaded` spending). Obvious volumetric/exfiltration attacks are dropped at packet 4 (`VERDICT_DROP`), subtle attacks are caught at packet 8 or 16, and benign long flows receive kernel fast-path bypass (`VERDICT_BYPASS`) at packet 16.
2. **Claim C2 — Poisoning-Aware Drift Guard (`G1–G4` + Bounded Step + Rollback, `N1`) with Honest Failure Mode (`S4`)**:
   - Online threshold adaptation (`ADWIN` / `PageHinkley`) is protected against "boiling frog" adversarial threshold inflation via four compositional checks: **G1** (tail-kurtosis & persistence), **G2** (cross-device quorum $\ge \lceil \rho \cdot \text{class\_size} \rceil$ for classes with $\ge 3$ devices), **G3** (non-periodicity via CV & FFT spectral peak ratio), and **G4** (shadow validation against a frozen trusted benign **ANCHOR** set and a frozen DEV-attack **CANARY** set), plus bounded step $\gamma$ and automatic post-update rollback. Includes the honest failure mode **S4** where coordinated multi-device compromise bypasses G2 and is contained by G4 and bounded step.
3. **Claim C3 — Two-Tier Detection + White-Box Adaptive-Attacker Cost-of-Evasion Curve (`N4 + C3/N8`)**:
   - Combines Tier-1 per-flow progressive checkpoints with a Tier-2 host-pair inter-connection periodicity tracker (`SlowC2Tracker`, `N4`) and evaluates the combined defense against a **white-box, query-bounded adaptive attacker** ($Q=200$ queries via random search + coordinate hill-climbing) optimizing over traffic parameters subject to attack-utility floors (exfiltration goodput $\ge R\text{ KB/s}$, C2 beacon latency $\le T\text{ s}$).
4. **Claim C4 — Cross-Domain Benign Generalisation (`Testbed <-> IoT-23`, `B6`) + Rigorous Tail & Operational-Harm Evaluation (`C9 + C10 + C11 + C12 + N6`)**:
   - Evaluates zero-retuning domain transfer between our TLS testbed and real IoT hardware captures (`CTU-IoT-23` Hue, Echo, Somfy benign pcaps) in both forward and reverse directions, supported by verified kernel-to-offline feature equivalence (`N6`), split-conformal vs EVT tail calibration (`C9`), operational-harm translation (`C10`), network-impairment robustness (`C11`), and training-set contamination resilience (`C12`).

---

## 2. Section-by-Section Paper Outline

### §1. Introduction
- Tension between inline prevention on encrypted IoT traffic (must act within early packets without TLS MITM) and unsupervised zero-day anomaly detection (false positives sever legitimate IoT telemetry).
- Why single-window early-flow detectors face an latency-vs-accuracy dilemma (`C1`) and why unguarded online drift adaptation fails under adversarial poisoning (`C2`).
- Statement of the **4 primary contributions (`C1–C4`)**.

### §2. Threat Model & Operational Assumptions (`docs/spec.md`)
- Protected topology: 12 IoT devices across 4 classes (`sensor` $\times 4$, `plug` $\times 3$, `thermostat` $\times 3$, `camera` $\times 2$) behind an inline Linux XDP gateway.
- Adversary capabilities: launches 5 encrypted attack families (`A1_flood`, `A2_slowloris`, `A3_c2`, `A4_exfil`, `A5_bruteforce`), performs white-box query-bounded parameter search ($Q=200$, `C3`), or compromises 1 device (`S3`) or $k$ coordinated devices (`S4`) to poison drift adaptation.
- Strict **Leave-One-Attack-Family-Out (LOFO)** zero-day protocol (`ips/data/build_splits.py`): benign-only training/calibration, DEV families (`A1, A2, A5`) for tuning/canary, held-out zero-day families (`A3_c2, A4_exfil`) evaluated strictly once.

### §3. System Architecture: Progressive XDP Fast Path & Verdict Cache (`C1`, `docs/ARCHITECTURE.md`)
- Bidirectional XDP attachment on `v-lan-gw` and `v-wan-gw` (`ebpf/ips_engine.c`, `SCHEMA_VERSION 4`).
- Progressive checkpoint ring-buffer emission (`emitted_mask`, `checkpoint_idx` at $N \in \{4, 8, 16\}$) and **"early drop, late bypass"** state machine in `ips/engine/engine.py`.
- Flow-level FPR budget allocation ($\alpha = \sum_k \alpha_k$: equal vs front-loaded $\alpha_k \propto 2^{-k}$) and empirical union-bound correlation measurement.
- Tier-0 per-source SYN token bucket guard (explicitly rule-based, not ML) and 1 Hz user-space Watchdog / Load Shedder (`cfg.shed`).

### §4. Poisoning-Aware Drift Guard & Two-Tier Evasion Defense (`C2, C3`)
- Canonical `3N+8` early-flow feature representation (`ips/features.py`) and shortcut-learning guard.
- **Poisoning-Aware Drift Guard (`ips/drift/guard.py`, `C2`)**: `G1`–`G4`, bounded step $\gamma$, post-update health rollback, and `S4` coordinated failure analysis.
- **Two-Timescale Slow-C2 Tracker (`ips/drift/periodicity.py`, `N4`)** and **White-Box Cost-of-Evasion Formulation (`ips/drift/evasion_cost.py`, `C3`)**.

### §5. Experimental Evaluation, Cross-Domain Transfer & Methodological Ablations (`C4`)
- **§5.1 Zero-Day LOFO Detection & Progressive Checkpoint Pareto (`C1`)**: `eval_models.csv`, `eval_families_lofo.csv`, `progressive_pareto.csv`, `eval_n_sweep.csv` ($\ge 3$ seeds with 95% CIs).
- **§5.2 Inline Enforcement, Fast-Path Bypass & Operational-Harm Metrics (`C1, C10/N10`)**: `ips/eval/harness.py` reporting attack-packet leakage alongside expected dropped benign flows per device-day, fleet-day, and recovery time.
- **§5.3 Concept Drift (`S1–S5`), CESNET Multi-Week Natural Drift (`B5`), & Adaptive Cost-of-Evasion Curve (`C2, C3`)**: `drift_metrics.csv`, `cesnet_natural_drift.csv` (using `G1/G3/G4` + EVT only; `G2` disabled), and `evasion_cost_curve.csv` / `evasion_cost_curve.png`, always pairing `SlowC2Tracker` C2 host-pair detection rates with the benign host-pair false-positive baseline (`CV <= 0.35`, `>= 8` connections; note Zeek summary `total_pkts - 3` reachability is strictly an upper bound until raw pcaps are parsed).
- **§5.4 Cross-Domain Benign Generalisation (`Testbed <-> IoT-23`, `C4 / B6`)**: `ips/eval/cross_domain.py` forward and reverse transfer without retuning (noting cross-device IoT-23 captures are benign-only domain-shift diagnostics with ~69%–73% UDP traffic and fixed capture splits where seeds vary model initialisation only).
- **§5.5 Split-Conformal vs EVT Tail Calibration (`C9/N9`)**: `ips/models/evt.py` & `calibration_curve.csv` across $\alpha \in \{10^{-1}, 10^{-2}, 10^{-3}, 10^{-4}\}$, marking the finite-sample conformal floor $\alpha = 1/(n+1)$.
- **§5.6 Network-Impairment Robustness (`C11/N11`)**: `scripts/netem_sweep.sh` & `ips/eval/impairment.py` across delay/jitter/loss/reordering with `full_features`, `no_iat_features`, and `no_size_features` ablations.
- **§5.7 Training-Set Contamination & Trimmed-Loss Mitigation (`C12/N12`)**: `ips/eval/contamination.py` mixing $c \in \{0\%, 0.5\%, 1\%, 2\%, 5\%\}$ DEV-family attacks into training data.
- **§5.8 Kernel-vs-Offline Feature Equivalence (`N6`) & INT8 Quantization (`N5`)**: `ips/eval/equivalence.py` (per-checkpoint exact size/dir match) and `quantization_table.csv`.

### §6. Limitations & Threats to Validity (`docs/LIMITATIONS.md`)
### §7. Related Work (`docs/related_work_todo.md`)

---

## 8. Claim-to-Experiment Matrix (`C1–C4` & Supporting Studies)

| Claim ID | Claim Summary | Exact Script(s) | Exact Table / Figure | Dataset(s) Used | Current Status |
|----------|---------------|-----------------|----------------------|-----------------|----------------|
| **C1** | Progressive multi-checkpoint XDP inference (`[4, 8, 16]`) + "early drop, late bypass" verdict caching reduces time-to-drop and leaked packets while bounding flow-level FPR | `ebpf/ips_engine.c`, `ips/engine/engine.py`, `demo/run_real_offline_p10.py`, `ips/eval/harness.py` | `demo/evidence/real/results_main.csv`, `results_delay.csv`, `fig1_real_roc_pr_checkpoints.png`, `fig2_real_progressive_delay_pareto.png` (`system_eval.csv` pending) | `TQH-C2 D` raw pcaps (`11,046` flows) offline; TLS Testbed pending | `OFFLINE REAL-PCAP VERIFIED (V1/V3-offline); KERNEL COMPILED ONLY (V2-compile); LIVE INLINE NOT TESTED (V2)` |
| **C2** | Poisoning-aware drift guard (`G1–G4` + bounded step + rollback) preserves canary recall under `S3/S4` poisoning and documents `S4` (`>=60%`) & cross-domain limits | `ips/drift/guard.py`, `demo/run_real_offline_p10.py`, `demo/run_phase5_studies_p10.py` | `results_drift_replay.csv`, `real_drift_scenarios_s1_s5.csv`, `adaptive_poisoning_study.csv`, `fig4_real_cross_domain_and_drift_replay.png`, `fig_p5_adaptive_guard.png` | `TQH-C2 D` + `IoT-23` offline feature replay; CESNET (`28.4 GiB`) & live testbed pending | `OFFLINE REAL-REPLAY VERIFIED (V1/V3-offline); LIVE TESTBED & CESNET NOT TESTED (V2/V3)` |
| **C3** | Two-tier detection (`[4, 8, 16]` + `SlowC2Tracker`) + white-box ($Q=200$, offline, model only) cost-of-evasion curve & honest `>=1800s` / `70%` jitter tracker limits | `ips/drift/periodicity.py`, `ips/drift/evasion_cost.py`, `demo/run_phase5_studies_p10.py` | `real_evasion_cost_curve.csv`, `slow_c2_tracker_study.csv`, `fig5_real_interval_jitter_breakdown.png`, `fig_p5_real_evasion_curve.png` | `TQH-C2 D` (`merlin_h2`) + `IoT-23` benign host pairs offline | `OFFLINE REAL-MODEL VERIFIED (V1/V3-offline); INLINE EVASION NOT TESTED (V2)` |
| **C4** | Cross-domain benign generalisation (`TQH-C2 <-> IoT-23` Hue/Echo/Somfy) and `EVT` vs. `Split-Conformal` tail calibration (`C9`) | `demo/run_real_offline_p10.py`, `ips/models/evt.py`, `ips/eval/{cross_domain,harness,impairment,contamination,equivalence}.py` | `results_threshold_calibration.csv`, `results_ablation.csv`, `fig3_real_threshold_calibration.png` (`netem_impairment.csv` live pending) | `TQH-C2 D` + `IoT-23` Benign (`4-1, 5-1, 7-1`) offline | `OFFLINE REAL-PCAP VERIFIED (V1/V3-offline); LIVE TESTBED TRANSFER & NETEM NOT TESTED (V2)` |
