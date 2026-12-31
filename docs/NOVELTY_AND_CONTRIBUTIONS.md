# Novelty and Contributions (`docs/NOVELTY_AND_CONTRIBUTIONS.md`)

> **Historical document.** Parts of it are out of date (it predates the Linux VM runs). Current status: [TRACKER_STATUS.md](TRACKER_STATUS.md); current novelty position: [NOVELTY_VERDICT.md](NOVELTY_VERDICT.md).

> **Qualification Rule**: Every novelty statement below is explicitly scoped as *"to the best of our reading, after the 19 dated searches recorded in `docs/NOVELTY_CHECK.md` (plus 3 additional dataset/audit citations verified on `2026-12-20`)"*. We never use bare `"first"`.

---

## 1. Individual Components vs. Integrated System

| Contribution | Classification | Verification Class | Grounding vs. Prior Work |
| --- | --- | --- | --- |
| **C1 — Progressive Multi-Checkpoint XDP Fast Path (`[4, 8, 16]`) + Verdict Caching + $\alpha$-Spending** | `INCREMENTAL` design | `V2-compile` + `USER-VM` stage attach/drop (`S4, S6e`); `V1/V3-offline` real-pcap eval; live ML inline `PENDING` | Extends Bernaille et al. (2006) single-prefix flow classification and Bachl et al. (2021) / Monteiro & Sousa (2024) XDP filtering by pairing progressive multi-checkpoint emission with masked INT8 autoencoders and explicit $\alpha$-budget allocation |
| **C2 — Poisoning-Aware Drift Guard (`G1–G4` + Bounded Step $\gamma$ + Rollback)** | `INCREMENTAL` defense | `V1/V3-offline` unit + property + real-feature replay (`S1–S5`, adaptive attacker) | Extends Siffer et al. (2017) (`SPOT/DSPOT`) and Rubinstein et al. (2009) (`ANTIDOTE`) into four lightweight automated multi-device gateway gates with documented coordinated-compromise (`>=60%`) and cross-domain (`S1`) failure boundaries |
| **C3 — Two-Timescale Slow-C2 Tracking + White-Box `Q=200` Cost-of-Evasion Curve** | `INCREMENTAL` analysis | `V1/V3-offline` model-only curve + host-pair baseline | Pairs intra-flow early metadata scoring with cross-connection CV/FFT tracking (`BotFinder`, Tegeler et al. 2012) and discloses `0%` recall on `>=1800s` beacons within ~1h captures plus periodic IoT benign FPs |
| **C4 — Pre-Registered Evaluation, Split-Conformal vs. EVT & Track B Synopsis Benchmark** | `EMPIRICAL` evaluation | `V1/V3-offline` (`TQH-C2 D`, `IoT-23`, `CIC-IDS2018`, `CTU-13`) | Contrasts EVT vs. split-conformal calibration around $1/(n_{\text{cal}}+1)$, measures zero-shot domain-shift failure honestly, and delivers Track B synopsis classifiers, fusion, `ALLOW`/`THROTTLE`/`BLOCK`, LOAO, and drift metrics |
| **Closed-Loop Combination (`C1+C2+C3+C4`)** | **`NOVEL COMBINATION`** *(to the best of our reading)* | Partial (`V1` + `V3-offline` + `USER-VM` `S4/S6e`; full live `V2` pending) | No single prior open-source system found in our searches integrates progressive XDP early-drop/late-bypass caching, masked INT8 AE + EVT/conformal tails, `G1–G4` poisoning-resistant adaptation, and two-timescale C2 tracking |

---

## 2. Explicit Scope Guard
- **`paper/UNVERIFIED_REFERENCES.md`**: `0` cited unverified references (all `37 / 37` entries in `paper/references.bib` have verified primary DOIs or official repository/proceedings URLs; note `docs/source_documents/` originals remain `TODO_USER`).
