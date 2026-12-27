# Literature Search & Honest Novelty Verification (`docs/NOVELTY_CHECK.md`)

> **Methodology (Prompt 10 §6.4)**: Conducted 19 targeted literature queries between `2026-11-28` and `2026-11-30` across Google Scholar / Semantic Scholar / ACM / IEEE / USENIX / NDSS / arXiv / Zenodo (`paper/references.bib` & `paper/references_status.csv`, **34/34 verified primary identifiers**).
> **Wording Rule**: Never write bare `"first"` — always qualify novelty strictly as *"to the best of our knowledge, after the searches in `docs/NOVELTY_CHECK.md`"*, and distinguish individual incremental components from their architectural integration.

---

## 1. Exact Search Queries Executed (`2026-11-28` to `2026-11-30`)

1. `"XDP" "eBPF" intrusion detection OR machine learning inference packet filtering DOI OR arXiv` (`2026-11-28`)
2. `"Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection" Mirsky NDSS 2018 DOI OR arXiv` (`2026-11-28`)
3. `"CADE" "Contrastive Autoencoder" concept drift security USENIX 2021 Yang` (`2026-11-28`)
4. `"Transcend: Detecting Concept Drift in Malware Classification Models" Jordaney USENIX Security 2017` (`2026-11-28`)
5. `"ET-BERT: A Contextualized Datagram Representation with Pre-training Transformers for Encrypted Traffic Classification" WWW 2022 DOI` (`2026-11-28`)
6. `"N-BaIoT" "Network-Based Detection of IoT Botnet Attacks Using Deep Autoencoders" Meidan IEEE Pervasive Computing 2018 DOI` (`2026-11-28`)
7. `"CESNET-TLS-Year22: A year-spanning TLS network traffic dataset from backbone lines" Luxemburk Scientific Data DOI` (`2026-11-28`)
8. `"Antidote" OR "boiling frog" poisoning anomaly detection Rubinstein IMC 2009 DOI` (`2026-11-28`)
9. `"Anomaly Detection in Streams with Extreme Value Theory" Siffer Fouque Termier Largouet KDD 2017 DOI` (`2026-11-28`)
10. `"Transcending TRANSCEND" Barbero IEEE S&P 2022 DOI` (`2026-11-28`)
11. `"Identifying Encrypted Malware Traffic with Contextual Flow Data" Anderson McGrew AISec 2016 DOI` (`2026-11-28`)
12. `"Deep One-Class Classification" Ruff Vandermeulen ICML 2018` (`2026-11-28`)
13. `"Disclosure: Detecting Botnet Command and Control Servers Through Large-Scale NetFlow Analysis" Bilge ACSAC 2012 DOI` (`2026-11-28`)
14. `"Traffic Classification On The Fly" Bernaille SIGCOMM CCR 2006 DOI` (`2026-11-28`)
15. `"Mobile Encrypted Traffic Classification Using Deep Learning" Aceto TNSM 2019 DOI` (`2026-11-28`)
16. `"eBPF" "XDP" "autoencoder" "concept drift" OR "data poisoning" intrusion prevention encrypted traffic` (`2026-11-28`)
17. `"XDP" "progressive" OR "early-exit" "Extreme Value Theory" OR "conformal prediction" intrusion detection` (`2026-11-28`)
18. `"BotFinder: Finding Bots in Network Traffic Without Deep Packet Inspection" Tegeler CoNEXT 2012 DOI` (`2026-11-30`)
19. `"FlowLens" NDSS 2021 AND "HyperVision" NDSS 2023 AND "Whisper" CCS 2021 encrypted traffic DOI` (`2026-11-30`)

---

## 2. Per-Claim & Combination Novelty Verdicts

| Claim | Closest Prior Work Found | What Prior Work Does | What Differs Here | Honest Verdict |
|---|---|---|---|---|
| **C1: Progressive Multi-Checkpoint (`[4, 8, 16]`) XDP Early-Drop / Late-Bypass + $\alpha$-Spending** | Bernaille et al. (CCR 2006); Bachl et al. (arXiv:2102.09980); Monteiro & Sousa `eBPF-LAIN` (IEEE NFV-SDN 2024); Aceto et al. (IEEE TNSM 2019) | Bernaille & Aceto classify encrypted/early flows at a *single* fixed prefix offline; Bachl & Monteiro run supervised trees/RF in eBPF/XDP without progressive multi-checkpoint $\alpha$-spending or masked short-flow autoencoders. | Pairs progressive multi-checkpoint ring-buffer emission (`k = 4, 8, 16`) and explicit flow-level $\alpha$-budget spending (`equal` / `front_loaded`) with masked early-flow INT8 autoencoder scoring and sticky-DROP / late-BYPASS kernel caching (`V2-compile` verified; Linux runtime pending Prompt 7). | **`INCREMENTAL` (closest: Bernaille 2006 + Bachl 2021 + Monteiro 2024)** |
| **C2: Poisoning-Aware Unsupervised Drift Guard (`G1–G4` + Bounded Step + Rollback)** | Rubinstein et al. `ANTIDOTE` (IMC 2009); Siffer et al. `SPOT/DSPOT` (KDD 2017); Jordaney et al. `Transcend` (USENIX 2017); Yang et al. `CADE` (USENIX 2021) | `SPOT/DSPOT` recalibrates EVT thresholds on streams assuming benign drift (vulnerable to poisoning); `Transcend` & `CADE` flag drift for *human labeling*; `ANTIDOTE` defends backbone PCA against boiling-frog poisoning via offline robust PCA. | Composes four lightweight automated gates specifically for multi-device IoT gateway threshold adaptation — persistence (`G1`), cross-device class quorum (`G2`), C2 periodicity rejection (`G3`), and shadow anchor/canary validation (`G4`) with bounded step $\gamma$ — and documents exact adaptive/quorum failure boundaries (`S4`). | **`INCREMENTAL` (closest: Rubinstein 2009 `ANTIDOTE` + Siffer 2017 `DSPOT`)** |
| **C3: Two-Timescale Early-Flow + Host-Pair Periodicity (`SlowC2Tracker`) & White-Box Cost-of-Evasion Curve** | Tegeler et al. `BotFinder` (CoNEXT 2012); Bilge et al. `Disclosure` (ACSAC 2012); Fu et al. `Whisper` (CCS 2021) & `HyperVision` (NDSS 2023) | `BotFinder` & `Disclosure` detect periodic C2 beacons offline from NetFlow; `Whisper` & `HyperVision` analyze per-flow frequency spectra or flow graphs on high-end servers without coupling early-packet inline thresholds to cross-connection periodicity under a white-box utility-constrained evasion curve. | Couples intra-flow `k=4/8/16` metadata scoring with inter-connection `(src, dst, dport)` CV/FFT tracking (`SlowC2Tracker`) and quantifies the white-box query-bounded ($Q=200$) evasion trade-off against attacker goodput/latency utility floors (while reporting `SlowC2Tracker`'s `0%` recall when capture duration $< 8 \times \text{interval}$). | **`INCREMENTAL` (closest: Tegeler 2012 `BotFinder` + Fu 2023 `HyperVision`)** |
| **C4: Cross-Domain Benign Generalisation (`TQH-C2 <-> IoT-23`) + Split-Conformal vs. EVT Tail Calibration** | Siffer et al. (KDD 2017); Vovk et al. (Springer 2022); Barbero et al. `Transcendent` (IEEE S&P 2022); García et al. `IoT-23` (2020); Jeon & Park `TQH-C2` (2026) | EVT (`SPOT`) and conformal prediction (`Transcend`/`Transcendent`) are well-established individually; `TQH-C2` (2026) is a newly released multi-encryption C2 benchmark. | Directly contrasts POT/GPD EVT against split-conformal calibration across $\alpha \in [10^{-4}, 5\times 10^{-2}]$ around the finite-sample floor $1/(n_{\text{cal}}+1)$ on real encrypted Merlin HTTP/2-over-TLS (`TQH-C2 D`) and measures zero-shot cross-domain FPR shift onto real `IoT-23` devices. | **`INCREMENTAL / EMPIRICAL EVALUATION` (closest: Siffer 2017 + Vovk 2022 + Jeon & Park 2026)** |
| **COMBINATION (`C1 + C2 + C3 + C4`)** | Mirsky et al. `Kitsune` (NDSS 2018); Bachl et al. (2021); Siffer et al. (2017); Rubinstein et al. (2009) | Prior systems address **either** eBPF/XDP supervised filtering (`Bachl`, `Monteiro`), **or** passive autoencoder anomaly detection (`Kitsune`, `N-BaIoT`), **or** unguarded EVT drift (`DSPOT`), **or** offline PCA poisoning (`ANTIDOTE`), in isolation. | To the best of our knowledge, after the 19 searches above, no single prior open-source system integrates progressive multi-checkpoint XDP early-drop/late-bypass caching, masked INT8 early-flow autoencoder + EVT/conformal calibration, a multi-device poisoning-aware drift guard (`G1–G4`), and two-timescale slow-C2 tracking for encrypted gateway traffic. *(Inline Linux runtime verification remains pending Prompt 7.)* | **`NOVEL COMBINATION` (no close prior combining all four mechanisms found in 19 searches; individual components are `INCREMENTAL`)** |

---

## 3. Claim Calibrations Enforced in the Paper (`paper/main.md`)

1. We **do not** claim to have invented XDP packet filtering, autoencoders for NIDS, POT/GPD Extreme Value Theory, conformal prediction, or C2 periodicity analysis — each is credited to its primary authors (`Hoiland-Jorgensen 2018`, `Mirsky 2018`, `Siffer 2017`, `Vovk 2022`, `Tegeler 2012`, `Rubinstein 2009`).
2. We frame our contribution honestly as an **integrated systems-and-methodology architecture** whose individual mechanisms are grounded extensions (`INCREMENTAL`) and whose closed-loop combination addresses a genuine operational gap (`NOVEL COMBINATION`, *to the best of our knowledge, after the searches in `docs/NOVELTY_CHECK.md`*).
3. Linux inline claims are limited to what the VM runs showed (`USER-REPORTED-VM`): the kernel path loads, drops and tracks flows, and `S6` timing equivalence FAILS. Live detection with the trained models has not been evaluated (the 2026-12-22 run used a placeholder scorer). The drift guard is evaluated offline only.
4. A literature search cannot prove novelty. This document records 19 queries; it is evidence of *no closer prior work found in those searches*, not proof that none exists. The search was not a systematic review and should be re-run (and extended, e.g. with citation chasing from Bachl 2021 and Monteiro & Sousa 2024) before any strong novelty statement is submitted.

## Addendum (2026-12-27): closer prior work found after the original searches

| Work | What it already covers | What it does not settle |
|---|---|---|
| HorusEye, USENIX Security 2023 | two-stage, unsupervised IoT anomaly detection with an in-network first stage | our early-packet checkpoints in a Linux XDP gateway; poisoning checks on threshold changes |
| CyberSentinel, arXiv:2412.16693 | unsupervised detection inside a switch data plane | same |
| Tolay, arXiv:2606.10508 | proposes eBPF/XDP plus AI at the IoT edge, including drift and poisoning concerns | reports no experiments |
| Wu et al., arXiv:2609.12605 | eBPF/XDP with Isolation Forest on a Raspberry Pi | DDoS flow windows, not early packets of encrypted C2 |

Read from publisher and arXiv pages, not every full text. "Two-tier unsupervised IPS" must **not** be claimed as new.
The claim that survives is the narrow combination, and it rests on offline evidence only. Also: in all offline drift
scenarios the guard accepted no update, and a One-Class SVM baseline beats the autoencoder at 4 packets.
