---
marp: true
theme: default
paginate: true
size: 16:9
---

# Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks

**Repository**: `https://github.com/PRADHYUMNA019/ips_project` (`branch: p10-complete`)  
**Scope Banner (`TITLE_DECISION_PENDING`)**: V1 Python, static eBPF compile (`V2-compile`), and pre-registered offline public-pcap experiments (`TQH-C2 D`, `IoT-23`) verified on Windows. Live Linux kernel / XDP testbed execution is pending **Prompt 7** (`docs/TITLE_DECISION.md`).

---

## 2. Motivation & Operational Problem

- **IoT / Smart-System Traffic Is Encrypted**: TLS 1.2/1.3 hides application payloads from signature-based deep-packet inspection (DPI) without privacy-breaking TLS interception.
- **Inline Gateways Face Tight Trade-Offs**:
  - Must decide within the **first $k$ payload packets** before C2 / exfiltration completes.
  - Even a `1%` false-positive rate (`FPR`) disrupts legitimate sensor/actuator telemetry.
  - Static anomaly thresholds degrade under **benign concept drift** (firmware/endpoint updates), while naive online retraining is vulnerable to **"boiling-frog" poisoning** (`Rubinstein et al., IMC 2009`).

---

## 3. Literature Gap Across 34 Verified Works (`docs/NOVELTY_CHECK.md`)

| Prior Direction | Representative Verified Works | Limitation for Encrypted IoT Gateways |
|---|---|---|
| **In-Kernel eBPF/XDP IDS** | `Høiland-Jørgensen 2018`, `Bachl 2021`, `Monteiro 2024` | Supervised rules/trees on known attacks; no unsupervised tail calibration or drift guard. |
| **Autoencoder / Encrypted NIDS** | `Mirsky 2018 (Kitsune)`, `Meidan 2018`, `Fu 2021/2023` | Passive or server-scale (`DPDK`); unguarded online adaptation is poisonable. |
| **Streaming EVT & Drift Detection** | `Siffer 2017 (SPOT)`, `Jordaney 2017`, `Yang 2021 (CADE)` | `SPOT` lacks poisoning defense; `Transcend`/`CADE` require human re-labelling. |
| **This Prototype (`C1–C4` Integration)** | Incremental components; **novel closed-loop combination** *(19 searches)* | Integrates progressive `[4,8,16]` XDP caching, masked INT8 AE + EVT/conformal, `G1–G4` guard & `SlowC2Tracker`. |

---

## 4. Objectives & Four Scoped Contributions (`C1–C4`)

1. **`C1` (`INCREMENTAL`)**: Progressive multi-checkpoint (`k = 4, 8, 16`) early-drop / late-bypass architecture with explicit flow-level $\alpha$-budget spending (`equal`, `front_loaded`).
2. **`C2` (`INCREMENTAL`)**: Four-gate **Poisoning-Aware Drift Guard (`G1–G4`)** + bounded step ($\gamma = 1.30$) + health rollback, with documented `S4` quorum & cross-domain failure boundaries.
3. **`C3` (`INCREMENTAL`)**: Two-timescale defense (`[4, 8, 16]` + `SlowC2Tracker`) evaluated against a query-bounded ($Q = 200$) white-box adaptive attacker.
4. **`C4` (`EMPIRICAL`)**: Pre-registered offline evaluation on real `TQH-C2 D` (`Merlin HTTP/2-TLS`) and `IoT-23` benign hardware captures comparing POT/GPD `EVT` vs. `split-conformal`.

---

## 5. Two-Tier System Architecture (`docs/ARCHITECTURE.md`)

![w:880](../demo/figures/diagrams/01_two_tier_overview.png)

- **Tier-1 Fast Path (`ebpf/ips_engine.c`, `V2-compile`)**: Canonical 5-tuple `flow_state` (`{{sz_flow_record}}` B), monotonic-TTL `verdict_map`, Tier-0 SYN token bucket, fail-open `cfg.shed`.
- **Tier-2 Slow Path (`ips/`, `V1`)**: Masked `3N+8` features $\rightarrow$ INT8 ONNX Autoencoder (`{{int8_k16_kb}}` KB at `k=16`) $\rightarrow$ sticky `DROP` / late `BYPASS` + `G1–G4` drift guard.

---

## 6. Feature Representation, Masking & Tail Calibration

- **Canonical `3N+8` Metadata Schema (`56` floats at `N = 16`, `FEATURE_SCHEMA_VERSION = 2`)**:
  - `size_0..N-1` $\in [0, 1]$, `dir_0..N-1` $\in \{0, 1\}$, `log_iat_0..N-2` $= \min(1.5, \log_{10}(1 + \Delta t_{\mu s})/7.0)$, plus `9` bounded aggregates.
  - **Zero Shortcut Features**: All IPs, ports, SNI, JA3, and JA4 strictly excluded (`assert_no_forbidden_features`).
- **Short-Flow Masking (`BUG-01`)**: `build_valid_mask_matrix` masks slots $\ge \text{valid\_len}$ during both training and INT8 ONNX scoring.
- **Tail Calibration (`ips/models/evt.py`)**: Contrasts parametric POT/GPD `EVT` against distribution-free `split-conformal` ($\alpha_{\min} = 1/(n_{\text{cal}}+1)$) and `mean + 3σ`.

---

## 7. Poisoning-Aware Drift Guard (`G1–G4`) & `SlowC2Tracker`

![w:860](../demo/figures/diagrams/03_drift_guard_flow.png)

- **Gates**: `G1` persistence ($\ge 2$ windows) $\rightarrow$ `G2` class quorum ($\ge 60\%$, $K \ge 3$) $\rightarrow$ `G3` non-periodicity (`CV > 0.30`) $\rightarrow$ `G4` frozen Anchor/Canary shadow check + step bound $\gamma = 1.30$.
- **Tier-2 `SlowC2Tracker`**: Flags `(src, dst, dport)` pairs with $\ge 8$ connections and `CV <= 0.35` (or FFT peak).

---

## 8. Datasets & Pre-Registered Offline Protocol (`Rule R5`)

- **Frozen Plan**: `docs/EXPERIMENT_PLAN.md` (`v1.0`, commit `2db779a`) committed **before** downloading `TQH-C2_pcap_D_merlin_h2.zip`; every test access logged in `TEST_ACCESS.log`.
- **TQH-C2 v1.2.0 Testbed D (`CC BY 4.0`, `{{tqh_zip_gib}}` GiB raw pcaps)**:
  - `{{tqh_total_flows}}` extracted TCP/UDP flows (`{{tqh_c2_flows}}` Merlin HTTP/2-TLS C2, `{{tqh_benign_flows}}` benign; **`{{tqh_exact_join_pct}}%` exact 5-tuple join**).
  - Strictly **capture-disjoint** splits (`4` train, `3` calib, `1` val, `4` test captures covering `{30, 300, 1800, 3600}` s & `{0, 30, 70}%` jitter).
- **Aposemat IoT-23 Benign (`CC BY 4.0`, `{{iot23_total_flows}}` flows)**: Real Philips Hue (`4-1`), Amazon Echo (`5-1`), and Somfy Doorlock (`7-1`).
- **CESNET-TLS-Year22 (`Zenodo 10608607`)**: `{{cesnet_zip_gib}}` GiB single archive (`> 3` GiB host cap); size-checked script `datasets/download_cesnet.py` deferred to Linux VM.

---

## 9. Honest Verification Status (`V1` / `V2-compile` / `V2`)

| Component | Verification Class | Evidence in Repository |
|---|---|---|
| Python pipeline (`ips/`, `datasets/`) | **V1 — Ran on Windows** | `{{pytest_passed}}` tests passed, `{{cov_pct}}%+` branch coverage, `10/10` deterministic smoke hashes |
| C fast path (`ebpf/ips_engine.c`) | **V2-compile — Compiled only** | `zig cc -target bpfel-freestanding` (`0` warnings), 9 BPF AST guards, 50-trace C↔Mock parity |
| Offline public-data evaluation | **V1 / V3-offline — Real pcaps** | Pre-registered `TQH-C2 D` + `IoT-23` (`demo/evidence/real/*.csv`) |
| Live Linux XDP drop, latency & cgroups | **V2 — MEASURED (quick run, `USER-REPORTED-VM`)** | `S4/S6e/S6c` PASS; `S6` timing FAIL; live attacks A1–A5: 0 flagged (scores overlap benign); 84% throughput loss (generic XDP, VM); profile S (256 MB) cannot start the BCC engine (`docs/VM_E1_E8_RESULTS_2026-12-22.md`) |

---

## 10. Real Offline Results — RQ1 Detection & RQ2 Progressive Delay

![w:840](../demo/figures/real/fig1_real_roc_pr_checkpoints.png)

- **RQ1 (`TQH-C2 D` unseen-by-the-model C2 — lab-emulated, one C2 family (Merlin), 4 test captures, offline; seeds `42–46`)**: `Autoencoder_INT8` `AUROC` = **`{{ae_k4_auroc}}` (`k=4`)**, **`{{ae_k8_auroc}}` (`k=8`, `TPR@0.01 = {{ae_k8_tpr1e2}}`)**, **`{{ae_k16_auroc}}` (`k=16`, `TPR@0.001 = {{ae_k16_tpr1e3}}`)** vs. `IsolationForest` **`{{if_k16_auroc}}`**, `OneClassSVM` **`{{ocsvm_k16_auroc}}`**, `Random` **`{{rnd_k16_auroc}}`**.
- **RQ2 (`results_delay.csv`)**: Because `{{c2_short_lt16_pct}}%` of real C2 flows end at `14–15` payload packets, `progressive_4_8_16_equal` boosts end-to-end recall from **`{{single_k16_tpr}}`** (`single_k16`) to **`{{prog_equal_tpr}}`** and cuts leaked C2 packets from **`{{single_k16_leaked}}`** to **`{{prog_equal_leaked}}`** (`p50 TTV = {{prog_equal_ttv_p50}} s` vs. `{{single_k16_ttv_p50}} s`, benign `FPR = {{prog_equal_fpr}}`).

---

## 11. Real Offline Results — RQ3 Calibration, RQ4 Drift & Tracker Limits

![w:860](../demo/figures/real/fig4_real_cross_domain_and_drift_replay.png)

- **RQ3 (`k=16`, $\alpha = 0.0100$)**: Held-out TQH-C2 benign `FPR` = **`{{evt_k16_fpr1e2}}`** (`EVT`), **`{{conf_k16_fpr1e2}}`** (`Conformal`), **`{{sigma3_k16_fpr}}`** (`Mean+3σ`); conformal floor at $1/(n_{\text{cal}}+1) = {{conf_min_alpha}}$.
- **RQ4**: Zero-shot `IoT-23` FPR = **`{{iot23_zeroshot_fpr}}`** (`{{iot23_udp_pct}}%` UDP shift requires per-device-class baseline calibration); under poisoning (`S3`, `S4`), `guarded_G1_G4` preserves **`{{drift_s3_guarded_tpr}}`** canary TPR vs. unguarded ADWIN **`{{drift_s3_adwin_tpr}}`–`{{drift_s4_adwin_tpr}}`**, and refuses blinding cross-domain jumps via `G4`.
- **`SlowC2Tracker`**: Flags **`{{trk_test_c2_recall}}`** (`{{trk_test_c2_flagged}}/{{trk_test_c2_elig}}`) of eligible test C2 pairs (`>=8` conns) with **`{{trk_test_ben_fpr}}`** TQH-C2 benign pair FPR, but `0%` recall on `1800s`/`3600s` captures (`< 8` beacons in ~1 h) and `{{trk_iot_ben_fpr}}` FPR on periodic `IoT-23` pairs.

---

## 12. Engineering Rigour, Bug Fixes & Mutation Testing

- **Static & Security Gates**: `0` `ruff` errors, `0` `mypy` errors, `0` `vulture` findings, `radon` Maintainability Grade `A`, `bandit` `B310` HTTPS guard fixed (`docs/SECURITY_NOTES.md`).
- **11 Real Bugs Found & Fixed (`RED -> GREEN`, `docs/KNOWN_ISSUES.md`)**:
  - `BUG-01`: strict `3N+8` mask validation; `BUG-06`: single-source `ebpf/generated_constants.h` + C struct offset parser; `BUG-07`: IPv4 fragment guard in C & Python; `P10.5`: user-space event dedup & `SchemaVersionMismatchError`.
- **Adversarial Mutation Suite (`audit/mutation_runner.py`)**: **`{{mutants_killed}} / {{mutants_total}}` mutants KILLED (`0` survived, `0` invalid)**.

---

## 13. Honest Limitations & Title Calibration (`docs/LIMITATIONS.md`)

- **Linux kernel evidence is partial (`OPEN-V2-01`)**: `S4` attach, `S6e` drop and `S6c` lifecycle PASS on the VM (`USER-REPORTED-VM`). `S6` = FAIL: kernel path matches the offline reference on content in the observed runs; timing tails are NOT within the pre-registered bound under VirtualBox. Train/serve timestamp-skew is a hypothesis-level risk. Live `E1–E8` pending.
- **No Physical Embedded Hardware (`OPEN-V3-01`)**: `docs/RESOURCE_MODEL.md` reports `{{bpf_mem_4096_mib}} MiB` BPF map RAM at `4,096` flows and separates measured Windows laptop ONNX latency (`{{win_int8_k16_p50_us}} µs` p50) from analytical Raspberry-Pi-class estimates (`~{{rpi4_est_k16_p50_us}} µs`).
- **Dataset & Threat Boundaries**: TQH-C2 is lab-emulated; `Scenario S4` ($\ge 60\%$ class compromise + aperiodic IATs) bypasses `G2` and is bounded by `G4` + $\gamma = 1.30$; *"unseen-by-the-model"* $\neq$ CVE zero-day (`docs/TITLE_DECISION.md` proposes 3 revised titles).

---

## 14. Remaining Work Plan

| Step | Action | Status |
|---|---|---|
| **1** | Ubuntu VM, `scripts/linux_preflight.sh`, `S4/S6e/S6c` | Done (`USER-REPORTED-VM`) |
| **2** | Live `E1–E8` quick run (`scripts/run_all_experiments.sh --quick`) | Done once; results in `docs/VM_E1_E8_RESULTS_2026-12-22.md` |
| **3** | Repeat on bare metal / pinned CPUs; `--full` run; analyse `S6` mismatches | Open (needs hardware/time) |
| **4** | Optional pre-registered follow-up on attacks that differ within the first 16 packets (needs guide approval) | Open (scope decision) |
| **5** | Confirm title choice and send `docs/SCOPE_CHANGE_MEMO.md` to the guide | Open (user) |

---|---|---|---|
| **1** | Provision Ubuntu 22.04/24.04 VM (`>=4` vCPUs, `>=6 GB` RAM, `>=100 GB` disk, no WSL2) & run `scripts/linux_preflight.sh` | `<date>` | Ready (`docs/LINUX_RUNBOOK.md`) |
| **2** | Copy `D:\ips_data\processed` & `artifacts/models_v1/` (`< 200 KB` INT8 ONNX) into VM (`docs/PROMPT7_INPUTS.md`) | `<date>` | Ready |
| **3** | Execute `sudo bash scripts/verify_linux.sh` (`S0..S11`: live XDP attach, TLS testbed, drop/latency, cgroup S/M/L, netem) | `<date>` | Pending Prompt 7 |
| **4** | Run `python paper/fill_numbers.py` to replace all `[PENDING — Prompt 7]` placeholders & confirm guide title choice | `<date>` | Pending Prompt 7 |

---

## 15. Selected Verified References (`34 / 34` Verified in `paper/references.bib`)

1. Høiland-Jørgensen et al., *"The eXpress Data Path"*, ACM CoNEXT 2018 (`10.1145/3281411.3281443`).
2. Mirsky et al., *"Kitsune: An Ensemble of Autoencoders for Online NIDS"*, NDSS 2018 (`10.14722/ndss.2018.23204`).
3. Siffer et al., *"Anomaly Detection in Streams with Extreme Value Theory"*, ACM KDD 2017 (`10.1145/3097983.3098144`).
4. Rubinstein et al., *"ANTIDOTE: Understanding and Defending against Poisoning of Anomaly Detectors"*, ACM IMC 2009 (`10.1145/1644893.1644895`).
5. Yang et al., *"CADE: Detecting and Explaining Concept Drift Samples"*, USENIX Security 2021; Barbero et al., *"Transcending TRANSCEND"*, IEEE S&P 2022 (`10.1109/SP46214.2022.9833659`).
6. Fu et al., *"HyperVision"*, NDSS 2023 (`10.14722/ndss.2023.23080`); Jeon & Park, *"TQH-C2 v1.2.0"*, Zenodo 2026 (`10.5281/zenodo.21523144`); García et al., *"IoT-23"*, Zenodo 2020 (`10.5281/zenodo.4743746`).
