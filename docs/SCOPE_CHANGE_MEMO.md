# Scope-Change Memo for Guide Approval (`docs/SCOPE_CHANGE_MEMO.md`)

> **To:** Dr. Rachaita Dutta (Guide) & Santhosh Kumar B. J. (Co-guide), Amrita School of Computing, Mysuru
> **From:** Team 42 — Pradhyumna P (`MY.AC.P2MCA25234`), Dhyan H. D. (`MY.AC.P2MCA25216`)
> **Date:** `2026-12-23` (updated with live VM results) | **Branch:** `p16-experiment-pack` (from `p13-complete`)
> **Purpose:** Explicitly document every divergence between the **approved synopsis / Review-1 deck (Sept 2026)** and the **implemented & evaluated system**, explain why, and request written guide sign-off before Review-2 / final submission.

---

## 1. Executive Summary (Plain Words)

Our project built a **stronger systems-level core** than the synopsis promised — a **two-tier inline eBPF/XDP + progressive `[4, 8, 16]` INT8 autoencoder IPS with a poisoning-aware drift guard** (**Track A**). In Prompt 13 we also added **Track B** (`ips/synopsis_track/`) to deliver the **originally promised supervised classifiers, risk fusion, `ALLOW`/`THROTTLE`/`BLOCK` policy engine, LOAO unseen-class evaluation, ADWIN/Page-Hinkley drift metrics, and event-driven simulator** on promised public flow-statistic datasets — **without replacing Track A or overclaiming that CSV results validate eBPF**.

Because a few original promises remain impossible or scientifically imprecise in this semester's environment (no physical Raspberry Pi hardware, no true CVE zero-days in public datasets, `ISCX-VPN2016` = ~28 GB), **this memo asks for 6 explicit yes/no decisions** before we merge to `main` or change the title.

---

## 2. Promised vs. Delivered Comparison Table

| # | Dimension | Promised (Synopsis / Review-1) | Delivered Today (`p13-complete`) | Reason for Difference | Decision Needed |
| --- | --- | --- | --- | --- | --- |
| **1** | **Detection Core** | Known-attack supervised classifier (`RF`/`SVM`/`HT`/`NN`) **fused** with anomaly detector | **Track A (core):** benign-only progressive `[4,8,16]` INT8 AE + `SlowC2Tracker`. **Track B (added):** RF, LinearSVC, HoeffdingTree, SmallNN INT8, IF, AE + calibrated risk fusion | Benign-only progressive early-exit is much better suited to per-packet XDP inline enforcement where attack labels are unavailable at gateway startup; Track B fulfills the synopsis comparison & fusion promise honestly | Keep **both** tracks clearly separated in thesis/paper (`Q2`)? |
| **2** | **Prevention Actions** | `ALLOW` / `THROTTLE` / `BLOCK` (synopsis) vs. `ALLOW` / `BLOCK` (Review-1 deck) | **Track A (kernel XDP):** `ALLOW` / `BYPASS` / sticky `DROP` (+ Tier-0 SYN token bucket). **Track B (simulator):** full `ALLOW` / `THROTTLE` (token bucket) / `BLOCK` with hysteresis & JSONL log | XDP `verdict_map` enforces `DROP`/`PASS` in $O(1)$ without adding shaping complexity to the BPF verifier; `THROTTLE` XDP design is documented in `docs/ARCHITECTURE.md` §5.2 | Accept `THROTTLE` in Track B simulator + XDP design note (`Q3`)? |
| **3** | **Datasets** | `CIC-IDS2018`, `CIC-Darknet2020`, `ISCX-VPN2016`, `CTU-13` | **Track A:** `TQH-C2 v1.2.0 Testbed D` (real raw TLS pcaps, 1 C2 family Merlin, `11,046` flows) + `Aposemat IoT-23` benign (`1,447` flows). **Track B:** `CIC-IDS2018` subset (processed S3 CSVs) + `CTU-13` (6 botnet `.binetflow` scenarios); `CIC-Darknet2020` portal-gated / HTML redirect & `ISCX-VPN2016` ~28 GB (>10 GB cap) **not downloaded** (`docs/DATA_PROVENANCE.md`) | `CIC-IDS2018`/`CTU-13` flow CSVs lack per-packet `sizes[0..N-1]` needed by Track A's eBPF checkpoints; `TQH-C2 D` & `IoT-23` give real TLS/IoT pcaps. `ISCX-VPN2016` raw pcaps exceed disk/bandwidth limits; `Darknet2020` direct CSV link returns HTML landing page | Approve `TQH-C2 D + IoT-23` (Track A) + `CIC-IDS2018 + CTU-13` (Track B) as final dataset set, waiving `Darknet2020`/`ISCX-VPN2016` (`Q4`)? |
| **4** | **"Zero-Day" Definition** | Detect "zero-day attacks" via LOAO | **Evaluated strictly as "unseen attack classes / unseen-by-the-model"** — benign-only AE (Track A, 1 C2 family) & multi-family LOAO (Track B, `CIC-IDS2018` + `CTU-13`) | Public benchmarks contain known historical attacks, not undisclosed CVE zero-days; honest terminology prevents examiner rejection | Approve renaming claims to *"unseen attack classes / unseen threats"* (`Q5`)? |
| **5** | **"On-Device" / Resource Limits** | On-device deployment on resource-constrained smart systems | **Emulated gateway** (`Linux netns` + `veth` + `systemd` cgroup `S/M/L` profiles for user-space engine; generic XDP unconstrained). Python profiling measured on **x86 Windows host** (`NOT target device`); no physical Raspberry Pi/OpenWrt board measured | No physical embedded SBC hardware allocated in semester scope; cgroups emulate user-space RAM/CPU honestly | Approve emulated gateway scope note & title wording (`Q1`)? |
| **6** | **Data-Plane Fast Path** | Event-driven Python simulator (no eBPF/XDP in synopsis) | **Added full Linux eBPF/XDP C fast path** (`ebpf/ips_engine.c`, `SCHEMA_VERSION 4`, progressive checkpoints, canonical LRU flow cache). `S4` attach, `S6e` kernel drop and `S6c` lifecycle PASS (`USER-REPORTED-VM`); `S6` kernel-vs-offline timing equivalence `FAIL` in 5 repeated runs (content matches; timing tails outside the pre-registered bound under VirtualBox); a quick live `E1–E8` run was completed once (see §2b) | Adds genuine systems engineering novelty beyond tabular CSV scripts | Retain eBPF/XDP as primary Track A contribution (pending final VM run) (`Q2`)? |
| **7** | **Energy Measurement** | `PyRAPL` energy estimation (Review-1 slide 10) | **Windows host:** analytical **`ESTIMATE`** (CPU-s × documented assumed TDP). **Linux VM hook:** `scripts/measure_energy_vm.py` reads RAPL sysfs *if exposed by hypervisor* (most VirtualBox VMs do not expose RAPL) | `PyRAPL` requires Linux Intel RAPL MSR/sysfs, which Windows & typical VirtualBox guests lack | Accept analytical `ESTIMATE` + optional RAPL VM hook (`Q6`)? |
| **8** | **Model Runtime** | "TFLite or ONNX" (synopsis §3.2) | **ONNX Runtime (`INT8` dynamic quantization)** used across both Track A (`ae_ckpt_k*.onnx`) and Track B (`SmallNN_INT8`, `Autoencoder_INT8`). **TFLite skipped** | Synopsis explicitly permits `"TFLite or ONNX"`; ONNX avoids heavy TensorFlow installs on Python 3.12/3.14 and provides fast single-threaded CPU kernels | Confirm ONNX-only satisfies synopsis (`Q6`)? |

---

## 2b. Live VM results since the last version (`USER-REPORTED-VM`, single quick run, generic XDP on veth; `docs/VM_E1_E8_RESULTS_2026-12-22.md`)

- **Works:** kernel attach/drop/lifecycle; `0` false positives on `1540` lab benign flows; inference about `0.07` ms; full test suite `184 passed, 1 skipped` on the VM.
- **Does NOT work (stated plainly):** the frozen early-flow model did **not** flag or separate five lab-emulated attack scripts from benign traffic (`0` flagged; attack and benign scores overlap; AUROC about `0.4–0.7`, with very few flows for four of the five). The threshold was **not** changed after seeing this.
- **Other limits:** `S6` timing equivalence FAIL; `84%` throughput loss with XDP attached in the VM (generic XDP, Python engine); the BCC engine needs about `0.5` GB and cannot start under the `256` MB profile.
- **Consequence for scope and title:** the evidence supports "an inline-capable architecture with a verified kernel path and pre-registered offline detection results on real public captures". It does **not** support "prevents unseen attacks inline". This is why Q1 below no longer recommends the strongest title.

---

## 3. Six Explicit Yes / No Questions for Guide Sign-Off

> Please mark **YES / NO** (and circle one title option) before Review-2 / final binding.

- **Q1 (Title Decision — `TITLE_DECISION_PENDING`, see `docs/TITLE_DECISION.md`):** Keep the registered working title verbatim, OR adopt one scope-accurate revision?
  - `[ ]` Keep registered title verbatim (with Scope Note qualifying *emulated gateway* and *unseen attacks*)
  - `[ ]` **Option A (NOT recommended after the live results: it claims inline prevention that was not demonstrated):** *"Poisoning-Aware Drift-Resilient Inline Intrusion Prevention for Encrypted IoT Gateway Traffic Against Unseen Attacks"*
  - `[ ]` **Option B (most defensible given the live results):** *"Progressive Early-Flow Anomaly Detection and Poisoning-Aware Threshold Adaptation for Encrypted IoT Traffic: Architecture and Offline Evaluation"*
  - `[ ]` **Option C (conservative edit; acceptable only if the Scope Note states the live-detection limitation):** *"Drift-Resilient Gateway-Inline Intrusion Prevention for Encrypted Traffic in Emulated Constrained IoT Networks Against Unseen Attacks"*
- **Q2 (Dual-Track Structure):** Do you approve presenting **Track A** (eBPF/XDP + progressive AE on `TQH-C2 D`/`IoT-23` + Linux VM) as the primary architecture and **Track B** (synopsis classifiers, fusion, `THROTTLE`, LOAO, drift simulator on `CIC-IDS2018`/`CTU-13`) as the complementary synopsis-fulfillment evaluation? — **`YES / NO`**
- **Q3 (`THROTTLE` Action Scope):** Do you approve delivering `THROTTLE` (token bucket) inside the Track B simulator and as an XDP design note (`docs/ARCHITECTURE.md` §5.2) without modifying the frozen `ebpf/ips_engine.c` kernel program? — **`YES / NO`**
- **Q4 (Dataset Substitution Waiver):** Do you approve substituting `TQH-C2 D` + `IoT-23` (Track A) alongside `CIC-IDS2018` subset + `CTU-13` (Track B), and recording `CIC-Darknet2020` (HTML/portal redirect) and `ISCX-VPN2016` (~28 GB > cap) as excluded? — **`YES / NO`**
- **Q5 ("Unseen Attacks" Wording):** Do you approve replacing body-text claims of *"zero-day attacks detected"* with *"unseen attack classes / unseen-by-the-model attacks (LOAO / benign-only)"*? — **`YES / NO`**
- **Q6 (ONNX-only & Energy Estimate):** Do you approve **ONNX Runtime INT8** (without TFLite) and **analytical energy `ESTIMATE`** (plus optional Linux RAPL hook if exposed by the VM)? — **`YES / NO`**
