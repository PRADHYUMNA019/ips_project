# Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks

> **Evidence scope.** Detection, calibration, drift and evasion results are pre-registered offline evaluations on public packet captures, with models trained on benign traffic only. Linux kernel results come from a VirtualBox virtual machine, not from embedded hardware. The full pre-registered live detection test has not been run.

---

## Abstract

Smart-system gateways must block threats hidden in TLS-encrypted traffic early in a flow, on limited hardware, without decrypting payloads. Thresholds that stay fixed degrade as benign behaviour drifts, while thresholds that adapt can be poisoned. We present a two-tier prototype: a Linux eBPF/XDP fast path emits packet-metadata snapshots after 4, 8 and 16 payload packets, and a user-space engine scores them with small quantized autoencoders and writes drop or bypass verdicts. A four-gate guard screens threshold updates against poisoning. Offline, on `{{tqh_total_flows}}` flows from TQH-C2 (one command-and-control family, lab-emulated), the 8-packet autoencoder reaches mean AUROC `{{ae_k8_auroc}}`, and progressive scoring raises end-to-end recall over a 16-packet check from `{{single_k16_tpr}}` to `{{prog_equal_tpr}}` at `{{prog_equal_fpr}}` benign false-positive rate. <!-- E:REAL -->

The limits are substantial. A single 8-packet check does about as well: at equal false-positive rates progressive scoring leads only at the strictest setting (recall `{{cmp_prog_0}}` against `{{cmp_ae8_0}}` at `{{cmp_fpr_0}}`). A One-Class SVM on 4 packets reaches higher recall than the 4-packet autoencoder at a looser target (`{{ocsvm_k4_tpr1e2}}` against `{{aeint8_k4_tpr1e2_cmp}}`). Models do not transfer to a UDP-heavy benign dataset (false-positive rate `{{iot23_zeroshot_fpr}}`). In a virtual machine the kernel path drops and tracks flows, but its timing does not match offline feature extraction within the pre-registered bound, and no live detection rate is claimed. <!-- E:REAL -->

---

## 1. Introduction

Smart buildings and homes route sensors, plugs, thermostats and cameras through one local gateway, and most of their traffic, like much attack traffic, is encrypted with TLS 1.2 or 1.3 [@anderson2016encrypted; @hynek2024cesnet; @jeon2026tqhc2]. Signature-based inspection cannot read it without intercepting TLS, which is fragile and privacy-invasive on IoT firmware.

Turning passive detection into inline prevention raises four coupled problems. The gateway cannot wait for a flow to end, so early action competes with evidence [@bernaille2006onthefly; @aceto2019mobile]. eBPF/XDP can cache per-flow verdicts close to the network driver [@hoiland2018xdp; @miano2018ebpf], but the kernel verifier forbids floating-point arithmetic and limits stack memory, which keeps neural inference in user space [@bachl2021ebpfids]. Unknown attacks have no labels, so detectors train on benign traffic only [@mirsky2018kitsune; @meidan2018nbaiot] and need carefully calibrated thresholds [@siffer2017spot; @vovk2022conformal]. Finally, benign traffic drifts [@gama2014survey; @yang2021cade], yet naive recalibration lets a compromised device raise the threshold gradually until real attacks pass [@rubinstein2009antidote].

This paper makes four incremental contributions:

- **C1.** An XDP fast path with progressive checkpoints at 4, 8 and 16 payload packets (early drop, late bypass), paired with masked short-flow autoencoders.
- **C2.** A four-gate poisoning-aware guard on threshold updates, with its failure cases stated. It is evaluated offline and in one small testbed demonstration.
- **C3.** A study of per-flow scoring combined with a slow-beacon periodicity tracker, and of the cost of white-box evasion.
- **C4.** Pre-registered, capture-disjoint offline experiments on two public datasets, including negative results.

---

## 2. Background

**Encrypted-traffic metadata.** Without payloads, analysis relies on packet payload lengths, directions and inter-arrival times [@bernaille2006onthefly; @anderson2016encrypted; @aceto2019mobile]. We exclude IP addresses, ports and TLS fingerprints (JA3/JA4 [@althouse2017ja3; @althouse2023ja4]) so that models cannot learn testbed identities.

**XDP.** XDP runs verified eBPF programs at the earliest software point in the Linux network stack and can drop or pass each packet [@hoiland2018xdp; @miano2018ebpf]. State is shared with user space through bounded maps and a ring buffer.

**Autoencoders.** An autoencoder trained only on benign vectors scores a new flow by its reconstruction error [@mirsky2018kitsune; @meidan2018nbaiot; @ruff2018deepsvdd]. Flows shorter than the window are zero-padded, so we mask the padded positions; otherwise the padding distorts the score.

**Threshold calibration.** Peaks-Over-Threshold extreme value theory (EVT) fits a Generalized Pareto Distribution to the upper benign tail and can extrapolate to small false-positive targets [@siffer2017spot]. Split-conformal calibration picks an order statistic of held-out benign scores and bounds the false-positive rate for exchangeable data, but only for targets of at least $1/(n_{\text{cal}}+1)$ [@vovk2022conformal; @angelopoulos2021conformal].

**Drift and poisoning.** Change detectors such as ADWIN find shifts in score streams [@bifet2007adwin] but cannot tell a firmware update from traffic injected to move a threshold [@rubinstein2009antidote].

---

## 3. Related Work

Table I positions the prototype against prior work.

| System / Paper | Inline / XDP | Encrypted | Benign-Only | Drift Guard | Poisoning Defense | Progressive Early-Exit |
|---|---|---|---|---|---|---|
| `XDP` [@hoiland2018xdp] | Yes | No | No | No | No | No |
| `eBPF-IDS` [@bachl2021ebpfids], `eBPF-LAIN` [@monteiro2024ebpfxdp] | Yes | Partial | No (Supervised) | No | No | Partial / No |
| `Kitsune` [@mirsky2018kitsune], `N-BaIoT` [@meidan2018nbaiot] | Passive | Partial / No | Yes | Partial / No | No | No |
| `Whisper` [@fu2021whisper], `HyperVision` [@fu2023hypervision] | Server DPDK | Yes | Yes | No | No | No |
| `SPOT / DSPOT` [@siffer2017spot] | No | No | Yes | Yes | No | No |
| `Transcend` [@jordaney2017transcend], `CADE` [@yang2021cade] | No | No | Partial | Yes (Human) | No | No |
| `HorusEye` [@dong2023horuseye] | Switch data plane | Not assessed | Yes | Not assessed | Not assessed | Two-stage |
| `CyberSentinel` [@mittal2024cybersentinel] | Switch data plane | Not assessed | Yes | Not assessed | Not assessed | No |
| Tolay [@tolay2026edge] (no experiments) | XDP (conceptual) | Not assessed | Not assessed | Design only | Design only | Not assessed |
| Wu et al. [@wu2026embedded] | Yes (XDP) | Not assessed | Yes (Isolation Forest) | Not assessed | Not assessed | No (windows) |
| `ANTIDOTE` [@rubinstein2009antidote] | No | No | Yes | Partial | Yes (Offline PCA) | No |
| **This work** | Yes (XDP, VM) | Yes | Yes | Offline and demo | Offline and demo | Yes (4, 8, 16) |

**In-kernel detection.** Bachl et al. [@bachl2021ebpfids] compile supervised decision trees into eBPF, and Monteiro and Sousa [@monteiro2024ebpfxdp] offload a supervised Random Forest port-scan detector to XDP. FlowLens [@barradas2021flowlens] and N3IC [@siracusano2022n3ic] push features or binary neural networks into switches and SmartNICs.

**Closest systems.** HorusEye [@dong2023horuseye] is the nearest prior design: an unsupervised Isolation Forest, converted to match rules, filters IoT traffic in a programmable switch and a deeper control-plane model rechecks what it flags. CyberSentinel [@mittal2024cybersentinel] distils autoencoders into an Isolation Forest that runs in the switch. Tolay [@tolay2026edge] proposes an explainable eBPF/XDP mitigation framework without experiments. Wu et al. [@wu2026embedded] pair XDP filtering with an Isolation Forest for DDoS detection on a Raspberry Pi. We therefore do not claim two-tier, unsupervised or XDP-based detection as new. To the best of our knowledge after the searches recorded in the repository, what differs is scoring at successive early packet counts in a software gateway together with testing threshold updates against poisoning. These descriptions rest on published abstracts and pages; no head-to-head comparison was run.

**Encrypted traffic and beacon detection.** Early-packet identification [@bernaille2006onthefly] was extended with deep models [@lopezmartin2017iot; @aceto2019mobile; @lin2022etbert], the largest of which are unsuitable for gateways. Whisper [@fu2021whisper] and HyperVision [@fu2023hypervision] detect encrypted anomalies on server-class hardware, and BotFinder [@tegeler2012botfinder] and Disclosure [@bilge2012disclosure] find periodic beacons in NetFlow records.

**Lightweight IoT detection.** Kitsune [@mirsky2018kitsune] runs small autoencoder ensembles passively on a Raspberry Pi, N-BaIoT [@meidan2018nbaiot] trains per-device autoencoders, and others use supervised feature selection [@soe2020lightweight] or one-class networks [@ruff2018deepsvdd].

**Drift and poisoning.** SPOT and DSPOT adapt thresholds from the stream tail without verifying it [@siffer2017spot]. Transcend [@jordaney2017transcend], CADE [@yang2021cade] and Transcendent [@barbero2022transcendent] route drifting samples to analysts. ANTIDOTE [@rubinstein2009antidote] studied gradual poisoning of PCA detectors. Our guard screens updates on a multi-device gateway without labels.

**Datasets.** Older benchmarks such as CICIDS2017 [@sharafaldin2018cicids] rely largely on unencrypted or synthetic attacks. We use the public captures of Aposemat IoT-23 [@garcia2020iot23] and TQH-C2 [@jeon2026tqhc2].

---

## 4. Threat Model

**Protected system.** An inline gateway sits between a smart-system subnet (12 emulated IoT devices in 4 classes: sensors, plugs, thermostats, cameras) and WAN services, carrying TLS over IPv4 TCP and routine UDP. The defender holds no TLS keys, sees no plaintext and trains on clean benign captures only.

**Adversary.** (1) Internal hosts run an encrypted command-and-control (C2) implant with beacon intervals from 30 s to 3,600 s and up to 70% timing jitter, or exfiltrate data over TLS. (2) A white-box evader knows the features, models, thresholds and tracker parameters and has a bounded number of queries to adjust sizes, padding, direction and timing while keeping a minimum data rate. (3) A poisoner, using one or several compromised devices of a class, injects traffic over successive windows to raise the threshold.

**Assumptions and exclusions.** Initial training and calibration data are clean, the gateway kernel is intact and devices keep static addresses. IPv6, QUIC connection migration, exploits that finish before the fourth payload packet, payload changes after the sixteenth and compromise of the gateway itself are out of scope.

---

## 5. System Design

### 5.1 Two-Tier Progressive Path

1. **Flow key and verdict cache.** After bounds checks, XDP builds a direction-independent 5-tuple key so both directions share one state record and one verdict. An active drop verdict discards the packet and an active bypass verdict passes it without further tracking; a new TCP SYN clears a bypass verdict first, so a reused port is inspected again; verdicts expire.
2. **SYN rate limit.** A per-source token bucket (50 per second, burst 100) absorbs handshake floods before state is allocated.
3. **State lifecycle.** A record resets when a new SYN follows a close or earlier data, or after 120 s of idleness, matching the offline flow builder. Records are built in per-CPU scratch space because of the stack limit.
4. **Checkpoint events.** At 4, 8 and 16 payload packets the kernel copies the packet arrays to a ring buffer. Under overload a watchdog makes it skip events and pass traffic (fail open).
5. **Verdicts.** The engine drops at the first checkpoint whose score exceeds its threshold, and a later checkpoint cannot undo the drop. A bypass is written only if all three checkpoints pass.

### 5.2 Features

The first $k$ payload packets give $3k+8$ values: packet sizes scaled by 1500 bytes, directions, log-scaled inter-arrival times and nine bounded summaries of byte and packet counts and timing, 56 values at $k = 16$. Positions beyond the flow's length are masked in both training and scoring.

### 5.3 Calibration

A flow-level false-positive budget is split across the three checkpoints, equally or front-loaded, and each threshold is set on held-out benign scores by EVT or split-conformal calibration.

### 5.4 Poisoning-Aware Guard and Beacon Tracker

When a change detector fires on a device class, a candidate threshold must pass four gates: **G1** persistence over at least 2 windows; **G2** agreement of at least 60% of the class (3 or more devices); **G3** drifting traffic is not periodic; **G4** the new threshold keeps false positives low on a frozen benign set and keeps recall on a frozen attack set. Accepted steps are bounded by $\gamma = 1.30$ and rolled back if alerts surge. Separately, a tracker flags host pairs with at least 8 regularly spaced connections.

**What runs live.** The tracker only raises alerts. Live thresholds are fixed unless adaptation is switched on (`--adapt`, off by default, added after pre-registration). The guard results below are offline replays unless marked as the testbed demonstration.

---

## 6. Implementation and Verification

The prototype has `{{c_loc}}` lines of kernel C and `{{py_loc}}` lines of Python. The quantized ONNX models occupy `{{int8_k4_kb}}`, `{{int8_k8_kb}}` and `{{int8_k16_kb}}` KB at 4, 8 and 16 packets. We separate three kinds of evidence:

- **Code tests**: `{{pytest_passed}}` automated tests pass on the virtual machine.
- **Static kernel checks**: the C compiles to eBPF without warnings, structure layouts match the Python definitions and a Python model reproduces the control flow on randomized traces.
- **Virtual machine** (Ubuntu under VirtualBox, kernel `{{vm_kernel}}`, generic XDP on virtual interfaces): the program loads, drops and tracks flows, and every verification stage passed except timing equivalence (§8.5).

---

## 7. Experimental Methodology

### 7.1 Pre-Registration & Capture-Disjoint Datasets
The experiment plan was committed to version control before the captures were downloaded (`{{tqh_zip_gib}}` GiB, checksums verified) or any test data was read, and every test-set read is logged.
- **`TQH-C2 v1.2.0 Testbed D` (`CC BY 4.0` [@jeon2026tqhc2])**: `12` independent Docker-bridge pcaps (`4` beacon intervals `{30, 300, 1800, 3600}` s $\times$ `3` jitters `{0, 30, 70}%`) processed with a 120 s flow idle timeout, conserving all `{{tqh_raw_frames}}` raw Ethernet frames and yielding `{{tqh_total_flows}}` TCP/UDP flows (`{{tqh_c2_flows}}` Merlin HTTP/2-over-TLS C2, `{{tqh_benign_flows}}` benign, **`{{tqh_exact_join_pct}}%` exact 5-tuple + timestamp join, `0` unmatched**). Captures are partitioned **strictly by capture (`0` capture overlap)**: `4` `train` captures (`{{tqh_train_benign}}` benign flows; C2 discarded), `3` `calibration` captures (`{{tqh_calib_benign}}` benign flows; C2 discarded), `1` `validation` capture (`D_i300_j30`, `{{tqh_val_benign}}` benign flows), and `4` held-out `test` captures (`D_i30_j70`, `D_i300_j70`, `D_i1800_j30`, `D_i3600_j0`: `{{tqh_test_benign}}` benign + `{{tqh_test_c2}}` unseen C2 flows).
- **`Aposemat IoT-23` Benign Hardware Captures (`CC BY 4.0` [@garcia2020iot23])**: All `3` real-hardware benign captures in IoT-23 (`CTU-Honeypot-Capture-4-1` Philips Hue, `5-1` Amazon Echo, `7-1` Somfy Doorlock; `8` pcaps, `{{iot23_total_flows}}` benign flows) used for zero-shot cross-domain FPR and multi-window drift replay.
- **Testbed**: network namespaces for 12 devices, a gateway and a WAN server, run in the virtual machine.

### 7.2 Baselines, Ablations, Seeds & Uncertainty
All stochastic models run across **`5` independent seeds (`42, 43, 44, 45, 46`)** (`OMP_NUM_THREADS=4`, `torch.set_num_threads(4)`). Against `Autoencoder_INT8` and `Autoencoder_FP32`, we evaluate five baselines on identical splits and features (`IsolationForest`, `OneClassSVM`, `PacketSizeStatsThreshold`, `SlowC2TrackerAlone`, `RandomScorer`) and four ablations (`ablation_no_mask`, `ablation_no_log_iat_norm`, `single_k{4,8,16}` vs. `progressive_[4,8,16]`, and `no_evt` conformal/`3σ`). Achieved benign FPR uncertainty is reported via **`B = 1,000` capture-level cluster bootstrap 95% CIs** supplemented by exact Clopper-Pearson intervals.

---

## 8. Results

### 8.1 RQ1: Early-Window Encrypted Slow-C2 Detection (Fig. 1)

Table II reports 5-seed detection and false-positive performance on held-out `TQH-C2 D` test captures (`reach_k` subset) and zero-shot cross-domain benign FPR on `IoT-23`.

| Model | Checkpoint `k` | `TQH-C2` AUROC (Mean ± SD) | `TQH-C2` AUPRC | TPR @ Target $\alpha = 0.0010$ | Achieved FPR @ $0.0010$ (Capture Boot CI) | TPR @ Target $\alpha = 0.0100$ | Achieved FPR @ $0.0100$ (Capture Boot CI) | Zero-Shot `IoT-23` FPR @ $0.0100$ |
|---|---:|---|---:|---:|---|---:|---|---:|
| `Autoencoder_INT8` | `4` | `{{ae_k4_auroc}}` ± `{{ae_k4_auroc_sd}}` | `{{ae_k4_auprc}}` | `{{ae_k4_tpr1e3}}` | `{{ae_k4_fpr1e3}}` (`{{ae_k4_ci1e3}}`) | `{{ae_k4_tpr1e2}}` | `{{ae_k4_fpr1e2}}` (`{{ae_k4_ci1e2}}`) | `{{ae_k4_iot_fpr}}` |
| `Autoencoder_INT8` | `8` | `{{ae_k8_auroc}}` ± `{{ae_k8_auroc_sd}}` | `{{ae_k8_auprc}}` | `{{ae_k8_tpr1e3}}` | `{{ae_k8_fpr1e3}}` (`{{ae_k8_ci1e3}}`) | `{{ae_k8_tpr1e2}}` | `{{ae_k8_fpr1e2}}` (`{{ae_k8_ci1e2}}`) | `{{ae_k8_iot_fpr}}` |
| `Autoencoder_INT8` | `16` | `{{ae_k16_auroc}}` ± `{{ae_k16_auroc_sd}}` | `{{ae_k16_auprc}}` | `{{ae_k16_tpr1e3}}` | `{{ae_k16_fpr1e3}}` (`{{ae_k16_ci1e3}}`) | `{{ae_k16_tpr1e2}}` | `{{ae_k16_fpr1e2}}` (`{{ae_k16_ci1e2}}`) | `{{ae_k16_iot_fpr}}` |
| `Autoencoder_FP32` | `16` | `{{aefp32_k16_auroc}}` ± `{{aefp32_k16_auroc_sd}}` | `{{aefp32_k16_auprc}}` | `{{aefp32_k16_tpr1e3}}` | `{{aefp32_k16_fpr1e3}}` (`{{aefp32_k16_ci1e3}}`) | `{{aefp32_k16_tpr1e2}}` | `{{aefp32_k16_fpr1e2}}` (`{{aefp32_k16_ci1e2}}`) | `{{aefp32_k16_iot_fpr}}` |
| `IsolationForest` | `16` | `{{if_k16_auroc}}` ± `{{if_k16_auroc_sd}}` | `{{if_k16_auprc}}` | `{{if_k16_tpr1e3}}` | `{{if_k16_fpr1e3}}` (`{{if_k16_ci1e3}}`) | `{{if_k16_tpr1e2}}` | `{{if_k16_fpr1e2}}` (`{{if_k16_ci1e2}}`) | `{{if_k16_iot_fpr}}` |
| `OneClassSVM` | `16` | `{{ocsvm_k16_auroc}}` | `{{ocsvm_k16_auprc}}` | `{{ocsvm_k16_tpr1e3}}` | `{{ocsvm_k16_fpr1e3}}` (`{{ocsvm_k16_ci1e3}}`) | `{{ocsvm_k16_tpr1e2}}` | `{{ocsvm_k16_fpr1e2}}` (`{{ocsvm_k16_ci1e2}}`) | `{{ocsvm_k16_iot_fpr}}` |
| `PacketSizeStats` | `16` | `{{psz_k16_auroc}}` | `{{psz_k16_auprc}}` | `{{psz_k16_tpr1e3}}` | `{{psz_k16_fpr1e3}}` (`{{psz_k16_ci1e3}}`) | `{{psz_k16_tpr1e2}}` | `{{psz_k16_fpr1e2}}` (`{{psz_k16_ci1e2}}`) | `{{psz_k16_iot_fpr}}` |
| `SlowC2TrackerAlone` | `16` | `{{trk_k16_auroc}}` | `{{trk_k16_auprc}}` | `{{trk_k16_tpr1e3}}` | `{{trk_k16_fpr1e3}}` (`{{trk_k16_ci1e3}}`) | `{{trk_k16_tpr1e2}}` | `{{trk_k16_fpr1e2}}` (`{{trk_k16_ci1e2}}`) | `{{trk_k16_iot_fpr}}` |
| `RandomScorer` | `16` | `{{rnd_k16_auroc}}` ± `{{rnd_k16_auroc_sd}}` | `{{rnd_k16_auprc}}` | `{{rnd_k16_tpr1e3}}` | `{{rnd_k16_fpr1e3}}` (`{{rnd_k16_ci1e3}}`) | `{{rnd_k16_tpr1e2}}` | `{{rnd_k16_fpr1e2}}` (`{{rnd_k16_ci1e2}}`) | `{{rnd_k16_iot_fpr}}` |

At $k = 4$, `Autoencoder_INT8` achieves `AUROC = {{ae_k4_auroc}}` yet yields only `TPR = {{ae_k4_tpr1e2}}` at $\alpha = 0.0100$ — **we hypothesize (unproven)** that initial TLS handshake payload sizes overlap the upper benign tail — whereas by $k = 8$ (HTTP/2 settings and first encrypted polling exchange), recall jumps to `{{ae_k8_tpr1e2}}` at `achieved FPR = {{ae_k8_fpr1e2}}`, and reaches `{{ae_k16_tpr1e2}}` (`{{ae_k16_tpr1e3}}` at $\alpha = 0.0010$) on flows reaching $k = 16$. Dynamic `INT8` quantization matches `FP32` (`{{ae_k16_auroc}}` vs. `{{aefp32_k16_auroc}}`). A controlled ablation that changes one setting at a time (five seeds, exploratory) shows that removing the `log_iat` `/ 7.0` scaling cuts $k = 8$ recall on flows reaching that checkpoint from `{{ctl_k8_full_rec1e3}}`% to `{{ctl_k8_raw_rec1e3}}`% at $\alpha = 0.0010$ and from `{{ctl_k8_full_rec1e2}}`% to `{{ctl_k8_raw_rec1e2}}`% at $\alpha = 0.0100$. The valid-length mask has no effect on flows that reach the checkpoint; on all flows at $k = 16$, removing it raises benign FPR from `{{ctl_k16_full_fpr1e2}}`% to `{{ctl_k16_nomask_fpr1e2}}`% at $\alpha = 0.0100$. <!-- E:REAL -->

### 8.2 RQ2: Progressive `[4, 8, 16]` Packet & Delay Savings (Fig. 2)

Auditing the raw captures revealed a structural property of Merlin HTTP/2-over-TLS C2: while `{{c2_reach_k4_pct}}%` and `{{c2_reach_k8_pct}}%` of C2 flows reach `k = 4` and `k = 8` payload packets in `{{c2_ttv_k8_ms}}` ms median, **only `{{c2_reach_k16_pct}}%` (`{{c2_reach_k16_count}} / {{tqh_c2_flows}}`) reach `k = 16` payload packets** (`{{c2_short_lt16_pct}}%` terminate at `14–15` payload packets because roughly half of all TCP frames are zero-payload ACKs). Table III shows the impact on end-to-end C2 detection and packet leakage across all `{{tqh_test_total}}` held-out test flows at target $\alpha = 0.0100$:

| Scheme ($\alpha = 0.0100$) | Achieved Benign FPR | End-to-End C2 TPR (Mean ± SD) | Mean Verdict Packet (Detected C2) | Mean C2 Payload Packets Leaked | Packets Saved vs. `single_k16` | Median Detected C2 TTV (s) |
|---|---:|---|---:|---:|---:|---:|
| `single_k4` | `{{single_k4_fpr}}` | `{{single_k4_tpr}}` ± `{{single_k4_tpr_sd}}` | `{{single_k4_vpkt}}` | `{{single_k4_leaked}}` | `{{single_k4_saved}}` | `{{single_k4_ttv_p50}}` |
| `single_k8` | `{{single_k8_fpr}}` | `{{single_k8_tpr}}` ± `{{single_k8_tpr_sd}}` | `{{single_k8_vpkt}}` | `{{single_k8_leaked}}` | `{{single_k8_saved}}` | `{{single_k8_ttv_p50}}` |
| `single_k16` | `{{single_k16_fpr}}` | `{{single_k16_tpr}}` ± `{{single_k16_tpr_sd}}` | `{{single_k16_vpkt}}` | `{{single_k16_leaked}}` | `0` | `{{single_k16_ttv_p50}}` |
| `progressive_4_8_16_equal` | `{{prog_equal_fpr}}` | `{{prog_equal_tpr}}` ± `{{prog_equal_tpr_sd}}` | `{{prog_equal_vpkt}}` | `{{prog_equal_leaked}}` | `{{prog_equal_saved}}` | `{{prog_equal_ttv_p50}}` |
| `progressive_4_8_16_front_loaded` | `{{prog_front_fpr}}` | `{{prog_front_tpr}}` ± `{{prog_front_tpr_sd}}` | `{{prog_front_vpkt}}` | `{{prog_front_leaked}}` | `{{prog_front_saved}}` | `{{prog_front_ttv_p50}}` |
| `SlowC2TrackerAlone_8conns` | `{{trk_delay_fpr}}` | `{{trk_delay_tpr}}` | — (8th conn) | `{{trk_delay_leaked}}` | `0` | `{{trk_delay_ttv_p50}}` |

**Recall at equal false-positive rates (post-hoc, exploratory).** Run after the test results were known, on `{{cmp_n_benign}}` benign and `{{cmp_n_attack}}` attack flows of the one C2 family. The operating points are set on the test benign flows, so they are points on each ROC curve and not a calibrated deployment result; no confidence intervals were computed.

| Method | FPR ≤ `{{cmp_fpr_0}}` | FPR ≤ `{{cmp_fpr_1}}` | FPR ≤ `{{cmp_fpr_2}}` | FPR ≤ `{{cmp_fpr_3}}` |
|---|---|---|---|---|
| Progressive 4/8/16 | `{{cmp_prog_0}}` | `{{cmp_prog_1}}` | `{{cmp_prog_2}}` | `{{cmp_prog_3}}` |
| Autoencoder, 4 only | `{{cmp_ae4_0}}` | `{{cmp_ae4_1}}` | `{{cmp_ae4_2}}` | `{{cmp_ae4_3}}` |
| Autoencoder, 8 only | `{{cmp_ae8_0}}` | `{{cmp_ae8_1}}` | `{{cmp_ae8_2}}` | `{{cmp_ae8_3}}` |
| Autoencoder, 16 only | `{{cmp_ae16_0}}` | `{{cmp_ae16_1}}` | `{{cmp_ae16_2}}` | `{{cmp_ae16_3}}` |
| One-Class SVM, 4 only | `{{cmp_svm4_0}}` | `{{cmp_svm4_1}}` | `{{cmp_svm4_2}}` | `{{cmp_svm4_3}}` |
| One-Class SVM, 8 only | `{{cmp_svm8_0}}` | `{{cmp_svm8_1}}` | `{{cmp_svm8_2}}` | `{{cmp_svm8_3}}` |

Progressive scoring leads only at the strictest limit, which allows very few benign false alarms and is therefore the least stable row. At the looser limits a single 8-packet model (autoencoder or One-Class SVM) matches or exceeds it. <!-- E:REAL -->

### 8.3 RQ3: Threshold Calibration (Fig. 3)

Table IV compares `EVT (POT/GPD)`, `split-conformal`, and `mean + 3σ` at $k = 16$ (`n_calib = {{cal_k16_ncalib}}`, conformal sample floor $1/(n_{\text{cal}}+1) = {{conf_min_alpha}}$):

| Target $\alpha$ | Conformal Valid Regime? | `EVT` Achieved Benign FPR (`Boot CI`) | `Split-Conformal` Achieved FPR (`Boot CI`) | `Mean + 3σ` Achieved FPR | `EVT` C2 TPR | `Conformal` C2 TPR |
|---:|---|---|---|---|---:|---:|
| `0.0001` | `{{conf_valid_1e4}}` | `{{evt_k16_fpr1e4}}` (`{{evt_k16_ci1e4}}`) | `{{conf_k16_fpr1e4}}` (`{{conf_k16_ci1e4}}`) | `{{sigma3_k16_fpr}}` | `{{evt_k16_tpr1e4}}` | `{{conf_k16_tpr1e4}}` |
| `0.0010` | `{{conf_valid_1e3}}` | `{{evt_k16_fpr1e3}}` (`{{evt_k16_ci1e3}}`) | `{{conf_k16_fpr1e3}}` (`{{conf_k16_ci1e3}}`) | `{{sigma3_k16_fpr}}` | `{{evt_k16_tpr1e3}}` | `{{conf_k16_tpr1e3}}` |
| `0.0100` | `{{conf_valid_1e2}}` | `{{evt_k16_fpr1e2}}` (`{{evt_k16_ci1e2}}`) | `{{conf_k16_fpr1e2}}` (`{{conf_k16_ci1e2}}`) | `{{sigma3_k16_fpr}}` | `{{evt_k16_tpr1e2}}` | `{{conf_k16_tpr1e2}}` |
| `0.0500` | `{{conf_valid_5e2}}` | `{{evt_k16_fpr5e2}}` (`{{evt_k16_ci5e2}}`) | `{{conf_k16_fpr5e2}}` (`{{conf_k16_ci5e2}}`) | `{{sigma3_k16_fpr}}` | `{{evt_k16_tpr5e2}}` | `{{conf_k16_tpr5e2}}` |

### 8.4 RQ4: Cross-Domain Shift, Poisoning and Evasion (Figs. 4–7)

- **Offline Real-Feature Drift & Poisoning Replay (Fig. 4)**: Under single-device poisoning (`Real_S3_SingleDevice_Poison`) and coordinated 3/4-device aperiodic poisoning (`Real_S4_Coordinated_Poison`), unguarded `plain_adwin_retrain` inflates $\tau$ and collapses canary attack recall to `{{drift_s3_adwin_tpr}}` and `{{drift_s4_adwin_tpr}}`, whereas `guarded_G1_G4` rejects every poisoned window (`G2`/`G4`) and preserves `{{drift_s3_guarded_tpr}}` and `{{drift_s4_guarded_tpr}}` canary recall. Under an abrupt wholesale jump from `TQH-C2` HTTPS benign (`p50 = {{diag_tqh_ben_p50}}`) to `IoT-23` UDP-heavy benign (`p50 = {{diag_iot_ben_p50}} >` C2 `p50 = {{diag_tqh_c2_p50}}`, `Real_S1_Benign_IoT23_Shift`), `plain_adwin_retrain` lowers `IoT-23` FPR to `{{drift_s1_adwin_fpr}}` only by blinding C2 recall to `{{drift_s1_adwin_tpr}}`, while `guarded_G1_G4` refuses those blinding updates via `G4` (`FPR = {{drift_s1_guarded_fpr}}`, `canary TPR = {{drift_s1_guarded_tpr}}`), confirming that deploying on a new IoT device class requires site-specific baseline training rather than scalar threshold shifting. <!-- E:REAL -->
- **Guard-Aware Adaptive Attacker (Fig. 6)**: Sweeping compromised device fraction `1/4..4/4`, timing regularity, and poison amplitude shows `G2` strictly blocks `< 60%` compromise (`1/4, 2/4` $\rightarrow$ inflation ratio `{{adapt_subquorum_ratio}}`), `G3` blocks periodic streams even at `4/4`, and `G4` blocks aggressive `>= 60%` inflation while bounding stealth aperiodic shifts within `eps_canary_tpr <= 0.08` to at most `{{adapt_max_held_ratio}}` (`0` canary recall loss). <!-- E:REAL -->
- **What the guard did not do**: in every offline drift scenario (`S1`–`S5`) `guarded_G1_G4` accepted no update at all. It resisted the poisoning scenarios, but it also never adapted to the benign shifts tested, so the adaptation half of drift resilience is not demonstrated; a shifted site currently needs supervised recalibration. <!-- E:REAL -->
- **White-Box Cost-of-Evasion Curve (Fig. 7, *white-box, offline, model only*)**: Across $Q = 200$ queries on the real `INT8` models, stationary padding/timing perturbations fail to evade all three progressive `[4, 8, 16]` checkpoints simultaneously (`evaded_all_checkpoints = False`, detection probability `{{evasion_r05_det_prog}}` at `R = 0.5` KB/s despite `{{evasion_r05_bw_overhead}}%` bandwidth overhead and `{{evasion_r05_delay_ms}}` ms added delay; `{{evasion_r200_det_prog}}` at `R = 200` KB/s with `{{evasion_r200_bw_overhead}}%` overhead). <!-- E:REAL -->
- **`SlowC2Tracker` Validation & Horizon Limits (Fig. 5)**: Validation on `D_i300_j30` selects `(min_connections = {{trk_sel_minc}}, cv_threshold = {{trk_sel_cvt}})`. On held-out `TQH-C2 D` test captures, it flags `{{trk_test_c2_flagged}} / {{trk_test_c2_elig}}` (`{{trk_test_c2_recall}}`) eligible C2 host pairs (`30 s` and `300 s` cells) with `{{trk_test_ben_flagged}} / {{trk_test_ben_elig}}` (`{{trk_test_ben_fpr}}`) benign host-pair false positives, and `{{trk_iot_ben_flagged}} / {{trk_iot_ben_elig}}` (`{{trk_iot_ben_fpr}}`) on `IoT-23` periodic benign pairs. However, `1,800 s` and `3,600 s` cells have `0` pairs reaching `8` connections inside ~1-hour captures (`0%` tracker recall), and uniform `70%` jitter lowers analytical pair recall to `{{trk_j70_recall}}`. <!-- E:REAL -->

### 8.5 Linux Testbed and Resources

At 4,096 concurrent flows the kernel maps need `{{bpf_mem_4096_mib}}` MiB by calculation. Median single-flow inference on a **Windows laptop, not an embedded target**, is `{{win_int8_k4_p50_us}}`, `{{win_int8_k8_p50_us}}` and `{{win_int8_k16_p50_us}}` µs at 4, 8 and 16 packets. <!-- E:ESTIMATE -->

**Timing equivalence (virtual machine).** Kernel and capture-derived features were compared on `{{s6_events}}` checkpoint events from `{{s6_flows}}` flows. Packet sizes and directions matched exactly. The absolute inter-arrival difference was `{{s6_p50_us}}` µs at the median and `{{s6_p95_us}}` µs at the 95th percentile, both within their bounds, but `{{s6_p99_us}}` µs at the 99th percentile against a bound of 1,000 µs, and the largest normalized feature difference was `{{s6_maxdiff}}` against 0.0500. **The pre-registered test therefore fails.** The largest differences are in the first inter-arrival gap of client-to-server packets, where the kernel records packets as almost simultaneous and the capture records them further apart; the cause has not been established. Earlier runs were further outside the bounds. <!-- E:VM -->

**Earlier live run.** A single quick run measured iperf3 throughput of `{{vm_tput_detached_mbps}}` Mbit/s without and `{{vm_tput_attached_mbps}}` Mbit/s with the program attached (`{{vm_tput_loss_pct}}`% loss), and the 256 MB resource profile could not start the engine. That run scored flows with a placeholder instead of the trained models, so its detection, latency and memory figures are withdrawn. The full pre-registered live test with the trained models has not been run, and **no live detection rate is reported**. <!-- E:VM -->

**Live poisoning demonstration (exploratory, one run).** In enforce mode at the looser calibration target, one testbed host sent known C2 flows, then many more of them, then the first ones again.

| Adaptation | Blocked before | Blocked while poisoning | Blocked after | 8-packet threshold |
|---|---|---|---|---|
| Unguarded | `{{demo_unguarded_before}}` | `{{demo_unguarded_poison}}` | `{{demo_unguarded_after}}` | `{{demo_unguarded_tau_start}}` to `{{demo_unguarded_tau_end}}` |
| Guarded | `{{demo_guarded_before}}` | `{{demo_guarded_poison}}` | `{{demo_guarded_after}}` | `{{demo_guarded_tau_start}}` to `{{demo_guarded_tau_end}}` |

The guard refused each update through the cross-device gate (G2). The run does not exercise several compromised devices, the periodicity or canary gates or adaptation to legitimate drift; the unguarded rule is our own naive baseline and the probe flows are too few to estimate a detection rate. <!-- E:VM -->

### 8.6 Supplementary Offline Study

A separate offline study compares six compact supervised and unsupervised models, score fusion and an allow, throttle or block policy on chronological splits of CSE-CIC-IDS2018 [@engelen2021cicids; @liu2022cicids] and CTU-13 [@garcia2014ctu13]; results are in the repository and are not evidence about the kernel path. In 12-capture cross-validation the 8-packet AUROC ranged from `{{c1_loco_min_auroc}}` to `{{c1_loco_max_auroc}}`. <!-- E:REAL -->

---

## 9. Discussion

1. **Where early checkpoints help.** `{{c2_short_lt16_pct}}%` of the C2 flows end before 16 payload packets, so a single late check misses them. The gain is against that late check (`{{single_k16_tpr}}` to `{{prog_equal_tpr}}`); a single check at 8 packets performs similarly, so this dataset does not show that three checkpoints are necessary. <!-- E:REAL -->
2. **Transfer needs local calibration.** Models calibrated on TQH-C2 flag `{{ae_k16_iot_fpr}}` of IoT-23 benign flows at 16 packets; that data is `{{iot23_udp_pct}}%` UDP, unlike the training traffic. <!-- E:REAL -->
3. **The two tiers fail differently.** The tracker needs 8 connections and is blind within a capture to beacons of 1,800 s or more, while per-flow scoring evaluates every check-in.
4. **The guard is cautious rather than adaptive.** It blocked the poisoning cases tested but accepted no update in any offline scenario.

---

## 10. Limitations and Future Work

- **Data.** TQH-C2 covers one C2 framework, with all benign and attack traffic from fixed scripts, so scores partly reflect differences between two software stacks. IoT-23 has 3 benign devices, and 4 test captures make bootstrap intervals coarse.
- **Claim scope.** "Unseen by the model" is not the same as detecting real zero-day software exploits.
- **Live evaluation.** Timing equivalence fails, full live detection is unmeasured, site recalibration is unevaluated and offline scoring ignores how TCP reacts to dropped packets.
- **Platform.** No embedded device was measured; the BCC toolchain's memory use prevented the 256 MB profile; concurrent updates of one flow on several CPUs are unprotected under generic XDP.
- **Design.** Traffic before the fourth payload packet leaks; a benign prefix followed by a change after packet 16 evades; compromise of 60% or more of a class passes G2; IPv6 and QUIC are not tracked.

Next steps are the pre-registered live tests, then a CO-RE port of the fast path to an ARM64 gateway.

---

## 11. Conclusion

We built a two-tier prototype for early blocking of encrypted flows with benign-only models and a guard on threshold updates. Offline it detects most C2 flows of one family within the first 8 packets, but simple alternatives match it at most operating points, it does not transfer between traffic mixes without recalibration and the guard has not been shown to adapt. The kernel path runs in a virtual machine; timing equivalence, live detection rates and embedded measurements remain open.

---

## Ethics Statement

The experiments use public research datasets under their published licences (TQH-C2 and IoT-23 are CC BY 4.0), stored outside the repository. Models inspect strictly endpoint-free packet-length, direction, and timing metadata without decrypting TLS payloads, and no offensive exploit or C2 implant code is distributed. Blocking is off by default and the gateway passes traffic on overload or faults.

## Reproducibility Statement

Code, pinned dependencies, seeds (42–46), dataset checksums, the pre-registered plans, the test-access log and the exported models are in the project repository.
