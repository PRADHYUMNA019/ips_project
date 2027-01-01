# Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks

> **Evidence scope.** Detection, calibration, drift and evasion results are pre-registered offline evaluations on public packet captures, with models trained on benign traffic only. Linux kernel results come from a VirtualBox virtual machine, not from embedded hardware. The full pre-registered live detection test has not been run.

---

## Abstract

Smart-system gateways must block threats hidden in TLS-encrypted traffic early in a flow, on limited hardware, without decrypting payloads. Thresholds that stay fixed degrade as benign behaviour drifts, while thresholds that adapt can be poisoned. We present a two-tier prototype: a Linux eBPF/XDP fast path emits packet-metadata snapshots after 4, 8 and 16 payload packets, and a user-space engine scores them with small quantized autoencoders and writes drop or bypass verdicts. A four-gate guard screens threshold updates against poisoning. Offline, on `11,046` flows from TQH-C2 (one command-and-control family, lab-emulated), the 8-packet autoencoder reaches mean AUROC `0.9967`, and progressive scoring raises end-to-end recall over a 16-packet check from `0.6309` to `0.9497` at `0.01192` benign false-positive rate. <!-- E:REAL -->

The limits are substantial. A single 8-packet check does about as well: at equal false-positive rates progressive scoring leads only at the strictest setting (recall `0.666` against `0.420` at `0.001`). A One-Class SVM on 4 packets reaches higher recall than the 4-packet autoencoder at a looser target (`1.0000` against `0.0054`). Models do not transfer to a UDP-heavy benign dataset (false-positive rate `1.0000`). In a virtual machine the kernel path drops and tracks flows, but its timing does not match offline feature extraction within the pre-registered bound, and no live detection rate is claimed. <!-- E:REAL -->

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

The prototype has `579` lines of kernel C and `15,783` lines of Python. The quantized ONNX models occupy `12.43`, `13.23` and `14.82` KB at 4, 8 and 16 packets. We separate three kinds of evidence:

- **Code tests**: `220` automated tests pass on the virtual machine.
- **Static kernel checks**: the C compiles to eBPF without warnings, structure layouts match the Python definitions and a Python model reproduces the control flow on randomized traces.
- **Virtual machine** (Ubuntu under VirtualBox, kernel `7.0.0-48-generic`, generic XDP on virtual interfaces): the program loads, drops and tracks flows, and every verification stage passed except timing equivalence (§8.5).

---

## 7. Experimental Methodology

### 7.1 Pre-Registration & Capture-Disjoint Datasets
The experiment plan was committed to version control before the captures were downloaded (`1.70` GiB, checksums verified) or any test data was read, and every test-set read is logged.
- **`TQH-C2 v1.2.0 Testbed D` (`CC BY 4.0` [@jeon2026tqhc2])**: `12` independent Docker-bridge pcaps (`4` beacon intervals `{30, 300, 1800, 3600}` s $\times$ `3` jitters `{0, 30, 70}%`) processed with a 120 s flow idle timeout, conserving all `1,212,723` raw Ethernet frames and yielding `11,046` TCP/UDP flows (`1,964` Merlin HTTP/2-over-TLS C2, `9,082` benign, **`100.0%` exact 5-tuple + timestamp join, `0` unmatched**). Captures are partitioned **strictly by capture (`0` capture overlap)**: `4` `train` captures (`3,027` benign flows; C2 discarded), `3` `calibration` captures (`2,511` benign flows; C2 discarded), `1` `validation` capture (`D_i300_j30`, `524` benign flows), and `4` held-out `test` captures (`D_i30_j70`, `D_i300_j70`, `D_i1800_j30`, `D_i3600_j0`: `3,020` benign + `569` unseen C2 flows).
- **`Aposemat IoT-23` Benign Hardware Captures (`CC BY 4.0` [@garcia2020iot23])**: All `3` real-hardware benign captures in IoT-23 (`CTU-Honeypot-Capture-4-1` Philips Hue, `5-1` Amazon Echo, `7-1` Somfy Doorlock; `8` pcaps, `1,447` benign flows) used for zero-shot cross-domain FPR and multi-window drift replay.
- **Testbed**: network namespaces for 12 devices, a gateway and a WAN server, run in the virtual machine.

### 7.2 Baselines, Ablations, Seeds & Uncertainty
All stochastic models run across **`5` independent seeds (`42, 43, 44, 45, 46`)** (`OMP_NUM_THREADS=4`, `torch.set_num_threads(4)`). Against `Autoencoder_INT8` and `Autoencoder_FP32`, we evaluate five baselines on identical splits and features (`IsolationForest`, `OneClassSVM`, `PacketSizeStatsThreshold`, `SlowC2TrackerAlone`, `RandomScorer`) and four ablations (`ablation_no_mask`, `ablation_no_log_iat_norm`, `single_k{4,8,16}` vs. `progressive_[4,8,16]`, and `no_evt` conformal/`3σ`). Achieved benign FPR uncertainty is reported via **`B = 1,000` capture-level cluster bootstrap 95% CIs** supplemented by exact Clopper-Pearson intervals.

---

## 8. Results

### 8.1 RQ1: Early-Window Encrypted Slow-C2 Detection (Fig. 1)

Table II reports 5-seed detection and false-positive performance on held-out `TQH-C2 D` test captures (`reach_k` subset) and zero-shot cross-domain benign FPR on `IoT-23`.

| Model | Checkpoint `k` | `TQH-C2` AUROC (Mean ± SD) | `TQH-C2` AUPRC | TPR @ Target $\alpha = 0.0010$ | Achieved FPR @ $0.0010$ (Capture Boot CI) | TPR @ Target $\alpha = 0.0100$ | Achieved FPR @ $0.0100$ (Capture Boot CI) | Zero-Shot `IoT-23` FPR @ $0.0100$ |
|---|---:|---|---:|---:|---|---:|---|---:|
| `Autoencoder_INT8` | `4` | `0.9658` ± `0.0059` | `0.6580` | `0.0043` | `0.00437` (`[0.00038, 0.00835]`) | `0.0054` | `0.01934` (`[0.01116, 0.02643]`) | `0.8183` |
| `Autoencoder_INT8` | `8` | `0.9967` ± `0.0005` | `0.9639` | `0.6935` | `0.00384` (`[0.00034, 0.00682]`) | `0.9852` | `0.01417` (`[0.00559, 0.02169]`) | `1.0000` |
| `Autoencoder_INT8` | `16` | `0.9999` ± `0.0000` | `0.9994` | `0.9944` | `0.00092` (`[0.00021, 0.00177]`) | `1.0000` | `0.01084` (`[0.00830, 0.01445]`) | `1.0000` |
| `Autoencoder_FP32` | `16` | `0.9999` ± `0.0000` | `0.9994` | `0.8780` | `0.00108` (`[0.00035, 0.00194]`) | `1.0000` | `0.01101` (`[0.00841, 0.01437]`) | `1.0000` |
| `IsolationForest` | `16` | `0.9849` ± `0.0046` | `0.8381` | `0.0479` | `0.00058` (`[0.00000, 0.00168]`) | `0.4685` | `0.01176` (`[0.00953, 0.01468]`) | `1.0000` |
| `OneClassSVM` | `16` | `0.9996` | `0.9905` | `1.0000` | `0.00125` (`[0.00000, 0.00275]`) | `1.0000` | `0.01418` (`[0.01036, 0.01798]`) | `1.0000` |
| `PacketSizeStats` | `16` | `0.9662` | `0.8565` | `0.4791` | `0.00125` (`[0.00048, 0.00193]`) | `0.6574` | `0.01084` (`[0.00842, 0.01396]`) | `0.4598` |
| `SlowC2TrackerAlone` | `16` | `0.7343` | `0.6983` | `0.4847` | `0.00000` (`[0.00000, 0.00000]`) | `0.4847` | `0.00000` (`[0.00000, 0.00000]`) | `0.1237` |
| `RandomScorer` | `16` | `0.5083` ± `0.0178` | `0.1346` | `0.0022` | `0.00259` (`[0.00096, 0.00423]`) | `0.0162` | `0.01268` (`[0.00891, 0.01642]`) | `0.0069` |

At $k = 4$, `Autoencoder_INT8` achieves `AUROC = 0.9658` yet yields only `TPR = 0.0054` at $\alpha = 0.0100$ — **we hypothesize (unproven)** that initial TLS handshake payload sizes overlap the upper benign tail — whereas by $k = 8$ (HTTP/2 settings and first encrypted polling exchange), recall jumps to `0.9852` at `achieved FPR = 0.01417`, and reaches `1.0000` (`0.9944` at $\alpha = 0.0010$) on flows reaching $k = 16$. Dynamic `INT8` quantization matches `FP32` (`0.9999` vs. `0.9999`). A controlled ablation that changes one setting at a time (five seeds, exploratory) shows that removing the `log_iat` `/ 7.0` scaling cuts $k = 8$ recall on flows reaching that checkpoint from `70.4`% to `0.5`% at $\alpha = 0.0010$ and from `99.0`% to `68.3`% at $\alpha = 0.0100$. The valid-length mask has no effect on flows that reach the checkpoint; on all flows at $k = 16$, removing it raises benign FPR from `20.4`% to `21.4`% at $\alpha = 0.0100$. <!-- E:REAL -->

### 8.2 RQ2: Progressive `[4, 8, 16]` Packet & Delay Savings (Fig. 2)

Auditing the raw captures revealed a structural property of Merlin HTTP/2-over-TLS C2: while `97.76%` and `97.71%` of C2 flows reach `k = 4` and `k = 8` payload packets in `15.6` ms median, **only `63.03%` (`1,238 / 1,964`) reach `k = 16` payload packets** (`36.97%` terminate at `14–15` payload packets because roughly half of all TCP frames are zero-payload ACKs). Table III shows the impact on end-to-end C2 detection and packet leakage across all `3,589` held-out test flows at target $\alpha = 0.0100$:

| Scheme ($\alpha = 0.0100$) | Achieved Benign FPR | End-to-End C2 TPR (Mean ± SD) | Mean Verdict Packet (Detected C2) | Mean C2 Payload Packets Leaked | Packets Saved vs. `single_k16` | Median Detected C2 TTV (s) |
|---|---:|---|---:|---:|---:|---:|
| `single_k4` | `0.01934` | `0.0053` ± `0.0000` | `4.00` | `17.83` | `-2.83` | `0.016` |
| `single_k8` | `0.01417` | `0.9592` ± `0.0110` | `8.00` | `8.01` | `+7.00` | `0.016` |
| `single_k16` | `0.00861` | `0.6309` ± `0.0000` | `16.00` | `15.01` | `0` | `31.022` |
| `progressive_4_8_16_equal` | `0.01192` | `0.9497` ± `0.0066` | `8.14` | `8.15` | `+6.86` | `0.016` |
| `progressive_4_8_16_front_loaded` | `0.01245` | `0.9480` ± `0.0059` | `8.15` | `8.17` | `+6.84` | `0.016` |
| `SlowC2TrackerAlone_8conns` | `0.00000` | `0.5167` | — (8th conn) | `17.90` | `0` | `657.47` |

**Recall at equal false-positive rates (post-hoc, exploratory).** Run after the test results were known, on `3020` benign and `569` attack flows of the one C2 family. The operating points are set on the test benign flows, so they are points on each ROC curve and not a calibrated deployment result; no confidence intervals were computed.

| Method | FPR ≤ `0.001` | FPR ≤ `0.005` | FPR ≤ `0.01` | FPR ≤ `0.02` |
|---|---|---|---|---|
| Progressive 4/8/16 | `0.666` | `0.821` | `0.937` | `0.942` |
| Autoencoder, 4 only | `0.000` | `0.005` | `0.005` | `0.005` |
| Autoencoder, 8 only | `0.420` | `0.905` | `0.912` | `0.944` |
| Autoencoder, 16 only | `0.629` | `0.631` | `0.631` | `0.631` |
| One-Class SVM, 4 only | `0.000` | `0.000` | `0.005` | `0.974` |
| One-Class SVM, 8 only | `0.243` | `0.902` | `0.954` | `0.974` |

Progressive scoring leads only at the strictest limit, which allows very few benign false alarms and is therefore the least stable row. At the looser limits a single 8-packet model (autoencoder or One-Class SVM) matches or exceeds it. <!-- E:REAL -->

### 8.3 RQ3: Threshold Calibration (Fig. 3)

Table IV compares `EVT (POT/GPD)`, `split-conformal`, and `mean + 3σ` at $k = 16$ (`n_calib = 1,952`, conformal sample floor $1/(n_{\text{cal}}+1) = 0.000512$):

| Target $\alpha$ | Conformal Valid Regime? | `EVT` Achieved Benign FPR (`Boot CI`) | `Split-Conformal` Achieved FPR (`Boot CI`) | `Mean + 3σ` Achieved FPR | `EVT` C2 TPR | `Conformal` C2 TPR |
|---:|---|---|---|---|---:|---:|
| `0.0001` | `False` | `0.00042` (`[0.00000, 0.00118]`) | `0.00058` (`[0.00000, 0.00171]`) | `0.02002` | `0.7716` | `0.9911` |
| `0.0010` | `True` | `0.00092` (`[0.00020, 0.00180]`) | `0.00058` (`[0.00000, 0.00171]`) | `0.02002` | `0.9944` | `0.9911` |
| `0.0100` | `True` | `0.01084` (`[0.00825, 0.01448]`) | `0.01043` (`[0.00798, 0.01391]`) | `0.02002` | `1.0000` | `1.0000` |
| `0.0500` | `True` | `0.05388` (`[0.04663, 0.06265]`) | `0.05379` (`[0.04650, 0.06175]`) | `0.02002` | `1.0000` | `1.0000` |

### 8.4 RQ4: Cross-Domain Shift, Poisoning and Evasion (Figs. 4–7)

- **Offline Real-Feature Drift & Poisoning Replay (Fig. 4)**: Under single-device poisoning (`Real_S3_SingleDevice_Poison`) and coordinated 3/4-device aperiodic poisoning (`Real_S4_Coordinated_Poison`), unguarded `plain_adwin_retrain` inflates $\tau$ and collapses canary attack recall to `0.1043` and `0.2000`, whereas `guarded_G1_G4` rejects every poisoned window (`G2`/`G4`) and preserves `1.0000` and `1.0000` canary recall. Under an abrupt wholesale jump from `TQH-C2` HTTPS benign (`p50 = 0.0090`) to `IoT-23` UDP-heavy benign (`p50 = 0.2245 >` C2 `p50 = 0.1507`, `Real_S1_Benign_IoT23_Shift`), `plain_adwin_retrain` lowers `IoT-23` FPR to `0.0036` only by blinding C2 recall to `0.0000`, while `guarded_G1_G4` refuses those blinding updates via `G4` (`FPR = 1.0000`, `canary TPR = 1.0000`), confirming that deploying on a new IoT device class requires site-specific baseline training rather than scalar threshold shifting. <!-- E:REAL -->
- **Guard-Aware Adaptive Attacker (Fig. 6)**: Sweeping compromised device fraction `1/4..4/4`, timing regularity, and poison amplitude shows `G2` strictly blocks `< 60%` compromise (`1/4, 2/4` $\rightarrow$ inflation ratio `1.0000`), `G3` blocks periodic streams even at `4/4`, and `G4` blocks aggressive `>= 60%` inflation while bounding stealth aperiodic shifts within `eps_canary_tpr <= 0.08` to at most `1.3000` (`0` canary recall loss). <!-- E:REAL -->
- **What the guard did not do**: in every offline drift scenario (`S1`–`S5`) `guarded_G1_G4` accepted no update at all. It resisted the poisoning scenarios, but it also never adapted to the benign shifts tested, so the adaptation half of drift resilience is not demonstrated; a shifted site currently needs supervised recalibration. <!-- E:REAL -->
- **White-Box Cost-of-Evasion Curve (Fig. 7, *white-box, offline, model only*)**: Across $Q = 200$ queries on the real `INT8` models, stationary padding/timing perturbations fail to evade all three progressive `[4, 8, 16]` checkpoints simultaneously (`evaded_all_checkpoints = False`, detection probability `1.0000` at `R = 0.5` KB/s despite `482.81%` bandwidth overhead and `18.04` ms added delay; `0.9999` at `R = 200` KB/s with `84.97%` overhead). <!-- E:REAL -->
- **`SlowC2Tracker` Validation & Horizon Limits (Fig. 5)**: Validation on `D_i300_j30` selects `(min_connections = 8, cv_threshold = 0.35)`. On held-out `TQH-C2 D` test captures, it flags `16 / 16` (`1.0000`) eligible C2 host pairs (`30 s` and `300 s` cells) with `0 / 37` (`0.0000`) benign host-pair false positives, and `11 / 21` (`0.5238`) on `IoT-23` periodic benign pairs. However, `1,800 s` and `3,600 s` cells have `0` pairs reaching `8` connections inside ~1-hour captures (`0%` tracker recall), and uniform `70%` jitter lowers analytical pair recall to `0.34`. <!-- E:REAL -->

### 8.5 Linux Testbed and Resources

At 4,096 concurrent flows the kernel maps need `1.677` MiB by calculation. Median single-flow inference on a **Windows laptop, not an embedded target**, is `44.8`, `44.2` and `44.1` µs at 4, 8 and 16 packets. <!-- E:ESTIMATE -->

**Timing equivalence (virtual machine).** Kernel and capture-derived features were compared on `135` checkpoint events from `45` flows. Packet sizes and directions matched exactly. The absolute inter-arrival difference was `4.72` µs at the median and `338.89` µs at the 95th percentile, both within their bounds, but `1218.06` µs at the 99th percentile against a bound of 1,000 µs, and the largest normalized feature difference was `0.392` against 0.0500. **The pre-registered test therefore fails.** The largest differences are in the first inter-arrival gap of client-to-server packets, where the kernel records packets as almost simultaneous and the capture records them further apart; the cause has not been established. Earlier runs were further outside the bounds. <!-- E:VM -->

**Earlier live run.** A single quick run measured iperf3 throughput of `28,089` Mbit/s without and `4,472` Mbit/s with the program attached (`84`% loss), and the 256 MB resource profile could not start the engine. That run scored flows with a placeholder instead of the trained models, so its detection, latency and memory figures are withdrawn. The full pre-registered live test with the trained models has not been run, and **no live detection rate is reported**. <!-- E:VM -->

**Live poisoning demonstration (exploratory, one run).** In enforce mode at the looser calibration target, one testbed host sent known C2 flows, then many more of them, then the first ones again.

| Adaptation | Blocked before | Blocked while poisoning | Blocked after | 8-packet threshold |
|---|---|---|---|---|
| Unguarded | `4/4` | `4/32` | `0/4` | `0.044` to `0.100` |
| Guarded | `4/4` | `32/32` | `4/4` | `0.044` to `0.044` |

The guard refused each update through the cross-device gate (G2). The run does not exercise several compromised devices, the periodicity or canary gates or adaptation to legitimate drift; the unguarded rule is our own naive baseline and the probe flows are too few to estimate a detection rate. <!-- E:VM -->

### 8.6 Supplementary Offline Study

A separate offline study compares six compact supervised and unsupervised models, score fusion and an allow, throttle or block policy on chronological splits of CSE-CIC-IDS2018 [@engelen2021cicids; @liu2022cicids] and CTU-13 [@garcia2014ctu13]; results are in the repository and are not evidence about the kernel path. In 12-capture cross-validation the 8-packet AUROC ranged from `0.9948` to `0.9999`. <!-- E:REAL -->

---

## 9. Discussion

1. **Where early checkpoints help.** `36.97%` of the C2 flows end before 16 payload packets, so a single late check misses them. The gain is against that late check (`0.6309` to `0.9497`); a single check at 8 packets performs similarly, so this dataset does not show that three checkpoints are necessary. <!-- E:REAL -->
2. **Transfer needs local calibration.** Models calibrated on TQH-C2 flag `1.0000` of IoT-23 benign flows at 16 packets; that data is `72.7%` UDP, unlike the training traffic. <!-- E:REAL -->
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
