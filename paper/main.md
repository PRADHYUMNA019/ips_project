# Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks

> **Scope & Title Note (`TITLE_DECISION_PENDING`)**: Inline gateway enforcement is designed for a `systemd`-cgroup-emulated Linux network-namespace gateway using generic XDP (`ebpf/ips_engine.c`, statically compiled `V2-compile`), and **live Linux execution so far is limited to a quick, single-repetition run in a VirtualBox VM (`USER-REPORTED-VM`): the kernel path loads, drops and tracks flows, kernel-vs-offline timing equivalence fails the pre-registered bound, and the full pre-registered live detection test has not yet been run (§8.5)**. All empirical detection, calibration, delay, drift-replay, and white-box evasion results reported below are pre-registered **offline evaluations on real public packet captures** (`TQH-C2 v1.2.0 Testbed D` and `Aposemat IoT-23`, `V1 / V3-offline`), where attack traffic is strictly **unseen-by-the-model, trained on benign only**. Three scope-calibrated title revisions are provided in [docs/TITLE_DECISION.md](file:///c:/Users/Dell/finalyr_project/docs/TITLE_DECISION.md).

---

## Abstract

Gateway-level intrusion prevention in smart-home and building networks faces four simultaneous constraints: modern device and command-and-control (C2) traffic is encrypted with TLS 1.2/1.3, preventing payload inspection; inline blocking must act within the earliest packets of a flow before exfiltration completes; resource-constrained gateways cannot run heavyweight deep-learning transformers per packet; and static unsupervised anomaly thresholds degrade under benign concept drift yet become vulnerable to "boiling-frog" threshold-inflation poisoning when adapted online. Two-stage unsupervised detection with an in-network first stage already exists on programmable switches (HorusEye [@dong2023horuseye]); our narrower claim, to the best of our knowledge after the searches in `docs/NOVELTY_CHECK.md`, is the combination of early-packet checkpoints in a Linux XDP gateway with a poisoning check on threshold changes. We present a two-tier encrypted-traffic Intrusion Prevention System (IPS) prototype that couples a stateful eBPF/XDP fast path (`ebpf/ips_engine.c`, `572` lines of C, statically compiled to eBPF ELF bytecode as `V2-compile`) with a lightweight Python/ONNX Runtime slow path (`15,596` lines of Python across `ips/` and `datasets/`). The fast path tracks canonical bidirectional IPv4 5-tuples over the first $N = 16$ payload-bearing packets, emits progressive ring-buffer snapshots at checkpoints $k \in \{4, 8, 16\}$, enforces monotonic-TTL `DROP` and `BYPASS` verdicts, and fails open under overload. User space scores a masked, endpoint-free `3N+8` metadata vector (`56` features at $N = 16$) with dynamic `INT8`-quantized autoencoders (`14.82` KB at $k = 16$), calibrates tail thresholds via Peaks-Over-Threshold Extreme Value Theory (EVT) and split-conformal prediction, guards threshold updates with a four-gate poisoning-aware filter (`G1`–`G4` plus bounded step $\gamma = 1.30$), and tracks cross-connection C2 regularity via `SlowC2Tracker` (alert-only in the live engine; the drift guard is evaluated offline only). In pre-registered, capture-disjoint evaluation (**lab-emulated, one C2 family (Merlin), 4 test captures, offline**) across `11,046` real flows from `TQH-C2 Testbed D` (`Merlin HTTP/2-over-TLS`) and `1,447` real benign flows from `Aposemat IoT-23` (`5` seeds `42–46`, strictly unseen-by-the-model, trained on benign only), `Autoencoder_INT8` achieves mean AUROC of `0.9658` ($k = 4$), `0.9967` ($k = 8$), and `0.9999` ($k = 16$) on flows reaching each checkpoint, while progressive `[4, 8, 16]` early-drop raises end-to-end C2 recall from `0.6309` (`single_k16`) to `0.9497` and reduces mean C2 payload packets transmitted before verdict from `15.01` to `8.15` packets (median `0.016` s vs. `31.022` s) at `0.01192` held-out benign FPR. Two offline results limit what the design can claim. First: In a post-hoc comparison at equal false-positive rates, progressive scoring leads only at the strictest limit (`0.001`: recall `0.666` against `0.420` for the 8-packet autoencoder); at `0.01` it reaches `0.937` and an 8-packet One-Class SVM `0.954`, so it is not shown to detect more in general. Second, a One-Class SVM baseline on 4 packets reaches recall `1.0000` at `0.01755` benign FPR where the 4-packet autoencoder reaches `0.0054` at `0.01934` (looser calibration target). We openly report further negative and boundary findings: `36.97%` of real Merlin C2 flows terminate before `k = 16`, cross-domain zero-shot transfer from HTTPS-only `TQH-C2` to UDP-heavy `IoT-23` incurs `1.0000` FPR prior to site-specific calibration, `SlowC2Tracker` achieves `0%` recall on `1,800 s` and `3,600 s` beacons within ~1-hour captures, and in a quick single-run VirtualBox VM test the kernel path drops and tracks flows, but kernel-vs-offline timing equivalence fails its pre-registered bound and throughput fell `84`% (`USER-REPORTED-VM`); the full pre-registered live test has not been run, and exploratory quick runs flagged almost all of the testbed's own benign traffic, so no live detection result is claimed. <!-- E:REAL -->

---

## 1. Introduction

Smart buildings, residential IoT deployments, and small enterprise edge networks increasingly route heterogeneous sensors, smart plugs, thermostats, and cameras through a single local gateway. Across both legitimate cloud telemetry and modern adversary tooling, Transport Layer Security (TLS 1.2 and TLS 1.3) has become the default transport wrapper [@anderson2016encrypted; @hynek2024cesnet; @jeon2026tqhc2]. While encryption protects user confidentiality, it renders traditional signature-based deep-packet inspection (DPI) blind unless the gateway performs man-in-the-middle TLS termination — an operationally fragile and privacy-invasive practice rarely feasible on pinned IoT firmware.

Moving from passive network intrusion detection (NIDS) to **inline intrusion prevention (IPS)** on a local gateway introduces four tightly coupled systems and machine-learning challenges. First, an inline gateway cannot wait until a TCP connection closes to compute full-flow NetFlow summaries: packets are already traversing the wire while the flow is active, creating a fundamental tension between **early-window responsiveness** (acting at packet $k = 4$) and **statistical evidence** (waiting until packet $k = 16$) [@bernaille2006onthefly; @aceto2019mobile]. Second, per-packet user-space inspection of every encrypted flow wastes CPU cycles on benign bulk transfers; fast-path kernel offload via Linux eBPF/XDP [@hoiland2018xdp; @miano2018ebpf] can cache per-flow `BYPASS` and `DROP` decisions in the driver path, yet the BPF verifier prohibits floating-point arithmetic and restricts stack memory to `512` bytes, precluding rich neural-network inference inside the kernel itself [@bachl2021ebpfids]. Third, because novel C2 frameworks and custom exfiltration schedules lack prior attack signatures at deployment time, gateway anomaly detectors must train **strictly on benign traffic** [@mirsky2018kitsune; @meidan2018nbaiot], requiring principled extreme-tail threshold calibration so false positives do not sever legitimate IoT telemetry [@siffer2017spot; @vovk2022conformal]. Fourth, benign IoT traffic is non-stationary — firmware updates or new cloud endpoints induce **concept drift** [@gama2014survey; @yang2021cade] — yet naive online threshold recalibration exposes the detector to **adversarial threshold-inflation ("boiling-frog") poisoning**, in which a compromised device gradually injects moderately anomalous traffic until the adaptive threshold rises above real attacks [@rubinstein2009antidote].

Existing systems tackle subsets of this space in isolation (`Section 3` and `paper/related_work_matrix.csv`). In-kernel eBPF/XDP security frameworks execute static rules or supervised decision trees trained on known attack labels [@bachl2021ebpfids; @monteiro2024ebpfxdp]. Unsupervised autoencoder and frequency/graph NIDS [@mirsky2018kitsune; @fu2021whisper; @fu2023hypervision] operate passively or on multi-core DPDK servers without poisoning-resistant online threshold adaptation. Streaming EVT (`SPOT/DSPOT` [@siffer2017spot]) adapts thresholds without poisoning defenses, whereas drift detectors for supervised malware classifiers (`Transcend` [@jordaney2017transcend], `CADE` [@yang2021cade], `Transcendent` [@barbero2022transcendent]) route drifted samples to human analysts rather than autonomously guarding an unlabeled gateway threshold.

This paper designs, statically verifies, and evaluates offline on real public encrypted pcaps an integrated two-tier IPS prototype built around **four scoped contributions (`C1`–`C4`)**, each stated with its exact verification class (`V1` ran on Windows, `V2-compile` compiled to eBPF bytecode without kernel execution, `V2` pending Prompt 7 Linux runtime):

- **Contribution C1 (`INCREMENTAL` design; `V2-compile` C fast path + `V1` offline real-pcap evaluation; live kernel drop verified in a VirtualBox VM (`S6e`, `USER-REPORTED-VM`); live detection with the trained models NOT yet evaluated, see §8.5)**: A **progressive multi-checkpoint (`k = 4, 8, 16`) early-drop, late-bypass** architecture (`ebpf/ips_engine.c`, `ips/engine/engine.py`) paired with masked short-flow `INT8` autoencoders and explicit flow-level false-positive budget allocation ($\alpha = \sum_k \alpha_k$), avoiding both premature benign false positives and single-checkpoint `k = 16` blindness on short C2 flows.
- **Contribution C2 (`INCREMENTAL` defense; `V1` unit/property + real-feature offline replay)**: A four-gate **Poisoning-Aware Drift Guard (`G1`–`G4` + bounded step $\gamma = 1.30$ + health rollback)** (`ips/drift/guard.py`) that blocks single-device (`G2`), periodic (`G3`), and canary-blinding (`G4`) threshold poisoning, accompanied by an explicit characterization of its coordinated-compromise (`>= 60%` class compromise) and wholesale cross-domain failure boundaries.
- **Contribution C3 (`INCREMENTAL` two-timescale analysis; `V1` real-model evaluation)**: Offline study of Tier-1 per-flow progressive scoring combined with a Tier-2 host-pair inter-connection periodicity detector (`SlowC2Tracker`, `ips/drift/periodicity.py`) and quantifying the **white-box query-bounded ($Q = 200$) cost-of-evasion curve** (`real_evasion_cost_curve.csv`) alongside `SlowC2Tracker`'s exact observation-horizon failure on $\ge 1,800$ s beacons and `70%` uniform jitter.
- **Contribution C4 (`EMPIRICAL` evaluation & methodological rigour; `V1 / V3-offline`)**: Pre-registered, capture-disjoint offline experiments (`docs/EXPERIMENT_PLAN.md`, commit `2db779a`) across `TQH-C2 v1.2.0 Testbed D` and `Aposemat IoT-23` comparing POT/GPD `EVT` against distribution-free `split-conformal` calibration around the finite-sample floor $1/(n_{\text{cal}}+1)$, backed by `34/34` killed code mutants and C-to-Python ABI/control-flow equivalence checks.

---

## 2. Background

### 2.1 Encrypted-Traffic Metadata Without Payload Decryption
Under TLS 1.2 and TLS 1.3, application headers and payloads are encrypted after the initial handshake, and extensions such as Encrypted Client Hello (ECH) further conceal Server Name Indication (SNI). Consequently, payload-independent traffic analysis relies on Layer-4 packet payload lengths (inferred from IP `tot_len` minus IP and TCP/UDP header lengths), packet directions (`initiator -> responder` vs. `responder -> initiator`), and inter-packet arrival times (IATs) [@bernaille2006onthefly; @anderson2016encrypted; @aceto2019mobile]. Excluding IP addresses, transport ports, and static TLS fingerprints (`JA3`/`JA4` [@althouse2017ja3; @althouse2023ja4]) is critical in laboratory evaluations so models learn behavioural flow dynamics rather than testbed IP assignments.

### 2.2 Linux eBPF, XDP, and Verifier Constraints
The eXpress Data Path (XDP) executes eBPF programs at the earliest software point in the Linux networking stack [@hoiland2018xdp; @miano2018ebpf], returning `XDP_DROP` to discard malicious packets immediately or `XDP_PASS` to forward traffic to the kernel stack. Before loading, the kernel BPF verifier statically proves termination and memory safety: loops must be bounded, every packet pointer dereference must be checked against `data_end`, every BPF map lookup pointer must be `NULL`-checked, floating-point instructions are disallowed, and local stack usage cannot exceed `512` bytes. State is shared with user space through bounded `BPF_MAP_TYPE_LRU_HASH` tables and lock-free `BPF_MAP_TYPE_RINGBUF` event queues.

### 2.3 Unsupervised Autoencoders and Masked Early Sequences
An autoencoder $f_\theta = g_\phi \circ h_\psi$ maps an input vector $\mathbf{x} \in \mathbb{R}^d$ through a low-dimensional bottleneck (`3k+8 -> 32 -> 16 -> 8 -> 16 -> 32 -> 3k+8`) trained strictly on benign traffic to minimize reconstruction mean squared error (MSE) [@mirsky2018kitsune; @meidan2018nbaiot; @ruff2018deepsvdd]. When scoring early-flow prefixes of variable length $v \le k$ padded with zeros to fixed length $k$, unmasked MSE divides total error by $3k + 8$, artificially distorting anomaly scores on short flows (`BUG-01`). Applying a binary validity mask $\mathbf{m}(v) \in \{0, 1\}^{3k+8}$ over active packet slots `< v` ensures scale-consistent scoring across flow lengths.

### 2.4 Extreme Value Theory (POT/GPD) vs. Split-Conformal Calibration
Setting anomaly thresholds via $\mu + 3\sigma$ assumes Gaussian reconstruction errors and routinely miscalibrates heavy-tailed distributions. Peaks-Over-Threshold (POT) Extreme Value Theory [@siffer2017spot] models score exceedances $Y = S - u \mid S > u$ above a high benign quantile $u$ ($q_{0.90}$) with a Generalized Pareto Distribution (GPD), enabling parametric extrapolation to small target false-positive rates $\alpha \ll 1/n_{\text{cal}}$. Conversely, split-conformal calibration [@vovk2022conformal; @angelopoulos2021conformal] selects the empirical order statistic $k^* = \lceil (n_{\text{cal}} + 1)(1 - \alpha) \rceil$ on a held-out benign calibration set of size $n_{\text{cal}}$, guaranteeing $\Pr(S_{\text{new}} > \hat{\tau}_\alpha) \le \alpha$ for exchangeable benign flows without distributional assumptions — **provided $\alpha \ge 1/(n_{\text{cal}} + 1)$**.

### 2.5 Concept Drift and Adversarial Poisoning
In streaming deployments, legitimate distribution changes $P_t(\mathbf{X}) \neq P_0(\mathbf{X})$ degrade fixed thresholds [@bifet2007adwin; @gama2014survey]. Change detectors such as `ADWIN` [@bifet2007adwin] identify shifts in score streams, but cannot distinguish benign firmware updates from adversarial chaff injected to shift adaptive thresholds upward [@rubinstein2009antidote].

---

## 3. Related Work

Table I (condensed from the comparison in `paper/related_work_matrix.csv`) positions our prototype relative to verified prior literature across five research threads.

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
| **This Prototype (`p10-complete`)** | `V2-compile` | Yes | Yes | Yes (`G1–G4`) | Yes (`G2–G4`) | Yes (`[4, 8, 16]`) |

**In-Kernel eBPF/XDP Intrusion Detection and Data-Plane ML.** Høiland-Jørgensen et al. [@hoiland2018xdp] and Miano et al. [@miano2018ebpf] established XDP/eBPF for high-speed packet filtering and stateful network functions. Bachl et al. [@bachl2021ebpfids] translated supervised decision trees into eBPF bytecode for per-packet flow classification, and Monteiro and Sousa [@monteiro2024ebpfxdp] (`eBPF-LAIN`) offloaded supervised Random Forest port-scan detection to XDP. At datacenter hardware scale, `FlowLens` [@barradas2021flowlens] and `N3IC` [@siracusano2022n3ic] push quantized feature extraction or Binary Neural Networks into P4 switches and FPGA SmartNICs. Unlike supervised in-kernel trees or SmartNIC hardware, our design keeps the XDP fast path strictly stateful-yet-simple (canonical 5-tuple tracking, progressive ring-buffer emission, and verdict caching) while delegating benign-only `INT8` neural reconstruction and tail calibration to user space.

**Closest Systems.** HorusEye [@dong2023horuseye] is the nearest prior design: an unsupervised Isolation Forest, converted to match rules, filters IoT traffic in a programmable switch and a deeper model on the control plane rechecks what it flags. CyberSentinel [@mittal2024cybersentinel] distils autoencoders into an Isolation Forest to run the whole detector in the switch. Tolay [@tolay2026edge] proposes an explainable eBPF/XDP mitigation framework for the IoT edge and reports no experiments. Wu et al. [@wu2026embedded] pair XDP filtering with an Isolation Forest over flow features for DDoS detection on a Raspberry Pi. We therefore do not claim two-tier, unsupervised, or XDP-based anomaly detection as new. What differs here is scoring at successive early packet counts in a software gateway and testing threshold updates against poisoning; the latter is evaluated only offline and in simulation. These descriptions rest on the published abstracts and pages, and no head-to-head comparison with these systems was run.

**Encrypted-Traffic Classification and C2 Beacon Detection.** Bernaille et al. [@bernaille2006onthefly] pioneered early-packet (`k = 4–5`) traffic identification, later extended with CNN/RNN and mobile deep-learning classifiers by Lopez-Martin et al. [@lopezmartin2017iot] and Aceto et al. [@aceto2019mobile]. Anderson and McGrew [@anderson2016encrypted] combined TLS handshake metadata with contextual DNS/HTTP flows, while `ET-BERT` [@lin2022etbert] pre-trains large datagram transformers unsuitable for constrained gateways. For encrypted anomaly and C2 detection, `Whisper` [@fu2021whisper] encodes packet-length/timing sequences in the frequency domain on DPDK servers, `HyperVision` [@fu2023hypervision] builds unsupervised flow-interaction graphs, and `BotFinder` [@tegeler2012botfinder] and `Disclosure` [@bilge2012disclosure] detect periodic C2 beacons offline from NetFlow records. Industry TLS fingerprinting (`JA3` [@althouse2017ja3], `JA4+` [@althouse2023ja4]) identifies client TLS stacks but is brittle when implants share standard OS/Go TLS libraries (`Testbeds B/D` in `TQH-C2` [@jeon2026tqhc2]).

**Autoencoder and Lightweight IoT IDS.** `Kitsune` [@mirsky2018kitsune] runs ensembles of small autoencoders over damped incremental statistics on a Raspberry Pi in passive tap mode, and `N-BaIoT` [@meidan2018nbaiot] trains per-device deep autoencoders on IoT botnet traffic; Soe et al. [@soe2020lightweight] apply gain-ratio feature selection for supervised Raspberry-Pi IDS, and `Deep SVDD` [@ruff2018deepsvdd] formulates one-class neural anomaly scoring. None of these couple progressive XDP early-drop/late-bypass caching with poisoning-aware drift adaptation.

**Streaming Calibration, Concept Drift, and Poisoning Defenses.** Siffer et al. [@siffer2017spot] (`SPOT`/`DSPOT`) introduced POT/GPD streaming threshold calibration with moving-average drift tracking, but `DSPOT` adapts unconditionally on unverified stream tails. In malware classification, `Transcend` [@jordaney2017transcend], `CADE` [@yang2021cade], and `Transcendent` [@barbero2022transcendent] use conformal evaluation or contrastive autoencoders to flag drifting test inputs for *human analyst labelling*, whereas Rubinstein et al. [@rubinstein2009antidote] (`ANTIDOTE`) analyzed "boiling-frog" poisoning of backbone PCA anomaly detectors and proposed offline robust PCA. Our `PoisoningAwareDriftGuard` screens threshold changes on multi-device IoT gateways without human labels by combining persistence (`G1`), cross-device class quorum (`G2`), C2 periodicity rejection (`G3`), and shadow anchor/canary validation (`G4`).

**Datasets.** Legacy `CICIDS2017` [@sharafaldin2018cicids] relies largely on unencrypted or synthetic enterprise attacks. We evaluate offline on two real CC BY 4.0 packet-capture datasets: `Aposemat IoT-23` [@garcia2020iot23] benign hardware captures (`Hue`, `Echo`, `Somfy`) and the recently released `TQH-C2 v1.2.0` [@jeon2026tqhc2] controlled encrypted C2 benchmark (`Testbed D`, Merlin HTTP/2-over-TLS), alongside schema and drift-mode support for `CESNET-TLS-Year22` [@hynek2024cesnet].

---

## 4. Threat Model

**Protected System.** An inline gateway sits between a local smart-system subnet (`12` emulated IoT devices across `4` classes in `configs/devices.yaml`: `4` sensors, `3` smart plugs, `3` thermostats, `2` cameras) and upstream WAN services. Traffic between devices and external endpoints is encrypted over IPv4 TCP/TLS (ports `443`, `8443`, `8883`) alongside routine UDP control protocols (DNS, NTP). The defender has **zero access** to TLS private keys or plaintext payloads and trains anomaly detectors exclusively on clean benign captures (`is_attack == 0`).

**Adversary Capabilities.** We consider three concrete threat capabilities:
1. *Encrypted Slow-C2 Beaconing and Exfiltration*: One or more internal hosts run an encrypted C2 implant (such as Merlin over HTTP/2-TLS in `TQH-C2 D` [@jeon2026tqhc2]) with configurable beacon intervals (`30 s` to `3,600 s`) and random timing jitter (`0%` to `70%`), or exfiltrate data over TLS connections.
2. *White-Box Feature-Space Evasion (`C3`)*: A white-box adversary knows the exact `3N+8` feature formulas, checkpoint indices `[4, 8, 16]`, `INT8` autoencoder weights, calibrated thresholds $\tau_k$, and `SlowC2Tracker` parameters, and spends up to $Q = 200$ oracle queries adjusting payload chunk sizes, padding bytes, direction alternation, and inter-packet delays subject to retaining a minimum exfiltration goodput $R$ (KB/s).
3. *Adaptive Threshold-Inflation Poisoning (`C2`)*: A compromised IoT device (`Scenario S3`, `1/4` class devices) or a coordinated subset of compromised devices (`Scenario S4`, $m/4$ devices) injects crafted traffic over consecutive windows to trigger `ADWIN` and inflate the gateway's anomaly threshold $\tau$.

**Assumptions and Out-of-Scope Threats.** We assume the initial benign training and calibration captures are uncontaminated (contamination sensitivity is studied separately in `ips/eval/contamination.py`), gateway kernel/root integrity is intact, and endpoints use static LAN IPv4 assignments (`configs/devices.yaml`) for `G2` class mapping. Explicitly out of scope (`docs/spec.md`, `docs/LIMITATIONS.md`) are QUIC/HTTP3 connection migration, IPv6 fast-path tables, single-packet UDP/TCP exploits that complete before `k = 4` payload packets, post-`k=16` payload switching after benign handshake replay, and compromise of the gateway OS itself.

---

## 5. System Design

### 5.1 Two-Tier Progressive Fast/Slow Path (`C1`)
`paper/figures/diagram_1_two_tier_architecture.png` and `paper/figures/diagram_2_progressive_checkpoints.png` illustrate packet processing across `ebpf/ips_engine.c` (`SCHEMA_VERSION = 4`) and `ips/engine/engine.py`:
1. **Canonical Bidirectional Key & Verdict Cache**: For every IPv4 TCP/UDP packet (after Ethernet, variable IPv4 `ihl`, non-initial fragment `frag_off & 0x1FFF`, and variable TCP `doff` bounds checks against `data_end`), XDP constructs a symmetric `struct flow_key` (`16` B) ordering `(saddr, sport)` and `(daddr, dport)` numerically so both directions share one `verdict_map` (`BPF_MAP_TYPE_LRU_HASH`, `4,096` entries) and `flow_state` record. Active `VERDICT_DROP` (`2`) returns `XDP_DROP` immediately; active `VERDICT_BYPASS` (`1`) returns `XDP_PASS` without further tracking; expired entries (`now_ns >= expiry_ns`) are deleted lazily.
2. **Tier-0 Per-Source SYN Token Bucket**: Pure TCP SYNs (`syn && !ack`) pass through a fixed-point (`tokens * 1000`) per-source token bucket (`tier0_map`, rate `50/s`, burst `100`, block TTL `30 s`) to absorb volumetric handshake floods before `flow_state` insertion.
3. **Lifecycle Reset & Per-CPU Scratch Allocation**: Existing `flow_state` entries reset cleanly when a new pure SYN arrives after `FIN/RST` (`flags_seen & 0x05`) or payload (`valid_len > 0`), or when idle time exceeds `FLOW_IDLE_NS` (`120 s`), matching `ips/offline/pcap_to_flows.py` (`BUG-07`, `P9.3`). To respect the `512` B BPF stack limit (`struct flow_record` is `232` B at `N = 16`), new records are zero-initialized inside a 1-element `BPF_PERCPU_ARRAY` (`scratch_map`).
4. **Progressive Checkpoint Emission & Fail-Open Shedding**: Payload length is computed from IP/L4 headers (`ip_tot_len - ip_hdr_len - l4_hdr_len`). When `valid_len` reaches `CKPT_0 = 4`, `CKPT_1 = 8`, or `CKPT_2 = 16` with the corresponding bit in `emitted_mask` unset:
   - If `cfg->shed == 1` (set by the 1 Hz user-space watchdog when lag `> 500 ms` or ring-buffer drops `> 100/s`), XDP increments `ckpt_skipped_shed`, leaves `emitted_mask` unset for later retry, and returns `XDP_PASS`.
   - Otherwise XDP reserves `struct early_flow_event` (`224` B) on `events` (`64` KiB ring buffer), copies early arrays via `#pragma unroll` loops, calls `ringbuf_submit`, and sets `rec->emitted_mask |= (1U << ckpt_hit)` **strictly after submit** (Prompt-6 invariant).
5. **User-Space Early-Drop, Late-Bypass & Defensive Deduplication**: `IPSEngine` validates `schema_version == 4` (raising `SchemaVersionMismatchError` on unsupported versions), deduplicates `(flow_key, first_ts_ns, checkpoint_idx)` tuples in an LRU cache, scores checkpoint `k`, and writes `VERDICT_DROP` (`TTL = 60 s`) at the *first* checkpoint exceeding $\tau_k$ (**sticky DROP**: later queued checkpoints cannot downgrade an active `DROP`), or writes `VERDICT_BYPASS` (`TTL = 300 s`) only at the final checkpoint `k = 16` when all checkpoints pass.

### 5.2 Shared `3N+8` Feature Representation & Masked Scoring
`ips/features.py` (`FEATURE_SCHEMA_VERSION = 2`) maps the first $v = \min(\text{raw\_valid\_len}, k)$ payload packets into $3k + 8$ bounded `float32` features:
- `size_0..size_{k-1}`: $\min(1500, \text{bytes}_i) / 1500 \in [0, 1]$;
- `dir_0..dir_{k-1}`: $0$ (LAN initiator $\to$ WAN) or $1$ (WAN responder $\to$ LAN);
- `log_iat_0..log_iat_{k-2}`: $\min(1.5, \log_{10}(1 + \Delta t_{i,\mu s}) / 7.0) \in [0, 1.5]$ (`P9.2` scaling preventing timing variance from dominating size/direction reconstruction);
- `9` bounded aggregates (`bytes_up`, `bytes_down`, `pkts_up`, `pkts_down`, `frac_upstream`, `mean_log_iat`, `std_log_iat`, `first_payload_size`, `valid_len`).
Both training and `INT8` ONNX scoring multiply per-dimension squared errors by `build_valid_mask_matrix(X)` so inactive padded indices $[v, k)$ contribute zero gradient and zero score error.

### 5.3 Multi-Checkpoint Budget Allocation & Tail Calibration
To target an overall flow-level false-positive budget $\alpha \in \{0.0010, 0.0100\}$ across $K = 3$ progressive checkpoints, `allocate_checkpoint_alpha_budget` supports `equal` ($\alpha_k = \alpha / 3$) and `front_loaded` ($0.5\alpha, 0.3\alpha, 0.2\alpha$) spending, calibrated on held-out benign calibration scores via POT/GPD `EVT` (`fit_evt_threshold`) or `compute_split_conformal_threshold`.

### 5.4 Poisoning-Aware Drift Guard (`G1–G4`) & `SlowC2Tracker` (`C2, C3`)
When `ADWIN` or `PageHinkley` triggers on per-class score streams (`ips/drift/guard.py`, `paper/figures/diagram_3_drift_guard_g1_g4.png`), candidate threshold recalibration on the quarantine buffer must pass four sequential gates:
- **G1 (Persistence)**: Drift persists for $\ge 2$ consecutive windows;
- **G2 (Cross-Device Quorum)**: At least $\lceil 0.60 \times K_{\text{class}} \rceil$ distinct devices ($K_{\text{class}} \ge 3$) simultaneously exceed $\mu_{\text{anchor}} + 2\sigma_{\text{anchor}}$;
- **G3 (Non-Periodicity)**: Drifting inter-arrival intervals are not periodic (`CV > 0.30` and spectral peak ratio $< 3.5$);
- **G4 (Shadow Anchor & Canary Validation)**: Candidate $\tau_{\text{cand}}$ keeps anchor benign FPR $\le \alpha + 0.02$ and frozen DEV-canary TPR loss $\le 0.08$.
Accepted updates are clipped to $[\tau_{\text{old}} / 1.30, \tau_{\text{old}} \times 1.30]$ and automatically rolled back by `check_post_update_health` if post-swap alert rate exceeds `0.35`. Complementing per-flow scoring, `SlowC2Tracker` (`ips/drift/periodicity.py`) records `(src_ip, dst_ip, dst_port)` connection timestamps (`max_history = 64`) and flags host pairs with $\ge 8$ connections exhibiting `CV <= 0.35` or FFT peak ratio $\ge 3.5$ (with `CV <= 0.55`).

**What runs live.** In the inline engine the tracker only raises alerts and never writes a verdict, and it sees only flows that reach `k = 4`. The drift guard (`G1–G4`) is **not** connected to the inline engine: live thresholds are fixed, and all guard results in this paper are offline replays.

---

## 6. Implementation & Verification Status

The prototype comprises `572` lines of kernel C (`ebpf/ips_engine.c`, `ebpf/xdp_v1.c`, and auto-generated `ebpf/generated_constants.h` produced from `configs/system.yaml` by `ips/engine/schema.py`) and `15,596` lines of Python across `ips/` and `datasets/`, pinned on Python `3.12.3` (`PyTorch 2.15.0`, `ONNX Runtime 1.31.1`, `scikit-learn 1.6.1`, `dpkt 1.9.8`, `river 0.26.1`). Exported dynamic-`QInt8` ONNX checkpoint models (`artifacts/models_v1/`) occupy `12.43` KB ($k = 4$), `13.23` KB ($k = 8$), and `14.82` KB ($k = 16$).

We enforce strict separation across verification classes:
- **V1 (Executed on Windows 11 host)**: `159` automated unit, regression, and `Hypothesis` property/fuzz tests (`0` `ruff`/`mypy`/`vulture` issues, `84%` core branch+line coverage, `34/34` adversarial mutants killed in `audit/mutation_runner.py`), plus all offline public-pcap experiments.
- **V2-compile (Static C/eBPF verification, NOT kernel execution)**: `ebpf/ips_engine.c` and `ebpf/xdp_v1.c` compile cleanly to eBPF little-endian ELF objects (`57,760` B and `13,288` B) via `zig cc -target bpfel-freestanding -O2 -g -Wall -Wextra -Wsign-compare` with **`0` warnings** (`docs/KERNEL_STATIC_CHECKS.md`), pass byte-exact C-vs-`ctypes` struct layout verification (`ips/engine/c_struct_parser.py`) and 9 static BPF source guards (`ips/engine/bpf_source_checker.py`), and match `MockBPFBackend` across 50 randomized multi-flow packet traces (`ips/engine/c_control_flow_model.py`).
- **V2 / V3-inline (`USER-REPORTED-VM`, Ubuntu VM under VirtualBox, kernel `7.0.0-48-generic`, generic/SKB XDP on veth)**: `ebpf/ips_engine.c` loads and runs (`S4` attach, `S6e` kernel drop, `S6c` flow lifecycle PASS); a quick live pack (`E1–E8`, `docs/VM_E1_E8_RESULTS_2026-12-22.md`, one repetition) measured the inline path. Kernel-vs-offline timing equivalence (`S6`) **FAILS** the pre-registered bound (`docs/S6_DIAGNOSIS.md` §6).

---

## 7. Experimental Methodology

### 7.1 Pre-Registration & Capture-Disjoint Datasets
In accordance with our pre-registration protocol, `docs/EXPERIMENT_PLAN.md` (`v1.0`, commit `2db779a`) was frozen in git **prior** to downloading `TQH-C2_pcap_D_merlin_h2.zip` (`1.70` GiB, SHA-256 verified against `SHA256SUMS_v120.txt`) or accessing any test split; every read of a held-out test table executes through `ips.data.build_splits.load_test_split` and is recorded in `TEST_ACCESS.log`.
- **`TQH-C2 v1.2.0 Testbed D` (`CC BY 4.0` [@jeon2026tqhc2])**: `12` independent Docker-bridge pcaps (`4` beacon intervals `{30, 300, 1800, 3600}` s $\times$ `3` jitters `{0, 30, 70}%`) streamed via `datasets/extract_real_flows_p10.py` (`flow_idle_s = 120` s), conserving all `1,212,723` raw Ethernet frames and yielding `11,046` TCP/UDP flows (`1,964` Merlin HTTP/2-over-TLS C2, `9,082` benign, **`100.0%` exact 5-tuple + timestamp join, `0` unmatched**). Captures are partitioned **strictly by capture (`0` capture overlap)**: `4` `train` captures (`3,027` benign flows; C2 discarded), `3` `calibration` captures (`2,511` benign flows; C2 discarded), `1` `validation` capture (`D_i300_j30`, `524` benign flows), and `4` held-out `test` captures (`D_i30_j70`, `D_i300_j70`, `D_i1800_j30`, `D_i3600_j0`: `3,020` benign + `569` unseen C2 flows).
- **`Aposemat IoT-23` Benign Hardware Captures (`CC BY 4.0` [@garcia2020iot23])**: All `3` real-hardware benign captures in IoT-23 (`CTU-Honeypot-Capture-4-1` Philips Hue, `5-1` Amazon Echo, `7-1` Somfy Doorlock; `8` pcaps, `1,447` benign flows) used for zero-shot cross-domain FPR and multi-window drift replay.
- **`CESNET-TLS-Year22` (`CC BY 4.0` [@hynek2024cesnet])**: Live Zenodo `10608607` API inspection confirmed only a single `28.40` GiB archive exists (`> 3` GiB host cap); `datasets/download_cesnet.py` is provided size-checked and deferred to the Linux VM.
- **Emulated Inline Testbed (`scripts/topology.sh`, `scripts/verify_linux.sh`)**: `12` IoT device namespaces + gateway + WAN server with `systemd` cgroup profiles S/M/L — executed once in quick mode on an Ubuntu VM (`USER-REPORTED-VM`; profile S, `256` MB, could not start the BCC engine; see §8.5).

### 7.2 Baselines, Ablations, Seeds & Uncertainty
All stochastic models run across **`5` independent seeds (`42, 43, 44, 45, 46`)** (`OMP_NUM_THREADS=4`, `torch.set_num_threads(4)`). Against `Autoencoder_INT8` and `Autoencoder_FP32`, we evaluate five baselines on identical splits and features (`IsolationForest`, `OneClassSVM`, `PacketSizeStatsThreshold`, `SlowC2TrackerAlone`, `RandomScorer`) and four ablations (`ablation_no_mask`, `ablation_no_log_iat_norm`, `single_k{4,8,16}` vs. `progressive_[4,8,16]`, and `no_evt` conformal/`3σ`). Achieved benign FPR uncertainty is reported via **`B = 1,000` capture-level cluster bootstrap 95% CIs** supplemented by exact Clopper-Pearson intervals.

---

## 8. Results

### 8.1 RQ1: Early-Window Encrypted Slow-C2 Detection (`demo/evidence/real/results_main.csv`, Fig. 1)

Table II reports 5-seed detection and false-positive performance on held-out `TQH-C2 D` test captures (`reach_k` subset) and zero-shot cross-domain benign FPR on `IoT-23` (`paper/figures/fig1_real_roc_pr_checkpoints.png`).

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

At $k = 4$, `Autoencoder_INT8` achieves `AUROC = 0.9658` yet yields only `TPR = 0.0054` at $\alpha = 0.0100$ — **we hypothesize (unproven)** that initial TLS handshake payload sizes overlap the upper benign tail — whereas by $k = 8$ (HTTP/2 settings and first encrypted polling exchange), recall jumps to `0.9852` at `achieved FPR = 0.01417`, and reaches `1.0000` (`0.9944` at $\alpha = 0.0010$) on flows reaching $k = 16$. Dynamic `INT8` quantization matches `FP32` (`0.9999` vs. `0.9999`). Across ablations (`demo/evidence/real/results_ablation.csv`), removing `log_iat` `/ 7.0` scaling (`ablation_no_log_iat_norm`) cuts $k = 8$ `TPR@0.0100` from `0.9856` to `0.4830`, and removing `build_valid_mask_matrix` (`ablation_no_mask`) drops $k = 4$ `AUROC` from `0.9667` to `0.8544`. <!-- E:REAL -->

### 8.2 RQ2: Progressive `[4, 8, 16]` Packet & Delay Savings (`results_delay.csv`, Fig. 2)

Raw pcap auditing (`docs/DATASET_AUDIT.md`) revealed a critical structural property of Merlin HTTP/2-over-TLS C2: while `97.76%` and `97.71%` of C2 flows reach `k = 4` and `k = 8` payload packets in `15.6` ms median, **only `63.03%` (`1,238 / 1,964`) reach `k = 16` payload packets** (`36.97%` terminate at `14–15` payload packets because roughly half of all TCP frames are zero-payload ACKs). Table III (`paper/figures/fig2_real_progressive_delay_pareto.png`) shows the impact on end-to-end C2 detection and packet leakage across all `3,589` held-out test flows at target $\alpha = 0.0100$:

| Scheme ($\alpha = 0.0100$) | Achieved Benign FPR | End-to-End C2 TPR (Mean ± SD) | Mean Verdict Packet (Detected C2) | Mean C2 Payload Packets Leaked | Packets Saved vs. `single_k16` | Median Detected C2 TTV (s) |
|---|---:|---|---:|---:|---:|---:|
| `single_k4` | `0.01934` | `0.0053` ± `0.0000` | `4.00` | `17.83` | `-2.83` | `0.016` |
| `single_k8` | `0.01417` | `0.9592` ± `0.0110` | `8.00` | `8.01` | `+7.00` | `0.016` |
| `single_k16` | `0.00861` | `0.6309` ± `0.0000` | `16.00` | `15.01` | `0` | `31.022` |
| `progressive_4_8_16_equal` | `0.01192` | `0.9497` ± `0.0066` | `8.14` | `8.15` | `+6.86` | `0.016` |
| `progressive_4_8_16_front_loaded` | `0.01245` | `0.9480` ± `0.0059` | `8.15` | `8.17` | `+6.84` | `0.016` |
| `SlowC2TrackerAlone_8conns` | `0.00000` | `0.5167` | — (8th conn) | `17.90` | `0` | `657.47` |

**Recall at equal false-positive rates (post-hoc, exploratory; `results/exploratory/matched_fpr.json`).** Run after the test results were known, on `3020` benign and `569` attack flows of the one C2 family. The operating points are set on the test benign flows, so they are points on each ROC curve and not a calibrated deployment result; no confidence intervals were computed.

| Method | FPR ≤ `0.001` | FPR ≤ `0.005` | FPR ≤ `0.01` | FPR ≤ `0.02` |
|---|---|---|---|---|
| Progressive 4/8/16 | `0.666` | `0.821` | `0.937` | `0.942` |
| Autoencoder, 4 only | `0.000` | `0.005` | `0.005` | `0.005` |
| Autoencoder, 8 only | `0.420` | `0.905` | `0.912` | `0.944` |
| Autoencoder, 16 only | `0.629` | `0.631` | `0.631` | `0.631` |
| One-Class SVM, 4 only | `0.000` | `0.000` | `0.005` | `0.974` |
| One-Class SVM, 8 only | `0.243` | `0.902` | `0.954` | `0.974` |

Progressive scoring leads only at the strictest limit, which allows very few benign false alarms and is therefore the least stable row. At the looser limits a single 8-packet model (autoencoder or One-Class SVM) matches or exceeds it. <!-- E:REAL -->

### 8.3 RQ3: Threshold Calibration (`results_threshold_calibration.csv`, Fig. 3)

Table IV (`paper/figures/fig3_real_threshold_calibration.png`) compares `EVT (POT/GPD)`, `split-conformal`, and `mean + 3σ` at $k = 16$ (`n_calib = 1,952`, conformal sample floor $1/(n_{\text{cal}}+1) = 0.000512$):

| Target $\alpha$ | Conformal Valid Regime? | `EVT` Achieved Benign FPR (`Boot CI`) | `Split-Conformal` Achieved FPR (`Boot CI`) | `Mean + 3σ` Achieved FPR | `EVT` C2 TPR | `Conformal` C2 TPR |
|---:|---|---|---|---|---:|---:|
| `0.0001` | `False` | `0.00042` (`[0.00000, 0.00118]`) | `0.00058` (`[0.00000, 0.00171]`) | `0.02002` | `0.7716` | `0.9911` |
| `0.0010` | `True` | `0.00092` (`[0.00020, 0.00180]`) | `0.00058` (`[0.00000, 0.00171]`) | `0.02002` | `0.9944` | `0.9911` |
| `0.0100` | `True` | `0.01084` (`[0.00825, 0.01448]`) | `0.01043` (`[0.00798, 0.01391]`) | `0.02002` | `1.0000` | `1.0000` |
| `0.0500` | `True` | `0.05388` (`[0.04663, 0.06265]`) | `0.05379` (`[0.04650, 0.06175]`) | `0.02002` | `1.0000` | `1.0000` |

### 8.4 RQ4 & Phase 5 Studies: Cross-Domain Shift, Poisoning Replay & White-Box Evasion (Figs. 4–7)

- **Offline Real-Feature Drift & Poisoning Replay (`results_drift_replay.csv`, Fig. 4 `paper/figures/fig4_real_cross_domain_and_drift_replay.png`)**: Under single-device poisoning (`Real_S3_SingleDevice_Poison`) and coordinated 3/4-device aperiodic poisoning (`Real_S4_Coordinated_Poison`), unguarded `plain_adwin_retrain` inflates $\tau$ and collapses canary attack recall to `0.1043` and `0.2000`, whereas `guarded_G1_G4` rejects every poisoned window (`G2`/`G4`) and preserves `1.0000` and `1.0000` canary recall. Under an abrupt wholesale jump from `TQH-C2` HTTPS benign (`p50 = 0.0090`) to `IoT-23` UDP-heavy benign (`p50 = 0.2245 >` C2 `p50 = 0.1507`, `Real_S1_Benign_IoT23_Shift`), `plain_adwin_retrain` lowers `IoT-23` FPR to `0.0036` only by blinding C2 recall to `0.0000`, while `guarded_G1_G4` refuses those blinding updates via `G4` (`FPR = 1.0000`, `canary TPR = 1.0000`), confirming that deploying on a new IoT device class requires site-specific baseline training rather than scalar threshold shifting. <!-- E:REAL -->
- **Guard-Aware Adaptive Attacker (`adaptive_poisoning_study.csv`, Fig. 6 `paper/figures/fig_p5_adaptive_guard.png`)**: Sweeping compromised device fraction `1/4..4/4`, timing regularity, and poison amplitude shows `G2` strictly blocks `< 60%` compromise (`1/4, 2/4` $\rightarrow$ inflation ratio `1.0000`), `G3` blocks periodic streams even at `4/4`, and `G4` blocks aggressive `>= 60%` inflation while bounding stealth aperiodic shifts within `eps_canary_tpr <= 0.08` to at most `1.3000` (`0` canary recall loss). <!-- E:REAL -->
- **What the guard did not do**: in every offline drift scenario (`S1`–`S5`) `guarded_G1_G4` accepted no update at all. It resisted the poisoning scenarios, but it also never adapted to the benign shifts tested, so the adaptation half of drift resilience is not demonstrated; a shifted site currently needs supervised recalibration (`scripts/calibrate_site.py`, exploratory). <!-- E:REAL -->
- **White-Box Cost-of-Evasion Curve (`real_evasion_cost_curve.csv`, Fig. 7 `paper/figures/fig_p5_real_evasion_curve.png`, *white-box, offline, model only*)**: Across $Q = 200$ queries on the real `INT8` models, stationary padding/timing perturbations fail to evade all three progressive `[4, 8, 16]` checkpoints simultaneously (`evaded_all_checkpoints = False`, detection probability `1.0000` at `R = 0.5` KB/s despite `482.81%` bandwidth overhead and `18.04` ms added delay; `0.9999` at `R = 200` KB/s with `84.97%` overhead). <!-- E:REAL -->
- **`SlowC2Tracker` Validation & Horizon Limits (`slow_c2_tracker_study.csv`, Fig. 5 `paper/figures/fig5_real_interval_jitter_breakdown.png`)**: Validation on `D_i300_j30` selects `(min_connections = 8, cv_threshold = 0.35)`. On held-out `TQH-C2 D` test captures, it flags `16 / 16` (`1.0000`) eligible C2 host pairs (`30 s` and `300 s` cells) with `0 / 37` (`0.0000`) benign host-pair false positives, and `11 / 21` (`0.5238`) on `IoT-23` periodic benign pairs. However, `1,800 s` and `3,600 s` cells have `0` pairs reaching `8` connections inside ~1-hour captures (`0%` tracker recall), and uniform `70%` jitter lowers analytical pair recall to `0.34`. <!-- E:REAL -->

### 8.5 Inline Linux Testbed & Resource Measurements (`USER-REPORTED-VM`, `docs/VM_E1_E8_RESULTS_2026-12-22.md`, `docs/RESOURCE_MODEL.md`)

Analytical struct verification (`docs/RESOURCE_MODEL.md`) shows total kernel BPF map memory at default `N = 4,096` concurrent flows is **`1.677` MiB** (`flow_record = 232` B, `early_flow_event = 224` B). Single-flow `INT8` ONNX inference on the **Windows laptop, not an embedded target**, measures `44.8` µs ($k=4$), `44.2` µs ($k=8$), and `44.1` µs ($k=16$) median latency (a formula-estimated `~198.5` µs and `~1,511` events/s at `30%` of one Cortex-A72 core). <!-- E:ESTIMATE -->

The inline numbers come from **one `--quick` repetition** on an Ubuntu VM under VirtualBox (host CPU i5-1235U) on veth interfaces, with a 12-device lab-emulated fleet at time-scale 0.02. They are not embedded-hardware results.

**Defect found after that run.** The engine looked only for a model card that is not committed to the repository, loaded no ONNX model and scored every flow with a built-in placeholder at threshold `0.25`. The live detection, false-positive, inference-latency, time-to-verdict and memory figures from that run therefore say nothing about the trained autoencoders and are **withdrawn**. The engine now loads the frozen models and refuses to run without them.

| Measurement still valid (`USER-REPORTED-VM`) | Result |
|---|---|
| Kernel attach, drop and flow lifecycle (`S4`, `S6e`, `S6c`) | PASS |
| `iperf3` receiver throughput, XDP detached vs engine attached (engine running the placeholder scorer) | `28,089` vs `4,472` Mbit/s (`84`% loss) |
| Profile S (`30%` CPU, `256` MB) | Engine did not start: `could not open bpf map: events, error: Cannot allocate memory` |

Live detection is to be measured by the tests pre-registered in `docs/PREREG_LIVE_DETECTION.md`: benign fleet, replay of held-out test flows with a live-versus-offline comparison, attack scripts, a SYN flood against Tier-0, a slow beacon against Tier-2, and a `XDP_PASS` throughput baseline. **No result from them is reported here.** Two additions made after pre-registration are exploratory: live threshold adaptation (`--adapt`, off by default), demonstrated once below, and site recalibration of thresholds from benign testbed traffic, which has not been evaluated. <!-- E:REAL -->

**Live poisoning demonstration (exploratory, `USER-REPORTED-VM`, one run, `results/demo_poisoning/`).** One host in the network-namespace testbed sent known C2 flows, then many more of them, then the first ones again, with the gateway in enforce mode and the looser calibration target.

| Adaptation | Blocked before | Blocked while poisoning | Blocked after | 8-packet threshold |
|---|---|---|---|---|
| Unguarded | `4/4` | `4/32` | `0/4` | `0.044` to `0.100` |
| Guarded | `4/4` | `32/32` | `4/4` | `0.044` to `0.044` |

The guard refused each update through the cross-device check (`G2`), because no other device in the class showed the shift. The run does not exercise several compromised devices, the periodicity or canary checks (no canary file was supplied), or adaptation to legitimate drift. The unguarded baseline is our own naive recalibration rule, and the few probe flows are too few to estimate a detection rate. <!-- E:REAL -->

### 8.6 Track B Synopsis-Complete Offline Evaluation (`OFFLINE / SIMULATED`, Not eBPF Evidence)

To fulfill the approved synopsis and Review-1 commitments alongside Track A (`docs/SCOPE_AND_TRACKS.md`), we evaluate six compact models (`RandomForest`, `LinearSVC`, `HoeffdingTree`, `SmallNN_INT8`, `IsolationForest`, `Autoencoder_INT8`) plus validation-fitted calibrated risk fusion and an `ALLOW` / `THROTTLE` / `BLOCK` token-bucket policy engine on chronological splits of `CSE-CIC-IDS2018` (`core5` S3 subset, cleaned per [@engelen2021cicids; @liu2022cicids]) and `CTU-13` (six botnet families [@garcia2014ctu13]). Complete tables, LOAO unseen-class recalls with bootstrap CIs, `ADWIN`/`PageHinkley` drift delay/recovery metrics, and host profiling (`x86 Windows host, NOT target device`, energy = `ESTIMATE`) are reported in `docs/RESULTS_TRACKB.md` and `demo/evidence/track_b/`. Track A C1 final 1,000-resample bootstrap CIs and 12-capture LOCO-CV are reported in `docs/RESULTS_TRACKA_FINAL.md` and `demo/evidence/real/final_offline/` (`INT8` `reduce_range=True` shrinks the `k = 16` model to `14.82` KB vs. `21.57` KB `FP32`, with `LOCO` `k = 8` AUROC spanning `0.9948` to `0.9999`). <!-- E:REAL -->

---

## 9. Discussion & Diagnostic Analysis

Our pre-registered results highlight three concrete architectural lessons (`demo/evidence/real/diagnostics_failure_analysis.json`):
1. **Why Progressive Checkpoints Matter Empirically**: Because `36.97%` of real Merlin HTTP/2-over-TLS C2 connections carry `< 16` payload packets (the remaining frames are pure TCP/TLS/HTTP2 control ACKs), a single late checkpoint at `k = 16` misses over a third of real C2 sessions (`end-to-end TPR = 0.6309`), whereas `progressive_4_8_16_equal` catches `0.9497` with `0.016` s median delay. Validation permutation importance (`diagnostics_failure_analysis.json`) confirms reconstruction separability is driven by early direction and payload-size structure (`dir_6, valid_len, dir_3, size_6`) rather than endpoint shortcuts.
2. **Why Cross-Domain Unsupervised Transfer Fails Without Target-Site Calibration**: Zero-shot evaluation of `TQH-C2`-calibrated models on `IoT-23` yields `1.0000` benign FPR at $k = 16$ because `TQH-C2` benign traffic is synthetic TLS browsing whereas `IoT-23` is predominantly short UDP/NTP/SSDP/DNS chatter (`72.7%` UDP). Unsupervised anomaly models therefore **do not** transfer zero-shot across radically different protocol mixes without per-device-class benign baseline training (`Fig. 4`).
3. **Complementary Failure Modes Across Tiers**: `SlowC2Tracker` achieves `1.0000` pair recall when $\ge 8$ beacons arrive (`30 s` and `300 s`), yet is blind over ~1-hour windows when beacon intervals reach `1,800–3,600 s` (`Fig. 5`), whereas per-flow progressive scoring evaluates every individual check-in connection (`D_i3600_j0` progressive recall = `1.0000`, $k = 16$ AUROC = `0.9610`).

---

## 10. Threats to Validity

- **Internal Validity**: Although all IPs, ports, SNI, and JA3/JA4 fields are stripped (`assert_no_forbidden_features`), `TQH-C2 D` generates all benign flows from one synthetic client script (`benign_traffic_v2.py`) and all C2 flows from one Go/Merlin HTTP/2 server configuration; reconstruction scores partially reflect differences between those two TLS/HTTP2 stacks rather than universal C2 semantics.
- **External Validity**: `TQH-C2 D` covers a single C2 framework (`Merlin`) over HTTP/2-TLS, and `IoT-23` provides only `3` benign devices (`1,447` flows). Only `4` held-out `TQH-C2` test captures exist, making `B = 1,000` capture-level bootstrap intervals (`4^4 = 256` unique resamples) coarse. No physical embedded SBC has been measured.
- **Construct Validity**: Our evaluation measures **unseen-by-the-model, trained on benign only** anomaly detection, which is **not** equivalent to detecting arbitrary real-world CVE zero-day software exploits (`docs/TITLE_DECISION.md`). Furthermore, offline pcap scoring cannot capture closed-loop TCP retransmission behaviour after `XDP_DROP` (`Prompt 7`).

---

## 11. Limitations and Future Work

Key limitations (`docs/LIMITATIONS.md`, `docs/KNOWN_ISSUES.md`) include: (1) the kernel fast path was loaded and exercised in a VirtualBox Ubuntu VM (`S4` attach, `S6e` drop, `S6c` lifecycle: `USER-REPORTED-VM`), and its content matches the offline reference in the observed runs, but kernel-vs-offline timing tails are NOT within the pre-registered bound (`S6` = FAIL; p95 764–4129 us, p99 3256–10126 us), and a train/serve timestamp-skew risk (hypothesis, unconfirmed) means no inline timing-accuracy claim is made; the trained models have not yet been evaluated inline (§8.5, `docs/PREREG_LIVE_DETECTION.md`); (2) potential multi-CPU `flow_state` race on Generic XDP without symmetric RSS/RPS steering (`OPEN-V2-02`); (3) BCC's Clang/headers memory footprint (`Finding F15`), motivating migration to precompiled `libbpf` CO-RE; (4) early-packet leakage prior to `k = 4` and post-`k=16` payload switching after benign prefix replay; (5) `Scenario S4` (`>= 60%` class compromise) bypassing `G2`; and (6) lack of IPv6 and QUIC connection-migration tracking. Immediate future work runs the pre-registered live tests and then ports the CO-RE fast path to a dual-NIC ARM64 gateway.

---

## 12. Conclusion

We presented a reproducibly engineered, honestly scoped two-tier IPS prototype for encrypted gateway traffic combining progressive `[4, 8, 16]` early-flow checkpoints, masked `INT8` autoencoders with EVT and split-conformal calibration, a four-gate poisoning-aware drift guard (`G1–G4`), and cross-connection `SlowC2Tracker` periodicity detection (alert-only live). Static eBPF compilation (`0` warnings), 9 verifier source guards, 50-trace C-to-Python equivalence, `34/34` killed mutants, and pre-registered real-pcap experiments on `TQH-C2 D` and `IoT-23` establish both the offline efficacy and the concrete failure boundaries of each mechanism, while live detection with these models, the drift guard inside the inline engine and measurements on embedded hardware remain open.

---

## Ethics Statement

All experiments use publicly licensed (`CC BY 4.0`) research datasets (`TQH-C2`, `IoT-23`) stored outside git (`docs/ETHICS.md`). Models inspect strictly endpoint-free packet-length, direction, and timing metadata without decrypting TLS payloads, and no offensive exploit or C2 implant code is distributed. Inline blocking defaults to `observe` mode and fails open (`XDP_PASS`) on overload or faults.

## Reproducibility Statement

Pinned dependencies (`requirements.txt`, `constraints.txt`), deterministic seeds (`42–46`), SHA-256 dataset checksums, PowerShell/Make one-command runners (`scripts/reproduce_all.ps1`), CPU `Dockerfile`, pre-registration commit `2db779a`, `TEST_ACCESS.log`, and exported `INT8` models (`artifacts/models_v1/`) are provided in the repository (`docs/REPRODUCIBILITY.md`).

---

## Appendix — Canonical Schema, Struct ABI & Hyperparameters

- **`3N+8` Feature Order (`N = 16`, `56` floats)**: `size_0..15`, `dir_0..15`, `log_iat_0..14`, `bytes_up`, `bytes_down`, `pkts_up`, `pkts_down`, `frac_upstream`, `mean_log_iat`, `std_log_iat`, `first_payload_size`, `valid_len`.
- **Kernel to User ABI (`SCHEMA_VERSION = 4`, `ebpf/generated_constants.h`)**: `flow_key = 16` B, `flow_record = 232` B, `verdict_entry = 16` B, `early_flow_event = 224` B (`FLOW_IDLE_NS = 120` s, `VERDICT_MAP_MAX = 4096`, `FLOW_MAP_MAX = 4096`).
- **Pre-Registered Hyperparameters**: `EarlyFlowAutoencoder` (`3k+8 -> 32 -> 16 -> 8 -> 16 -> 32 -> 3k+8`, `lr = 0.004`, `batch_size = 64`, `epochs = 50`, `weight_decay = 0.00001`); `EVT` (`tail_quantile = 0.90`); `GuardConfig` (`min_persistence_windows = 2`, `consistency_rho = 0.60`, `periodicity_cv_thresh = 0.30`, `eps_anchor_fpr = 0.02`, `eps_canary_tpr = 0.08`, `max_step_gamma = 1.30`, `rollback_alert_rate_max = 0.35`).
