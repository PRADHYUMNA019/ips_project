# Known Limitations and Open Engineering Constraints

This document records architectural, experimental, and empirical limitations of the prototype. In adherence to research honesty rules (H4, H5, H6), these boundaries are explicitly acknowledged.

---

## 1. Environment & Emulation Boundaries
- **Emulated Gateway Environment (Rule H4)**:
  - All multi-device experiments at 60% are conducted inside Linux network namespaces on a host/VM kernel, interconnected via software Linux bridges (`br-lan`, `br-wan`) and `veth` interface pairs.
  - Resource profiles (S, M, L) are enforced on the user-space process via Linux cgroups (`systemd-run -p CPUQuota=... -p MemoryMax=...`).
  - Physical embedded gateway deployments (e.g. Raspberry Pi 4/5, OpenWrt routers) are designated as post-60% validation.
- **XDP Driver Mode (Rule H5)**:
  - When evaluated on virtual `veth` interfaces, XDP runs in **Generic/SKB mode** (`XDP_FLAGS_SKB_MODE`).
  - Native driver XDP (`XDP_FLAGS_DRV_MODE`) requires hardware NIC driver support and provides significantly higher packet processing throughput than generic mode. Every performance table explicitly logs the driver mode used.

---

## 2. Kernel & Engine Toolchain (Finding F15 & Static Verification Status)
- **Kernel runtime evidence is limited to one virtual machine**:
  - `ebpf/ips_engine.c` was loaded and exercised with generic XDP in an Ubuntu VirtualBox VM (run `results/live_detection/20261228T071649Z`). Native XDP, a physical gateway and other kernel versions have not been tested.
  - In the throughput phase of that run one connection was recorded as a new flow many times within seconds. A guard against an unsigned time subtraction was added to the flow-idle check. In the 2027-01-02 rerun (`results/live_detection/20270102T092134Z`) each flow reached each checkpoint once in all three engine repetitions, against up to 1,760 times before. The wrap itself was never observed directly.
  - `ebpf/xdp_v1.c` has been compiled and statically checked; no runtime evidence is recorded for it.
- **BCC Runtime Clang Dependency**:
  - The user-space engine utilizes BCC (`python3-bpfcc`), which requires Clang, LLVM, and Linux kernel header packages (`linux-headers-$(uname -r)`) to compile eBPF C code at runtime initialization.
  - This compiler toolchain adds ~150–250 MB of disk overhead and initial startup latency, which conflicts with minimal edge firmware constraints.
  - *Remedy for 100%*: Migrate from BCC to precompiled CO-RE (Compile-Once Run-Everywhere) BPF bytecode loaded via `libbpf` and Python ctypes bindings.

---

## 3. Protocol & Inspection Boundaries
- **Early-Packet Leakage Window**:
  - By definition, an early-flow inline detector allows the first $k$ payload packets (progressive checkpoints $k \in \{4, 8, 16\}$, `early_n = 16` in `configs/system.yaml`) plus handshake packets to pass through the gateway while features are being gathered.
  - Attacks with short payloads (e.g. single-packet exploits) can deliver their full payload before the verdict is reached.
- **Slow Persistent Connections (Time-to-Verdict)**:
  - Devices configured with long transmission intervals (e.g. 30–60 seconds between telemetry reports) on keep-alive connections require multiple minutes to reach packet $N$.
  - An attacker leveraging an existing persistent connection can exfiltrate data slowly prior to triggering verdict evaluation.
- **QUIC, ECH, and IPv6**:
  - QUIC / HTTP/3 operates over UDP with connection migration, which bypasses the TCP 5-tuple canonicalization logic.
  - Encrypted Client Hello (ECH) masks SNI metadata; the current system remains payload-independent, but does not parse secondary outer/inner ClientHello structures.
  - Fast-path lookup tables are indexed by 32-bit IPv4 addresses; IPv6 is not implemented.

---

## 4. Drift Adaptation Boundaries
- **Coordinated Class-Wide Poisoning (Scenario S4)**:
  - Guard G2 enforces cross-device consistency within a device class: an update is considered legitimate only if at least $\rho = 60\%$ of devices in that class exhibit the behavioral shift.
  - If an adversary compromises $\ge 60\%$ of the devices within a specific class simultaneously, Guard G2 will be satisfied and coordinated poisoning can succeed. This is reported honestly as an inherent threshold limit.
- **Small Device Fleets**:
  - Device classes with fewer than 3 devices cannot reliably compute cross-device quorum ($\rho \times K \ge 2$). For these classes, automated adaptation is disabled and alerts require operator confirmation.

---

## 5. Dataset & Calibration Boundaries (WP2b, C9, B5, B6)
- **CESNET-TLS-Year22 Anonymised IPs (`B5`)**:
  - CESNET-TLS-Year22 hashes endpoint IP addresses daily and lacks persistent IoT device identities. Consequently, when evaluating multi-week natural benign drift on CESNET (`ips/drift/scenarios.py:evaluate_cesnet_natural_drift`), **only G1 (tail-kurtosis), G3 (non-periodicity), G4 (anchor-canary validation), and EVT recalibration apply** — **G2 (cross-device quorum) is inapplicable and is never claimed from CESNET**.
- **Public Dataset Protocol Scope (`A3, B6`)**:
  - Public datasets are used strictly **offline** (never replayed through the XDP gateway).
  - `IoT-23` is used **strictly for cross-domain benign generalisation** on the three real-hardware captures (`CTU-Honeypot-Capture-4-1` Philips Hue, `5-1` Amazon Echo, `7-1` Somfy Doorlock); its malware captures (e.g., `CTU-IoT-Malware-Capture-7-1` Linux.Mirai) are predominantly plaintext Telnet/HTTP/IRC/scan traffic and are strictly rejected by `datasets/adapters/iot23_adapter.py`.
  - `Kitsune` pcaps are truncated at 200 bytes (`snaplen=200`); `ips/offline/pcap_to_flows.py` computes payload lengths from IP/TCP/UDP header fields (`ip.len - ip.hl*4 - tcp.off*4`) rather than captured buffer slice length.
- **Split-Conformal Sample Floor (`C9 / N9`)**:
  - Distribution-free split-conformal calibration guarantees finite-sample $\text{FPR} \le \alpha$ under exchangeability **only when $\alpha \ge 1/(n+1)$** on a calibration set of size $n$. For extreme tail targets below $1/(n+1)$ (e.g., $\alpha = 10^{-4}$ with $n < 10{,}000$), conformal runs out of order statistics (`valid_regime=False`), and parametric POT/GPD Extreme Value Theory (`ips/models/evt.py`) is required.

---

## 6. Kernel Concurrency & Fast-Path Limitations (A1, A2, A3)
- **Multi-CPU Concurrency Race on Generic XDP (A3)**:
  - On multi-core systems with generic XDP or multi-queue NICs/veth pairs, packets from the LAN and WAN sides of the same bidirectional flow may be processed simultaneously on different CPU cores.
  - BCC/eBPF lacks universal atomic `bpf_spin_lock` across all hash map types; concurrent updates to `struct flow_record` can lead to packet ordering races unless RPS (Receive Packet Steering) or RSS is pinned to steer a canonical 5-tuple to the same CPU core. Evaluated in Stage `S6d` of `scripts/verify_linux.sh`.
- **A reused 5-tuple inherits the cached verdict** (found 2027-01-01 by reading the code; fixed 2027-01-02, not yet run on the VM):
  - Before the fix, after a BYPASS a new TCP connection with the same addresses and ports was not inspected for up to `bypass_ttl_s` (300 s), and a sender chooses its own source port.
  - A new SYN now clears a BYPASS. DROP stays, so after a DROP a legitimate reuse is still blocked for up to 60 s.
  - Not covered: UDP has no SYN. A spoofed SYN on a bypassed connection resets its flow record and causes it to be scored again from mid-stream.
- **Fail-Open Policy Under Load Shedding & Ringbuffer Saturation (A2)**:
  - When the user-space engine falls behind and load shedding is enabled (`cfg->shed = 1`), or when the BPF ringbuffer is completely saturated, the fast path increments `ckpt_skipped_shed` or `ckpt_retry` and passes the packet without emitting an event (`XDP_PASS`).
  - The prototype explicitly chooses a **fail-open** design to prevent gateway lockup during DoS volume surges. While this preserves network availability, malicious flows arriving during shedding windows will pass undetected.
- **Flow Record Lifecycle & Idle Timeout Semantics (A1)**:
  - To prevent state pollution across connection reuse on the same 5-tuple, `flow_state` entries are re-initialized when a TCP SYN arrives after FIN/RST flags have been observed, or when a connection has idled for longer than `flow_idle_s` (120 seconds).
  - Connections with keep-alive intervals exceeding 120 seconds will have their flow record reset and will re-trigger checkpoint evaluation upon resume.

---

## 7. Status of Numerical Results in Repository
- **Strict Separation of Synthetic Smoke vs. Offline Public Data vs. Pending Linux Runtime (Rules R1 / R2)**:
  - **Synthetic Smoke (`demo/evidence/smoke/`, `demo/figures/smoke/`)**: Generated from `ips/smoke/synth.py` strictly for pipeline and determinism verification; every smoke figure carries the watermark `"SYNTHETIC SMOKE DATA — NOT A RESULT"`.
  - **Offline Real Public Data (`demo/evidence/real/`, `demo/figures/real/`, `docs/RESULTS_OFFLINE.md`)**: Pre-registered offline Python evaluations (`V1 / V3-offline`) on `TQH-C2 v1.2.0 Testbed D` (`11,046` flows) and `Aposemat IoT-23` (`1,447` benign flows). They establish offline feature/model/calibration/drift properties and expose concrete failure modes (`36.97%` of C2 flows `< 16` payload packets; `81.8%–100%` zero-shot cross-domain FPR on `IoT-23`; post-`k=16` payload switching after benign handshake replay; `0%` `SlowC2Tracker` recall on `>= 1,800 s` beacons in ~1 h windows).
  - **Linux kernel and live testbed (`V2`)**: run on one VirtualBox VM only. Prevented bytes (`results/enforcement/20270102T092541Z`) and throughput on virtual interfaces (`results/live_detection/20270102T092134Z`) are measured; resource profiles are not.




---

## 8. Numbered Quick-Reference Limitations Register (`L1–L14`, Prompt 13 C2 / P16)

| ID | Limitation | Evidence Class | Mitigation / Pointer |
| --- | --- | --- | --- |
| **L1** | Emulated Linux netns + cgroup gateway (no physical Raspberry Pi/ARM hardware) | `DESIGN / SCOPE` | `docs/TITLE_DECISION.md`, `docs/SCOPE_CHANGE_MEMO.md` |
| **L2** | Generic SKB XDP on `veth` (not native driver NIC XDP) | `USER-VM` (`S4/S6e`) | Explicitly labelled beside every metric |
| **L3** | IPv4 TCP/UDP TLS 1.2/1.3 only (no IPv6, QUIC/HTTP3, or ECH decoding) | `DESIGN / SCOPE` | `docs/spec.md` §1 |
| **L4** | Track A real pcap eval covers **one C2 family (Merlin)** on lab Docker background | `REAL-offline` | Track B adds 11 families (`CIC-IDS2018` + `CTU-13`) |
| **L5** | Zero-shot `TQH-C2 -> IoT-23` FPR collapses to `0.818–1.000` (UDP vs HTTPS shift) | `REAL-offline` | Deploy per-device-class benign baselines |
| **L6** | `36.97%` of Merlin C2 flows terminate at `14–15` payload packets (`< k=16`) | `REAL-offline` | Progressive `[4, 8, 16]` mitigates (`k=8` catches `95%+`) |
| **L7** | `SlowC2Tracker` gets `0%` recall on `>=1800s` beacons in ~1h windows & `12.37–52.38%` IoT-23 periodic benign FP | `REAL-offline` | Require multi-hour windows + per-flow pairing |
| **L8** | `S6`: kernel path matches the offline reference on content in the observed runs, but timing tails are NOT within the pre-registered bound under VirtualBox (`USER-REPORTED-VM`, `4a93dd6`: p95 `764–4129 us`, p99 `3256–10126 us`, max feature diff `0.38–0.48`; S6 = FAIL) | `USER-VM` | `docs/S6_DIAGNOSIS.md` §6; bare-metal / CPU-pinned repeat pending |
| **L14** | Live quick run of 2026-12-22 (`USER-REPORTED-VM`): The engine loaded no ONNX model in that run (it looked for a git-ignored model card) and scored with a placeholder at threshold 0.25, so its detection, false-positive, latency and memory figures are withdrawn. Still valid: kernel stages, 84% throughput loss (generic XDP, VM), 256 MB profile fails to start | `USER-VM` | Fixed in `d34788f`; rerun under the pre-registered protocol |
| **L15** | The drift guard (`G1-G4`) is not connected to the inline engine; `SlowC2Tracker` is alert-only and sees only flows with at least 4 payload packets | `DESIGN / SCOPE` | Claims about adaptation are offline only |
| **L13** | **Train/serve timestamp-skew risk (HYPOTHESIS, unconfirmed)**: if kernel (XDP) and offline (pcap) timestamps are taken at different points, inter-arrival features can differ at sub-5 ms scale, so models trained on offline features may see shifted timing features inline | `USER-VM` | Fixed-gap packet-train test and bare-metal run (`docs/S6_DIAGNOSIS.md` §6.4); until then no inline timing-accuracy claim |
| **L9** | Live detection with the trained models has not been evaluated | `NEEDS-LINUX` | `scripts/run_live_detection.py` (`docs/PREREG_LIVE_DETECTION.md`) |
| **L10** | Energy values on Windows are analytical **`ESTIMATE`** (no RAPL hardware counter) | `ESTIMATE` | `scripts/measure_energy_vm.py` RAPL hook for Linux |
| **L11** | `CIC-IDS2018` processed CSVs carry published CICFlowMeter duplicate/labeling noise | `REAL-offline` | Cleaned (`Engelen 2021`, `Liu 2022`); residual risk disclosed |
| **L12** | Post-`k=16` benign-prefix replay evasion bypasses Tier-1 during `BYPASS` TTL (`300s`) | `DESIGN / SCOPE` | Bounded TTL + Tier-2 periodicity tracking |
