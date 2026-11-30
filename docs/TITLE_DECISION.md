# Title Audit & Scope-Appropriate Title Options (`docs/TITLE_DECISION.md`)

> **Rule R4 Compliance**: The official registered working title —
> *"Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks"* —
> is **preserved verbatim** in `README.md`, `docs/spec.md`, and `docs/PAPER_OUTLINE.md` (`TITLE_DECISION_PENDING`) until the student and project guide make a formal decision.

---

## 1. Term-by-Term Audit of the Current Working Title

| Title Term | Current Evidence Status (`p10-complete`) | After Prompt 7 (Linux VM) | Honest Assessment |
|---|---|---|---|
| **Drift-Resilient** | ✅ V1 unit/property + offline real-feature drift & poisoning replay (`G1–G4`, `S1–S5`, adaptive attacker) | ✅ Same + live gateway replay | **Supported** (with documented `S4` quorum >= 60% failure boundary). |
| **On-Device** | ⚠️ Partial (`artifacts/models_v1/` INT8 ONNX ~20 KB + `docs/RESOURCE_MODEL.md` analytical budget; run on Windows laptop) | ⚠️ Emulated via Linux `systemd` cgroups (`256 MB` RAM, `30%` CPU) on x86_64 VM — **not** physical ARM/Raspberry Pi hardware | **Overstates if read as physical SBC hardware** unless qualified as *"Gateway-Level"* or *"Cgroup-Emulated Edge Gateway"*. |
| **Inline** | ⚠️ `ebpf/ips_engine.c` written & compiled (`V2-compile`), `MockBPFBackend` tested (`V1`), **never loaded in a Linux kernel yet** | ✅ Supported on Linux `veth`/bridge generic XDP (`XDP_DROP` / `XDP_PASS`) | **Partially supported now (`V2-compile`); supported after Prompt 7**. |
| **Intrusion Prevention** | ⚠️ Verdict state machine (`DROP` / `BYPASS` / sticky TTL / fail-open) verified in `MockBPFBackend` (`V1`), not on live packets yet | ✅ Supported once Prompt 7 measures live `XDP_DROP` & attack-packet leakage | **Pending Prompt 7 live packet enforcement**. |
| **for Encrypted Traffic** | ✅ Evaluated offline on real TLS 1.3 / HTTP/2 (`TQH-C2 D`) and IoT traffic (`IoT-23`) using strictly payload-independent `3N+8` metadata | ✅ Same + live TLS 1.3 / MQTT-TLS testbed | **Supported** (for TCP/IPv4 TLS; QUIC/IPv6 out of scope). |
| **in Resource-Constrained Smart Systems** | ⚠️ Resource model + INT8 quantization measured; no physical smart-home deployment | ⚠️ Emulated 12-device Linux netns IoT topology + cgroup gateway limits | **Partially supported** (emulated IoT gateway, not physical smart-home deployment). |
| **Against Zero-Day Attacks** | ⚠️ Models are trained strictly on benign traffic (`is_attack == 0`), so evaluated attacks are **unseen-by-the-model**, not newly discovered CVE zero-days | ⚠️ LOFO held-out attack families (`A3_c2`, `A4_exfil`) — still unseen attack families rather than real-world 0-day exploits | **"Unseen Attacks" / "Unseen Encrypted Threats" is scientifically much more precise than "Zero-Day Attacks".** |

---

## 2. Three Proposed Scope-Appropriate Title Options (For Student & Guide Review)

### Option A — Best Fit After Prompt 7 Completes (Recommended for Final Thesis / Paper)
> **"Poisoning-Aware Drift-Resilient Inline Intrusion Prevention for Encrypted IoT Gateway Traffic Against Unseen Attacks"**
- **Pros**: Drops the two most vulnerable overclaims (*"On-Device ... Resource-Constrained"* physical hardware implication and *"Zero-Day"* CVE implication), highlights the strongest technical differentiator (*"Poisoning-Aware Drift-Resilient"*), and will be 100% backed once Prompt 7 runs on the Linux VM gateway.
- **Cons**: Requires Prompt 7's Linux XDP inline run to justify *"Inline Intrusion Prevention"*.

### Option B — Strictly Scoped to Current Windows Offline + Static Design Evidence (If Submitted Before Prompt 7)
> **"Progressive Early-Flow Anomaly Detection and Poisoning-Aware Threshold Adaptation for Encrypted IoT Traffic: Architecture and Offline Evaluation"**
- **Pros**: 100% defensible **today** (`p10-complete`) without a single unexecuted runtime claim in the title — accurately presents the XDP architecture as a statically checked design alongside real offline `TQH-C2` and `IoT-23` results.
- **Cons**: Less ambitious than an IPS title if the syllabus requires retaining *"Intrusion Prevention"*.

### Option C — Minimal Conservative Edit (Closest to Registered Title)
> **"Drift-Resilient Gateway-Inline Intrusion Prevention for Encrypted Traffic in Emulated Constrained IoT Networks Against Unseen Attacks"**
- **Pros**: Preserves the exact structure of the registered title for university administrative continuity while replacing *"On-Device ... Resource-Constrained Smart Systems"* with *"Gateway-Inline ... Emulated Constrained IoT Networks"* and *"Zero-Day"* with *"Unseen"*.
- **Cons**: Slightly wordy (18 words).
