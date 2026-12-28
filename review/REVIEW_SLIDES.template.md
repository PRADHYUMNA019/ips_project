---
marp: true
theme: default
paginate: true
size: 16:9
---

# Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks

**Team 42**: Pradhyumna P (MY.AC.P2MCA25234), Dhyan H. D. (MY.AC.P2MCA25216)
**Guide**: Dr. Rachaita Dutta  |  **Co-guide**: Santhosh Kumar B. J.
Amrita School of Computing, Mysuru
Evidence: offline results on public captures; kernel path run in a virtual machine.

---

## 1. The Problem

- Smart-device traffic is TLS encrypted, so payloads cannot be inspected.
- A prevention system sits in the packet path and must act early in a flow.
- False alarms cut off legitimate devices.
- Fixed thresholds go stale when benign behaviour drifts.
- Thresholds that adapt can be poisoned a little at a time.

---

## 2. Related Work and Our Position ({{refs_verified}} verified references)

| Prior work | What it does | What we do differently |
|---|---|---|
| HorusEye (USENIX Security 2023) | Two-stage unsupervised IoT detection on a switch | Software gateway; successive early packet counts |
| CyberSentinel; Wu et al. | Unsupervised detection in switch or XDP | Threshold updates tested against poisoning |
| Kitsune, N-BaIoT | Passive autoencoder detection | Inline drop verdicts |
| SPOT, CADE, Transcend | Threshold or drift handling | Label-free screening of updates |

- Two-tier, unsupervised and XDP detection are **not** claimed as new.

---

## 3. Contributions

1. **C1**: XDP checkpoints at 4, 8 and 16 payload packets: early drop, late bypass.
2. **C2**: Four-gate guard against threshold poisoning.
3. **C3**: Slow-beacon tracker and a white-box evasion study.
4. **C4**: Pre-registered offline experiments, negative results included.

---

## 4. Architecture

![arch](../demo/figures/diagrams/01_two_tier_overview.png)

- **Kernel (C, eBPF/XDP)**: tracks flows, emits snapshots, enforces verdicts.
- **User space (Python, ONNX)**: scores each checkpoint and writes drop or bypass.
- Overload: traffic passes (fail open).

---

## 5. Features and Calibration

- Packet sizes, directions and timing gaps only: 56 values at 16 packets.
- No IP addresses, ports or TLS fingerprints.
- Short flows are masked so padding does not affect the score.
- Models train on benign traffic only; {{int8_k16_kb}} KB at 16 packets.
- Thresholds: extreme value theory compared with split-conformal.

---

## 6. Poisoning-Aware Guard

![guard](../demo/figures/diagrams/03_drift_guard_flow.png)

- **G1**: drift persists.
- **G2**: most devices of a class agree.
- **G3**: the change is not periodic.
- **G4**: benign and attack reference sets still behave.
- Steps are bounded and can be rolled back.

---

## 7. Data and Protocol

- **TQH-C2 Testbed D**: {{tqh_total_flows}} flows, {{tqh_c2_flows}} of them Merlin C2 over HTTP/2-TLS.
- **IoT-23 benign**: {{iot23_total_flows}} flows from three consumer IoT products.
- Train, calibration, validation and test use different captures.
- The plan was committed before the data was downloaded; test reads are logged.

---

## 8. Offline Detection Results (target false-positive rate 1%)

| Check | Recall of C2 | Benign false positives |
|---|---|---|
| 16 packets only | {{single_k16_tpr}} | {{single_k16_fpr}} |
| 8 packets only | {{single_k8_tpr}} | {{single_k8_fpr}} |
| Progressive 4/8/16 | {{prog_equal_tpr}} | {{prog_equal_fpr}} |

- {{c2_short_lt16_pct}}% of C2 flows end before 16 packets, so a late check misses them.
- A single 8-packet check does about as well as progressive.

---

## 9. Fair Comparison: Recall at Equal False-Positive Rates

| Method | {{cmp_fpr_0}} | {{cmp_fpr_1}} | {{cmp_fpr_2}} | {{cmp_fpr_3}} |
|---|---|---|---|---|
| Progressive | {{cmp_prog_0}} | {{cmp_prog_1}} | {{cmp_prog_2}} | {{cmp_prog_3}} |
| Autoencoder, 8 | {{cmp_ae8_0}} | {{cmp_ae8_1}} | {{cmp_ae8_2}} | {{cmp_ae8_3}} |
| One-Class SVM, 8 | {{cmp_svm8_0}} | {{cmp_svm8_1}} | {{cmp_svm8_2}} | {{cmp_svm8_3}} |

- Progressive leads only at the strictest rate.
- Post-hoc analysis, one C2 family, no confidence intervals.

---

## 10. Live Poisoning Demonstration (virtual machine, one run)

| Gateway | Blocked before | While poisoning | After | 8-packet threshold |
|---|---|---|---|---|
| Unguarded | {{demo_unguarded_before}} | {{demo_unguarded_poison}} | {{demo_unguarded_after}} | {{demo_unguarded_tau_start}} to {{demo_unguarded_tau_end}} |
| Guarded | {{demo_guarded_before}} | {{demo_guarded_poison}} | {{demo_guarded_after}} | {{demo_guarded_tau_start}} to {{demo_guarded_tau_end}} |

- One attacking host; the guard refused updates through G2.
- Illustrates the mechanism. It is not a detection rate.

---

## 11. Linux Verification Status

| Item | Result |
|---|---|
| Automated tests | {{pytest_passed}} passed |
| Load, drop and flow lifecycle in the kernel | Pass |
| Packet sizes and directions, kernel vs capture | Exact match |
| Timing gap, 95th percentile (bound 500 us) | {{s6_p95_us}} us: pass |
| Timing gap, 99th percentile (bound 1000 us) | {{s6_p99_us}} us: **fail** |
| Largest feature difference (bound 0.05) | {{s6_maxdiff}}: **fail** |
| Full live detection test | Not yet reported |
| Embedded hardware | Not measured |

---

## 12. Limitations

- One C2 family, lab-generated; three benign IoT devices.
- Models did not transfer to IoT-23 (false-positive rate {{iot23_zeroshot_fpr}}).
- The guard blocked poisoning but never adapted to benign drift in offline tests.
- A majority of compromised devices in a class passes the quorum gate.
- "Unseen by the model" is not proof against real zero-day exploits.

---

## 13. Remaining Work

1. Finish the pre-registered live detection test and report it.
2. Recalibrate thresholds on the testbed's own benign traffic.
3. Measure throughput, CPU and memory with the trained models.
4. Trace the cause of the timing mismatch.
5. Move the paper into the required template.

---

## 14. Key References

1. Høiland-Jørgensen et al., The eXpress Data Path, CoNEXT 2018.
2. Mirsky et al., Kitsune, NDSS 2018.
3. Siffer et al., Anomaly Detection in Streams with Extreme Value Theory, KDD 2017.
4. Rubinstein et al., ANTIDOTE, IMC 2009.
5. Dong et al., HorusEye, USENIX Security 2023.
6. Jeon and Park, TQH-C2 v1.2.0, Zenodo 2026; García et al., IoT-23, Zenodo 2020.
