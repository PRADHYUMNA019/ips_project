# Comprehensive Viva Voce Q&A Bank (`review/VIVA_QA.md` — 42 Questions & Honest Answers)

> **Out of date**: written before the Linux runs. Use [`docs/VIVA_PREP.md`](../docs/VIVA_PREP.md).

> Every answer below is strictly bounded by the actual repository artefacts (`UNIT TEST`, `STATIC ANALYSIS`, `V2-compile`, `REAL PUBLIC DATA` offline) and cites the backing file or figure.

---

### Architecture & Fast/Slow Path Design (Q1–Q10)

1. **Q: Why split the system into a kernel eBPF/XDP fast path and a Python user-space slow path instead of running everything in Python?**
   - **A**: Inspecting every packet of every encrypted flow in Python incurs per-packet user-space context switches. In our design (`ebpf/ips_engine.c`, `docs/ARCHITECTURE.md`), XDP tracks only the first $k \le 16$ payload packets per 5-tuple and caches `BYPASS` / `DROP` verdicts in `verdict_map` so post-verdict packets are handled in-kernel. *(Note: `ebpf/ips_engine.c` is `V2-compile` verified; live Linux kernel latency is pending Prompt 7.)*
2. **Q: Why not run the neural network directly inside eBPF?**
   - **A**: The Linux BPF verifier forbids floating-point instructions, restricts stack memory to `512 B`, and bounds instruction complexity (`ips/engine/bpf_source_checker.py`, `docs/KERNEL_STATIC_CHECKS.md`). Running a quantized INT8 autoencoder (`artifacts/models_v1/`) once per checkpoint (`k = 4, 8, 16`) in user space via `BPF_RINGBUF_OUTPUT` keeps the kernel program tiny (`< 64 B` stack, fixed-point integer only) while allowing richer non-linear reconstruction scoring.
3. **Q: Why did you choose emulation (`ip netns` + `veth` + `cgroups`) instead of a physical Raspberry Pi?**
   - **A**: No physical embedded gateway was available during development (`docs/LIMITATIONS.md` §1, `docs/KNOWN_ISSUES.md` `OPEN-V3-01`). Linux network namespaces with `systemd` cgroup limits (`256 MB` RAM, `30%` CPU in `docs/spec.md`) provide reproducible software isolation for Prompt 7, while `docs/RESOURCE_MODEL.md` separates measured Windows laptop ONNX latency from analytical Raspberry-Pi-class estimates.
4. **Q: What is the difference between Native XDP and Generic (`SKB`) XDP, and which one applies to virtual `veth` interfaces?**
   - **A**: Native XDP runs inside hardware NIC drivers before `sk_buff` allocation; Generic XDP (`XDP_FLAGS_SKB_MODE`) runs slightly later in the network stack on virtual `veth` / `virtio` links (`docs/LIMITATIONS.md` §1, `ips/engine/engine.py:312-320`). Virtual testbeds use Generic XDP, which provides functional equivalence but lower throughput than hardware driver XDP.
5. **Q: Why do you use progressive checkpoints `[4, 8, 16]` instead of a single fixed window like `N = 16`?**
   - **A**: Single fixed windows face a dilemma: small `N=4` has less information, while `N=16` delays verdicts on slow IoT/C2 connections (`docs/DATASET_AUDIT.md`, `demo/figures/real/fig2_real_progressive_delay_pareto.png`) and misses flows shorter than 16 payload packets. Progressive `[4, 8, 16]` drops high-anomaly flows at `k=4` while deferring `BYPASS` until `k=16`.
6. **Q: Doesn't testing a flow three times (`k = 4, 8, 16`) triple the false-positive rate?**
   - **A**: Without correction, repeated testing inflates flow-level FPR up to $\sum_k \alpha_k$ by Boole's union bound. We allocate the target flow FPR budget $\alpha$ across checkpoints (`equal`: $\alpha/3$ each; `front_loaded`: $0.5\alpha, 0.3\alpha, 0.2\alpha$ in `ips/models/evt.py`) and measure empirical `union_bound_ratio` in `demo/evidence/real/results_delay.csv`.
7. **Q: What is the "sticky DROP" rule and why is it necessary?**
   - **A**: Once checkpoint `k=4` or `k=8` writes `VERDICT_DROP`, an in-flight `k=8` or `k=16` ring-buffer event already queued before the drop could arrive later with a lower score. `IPSEngine.handle_early_flow_event` (`ips/engine/engine.py:645-647`, `tests/test_prop_engine_mock.py`) checks `verdict_map` first and refuses to downgrade an active `DROP` to `BYPASS` until its monotonic TTL expires.
8. **Q: Why is your fast path fail-open (`XDP_PASS`) instead of fail-closed (`XDP_DROP`) during overload or engine crashes?**
   - **A**: In smart-home/building gateways, dropping all traffic when user space lags or crashes would sever legitimate sensor/actuator safety telemetry (`docs/spec.md` §5, `docs/LIMITATIONS.md` §6). When `cfg.shed == 1` or `ringbuf_reserve` fails, `ebpf/ips_engine.c` increments `ckpt_skipped_shed` / `ckpt_retry`, leaves `emitted_mask` unset for later retry, and returns `XDP_PASS`.
9. **Q: What was the Prompt-6 `emitted_mask` regression and how do you prevent it now?**
   - **A**: Moving `rec->emitted_mask |= (1U << ckpt_hit)` without restoring it after `events.ringbuf_submit(ev, 0)` caused every packet $\ge 4$ to re-emit checkpoint 0 indefinitely (`docs/KNOWN_ISSUES.md` §2). It is now guarded by `ips/engine/bpf_source_checker.py::check_emitted_mask_after_submit` and negative unit tests in `tests/test_kernel_source_invariants.py`.
10. **Q: What happens at 10 Gbps line rate or on multi-core NICs?**
    - **A**: Two documented limits apply (`docs/LIMITATIONS.md` §6, `docs/RESOURCE_MODEL.md`): (1) initial checkpoints require user-space ONNX inference (~tens of microseconds per event), so sustained millions of *new* flows/sec will trigger watchdog load shedding (`cfg.shed = 1`) and Tier-0 SYN rate limiting; (2) under Generic XDP without RSS/RPS symmetric hashing, simultaneous LAN/WAN packets of one 5-tuple on two CPUs can race on `flow_state` (`OPEN-V2-02`).

---

### Encrypted Features, Model Choice & Calibration (Q11–Q21)

11. **Q: How can you detect attacks in TLS 1.3 traffic without decrypting the payload?**
    - **A**: Encryption hides payload bytes, not packet sizes, directions (`LAN->WAN` vs `WAN->LAN`), or inter-arrival times (`ips/features.py`, `docs/ETHICS.md`). Our canonical `3N+8` vector (`56` floats at `N=16`) captures burst sizes, direction asymmetry, and log-scaled inter-packet timing (`FEATURE_SCHEMA_VERSION = 2`).
12. **Q: Why exclude IP addresses, ports, SNI, and JA3/JA4 fingerprints from the model?**
    - **A**: Including IPs, ports (`8443` vs `443`), or lab TLS client fingerprints (`JA4`) creates shortcut learning where a model memorizes lab topology (`172.30.0.10` in TQH-C2 D) instead of traffic behaviour (`ips/features.py::assert_no_forbidden_features`, `docs/EXPERIMENT_PLAN.md`).
13. **Q: Why use an unsupervised Autoencoder instead of a supervised Random Forest or XGBoost classifier?**
    - **A**: Supervised classifiers require labelled examples of every attack family during training and fail when faced with unseen C2 frameworks or exfiltration schedules. Training strictly on benign traffic (`is_attack == 0`, `ips/models/train.py`) lets reconstruction error score deviations without attack labels.
14. **Q: Why did unmasked scoring invert the smoke ROC (`AUROC ≈ 0.32`) in Prompt 8, and what is `BUG-01`?**
    - **A**: Short flows (`valid_len < 16`) have trailing zeros in `size_k..size_15`. Without `build_valid_mask_matrix`, zero-padded slots diluted reconstruction MSE on short attack flows (`docs/KNOWN_ISSUES.md` `BUG-01`, `P9.1`). We now enforce strict `3N+8` mask validation during both training and INT8 ONNX scoring (`ips/models/quantize.py::score_masked_onnx`) and quantify `ablation_no_mask` in `demo/evidence/real/results_ablation.csv`.
15. **Q: Why divide `log10(1 + iat_us)` by `7.0` and clip to `1.5`?**
    - **A**: Raw `log10(1 + iat_us)` spans `[0, ~8]`, whereas `size_i` and `dir_i` lie in `[0, 1]`, causing inter-arrival timing variance (`~50x` squared weight) to drown out packet-size anomalies and inflate cross-device false positives (`P9.2`, mutant `M17`, `ablation_no_log_iat_norm` in `results_ablation.csv`).
16. **Q: Why use Extreme Value Theory (`EVT` POT/GPD) instead of `mean + 3σ`?**
    - **A**: Reconstruction errors on encrypted traffic are heavy-tailed and right-skewed, violating Gaussian assumptions (`demo/figures/real/fig3_real_threshold_calibration.png`, `results_threshold_calibration.csv`). Peaks-Over-Threshold fits a Generalized Pareto Distribution (`ips/models/evt.py`, Siffer et al. KDD 2017) directly to tail exceedances above the 90th benign percentile.
17. **Q: How does Split-Conformal calibration compare with EVT, and when does Conformal fail?**
    - **A**: Split-conformal (`compute_split_conformal_threshold`) guarantees finite-sample $\text{FPR} \le \alpha$ under exchangeability without parametric tail assumptions **only when $\alpha \ge 1/(n_{\text{cal}}+1)$** (`docs/LIMITATIONS.md` §5, `tests/test_prop_thresholds.py`). Below $1/(n_{\text{cal}}+1)$ (e.g., $\alpha = 10^{-4}$ with $n_{\text{cal}} \approx 2{,}600$), conformal runs out of order statistics (`valid_regime = False`) and EVT extrapolation is required.
18. **Q: Does INT8 dynamic quantization hurt detection accuracy?**
    - **A**: Across random matrices (`tests/test_prop_onnx_quantization.py`) and real TQH-C2 D flows (`Autoencoder_FP32` vs `Autoencoder_INT8` in `demo/evidence/real/results_main.csv`), INT8 preserves Spearman rank correlation $\ge 0.90$ and virtually identical AUROC while cutting ONNX model size (`docs/RESOURCE_MODEL.md`).
19. **Q: How do you handle truncated pcaps or non-initial IPv4 fragments?**
    - **A**: Payload length is computed from IP/TCP/UDP header length fields (`ip.len - ip.hl*4 - tcp.off*4`) rather than captured buffer length (`ips/offline/pcap_to_flows.py:221`), and non-initial IPv4 fragments (`frag_off & 0x1FFF != 0`) are skipped before L4 header parsing in both C and Python (`BUG-07`, `tests/test_prop_pcap_to_flows.py`).
20. **Q: Why did offline `ttv_p95` drop from 12.2 hours to 54.8 seconds in Prompt 9 Item 3?**
    - **A**: Before `P9.3`, `pcap_to_flows.py` lacked the kernel's `flow_idle_s = 120` s timeout, gluing periodic UDP 5-tuples hours apart into a single flow (`docs/DATASET_AUDIT.md` §2.3). Matching the kernel's 120 s idle and `FIN/RST + SYN` reset rules aligned offline and fast-path flow lifecycles (`mutant M22`).
21. **Q: What happens if an early-packet attack finishes in 1–3 payload packets?**
    - **A**: Inline XDP passes packets while `valid_len < 4`, so single-packet exploits leak before checkpoint `k=4` (`docs/LIMITATIONS.md` §3). Repeated short connections from the same host pair are instead targeted by Tier-0 SYN limiting (`ebpf/ips_engine.c`) and Tier-2 `SlowC2Tracker` (`ips/drift/periodicity.py`).

---

### Concept Drift, Poisoning Guard & Slow-C2 Tracking (Q22–Q31)

22. **Q: Why not simply retrain or recalibrate whenever ADWIN detects drift?**
    - **A**: Unguarded ADWIN recalibration (`plain_adwin_recalib` / `plain_adwin_retrain`) treats attacker-injected traffic as benign drift, inflating the threshold until real attacks pass undetected ("boiling frog" poisoning, Rubinstein et al. IMC 2009; `demo/figures/real/fig4_real_cross_domain_and_drift_replay.png`).
23. **Q: Explain the four gates `G1–G4` of `PoisoningAwareDriftGuard`.**
    - **A**: Implemented in `ips/drift/guard.py`: **G1** requires drift to persist across $\ge 2$ consecutive windows; **G2** requires $\ge \lceil 0.60 \times K \rceil$ devices in a class ($K \ge 3$) to shift together; **G3** rejects periodic C2-like streams (`CV <= 0.30` or FFT peak); **G4** validates the candidate threshold on a frozen benign **Anchor** set and frozen DEV-attack **Canary** set, followed by bounded step $\gamma = 1.30$ and post-update rollback.
24. **Q: Where does `PoisoningAwareDriftGuard` fail?**
    - **A**: Three documented boundaries (`docs/LIMITATIONS.md` §4, `docs/RESULTS_OFFLINE.md`): (1) **Scenario S4**: if an attacker compromises $\ge 60\%$ of devices in a class *and* injects non-periodic chaff, G2 and G3 are bypassed — only G4's canary floor and bounded step $\gamma$ cap how far the threshold can move; (2) classes with $< 3$ devices cannot use G2 (`REJECTED_G2_UNAVAILABLE_SMALL_CLASS`); (3) anonymised backbone datasets like `CESNET` lack device IDs, disabling G2 (`B5`).
25. **Q: What if an adaptive attacker knows all the rules of `G1–G4`?**
    - **A**: Tested in Phase 5.2 (`demo/evidence/real/adaptive_poisoning_study.csv`): an attacker controlling $< 60\%$ of a class is blocked by G2 regardless of timing; an attacker controlling $\ge 60\%$ who mimics aperiodic IATs (`CV > 0.35`) and keeps candidate scores just below the G4 canary cliff can nudge $\tau$ up only up to the G4 anchor/canary tolerance (`eps_canary_tpr = 0.08`), bounded per step by $\gamma = 1.30$.
26. **Q: How does `SlowC2Tracker` work, and what is its false-positive rate on real benign traffic?**
    - **A**: `SlowC2Tracker` (`ips/drift/periodicity.py`) records connection start timestamps per `(src_ip, dst_ip, dst_port)` and flags pairs with $\ge 8$ connections whose inter-connection `CV <= 0.35` (or FFT spectral ratio $\ge 3.5$ with `CV <= 0.55`). On TQH-C2 D (`docs/DATASET_AUDIT.md` §1.2), it flags `71/71` C2 pairs with $\ge 8$ connections and `0/157` (`0.00%`) benign pairs; IoT-23 cron/NTP periodicity false positives are also reported in Phase 5.4. In the live engine the tracker is alert-only and never blocks.
27. **Q: Why does `SlowC2Tracker` get `0%` recall on `1,800 s` and `3,600 s` beacons in TQH-C2 D?**
    - **A**: Requiring `min_connections = 8` at `1,800 s` (30 min) or `3,600 s` (1 h) intervals requires $7 \times 0.5 = 3.5$ hours to $7$ hours of observation, whereas each TQH-C2 D cell capture spans ~1.2 hours (`docs/DATASET_AUDIT.md` §1.3, `demo/figures/real/fig5_real_interval_jitter_breakdown.png`). That limitation motivates combining Tier-2 with Tier-1 per-flow scoring.
28. **Q: What is the White-Box Cost-of-Evasion Curve (`Q = 200`)?**
    - **A**: Instead of testing only static attacks, an adaptive white-box optimizer (`ips/drift/evasion_cost.py`, Phase 5.3) spends $Q = 200$ queries tuning chunk size, padding, and inter-packet delay to minimize detection probability while maintaining minimum exfiltration goodput (`KB/s`) or maximum C2 latency (`s`), quantifying the padding/delay tax forced onto the attacker (`white-box, offline, model only`).
29. **Q: Why did cross-domain zero-shot transfer onto `IoT-23` show elevated FPR?**
    - **A**: TQH-C2 D benign traffic consists primarily of TCP/443 HTTPS web browsing (`86.5%` TCP), whereas `IoT-23` (`Hue`, `Echo`, `Somfy`) is `72.7%` short UDP/NTP/SSDP/DNS IoT control traffic (`docs/DATASET_AUDIT.md` §2.4, `demo/evidence/real/results_main.csv`). Models trained on enterprise HTTPS view IoT UDP timing/sizes as out-of-distribution until site-specific calibration or guarded drift adaptation runs (`fig4_real_cross_domain_and_drift_replay.png`).
30. **Q: Did you tune hyperparameters or thresholds on the real test split?**
    - **A**: No (`Rule R5`). `docs/EXPERIMENT_PLAN.md` (`v1.0`, commit `2db779a`) was frozen in git **before** `TQH-C2_pcap_D_merlin_h2.zip` was downloaded or evaluated, splits are strictly capture-disjoint (`0` capture overlap), and every test-split read is logged with UTC time and SHA-256 in `TEST_ACCESS.log`.
31. **Q: Why use Public Datasets (`TQH-C2`, `IoT-23`) offline instead of replaying them through XDP?**
    - **A**: Public pcaps have fixed historical timestamps and external endpoints; replaying them over loopback does not produce closed-loop TCP reactions when XDP drops a packet (`docs/LIMITATIONS.md` §5). Offline evaluation tests the exact shared `3N+8` feature and model code honestly, while closed-loop TCP/TLS drop behaviour belongs to live namespace traffic in Prompt 7.

---

### Rigour, Novelty, Verification Status & Ethics (Q32–Q42)

32. **Q: What is actually novel here vs. already done in prior literature?**
    - **A**: As documented in `docs/NOVELTY_CHECK.md` across 19 literature searches (`34` verified citations), each individual component (`XDP`, `autoencoders`, `EVT`, `conformal`, `C2 FFT/CV`, `boiling-frog defense`) is **`INCREMENTAL`** over prior work (`Hoiland-Jorgensen 2018`, `Mirsky 2018`, `Siffer 2017`, `Rubinstein 2009`, `Tegeler 2012`). To the best of our knowledge after those searches, the **closed-loop integration** of progressive `[4,8,16]` early-drop/late-bypass XDP caching, masked INT8 early-flow AE + EVT/conformal calibration, multi-device `G1–G4` poisoning-aware drift guard, and two-timescale C2 tracking is a **`NOVEL COMBINATION`**.
33. **Q: Does your system detect "Zero-Day Attacks" as written in the title?**
    - **A**: Only in the narrow unsupervised sense **"unseen-by-the-model, trained on benign only"** (`docs/RESULTS_OFFLINE.md`, `docs/TITLE_DECISION.md`). We never claim CVE exploit detection, and `docs/TITLE_DECISION.md` proposes replacing *"Zero-Day Attacks"* with *"Unseen Attacks"* upon guide approval (`TITLE_DECISION_PENDING`).
34. **Q: Why does the title say "On-Device ... Resource-Constrained Smart Systems" when you haven't tested on a Raspberry Pi?**
    - **A**: That registered working title predates the hardware availability boundary (`Rule R4`). Every document carries an explicit scope banner, `docs/RESOURCE_MODEL.md` provides exact map-byte formulas and clearly labelled analytical extrapolations, and `docs/TITLE_DECISION.md` offers 3 scope-accurate title revisions for the guide.
35. **Q: What is NOT done yet in this repository?**
    - **A**: The live work is partly done and partly open. Done (`USER-REPORTED-VM`, Ubuntu VM under VirtualBox, generic XDP): `ebpf/ips_engine.c` loads and runs (`S4`, `S6e`, `S6c` PASS) and a quick, single-repetition `E1–E8` pack ran (`docs/VM_E1_E8_RESULTS_2026-12-22.md`). Not done: `S6` kernel-vs-offline timing equivalence FAILS the pre-registered bound (`docs/S6_DIAGNOSIS.md` §6); live detection of the five lab attack scripts was not demonstrated; no bare-metal, native-XDP or Raspberry Pi measurement; no `--full` repetition; profile S (`256` MB) could not start the BCC engine.
36. **Q: If you haven't run the C code in Linux yet, how confident can you be that `ebpf/ips_engine.c` isn't broken?**
    - **A**: We no longer rely on inference alone: the kernel program was loaded in a VirtualBox VM and passed attach (`S4`), kernel-drop (`S6e`) and flow-lifecycle (`S6c`) checks, on top of the static checks (`docs/KERNEL_STATIC_CHECKS.md`). Running it also exposed a real bug in the Python side (the BCC backend lacked `get_verdict`, so enforce mode crashed on a real kernel), which the mock-based unit tests had missed; it is fixed with a regression test. The remaining uncertainty is timing equivalence (`S6` FAIL) and behaviour on real hardware.
37. **Q: How do you know your unit tests aren't weak or tautological?**
    - **A**: We run a **28-mutant adversarial mutation suite** (`audit/mutation_runner.py`, `audit/mutation_results.md`) injecting realistic bugs into feature scaling, mask validation, canonical key symmetry, idle splitting, TTL expiry, conformal indexing, and drift step bounds: **`28 / 28 KILLED, 0 SURVIVED, 0 INVALID`**, alongside 7 Hypothesis property/fuzz suites (`> 80%` branch+line coverage on core modules).
38. **Q: How would you validate this on a physical Raspberry Pi 4/5 after Prompt 7?**
    - **A**: Flash Ubuntu Server 24.04 ARM64 (`linux-raspi` kernel $\ge 6.8$ with BTF), bridge two Ethernet interfaces (built-in `eth0` + USB3 Gigabit NIC `eth1`), export `artifacts/models_v1/ae_ckpt_k{4,8,16}_int8.onnx` (`< 100 KB` total), attach `ebpf/ips_engine.c` via BCC (or migrated `libbpf` CO-RE), and measure `iperf3` throughput, CPU %, temperature, and drop latency between physical IoT clients and an upstream TLS server.
39. **Q: How do you ensure no hand-typed or stale numbers appear in the research paper?**
    - **A**: `paper/fill_numbers.py` populates every `{{key}}` placeholder directly from `demo/evidence/real/*.csv` and renders unmeasured Linux metrics as **`[PENDING — Prompt 7: ...]`** (`tests/test_paper_numbers_p10.py` fails if untemplated result numbers appear in the template).
40. **Q: What are the main threats to validity of your offline TQH-C2 D results?**
    - **A**: (1) Lab-generated benign background (`benign_traffic_v2.py`) is cleaner than noisy residential networks; (2) only one C2 framework/transport (`Merlin HTTP/2-over-TLS`) is tested in Testbed D; (3) only `4` held-out test captures exist for cluster-bootstrap CIs (`paper/main.md` §10, `docs/RESULTS_OFFLINE.md`).
41. **Q: What ethical safeguards are built into the project?**
    - **A**: Only public CC-BY-4.0 datasets are used (`DATA_CARD.md`), zero payload decryption or PII/IP/SNI logging occurs in models (`ips/features.py`), no offensive malware/implants are distributed, and the engine defaults to `observe` + fail-open (`docs/ETHICS.md`).
42. **Q: How long will the remaining Linux VM step (`Prompt 7`) take, and how is it de-risked?**
    - **A**: `docs/LINUX_RUNBOOK.md` provides copy-pasteable Ubuntu 22.04/24.04 commands plus fixes for the 10 likeliest BCC/XDP/VM failures, `scripts/linux_preflight.sh` checks kernel/BTF/BCC/veth readiness in `< 5 s`, and `docs/PROMPT7_INPUTS.md` + `artifacts/models_v1/` let the VM reuse the extracted Parquet tables and trained INT8 models immediately.

43. **Q: Your live test flagged none of the attacks. Does the system work?**
    - **A**: Not yet known for the live path. The quick VM run of 2026-12-22 is invalid for detection: the engine loaded no ONNX model in that run (it looked for a git-ignored model card) and scored with a placeholder at threshold 0.25. The defect is fixed and the tests are pre-registered (`docs/PREREG_LIVE_DETECTION.md`). What is shown today: offline detection on public captures, and a kernel path that drops and tracks flows.
44. **Q: Why did the `256` MB resource profile fail, and what is the real footprint?**
    - **A**: The BCC engine could not create its BPF `events` map under a `256` MB cgroup (`Cannot allocate memory`). The peak-memory figure from that run is withdrawn because no model was loaded. The cause (BPF map memory charged to the cgroup) is a hypothesis. Future work: a leaner `libbpf` (CO-RE) loader.
45. **Q: Why is throughput `84%` lower with XDP attached?**
    - **A**: Measured with `iperf3` on veth inside a VirtualBox VM using generic (SKB-mode) XDP with the Python engine running (with the placeholder scorer): `28,089` vs `4,472` Mbit/s (`USER-REPORTED-VM`). This is not native-driver XDP or real hardware, so it is an upper bound on overhead for this setup, not a gateway benchmark.

46. **Q: Were your trained models running in the first live test?**
    - **A**: No. We found this ourselves afterwards: the engine loaded no model and used a placeholder scorer. We withdrew those detection, false-positive and latency figures, fixed the loader so it refuses to start without the models, and wrote the pass/fail rules before rerunning.
47. **Q: Does the drift guard run inside the live engine?**
    - **A**: No. It is evaluated only by offline replay. Live thresholds are fixed. The beacon tracker runs live but only raises alerts.
