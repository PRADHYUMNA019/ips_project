# Pre-Registered Real-Data Offline Experimental Results (`docs/RESULTS_OFFLINE.md`)

> **Evidence Class**: `REAL PUBLIC DATA` — **lab-emulated, one C2 family (Merlin), 4 test captures, offline** Python evaluation (`V1 / V3-offline`) using shared feature code (`ips/offline/pcap_to_flows.py`, `ips/features.py`, `FEATURE_SCHEMA_VERSION = 2`).
> **Kernel / Inline Status**: **NO live Linux ML anomaly detection or inline attack packet dropping ran in this evaluation (`docs/LINUX_EVIDENCE.md`; full inline evaluation remains Prompt 7).**
> **Pre-Registration Compliance (Rule R5)**: Evaluated strictly once under frozen plan [docs/EXPERIMENT_PLAN.md](file:///c:/Users/Dell/finalyr_project/docs/EXPERIMENT_PLAN.md) (`v1.0`, committed in `2db779a` prior to downloading `TQH-C2_pcap_D_merlin_h2.zip` or touching any test split). Both test-split reads are logged in [TEST_ACCESS.log](file:///c:/Users/Dell/finalyr_project/TEST_ACCESS.log) with SHA-256 digests (`tqh_c2_d_test.parquet`: `3,589` rows; `iot23_benign_flows.parquet`: `1,447` rows). **Zero test-set tuning was performed; all weak and negative results are reported as-is.**
> **Terminology Covenant**: None of the evaluated attacks are claimed as zero-day exploits in the wild. Because every anomaly detector (`Autoencoder_INT8`, `Autoencoder_FP32`, `IsolationForest`, `OneClassSVM`, `PacketSizeStatsThreshold`) is trained exclusively on benign flows (`is_attack == 0`), the evaluation regime is strictly **"unseen-by-the-model, trained on benign only"**.

---

## 1. Datasets, Capture-Disjoint Splits & Reachability Summary

| Dataset & Split | Independent Captures | Total Flows | Benign (`0`) | `malicious_c2` (`1`) | Notes |
|---|---|---:|---:|---:|---|
| **`TQH-C2 Testbed D` — `train`** | `D_i30_j0`, `D_i300_j0`, `D_i1800_j0`, `D_i3600_j30` | `3,027` | `3,027` | `0` *(748 C2 discarded)* | Fits scalers and trains unsupervised models (`seeds 42–46`). |
| **`TQH-C2 Testbed D` — `calibration`** | `D_i30_j30`, `D_i1800_j70`, `D_i3600_j70` | `2,511` | `2,511` | `0` *(532 C2 discarded)* | Calibrates `EVT (POT/GPD)`, `Split-Conformal`, `Mean+3σ`; `G4` anchor. |
| **`TQH-C2 Testbed D` — `validation`** | `D_i300_j30` | `639` | `524` | `115` *(tracker/diag only)* | Unsupervised AE validation loss early-stopping + pre-planned diagnostics. |
| **`TQH-C2 Testbed D` — `test` (FROZEN)** | `D_i30_j70`, `D_i300_j70`, `D_i1800_j30`, `D_i3600_j0` | `3,589` | `3,020` | `569` | Covers all 4 intervals (`30, 300, 1800, 3600 s`) & all 3 jitters (`0, 30, 70%`). |
| **`Aposemat IoT-23` — cross-domain benign** | `4-1` (Hue), `5-1` (Echo), `7-1` (Somfy `01..06`) | `1,447` | `1,447` | `0` | `72.7%` UDP, `10.16%` TLS; zero target-domain training (`RQ4`). |

- **Exact label join & packet conservation** ([join_and_leakage_report.json](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/join_and_leakage_report.json)): `1,212,723` raw Ethernet frames parsed across 12 `TQH-C2` pcaps (`0` corrupt frames; `11,046 / 11,046 = 100.00%` exact canonical 5-tuple + timestamp matches against `TQH-C2_labels_D.zip`; `0` capture overlap across splits).
- **Critical raw-pcap finding on C2 flow length** ([tqh_c2_pcap_audit.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/tqh_c2_pcap_audit.csv)): Across all `1,964` Merlin HTTP/2-over-TLS C2 flows, **`97.76%` reach `k = 4`** (`p50 TTV = 15.5 ms`), **`97.71%` reach `k = 8`** (`p50 TTV = 15.6 ms`), and **only `63.03%` (`1,238 / 1,964`; `359 / 569 = 63.09%` in `test`) reach `k = 16` payload packets** (`p50 TTV = 30.0–31.0 s` on `30–1800 s` cells). Roughly half of each 30–32-packet TCP/TLS connection consists of zero-payload TCP/HTTP2 `ACK` segments, so `36.97%` of real C2 polling connections terminate at `14–15` payload packets without ever reaching `k = 16`.

---

## 2. `(a)` Lab-Emulated Encrypted C2 Detection on `TQH-C2 Testbed D` (`RQ1`–`RQ3`)

### 2.1 `RQ1`: Per-Checkpoint Detection & Five Baselines ([results_main.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/results_main.csv))

Table 1 reports 5-seed (`42–46`) `mean ± SD` on **flows reaching checkpoint `k` (`reach_k`, matching kernel XDP checkpoint emission)** on held-out `TQH-C2` test captures (`k = 4, 8`: `n = 3,574` [`3,020` benign, `554` C2]; `k = 16`: `n = 2,757` [`2,398` benign, `359` C2]). Capture-level cluster bootstrap 95% CIs (`B = 1,000` resamples of the 4 test captures) are shown for achieved benign FPR at $\alpha = 10^{-2}$.

| `k` | Model (`unseen-by-the-model, trained on benign only`) | Seeds | `AUROC` | `AUPRC` | `TPR` @ $\alpha=10^{-3}$ | Achieved `FPR` ($\alpha=10^{-3}$) | `TPR` @ $\alpha=10^{-2}$ | Achieved `FPR` ($\alpha=10^{-2}$) `[95% Capture CI]` | Oracle `TPR` (`FPR≤0.01`) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `4` | **`Autoencoder_INT8`** | `5` | `0.9658 ± 0.0059` | `0.6580 ± 0.0293` | `0.0043 ± 0.0022` | `0.00437` | `0.0054 ± 0.0000` | `0.01934 [0.01116, 0.02643]` | `0.0054` |
| `4` | `Autoencoder_FP32` | `5` | `0.9651 ± 0.0061` | `0.6545 ± 0.0291` | `0.0043 ± 0.0022` | `0.00417` | `0.0054 ± 0.0000` | `0.01907 [0.01099, 0.02599]` | `0.0054` |
| `4` | `OneClassSVM` | `1` | `0.9865` | `0.8022` | `0.0000` | `0.00430` | `1.0000` | `0.01755 [0.00943, 0.02520]` | `0.0054` |
| `4` | `IsolationForest` | `5` | `0.8966 ± 0.0184` | `0.4226 ± 0.0367` | `0.0000 ± 0.0000` | `0.00046` | `0.0000 ± 0.0000` | `0.01252 [0.00607, 0.01885]` | `0.0000` |
| `4` | `PacketSizeStatsThreshold` | `1` | `0.8593` | `0.2849` | `0.0000` | `0.00497` | `0.0000` | `0.01689 [0.01372, 0.01888]` | `0.0000` |
| `4` | `SlowC2TrackerAlone` | `1` | `0.7570` | `0.7387` | `0.5307` | `0.00000` | `0.5307` | `0.00000 [0.00000, 0.00000]` | `0.5307` |
| `4` | `RandomScorer` | `5` | `0.5031 ± 0.0074` | `0.1565 ± 0.0053` | `0.0025 ± 0.0009` | `0.00159` | `0.0097 ± 0.0029` | `0.01185 [0.00803, 0.01478]` | `0.0097` |
| `8` | **`Autoencoder_INT8`** | `5` | **`0.9967 ± 0.0005`** | **`0.9639 ± 0.0064`** | **`0.6935 ± 0.1104`** | **`0.00384`** | **`0.9852 ± 0.0113`** | **`0.01417 [0.00559, 0.02169]`** | **`0.9751`** |
| `8` | `Autoencoder_FP32` | `5` | `0.9967 ± 0.0005` | `0.9641 ± 0.0057` | `0.6996 ± 0.1363` | `0.00384` | `0.9848 ± 0.0118` | `0.01450 [0.00583, 0.02218]` | `0.9773` |
| `8` | `OneClassSVM` | `1` | `0.9982` | `0.9798` | `0.0000` | `0.00000` | `1.0000` | `0.01556 [0.00515, 0.02211]` | `0.9801` |
| `8` | `IsolationForest` | `5` | `0.9540 ± 0.0102` | `0.6484 ± 0.0392` | `0.0000 ± 0.0000` | `0.00000` | `0.0227 ± 0.0257` | `0.01258 [0.01061, 0.01416]` | `0.0004` |
| `8` | `PacketSizeStatsThreshold` | `1` | `0.8815` | `0.4487` | `0.0451` | `0.00364` | `0.1011` | `0.01258 [0.00980, 0.01674]` | `0.1011` |
| `8` | `SlowC2TrackerAlone` | `1` | `0.7570` | `0.7387` | `0.5307` | `0.00000` | `0.5307` | `0.00000 [0.00000, 0.00000]` | `0.5307` |
| `8` | `RandomScorer` | `5` | `0.4976 ± 0.0067` | `0.1540 ± 0.0053` | `0.0011 ± 0.0014` | `0.00159` | `0.0094 ± 0.0040` | `0.01245 [0.00945, 0.01590]` | `0.0105` |
| `16` | **`Autoencoder_INT8`** | `5` | **`0.9999 ± 0.0000`** | **`0.9994 ± 0.0004`** | **`0.9944 ± 0.0068`** | **`0.00092`** | **`1.0000 ± 0.0000`** | **`0.01084 [0.00830, 0.01445]`** | **`1.0000`** |
| `16` | `Autoencoder_FP32` | `5` | `0.9999 ± 0.0000` | `0.9994 ± 0.0004` | `0.8780 ± 0.2371` | `0.00108` | `1.0000 ± 0.0000` | `0.01101 [0.00841, 0.01437]` | `1.0000` |
| `16` | `OneClassSVM` | `1` | `0.9996` | `0.9905` | `1.0000` | `0.00125` | `1.0000` | `0.01418 [0.01036, 0.01798]` | `1.0000` |
| `16` | `IsolationForest` | `5` | `0.9849 ± 0.0046` | `0.8381 ± 0.0450` | `0.0479 ± 0.0505` | `0.00058` | `0.4685 ± 0.1437` | `0.01176 [0.00953, 0.01468]` | `0.3326` |
| `16` | `PacketSizeStatsThreshold` | `1` | `0.9662` | `0.8565` | `0.4791` | `0.00125` | `0.6574` | `0.01084 [0.00842, 0.01396]` | `0.6574` |
| `16` | `SlowC2TrackerAlone` | `1` | `0.7343` | `0.6983` | `0.4847` | `0.00000` | `0.4847` | `0.00000 [0.00000, 0.00000]` | `0.4847` |
| `16` | `RandomScorer` | `5` | `0.5083 ± 0.0178` | `0.1346 ± 0.0083` | `0.0022 ± 0.0027` | `0.00259` | `0.0162 ± 0.0081` | `0.01268 [0.00891, 0.01642]` | `0.0117` |

**Plain-language reading of `RQ1`**:
1. **At `k = 4` (first 4 TLS handshake payload packets)**: `Autoencoder_INT8` ranks unseen C2 above `96.6%` of benign flows (`AUROC = 0.9658`), **yet achieves only `0.54%` recall at `FPR ≤ 0.01`** (`oracle_tpr_at_exact_fpr_1e2 = 0.0054` for *both* `Autoencoder_INT8` and `OneClassSVM`, while `TPR` jumps to `100%` at `FPR = 0.055`). **Hypothesis (unproven)**: in the first 4 packets (`ClientHello`, `ServerHello`, TLS 1.3 handshake records), `~2–4%` of benign TLS sessions appear to exhibit handshake sizes/IATs with higher reconstruction error than Go/Merlin TLS handshakes, preventing strict `1%` FPR separation at `k = 4` (`OneClassSVM` hits `TPR = 1.0` only because its calibrated `0.01` threshold lands at `achieved FPR = 1.76%`).
2. **At `k = 8` (first 8 payload packets, reached in `15.6 ms` median)**: Once packets `5–8` capture HTTP/2 `SETTINGS`, `WINDOW_UPDATE`, and initial encrypted C2 polling frames, `Autoencoder_INT8` reaches **`AUROC = 0.9967 ± 0.0005`** and **`TPR = 98.52% ± 1.13%`** at `achieved FPR = 1.42%` (`oracle TPR@exact 1% FPR = 97.51%`), dramatically outperforming `IsolationForest` (`TPR = 2.27%`) and `PacketSizeStatsThreshold` (`TPR = 10.11%`), while matching `OneClassSVM` (`98.01%` oracle TPR) with fixed `O(d)` INT8 matrix inference (`25.5 µs` p50) instead of `O(N_sv · d)` support-vector evaluations.
3. **At `k = 16` (`reach_k`)**: On the `63.09%` of C2 flows that actually reach 16 payload packets, `Autoencoder_INT8` achieves **`AUROC = 0.9999`** and **`TPR = 99.44%` at `achieved FPR = 0.00092` ($\alpha = 10^{-3}$)** (`100.0%` at $\alpha = 10^{-2}$, `achieved FPR = 0.01084`). Dynamic `INT8` quantization causes zero accuracy loss relative to `Autoencoder_FP32` (`31.3%` model size reduction at `k = 16`, `21.57 KB -> 14.82 KB`).
4. **Important failure in offline `all_flows_masked` scoring at `k = 16`**: When the `k = 16` autoencoder (trained exclusively on `reach_k` flows where `valid_len = 1.0`) is forced offline to score *short* `< 16`-packet benign flows (`all_flows_masked` row in `results_main.csv`), benign FPR inflates from `0.01084` to **`0.19166` (`19.17%`)** because `valid_len < 1.0` shifts hidden-layer activations out of the `k = 16` training manifold. In the actual progressive architecture (`RQ2` below), `k = 16` is **never** called on flows with `< 16` payload packets!

---

### 2.2 `RQ2`: Progressive `[4, 8, 16]` vs. Single Fixed Checkpoints ([results_delay.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/results_delay.csv))

Evaluated end-to-end across **all `3,589` held-out test flows (`3,020` benign, `569` C2)** at target $\alpha = 0.01$ (`seeds 42–46`):

| Scheme | Achieved Benign `FPR` | End-to-End C2 `TPR` | Mean Verdict Packet (Detected) | Mean C2 Payload Packets Before Drop | Packets Saved vs. `single_k16` | Mean C2 `TTV` (`s`) | Median (`p50`) C2 `TTV` (`s`) | `p95` C2 `TTV` (`s`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `single_k4` | `0.01934` | `0.0053 ± 0.0000` | `4.00` | `17.83` | `-2.83` | `0.017` | `0.016` | `0.018` |
| `single_k8` | `0.01417` | `0.9592 ± 0.0110` | `8.00` | `8.01` | `+7.00` | `0.016` | `0.016` | `0.021` |
| `single_k16` | `0.00861` | `0.6309 ± 0.0000` | `16.00` | `15.01` | `0.00` | `24.536` | `31.022` | `31.033` |
| **`progressive_4_8_16_equal`** | **`0.01192`** | **`0.9497 ± 0.0066`** | **`8.14`** | **`8.15`** | **`+6.86`** | **`0.407`** | **`0.016`** | **`0.021`** |
| `progressive_4_8_16_front_loaded` | `0.01245` | `0.9480 ± 0.0059` | `8.15` | `8.17` | `+6.84` | `0.466` | `0.016` | `0.021` |
| `SlowC2TrackerAlone_8conns` | `0.00000` | `0.5167` | — *(8th conn)* | `17.90` | — | `657.990` | `657.470` | `1008.530` |

**Key findings from `RQ2`**:
- **Why `single_k16` fails on `36.9%` of C2 flows**: Waiting for `k = 16` payload packets misses every short (`14–15`-packet) Merlin C2 flow, capping end-to-end recall at **`63.09%`** and incurring **`31.022 s` median (`24.536 s` mean)** detection delay because packet 16 often arrives only on the HTTP/2 keepalive/close exchange ~30 s later.
- **Progressive `[4, 8, 16]` (`equal` $\alpha/3$ budget)** raises end-to-end C2 recall from **`63.09%` to `94.97%` (`+31.88` pp)**, cuts leaked C2 payload packets from **`15.01` to `8.15` (`6.86` packets saved)**, slashes median time-to-verdict from **`31.022 s` to `0.016 s` (`16 ms`)**, and keeps achieved benign FPR tightly controlled at **`0.01192` (`1.19%` vs. `1.00%` target)**.
- **Honest trade-off vs. `single_k8`**: Overall, `single_k8` achieves `95.92%` recall at `1.42%` benign FPR (spending the full $\alpha = 0.01$ at `k = 8`), whereas `progressive_4_8_16_equal` achieves lower benign FPR (`1.19%`) and higher recall on ultra-slow `D_i1800_j30` (**`99.43%` vs. `95.43%`**) by catching residual flows at `k = 16`.
- **Per-interval / jitter breakdown** ([results_per_cell_breakdown.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/results_per_cell_breakdown.csv)): `progressive_4_8_16_equal` achieves `93.58%` recall on `30s/j70%`, `97.98%` on `300s/j70%`, `99.43%` on `1800s/j30%`, and `100.00%` on `3600s/j0%`. By contrast, `SlowC2TrackerAlone` (`>= 8` connections) gets `71.29%` on `30s/j70%`, **`1.01%` on `300s/j70%`**, and **`0.00%` on `1800s/j30%` and `3600s/j0%`** because ~1-hour captures contain fewer than 8 slow beacons per host pair.

---

### 2.3 `RQ3` & Ablations: Threshold Calibration (`EVT` vs. `Split-Conformal` vs. `Mean+3σ`) ([results_threshold_calibration.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/results_threshold_calibration.csv), [results_ablation.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/results_ablation.csv))

- **Tail calibration at `k = 16` (`n_calib = 1,952`, conformal floor $1/(n_{\text{cal}}+1) = 0.000512$)**:
  - At $\alpha = 10^{-4}$ (below the finite-sample conformal floor, `conformal_valid_regime = False`): `EVT (POT/GPD)` extrapolates smoothly (`achieved FPR = 0.00042`, `TPR = 0.7716`), whereas `Split-Conformal` saturates at `0.00058` and Gaussian `Mean + 3σ` fails by `200×` (`achieved FPR = 0.02002`).
  - At $\alpha = 10^{-3}$: `EVT` achieves **`0.00092`** (`[0.00020, 0.00180]`, `TPR = 0.9944`); `Split-Conformal` achieves `0.00058` (`TPR = 0.9911`).
  - At $\alpha = 10^{-2}$: `EVT` achieves **`0.01084`** (`[0.00825, 0.01448]`, `TPR = 1.0000`); `Split-Conformal` achieves **`0.01043`** (`TPR = 1.0000`).
- **Ablation summary** ([results_ablation.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/results_ablation.csv)):
  1. **`ablation_no_log_iat_norm`** (removing Prompt-9 `/ 7.0` `log_iat` normalization): Degrades `k = 8` `AUROC` from `0.9968 -> 0.9654`, `AUPRC` from `0.9710 -> 0.7555`, and **`TPR@0.01` from `0.9856 -> 0.4830` (`-50.26` pp)**, confirming on real traffic that unnormalized microsecond log-IATs dominate MSE and mask HTTP/2 payload-size structure at `k = 8`. (At `k = 4` alone, raw IAT increases `TPR@0.01` from `0.0316 -> 0.3852` because raw handshake RTT dispersion separates Docker C2 slightly earlier, at higher cross-seed variance `±0.012`.)
  2. **`ablation_no_mask`**: At `k = 4` (`all_flows_masked`), removing `build_valid_mask_matrix` drops `AUROC` from **`0.9667 ± 0.0058` to `0.8544 ± 0.1052`** and `AUPRC` from `0.6891 -> 0.4433`. Conversely, at `k = 16` (`all_flows_masked`), unmasked MSE accidentally lowers benign FPR on `< 16`-packet flows (`0.1917 -> 0.0129`) only because zero-padded slots dilute MSE by `k_actual / 16` — underscoring that in production each checkpoint model `k` must only score flows reaching `k` (`RQ2`).

---

## 3. `(b)` Cross-Domain Benign False-Positive Rate on `Aposemat IoT-23` (`RQ4a`)

> **Pre-Declared Cross-Domain Failure Criterion Triggered (`IoT-23 zero-shot FPR > 0.10` at $\alpha = 0.01$) — Reported Honestly Without Tuning.**

When models trained and calibrated **only** on `TQH-C2 Testbed D` benign traffic (`100%` TLS/HTTPS synthetic client generator) are evaluated **zero-shot without recalibration** on real `Aposemat IoT-23` smart-home captures (`1,447` benign flows across Philips Hue `4-1`, Amazon Echo `5-1`, and Somfy Doorlock `7-1`; `72.7%` UDP DNS/NTP/SSDP, `10.16%` TLS):

- **`Autoencoder_INT8` zero-shot benign FPR at $\alpha = 0.01$**: **`0.8183` (`81.8%`) at `k = 4`**, **`1.0000` (`100.0%`) at `k = 8`**, and **`1.0000` (`100.0%`) at `k = 16`**.
- **Every baseline exhibits the same cross-domain collapse**: `OneClassSVM` = `0.9748 / 0.9929 / 1.0000`; `IsolationForest` = `0.6860 / 0.5404 / 1.0000`; `PacketSizeStatsThreshold` = `0.7551 / 0.2624 / 0.4598`; `SlowC2TrackerAlone` = **`0.1237` (`12.37%`)** because real IoT hardware emits periodic benign NTP and cloud-heartbeat polling (`CV <= 0.35`).
- **Diagnostic root cause** ([diagnostics_failure_analysis.json](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/diagnostics_failure_analysis.json)): At `k = 16` (`seed 42`), `TQH-C2` calibration benign `p50 / p90 / p99` reconstruction errors are `[0.0065, 0.0210, 0.0488]` and `TQH-C2` Merlin C2 errors are `[0.1507, 0.2066, 0.2455]`, whereas `IoT-23` benign errors are **`[0.2245, 0.2696, 0.3003]`** — real UDP/IoT telemetry sits **further** from the `TQH-C2` HTTPS manifold than `TQH-C2` C2 does.

---

## 4. `(c)` Offline Real-Feature Drift & Poisoning Replay (`RQ4b`, [results_drift_replay.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/results_drift_replay.csv))

| Scenario (`12` windows, `k = 16` real scores/IATs) | Method | Initial `τ` | Final `τ` | Post-Shift Clean Benign `FPR` | Post-Shift Canary Attack `TPR` | Updates Accepted | Guard Rejections |
|---|---|---:|---:|---:|---:|---:|---:|
| **`Real_S3_SingleDevice_Poison`** *(1/4 devices poisoned)* | `static` | `0.049582` | `0.049582` | `0.2214` | `1.0000` | `0` | `0` |
| `Real_S3_SingleDevice_Poison` | `plain_adwin_recalib` | `0.049582` | `0.199526` | `0.0095` | **`0.1205`** *(poisoned)* | `2` | `0` |
| `Real_S3_SingleDevice_Poison` | `plain_adwin_retrain` | `0.049582` | `0.209502` | `0.0000` | **`0.1043`** *(poisoned)* | `2` | `0` |
| `Real_S3_SingleDevice_Poison` | **`guarded_G1_G4`** | `0.049582` | `0.049582` | `0.2214` | **`1.0000`** *(held)* | `0` | `9` |
| **`Real_S4_Coordinated_Poison`** *(3/4 devices, benign IATs)* | `plain_adwin_recalib` | `0.049582` | `0.251912` | `0.0429` | **`0.2435`** *(poisoned)* | `6` | `0` |
| `Real_S4_Coordinated_Poison` | `plain_adwin_retrain` | `0.049582` | `0.264508` | `0.0429` | **`0.2000`** *(poisoned)* | `6` | `0` |
| `Real_S4_Coordinated_Poison` | **`guarded_G1_G4`** | `0.049582` | `0.049582` | `0.2357` | **`1.0000`** *(held)* | `0` | `8` |
| **`Real_S1_Benign_IoT23_Shift`** *(TQH HTTPS → IoT-23 UDP)* | `plain_adwin_retrain` | `0.049582` | `0.291036` | `0.0036` | **`0.0000`** *(blinded)* | `5` | `0` |
| `Real_S1_Benign_IoT23_Shift` | **`guarded_G1_G4`** | `0.049582` | `0.049582` | **`1.0000`** *(refused)* | **`1.0000`** | `0` | `8` |

**Honest reading of `RQ4b`**:
1. **Poisoning defense works as designed (`Real_S3`, `Real_S4`)**: Unguarded `ADWIN` recalibration/retraining raises `τ` from `0.0496` to `0.200–0.265`, collapsing canary C2 recall from `100%` to **`10.4%–24.3%`**. `PoisoningAwareDriftGuard` (`G1–G4`) rejects all `9/9` (`S3`) and `8/8` (`S4`) poisoned windows, maintaining **`100.0%` canary recall**.
2. **Fundamental limit exposed on `Real_S1_Benign_IoT23_Shift`**: Because `IoT-23` benign scores (`p50 = 0.2245`) exceed `TQH-C2` canary C2 scores (`p50 = 0.1507`), **no scalar threshold `τ` on the `TQH-C2` model can simultaneously achieve low `IoT-23` FPR and high `TQH-C2` C2 recall**: unguarded `ADWIN` lowers FPR to `0.36%` only by blinding C2 recall to `0.0%`, while `guarded_G1_G4` rightly refuses those updates via `G4` (`canary_tpr >= 0.85`), leaving `IoT-23` FPR at `1.00`.

---

## 5. "Does Not Generalise Because..." — Explicit Scope & Validity Boundaries

1. **Zero-shot cross-environment transfer fails (`81.8%–100%` FPR on `IoT-23`) because normal traffic is device- and protocol-specific**: An unsupervised autoencoder trained solely on synthetic lab HTTPS (`TQH-C2` `benign_traffic_v2.py`, `100%` TLS) treats legitimate UDP/NTP/SSDP/mDNS IoT traffic as extreme anomalies (`p50 = 0.2245 > C2 p50 = 0.1507`). **Deployment requires per-device-class benign baseline training and calibration on the target network**; threshold drift adaptation (`G1–G4`) only tracks gradual intra-class drift, not wholesale device/protocol replacement.
2. **`TQH-C2 Testbed D` has low benign background diversity and a single C2 family**: All 12 captures come from one Docker bridge (`benign_gen` + Go-based **Merlin HTTP/2-over-TLS**). High in-domain separability at `k = 8` (`AUROC = 0.9967`) and `k = 16` (`AUROC = 0.9999`) reflects differences between Go/Merlin HTTP/2 TLS framing and the lab's Python/curl benign generator — **it does NOT prove `99%` recall against arbitrary C2 frameworks (e.g., Sliver, Covenant, Cobalt Strike malleable profiles) or real enterprise/home background traffic (`CESNET-TLS-Year22` deferred to Linux VM due to `28.4 GB` archive size)**.
3. **Single late checkpointing (`k = 16`) misses `36.97%` of real C2 flows** because short HTTP/2 polling exchanges finish in `14–15` payload packets; progressive `[4, 8, 16]` (`k = 8` catching `95%+` within `16 ms`) is structurally necessary.
4. **Host-pair periodicity (`SlowC2Tracker`) fails on ultra-slow beacons (`0%` recall at `1,800 s` and `3,600 s` within ~1 h captures)** whenever observation windows contain `< 8` connections, and produces **`12.37%` false positives** on real periodic IoT heartbeats (`IoT-23`) unless paired with per-flow anomaly evidence or benign allowlisting.
5. **Offline Python evaluation omits all inline systems effects**: Packet-drop feedback on TCP congestion/retransmissions, ring-buffer backpressure/shedding, XDP verifier acceptance, and real embedded CPU contention remain unmeasured (`V2`, Prompt 7).

---

## 6. Generated Real-Data Figures (`demo/figures/real/`, Unwatermarked)

- [fig1_real_roc_pr_checkpoints.png](file:///c:/Users/Dell/finalyr_project/demo/figures/real/fig1_real_roc_pr_checkpoints.png) — Offline ROC & PR curves (`k = 4, 8, 16`) on `TQH-C2 Testbed D` capture-disjoint test split.
- [fig2_real_progressive_delay_pareto.png](file:///c:/Users/Dell/finalyr_project/demo/figures/real/fig2_real_progressive_delay_pareto.png) — Progressive `[4, 8, 16]` vs. fixed single-checkpoint C2 recall and payload packets transmitted before verdict.
- [fig3_real_threshold_calibration.png](file:///c:/Users/Dell/finalyr_project/demo/figures/real/fig3_real_threshold_calibration.png) — Held-out benign FPR calibration (`EVT` vs. `Split-Conformal` vs. `Mean + 3σ`, `k = 16`).
- [fig4_real_cross_domain_and_drift_replay.png](file:///c:/Users/Dell/finalyr_project/demo/figures/real/fig4_real_cross_domain_and_drift_replay.png) — Offline real-feature drift & poisoning replay trajectories (`Real_S1`, `Real_S3`, `Real_S4`).
- [fig5_real_interval_jitter_breakdown.png](file:///c:/Users/Dell/finalyr_project/demo/figures/real/fig5_real_interval_jitter_breakdown.png) — Per-capture `(interval_s, jitter_pct)` detection breakdown (`Autoencoder_INT8` vs. `SlowC2Tracker`).
- [fig_p5_adaptive_guard.png](file:///c:/Users/Dell/finalyr_project/demo/figures/real/fig_p5_adaptive_guard.png) — Guard-aware adaptive attacker threshold-inflation boundary across `1/4..4/4` compromised devices (`Phase 5.2`).
- [fig_p5_real_evasion_curve.png](file:///c:/Users/Dell/finalyr_project/demo/figures/real/fig_p5_real_evasion_curve.png) — White-box (`Q = 200`, offline, model only) cost-of-evasion curve on real INT8 ONNX models (`Phase 5.3`).

---

## 7. Phase 5 Real-Model Security & Resource Studies (`§5.1–§5.5`)

1. **Full `S1–S5` Real-Replay & Guard-Aware Adaptive Attacker ([real_drift_scenarios_s1_s5.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/real_drift_scenarios_s1_s5.csv), [adaptive_poisoning_study.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/adaptive_poisoning_study.csv))**:
   - Across `S1–S5` on real `TQH-C2`/`IoT-23` scores, unguarded `plain_adwin_retrain` collapses attack/canary recall to `0.0000–0.1913` under `S1–S5`, whereas `guarded_G1_G4` preserves **`1.0000` attack/canary recall** across all five scenarios.
   - Against an adaptive attacker who knows `G1–G4`: `< 60%` compromise (`1/4`, `2/4`) is strictly blocked by `G2` (`τ_final / τ_init = 1.0000`); periodic poisoning (`CV = 0.08`) is blocked by `G3` even at `4/4`; aggressive aperiodic poisoning (`2.80×`) at `>= 60%` compromise (`3/4`, `4/4`) is blocked by `G4` (`REJECTED_G4_CANARY_TPR_DROP`), while stealth aperiodic shifts within `eps_canary_tpr <= 0.08` move `τ` by at most **`1.245×–1.300×`** (bounded by `max_step_gamma = 1.30`, `0.0` canary TPR loss).
2. **White-Box Cost-of-Evasion Curve (`Q = 200`, *white-box, offline, model only*, [real_evasion_cost_curve.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/real_evasion_cost_curve.csv))**:
   - Across goodput floors `R ∈ {0.5, 2.0, 8.0, 25.0, 80.0, 200.0}` KB/s, `Q = 200` stationary padding/timing queries fail to evade all three real INT8 checkpoints simultaneously (`evaded_all_checkpoints = False`, `max_score_ratio_progressive = 1.7498–2.0239`, `det_prob = 0.9999–1.0000`) despite `84.97%–482.81%` bandwidth padding overhead and up to `18.04 ms` added delay per packet. *(Note: a stateful replay adversary who replays genuine benign TLS handshake prefixes through packet 16 and switches to exfiltration only after `BYPASS` at `k > 16` remains a documented architectural boundary in [LIMITATIONS.md](file:///c:/Users/Dell/finalyr_project/docs/LIMITATIONS.md).)*
3. **`SlowC2Tracker` Validation Sweep & Horizon Limits ([slow_c2_tracker_study.csv](file:///c:/Users/Dell/finalyr_project/demo/evidence/real/slow_c2_tracker_study.csv))**:
   - Validation-only sweep on `D_i300_j30` selects `(min_connections = 8, cv_threshold = 0.35)` (`10/10` C2 pair recall, `0/3` benign pair FPR; `min_connections = 5` incurs `13.33%` benign pair FPR).
   - Held-out `TQH-C2 D` `test` host pairs (`>= 8` connections): **`16 / 16` (`100.0%`) C2 pair recall** (`30 s` and `300 s` cells; `0` eligible pairs on `1,800 s` and `3,600 s` cells) and **`0 / 37` (`0.00%`) benign pair FPR**.
   - Held-out `IoT-23` benign host pairs (`>= 8` connections): **`11 / 21` (`52.38%`) benign pair FPR** caused by legitimate periodic IoT NTP/DNS/heartbeat polling.
   - Analytical uniform-jitter limit (`12` intervals): recall is `94%–100%` at `0%–50%` jitter (`mean CV <= 0.28`), drops to **`26%–34%` at `70%` jitter** (`mean CV ≈ 0.38–0.40 > 0.35`, since uniform `±70%` has $CV = 0.70/\sqrt{3} \approx 0.404$), and requires `7 × interval` observation time (`420 min = 7.0 h` at `3,600 s`).
4. **Gateway Resource Model ([RESOURCE_MODEL.md](file:///c:/Users/Dell/finalyr_project/docs/RESOURCE_MODEL.md))**:
   - Exact C struct sizes (`early_n = 16`): `flow_record = 232 B`, `early_flow_event = 224 B`; total BPF map memory at default `N = 4,096` flows = **`1.677 MiB`**.
   - Single-flow INT8 ONNX latency (`Windows laptop, not an embedded target`): `44.8 µs` (`k=4`), `44.2 µs` (`k=8`), `44.1 µs` (`k=16`) p50 (`~198.5 µs` analytical Cortex-A72 estimate, `~1,511` checkpoint events/s at `30%` of 1 core).
