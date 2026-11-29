# Pre-Registered Real-Data Offline Experiment Plan (`docs/EXPERIMENT_PLAN.md`, v1.0)

> **Pre-Registration Status (Rule R5)**: **FROZEN BEFORE TEST-SPLIT ACCESS** (`v1.0`, committed prior to downloading `TQH-C2_pcap_D_merlin_h2.zip` and prior to reading any real test split).
> **Evidence Class**: `REAL PUBLIC DATA` — strictly **offline Python evaluation (`V1 / V3-offline`)** using the shared `ips/offline/pcap_to_flows.py` and `ips/features.py` code (`FEATURE_SCHEMA_VERSION = 2`).
> **Scope & Honesty Boundaries (Rules R1, R2, R4, R5)**:
> 1. **No Linux kernel / XDP fast path is involved here.** Inline packet dropping, ring-buffer latency, and cgroup throughput remain `V2` (Prompt 7).
> 2. **Dataset realism limits stated up front**:
>    - `TQH-C2` (`Testbed D`, Merlin HTTP/2-over-TLS, Zenodo `21523144`, CC BY 4.0) is a **controlled lab-emulated dataset** (12 independent Docker-bridge captures with `benign_gen = 172.30.0.30` and 12 Merlin agents `172.30.0.40..51` talking to `172.30.0.10`). Because `ips.features.assert_no_forbidden_features` strips all IP addresses, ports, SNI, JA3, and JA4 fingerprints, models only receive early-packet payload sizes, directions, and log-IATs; nevertheless, benign background diversity is limited to the lab's synthetic user generator (`benign_traffic_v2.py`).
>    - `Aposemat IoT-23` (`CTU-Honeypot-Capture-4-1` Philips Hue, `5-1` Amazon Echo, `7-1` Somfy Doorlock, CC BY 4.0) comes from a **honeypot/lab IoT network** with 3 devices (`1,447` benign flows, 72.7% UDP, 10.16% TLS).
>    - `CESNET-TLS-Year22` (Zenodo `10608607`): verified via Zenodo REST API — only a monolithic `28.397 GB` archive (`CESNET-TLS-Year22.zip`) + `servicemap.csv` exists (exceeding the `<= 3 GB` single-file and `<= 15 GB` total Prompt-10 limits); therefore `datasets/download_cesnet.py` is provided documented and size-checked without execution, and CESNET download is deferred to the Linux VM.
> 3. **Exact terminology for anomaly evaluation**: All anomaly detectors (`Autoencoder_INT8`, `IsolationForest`, `OneClassSVM`, `PacketSizeStatsThreshold`) are **trained on benign flows only (`is_attack == 0`)**, so `malicious_c2` flows are **"unseen-by-the-model, trained on benign only"**. We never write `"detects zero-day attacks"`.

---

## 1. Research Questions (`RQ1`–`RQ4`)

- **RQ1 (Early-Window Encrypted Slow-C2 Detection vs. Packets Seen)**:
  Does per-flow early-window (`k ∈ {4, 8, 16}` payload packets) metadata scoring detect encrypted Merlin HTTP/2-over-TLS C2 flows (`TQH-C2 Testbed D`) better than chance (`AUROC = 0.50`), and how do `AUROC`, `AUPRC`, `TPR@FPR=1e-3`, `TPR@FPR=1e-2`, and detection delay (payload packets & seconds to reach `k`) vary across `k` and across `(interval_s, jitter_pct)`? Reported both:
  1. **Conditional on reaching checkpoint `k`** (`raw_valid_len >= k`, matching kernel checkpoint emission), and
  2. **End-to-end across all test flows** (using `build_valid_mask_matrix` for flows with `raw_valid_len < k`).
- **RQ2 (Progressive Multi-Checkpoint `[4, 8, 16]` vs. Single Late Checkpoint `k = 16`)**:
  How many payload packets and seconds before verdict does progressive early-drop `[4, 8, 16]` (`equal` and `front_loaded` $\alpha$-spending) save on detected C2 flows relative to a single checkpoint at `k = 16`, and how close is achieved flow-level benign FPR to target $\alpha \in \{10^{-3}, 10^{-2}\}$ (quantifying union-bound inflation across the 3 checkpoints)?
- **RQ3 (Threshold Calibration on Held-Out Benign Captures)**:
  How closely do **POT/GPD Extreme Value Theory (`EVT`)**, **distribution-free split-conformal**, and **fixed `mean + 3σ`** thresholds calibrated on benign `calibration` captures match target $\alpha \in \{10^{-4}, 5\times 10^{-4}, 10^{-3}, 5\times 10^{-3}, 10^{-2}, 5\times 10^{-2}\}$ on held-out benign `test` captures, particularly below the split-conformal finite-sample floor $1 / (n_{\text{cal}} + 1)$?
- **RQ4 (Cross-Domain Shift & Offline Drift-Guard Replay on Real Flow Features)**:
  1. How large is the zero-shot benign FPR shift when TQH-C2-trained models are evaluated without recalibration on real `IoT-23` hardware captures (`4-1` Hue, `5-1` Echo, `7-1` Somfy)?
  2. In offline multi-window replay of **real extracted flow features** (`TQH-C2` benign + `IoT-23` multi-day `Somfy-01..06`, `Echo`, `Hue`), does `PoisoningAwareDriftGuard` (`G1–G4` + bounded step) keep clean benign FPR bounded after genuine benign domain/capture shift while rejecting injected single-device (`S3`) and unverified multi-device (`S4`) poisoning streams compared against `static` and unguarded `ADWIN` recalibration?

---

## 2. Capture-Disjoint Dataset Splits (Frozen Before Test Access)

**Strict Split Rule**: Splits are partitioned **exclusively by independent capture (`capture_id` / `session_id`)**, **never by random flow sampling within a capture**. All test-split reads pass through `ips.data.build_splits.load_test_split(...)` and are recorded in `TEST_ACCESS.log`.

### 2.1 TQH-C2 Testbed D (`12` Independent Captures: `4` Intervals × `3` Jitters)

Balanced Latin-style capture assignment so `test` covers **all 4 beacon intervals (`30, 300, 1800, 3600` s)** and **all 3 jitter levels (`0%, 30%, 70%`)** with zero capture overlap:

| Split Role | Assigned Captures (`session_id`) | Allowed Labels Used | Role in Pre-Registered Pipeline |
|---|---|---|---|
| **`train`** (4 captures) | `D_i30_j0`, `D_i300_j0`, `D_i1800_j0`, `D_i3600_j30` | **Benign (`is_attack == 0`) ONLY** *(C2 flows in these 4 captures are discarded unused)* | Fit feature scaler + train unsupervised `Autoencoder` (`k=4,8,16`), `IsolationForest`, `OneClassSVM`, `PacketSizeStatsThreshold`. |
| **`calibration`** (3 captures) | `D_i30_j30`, `D_i1800_j70`, `D_i3600_j70` | **Benign (`is_attack == 0`) ONLY** *(C2 flows discarded unused)* | Calibrate `EVT (POT/GPD)`, `split-conformal`, and `mean + 3σ` thresholds; also serves as frozen `anchor_benign` for `G4`. |
| **`validation`** (1 capture) | `D_i300_j30` | Benign (`is_attack == 0`) for AE early-stopping; `D_i300_j30` host-pair timestamps used **only** for `SlowC2Tracker` validation check (never used to tune Tier-1 model weights or thresholds). | Unsupervised AE validation loss early-stopping & pre-test pipeline sanity check. |
| **`test`** (4 captures — **FROZEN**) | `D_i30_j70`, `D_i300_j70`, `D_i1800_j30`, `D_i3600_j0` | Benign (`is_attack == 0`) + unseen `malicious_c2` (`is_attack == 1`) | **Evaluated once** via `load_test_split` for RQ1, RQ2, RQ3, baselines, and ablations. |

### 2.2 Aposemat IoT-23 Benign Captures (`3` Devices, `8` Pcap Files — Cross-Domain & Drift Replay)

- **Zero-shot cross-domain test (`RQ4a`)**: All 3 verified benign captures (`CTU-Honeypot-Capture-4-1` Hue, `CTU-Honeypot-Capture-5-1` Echo, `CTU-Honeypot-Capture-7-1` Somfy `01..06`) are evaluated as held-out cross-domain benign captures via `load_test_split` against the TQH-C2-trained/calibrated models (zero target-domain training).
- **Offline real-feature drift & poisoning replay (`RQ4b`)**:
  - Baseline anchor & initial threshold from TQH-C2 `calibration` benign + canary DEV-style high-rate flows from synthetic/validation check (strictly disjoint from TQH-C2 `test` C2 flows!).
  - Benign drift stream (`Real_Shift_IoT23`): replay TQH-C2 `validation` benign windows followed by real `IoT-23` device windows (`Echo 5-1`, `Somfy-01..06` chronological across 5 days, `Hue 4-1`) mapped across device-class slots to test benign adaptation under `G1–G4` vs `static` and `plain_adwin_recalib`.
  - Poisoning streams (`Real_Poison_Single` and `Real_Poison_Coord`): real benign background windows from `D_i300_j30` / `IoT-23` mixed with injected real C2 score/IAT trajectories on `1 / 4` devices (below `G2` quorum) and `3 / 4` devices (testing `G3` periodicity + `G4` anchor/canary defense).

---

## 3. Pre-Registered Models, Baselines & Ablations

### 3.1 Primary Proposed Detector
- **`Autoencoder_INT8` (`k = 4, 8, 16`)**: `EarlyFlowAutoencoder` (`input_dim = 3k + 8`, hidden `32 -> 12 -> 32`, `epochs = 50`, `batch_size = 64`, `lr = 1e-3`, `torch.set_num_threads(4)`), exported to ONNX and quantized to dynamic `QUInt8` (`INT8`), scored with `build_valid_mask_matrix` (`score_onnx_model`), calibrated on `calibration` benign via `EVT (POT/GPD, tail_quantile=0.90)`. Also report `Autoencoder_FP32` to verify quantization parity.

### 3.2 Five Mandatory Baselines (Same Splits, Same `3k+8` Features)
1. **`IsolationForest`**: `sklearn.ensemble.IsolationForest(n_estimators=100, contamination="auto", random_state=seed)` fit on `train` benign, calibrated on `calibration` benign (`EVT` / empirical quantile at $\alpha \in \{10^{-3}, 10^{-2}\}$).
2. **`OneClassSVM`**: `sklearn.svm.OneClassSVM(kernel="rbf", nu=0.05, gamma="scale")` fit on standardized `train` benign (`StandardScaler` fit on `train` only), calibrated on `calibration` benign.
3. **`PacketSizeStatsThreshold`**: Simple non-ML statistical detector computing mean squared z-score on payload-size features (`first_payload_size`, `bytes_up`, `bytes_down`, `size_0..size_{k-1}`) relative to `train` benign mean/std, calibrated on `calibration` benign.
4. **`SlowC2TrackerAlone`**: Host-pair `(src_ip, dst_ip, dport)` inter-connection periodicity detector (`min_connections = 8`, `cv_threshold = 0.35`, `spectral_threshold = 3.5`) operating chronologically within each test capture; assigns periodicity anomaly score `max(0, 1 - cv)` once `>= 8` connections are observed (`0.0` before the 8th connection).
5. **`RandomScorer`**: `rng.uniform(0.0, 1.0)` per test flow for each seed (`42..46`), verifying chance `AUROC ≈ 0.50` and `TPR ≈ α`.

### 3.3 Four Mandatory Ablations (`Autoencoder_INT8` Backbone)
1. **`ablation_no_mask`**: Train & score `EarlyFlowAutoencoder` without `build_valid_mask_matrix` (`apply_flow_mask=False`), exposing zero-padding reconstruction distortion on short flows.
2. **`ablation_no_log_iat_norm`**: Replace `/ 7.0` + `[0, 1.5]` scaling on `log_iat_*` features with raw `log10(1 + iat_us)` (reproducing pre-P9.2 unnormalized IAT scale).
3. **`ablation_single_vs_progressive`**: Compare fixed single checkpoints (`k = 4` only, `k = 8` only, `k = 16` only) against progressive `[4, 8, 16]` (`equal` and `front_loaded` $\alpha$-spending).
4. **`ablation_no_evt`**: Compare `EVT (POT/GPD)` against `split_conformal` and Gaussian `mean + 3σ` thresholds at $\alpha \in \{10^{-3}, 10^{-2}\}$.

---

## 4. Metrics, Random Seeds & Capture-Level Bootstrap Confidence Intervals

- **Seeds**: `5` fixed seeds `42, 43, 44, 45, 46` for all stochastic models (`Autoencoder_FP32`, `Autoencoder_INT8`, `IsolationForest`, `RandomScorer`, and ablations). Deterministic models (`OneClassSVM`, `PacketSizeStatsThreshold`, `SlowC2TrackerAlone`) are evaluated identically and marked `deterministic (n_seeds=1)`.
- **Primary Metrics**:
  - Ranking: `AUROC`, `AUPRC`.
  - Operating points: `TPR@FPR_target=1e-3`, `TPR@FPR_target=1e-2` (using calibration-derived thresholds — **never test-ROC oracle thresholds!** — plus reporting oracle test-ROC `TPR@exact_test_FPR=1e-2` in a clearly labelled diagnostic column so calibration error is separated from ranking separability).
  - Detection delay: payload packets before verdict (`verdict_pkt`) and wall-clock time to verdict (`ttv_s`, seconds from flow `start_ts` to the `k`-th payload packet; for `SlowC2TrackerAlone`, elapsed seconds from first beacon to the 8th connection).
  - **Achieved Benign FPR Uncertainty**: **Cluster bootstrap 95% confidence interval by capture (`B = 1,000` bootstrap resamples of whole test captures with replacement, `seed = 42`)**, supplemented by exact flow-level Clopper-Pearson 95% intervals (`[ci_low, ci_high]`), explicitly noting that 4 TQH-C2 test captures (and 3 IoT-23 device captures / 8 sub-captures) give coarse cluster-bootstrap quantiles.

---

## 5. Pre-Declared Failure Criteria & Diagnostic Protocol (`§4.1` & `§4.6`)

1. **What counts as a failure**:
   - **Detection failure**: `Autoencoder_INT8` mean `AUROC < 0.55` across seeds `42–46` on TQH-C2 `test` flows reaching `k`.
   - **Calibration failure**: Achieved benign FPR on in-domain held-out TQH-C2 `test` captures exceeds `5 × target_fpr` (e.g., `> 0.05` at `target_fpr = 0.01`).
   - **Cross-domain generalization failure**: Zero-shot achieved benign FPR on `IoT-23` exceeds `0.10` at `target_fpr = 0.01` before adaptation.
   - **SlowC2Tracker ultra-slow failure**: `0%` recall on `1,800 s` and `3,600 s` beacon captures when total capture duration `< 8 × interval_s`.
2. **Pre-planned diagnostics if any failure occurs (NO test-set tuning!)**:
   - Compute permutation feature importance (`n_repeats = 5` on `validation` or fixed post-hoc diagnostic report without altering any model/threshold), benign vs. C2 score quantile tables (`p50, p90, p99`), and per-`(interval_s, jitter_pct)` cell breakdown in `docs/RESULTS_OFFLINE.md`.
   - **Strict No-Tuning Covenant**: Test-split numbers from `v1.0` will be reported **as-is**, even if `AUROC ≈ 0.5` or FPR is high. Any subsequent hypothesis change would require logging on `validation` only and committing a `v2.0` section with a visible changelog before re-reading `test`.
