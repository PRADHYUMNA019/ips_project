# Frozen Track B Evaluation Protocol (`docs/EVAL_PROTOCOL_SYNOPSIS.md`)

> **Pre-Registration Freeze (Rule R5)**: Committed **BEFORE** downloading `CIC-IDS2018` / `CTU-13` or running ANY Track B model, fusion fit, LOAO fold, or drift evaluation. **Do not modify splits, hyper-parameters, thresholds, or decision rules after viewing test results.**
> **Evidence Class**: `REAL PUBLIC DATA — OFFLINE / SIMULATED` (Track B flow-statistic datasets). Track B results are **NOT** evidence about the eBPF/XDP implementation (`docs/SCOPE_AND_TRACKS.md`).

---

## 1. Datasets & Roles

1. **`CSE-CIC-IDS2018`** (AWS S3 `cse-cic-ids2018/Processed Traffic Data for ML Algorithms/`, **5-day `core5` subset = `1.48 GB`** selected before any model run due to single-stream S3 bandwidth `0.06 MB/s`, covering **5 distinct attack families + same-day Benign**: `14-02` `BruteForce`, `16-02` `DoS`, `21-02` `DDoS`, `01-03` `Infiltration`, `02-03` `Bot`; skipping `Thuesday-20-02-2018` `4.05 GB` and 4 overlapping/duplicate-family days `15-02`/`22-02`/`23-02`/`28-02` — all 9 non-Thuesday days remain supported via `--subset all9`):
   - **6 consolidated attack families + Benign**: `BruteForce` (`14-02`), `DoS` (`15-02`, `16-02`), `DDoS` (`21-02`), `Web` (`22-02`, `23-02`), `Infiltration` (`28-02`, `01-03`), `Bot` (`02-03`).
   - *Subsampling for deterministic RAM/CPU safety (`R6`: `<= 4` threads, 15.7 GB host RAM)*: stream-parse each daily CSV, clean duplicate headers/`inf`/`NaN`, retain **ALL minority attack rows up to `50,000` per family per day** and deterministic chronologically-strided benign rows (up to `50,000` per day), keeping exact original `Timestamp` ordering and logging raw vs retained counts in `demo/evidence/track_b/dataset_cleaning_report.json`.
2. **`CTU-13`** (Stratosphere Lab / CTU Prague, **6 `.binetflow` scenarios**, `555.9 MB`, `CC BY 2.0`):
   - Scenarios: `S2 (43, Neris)`, `S4 (45, Rbot)`, `S5 (46, Virut)`, `S6 (47, Menti)`, `S7 (48, Sogou)`, `S12 (53, NSIS.ay)` — **6 distinct botnet families**.
   - Retain flows labelled `Normal` (`y = 0`) and `Botnet` (`y = 1`, family = scenario malware name). Flows labelled `Background` are excluded from supervised training/eval (ambiguous unlabeled university background per Garcia et al., 2014). Cap per scenario at `50,000` normal + `50,000` botnet flows preserving chronological order.
3. **`CIC-Darknet2020` / `ISCX-VPN2016`**: Attempted official direct download; if unreachable without portal/browser or exceeds 10 GB cap (`ISCX-VPN2016` raw PCAPs ~28 GB), record honestly in `docs/DATA_PROVENANCE.md` and `docs/SCOPE_CHANGE_MEMO.md` (B7).

---

## 2. Splits (Zero Temporal / Label Leakage)

1. **Chronological Within-Day / Within-Scenario Split (Primary Known-Attack Benchmark)**:
   - Within each capture day (`CIC-IDS2018`) or scenario (`CTU-13`), sort strictly by `Timestamp` / `StartTime`:
     - First **`60%`** → `train`
     - Next **`20%`** → `val` (ALL hyper-parameter selection, fusion fitting, and policy threshold selection happen here ONLY)
     - Last **`20%`** → `test` (evaluated **ONCE**, logged via `ips/synopsis_track/test_lock.py::load_trackb_test_split` into `results/real/TEST_ACCESS.log`)
   - Note: `scaler` (`RobustScaler` / clip `[-10, 10]`) is fitted on `train` ONLY (never `val` or `test`).
2. **Leave-One-Attack-Class-Out (LOAO) Unseen-Class Protocol**:
   - For every attack family `F` (`6` families in `CIC-IDS2018`; `6` botnet families in `CTU-13`):
     - **Withhold `100%` of family `F`** from supervised classifier training, anomaly detector training (`benign` only), scaler fitting, and fusion fitting.
     - Evaluate withheld-class **recall at fixed benign FPR ∈ `{0.1%, 1.0%, 5.0%}`** (thresholds chosen on `val` benign ONLY!).
     - Compute `1,000`-resample bootstrap 95% CIs (`seed = 42`; capture-level where `>= 3` days/scenarios hold class `F`, flow-level otherwise — clearly tagged in output CSV).
     - Terminology rule: labelled strictly **"unseen attack classes (LOAO), NOT true zero-day exploits"**.
3. **Chronological Cross-Day Drift & Gradual Shift (O3)**:
   - `CIC-IDS2018` days ordered chronologically (`14-02 -> 15-02 -> 16-02 -> 21-02 -> 22-02 -> 23-02 -> 28-02 -> 01-03 -> 02-03`), binned into sequential windows (`200` flows/window or equal-count windows per day), plus a controlled gradual-shift mixture ramping later-day traffic (`0% -> 100%` over 5 windows).
   - Evaluates **`ADWIN`** (`delta=0.002`) and **`Page-Hinkley`** (`delta=0.005, threshold=50.0`), both **unguarded** and **guarded (`G1–G4` controlled review — suspicious drift NOT auto-added to baseline)**.

---

## 3. Models, Calibration, Fusion & Policy Engine

1. **Known-Attack Classifiers (supervised, trained on `train` benign + known attacks):**
   - `RandomForest` (`n_estimators=100, max_depth=12, class_weight="balanced"`)
   - `LinearSVC` (`C=1.0, class_weight="balanced", max_iter=5000`, `CalibratedClassifierCV(cv=3)` for probability output in `[0, 1]`)
   - `HoeffdingTree` (`river.tree.HoeffdingTreeClassifier`, streaming `learn_one` on `train`)
   - `SmallNN_INT8` (PyTorch MLP `D -> 32 -> 16 -> 1`, BCEWithLogits, 15 epochs, batch 256, `torch.set_num_threads(4)`, dynamic INT8 ONNX export via `onnxruntime`)
2. **Anomaly Detectors (unsupervised, trained on `train` benign ONLY):**
   - `IsolationForest` (`n_estimators=100, max_samples=256, contamination="auto"`)
   - `Autoencoder_INT8` (PyTorch AE `D -> 24 -> 8 -> 24 -> D`, MSE loss, 15 epochs, batch 256, INT8 ONNX export — same architecture family as Track A adapted to tabular flow stats)
3. **Calibrated Risk Fusion (fitted on `val` ONLY):**
   - Combines best supervised score `p_sup` (val-chosen or `RandomForest` / `SmallNN_INT8`) and benign-only anomaly score `p_anom` (sigmoid/quantile-normalized on `val` benign to `[0, 1]`):
     - Reports `max(p_sup, p_anom)`, `noisy_or(p_sup, p_anom) = 1 - (1 - p_sup)*(1 - p_anom)`, and `logistic_stack` (fitted on `val` only).
     - Selects fusion rule **on `val` F1 / balanced accuracy** — never on `test`.
4. **Policy Engine (`ALLOW` / `THROTTLE` / `BLOCK`):**
   - Two thresholds `tau_throttle < tau_block` chosen on `val` (e.g., `tau_throttle` at `val` FPR `<= 2%`, `tau_block` at `val` FPR `<= 0.5%`), plus hysteresis (`exit_delta = 0.05`) and minimum-evidence rule (`min_evidence = 1` for single flow stats; `2` consecutive high-risk flows per host for `BLOCK` escalation option).
   - `THROTTLE` rate-limits flows via token bucket in `simulator.py`. Every decision and model-update review event is logged as JSONL.

---

## 4. Metrics & Seeds

- **Seeds:** `42, 43, 44` (report mean ± SD where stochastic; deterministic algorithms report single value + seed `42`). Simulator runs with `seed = 42`.
- **Classification Metrics:** Precision, Recall, F1, Balanced Accuracy, AUROC, AUPRC, FPR at fixed TPR ∈ `{0.90, 0.95}`, False-Positive Blocking Rate (`benign_blocked / total_benign`), Throttle / Block / Allow counts.
- **LOAO Metrics:** Withheld-class recall at fixed benign FPR ∈ `{0.1%, 1.0%, 5.0%}` with 1,000-resample bootstrap 95% CIs.
- **Drift Metrics:** `detection_delay_windows`, `detection_delay_flows`, `detection_delay_s`, `false_drift_alarms`, `recovery_time_windows` / `recovery_time_flows` (time until rolling F1 or FPR returns within `±0.05` of pre-drift baseline; `None` / `DID_NOT_RECOVER` if never restored — reported honestly!).
- **Best-Model Selection Rule:** Choose best model strictly by **`val` Balanced Accuracy** (tie-break: `val` F1, then smallest INT8/serialized size). **Never select on `test`.**

---

## 5. Honest Reporting Commitment

If any model underperforms, if `LOAO` recall collapses on stealth classes (e.g., `Infiltration` or `Sogou`), if `ADWIN`/`Page-Hinkley` triggers excessive false drift alarms, or if `CIC-IDS2018` exhibits known label artifacts, **all numbers will be reported verbatim without tuning on `test` or dropping poor classes**.

---

## 6. Post-hoc Addendum (`P14.4 — 2026-12-20`, Frozen Sections Above Unchanged): CTU-13 Chronology–Class Confound

Empirical inspection of the raw `CTU-13` `.binetflow` timestamps revealed that **chronology and class / botnet family are strongly confounded** within scenarios:
- In `CTU-13`, each scenario contains a single botnet family whose execution bursts occupy non-uniform time segments rather than spanning the capture uniformly alongside `Normal` traffic.
- Consequently, the frozen chronological `60 / 20 / 20` split yields heavily skewed class proportions across splits (e.g., **`S7_Sogou`: `63 / 0 / 0`** — 100% of botnet rows fall in `train`, leaving `0` in `val` and `0` in `test`; **`S4_Rbot`: `676 / 710 / 1,194`** and **`S5_Virut`: `156 / 254 / 491`** are skewed toward `test`; **`S2_Neris`: `13,178 / 3,932 / 3,831`** and **`S6_Menti`: `2,746 / 1,364 / 520`** are skewed toward `train`; **`S12_NSIS`: `1,545 / 179 / 444`** is bursty with a sparse `val` slice).
- **Interpretation boundary:** Any apparent "temporal drift" across chronological windows (Section 2.3) or train→test performance gap in `CTU-13` therefore **confounds elapsed time with botnet family / burst activity**, and cannot be attributed to pure concept drift in benign behavior alone. See exact per-scenario quantile evidence in `docs/RESULTS_TRACKB.md` §6b.
