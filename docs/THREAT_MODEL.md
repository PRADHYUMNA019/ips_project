# Threat Model & Test Coverage Matrix (`docs/THREAT_MODEL.md`)

> **Prompt 13 C2**: Maps every adversary threat vector to its mitigation, test coverage, and residual risk.

| Threat ID | Adversary Attack / Vector | Mitigation | Test / Evidence | Residual Risk |
| --- | --- | --- | --- | --- |
| **T1** | **Slow-and-low C2 beaconing** (`30–3600 s`, `0–70%` jitter) | Tier-1 `[4,8,16]` early-flow AE + Tier-2 `SlowC2Tracker` (`CV <= 0.35`, `>=8` conns) | `demo/evidence/real/slow_c2_tracker_study.csv` (`REAL-offline`) | **`0%` tracker recall** at `1800s/3600s` within ~1h captures; `CV ~ 0.404` at `70%` uniform jitter |
| **T2** | **Padding & timing jitter evasion** (white-box `Q=200` attacker) | Masked `3N+8` size/dir/IAT features + progressive `[4,8,16]` | `demo/evidence/real/real_evasion_cost_curve.csv` (`REAL-offline`, model-only) | High BW overhead (`85–483%`) blocked in static model; **post-`k=16` benign handshake replay** remains unmitigated |
| **T3** | **Single-device drift poisoning (`S3`)** ("boiling frog") | `G1` persistence + `G2` cross-device class quorum (`>=60%`) + `G3` periodicity + `G4` canary | `real_drift_scenarios_s1_s5.csv`, `tests/test_drift_guard.py`, `M10`, `M10b` | None below quorum; requires static device-class mapping |
| **T4** | **Coordinated multi-device poisoning (`S4`, `>=60%` class)** | `G4` shadow anchor/canary check + bounded step `gamma=1.30` + rollback | `adaptive_poisoning_study.csv`, `tests/test_prop_drift_guard.py`, `M26` | Stealth drift inside `eps_canary_tpr <= 0.08` can nudge `tau` by up to `1.245-1.300x` |
| **T5** | **Ring-buffer event-storm DoS** (flooding `EARLY_FLOW` events) | Tier-0 per-source SYN token bucket + `emitted_mask` post-submit + watchdog `cfg.shed=1` fail-open | `audit/check_s6c_events.py`, `tests/test_phase5_gaps_p10.py`, `M25` | Fail-open sacrifices inspection during overload to preserve availability; **live kernel storm unmeasured (`S6c`)** |
| **T6** | **Attack-generator external targeting misuse** | Hard-coded RFC1918/loopback check (`assert_isolated_target`) | `tests/test_c3_linux_pack.py` (`UNIT`) | Guards Python generators only; operator must still keep VM NIC isolated |
| **T7** | **5-tuple reuse / fragmentation bypass** | `flow_idle_s=120s` + `FIN/RST+SYN` reset + non-initial IPv4 fragment drop/skip | `tests/test_bugfixes_p10.py`, `M22`, `M23` | **IPv6 & QUIC/HTTP3** out of scope (`L3`) |
| **T8** | **Test-split / schema leakage** | Capture-disjoint splits + `assert_no_forbidden_features` + `TEST_ACCESS.log` + `fill_numbers` synthetic refusal | `tests/test_zero_leakage_p13.py`, `tests/test_trackb.py`, `M4–M6` | Residual CICFlowMeter label artifacts in `CIC-IDS2018` CSVs |
| **T9** | **Gateway OS / root compromise** | Out of scope (trusted computing base) | `UNTESTED` (assumption) | Attacker with root can detach XDP or tamper with models |
