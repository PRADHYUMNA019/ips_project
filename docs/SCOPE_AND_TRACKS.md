# Dual-Track Scope Separation (`docs/SCOPE_AND_TRACKS.md`)

> **Why Two Tracks Exist**: The approved synopsis / Review-1 deck (Sept 2026) promised flow-statistic datasets (`CIC-IDS2018`, `CTU-13`), supervised classifiers (`RF`, `SVM`, `HT`, `small NN`), risk fusion, `ALLOW`/`THROTTLE`/`BLOCK`, and LOAO zero-day metrics. The implemented systems core (**Track A**) is a stronger two-tier eBPF/XDP + progressive per-packet autoencoder IPS evaluated on raw encrypted pcaps (`TQH-C2 D`, `IoT-23`). Rather than silently dropping synopsis promises OR conflating CSV results with eBPF behavior, both tracks are separated explicitly.

| Dimension | Track A — Core Inline Systems Prototype | Track B — Synopsis-Complete Offline Evaluation |
| --- | --- | --- |
| **Package / Entrypoint** | `ebpf/ips_engine.c`, `ips/engine/`, `ips/reproduce_offline.py` | `ips/synopsis_track/run_trackb.py` |
| **Feature Space** | Per-packet `3N+8` early-flow metadata (`sizes`, `dirs`, `log_iat / 7.0`, 9 aggregates; `FEATURE_SCHEMA_VERSION = 2`) | Flow-level summary statistics (`CIC-IDS2018`: 79 safe metadata cols, `Dst Port` dropped; `CTU-13`: 18 numeric Argus cols) |
| **Datasets** | `TQH-C2 v1.2.0 Testbed D` (raw TLS pcaps, 1 C2 family Merlin), `Aposemat IoT-23` benign (`4-1, 5-1, 7-1`), planned own Linux testbed | `CSE-CIC-IDS2018` (`core5` S3 CSVs: 5 attack families + Benign), `CTU-13` (6 `.binetflow` botnet families) |
| **Models** | Benign-only progressive `[4, 8, 16]` `INT8` ONNX autoencoders + baselines + `SlowC2Tracker` | `RandomForest`, `LinearSVC`, `HoeffdingTree` (`river`), `SmallNN_INT8`, `IsolationForest`, `Autoencoder_INT8`, calibrated `RiskFusion` |
| **Enforcement Action** | Kernel XDP `ALLOW` / `BYPASS` / sticky `DROP` + Tier-0 SYN token bucket | Simulated `ALLOW` / `THROTTLE` (per-host token bucket) / `BLOCK` + hysteresis + JSONL logs (`docs/ARCHITECTURE.md` §5.2) |
| **Drift / Unseen Classes** | `G1–G4` poisoning-aware guard + `S1–S5` + adaptive attacker + `Q=200` evasion curve | `ADWIN` & `Page-Hinkley` chronological drift delay/recovery + controlled-review queue; multi-family LOAO with bootstrap CIs |
| **Cross-Evidence Rule** | **Track A results do NOT prove Track B classifier accuracy.** | **Track B CSV/binetflow results are NOT evidence about eBPF/XDP verifier acceptance, packet drop latency, or wire timing.** |

### Promises Met Only by Each Track
- **Met only by Track A:** Inline eBPF/XDP packet tracking (`S4, S6e` `USER-REPORTED VM`), progressive early-exit packet savings, kernel-vs-offline equivalence (`S6`), poisoning-aware multi-device quorum (`G2`), white-box `Q=200` evasion curve, real TLS pcap cross-domain shift (`IoT-23`).
- **Met only by Track B:** Supervised known-attack classifiers (`RF`, `LinearSVC`, `HoeffdingTree`, `SmallNN_INT8`), calibrated supervised+anomaly risk fusion, `THROTTLE` rate-limiting action, multi-family LOAO recall across 11 combined attack families, explicit `Page-Hinkley` + `ADWIN` drift detection-delay & recovery-time metrics.
