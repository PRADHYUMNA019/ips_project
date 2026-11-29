# Data Card, Licences & Schema Provenance (`docs/DATA_CARD.md`)

## 1. Canonical Feature & Metadata Schema

Every flow table produced by `ips/offline/pcap_to_flows.py` or `datasets/adapters/*.py` shares a single canonical schema:

1. **Flow-Key & Provenance Metadata Columns** (strictly excluded from model inputs by `ips.features.split_metadata_and_features` and `assert_no_forbidden_features`):
   - `src_ip`, `dst_ip`, `sport`, `dport`, `proto`
   - `start_ts`, `end_ts`, `instance`
   - `session_id`, `source`, `label_family`, `is_attack`, `encrypted`, `domain`
2. **Model Feature Columns (`3N + 8` floats produced by `ips.features.build_early_vector`, `FEATURE_SCHEMA_VERSION = 2`, default `early_n = 16`, progressive checkpoints `[4, 8, 16]`)**:
   - `size_0 .. size_{N-1}`: L4 payload bytes normalized by `min(1500.0, size) / 1500.0` in `[0.0, 1.0]` (computed from IP/TCP/UDP header lengths, resilient to truncated pcaps)
   - `dir_0 .. dir_{N-1}`: direction (`0` = initiator/LAN->WAN, `1` = responder/WAN->LAN) in `{0.0, 1.0}`
   - `log_iat_0 .. log_iat_{N-2}`: `min(1.5, log10(1 + iat_us) / 7.0)` in `[0.0, 1.5]` between consecutive payload-bearing packets
   - 9 aggregates (each bounded in `[0.0, 1.5]`): `bytes_up`, `bytes_down`, `pkts_up`, `pkts_down`, `frac_upstream`, `mean_log_iat`, `std_log_iat`, `first_payload_size`, `valid_len`

---

## 2. Public Dataset Licences & Primary Sources (Verified — Prompt 10 §3.4)

> Raw pcaps and dataset archives are NEVER redistributed in this repository; they are downloaded by the user into `IPS_DATA_ROOT` (`D:\ips_data`) under their upstream licences.

| Dataset | Authors & Year | Primary Source / DOI | Verified Licence | Scope in This Project |
|---|---|---|---|---|
| **TQH-C2 (v1.2.0, Testbed D — Merlin HTTP/2-over-TLS)** | Deokjo Jeon & DongGue Park (2026) | Zenodo Record `21523144` (`https://zenodo.org/records/21523144`, verified in `README_v120.md` line 34) | **CC BY 4.0** (Creative Commons Attribution 4.0 International) | Offline encrypted slow-C2 beacon detection across intervals `{30, 300, 1800, 3600}` s and jitter `{0, 30, 70}%` (lab-emulated testbed). |
| **Aposemat IoT-23 (Benign Honeypot Captures `4-1`, `5-1`, `7-1`)** | Sebastian Garcia, Agustin Parmisano & Maria Jose Erquiaga, Stratosphere Lab, CTU Prague (2020) | Zenodo Record `4743746` (`10.5281/zenodo.4743746`) / Stratosphere IPS | **CC BY 4.0** (Creative Commons Attribution 4.0 International) | Offline cross-domain benign false-positive evaluation on Philips Hue (`4-1`), Amazon Echo (`5-1`), and Somfy Doorlock (`7-1`). Malicious IoT-23 captures are rejected by `datasets/adapters/iot23_adapter.py`. |
| **CESNET-TLS-Year22** | Jan Luxemburk, Karel Hynek, Tomáš Čejka et al., CESNET (2023/2024) | Zenodo Record `10608607` (`10.5281/zenodo.10608607`) | **CC BY 4.0** (Creative Commons Attribution 4.0 International) | Large-scale benign TLS calibration & multi-week natural drift (`G1, G3, G4` only; `G2` excluded due to daily IP hashing). Checked via Zenodo API in Phase 4.2. |
| **Kitsune Network Attack Dataset** | Yisroel Mirsky et al. (NDSS 2018) | UCI ML Repository / IEEE DataPort | Upstream academic research terms (not downloaded in Prompt 10 per Rule R8) | Adapter (`datasets/adapters/kitsune_adapter.py`) supports 200-byte truncated pcaps via IP/TCP header lengths; not downloaded on Windows host. |

---

## 3. External Dataset Schema Verification Status (A7)

- **TQH-C2 Testbed D (`datasets/adapters/tqh_adapter.py`, Zenodo `21523144`, CC BY 4.0)**:
  - **VERIFIED SCHEMA (Flow Summaries & Labels)**: `TQH-C2_features_D.zip` (`SHA-256: 5f1c6c26329f2d68079514b3cfc926931f4fcfe34284862b2681bf213d11a412`) contains 12 per-cell Parquet files (`D_i{30,300,1800,3600}_j{0,30,70}.parquet`) and `features_D/testbed_D.parquet` (`11,528` rows, 27 verified Zeek-style columns). `TQH-C2_labels_D.zip` (`SHA-256: b91e9ebe36a94cf8ffc5b4209a2670443e1e0b45b0215147f20487f60f1777e6`) contains per-cell `labeled.jsonl` + `manifest.json`.
  - **Raw PCAP Archive**: `TQH-C2_pcap_D_merlin_h2.zip` (`SHA-256: 24373cccdea15318703fdbb52cacbc100eda2ffff9bbdcd407324fe1767e1f27`, ~1.82 GB) provides raw per-packet sequences extracted via `ips/offline/pcap_to_flows.py`.
- **Aposemat IoT-23 (`datasets/adapters/iot23_adapter.py`, CC BY 4.0)**:
  - **VERIFIED RAW PCAPS**: 8 pcaps across `CTU-Honeypot-Capture-4-1` (Hue), `CTU-Honeypot-Capture-5-1` (Echo), and `CTU-Honeypot-Capture-7-1` (Somfy `01..06`) parsed directly via `ips/offline/pcap_to_flows.py` (`flow_idle_s = 120` s).
- **CESNET-TLS-Year22 (`datasets/adapters/cesnet_adapter.py`, CC BY 4.0)**:
  - Column names (`PPI_PKT_LENGTHS`, `PPI_PKT_DIRECTIONS`, `PPI_PKT_TIMES`) remain marked **`UNVERIFIED SCHEMA`** until inspected against a downloaded CESNET table.
- **Kitsune (`datasets/adapters/kitsune_adapter.py`)**:
  - Raw pcaps parsed via `ips/offline/pcap_to_flows.py`; pre-extracted CSV columns marked **`UNVERIFIED SCHEMA`**.
