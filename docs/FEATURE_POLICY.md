# Track B Metadata-Only Feature Policy (`docs/FEATURE_POLICY.md`)

> **Objective O1 / Synopsis §3.2 & §5**: Models must consume strictly **packet-header / flow-timing metadata** visible without TLS/payload decryption and **must never receive identifier or label-leakage columns**. Enforced programmatically in `ips/synopsis_track/features.py::select_safe_features()` and unit-tested in `tests/test_trackb_feature_policy.py`.

---

## 1. Forbidden (Dropped) Columns — Leakage & Shortcut Argument

Any column matching these categories (case-insensitive) is **dropped unconditionally before scaling, feature selection, or model fitting**:

| Category | Example Columns (`CIC-IDS2018` / `CTU-13`) | Why Dropped |
| --- | --- | --- |
| **IP addresses & host IDs** | `Src IP`, `Dst IP`, `SrcAddr`, `DstAddr`, `Source IP`, `Destination IP` | Memorizes testbed topology / attacker IPs instead of traffic behaviour |
| **Transport port numbers as raw IDs** | `Src Port`, `Dst Port`, `Sport`, `Dport` | Ephemeral source ports leak session timing; fixed destination ports act as trivial testbed attack-port shortcuts (e.g., FTP/SSH/HTTP day-specific ports). *Note: retained only as metadata for audit/logging, never fed to ML models.* |
| **Flow identifiers & capture IDs** | `Flow ID`, `session_id`, `capture_id`, `scenario`, `uid` | Unique per-flow / per-day ID causes catastrophic memorization |
| **Absolute timestamps** | `Timestamp`, `StartTime`, `LastTime` | Used ONLY to sort chronologically into train/val/test windows and chronological drift streams; **never** passed as a model feature |
| **Labels & string states** | `Label`, `label`, `attack_family`, `is_attack`, `dTos`, `sTos` *(unreliable TOS)* | Target or dataset-generation artifact |
| **Zero-variance / malformed rows** | Duplicate header rows embedded inside `CIC-IDS2018` CSVs (known CICFlowMeter bug), `inf` / `NaN` rates | Replaced/dropped cleanly and counted in ingestion report |

> **Honest Note on `State` (`CTU-13`)**: Argus flow `State` strings (e.g. `CON`, `FIN_RST`, `URP`, `S_RA`) encode TCP/UDP header flag summaries, NOT payload, so in `CTU-13` we derive compact numeric protocol/direction flags (`is_tcp`, `is_udp`, `is_icmp`, `has_syn`, `has_fin`, `has_rst`, `has_ack`, `is_bidir`) from `Proto`, `Dir`, and `State` without leaking raw string labels.

---

## 2. Allowed Metadata Feature Sets

### 2.1 `CIC-IDS2018` (CICFlowMeter Processed Flow CSVs — 68 numeric metadata columns)
Strictly excludes `Dst Port` (dropped as port shortcut — **harder, fairer evaluation!**), `Timestamp`, `Label`, `Flow ID`, `Src IP`, `Dst IP`, `Src Port`, and retains only packet/byte/IAT/duration/rate/flag/window/burstiness statistics:
- **Duration & rate:** `Flow Duration`, `Flow Byts/s`, `Flow Pkts/s`, `Fwd Pkts/s`, `Bwd Pkts/s`
- **Packet counts & sizes:** `Tot Fwd Pkts`, `Tot Bwd Pkts`, `TotLen Fwd Pkts`, `TotLen Bwd Pkts`, `Fwd/Bwd Pkt Len {Max,Min,Mean,Std}`, `Pkt Len {Min,Max,Mean,Std,Var}`, `Pkt Size Avg`, `Fwd/Bwd Seg Size Avg`, `Down/Up Ratio`, `Subflow {Fwd,Bwd} {Pkts,Byts}`, `Fwd/Bwd Act Data Pkts`, `Fwd Seg Size Min`
- **Header lengths (non-payload):** `Fwd Header Len`, `Bwd Header Len`
- **Inter-arrival timing (IAT):** `Flow IAT {Mean,Std,Max,Min}`, `Fwd IAT {Tot,Mean,Std,Max,Min}`, `Bwd IAT {Tot,Mean,Std,Max,Min}`
- **TCP header flags & initial windows:** `Fwd/Bwd PSH Flags`, `Fwd/Bwd URG Flags`, `{FIN,SYN,RST,PSH,ACK,URG,CWE,ECE} Flag Cnt`, `Init Fwd Win Byts`, `Init Bwd Win Byts`
- **Burstiness (Active / Idle):** `Active {Mean,Std,Max,Min}`, `Idle {Mean,Std,Max,Min}`
- **Bulk metadata:** `Fwd/Bwd {Byts/b Avg, Pkts/b Avg, Blk Rate Avg}`

*(Note on `Init Win Byts`: retained as a TCP header metadata field; we explicitly note in the dataset audit if it behaves as an OS-stack shortcut across days. `Protocol` is one-hot encoded as `proto_tcp`, `proto_udp`, `proto_other`.)*

### 2.2 `CTU-13` (Argus `.binetflow` Bidirectional Flows — 18 numeric metadata features)
Strictly excludes `StartTime`, `SrcAddr`, `DstAddr`, `Sport`, `Dport`, `Label`, `sTos`, `dTos`, retaining:
- **Duration & volumes:** `log1p(Dur)`, `log1p(TotPkts)`, `log1p(TotBytes)`, `log1p(SrcBytes)`, `dst_bytes = max(0, TotBytes - SrcBytes)` (`log1p`)
- **Derived ratios & rates:** `bytes_per_pkt`, `src_byte_ratio`, `pkts_per_sec` (`log1p`), `bytes_per_sec` (`log1p`), `avg_src_bytes_per_pkt`
- **Protocol one-hot:** `is_tcp`, `is_udp`, `is_icmp`
- **Direction & TCP/Argus flag indicators:** `is_bidir`, `state_has_s` (SYN), `state_has_a` (ACK), `state_has_f` (FIN), `state_has_r` (RST)

*(Notice `CTU-13` `.binetflow` has NO per-packet IAT or TLS/QUIC handshake fields — stated explicitly as a dataset limitation vs. Track A's per-packet `3N+8` features.)*

---

## 3. Published Dataset Flaws Documented & Handled (`CIC-IDS2018`)

Per **Engelen et al. (2021)** and **Liu et al. (2022)** (KU Leuven DistriNet):
- Embedded duplicate header rows (`Label == "Label"`) inside daily CSVs are removed.
- Exact duplicate feature rows (same timestamp/port/bytes/duration) and `inf`/`NaN` rate values (`Flow Duration == 0`) are cleaned and logged.
- Note that `Friday-02-03-2018` carries cross-day artifacts documented by Liu et al. (2022) in the raw PCAPs; because Track B uses the officially distributed processed CSVs (NOT the 220+ GB raw PCAPs), residual CICFlowMeter bugs (e.g., broken TCP RST termination, timestamp-based labeling noise) **cannot be eliminated** and are explicitly flagged as a threat to validity in `docs/RESULTS_TRACKB.md` and `docs/LIMITATIONS.md`.
