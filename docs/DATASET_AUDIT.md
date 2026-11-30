# Real Public Dataset Audit (`docs/DATASET_AUDIT.md`)

> **Evidence Type**: `REAL PUBLIC DATA` (offline audit only; Rule H5 — no public data replayed through the gateway).
> **Scope Notice (R2)**: These numbers come strictly from real public datasets downloaded to `D:\ips_data\`. **No Linux/kernel/real-testbed result exists yet.**

---

## 1. TQH-C2 Testbed D (`Merlin HTTP/2-over-TLS`, Zenodo `21523144`, CC-BY-4.0)

### 1.1 Verification & Schema Audit (`datasets/download_tqh_c2_win.py`)
- **Zenodo Record Verified**: `21523144` (`TQH-C2 v1.2.0`, licence `CC-BY-4.0`). Note: record `19365445` is an unrelated FAERS paper; newer v1.2.5 is at `23905375`.
- **Downloaded Files (SHA-256 Verified against `SHA256SUMS_v120.txt`)**:
  - `TQH-C2_features_D.zip`: `1,222,048` bytes (`sha256=5f1c6c26329f2d68079514b3cfc926931f4fcfe34284862b2681bf213d11a412`) — **PASS**
  - `TQH-C2_labels_D.zip`: `791,480` bytes (`sha256=b91e9ebe36a94cf8ffc5b4209a2670443e1e0b45b0215147f20487f60f1777e6`) — **PASS**
  - `README_v120.md`: `17,614` bytes (`sha256=aa0dd75211670ca87b17d0097a39f52bca0aa849deb494600b20843f182f23f5`) — **PASS**
  - `TQH-C2_pcap_D_merlin_h2.zip`: `1,823,494,055` bytes (`1.698 GiB`, `sha256=24373cccdea15318703fdbb52cacbc100eda2ffff9bbdcd407324fe1767e1f27`) — **DOWNLOADED & SHA-256 PASS (Prompt 10 §4.2)**
- **Real Schema Discovery (`features_D/testbed_D.parquet` + Raw PCAP Archive `TQH-C2_pcap_D_merlin_h2.zip`)**:
  - **Zeek Flow Summaries (`testbed_D.parquet`)**: `11,528` rows × 27 columns (`9,564` benign, `1,964` `malicious_c2`; `9,972` TCP, `1,082` UDP, `474` ICMP).
  - **Streaming Raw PCAP Extraction (`datasets/extract_real_flows_p10.py`, `early_n = 16`, `flow_idle_s = 120` s)**:
    - Conserved **`1,212,723` raw Ethernet frames** across all 12 cell pcaps (`1,188,629` TCP/UDP frames assigned to flows + `22,906` ARP + `1,188` non-TCP/UDP ICMP, **`0` corrupt frames**).
    - Extracted **`11,046` payload-bearing bidirectional TCP/UDP flows** (`1,964` `malicious_c2` + `9,082` benign; the remaining `482` Zeek entries are `474` ICMP + `8` zero-payload TCP handshakes/resets).
    - **Label Join Verification (`TQH-C2_labels_D.zip`)**: **`11,046 / 11,046` (`100.00%`) matched by exact canonical 5-tuple + timestamp (`0` unmatched flows, `0` topology fallbacks needed)**.
    - **LAN/WAN Direction Guard**: Client subnet CIDRs `172.30.0.16/28` (`benign_gen = 172.30.0.30`) and `172.30.0.32/27` (`victims = 172.30.0.40..51`) are mapped to `dir = 0` (upstream), while both external servers and the Docker-bridge C2 server (`172.30.0.10`) map to `dir = 1` (downstream), preventing lab-subnet direction shortcuts.

### 1.2 Beacon Interval, Jitter, Upper-Bound Checkpoint Reachability & Slow-C2 Tracker Audit (`demo/evidence/real/tqh_c2_audit.csv`)

Because `TQH-C2_features_D.zip` reports flow-level packet totals (`orig_pkts + resp_pkts`) rather than per-packet payload lengths, `est_payload_pkts = max(1, total_pkts - 3)` (for `total_bytes > 0`) is strictly an **upper bound** (a 3-way TCP handshake consumes 3 packets, whereas TLS 1.3 + HTTP/2 SETTINGS/ACK frames consume additional non-application or zero-payload packets). Next to the C2 host pairs, we also measure the **exact same `CV <= 0.35` rule (`min_connections = 8`) on real BENIGN (`y = 0`) `(orig_h, resp_h, resp_p)` host pairs** within each capture (`demo/audit_tqh_c2_real.py`):

| `interval_s` | `jitter_pct` | C2 / Benign Flows | C2 Total Pkts (p50) | C2 Est. Pay `>= 4 / 8 / 16` *(Upper Bound)* | C2 Pairs `>=8` | C2 Med. CV | C2 Flagged (`CV<=0.35`) | **Benign Pairs `>=8`** | **Benign Med. CV (Min)** | **Benign Flagged (`CV<=0.35`)** |
|---:|---:|---|---:|---|---:|---:|---:|---:|---|---:|
| 30 | 0 | 554 / 676 | 32.0 | 100.0 / 97.5 / 97.3% | 15 | 0.0496 | 15 / 15 | 5 | 0.6834 (0.3957) | **0 / 5** |
| 30 | 30 | 482 / 687 | 32.0 | 100.0 / 96.9 / 96.9% | 15 | 0.0872 | 15 / 15 | 7 | 0.8599 (0.6559) | **0 / 7** |
| 30 | 70 | 411 / 656 | 32.0 | 100.0 / 97.8 / 96.4% | 15 | 0.1571 | 15 / 15 | 7 | 0.8041 (0.5801) | **0 / 7** |
| 300 | 0 | 134 / 550 | 33.0 | 100.0 / 100.0 / 100.0% | 15 | 0.0001 | 15 / 15 | 4 | 0.6424 (0.6162) | **0 / 4** |
| 300 | 30 | 115 / 547 | 33.0 | 100.0 / 100.0 / 99.1% | 10 | 0.0669 | 10 / 10 | 3 | 0.6861 (0.4679) | **0 / 3** |
| 300 | 70 | 99 / 564 | 33.0 | 100.0 / 100.0 / 100.0% | 1 | 0.1173 | 1 / 1 | 5 | 0.7002 (0.5281) | **0 / 5** |
| 1800 | 0 | 36 / 811 | 34.0 | 100.0 / 100.0 / 100.0% | 0 | — | 0 / 0 | 15 | 0.7383 (0.4139) | **0 / 15** |
| 1800 | 30 | 35 / 800 | 34.0 | 100.0 / 100.0 / 100.0% | 0 | — | 0 / 0 | 10 | 0.6615 (0.4552) | **0 / 10** |
| 1800 | 70 | 27 / 799 | 35.0 | 100.0 / 100.0 / 100.0% | 0 | — | 0 / 0 | 13 | 0.7237 (0.4703) | **0 / 13** |
| 3600 | 0 | 24 / 1,151 | 50.5 | 100.0 / 100.0 / 100.0% | 0 | — | 0 / 0 | 19 | 0.9561 (0.5400) | **0 / 19** |
| 3600 | 30 | 24 / 1,152 | 50.5 | 100.0 / 100.0 / 100.0% | 0 | — | 0 / 0 | 31 | 0.9313 (0.5711) | **0 / 31** |
| 3600 | 70 | 23 / 1,171 | 61.0 | 100.0 / 100.0 / 100.0% | 0 | — | 0 / 0 | 38 | 0.8441 (0.3879) | **0 / 38** |
| **Totals** | — | **1,964 / 9,564** | — | **100.0 / 98.1 / 97.7%** | **71** | — | **71 / 71** | **157** | — | **0 / 157 (0.00%)** |

### 1.3 Plain-Language Implications for Our Architecture
1. **Implication for Tier-1 Early-Window Detector (`checkpoints = [4, 8, 16]`)**: Real Merlin HTTP/2-over-TLS C2 establishes a full TLS 1.3 + HTTP/2 session per check-in (median 33 total packets, median flow duration **31.02 s**, inside `flow_idle_s = 120 s`). Across all 1,964 C2 flows, **100.0% / 98.1% / 97.7% are ESTIMATED to reach `k = 4 / 8 / 16` payload packets (upper bound: payload packets estimated as `total_pkts - 3`; TLS handshakes and pure ACKs consume more, so exact payload-packet reachability must be verified on the 1.82 GB raw pcap in Prompt 7)**.
2. **Implication for Tier-2 Slow-C2 Periodicity Tracker (`SlowC2Tracker`, `min_connections = 8`, `CV <= 0.35`) & Why Benign Baseline Matters**:
   - Reporting *"15/15 C2 pairs flagged"* (`71/71` across all cells with `>= 8` connections) is **meaningless without the false-positive rate on benign host pairs** — a trivial rule like `CV <= 10` would also flag `15/15` C2 pairs while flagging every benign host pair.
   - Across all **9,564 real benign background flows** in Testbed D, **157 `(orig_h, resp_h, resp_p)` benign host pairs** accumulate `>= 8` connections, with median CVs in **`0.642–0.956`** (minimum CV = `0.3879`), and **`0 / 157` (`0.00%`, 95% Clopper-Pearson upper bound `[0.00%, 2.32%]`)** are flagged by either `CV <= 0.35` or the full `SlowC2Tracker` (`CV <= 0.35` or spectral peak). Caveat: Testbed D's benign background simulates aperiodic user/enterprise browsing; fixed-timer IoT cron/NTP/heartbeat services on real home networks could exhibit `CV <= 0.35` and must be evaluated on our IoT testbed in Prompt 7.
   - For **1,800 s (30 min)** and **3,600 s (1 hour)** beacons, **0/15** C2 host pairs reach 8 connections within a ~1–2 hour capture window (8 × 3,600 s = 8 hours). Thus Tier-2 periodicity tracking alone is blind to ultra-slow beacons over short windows.

---

## 2. Aposemat IoT-23 Benign Honeypot Supplement (Real Pcaps, Streaming `dpkt` Audit)

### 2.1 Downloads & Streaming Extraction (`datasets/download_iot23_win.py`, `demo/audit_iot23_real.py`)
- **Downloaded Captures (Strict Benign-Only Guard A3 — `CTU-IoT-Malware-Capture-7-1` Excluded)**:
  - `CTU-Honeypot-Capture-4-1` (Philips Hue): `2018-10-25-14-06-32-192.168.1.132.pcap.xz` (0.36 MB compressed → `4.38 MB` decompressed `.pcap`)
  - `CTU-Honeypot-Capture-5-1` (Amazon Echo): `2018-09-21-capture.pcap` (`363.71 MB`)
  - `CTU-Honeypot-Capture-7-1` (Somfy Door Lock): 6 pcaps (`Somfy-01..06`, `144.88 MB` total)
  - Total on `D:\ips_data\iot23`: **512.97 MB** (well below the 3 GB cap; raw pcaps excluded from git).
- **Extractor**: Streamed through `ips/offline/pcap_to_flows.py` (`dpkt`, `early_n=16`, `flow_idle_s=120.0` from `configs/system.yaml`, LAN CIDRs `192.168.0.0/16, 10.0.0.0/8`).

### 2.2 Real IoT-23 Benign Flow & Checkpoint Reachability Table (`demo/evidence/real/iot23_benign_audit.csv`, After `flow_idle_s = 120 s` Split — Prompt 9 Item 3)

| Capture | Device | Pcaps (MB) | Total Flows | TLS Flows (%) | TCP / UDP | Payload Pkts (p50 / p90) | Reach `k=4` | Reach `k=8` | Reach `k=16` | TTV `k=4` p50 / p95 (ms) | TTV `k=8` p50 / p95 (ms) | TTV `k=16` p50 / p95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `CTU-Honeypot-Capture-4-1` | Philips Hue | 1 (4.38) | 353 | 1 (0.28%) | 55 / 298 | 2.0 / 3.0 | 7.65% (27) | 0.85% (3) | 0.57% (2) | 61.72 / **212.11** | 58,960.48 / 330,295.65 | 474,820.47 / 803,476.69 |
| `CTU-Honeypot-Capture-5-1` | Amazon Echo | 1 (363.71) | 844 | 137 (16.23%) | 331 / 513 | 2.0 / 11.7 | 18.96% (160) | 12.44% (105) | 7.58% (64) | 141.71 / 39,619.03 | 288.86 / 62,659.86 | 1,034.80 / **44,414.28** |
| `CTU-Honeypot-Capture-7-1` | Somfy Door Lock | 6 (144.88) | 250 | 9 (3.60%) | 9 / 241 | 4.0 / 8.0 | 100.00% (250) | 13.20% (33) | 8.40% (21) | 18.49 / 356.84 | 7,577.70 / **54,766.80** | 22,418.98 / **135,028.14** |
| **Combined (All 3 Benign)** | **3 Real IoT Devices** | **8 (512.97)** | **1,447** | **147 (10.16%)** | **395 / 1,052** | — | **30.20% (437)** | **9.74% (141)** | **6.01% (87)** | — | — | — |

### 2.3 Old vs. New Comparison (Before vs. After `flow_idle_s = 120 s` Kernel-Parity Split)

Preserved pre-fix baseline: [`demo/evidence/real/iot23_benign_audit_before_idle_split.csv`](../demo/evidence/real/iot23_benign_audit_before_idle_split.csv).

| Capture | Flows (Old → New) | Reach `k=4 / 8 / 16` (Old → New) | TTV `k=4` p95 ms (Old → New) | TTV `k=8` p95 ms (Old → New) | TTV `k=16` p95 ms (Old → New) |
|---|---|---|---|---|---|
| `4-1` Hue | `353 → 353` | `8.22 / 0.85 / 0.57%` → **`7.65 / 0.85 / 0.57%`** | `8,679,347.33` (2.41 h) → **`212.11`** | `330,295.77` → `330,295.65` | `803,476.72` → `803,476.69` |
| `5-1` Echo | `761 → 844` | `15.11 / 13.40 / 8.41%` → **`18.96 / 12.44 / 7.58%`** | `50,133.58` → **`39,619.03`** | `91,853.70` → **`62,659.86`** | `190,149.59` → **`44,414.28`** |
| `7-1` Somfy | `140 → 250` | `94.29 / 15.71 / 11.43%` → **`100.0 / 13.20 / 8.40%`** | `121.24` → `356.84` | `43,901,593.91` (12.19 h) → **`54,766.80`** | `10,979,012.70` (3.05 h) → **`135,028.14`** |
| **Combined** | **`1,254 → 1,447`** | **`22.01 / 10.13 / 6.54%`** → **`30.20 / 9.74 / 6.01%`** | — | — | — |

**Plain-language explanation of what changed**:
- Previously, `ips/offline/pcap_to_flows.py` lacked the kernel's `120 s` idle-timeout split (`ebpf/ips_engine.c` line 362). Because UDP protocols (NTP, SSDP, mDNS, DNS — **72.7% of extracted flows**) have no `FIN/RST` flags and frequently reuse the same `(src_ip, sport, dst_ip, dport, UDP)` 5-tuple hours apart, the old extractor glued separate periodic UDP exchanges hours apart into a single "flow", producing bogus multi-hour `ttv_p95` values (`8.68×10^6 ms = 2.41 h` on Hue `k=4`; `4.39×10^7 ms = 12.19 h` on Somfy `k=8`).
- Enforcing `flow_idle_s = 120 s` (and ignoring pure SYN retransmits while splitting on new SYNs after `FIN/RST` or payload) splits those idle-reused 5-tuples (`1,254 → 1,447` flows), collapsing Somfy `ttv_k8_p95` from **12.2 hours to 54.8 s** and Hue `ttv_k4_p95` from **2.41 hours to 212 ms**. Note that active flows whose consecutive packet gaps remain `<= 120 s` (e.g., the 2 persistent Hue connections sending keepalives every ~30–60 s) legitimately span `> 120 s` total time (`474.8 s` to reach 16 packets) without idling out.

### 2.4 Honest Reading of IoT-23 Benign Audit
1. **Most real IoT-23 benign flows are very short UDP/DNS/NTP/control exchanges**: Across all 1,447 flows, **72.70% (1,052/1,447) are UDP** (`69.0%` before idle split) and only **10.16% (147/1,447)** carry TLS (`4-1` Hue has 1 TLS flow; `5-1` Echo has 137; `7-1` Somfy has 9).
2. **Checkpoint reachability motivates progressive early exit**: Only **6.01%** of these (mostly UDP) flows reach `k=16` payload packets, whereas **30.20%** reach `k=4` (including **100.0%** of Somfy flows at median `18.49 ms`). On slow persistent IoT connections (`4-1` Hue, `7-1` Somfy), waiting for `k=16` takes `22.4 s` to `474.8 s` median — motivating why `k=4` and `k=8` progressive checkpoints are included alongside `k=16`.
3. **Sample-size caution**: With only 1,447 total benign flows across the 3 captures (and only 87 reaching `k=16`), IoT-23 alone cannot support distribution-free split-conformal calibration at `alpha = 1e-3` (which requires `n >= 1,000` calibration flows reaching `k`). This directly justifies collecting our own larger multi-session TLS testbed dataset in Prompt 7.

---

## 3. Prompt 10 Phase 4.3 Extensions — Exact Raw-PCAP Checkpoint Reachability, Split Leakage Audit & CESNET Size Check

### 3.1 Exact Per-Capture Raw-PCAP Reachability & Time-to-Reach (`demo/evidence/real/tqh_c2_pcap_audit.csv`)

Parsing the `1.70 GiB` raw pcap archive (`TQH-C2_pcap_D_merlin_h2.zip`) directly resolved the Prompt-9 Zeek upper-bound caveat (`total_pkts - 3`):
- Across all **`1,964` real Merlin HTTP/2-over-TLS C2 flows**:
  - **`97.76%` (`1,920 / 1,964`) reach `k = 4` payload packets** (median C2 time-to-reach `k = 4`: **`0.0155 s = 15.5 ms`**).
  - **`97.71%` (`1,919 / 1,964`) reach `k = 8` payload packets** (median C2 time-to-reach `k = 8`: **`0.0156 s = 15.6 ms`**).
  - **Only `63.03%` (`1,238 / 1,964`) actually reach `k = 16` payload packets!** Because ~half of a 32-packet TLS 1.3 + HTTP/2 connection consists of zero-payload TCP SYN/ACK/FIN frames, **`36.97%` (`726 / 1,964`) of real Merlin C2 flows terminate at `14–15` payload packets before ever reaching `k = 16`**, and those reaching `k = 16` on `30 s` / `300 s` / `1800 s` cells require **`30.0–31.0 s`** (waiting for the second HTTP/2 exchange inside the connection)!

| Cell | Frozen Split | Interval / Jitter | Flows (C2 / Benign) | Exact 5-Tuple Matches (Unmatched) | TCP / UDP (%) | **C2 Reach `k=4 / 8 / 16` (%)** | Benign Reach `k=4 / 8 / 16` (%) | C2 Payload Pkts p50 | C2 TTV `k=4 / 8 / 16` p50 (s) |
|---|---|---|---|---|---:|---|---|---:|---|
| `D_i30_j0` | `train` | `30s / 0%` | `554 / 651` | `1,205 (0)` | `94.2 / 5.8%` | `97.5 / 97.3 / 58.3%` | `100 / 100 / 79.7%` | `16.0` | `0.0155 / 0.0156 / 31.02` |
| `D_i30_j30` | `calibration` | `30s / 30%` | `482 / 657` | `1,139 (0)` | `93.9 / 6.1%` | `96.9 / 96.9 / 61.2%` | `100 / 100 / 76.3%` | `16.0` | `0.0156 / 0.0157 / 31.02` |
| `D_i30_j70` | `test` | `30s / 70%` | `411 / 630` | `1,041 (0)` | `93.3 / 6.7%` | `96.4 / 96.4 / 58.6%` | `100 / 100 / 78.9%` | `16.0` | `0.0155 / 0.0157 / 31.02` |
| `D_i300_j0` | `train` | `300s / 0%` | `134 / 529` | `663 (0)` | `92.0 / 8.0%` | `100 / 100 / 67.9%` | `100 / 100 / 76.2%` | `16.0` | `0.0155 / 0.0157 / 31.02` |
| `D_i300_j30` | `validation` | `300s / 30%` | `115 / 524` | `639 (0)` | `91.1 / 8.9%` | `100 / 100 / 67.8%` | `100 / 100 / 80.3%` | `16.0` | `0.0155 / 0.0156 / 31.02` |
| `D_i300_j70` | `test` | `300s / 70%` | `99 / 536` | `635 (0)` | `91.0 / 9.0%` | `100 / 100 / 69.7%` | `100 / 100 / 82.7%` | `16.0` | `0.0155 / 0.0156 / 31.02` |
| `D_i1800_j0` | `train` | `1800s / 0%` | `36 / 762` | `798 (0)` | `87.6 / 12.4%` | `100 / 100 / 75.0%` | `100 / 100 / 78.2%` | `17.0` | `0.0154 / 0.0156 / 30.02` |
| `D_i1800_j30` | `test` | `1800s / 30%` | `35 / 757` | `792 (0)` | `87.9 / 12.1%` | `100 / 100 / 77.1%` | `100 / 100 / 78.5%` | `17.0` | `0.0154 / 0.0156 / 30.02` |
| `D_i1800_j70` | `calibration` | `1800s / 70%` | `27 / 759` | `786 (0)` | `87.9 / 12.1%` | `100 / 100 / 81.5%` | `100 / 100 / 82.0%` | `17.0` | `0.0154 / 0.0155 / 0.0368` |
| `D_i3600_j0` | `test` | `3600s / 0%` | `24 / 1,097` | `1,121 (0)` | `87.5 / 12.5%` | `100 / 100 / 91.7%` | `100 / 100 / 78.8%` | `28.0` | `0.0153 / 0.0154 / 0.0345` |
| `D_i3600_j30` | `train` | `3600s / 30%` | `24 / 1,085` | `1,109 (0)` | `87.7 / 12.4%` | `100 / 100 / 95.8%` | `100 / 100 / 80.6%` | `28.5` | `0.0152 / 0.0153 / 0.0308` |
| `D_i3600_j70` | `calibration` | `3600s / 70%` | `23 / 1,095` | `1,118 (0)` | `87.7 / 12.3%` | `100 / 100 / 87.0%` | `100 / 100 / 75.7%` | `36.0` | `0.0151 / 0.0152 / 0.0316` |
| **Overall** | **12 Cells** | — | **`1,964 / 9,082`** | **`11,046 (0)`** | **`89.9 / 10.1%`** | **`97.8 / 97.7 / 63.0%`** | **`100 / 100 / 78.8%`** | — | — |

### 3.2 Split Disjointness & Leakage Audit (`demo/evidence/real/join_and_leakage_report.json`)
- **Capture overlap across `(train, calibration, validation, test)`**: **`0` shared captures** (`verify_split_integrity` **PASSED**).
- **Row counts**: `train = 3,027` benign; `calibration = 2,511` benign; `validation = 524` benign (`+ 115` C2 held aside strictly for `SlowC2Tracker` sweep); `test = 3,589` (`3,020` benign + `569` unseen C2).
- **Host/Port/Time Overlap Disclosure**: Because all 12 cells were captured sequentially on the same TQH-C2 Docker testbed (`2026-07-23`), `train` and `test` benign background flows share `62` external HTTPS destination IPs (`www.microsoft.com`, etc.) and identical Docker client IPs (`172.30.0.30` benign, `172.30.0.40..51` victims -> `172.30.0.10` C2 on `443`/`8443`). Crucially, **100% of IP addresses, ports, SNI, JA3, and JA4 columns are excluded** from `get_feature_names(16)` (`assert_no_forbidden_features`), preventing any endpoint-memorisation shortcut.

### 3.3 CESNET-TLS-Year22 & Additional IoT-23 Check (`§4.2`, Rule R6)
- **CESNET-TLS-Year22 (`Zenodo 10608607`)**: Live Zenodo API inspection (`demo/evidence/logs/p10_cesnet_check.log`) returned only `CESNET-TLS-Year22.zip` (**`30,491,259,088` bytes = `28.397 GiB`**) and `servicemap.csv` (`24,817` bytes, label map only). No `<= 3 GiB` sample or 1-week file exists on Zenodo `10608607`. Per §4.2 and Rule R6 (`<= 15 GB` total Prompt-10 budget), `datasets/download_cesnet.py` was written, size-checked, and **not executed** (deferred to the Linux VM).
- **Aposemat IoT-23 Benign Scenarios**: Verified against the Stratosphere `IoT-23` specification (`10.5281/zenodo.4743746`) — the dataset contains **exactly 3 real-hardware benign captures** (`CTU-Honeypot-Capture-4-1` Hue, `5-1` Echo, `7-1` Somfy `01..06`, all 8 pcaps already extracted above); all remaining 20 scenarios are `CTU-IoT-Malware-Capture-*` and are strictly excluded from benign splits.
- **Total Prompt-10 Storage Used on `D:\ips_data`**: `1.70 GiB` (`TQH-C2_pcap_D_merlin_h2.zip`) + `0.50 GiB` (`IoT-23` pcaps) + `~0.02 GiB` (`processed/*.parquet`) = **`~2.22 GiB` (`<= 15 GiB` budget satisfied)**.
