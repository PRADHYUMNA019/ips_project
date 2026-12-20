# Dataset Provenance, Licences & Integrity (`docs/DATA_PROVENANCE.md`)

> **Rule R6 Compliance**: Every dataset listed below was verified against its official source page before download. Raw data and archives reside strictly under `D:\ips_data\` (gitignored; never committed). All public datasets are used **OFFLINE ONLY** (no pcap replay through the gateway).

---

## 1. Track A Datasets (Already Acquired in Prompts 8–10)

| Dataset | Official Source / DOI | Size | SHA-256 | Licence (Quoted / Verified) | Status |
| --- | --- | ---: | --- | --- | --- |
| **TQH-C2 v1.2.0 Testbed D** (`Merlin HTTP/2-over-TLS`) | Zenodo `21523144` (`https://zenodo.org/records/21523144`) | `1,825.5 MB` (3 zips) | `pcap`: `24373cccdea15318703fdbb52cacbc100eda2ffff9bbdcd407324fe1767e1f27`; `features`: `5f1c6c26...`; `labels`: `b91e9ebe...` | **CC BY 4.0** (verified in `README_v120.md`) | `DOWNLOADED & VERIFIED` |
| **Aposemat IoT-23 Benign** (`4-1` Hue, `5-1` Echo, `7-1` Somfy) | Stratosphere Lab / Zenodo `4743746` (`10.5281/zenodo.4743746`) | `512.97 MB` (8 pcaps) | Verified in `demo/evidence/real/iot23_benign_audit.csv` | **CC BY 4.0** | `DOWNLOADED & VERIFIED` |
| **CESNET-TLS-Year22** | Zenodo `10608607` (`10.5281/zenodo.10608607`) | `28.397 GiB` | Not downloaded | **CC BY 4.0** | `DEFERRED (>10 GB R6 cap; Linux VM only)` |

---

## 2. Track B Datasets (Prompt 13 `B1` — Synopsis-Promised Datasets)

Total Prompt-13 new download budget check: **`D:\` free = `305.15 GB`** (`>= 3x` download size); planned total **`~3.39 GB <= 10.0 GB` R6 cap**.

### 2.1 `CSE-CIC-IDS2018` (AWS S3 Official Processed CSVs — 5-day `core5` subset, `1.48 GB`)
- **Official Source:** `https://www.unb.ca/cic/datasets/ids-2018.html` & AWS Open Data S3 `s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/` (`ca-central-1`, anonymous HTTPS).
- **Licence (quoted verbatim from `https://www.unb.ca/cic/datasets/ids-2018.html` on `2026-12-20`):**
  > *"You may redistribute, republish, and mirror the CSE-CIC-IDS2018 dataset in any form. However, any use or redistribution of the data must include a citation to the CSE-CIC-IDS2018 dataset."*
- **Citation:** Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018 (`DOI: 10.5220/0006639801080116`).
- **Scope note:** Excluded `Thuesday-20-02-2018` (`4.05 GB`) and 4 overlapping-family days (`15-02`/`22-02`/`23-02`/`28-02`) after measuring single-stream S3 throughput at `0.06 MB/s` (`0.47 MB/s` at 8x parallel Range). Selected `core5` (`1.48 GB`: `14-02` `BruteForce`, `16-02` `DoS`, `21-02` `DDoS`, `01-03` `Infiltration`, `02-03` `Bot` + Benign; `--subset all9` remains supported). Known CICFlowMeter duplicate/labeling issues (Engelen et al., 2021; Liu et al., 2022) are documented in `docs/FEATURE_POLICY.md`.
- **SHA-256 checksums:** Recorded in `D:\ips_data\track_b\manifest.json` and mirrored into `demo/evidence/track_b/download_manifest.json` upon download completion.

### 2.2 `CTU-13` (Stratosphere Lab Official `.binetflow` Scenarios — 6 Distinct Botnet Families)
- **Official Source:** `https://www.stratosphereips.org/datasets-ctu13` / `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-<ID>/detailed-bidirectional-flow-labels/`
- **Licence (quoted verbatim from JSON-LD on `https://www.stratosphereips.org/datasets-ctu13` on `2026-12-20`):**
  > `"license" : "https://creativecommons.org/licenses/by/2.0/"` (**CC BY 2.0** — attribution required).
- **Citation:** Garcia, S., Grill, M., Stiborek, J., & Zunino, A. (2014). *An empirical comparison of botnet detection methods*, Computers & Security, 45, 100–123 (`DOI: 10.1016/j.cose.2014.05.011`).
- **Selected scenarios (`555.9 MB` total):** `ID=43` (S2, `Neris`, `247.2 MB`), `ID=45` (S4, `Rbot`, `153.8 MB`), `ID=46` (S5, `Virut`, `17.8 MB`), `ID=47` (S6, `Menti`, `76.8 MB`), `ID=48` (S7, `Sogou`, `15.6 MB`), `ID=53` (S12, `NSIS.ay`, `44.7 MB`).
- **SHA-256 checksums:** Recorded in `demo/evidence/track_b/download_manifest.json`.

### 2.3 `CIC-Darknet2020` & `ISCX-VPN2016` — Honestly Recorded As Not Downloaded
- **`CIC-Darknet2020`** (`https://www.unb.ca/cic/datasets/darknet2020.html`; licence quoted: *"You may redistribute, republish and mirror the CICDarknet2020 dataset in any form. However, any use or redistribution of data must include a citation to the CICDarknet2020 dataset"*): Direct HTTP fetch of `http://cicresearch.ca/CICDataset/CICDarknet2020/Dataset/Darknet.CSV` returned the UNB HTML landing page (`98,396 B`, not CSV data), indicating portal/browser gating or broken direct link. Not downloaded; flagged for guide review in `docs/SCOPE_CHANGE_MEMO.md` (B7).
- **`ISCX-VPN2016`** (`https://www.unb.ca/cic/datasets/vpn.html`; licence quoted: *"The ISCXVPN2016 dataset is publicly available for researchers. If you are using our dataset, you should cite our related research paper"*): Raw PCAP distribution is ~`28 GB` (> `10 GB` Prompt-13 R6 cap) and `cicresearch.ca` redirects to the UNB portal. Not downloaded; existing real encrypted IoT benign traffic (`Aposemat IoT-23`, `1,447` flows) serves as offline hard-negative benign baseline in Track A. Flagged in `docs/SCOPE_CHANGE_MEMO.md` (B7).
