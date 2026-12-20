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
- **SHA-256 checksums (`2,036,969,220 B` total across all 11 Track B files — full manifest in `demo/evidence/track_b/download_manifest.json`):**
  - `Wednesday-14-02-2018` (`358,223,333 B`): `acff8bc61376ee031d80878ee6099e0b1a87a1bd711d8068298421418c9f8147`
  - `Friday-16-02-2018` (`333,723,605 B`): `1a4919faa0c49c7af97230b0c2d076eba23ee6dd81103a3801d51ac316355d8b`
  - `Wednesday-21-02-2018` (`328,893,673 B`): `a5f4a1c2689e0aa6566c03a58466de9c407c0be0cbd3cc69306544026611be04`
  - `Thursday-01-03-2018` (`107,842,858 B`): `b0534c5d7d8b41e03df71c6966c995d116a8ed28e61f377c8b14cdf5d28f4edf`
  - `Friday-02-03-2018` (`352,368,373 B`): `d96f38e7496aba83475031e6fb8c6fdf1abf6aa1b71325a917798f3c7de93de1`
  - `capture20110811.binetflow` (`S2_Neris`, `247,231,783 B`): `7b5bbca3cc8acc5ac13153ec96cf0168a9e2e8ba084b36576e9853ffebb72dca`
  - `capture20110815.binetflow` (`S4_Rbot`, `153,789,874 B`): `30353fcffe971e97839ccffaa1675535490420f1ba1f65e5c90f6a815a8ab2c0`
  - `capture20110815-2.binetflow` (`S5_Virut`, `17,766,203 B`): `ef5c9ed6895d4ca5aec723449dae30054ccd1f6b091713a52ffcb681ff78a02c`
  - `capture20110816.binetflow` (`S6_Menti`, `76,780,048 B`): `801800eeda9a5a44868b1e3e492f93dc6d52b5d14566c1d8431c9e85d0d2adaa`
  - `capture20110816-2.binetflow` (`S7_Sogou`, `15,630,512 B`): `df0b5338190b967bd340a0d6c1bb3c34d1bbfb4b7ffa764c2dd26f77f1a26680`
  - `capture20110819.binetflow` (`S12_NSIS`, `44,718,958 B`): `1098f0addacedc321c7baefad63ef0d9a0f26630d0155087d37e8da770dd9f2e`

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
