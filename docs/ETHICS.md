# Privacy, Security & Research Ethics Statement (`docs/ETHICS.md`)

## 1. Public Datasets & Licensing Compliance
- All empirical offline evaluations in this repository use **publicly released, peer-accessible research datasets** distributed under **Creative Commons Attribution 4.0 International (CC BY 4.0)**:
  - **TQH-C2 (v1.2.0, Testbed D)** — Zenodo Record `21523144` (Jeon & Park, 2026), generated in an isolated Docker-bridge laboratory testbed (`172.30.0.0/24`) with synthetic benign traffic (`benign_traffic_v2.py`) and controlled Merlin C2 containers.
  - **Aposemat IoT-23** — Zenodo Record `4743746` (García, Parmisano & Erquiaga, Stratosphere Lab, CTU Prague, 2020), captured from dedicated laboratory IoT hardware (`Philips Hue`, `Amazon Echo`, `Somfy Doorlock`).
  - **CESNET-TLS-Year22** — Zenodo Record `10608607` (Hynek et al., 2024; referenced and schema-adapted, not downloaded on the Windows host), which uses daily cryptographic IP anonymisation prior to public release.
- Raw packet captures (`.pcap`) are stored exclusively outside version control (`D:\ips_data`) and are never redistributed in git.

## 2. Privacy-Preserving Encrypted Metadata Design (Zero Payload Inspection)
- Neither the eBPF/XDP fast path (`ebpf/ips_engine.c`) nor the offline extractor (`ips/offline/pcap_to_flows.py`) decrypts TLS sessions, intercepts TLS private keys, performs TLS man-in-the-middle termination, or inspects application-layer payloads.
- The canonical `3N+8` model feature vector (`ips/features.py`) excludes IP addresses, MAC addresses, transport ports, DNS names, TLS Server Name Indication (SNI), and JA3/JA4 client fingerprints (`assert_no_forbidden_features`), operating solely on L4 payload byte lengths, packet directions, and inter-arrival times of the first $k \le 16$ payload packets.

## 3. No Offensive Exploit or Malware Release
- This repository contains **defensive detection, calibration, and drift-guard code only**.
- No real-world C2 implants (e.g., Merlin, Sliver, Mythic), exploit payloads, or credential-stuffing wordlists are included or executed on external networks. The testbed scripts under `traffic/` (`attack_flood.py`, `attack_slowloris.py`, `attack_beacon.py`, `attack_exfil.py`, `attack_bruteforce.py`) are benign local socket traffic-shape emulators designed solely for isolated Linux network namespaces (`10.0.1.0/24` to `10.0.2.0/24`) with no external connectivity, and none were executed on Windows.

## 4. Operational Risk & Responsible Deployment
- Automated inline packet dropping (`XDP_DROP`) carries an inherent availability risk: false positives on safety-critical smart-system actuators or medical/industrial sensors could disrupt legitimate telemetry.
- Accordingly, this prototype enforces:
  1. **Explicit `observe` mode by default** in `configs/system.yaml` until site-specific benign calibration is verified,
  2. **Fail-open behaviour** (`XDP_PASS`) on ring-buffer saturation, schema mismatch, load-shedding activation, or user-space engine crash, and
  3. **Post-update health rollback** in `PoisoningAwareDriftGuard` if benign alert rates spike after threshold adaptation.
- This research prototype has not been certified for safety-critical or production deployment.
