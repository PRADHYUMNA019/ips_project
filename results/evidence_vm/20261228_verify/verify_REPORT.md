# Linux Verification Report (`scripts/verify_linux.sh`)

- **Timestamp**: 2026-12-28T07:09:03Z
- **Kernel / Host**: Linux 7.0.0-48-generic x86_64
- **Python Version**: Python 3.14.4
- **Privilege / Sudo**: euid=0 (sudo_user=vboxuser)
- **Git Commit (`HEAD`)**: `dfebe409c19b5d263b354042617287d628bcaa4b`
- **Dirty Files (`git status --porcelain | wc -l`)**: 7
- **Results Provenance**: 75 file(s) produced by THIS run; 877 older file(s) pre-dated run start

| Stage | Class | Status | Time | Summary |
|-------|-------|--------|------|---------|
| S0 | `PYTHON-UNIT` | **PASS** | 29s | Environment check OK: Linux 7.0.0-48-generic |
| S1 | `PYTHON-UNIT` | **PASS** | 129s | ============ 220 passed, 1 skipped, 8 warnings in 125.33s (0:02:05) ============ |
| S2 | `LINUX-TESTBED` | **PASS** | 69s | Topology verified (12 devices + attacker + srv reachable and torn down cleanly). |
| S3 | `LINUX-TESTBED` | **PASS** | 33s | Persistent TLS echo (8883) and HTTPS POST (8443) services verified. |
| S4 | `KERNEL-LIVE` | **PASS** | 26s | [+] XDP self-test completed successfully. |
| S5 | `PYTHON-UNIT` | **PASS** | 3s | ================= 2 passed, 10 deselected, 1 warning in 1.88s ================== |
| S5b | `PYTHON-UNIT` | **PASS** | 2s | ================= 1 passed, 11 deselected, 1 warning in 1.36s ================== |
| S6 | `KERNEL-LIVE` | **FAIL** | 69s | FAILED (rc=1) — see results/verify/S6.log |
| S6b | `PYTHON-UNIT` | **PASS** | 1s | ================= 1 passed, 13 deselected, 1 warning in 0.63s ================== |
| S6c | `KERNEL-LIVE` | **PASS** | 53s | S6c summary: events=176 instances=59 completed=58 short_flows=1 storms=0 csv=/home/vboxuser/ips-project/results/verify/s6c_flow_counts.csv |
| S6d | `SYNTHETIC/SIMULATION` | **PASS** | 0s | Multi-threaded RPS concurrency simulation completed cleanly. |
| S6e-model | `PYTHON-UNIT` | **PASS** | 2s | ================= 1 passed, 13 deselected, 1 warning in 0.48s ================== |
| S6e | `KERNEL-LIVE` | **PASS** | 20s | [+] Verified kernel pkts_dropped_verdict incremented (2 -> 3) for 10.0.1.10:80 <-> 10.0.2.10:60000 |
| S7 | `PYTHON-UNIT` | **PASS** | 1s | ============================== 1 passed in 0.20s =============================== |
| S8 | `PYTHON-UNIT` | **PASS** | 3s | ================= 1 passed, 11 deselected, 1 warning in 1.87s ================== |
| S8b | `LINUX-TESTBED` | **PASS** | 37s | [+] C11 netem sweep complete. |
| S9 | `SYNTHETIC/SIMULATION` | **PASS** | 5s | [+] Wrote smoke system ablation table to /home/vboxuser/ips-project/results/smoke/system_ablation_smoke.csv |
| S10 | `SYNTHETIC/SIMULATION` | **PASS** | 9s | [+] Wrote C3 cost-of-evasion curve to /home/vboxuser/ips-project/results/smoke/evasion_cost_curve.csv (source=synthetic-smoke) |
| S11 | `PYTHON-UNIT` | **PASS** | 1s | } |

> **IMPORTANT**: PASS in a PYTHON-UNIT, SYNTHETIC/SIMULATION, or LINUX-TESTBED stage is NOT eBPF/XDP kernel evidence. Only `KERNEL-LIVE` stages (S4, S6, S6c, S6e) load or execute the XDP program.

## Failure Tail: S6 (FAIL)
```text
[gen_certs] Certificates already exist in /home/vboxuser/ips-project/scripts/../traffic/certs — skipping.
[topology] Creating topology from /home/vboxuser/ips-project/configs/devices.yaml ...
[topology]   created 12 device namespace(s)
[OK] topology up  (14 namespaces: 12 devices + attacker + srv)
[*] Starting TLS server in srv namespace (10.0.2.10:8883)...
[*] Starting IPS engine in observe mode on host gateway (duration=80s)...
[*] Starting INGRESS-ONLY (-Q in) tcpdump on v-lan-gw (ifindex=142) and v-wan-gw (ifindex=144), tcp port 8883, ts_mode=nano...
[*] Generating short TLS flows until 45 completed connections or hard cap of 60s (--time-scale 0.005)...
[*] Wave 1 done: completed_connections=45/45 elapsed=19s/60s
[*] Running ips/eval/equivalence.py (--early-n 16, TS_CAPTURE=ingress_both)...
/home/vboxuser/ips-project/.venv/lib/python3.14/site-packages/pandas/core/arrays/masked.py:63: UserWarning: Pandas requires version '1.5.0' or newer of 'bottleneck' (version '1.4.2' currently installed).
  from pandas.core import (
[+] Equivalence report written to /home/vboxuser/ips-project/results/equivalence/report.md: FAIL (mode=ingress_both, pcap_flows=45, matched=135, sizes=100.00%, dirs=100.00%, signed_med=-0.83us, p95=338.89us, p99=1218.06us, max_vec_diff=0.392417, mismatches=0)
[+] S6 COUNTS: generator_connections=45 capture_mode=ingress_both lan_in_packets=1149 wan_in_packets=673 pcap_flows=45 kernel_events=135 matched=135
```

