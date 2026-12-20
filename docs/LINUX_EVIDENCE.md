# Linux Verification Evidence & Stage Classification (`docs/LINUX_EVIDENCE.md`)

> **Provenance & Honesty Notice (`Rules R1–R8`)**:
> - **Nothing in Prompt 11 was executed on Linux by Antigravity.** Every Linux runtime outcome recorded below is a **`USER-REPORTED VM OBSERVATION`** from the user's Ubuntu `resolute` VirtualBox VM run on **`2026-12-03`** (`kernel 7.0.0-38-generic`, `Python 3.14.4`, `7.25 GiB` RAM, `.venv` with `include-system-site-packages = true` and APT `python3-bpfcc`, commit `ee6ed28` = `p10-complete` + `26f7ced` plus four manual VM script patches).
> - Verification label **`V2`** is assigned **only** to `KERNEL-LIVE` stages (`S4, S6, S6c, S6e`) that actually load or execute the XDP eBPF program against the Linux kernel. Stages `S2, S3, S8b` are classified **`LINUX-TESTBED`** (Linux netns/services/`tc netem` without executing eBPF). Passing a `PYTHON-UNIT`, `SYNTHETIC/SIMULATION`, or `LINUX-TESTBED` stage is **not** eBPF/XDP kernel evidence.

---

## 1. Explicit Scope of What Is and Is Not Proven (`2026-12-03` VM Run)

### Proven at Stage Level (`USER-REPORTED VM`, `V2`)
1. **XDP compilation, BPF verifier acceptance, and attachment (`S4`)**: *XDP program (`ebpf/ips_engine.c`) compiled with clang via BCC, passed the Linux kernel BPF verifier, and attached (generic XDP on `veth` interfaces `v-lan-gw` and `v-wan-gw`) on kernel `7.0.0-38-generic` in a VirtualBox VM.*
2. **In-kernel canonical-key verdict-map packet drop (`S6e`)**: *Kernel dropped live UDP packets matching a canonical-key `verdict_map` `VERDICT_DROP` entry across `sensor-01 -> srv` (`stats_map.pkts_dropped_verdict` counter incremented `2 -> 3` for `10.0.1.10:80 <-> 10.0.2.10:60000`).*
3. **Packet-size and direction equivalence on observed sample (`S6`, partial)**: *`sizes` and `dirs` arrays emitted by the kernel `EARLY_FLOW` ring buffer matched the offline `dpkt` extractor `100.00%` across `11` matched events (`6` offline pcap flows), with median IAT difference `p50 = 4.45 us` (`< 200 us` target).*

### Failed or Pending Re-Verification on Linux
1. **Timing equivalence targets NOT met (`S6` = `FAIL`, `USER-REPORTED VM`)**: *`|IAT_kernel - IAT_pcap|` `p95 = 1276.78 us` (target `< 500 us`), `p99 = 2002.97 us` (target `< 1000 us`), and max normalized feature-vector diff `= 0.208850` (target `< 0.05`). Overall pre-registered verdict: **FAIL**. Root cause on the VM is currently **UNKNOWN** pending the 3x diagnostic run (`docs/EQUIVALENCE_ANALYSIS.md`).*
2. **Flow-lifecycle & event-storm stage (`S6c` = HUNG pre-fix, pending VM re-run)**: *Engine created `s6c_events.jsonl` (`3,502` bytes), but `benign_iot_generator.py` hung under `--time-scale 50` + uncapped `time.sleep` (`D4`, fixed in `P11.2`).*
3. **Live `tc netem` (`S8b`)**: *Ran with `--dry-run` in pre-`P11.3` `verify_linux.sh` (`10 s`), so `sch_netem` was not exercised (`D8`, fixed in `P11.3`).*

### Not Yet Executed at All (`0%` Linux Evidence)
- Live closed-loop ML anomaly **detection performance in the kernel** (`ips.engine` scoring live attacks `A1–A5`).
- Inline gateway **throughput (`iperf3`)**, **forwarding latency**, and **cgroup `S/M/L` CPU/RAM** profiles.
- **Poisoning-aware drift guard (`G1–G4`)** or **`SlowC2Tracker`** operating on live testbed traffic.
- Any **real-testbed attack capture or inline mitigation result** (all detection numbers in the repository come strictly from **lab-emulated, one C2 family (Merlin), 4 test captures, offline** public pcap evaluation on `TQH-C2 Testbed D`).

---

## 2. Stage-by-Stage Code Classification & User-Reported VM Results (`2026-12-03`)

Line numbers below reference `scripts/verify_linux.sh` on branch `p11-linux-fixes` justifying each stage's class (`Item 3b`).

| Stage | Class (`verify_linux.sh` lines) | Result (`2026-12-03`) | Verification Label | What It Proves | What It Does NOT Prove | Source (`USER-REPORTED VM`; log path) | Date |
|---|---|---|---|---|---|---|---|
| `S0` | `PYTHON-UNIT` (`L114–140`) | `PASS` | `V1` (env check) | Linux OS, `EUID=0`, CLI binaries, and Python wheels importable. | Any eBPF compilation, verifier load, or packet processing. | `USER-REPORTED VM`; `results/verify/S0.log` | `2026-12-03` |
| `S1` | `PYTHON-UNIT` (`L141–145`) | `PASS` (`118 passed, 1 skipped`) | `V1` | Pure-Python unit/property suite passes on Python `3.14.4` in Linux VM. | Any kernel XDP, netns routing, or live traffic behaviour. | `USER-REPORTED VM`; `results/verify/S1.log` | `2026-12-03` |
| `S2` | `LINUX-TESTBED` (`L146–164`) | `PASS` | `LINUX-TESTBED` (netns/routing) | 14 Linux network namespaces, `veth` pairs, `br-lan`/`br-wan`, and IPv4 forwarding pass `ping` and idempotent teardown. | Any eBPF/XDP attachment, TLS payload flow, or inline drop. | `USER-REPORTED VM`; `results/verify/S2.log` | `2026-12-03` |
| `S3` | `LINUX-TESTBED` (`L165–216`) | `PASS` *(false-green `115s` pre-fix)* | Misleading pre-`P11.1` | Pre-`P11.1` generator caught connection error against crashed `https_server.py --port` and exited `0` after `115 s` (`D4`). Re-run required after `P11.1–P11.2`. | Did **not** prove working HTTPS/TLS exchange or eBPF execution on the `2026-12-03` run. | `USER-REPORTED VM`; `results/verify/S3.log` | `2026-12-03` |
| `S4` | `KERNEL-LIVE` (`L217–221` -> `xdp_selftest.sh`) | **`PASS`** *(after D1+D2 fix, `18s`)* | **`V2`** | `ebpf/ips_engine.c` compiled with clang/BCC, passed kernel `7.0.0-38` BPF verifier, attached generic XDP on `v-lan-gw` & `v-wan-gw`, updated `cfg_map`/`verdict_map`, and detached cleanly. | Live multi-flow ML scoring, throughput, or timing equivalence. | `USER-REPORTED VM`; `results/verify/S4.log` | `2026-12-03` |
| `S5` | `PYTHON-UNIT` (`L222–226`) | `PASS` | `V1` | `MockBPFBackend` per-5-tuple drop & TTL expiry in Python. | Real kernel `verdict_map` packet drop (covered by `S6e`). | `USER-REPORTED VM`; `results/verify/S5.log` | `2026-12-03` |
| `S5b` | `PYTHON-UNIT` (`L227–231`) | `PASS` | `V1` | Progressive `[4, 8, 16]` early-drop/late-bypass logic on `MockBPFBackend`. | Live kernel ring-buffer progressive checkpoint emission. | `USER-REPORTED VM`; `results/verify/S5b.log` | `2026-12-03` |
| `S6` | `KERNEL-LIVE` (`L232–236` -> `equivalence_test.sh`) | **`FAIL`** *(after D1+D3 fix)* | **`V2` (partial FAIL)** | Real XDP ringbuf + `tcpdump` on `6` flows / `11` matched events: **`sizes = 100.00%`**, **`dirs = 100.00%`**, **`IAT p50 = 4.45 us`**. | **Timing equivalence FAILED** (`p95 = 1276.78 us`, `p99 = 2002.97 us`, `max_vec_diff = 0.208850`); sample starved (`6` flows) by `--time-scale 50`. | `USER-REPORTED VM`; `results/verify/S6.log`, `results/equivalence/report.md` | `2026-12-03` |
| `S6b` | `PYTHON-UNIT` (`L237–241`) | `PASS` | `V1` | Python `compare_flows` multi-checkpoint matching on synthetic fixtures. | Live kernel-to-pcap timing alignment. | `USER-REPORTED VM`; `results/verify/S6b.log` | `2026-12-03` |
| `S6c` | `KERNEL-LIVE` (`L242–317`) | **`HUNG / FAIL`** *(pre-fix `1128s`)* | Pending `V2` re-run | Engine attached and wrote `3,502 B` `s6c_events.jsonl` after `gw` fix, but generator hung on `--time-scale 50` (`D4`). | Per-flow 3-checkpoint no-event-storm invariant on live traffic (awaiting post-`P11.3` VM re-run). | `USER-REPORTED VM`; `results/verify/S6c.log` | `2026-12-03` |
| `S6d` | `SYNTHETIC/SIMULATION` (`L318–339`) | `PASS` | `V1` (mock threads) | 4-thread Python concurrency against `MockBPFBackend`. | Multi-CPU Linux XDP `BPF_MAP_TYPE_LRU_HASH` / RPS contention. | `USER-REPORTED VM`; `results/verify/S6d.log` | `2026-12-03` |
| `S6e-model` | `PYTHON-UNIT` (`L340–346`) | `PASS` | `V1` | Python-model canonical 5-tuple byte-order symmetry across 10 test cases. | Kernel C packet parsing (tested live in `S6e`). | `USER-REPORTED VM`; `results/verify/S6e-model.log` | `2026-12-03` |
| `S6e` | `KERNEL-LIVE` (`L347–423`) | **`PASS`** *(after D1+D2 fix, `24s`)* | **`V2`** | Python `make_flow_key` populated real BPF `verdict_map` and XDP dropped live UDP probes across `sensor-01 -> srv` (`pkts_dropped_verdict` incremented `0->1->2->3`, including `10.0.1.10:80 <-> 10.0.2.10:60000`). | ML-driven anomaly verdict accuracy or TCP stream termination harm. | `USER-REPORTED VM`; `results/verify/S6e.log` | `2026-12-03` |
| `S7` | `PYTHON-UNIT` (`L424–428`) | `PASS` | `V1` | CSV experiment manifest writer/reader unit test. | Live multi-phase attack script execution. | `USER-REPORTED VM`; `results/verify/S7.log` | `2026-12-03` |
| `S8` | `PYTHON-UNIT` (`L429–433`) | `PASS` | `V1` | User-space watchdog load-shedding/recovery on `MockBPFBackend`. | Kernel `cfg_map.shed` behavior under real packet flood. | `USER-REPORTED VM`; `results/verify/S8.log` | `2026-12-03` |
| `S8b` | `LINUX-TESTBED` (`L434–439` -> `netem_sweep.sh`) | `PASS` *(dry-run only pre-`P11.3`)* | `SYNTHETIC` on `2026-12-03`; `LINUX-TESTBED` post-`P11.3` | Offline smoke feature-impairment script ran; pre-`P11.3` used `--dry-run` so `tc netem` did **not** attach. | Real kernel `sch_netem` qdisc execution (now enforced via `tc qdisc show` check in `P11.3`); does not execute eBPF/XDP directly. | `USER-REPORTED VM`; `results/verify/S8b.log` | `2026-12-03` |
| `S9` | `SYNTHETIC/SIMULATION` (`L440–444`) | `PASS` | `SYNTHETIC SMOKE` | `ips/eval/harness.py --smoke` pipeline executes without error. | Any real system throughput, latency, or operational harm. | `USER-REPORTED VM`; `results/verify/S9.log` | `2026-12-03` |
| `S10` | `SYNTHETIC/SIMULATION` (`L445–449`) | `PASS` | `SYNTHETIC SMOKE` | Synthetic `S1–S5` drift & evasion scripts execute cleanly. | Live testbed drift resilience or inline evasion resistance. | `USER-REPORTED VM`; `results/verify/S10.log` | `2026-12-03` |
| `S11` | `PYTHON-UNIT` (`L450–452`) | `PASS` | `V1` | Session-disjoint & zero-contamination split integrity assertions. | Live testbed capture quality. | `USER-REPORTED VM`; `results/verify/S11.log` | `2026-12-03` |
