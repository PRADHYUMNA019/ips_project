# Linux Verification Evidence & Stage Classification (`docs/LINUX_EVIDENCE.md`)

> **Provenance & Honesty Notice (`Rules R1–R8`)**:
> - **Nothing in Prompt 11 was executed on Linux by Antigravity.** Every Linux runtime outcome recorded below is a **`USER-REPORTED VM OBSERVATION`** from the user's Ubuntu `resolute` VirtualBox VM run on **`2026-12-03`** (`kernel 7.0.0-38-generic`, `Python 3.14.4`, `7.25 GiB` RAM, `.venv` with `include-system-site-packages = true` and APT `python3-bpfcc`, commit `ee6ed28` = `p10-complete` + `26f7ced` plus four manual VM script patches).
> - Verification label **`V2`** is assigned **only** to `KERNEL-LIVE` stages (`S4, S6, S6c, S6e`) that actually load or execute the XDP eBPF program against the Linux kernel. Stages `S2, S3, S8b` are classified **`LINUX-TESTBED`** (Linux netns/services/`tc netem` without executing eBPF). Passing a `PYTHON-UNIT`, `SYNTHETIC/SIMULATION`, or `LINUX-TESTBED` stage is **not** eBPF/XDP kernel evidence.

---

## 1. Explicit Scope of What Is and Is Not Proven (`2026-12-03` VM Run)

### Proven at Stage Level (`USER-REPORTED-VM`, `V2`)
1. **XDP compilation, BPF verifier acceptance, and attachment (`S4`)**: *XDP program (`ebpf/ips_engine.c`) compiled with clang via BCC, passed the Linux kernel BPF verifier, and attached (generic XDP on `veth` interfaces `v-lan-gw` and `v-wan-gw`) on kernels `7.0.0-38-generic` (`2026-12-03`) and `7.0.0-48-generic` (`2026-12-20`, commit `0020372`) in a VirtualBox VM.*
2. **In-kernel canonical-key verdict-map packet drop (`S6e`)**: *Kernel dropped live UDP packets matching a canonical-key `verdict_map` `VERDICT_DROP` entry across `sensor-01 -> srv` (`stats_map.pkts_dropped_verdict` incremented `2 -> 3` on `2026-12-03`; re-verified `PASS` on `2026-12-20`).*
3. **Flow-lifecycle & no-event-storm guard (`S6c`)**: *`PASS` on `2026-12-20` (`USER-REPORTED-VM`, commit `0020372`, kernel `7.0.0-48-generic`): `events = 103`, `instances = 35`, `completed = 34`, `storms = 0`.*
4. **S6 partial status (`S6` = `FAIL`, `USER-REPORTED-VM`)**: *Kernel path matches the offline reference on sizes/dirs and event structure; timing-feature equivalence under VirtualBox is NOT yet within the pre-registered bound. On `2026-12-20` (4 runs under legacy single-interface `v-lan-gw` capture), Runs 1–3 had `sizes/dirs = 100%` (`p95 = 931–6,504 us`, `p99 = 3,197–13,400 us`, `max_vec_diff = 0.395–0.425`) and Run 4 had intermittent `sizes/dirs = 96.60%` (`147` events, `48` pcap vs `~49` kernel flows, `p95 = 11,357 us`, `p99 = 27,411 us`, `max_vec_diff = 1.000`). Dual ingress-only capture (`TS_CAPTURE=ingress_both`) and full forensics (`mismatches.csv`, `docs/S6_DIAGNOSIS.md`) are ready for VM verification; until pasted, `S6` remains `FAIL`.*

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
| `S6` | `KERNEL-LIVE` (`L232–236` -> `equivalence_test.sh`) | **`FAIL`** (`2026-12-03` & `2026-12-20`, 4 runs) | **`V2` (`FAIL`)** | Kernel path matches the offline reference on sizes/dirs and event structure (Runs 1–3 `100%`, Run 4 intermittent `96.60%`, `0` first-pkt disagreements, median signed `-4.49 us`). | **Timing-feature equivalence under VirtualBox is NOT yet within the pre-registered bound** (`2026-12-20` Run 1–4 `p95 = 931–11,357 us`, `p99 = 3,197–27,411 us`, `max_vec_diff = 0.395–1.000`). See `docs/S6_DIAGNOSIS.md`. | `USER-REPORTED-VM`; `results/verify/S6.log`, `results/equivalence/report.md` | `2026-12-20` |
| `S6b` | `PYTHON-UNIT` (`L237–241`) | `PASS` | `V1` | Python `compare_flows` multi-checkpoint matching on synthetic fixtures. | Live kernel-to-pcap timing alignment. | `USER-REPORTED VM`; `results/verify/S6b.log` | `2026-12-03` |
| `S6c` | `KERNEL-LIVE` (`L242–317`) | **`PASS`** (`2026-12-20`, commit `0020372`) | **`V2`** | `events = 103`, `instances = 35`, `completed = 34`, `storms = 0` after `P11.2–P11.3` fixes. | Live ML scoring accuracy or inline attack blocking. | `USER-REPORTED-VM`; `results/verify/S6c.log` | `2026-12-20` |
| `S6d` | `SYNTHETIC/SIMULATION` (`L318–339`) | `PASS` | `V1` (mock threads) | 4-thread Python concurrency against `MockBPFBackend`. | Multi-CPU Linux XDP `BPF_MAP_TYPE_LRU_HASH` / RPS contention. | `USER-REPORTED VM`; `results/verify/S6d.log` | `2026-12-03` |
| `S6e-model` | `PYTHON-UNIT` (`L340–346`) | `PASS` | `V1` | Python-model canonical 5-tuple byte-order symmetry across 10 test cases. | Kernel C packet parsing (tested live in `S6e`). | `USER-REPORTED VM`; `results/verify/S6e-model.log` | `2026-12-03` |
| `S6e` | `KERNEL-LIVE` (`L347–423`) | **`PASS`** *(after D1+D2 fix, `24s`)* | **`V2`** | Python `make_flow_key` populated real BPF `verdict_map` and XDP dropped live UDP probes across `sensor-01 -> srv` (`pkts_dropped_verdict` incremented `0->1->2->3`, including `10.0.1.10:80 <-> 10.0.2.10:60000`). | ML-driven anomaly verdict accuracy or TCP stream termination harm. | `USER-REPORTED VM`; `results/verify/S6e.log` | `2026-12-03` |
| `S7` | `PYTHON-UNIT` (`L424–428`) | `PASS` | `V1` | CSV experiment manifest writer/reader unit test. | Live multi-phase attack script execution. | `USER-REPORTED VM`; `results/verify/S7.log` | `2026-12-03` |
| `S8` | `PYTHON-UNIT` (`L429–433`) | `PASS` | `V1` | User-space watchdog load-shedding/recovery on `MockBPFBackend`. | Kernel `cfg_map.shed` behavior under real packet flood. | `USER-REPORTED VM`; `results/verify/S8.log` | `2026-12-03` |
| `S8b` | `LINUX-TESTBED` (`L434–439` -> `netem_sweep.sh`) | `PASS` *(dry-run only pre-`P11.3`)* | `SYNTHETIC` on `2026-12-03`; `LINUX-TESTBED` post-`P11.3` | Offline smoke feature-impairment script ran; pre-`P11.3` used `--dry-run` so `tc netem` did **not** attach. | Real kernel `sch_netem` qdisc execution (now enforced via `tc qdisc show` check in `P11.3`); does not execute eBPF/XDP directly. | `USER-REPORTED VM`; `results/verify/S8b.log` | `2026-12-03` |
| `S9` | `SYNTHETIC/SIMULATION` (`L440–444`) | `PASS` | `SYNTHETIC SMOKE` | `ips/eval/harness.py --smoke` pipeline executes without error. | Any real system throughput, latency, or operational harm. | `USER-REPORTED VM`; `results/verify/S9.log` | `2026-12-03` |
| `S10` | `SYNTHETIC/SIMULATION` (`L445–449`) | `PASS` | `SYNTHETIC SMOKE` | Synthetic `S1–S5` drift & evasion scripts execute cleanly. | Live testbed drift resilience or inline evasion resistance. | `USER-REPORTED VM`; `results/verify/S10.log` | `2026-12-03` |
| `S11` | `PYTHON-UNIT` (`L450–452`) | `PASS` | `V1` | Session-disjoint & zero-contamination split integrity assertions. | Live testbed capture quality. | `USER-REPORTED VM`; `results/verify/S11.log` | `2026-12-03` |
