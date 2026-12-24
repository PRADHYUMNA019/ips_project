# Ubuntu VM Runbook (`docs/LINUX_RUNBOOK.md`)

> **Target Environment**: Full Ubuntu **22.04 LTS**, **24.04 LTS**, or **26.04 (`resolute`)** Virtual Machine (VirtualBox / VMware / KVM; **>= 4 vCPUs, >= 6 GiB RAM, >= 50 GiB free disk, Linux kernel >= 5.15 — no WSL2**).
> **Namespace Architecture Note (D1)**: `scripts/topology.sh` creates **14 network namespaces** (`12` IoT devices + `attacker` + `srv`). The inline gateway interfaces `v-lan-gw` (`10.0.1.1/24`) and `v-wan-gw` (`10.0.2.1/24`) live in the **HOST (root) network namespace** — there is **no `gw` namespace**.

---

## Step 1 — Host / VM Hardware & Sudo One-Liner

```bash
uname -a; id; nproc; free -g; df -h .; python3 --version; sudo -n true && echo SUDO_OK; grep -c avx2 /proc/cpuinfo || true
```

---

## Step 2 — Install Required APT Kernel, eBPF/BCC, and Testbed Packages

```bash
sudo apt-get update
sudo apt-get install -y \
  python3-bpfcc bpfcc-tools libbpf-dev clang llvm \
  "linux-headers-$(uname -r)" "linux-tools-common" "linux-tools-$(uname -r)" \
  iproute2 ethtool tcpdump hping3 iperf3 \
  mosquitto mosquitto-clients python3-scapy \
  openssl make git python3-venv python3-pip
```

Verify APT `bcc` works on system Python before creating `.venv`:
```bash
python3 -c "from bcc import BPF; print('SYSTEM_BCC_OK')"
```

---

## Step 3 — Checkout `p13-complete` & Build `.venv` (`scripts/setup_linux_venv.sh`)

> **Why `scripts/setup_linux_venv.sh` instead of Windows `requirements.txt` (D7)**:
> - `requirements.txt` + `constraints.txt` hold **exact Windows Python 3.12.3 pins** (`pandas==2.2.3`, `torch==2.15.0+cpu`). On Ubuntu 26.04 (`Python 3.14`), `pandas==2.2.3` has no prebuilt `cp314` wheel and compiles from source for many minutes.
> - `requirements-linux.txt` uses **relaxed `>=` lower bounds** installed with `--only-binary=:all:` and `--extra-index-url https://download.pytorch.org/whl/cpu` (note: PEP 440 forbids combining local version suffixes like `+cpu` with `>=`, so `torch>=2.5.0` is used without `+cpu`).
> - `requirements-dev.txt` exists only on branches `p10-complete` / `p11-linux-fixes` and later (not on older `p8-demo` / `p9-fixes` branches) and contains no `-r`/`-c` directives.
> - `.venv` **must** have `include-system-site-packages = true` (`python3 -m venv --system-site-packages .venv`) so APT's `/usr/lib/python3/dist-packages/bcc` is importable inside `.venv`.

```bash
git clone https://github.com/PRADHYUMNA019/ips_project.git
cd ips_project
git fetch origin
git checkout -B p13-complete origin/p13-complete

bash scripts/setup_linux_venv.sh
source .venv/bin/activate
```

---

## Step 4 — Run the Linux Pre-Flight Gate (`scripts/linux_preflight.py`)

Always invoke `.venv/bin/python` explicitly under `sudo` (plain `sudo python3` bypasses `.venv`):

```bash
sudo .venv/bin/python scripts/linux_preflight.py
```

**Expected Output**: `PREFLIGHT STATUS: READY` (`9/9` checks `[PASS]`). Do not proceed if `NOT READY`.

---

## Step 5 — Run Unit Tests & Staged Linux Verification (`scripts/verify_linux.sh`)

> **VM Timing & AVX2 Note**: Under VirtualBox guest vCPU scheduling or when the hypervisor masks host `AVX2`, wall-clock timing tests (`tests/test_generator.py`, `S6` IAT p95/p99 tail) and the 3 `INT8`-vs-`FP32` ONNX Runtime kernel latency checks may exhibit higher jitter than bare-metal Linux.

```bash
# 1. Run Python unit + static script suite inside .venv
python -m pytest -q
python audit/check_netns_refs.py

# 2. Run staged Linux verification preserving .venv on PATH under sudo
sudo env "PATH=$PATH" bash scripts/verify_linux.sh
cat results/verify/REPORT.md
```

### Automated Post-Pull Verification & S6 Dual-Ingress Diagnosis (`scripts/vm_after_pull.sh`, Prompt 15)
To run preflight, `pytest -q`, netns audit, `S4 -> S6e -> S6c -> S6`, and the **3x repeated S6 equivalence diagnostic study** (with default `TS_CAPTURE=ingress_both` dual `-Q in` captures on `v-lan-gw` -> `lan_in.pcap` and `v-wan-gw` -> `wan_in.pcap`, 45-connection / 60 s generator loop, and timestamped non-destructive archives):

```bash
source .venv/bin/activate
sudo env "PATH=$PATH" bash scripts/vm_after_pull.sh

# Side-by-side before/after comparison on the same commit:
sudo env "PATH=$PATH" TS_CAPTURE=legacy       bash scripts/equivalence_test.sh
sudo env "PATH=$PATH" TS_CAPTURE=ingress_both bash scripts/equivalence_test.sh
```

**New S6 outputs under `results/equivalence/`** (each run also archived under `results/equivalence/run_<UTC>_<TS_CAPTURE>/`):
- `lan_in.pcap`, `wan_in.pcap` (or `equiv_capture.pcap` when `TS_CAPTURE=legacy`)
- `capture_meta.json` (`TS_CAPTURE`, interfaces, `tcpdump --version`, `tcpdump -J`, exact commands, kernel version)
- `report.md`, `report.json`, `diagnostics.json`, `diagnostics.png` (worst-10 all & non-IAT feature diffs, `> 1 ms` outliers by interface/direction)
- `mismatches.csv` (every `(flow, checkpoint)` size/dir mismatch classified `REORDERING`/`MISSING`/`EXTRA`/`OTHER`)
- `one_sided_flows.csv` (flows observed only by kernel or only by pcap)

**What to inspect & paste back for review** (see `docs/S6_DIAGNOSIS.md` §4 decision table):
```bash
cat results/equivalence/diagnostics.json
head -80 results/equivalence/report.md
head -40 results/equivalence/mismatches.csv
cat results/equivalence/capture_meta.json
```
And from `vm_after_pull.sh`:
1. `results/verify/vm_after_pull_<timestamp>.txt` (preflight, pytest, netns audit, `S4/S6e/S6c/S6`, and 3-repeat table with per-interface packet counts and mismatch counts), and
2. `results/verify/REPORT.md`.

---

## Step 6 — Optional: Copy Processed Public Parquet Splits (`IPS_DATA_ROOT`)

See [PROMPT7_INPUTS.md](file:///c:/Users/Dell/finalyr_project/docs/PROMPT7_INPUTS.md) to copy `tqh_c2_d_*.parquet` and `iot23_benign_flows.parquet` into `~/ips_data/processed` without re-downloading raw archives:

```bash
export IPS_DATA_ROOT="$HOME/ips_data"
python -m pytest tests/test_real_pipeline_contract.py -q
```

---

## Troubleshooting (Exact VM Errors Seen & Fixes)

| Symptom / Exact Error | Root Cause | Exact Fix |
|---|---|---|
| `error: externally-managed-environment` on `pip install` | PEP 668 system-Python protection on Ubuntu 24.04 / 26.04. | Never `pip install` into system Python; run `bash scripts/setup_linux_venv.sh` and `source .venv/bin/activate`. |
| `No module named 'pytest'` or `No module named 'yaml'` under `sudo` | `sudo` resets `PATH` to `/usr/sbin:/usr/bin`, invoking `/usr/bin/python3` instead of `.venv/bin/python`. | Run `sudo env "PATH=$PATH" bash scripts/verify_linux.sh` or `sudo .venv/bin/python ...`. |
| `ModuleNotFoundError: No module named 'bcc'` inside `.venv` | `.venv` created without `--system-site-packages`, or `python3-bpfcc` APT package missing. | Install `sudo apt-get install -y python3-bpfcc bpfcc-tools` and re-run `bash scripts/setup_linux_venv.sh` (verifies `include-system-site-packages = true`). |
| `Cannot open network namespace "gw": No such file or directory` | Stale `ip netns exec gw` in pre-`P11.1` scripts (`v-lan-gw`/`v-wan-gw` are in the host namespace). | Pull `p11-linux-fixes` (`P11.1+`); verify `python audit/check_netns_refs.py` prints `Total findings: 0`. |
| `fatal error: 'generated_constants.h' file not found` during BCC `BPF(text=...)` | Missing `cflags=["-I.../ebpf"]` in inline BCC snippets (`D2`). | Fixed in `P11.1` (`scripts/xdp_selftest.sh` & `scripts/verify_linux.sh` `S6e`). |
| `EMPTY CAPTURE (check filter/interface)` / `equiv_capture.pcap` is `24 bytes` | Pre-`P11.1` `tcpdump` filtered `tcp port 8443` while `traffic/tls_server.py` listens on `8883` (`D3`). | Fixed in `P11.1` via `scripts/lib_common.sh` (`TLS_PORT` read from `configs/system.yaml`) + `P11.3` empty-capture guard. |
| `S6c` or `S3` hangs for hundreds of seconds (`1128s` / `115s`) | Pre-`P11.2` scripts passed `--time-scale 50` (50x slower!) and `time.sleep` was uncapped by `--duration` (`D4`). | Fixed in `P11.2` + `P11.3` (sleep cap, `--max-runtime`, `timeout` wrapper, per-stage `STAGE_TIMEOUT`). |
| `pip install` hangs building `pandas==2.2.3` or rejects `torch>=...+cpu` | No `cp314` wheel for `pandas==2.2.3`; PEP 440 forbids `+cpu` with `>=`. | Use `bash scripts/setup_linux_venv.sh` (`--only-binary=:all: -r requirements-linux.txt`). |
| `git checkout` blocked by dirty `audit/mutation_results.md` or `smoke_pipeline_summary.json` | Runtime audit/smoke outputs previously overwrote tracked files (`D7` / `Item 5c`). | Both runtime outputs are now untracked & gitignored (`P11.5`); run `git status --porcelain` to verify clean tree. |

---

## E1–E8 live experiment pack (P16 rewrite)

`scripts/run_all_experiments.sh` was rewritten in P16 because the earlier version had never run on Linux and contained bugs
(wrong attack flags hidden by `|| true`, fleet run in the host namespace, engine never started for E3/E5/E8, E7 synthetic data
labelled as live). Status of the rewrite: **UNIT TEST + DRY-RUN only; no live Linux run yet.**

```bash
sudo apt install -y iperf3 iproute2                 # once
git fetch origin && git checkout -B p16-experiment-pack origin/p16-experiment-pack
sudo env "PATH=$PATH" DRY_RUN=1 bash scripts/run_all_experiments.sh --quick   # prints commands only, safe
sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --quick             # real run
python3 scripts/analyze_linux_results.py results/linux_experiments/<timestamp>
```

Paste back: `SUMMARY.md`, `manifest.json`, and the log of any phase not marked PASS.

Rules built in: a phase passes only if exit code is 0 AND every expected artifact exists and is non-empty
(`FAIL(missing-artifacts)` otherwise); E7 is labelled `SYNTHETIC` and is excluded from the live pass rate; an E1
equivalence FAIL (S6 timing tails) is reported as a result, not as a harness error; pre-registered S6 thresholds are untouched.

## Live detection tests (protocol: `docs/PREREG_LIVE_DETECTION.md`)

Run inside the Ubuntu VM, in the project's Python environment.

```bash
cd ~/ips-project && git fetch && git checkout p16-experiment-pack && git pull
sudo apt install -y ethtool iperf3 iputils-ping
python3 -m ips.engine --dry-run      # must show "ckpt_sessions_loaded": [4, 8, 16] and "model_source": "manifest"
python3 -m pytest -q

# the 200+200 held-out flows (needs the parquet copied from Windows, see docs/PROMPT7_INPUTS.md)
python3 scripts/export_replay_profiles.py --data ~/ips_data/processed/tqh_c2_d_test.parquet

# smoke check first (not evidence), then the full protocol
sudo env "PATH=$PATH" python3 scripts/run_live_detection.py --quick
sudo env "PATH=$PATH" python3 scripts/run_live_detection.py
python3 scripts/analyze_live_detection.py results/live_detection/<folder printed by the run>
```

The full protocol takes roughly an hour or more (ESTIMATE). If a phase fails, its folder holds `ERROR.txt` and the logs;
rerun just that phase with `--only L2`. The export appends one line to `TEST_ACCESS.log`: commit that line.
