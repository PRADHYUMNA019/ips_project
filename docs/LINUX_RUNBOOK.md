# Ubuntu VM Runbook for Prompt 7 (`docs/LINUX_RUNBOOK.md`)

> **Target Environment**: Full Ubuntu **22.04 LTS**, **24.04 LTS**, or **26.04** Virtual Machine (VirtualBox / VMware / KVM; **>= 4 vCPUs, >= 6 GB RAM, >= 100 GB disk, Linux kernel >= 5.15 — no WSL2**).
> **Status on Windows Host (`p10-complete`)**: **NOT EXECUTED YET (`V2`)**. Copy-paste these numbered steps inside the Ubuntu VM when starting Prompt 7.

---

## Step 1 — Host / VM Hardware & Sudo Pre-Flight One-Liner

Run inside an Ubuntu VM terminal:

```bash
uname -a; id; nproc; free -g; df -h .; python3 --version; sudo -n true && echo SUDO_OK; grep -c avx2 /proc/cpuinfo
```

**Expected Output**:
- `uname -a`: `Linux ... 5.15.0-...` or `6.8.0-... x86_64 GNU/Linux` (**native VM kernel, not WSL2 and not `microsoft`**)
- `nproc`: `4` or higher
- `free -g`: `Mem:` total `>= 5` (`6 GB` allocated)
- `df -h .`: `Avail` `>= 50G` (recommended `>= 100G`)
- `python3 --version`: `Python 3.10.x` or `Python 3.12.x`
- `SUDO_OK` (if prompted for password instead, run `sudo -v` first or configure passwordless sudo for the test session)
- `grep -c avx2`: `>= 1` (enables fast INT8 ONNX Runtime kernels; `0` still runs on scalar fallback if ONNX Runtime wheel supports SSE4.2)

---

## Step 2 — Install Kernel, eBPF/BCC, and Network Namespace Packages

```bash
sudo apt-get update
sudo apt-get install -y \
  clang llvm libbpf-dev "linux-headers-$(uname -r)" \
  "linux-tools-common" "linux-tools-$(uname -r)" \
  bpfcc-tools python3-bpfcc \
  iproute2 ethtool tcpdump hping3 python3-scapy iperf3 \
  mosquitto mosquitto-clients openssl git make python3-venv python3-pip
```

**Expected Output**:
- `clang --version` prints Clang 14–18.
- `python3 -c "from bcc import BPF; print('BCC_IMPORT_OK')"` prints `BCC_IMPORT_OK`.
- `ls /lib/modules/$(uname -r)/build/Makefile` exists.

---

## Step 3 — Clone Branch `p10-complete` & Create BCC-Compatible Virtualenv

> **CRITICAL**: Pass `--system-site-packages` to `python3 -m venv` so the APT-installed `python3-bpfcc` (`bcc`) bindings remain importable inside `.venv`!

```bash
git clone https://github.com/PRADHYUMNA019/ips_project.git
cd ips_project
git checkout p10-complete
git checkout -b wp7-linux-real

python3 -m venv --system-site-packages .venv
source .venv/bin/activate
make setup
```

**Expected Output**:
- `python -c "import bcc, torch, onnxruntime, dpkt; print('ALL_DEPS_OK')"` prints `ALL_DEPS_OK`.
- *(Ubuntu 26.04 / Python 3.14)*: `make setup` automatically selects `pip install --only-binary=:all: -r requirements-py314.txt` so `pandas` and binary ML packages install from prebuilt `cp314` wheels instead of building `pandas==2.2.3` from source.

---

## Step 4 — Run Automated Linux Pre-Flight Gate (`scripts/linux_preflight.sh`)

```bash
sudo env "PATH=$PATH" VIRTUAL_ENV="$VIRTUAL_ENV" bash scripts/linux_preflight.sh
```

**Expected Output**:
```text
[PASS] os_native_linux: Native Linux detected
[PASS] kernel_version: Kernel 6.8.0-48-generic >= 5.15
[PASS] btf_vmlinux: /sys/kernel/btf/vmlinux present
[PASS] kernel_headers: Kernel build headers present
[PASS] bpftool_and_iproute2: bpftool and iproute2 available
[PASS] bcc_python: Python bcc module importable
[PASS] memlock: RLIMIT_MEMLOCK sufficient (unlimited B)
[PASS] resources: RAM=6.0 GiB (>=4.0), FreeDisk=85.0 GiB (>=20.0)
[PASS] root_and_veth_xdp: veth created and xdpgeneric flag accepted
PREFLIGHT STATUS: READY
```
*(Do **not** proceed to Step 6 if `PREFLIGHT STATUS: NOT READY` is printed; consult the failure table below.)*

---

## Step 5 — Copy Reusable Processed Data (`D:\ips_data\processed`) Into the VM

Follow [PROMPT7_INPUTS.md](file:///c:/Users/Dell/finalyr_project/docs/PROMPT7_INPUTS.md) to copy `tqh_c2_d_*.parquet`, `iot23_benign_flows.parquet`, and verify SHA-256 checksums so you do **not** re-download the 2.22 GiB public archives inside the VM:

```bash
mkdir -p ~/ips_data/processed
# Example via VirtualBox shared folder mounted at /media/sf_ips_data:
cp /media/sf_ips_data/processed/*.parquet ~/ips_data/processed/
export IPS_DATA_ROOT="$HOME/ips_data"
python -m pytest tests/test_real_pipeline_contract.py -q
```

**Expected Output**: `1 passed`.

---

## Step 6 — Execute Unit Suite, Topology Bring-Up & Staged Linux Verification

```bash
# 1. Verify existing Python unit + property tests pass on Linux
make audit && make test

# 2. Bring up the 12-device / 14-namespace gateway topology & verify routing
sudo bash scripts/topology.sh create
sudo bash scripts/topology.sh show

# 3. Generate ephemeral testbed TLS 1.3 certificates
bash scripts/gen_certs.sh

# 4. Run staged end-to-end Linux XDP verification harness (S0..S11)
sudo env "PATH=$PATH" IPS_DATA_ROOT="$HOME/ips_data" bash scripts/verify_linux.sh
```

**Expected Output**:
- `BCCKernelBackend` compiles and attaches `ebpf/ips_engine.c` (`xdp_ips_prog`) in `generic-skb` mode onto `v-lan-gw` and `v-wan-gw`.
- Stages `S0..S11` emit real logs/CSVs under `results/verify/` and `results/system/`.

---

## Top 10 Most Likely Linux / VM Failure Modes & Exact Fixes

| # | Symptom / Error Message | Root Cause | Exact Fix |
|---|---|---|---|
| **1** | `chdir(/lib/modules/.../build): No such file or directory` during BCC compile | Running kernel was upgraded via `apt`, or `linux-headers-$(uname -r)` was not installed. | Run `sudo apt-get install -y "linux-headers-$(uname -r)"`; if unavailable, `sudo reboot` into the newest installed kernel and re-run. |
| **2** | `ModuleNotFoundError: No module named 'bcc'` when running under `sudo` or `.venv` | `bcc` (`python3-bpfcc`) is an APT system package, not on PyPI, or `sudo` reset `PYTHONPATH`/`.venv`. | Recreate venv with `python3 -m venv --system-site-packages .venv` and invoke `sudo "$VIRTUAL_ENV/bin/python" -m ips.engine.engine ...`. |
| **3** | `bpf_prog_load() failed: Permission denied` / verifier log rejection | Packet pointer invalidated after helper call or older kernel (`< 5.8`) lacking `BPF_MAP_TYPE_RINGBUF`. | Ensure kernel `>= 5.15` (`uname -r`); dump full verifier log via `BPF(..., debug=4)` and check `docs/KERNEL_STATIC_CHECKS.md`. |
| **4** | `Illegal instruction (core dumped)` on `import onnxruntime` or `import torch` | Hypervisor (VirtualBox) masked host `AVX2` instructions from the guest CPU. | Power off VM and run on Windows host: `VBoxManage modifyvm "<VM_NAME>" --nested-hw-virt on` (or enable AVX/AVX2 passthrough); verify `grep -c avx2 /proc/cpuinfo`. |
| **5** | `RTNETLINK answers: Operation not supported` when attaching XDP to `v-lan-gw` / `virtio` | Virtual `veth` and default `virtio_net` interfaces lack native driver-mode XDP (`flags=0`). | `BCCKernelBackend` automatically falls back to `BPF.XDP_FLAGS_SKB_MODE` (`xdpgeneric`); for manual `ip link`, always use `ip link set dev v-lan-gw xdpgeneric ...`. |
| **6** | `Operation not permitted (EPERM)` on `ip netns add` or `BPF()` | Running without root (`CAP_NET_ADMIN`, `CAP_BPF`, `CAP_SYS_ADMIN`). | Run topology and engine commands under `sudo` inside the isolated VM. |
| **7** | `cannot allocate memory (ENOMEM)` when creating `flow_state` / `events` BPF maps | Low `RLIMIT_MEMLOCK` (`ulimit -l` = 64 KB) on older systemd/kernel setups. | Run `ulimit -l unlimited` inside the root shell (or add `LimitMEMLOCK=infinity` to systemd unit). |
| **8** | `RTNETLINK answers: File exists` during `scripts/topology.sh create` | Leftover network namespaces or `veth` links from a previous interrupted run. | Run `sudo bash scripts/topology.sh teardown` (idempotent cleanup) before `create`. |
| **9** | Generic XDP drops multi-KB TLS records or `bpf_xdp_load_bytes` linearize issues on `veth` | Generic Segmentation Offload / TSO / GRO coalescing >1500 B skbs across virtual `veth` pairs. | Disable offloads on gateway `veth` endpoints: `sudo ethtool -K v-lan-gw gro off gso off tso off && sudo ethtool -K v-wan-gw gro off gso off tso off`, and keep MTU `1500` uniform across all namespaces. |
| **10** | `Invalid argument (EINVAL)` creating `BPF_RINGBUF_OUTPUT(events, ...)` | Ring-buffer size must be a power-of-two page count in BCC. | Keep `BPF_RINGBUF_OUTPUT(events, 16)` (`16` pages = `64 KiB` in BCC) or verify BCC `BPF_RINGBUF_OUTPUT` page-count semantics (`ebpf/ips_engine.c`). |
| **11** | `pip install -r requirements.txt` hangs compiling `pandas==2.2.3` from source | Ubuntu 26.04 ships Python 3.14, where `pandas==2.2.3` lacks a prebuilt `cp314` wheel. | Run `make setup` or `pip install --only-binary=:all: -r requirements-py314.txt`. |
