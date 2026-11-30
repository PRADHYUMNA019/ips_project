# Gateway Memory & CPU Resource Model (`docs/RESOURCE_MODEL.md`)

> **Honesty Label (Prompt 10 §5.5 & Rule R2)**:
> - Struct byte sizes come from exact C/ctypes ABI definitions (`early_n = 16`, `SCHEMA_VERSION = 4`).
> - ONNX Runtime inference timings below were measured on a **Windows laptop (`x86_64`, Python 3.12.3), not an embedded target (`V1`)**.
> - Raspberry-Pi-class figures are **analytical estimates only** (`t_est = alpha_cpu * t_x86`, `alpha_cpu = 4.5` conservative single-core dispatch factor for Cortex-A72 @ 1.5 GHz); no physical SBC has been measured (`OPEN-V3-01`).

---

## 1. Per-Flow Kernel Struct Sizes (`early_n = 16`, Verified C to Python ABI)

| Kernel Structure | Exact Size (Bytes) | Role in `ebpf/ips_engine.c` |
|---|---:|---|
| `struct flow_key` | `16` B | Canonical bidirectional 5-tuple lookup key |
| `struct flow_record` | `232` B | Per-flow early-packet state (`iat_ns[15]`, `sizes[16]`, `dirs[16]`, timestamps, mask) |
| `struct verdict_entry` | `16` B | Cached `BYPASS` / `DROP` action + monotonic `expiry_ns` |
| `struct early_flow_event` | `224` B | Ring-buffer event payload emitted at checkpoints `k = 4, 8, 16` |
| `struct tier0_bucket` | `24` B | Per-source TCP SYN fixed-point token bucket (`1,024` entries) |
| `struct stats_entry` | `72` B | Per-CPU telemetry counters (`9 x uint64`) |

---

## 2. Total eBPF Map Memory vs. Concurrent Flow Capacity

Formula (including ~`56 B` Linux `bpf_lru_list` per-bucket metadata overhead, `64 KiB` ring buffer, and 4-CPU per-CPU arrays):

$$M_{\text{BPF}}(N) = N \cdot (\text{sizeof}(\text{flow\_key}) + \text{sizeof}(\text{flow\_record}) + 56) + N \cdot (\text{sizeof}(\text{flow\_key}) + \text{sizeof}(\text{verdict\_entry}) + 56) + M_{\text{tier0}} + M_{\text{ringbuf}}$$

| Max Concurrent Flows (`N`) | `flow_state` (KiB) | `verdict_map` (KiB) | `tier0` + `ringbuf` + `percpu` (KiB) | **Total Kernel BPF Memory (MiB)** |
|---:|---:|---:|---:|---:|
| `1,024` | `304.0` | `88.0` | `149.2` | **`0.529` MiB** |
| `4,096` | `1216.0` | `352.0` | `149.2` | **`1.677` MiB** |
| `16,384` | `4864.0` | `1408.0` | `149.2` | **`6.271` MiB** |
| `65,536` | `19456.0` | `5632.0` | `149.2` | **`24.646` MiB** |

At the default gateway configuration (`N = 4,096` in `configs/system.yaml`), all kernel BPF maps combined consume **`1.677 MiB`**, fitting comfortably inside Profile S (`256 MiB` RAM).

---

## 3. Per-Checkpoint User-Space Inference Cost (Windows Laptop, Not an Embedded Target)

**Extrapolation Formula & Assumptions**:
- Measured single-flow (`batch_size = 1`) ONNX Runtime `CPUExecutionProvider` latency $t_{\text{win},k}$ over 500 iterations (after 50 warmup runs) on the **Windows laptop, not an embedded target**.
- For a tiny MLP (`3k+8 -> 32 -> 12 -> 32 -> 3k+8`, `< 5,000` MACs), `batch = 1` runtime is dominated by ONNX Runtime C++/Python session dispatch rather than raw SIMD FLOPs. We apply a conservative **$4.5\times$ slowdown factor** ($\hat{t}_{\text{RPi4},k} = 4.5 \cdot t_{\text{win},k}$) for a Cortex-A72 (Raspberry Pi 4 class) core and compute sustainable checkpoint throughput under **Profile S (`30%` of 1 CPU core)**:

$$\widehat{R}_{\text{Profile S}} = \left\lfloor \frac{0.30 \times 10^6\ \mu\text{s/s}}{\hat{t}_{\text{RPi4},k}} \right\rfloor\ \text{checkpoint events/s}$$

| Checkpoint `k` | Input Dim `3k+8` | FP32 / INT8 Model Size (KB) | **Windows Laptop FP32 p50 (µs)** *(Windows laptop, not an embedded target)* | **Windows Laptop INT8 p50 / p99 (µs)** *(Windows laptop, not an embedded target)* | **RPi-4 Class Est. INT8 p50 (µs)** *(Formula Estimate Only)* | **Est. Sustainable Events/s @ 30% 1-Core** *(Estimate Only)* |
|---:|---:|---|---:|---|---:|---:|
| `k = 4` | `20` | `12.4` / `12.4` KB | `49.9` µs | `44.8` / `1288.4` µs | `~201.6` µs | `~1,488` events/s |
| `k = 8` | `32` | `15.5` / `13.2` KB | `42.8` µs | `44.2` / `1032.0` µs | `~199.1` µs | `~1,506` events/s |
| `k = 16` | `56` | `21.6` / `14.8` KB | `38.8` µs | `44.1` / `1481.1` µs | `~198.5` µs | `~1,511` events/s |
