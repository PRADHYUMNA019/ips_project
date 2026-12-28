# Kernel-vs-Offline Feature Equivalence Report (N6)

- **Overall Pre-Registered Status**: **FAIL** (PASS only if BOTH S6-content and S6-timing pass)
- **S6-content** (flows, sizes/dirs, first-packet): **PASS**
- **S6-timing** (IAT p50/p95/p99, feature diff): **FAIL**
- **One-sided flows (informational)**: 0
- **Capture Mode**: `ingress_both`
- **Offline Pcap Flows**: 45 (target: >= 40)
- **Kernel Unique Flows**: 45
- **Kernel `EARLY_FLOW` Events**: 135
- **Matched Canonical Events**: 135

## Equivalence Metrics (Pre-Registered Targets — Unchanged)

| Metric | Value | Target |
|--------|-------|--------|
| Offline Pcap Flows | 45 | >= 40 |
| `sizes[0..N-1]` Exact Match Rate | 100.00% | 100.00% |
| `dirs[0..N-1]` Exact Match Rate | 100.00% | 100.00% |
| First-Packet Disagreements | 0 | 0 |
| `|IAT_kernel - IAT_pcap|` p50 | 4.72 us | < 200 us |
| `|IAT_kernel - IAT_pcap|` p95 | 338.89 us | < 500 us |
| `|IAT_kernel - IAT_pcap|` p99 | 1218.06 us | < 1000 us |
| Max Normalized Feature Vector Diff | 0.392417 | < 0.05 |
| Secondary `log_iat` Max Diff (excluding gaps < 100 us) | 0.118331 | secondary / exploratory |

> **Disclosure**: secondary metric added after seeing the VM result; the pre-registered pass/fail criterion is unchanged and currently FAILS.

## Capture Provenance & Per-Interface Counts

| Source Interface | File | Bytes | Raw Pkts | TCP/UDP Pkts | Payload Pkts | SHA-256 (prefix) |
|------------------|------|------:|---------:|-------------:|-------------:|------------------|
| `lan` | `lan_in.pcap` | 181569 | 1149 | 1149 | 518 | `2e1956f45649fab8` |
| `wan` | `wan_in.pcap` | 199486 | 673 | 673 | 553 | `9c5f17f00397c614` |

- **Cross-Interface Duplicate Segments Removed**: 0
- **Interface Verification (`lan_ifindex`/`dirs`)**: checked=1260, disagreements=0

## Timing, Ordering & Feature-Skew Diagnostics

- **First-Packet Disagreement Count**: 0
- **Size/Dir Mismatches**: 0 ({})
- **One-Sided Flows**: total=0 (kernel_only=0, pcap_only=0)
- **Max Feature Diff Explained by Size/Dir Mismatch**: `False` (max non-IAT diff on exact-match flows: `0.000000`)
- **Automated Diagnostic Flags**: `none`
- **Signed (`IAT_kernel - IAT_pcap`)**: mean=-32.59 us, median=-0.83 us, p05=-263.12 us, p95=186.22 us, frac_pos=0.4311, frac_neg=0.5689
- **> 1 ms Outliers by `(iface:dir)`**: `{'lan:lan->wan': 7, 'wan:wan->lan': 7}` (total=14)

### Feature Difference Binned by True IAT Magnitude (`min(kernel, pcap)`)

| IAT Magnitude Bin | Count | `|ΔIAT|` p50 (us) | `|ΔIAT|` p95 (us) | Max `|Δ log_iat|` |
|-------------------|-------|-------------------|-------------------|-------------------|
| `<100us` | 273 | 28.86 | 318.85 | 0.392417 |
| `100us-1ms` | 403 | 3.00 | 283.40 | 0.118331 |
| `1-10ms` | 228 | 34.86 | 423.21 | 0.025231 |
| `>10ms` | 221 | 3.93 | 322.01 | 0.008286 |

### Worst 10 Feature-Component Differences (All Slots)

| Flow | Slot | Feature | Category | Kernel | Offline | `|Δ|` | Size/Dir Mismatch? |
|------|-----:|---------|----------|-------:|--------:|------:|--------------------|
| `10.0.1.10:59022<->10.0.2.10:8883/TCP#0@k=4` | 8 | `log_iat_0` | `log_iat` | 0.055214 | 0.447631 | 0.392417 | `False` |
| `10.0.1.10:59022<->10.0.2.10:8883/TCP#0@k=8` | 16 | `log_iat_0` | `log_iat` | 0.055214 | 0.447631 | 0.392417 | `False` |
| `10.0.1.10:59022<->10.0.2.10:8883/TCP#0@k=16` | 32 | `log_iat_0` | `log_iat` | 0.055214 | 0.447631 | 0.392417 | `False` |
| `10.0.1.10:58702<->10.0.2.10:8883/TCP#0@k=4` | 8 | `log_iat_0` | `log_iat` | 0.027946 | 0.384291 | 0.356345 | `False` |
| `10.0.1.10:58702<->10.0.2.10:8883/TCP#0@k=8` | 16 | `log_iat_0` | `log_iat` | 0.027946 | 0.384291 | 0.356345 | `False` |
| `10.0.1.10:58702<->10.0.2.10:8883/TCP#0@k=16` | 32 | `log_iat_0` | `log_iat` | 0.027946 | 0.384291 | 0.356345 | `False` |
| `10.0.1.10:58940<->10.0.2.10:8883/TCP#0@k=4` | 8 | `log_iat_0` | `log_iat` | 0.061692 | 0.383114 | 0.321422 | `False` |
| `10.0.1.10:58940<->10.0.2.10:8883/TCP#0@k=8` | 16 | `log_iat_0` | `log_iat` | 0.061692 | 0.383114 | 0.321422 | `False` |
| `10.0.1.10:58940<->10.0.2.10:8883/TCP#0@k=16` | 32 | `log_iat_0` | `log_iat` | 0.061692 | 0.383114 | 0.321422 | `False` |
| `10.0.1.10:58960<->10.0.2.10:8883/TCP#0@k=4` | 8 | `log_iat_0` | `log_iat` | 0.030427 | 0.335467 | 0.305041 | `False` |

### Worst 10 NON-IAT Feature-Component Differences

| Flow | Slot | Feature | Category | Kernel | Offline | `|Δ|` | Size/Dir Mismatch? |
|------|-----:|---------|----------|-------:|--------:|------:|--------------------|

### Per-Position IAT Difference (`1..N-1`)

| Position | Count | p50 (us) | p95 (us) | max (us) |
|----------|-------|----------|----------|----------|
| 1 | 135 | 1.83 | 477.92 | 1357.18 |
| 2 | 135 | 97.85 | 578.53 | 2409.21 |
| 3 | 135 | 40.08 | 221.91 | 2096.70 |
| 4 | 90 | 155.22 | 423.21 | 738.93 |
| 5 | 90 | 0.41 | 1.84 | 13.21 |
| 6 | 90 | 1.34 | 4.72 | 14.25 |
| 7 | 90 | 131.71 | 585.10 | 725.61 |
| 8 | 45 | 130.18 | 536.00 | 722.17 |
| 9 | 45 | 2.73 | 5.94 | 6.26 |
| 10 | 45 | 1.24 | 4.82 | 12.81 |
| 11 | 45 | 1.26 | 5.25 | 109.75 |
| 12 | 45 | 1.61 | 4.42 | 109.47 |
| 13 | 45 | 2.99 | 5.34 | 63.20 |
| 14 | 45 | 2.65 | 4.87 | 8.87 |
| 15 | 45 | 152.09 | 494.20 | 5856.14 |

### Worst 10 `(flow, position)` IAT Pairs

| Flow | Pos | Dir | Iface | Kernel IAT (us) | Pcap IAT (us) | Signed Diff (us) | `|Δ log_iat|` |
|------|-----|-----|-------|-----------------|---------------|------------------|---------------|
| `10.0.1.10:59022<->10.0.2.10:8883/TCP#0@k=4` | 1 | `0->0` | `lan` | 1.44 | 1358.61 | -1357.18 | 0.392417 |
| `10.0.1.10:59022<->10.0.2.10:8883/TCP#0@k=8` | 1 | `0->0` | `lan` | 1.44 | 1358.61 | -1357.18 | 0.392417 |
| `10.0.1.10:59022<->10.0.2.10:8883/TCP#0@k=16` | 1 | `0->0` | `lan` | 1.44 | 1358.61 | -1357.18 | 0.392417 |
| `10.0.1.10:58702<->10.0.2.10:8883/TCP#0@k=4` | 1 | `0->0` | `lan` | 0.57 | 488.82 | -488.25 | 0.356345 |
| `10.0.1.10:58702<->10.0.2.10:8883/TCP#0@k=8` | 1 | `0->0` | `lan` | 0.57 | 488.82 | -488.25 | 0.356345 |
| `10.0.1.10:58702<->10.0.2.10:8883/TCP#0@k=16` | 1 | `0->0` | `lan` | 0.57 | 488.82 | -488.25 | 0.356345 |
| `10.0.1.10:58940<->10.0.2.10:8883/TCP#0@k=4` | 1 | `0->0` | `lan` | 1.70 | 479.62 | -477.92 | 0.321422 |
| `10.0.1.10:58940<->10.0.2.10:8883/TCP#0@k=8` | 1 | `0->0` | `lan` | 1.70 | 479.62 | -477.92 | 0.321422 |
| `10.0.1.10:58940<->10.0.2.10:8883/TCP#0@k=16` | 1 | `0->0` | `lan` | 1.70 | 479.62 | -477.92 | 0.321422 |
| `10.0.1.10:58960<->10.0.2.10:8883/TCP#0@k=4` | 1 | `0->0` | `lan` | 0.63 | 221.98 | -221.35 | 0.305041 |
