# Stage S6 Kernel-vs-Offline Timing Equivalence Investigation (`docs/EQUIVALENCE_ANALYSIS.md`)

> **Provenance & Honesty Label**:
> - **Linux S6 Observation Below**: **`USER-REPORTED VM OBSERVATION`** (Ubuntu `resolute`, Linux `7.0.0-38-generic`, Python `3.14.4`, VirtualBox VM, repo commit `ee6ed28` + uncommitted fixes, single run on `2026-12-03`, `n = 11` matched events across `6` offline pcap flows). Antigravity has **not** executed Linux directly.
> - **Diagnostic Code Verification**: **`UNIT TEST / SYNTHETIC SMOKE`** (`tests/test_schema_and_equivalence.py::test_p11_item4_diagnostics_flags_systematic_skew_on_small_gaps`).
> - **Pre-Registered Pass/Fail Targets**: **UNCHANGED** (`sizes == 100%`, `dirs == 100%`, `p50 < 200 us`, `p95 < 500 us`, `p99 < 1000 us`, `feature_vec_max_abs_diff < 0.05`). Under these pre-registered targets, the single VM run **FAILS** on timing tail and max feature diff.
> - **Current Root-Cause Verdict**: **UNKNOWN** pending the 3x diagnostic run (`scripts/vm_after_pull.sh`) collecting `results/equivalence/diagnostics.json`.

---

## 1. User-Reported VM S6 Observation (`2026-12-03`, Single Run, `n = 11` Matched Events)

| Metric | User-Reported VM Value | Pre-Registered Target | Status |
|---|---|---|---|
| Offline Pcap Flows | `6` | `>= 40` (intended) | Starved by `--time-scale 50` (D4) |
| Kernel `EARLY_FLOW` Events | `11` | — | — |
| Matched Canonical Flows / Events | `11` | `> 0` | Match |
| `sizes[0..N-1]` Exact Match Rate | **`100.00%`** | `100.00%` | **PASS** |
| `dirs[0..N-1]` Exact Match Rate | **`100.00%`** | `100.00%` | **PASS** |
| `|IAT_kernel - IAT_pcap|` `p50` | **`4.45 us`** | `< 200 us` | **PASS** |
| `|IAT_kernel - IAT_pcap|` `p95` | **`1276.78 us`** | `< 500 us` | **FAIL** |
| `|IAT_kernel - IAT_pcap|` `p99` | **`2002.97 us`** | `< 1000 us` | **FAIL** |
| Max Normalized Feature Vector Diff | **`0.208850`** | `< 0.05` | **FAIL** |
| **Overall Pre-Registered Verdict** | **FAIL** | **PASS** | **FAIL** |

---

## 2. Exact Clock Domain & Packet-Counting Audit (`file:line`)

| Aspect | Kernel XDP Fast Path (`ebpf/ips_engine.c`) | Offline Pcap Verifier (`ips/eval/equivalence.py` & `ips/offline/pcap_to_flows.py`) | Shared / Divergent? |
|---|---|---|---|
| **Clock Source** | `bpf_ktime_get_ns()` (`ebpf/ips_engine.c:252`) — Linux **`CLOCK_MONOTONIC`** in integer nanoseconds since boot (excludes suspend). | `tcpdump` `AF_PACKET` software `skb->tstamp` (`__net_timestamp()`, default **`CLOCK_REALTIME`** wall clock, microsecond `.pcap` header precision unless `--time-stamp-precision=nano` is set), read as `float` seconds in `dpkt.pcap.Reader` (`ips/eval/equivalence.py:70,133`; `ips/offline/pcap_to_flows.py:190,316`). | **Different clocks & precision** (`CLOCK_MONOTONIC` ns vs `CLOCK_REALTIME` us). Epoch offset cancels within `t[i] - t[i-1]`, except for NTP slew or asymmetric capture-point latency. |
| **Capture Hook Location** | Attached to **both** `v-lan-gw` ingress (`dir=0`, LAN->WAN) and `v-wan-gw` ingress (`dir=1`, WAN->LAN) (`ebpf/ips_engine.c:256-259`, `ips/engine/engine.py:316-324`). Both directions are timestamped **prior to gateway IPv4 forwarding**. | `tcpdump -i v-lan-gw` (`scripts/equivalence_test.sh:75`) captures **only on `v-lan-gw`**: `dir=0` is timestamped on `v-lan-gw` ingress right after generic XDP, whereas `dir=1` (`WAN->LAN`) is timestamped on `v-lan-gw` **egress AFTER Linux IPv4 routing/forwarding** (`v-wan-gw -> ip_forward -> v-lan-gw`) and any VirtualBox guest vCPU preemption! | **Asymmetric for `dir=1` (`WAN->LAN`)**. |
| **Pure TCP Handshake (`SYN`, `SYN-ACK`, `ACK` with `payload_len == 0`)** | `SYN` initializes `flow_record` (`first_ts_ns = now_ns`, `last_ts_ns = now_ns`, `valid_len = 0` at `ebpf/ips_engine.c:320-348`). Subsequent `payload_len == 0` packets increment `total_pkts` (`line 352`) but **do not** enter `if (payload_len > 0 && rec->valid_len < EARLY_N)` (`line 357`) and **do not** update `rec->last_ts_ns`! | `payload_len = ip_tot_len - hdr_len` (`ips/eval/equivalence.py:84-86`, `ips/offline/pcap_to_flows.py:229-230`). `payload_len == 0` packets update `flags_seen` / `last_seen_ts` (`equivalence.py:127-128`) but **do not** append to `sizes`, `dirs`, or `timestamps_ns` (`equivalence.py:129-133`, `pcap_to_flows.py:312-316`). | **Identical convention**: zero-payload TCP control packets are excluded from `sizes`, `dirs`, and `iat_ns`. |
| **First Payload Packet (`idx = 0`, e.g., TLS `ClientHello`)** | When `rec->valid_len == 0` and `payload_len > 0` (`ebpf/ips_engine.c:357-369`), `idx = 0`: `if (idx > 0)` is false (so `t_ClientHello - t_SYN` is **not** stored in `iat_ns`), `sizes[0]` and `dirs[0]` are written, `valid_len` becomes `1`, and `rec->last_ts_ns = now_ns` overwrites `t_SYN` with `t_ClientHello` (`line 368`). | First `payload_len > 0` packet appends `timestamps_ns[0]` (`equivalence.py:133`); `iat_ns[0] = ts_ns[1] - ts_ns[0]` (`line 143`) is strictly `t_payload[1] - t_payload[0]`. | **Identical convention** (`sizes`/`dirs` 100.00% match on VM confirms packet indexing agreed). |
| **Log-IAT Feature Scaling** | User-space engine (`ips/engine/engine.py`) and verifier (`ips/eval/equivalence.py:216-217`) both call `build_early_vector` (`ips/features.py:129-136`): `min(1.5, log10(1.0 + iat_us) / 7.0)`. | Same `build_early_vector` (`ips/features.py:129-136`). Because `d/d(iat_us) [log10(1 + iat_us)/7]` is steep near `0`, a `1.5-2.0 ms` timestamp skew on a `50 us` gap yields `|log10(2051) - log10(51)| / 7 = 0.229`, whereas the same `2.0 ms` skew on a `50 ms` gap yields `0.0024`. | **Identical formula**, highly sensitive to `~1 ms` skew when true `IAT < 100 us`. |

---

## 3. Competing Hypotheses & Diagnostic Predictions

### Hypothesis A — Forwarding-Hop Capture Asymmetry + Hypervisor vCPU Preemption on Micro-Gaps
- **Mechanism**: `dir=0` (`LAN->WAN`) packets hit XDP and `tcpdump` back-to-back on `v-lan-gw` ingress (`~4 us` delta, matching `p50 = 4.45 us`). `dir=1` (`WAN->LAN`) packets are timestamped by XDP on `v-wan-gw` ingress, then traverse Linux IPv4 forwarding to `v-lan-gw` egress where `tcpdump` timestamps them `Δ_fwd` later (`~5-20 us` normally, spiking to `1.2-2.0 ms` when VirtualBox preempts the guest vCPU). Furthermore, with only `n = 11` events (`~50` IAT pairs) in the starved D4 run, 1–2 preemption spikes shift `p95` and `p99`, and when such a spike lands on a `<100 us` TLS handshake/echo turnaround (`0->1` or `1->0`), `|Δ log10(1+IAT)/7|` jumps to `~0.21`.
- **Predictions in `diagnostics.json`**:
  1. `first_packet_disagreement_count == 0`.
  2. `signed_diff_summary.by_dir_transition`: `same_dir` (`0->0`, `1->1`) has near-zero error; `dir_0_to_1` (`IAT_kern - IAT_pcap < 0`) and `dir_1_to_0` (`IAT_kern - IAT_pcap > 0`) carry opposite signs on outliers!
  3. `magnitude_bins`: `log_feat_diff_max >= 0.05` is confined to `<100us` (or `100us-1ms`), while `>10ms` has `log_feat_diff_max << 0.05` (`secondary_log_iat_max_diff_ge_100us` much smaller than primary `feature_vec_max_abs_diff`).

### Hypothesis B — Systematic Timestamp / Flow-Instance Indexing Discrepancy
- **Mechanism**: Kernel `flow_record` and offline `extract_raw_pcap_flows` pair different flow instances on port reuse, drop/coalesce segments differently (e.g., GRO/TSO before `ethtool -K` disable), or suffer an off-by-one in `iat_ns` indexing at specific positions (`checkpoint 0/1/2` boundary).
- **Predictions in `diagnostics.json`**:
  1. Error clusters at one specific `position` (e.g. `position == 1`, `4`, or `8` in `per_position`) across *all* flows regardless of direction flip, OR `first_packet_disagreement_count > 0`.
  2. Large `log_feat_diff` appears even in `1-10ms` and `>10ms` bins, or `same_dir` pairs exhibit the same `1-2 ms` offset as direction-flip pairs.

> **Current Status**: Because `diagnostics.json` did not exist during the `2026-12-03` VM run (`n = 11`), **the true cause on the VM is currently UNKNOWN**.

---

## 4. Candidate Timestamp-Alignment Options (Item 4e)

1. **`tcpdump --time-stamp-precision=nano -j adapter_unsynced` (implemented behind `--ts-mode nano_unsynced` in `scripts/equivalence_test.sh`, default `default` unchanged)**: switches `AF_PACKET` from microsecond `CLOCK_REALTIME` to nanosecond adapter/monotonic timestamps where supported by kernel/libpcap.
2. **Dual-Ingress Capture (`v-lan-gw` ingress for `dir=0` + `v-wan-gw` ingress for `dir=1`)**: capturing `WAN->LAN` packets on `v-wan-gw` instead of `v-lan-gw` removes the gateway `ip_forward` hop (`Δ_fwd`) between XDP and `AF_PACKET` (documented for follow-up if Hypothesis A is confirmed by `diagnostics.json`; not enabled by default so the single-pcap verification contract stays unchanged).
3. **XDP-Side Per-Packet Debug Ringbuf Timestamp Log**: emitting `(seq, dir, now_ns)` from a debug build to directly measure `t_af_packet - t_xdp` per packet without touching production `ebpf/ips_engine.c`.

---

## 4b. Pre-Registered 3-Run Decision Rule (`Prompt 13 C5` — Written BEFORE Seeing 3-Run VM Output)

When `diagnostics_run{1,2,3}.json` arrive from `scripts/vm_after_pull.sh` / `E1`, classify the root cause strictly by this pre-committed rule (never loosen the pass/fail targets in §1):

1. **Verdict = `SYSTEMATIC_SKEW_OR_INDEX_BUG` (Hypothesis B)** if across `>= 2 / 3` runs:
   - `first_packet_disagreement_count > 0`, **OR**
   - the same `position` bin dominates error (`> 50%` of worst-10 outliers), **OR**
   - `same_dir` (`0->0`, `1->1`) gaps show a **constant signed median offset `|median(IAT_kern - IAT_pcap)| >= 50 us`** even on `> 1 ms` gaps.
   *Action:* Open a kernel/extractor finding in `docs/KERNEL_FINDINGS_FOR_VM.md` (do NOT loosen thresholds).
2. **Verdict = `CAPTURE_ASYMMETRY_OR_VM_JITTER` (Hypothesis A)** if across `>= 2 / 3` runs:
   - `first_packet_disagreement_count == 0`, **AND**
   - `same_dir` median signed offset is `< 20 us` while `dir_0_to_1` and `dir_1_to_0` show opposite signs, **AND**
   - `log_feat_diff_max >= 0.05` occurs **exclusively** in `< 100 us` (or `100 us–1 ms`) bins while `> 10 ms` bins are `< 0.02`.
   *Action:* Keep primary S6 verdict unchanged (`FAIL` if targets exceeded); test dual-ingress capture (`v-lan-gw` + `v-wan-gw`) or `--ts-mode nano_unsynced` as a separate diagnostic run.
3. **Verdict = `INCONCLUSIVE`** otherwise (e.g., mixed signs or `< 20` matched flows).

---

## 5. Exact VM Commands to Run 3x & Collect `diagnostics.json`

After pulling `p11-linux-fixes` on the Ubuntu VM, run `scripts/vm_after_pull.sh` (or run the 3x loop manually):

```bash
for i in 1 2 3; do
  sudo env "PATH=$PATH" bash scripts/equivalence_test.sh || true
  cp results/equivalence/report.md "results/equivalence/run${i}.report.md"
  cp results/equivalence/diagnostics.json "results/equivalence/run${i}.diagnostics.json"
done
```
