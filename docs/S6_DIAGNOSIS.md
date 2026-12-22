# Stage S6 Kernel-vs-Offline Equivalence Diagnosis (`docs/S6_DIAGNOSIS.md`)

> **Status:** **FAIL against pre-registered thresholds** (until a post-fix Ubuntu VM run is pasted and verified).
> **Claim Wording (Mandatory until VM re-run):** *Kernel path matches the offline reference on sizes/dirs and event structure; timing-feature equivalence under VirtualBox is NOT yet within the pre-registered bound* (with an intermittent `96.60%` sizes/dirs mismatch observed in Run 4 on `2026-12-20`).
> **Pre-Registered S6 Targets (UNCHANGED — NEVER LOOSENED):**
> - Offline flows: **`>= 40`**
> - `sizes[0..N-1]` exact match: **`100.00%`**
> - `dirs[0..N-1]` exact match: **`100.00%`**
> - First-packet disagreements: **`0`**
> - `|IAT_kernel - IAT_pcap|`: **`p50 < 200 us`**, **`p95 < 500 us`**, **`p99 < 1000 us`**
> - Max normalized feature vector difference: **`< 0.05`**
>
> **Rules in Force:** `ebpf/ips_engine.c` and `ebpf/xdp_v1.c` were **not edited** (`git diff --stat ebpf/` is empty). No mismatched flow is ever dropped, filtered, or relabeled. No hypothesis below is claimed confirmed from code reading alone.

---

## 1. Observed Evidence (`USER-REPORTED-VM`, `2026-12-20`)

- **Host / VM:** Ubuntu VirtualBox guest, Linux kernel **`7.0.0-48-generic`**, Python **`3.14.4`**, commit **`0020372`** (`p11-linux-fixes` head).
- **Already `PASS` on VM (`USER-REPORTED-VM`):**
  - `scripts/linux_preflight.py`: **`READY`**
  - `python -m pytest -q`: **`137 passed, 1 skipped`**
  - `audit/check_netns_refs.py`: **`0` findings**
  - **`S4`** (XDP compile/verify/attach): **`PASS`**
  - **`S6e`** (canonical-key `verdict_map` kernel drop): **`PASS`**
  - **`S6c`** (flow lifecycle & event-storm guard): **`PASS`** (`events = 103`, `instances = 35`, `completed = 34`, `storms = 0`)

### Four `S6` Runs (`FAIL`, `USER-REPORTED-VM`, Single-Interface Legacy Capture on `v-lan-gw`)

| Run | Offline Pcap Flows | Kernel `EARLY_FLOW` Events | `sizes` / `dirs` Exact Match | `|ΔIAT|` p50 | `|ΔIAT|` p95 | `|ΔIAT|` p99 | Max Feature Diff | Pre-Registered Verdict |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | `36` (`< 40`) | `106` | `100.00%` | `11.77 us` | `1,024 us` | `3,197 us` | `0.404` | **FAIL** |
| 2 | `34` (`< 40`) | `100` | `100.00%` | `25.80 us` | `931 us` | `4,030 us` | `0.395` | **FAIL** |
| 3 | `51` | `153` | `100.00%` | `12.42 us` | `6,504 us` | `13,400 us` | `0.425` | **FAIL** |
| 4 | `48` | `147` (`~49` flows) | **`96.60%`** | `13.40 us` | `11,357 us` | `27,411 us` | **`1.000`** | **FAIL** |

### Run 4 Detailed Diagnostics (`USER-REPORTED-VM`, `results/equivalence/diagnostics.json`)
- **Matched events:** `147` (`~49` kernel unique flows vs `48` offline pcap flows); **`first_packet_disagreement_count = 0`**.
- **Signed IAT diff (`IAT_kernel - IAT_pcap`):** `mean = -682 us`, `median = -4.49 us`, `p05 = -9,224 us`, `p95 = +6,325 us`, `frac_positive = 0.39`, `frac_negative = 0.61`.
- **By direction transition (median signed):** `same_dir = -4.0 us`, `dir_0_to_1 = -12.2 us`, `dir_1_to_0 = +7.0 us`.
- **Magnitude bins (max `|Δ log_iat|`):** `<100 us: 0.484`, `100 us–1 ms: 0.306`, `1–10 ms: 0.202`, `>10 ms: 0.073`.
- **Per-position `p50`:** `~4–7 ms` at positions `4, 7, 8, 15`; a few microseconds at positions `1, 5, 6, 9–14`.
- **Representative worst two-sided millisecond outliers:**
  - `kernel = 3.88 us` vs `pcap = 11,849.98 us` (position `3`, `dir 1->1`)
  - `kernel = 31,950.03 us` vs `pcap = 12.29 us` (position `4`, `dir 1->1`)
  - `kernel = 2.41 us` vs `pcap = 5,680 us` (position `1`, `dir 0->0`)
- **Interpretation so far:** Median signed offset is near zero (`-4.49 us`, ruling out a constant clock bias); failure is driven by heavy two-sided millisecond outliers plus intermittent packet-sequence divergence in Run 4 (`96.60%` sizes/dirs). Because `dir_i ∈ {0.0, 1.0}`, a single mismatched/reordered direction slot swings `|dir_k - dir_p|` by exactly **`1.0`** even while max `|Δ log_iat|` across all bins is `0.484` — **however, this must be confirmed from Run-level forensics (`mismatches.csv` and `worst_10_non_iat_feature_diffs`), not assumed.**

---

## 2. Competing Hypotheses (To Be Tested — None Assumed True)

1. **`H1` — Observation-Point Asymmetry (`v-lan-gw` egress vs `v-wan-gw` ingress):**
   - `ips/engine/engine.py` attaches XDP to **both** `v-lan-gw` and `v-wan-gw` and timestamps every packet at that interface's **ingress** (`ebpf/ips_engine.c`).
   - Prior `scripts/equivalence_test.sh` ran `tcpdump` on `v-lan-gw` **only** in **both** directions: `LAN -> WAN` packets were captured on `v-lan-gw` ingress, while `WAN -> LAN` packets were stamped by XDP on `v-wan-gw` ingress but by `tcpdump` on `v-lan-gw` **egress** (after host IPv4 forwarding/softirq). That adds variable forwarding delay and can reorder closely spaced packets between the two views.
2. **`H2` — Timestamp Source Discrepancy:**
   - `AF_PACKET` `skb->tstamp` may not reflect the same instant as XDP's `bpf_ktime_get_ns()` (e.g., earlier `skb->tstamp` stamp, TCP EDT pacing, or `veth` namespace crossing).
3. **`H3` — VirtualBox VM Scheduling / Softirq Batching:**
   - Guest vCPU preemption or softirq batching inside VirtualBox can pause either kernel forwarding or user-space packet capture for `5–32 ms`, producing two-sided millisecond outliers even on `same_dir` (`0->0` or `1->1`) packets.

---

## 3. Code Changes Built to Discriminate `H1` / `H2` / `H3` (Windows `UNIT TEST` Only)

1. **Dual Ingress-Only Capture (`scripts/equivalence_test.sh`, `TS_CAPTURE=ingress_both` default; `TS_CAPTURE=legacy` preserved):**
   - Launches **two** `tcpdump -Q in --immediate-mode --time-stamp-precision=nano -U` processes: `v-lan-gw -> results/equivalence/lan_in.pcap` and `v-wan-gw -> results/equivalence/wan_in.pcap`.
   - Fails fast (`ERROR:` + `exit 2`) if `-Q in` is unsupported or either `tcpdump` dies early — never falls back silently to both-directions capture.
   - Records `results/equivalence/capture_meta.json` (`TS_CAPTURE`, interfaces, `tcpdump --version`, `tcpdump -J -i v-lan-gw/v-wan-gw`, exact commands, kernel version, git commit).
   - Loops generator waves at `--time-scale 0.005` (`--connection reconnect --max-msgs-per-conn 8`, `timeout -k 2`) until **`45` completed connections** or a **`60 s` hard cap** (printing a `WARNING` if `< 45`, never padding/duplicating flows).
2. **Genuine Offline Bug Found & Fixed in `ips/eval/equivalence.py` (`UNIT TEST` verified):**
   - Previously, `extract_raw_pcap_flows()` computed `int(round(ts * 1e9))` inside `except Exception: continue`. For **nanosecond pcaps** (`--time-stamp-precision=nano`, magic `0xa1b23c4d`), `dpkt.pcap.Reader` yields `ts` as `decimal.Decimal`, so `Decimal * float` raised `TypeError` and silently skipped every packet. Replaced with exact `_ts_to_ns(ts)` (`Decimal` integer scaling) plus the non-initial IPv4 fragment check (`ebpf/ips_engine.c:210`).
   - Verified by **`UNIT TEST`** `tests/test_schema_and_equivalence.py::test_p15_multi_pcap_merge_nanosecond_and_tie_handling`.
   - **No other offline extractor change was made**, and no feature definitions (`log_iat / 7.0`, masks) or thresholds were altered.
3. **Multi-Pcap Merge & Explicit Cross-Interface Duplicate-Segment Rule (`ips/eval/equivalence.py`):**
   - Accepts repeated or comma-separated `--pcap` (`--pcap lan_in.pcap --pcap wan_in.pcap`) while keeping single `--pcap` legacy behavior identical.
   - Merges packets globally with a **stable sort** by `(ts_ns, source_order, pkt_idx)` (exact tie-preservation), tags each packet with `source_iface` (`lan`/`wan`/`legacy`), verifies against kernel `lan_ifindex`/`wan_ifindex`/`dirs` (`interface_disagreements`), and logs SHA-256 provenance + per-interface packet counts.
   - **Duplicate-Segment Rule:** In ingress-only capture, a forwarded packet traverses `v-lan-gw` ingress once (if LAN-sourced) and `v-wan-gw` egress (not captured by `-Q in`), so normally routed packets appear **at most once**. A segment can appear on **both** `lan_in.pcap` and `wan_in.pcap` only if routed/bridged back across the opposite ingress. Same-interface TCP retransmissions (`same source_iface`) are **always kept** (matching XDP). Only when the exact same TCP segment `(src_ip, sport, dst_ip, dport, seq, ack, flags, payload_len)` (or IPv4 UDP with `ip_id > 0`) appears on **two distinct interfaces** is the second copy removed, retaining the interface where XDP observes ingress first (`lan` for `10.0.1.*` source, `wan` otherwise; earliest timestamp tiebreak). Verified by **`UNIT TEST`** `tests/test_schema_and_equivalence.py::test_p15_cross_iface_duplicate_segment_rule_vs_retransmit`.
4. **Full Forensics Without Dropping or Relabeling Mismatched Flows:**
   - `results/equivalence/mismatches.csv`: every `(flow, checkpoint)` where `sizes` or `dirs` differ, with side-by-side `kernel_sizes`, `offline_sizes`, `kernel_dirs`, `offline_dirs`, `kernel_ts_ns`, `pcap_ts_ns`, `pcap_ifaces`, and classification (`REORDERING`, `MISSING`, `EXTRA`, `OTHER`).
   - `results/equivalence/one_sided_flows.csv`: every flow seen only in kernel or only in pcap.
   - `diagnostics.json` & `report.md`: `worst_10_feature_diffs`, `worst_10_non_iat_feature_diffs` (verifying directly whether `1.0` comes from a `dir` mismatch and checking `max_non_iat_diff_on_exact_match_flows`), `per_flow_reordering`, and `large_outliers_gt_1ms` tagged by `(pcap_iface_curr, pkt_direction)`.
   - Verified by **`UNIT TEST`** `tests/test_schema_and_equivalence.py::test_p15_mismatch_forensics_reordering_missing_extra_and_non_iat_1p0`.

---

## 4. How to Read the Post-Fix VM Result (Pre-Committed Decision Table)

| Post-Fix VM Outcome (`TS_CAPTURE=ingress_both` vs `TS_CAPTURE=legacy`) | Diagnosis | Required Reporting Action |
|---|---|---|
| `ingress_both` brings `sizes/dirs` to **`100%`** **AND** `p50 < 200 us`, `p95 < 500 us`, `p99 < 1000 us`, `max_vec_diff < 0.05` across **every repeat** (`>= 40` flows, `0` first-pkt disagreements) | **`H1` supported** (observation-point asymmetry was the cause) | S6 can be reported **`PASS`** for that exact commit hash. |
| `sizes/dirs = 100%` under `ingress_both`, **but** ms-scale IAT outliers (`p95 >= 500 us` / `p99 >= 1000 us` / `max_vec_diff >= 0.05`) remain | **`H1` explains ordering only**; remaining skew is timestamp source / VM (`H2` / `H3`) | S6 **stays `FAIL`**; report signed diagnostics and document as VirtualBox/timestamp limitation, never as a pass. |
| `sizes/dirs` mismatches remain even under `ingress_both` (`mismatches.csv` non-empty) | Packet sets genuinely differ (`MISSING` / `EXTRA`) | Inspect `mismatches.csv` for TCP retransmits, TLS record coalescing / GRO, or dropped `AF_PACKET` captures; S6 stays **`FAIL`**. |
| Results vary widely across repeats with no directional/interface pattern | **VM scheduling noise (`H3`)** | Recommend a CPU-pinned / quiet-VM repeat and report full multi-repeat spread honestly; S6 stays **`FAIL`**. |

*Whatever the outcome, the project may claim only what pasted VM output directly shows.*

---

## 5. Post-Fix VM Result Templates (superseded by §6 for the 2026-12-20 runs; kept as blank templates for future runs — NO INVENTED NUMBERS)

### 5.1 Side-by-Side Before/After on the Same Commit (`TS_CAPTURE=legacy` vs `TS_CAPTURE=ingress_both`)

| Metric | Target | `TS_CAPTURE=legacy` | `TS_CAPTURE=ingress_both` |
|---|---|---|---|
| Git Commit & Kernel | — | `[PENDING_VM]` | `[PENDING_VM]` |
| Per-Interface Raw Packets (`lan_in` / `wan_in` or `legacy`) | — | `[PENDING_VM]` | `[PENDING_VM]` |
| Cross-Interface Duplicates Removed | `0` (expected) | `N/A` | `[PENDING_VM]` |
| Interface Disagreements (`lan_ifindex`/`dirs`) | `0` | `N/A` | `[PENDING_VM]` |
| Offline Pcap Flows / Kernel Unique Flows | `>= 40` / match | `[PENDING_VM]` | `[PENDING_VM]` |
| `sizes` / `dirs` Exact Match (%) | `100.00%` | `[PENDING_VM]` | `[PENDING_VM]` |
| Mismatch Rows (`mismatches.csv`) | `0` | `[PENDING_VM]` | `[PENDING_VM]` |
| One-Sided Flows (`kernel_only` / `pcap_only`) | `0 / 0` | `[PENDING_VM]` | `[PENDING_VM]` |
| First-Packet Disagreements | `0` | `[PENDING_VM]` | `[PENDING_VM]` |
| `|ΔIAT|` `p50` / `p95` / `p99` (us) | `<200` / `<500` / `<1000` | `[PENDING_VM]` | `[PENDING_VM]` |
| Signed IAT Diff `median` / `p05` / `p95` (us) | diag | `[PENDING_VM]` | `[PENDING_VM]` |
| Max Feature Vector Diff (primary) | `< 0.05` | `[PENDING_VM]` | `[PENDING_VM]` |
| Max Non-IAT Diff on Exact-Match Flows | `0.000000` | `[PENDING_VM]` | `[PENDING_VM]` |
| `> 1 ms` Outliers by `(iface:dir)` | diag | `[PENDING_VM]` | `[PENDING_VM]` |
| **Overall Pre-Registered Status** | **`PASS`** | **`[PENDING_VM]`** | **`[PENDING_VM]`** |

### 5.2 Three-Repeat `scripts/vm_after_pull.sh` Summary (`TS_CAPTURE=ingress_both`)

| Metric | Run 1 | Run 2 | Run 3 | Target |
|---|---|---|---|---|
| Pre-Registered Status | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `PASS` |
| Per-Iface Raw Pkts (`lan/wan`) | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | diag |
| Offline Pcap Flows | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `>= 40` |
| `sizes` / `dirs` Exact Match (%) | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `100.00%` |
| Mismatches (`mismatches.csv`) | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `0` |
| `|ΔIAT|` `p50` / `p95` / `p99` (us) | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `<200/<500/<1000` |
| Max Feature Vec Diff | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `< 0.05` |

### 5.3 Per-Flow Mismatch Table Format (`results/equivalence/mismatches.csv`)

| `flow_key` | `checkpoint` | `classification` | `kernel_sizes[]` | `offline_sizes[]` | `kernel_dirs[]` | `offline_dirs[]` | `kernel_ts_ns[]` | `pcap_ts_ns[]` |
|---|---:|---|---|---|---|---|---|---|
| `[PENDING_VM]` | `[PENDING_VM]` | `REORDERING \| MISSING \| EXTRA \| OTHER` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` |

### 5.4 Worst-10 Non-IAT Feature Diffs & One-Sided Flows (`diagnostics.json` / `one_sided_flows.csv`)

| Flow | Feature Slot (`index:name`) | Category | Kernel Value | Offline Value | `|Δ|` | Size/Dir Mismatch? |
|---|---|---|---:|---:|---:|---|
| `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` |

| Side (`kernel_only` / `pcap_only`) | Flow Key | Valid Lens | Sizes Preview | Note |
|---|---|---|---|---|
| `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` | `[PENDING_VM]` |


---

## 6. Post-fix VM result (`USER-REPORTED-VM`, commit `4a93dd6`, kernel `7.0.0-48-generic`, `2026-12-20`)

Context: `S4`, `S6e`, `S6c` = **PASS**; `pytest` = 168 passed, 1 skipped (`USER-REPORTED-VM`). `TS_CAPTURE=ingress_both`
(`tcpdump -Q in` on both gateway interfaces), 5 runs (3 from `scripts/vm_after_pull.sh`, 2 manual). Nothing below was measured by
the authoring sandbox; every number is copied from the user's pasted VM output.

### 6.1 `ingress_both`, five runs

| Metric | Result (5 runs) | Pre-registered target |
|---|---|---|
| Offline pcap flows | 45 in every run | >= 40 |
| Kernel `EARLY_FLOW` events | 135-136; all matched; 0 one-sided flows | match |
| `sizes`/`dirs` exact match | 100% in 4 runs; 97.79% in 1 run (3 mismatches, 5 interface disagreements) | 100% |
| Max feature diff | 0.38-0.48 (1.0 in the run with mismatches) | < 0.05 |
| `\|IAT_k - IAT_p\|` p50 | 5-24 us | < 200 us |
| `\|IAT_k - IAT_p\|` p95 | 764 / 1114 / 1619 / 2100 / 4129 us | < 500 us |
| `\|IAT_k - IAT_p\|` p99 | 3256 / 4190 / 5879 / 6174 / 10126 us | < 1000 us |
| Median signed diff | -0.4 to -0.9 us | diagnostic |
| **Overall (pre-registered)** | **FAIL in every run** | PASS |

Per-bin (diagnostic): gaps > 10 ms agree (max `|dlog_iat|` = 0.04); gaps < 100 us disagree (~0.42-0.48). Outliers > 1 ms: 73 of 1125
pairs, in **both** directions (kernel later and pcap later). `tcpdump` on the veth ends supports only host (software) timestamps.

### 6.2 Legacy vs `ingress_both` on the same commit

| Metric | `legacy` (single interface) | `ingress_both` (5 runs) |
|---|---|---|
| `sizes`/`dirs` | 100% | 100% (4 runs), 97.79% (1 run) |
| Median signed diff | -3.0 us | -0.4 to -0.9 us |
| p95 | 5199 us | 764-4129 us |
| p99 | 7581 us | 3256-10126 us |
| Max feature diff | 0.479 | 0.38-0.48 (1.0 with mismatches) |
| Overall | FAIL | FAIL |

### 6.3 Conclusion (decision table §4, row 2)

- `H1` (observation-point asymmetry) is **partly supported**: ingress-only capture on both interfaces centres the signed error
  (-3.0 us to about -0.5 us), gives 45 matched flows and 135-136 matched events with 0 one-sided flows.
- Millisecond-scale two-sided timing tails **remain**. `H1` explains ordering/centring, not the tails.
- **S6 stays FAIL.** No threshold or combined criterion was changed. The 97.79% run additionally touches row 3 of the table; its
  `mismatches.csv` has not been supplied, so those 3 mismatches and 5 interface disagreements are **unexplained**.

### 6.4 Working hypothesis `H3'` (HYPOTHESIS — NOT CONFIRMED)

Pcap timestamps are taken when the frame is enqueued to the `AF_PACKET` socket path, whereas the XDP program reads its clock at
softirq processing time. Under VirtualBox, vCPU scheduling delays can batch several packets into one softirq run, compressing
kernel-side gaps and stretching others; sub-5 ms bursts would then disagree while > 10 ms gaps agree, and errors would be
two-sided. This fits the observed pattern but has **not** been tested.

What would confirm or refute it:
1. A bare-metal run, or a VM run with vCPUs pinned and the host quiet (tails should shrink sharply if scheduling is the cause).
2. A controlled fixed-gap packet train (for example 1 ms, 5 ms and 20 ms gaps): if error depends on gap size and not on traffic
   content, the cause is timestamp-point/scheduling skew rather than a feature bug.

### 6.5 Report structure (display only)

`ips/eval/equivalence.py` now prints **S6-content** (flows >= 40, sizes/dirs exact, first-packet disagreements; one-sided flow
count shown for information) and **S6-timing** (p50/p95/p99, feature diff) separately. The overall line is PASS only if both pass;
the grouping reuses the same conditions as the combined criterion and cannot change pass/fail (`tests/test_linux_pack.py`).
Under these runs: S6-content passes in 4 of 5 runs (fails in the 97.79% run); S6-timing fails in all 5.

### 6.6 S6 next steps

1. Repeat on bare metal, or with pinned CPUs on a quiet host.
2. Run a fixed-gap packet-train test (see §6.4).
3. If the user supplies run-1 `mismatches.csv`, analyse the 3 size/dir mismatches and 5 interface disagreements.
4. Until then, S6 is reported as FAIL and the timing tails as a VirtualBox/timestamp limitation, never as a pass.
