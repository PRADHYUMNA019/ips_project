# Remaining Work Register (`docs/REMAINING_WORK.md`)

> **Auto-generated from `docs/rtm.csv` via `python audit/gen_remaining_work.py`.**
> **Open items (non-DONE):** `17` / `56` total RTM rows.

## Summary by Owner & Priority

| Owner | P0 | P1 | P2 | Total Open |
| --- | ---: | ---: | ---: | ---: |
| `ANTIGRAVITY` | 0 | 0 | 0 | **0** |
| `USER-VM` | 10 | 2 | 0 | **12** |
| `GUIDE` | 4 | 0 | 0 | **4** |
| `USER-INPUT` | 0 | 1 | 0 | **1** |

## Owner: `USER-VM` (12 items)

| Priority | Effort | ID | Verdict | Evidence | Gap | Exact Closing Action / Command |
| --- | --- | --- | --- | --- | --- | --- |
| `P0` | `M` | `CLM-C1` | `PARTIAL` | `REAL-offline` | Real offline TQH-C2 D + 1k bootstrap CIs + 12-fold LOCO verified; live Linux XDP progressive testbed pending | Run E1-E5 on Linux VM and ingest |
| `P0` | `M` | `CLM-S4` | `PARTIAL` | `USER-VM` | USER-REPORTED VM 2026-12-03 PASS; needs post-P11 re-run with vm_after_pull.sh | Run vm_after_pull.sh on VM and ingest |
| `P0` | `M` | `CLM-S6` | `PARTIAL` | `USER-VM` | USER-REPORTED VM: sizes/dirs 100%, p50=4.45us PASS, p95=1277us/p99=2003us/diff=0.209 FAIL; C5 rule pre-registered | Run 3x S6 diagnostics on VM and ingest |
| `P0` | `M` | `CLM-S6c` | `MISSING` | `USER-VM` | Hung pre-P11 (--time-scale 50); P11.2 fix not yet verified on VM | Run vm_after_pull.sh on VM and ingest |
| `P0` | `M` | `CLM-S6e` | `PARTIAL` | `USER-VM` | USER-REPORTED VM 2026-12-03 PASS (2->3); re-verify post-P11 | Run vm_after_pull.sh on VM and ingest |
| `P0` | `M` | `SPEC-ATK` | `MISSING` | `NONE` | RFC1918 guard added; 0 live Linux testbed attack captures executed | Run E3 on VM and ingest via C6 |
| `P0` | `S` | `SPEC-FO` | `PARTIAL` | `UNIT` | Tested in MockBPFBackend; live kernel cfg.shed=1 under flood unmeasured | Run E4 on Linux VM |
| `P0` | `L` | `TITLE-3` | `PARTIAL` | `USER-VM` | Stage S4 attach and S6e drop passed (USER-REPORTED VM 2026-12-03), live ML closed-loop inline run pending | Run scripts/run_all_experiments.sh on VM and ingest via C6 |
| `P0` | `M` | `TITLE-4` | `PARTIAL` | `USER-VM` | S6e dropped static UDP rule (pkts_dropped_verdict 2->3); ML-driven inline drop unmeasured | Run E3/E4 on Linux VM and ingest results |
| `P0` | `S` | `TITLE-6` | `PARTIAL` | `UNIT` | Cgroup profiles S/M/L defined but not yet executed on Linux VM | Run E8 cgroup S/M/L sweep on Linux VM |
| `P1` | `S` | `R1-S10e` | `PARTIAL` | `REAL-offline` | Windows energy ESTIMATE fixed with repeated perf_counter_ns (0.0 eliminated, P14.3); live Linux RAPL/E5/E8 pending | Run E5/E8 on Ubuntu VM |
| `P1` | `S` | `SYN-O5` | `PARTIAL` | `REAL-offline` | Measured on x86 Windows host; live Linux cgroup S/M/L profiles unmeasured | Run E8 cgroup S/M/L sweep on Ubuntu VM |

## Owner: `GUIDE` (4 items)

| Priority | Effort | ID | Verdict | Evidence | Gap | Exact Closing Action / Command |
| --- | --- | --- | --- | --- | --- | --- |
| `P0` | `S` | `SYN-DS2` | `SUPERSEDED-BY-DESIGN` | `NONE` | Direct HTTP link returns UNB HTML landing page (portal-gated); documented in DATA_PROVENANCE.md and SCOPE_CHANGE_MEMO Q4 | Approve substitution waiver in SCOPE_CHANGE_MEMO (Q4) |
| `P0` | `S` | `SYN-DS3` | `SUPERSEDED-BY-DESIGN` | `NONE` | Raw PCAP archive ~28 GB exceeds 10 GB R6 cap and redirects to portal; IoT-23 benign serves offline hard negatives | Approve substitution waiver in SCOPE_CHANGE_MEMO (Q4) |
| `P0` | `S` | `TITLE-2` | `SUPERSEDED-BY-DESIGN` | `NONE` | Emulated via Linux namespaces + systemd cgroups on x86 VM; no physical Raspberry Pi/ARM hardware measured | Submit title options to guide (SCOPE_CHANGE_MEMO Q1) |
| `P0` | `S` | `TITLE-7` | `SUPERSEDED-BY-DESIGN` | `REAL-offline` | Evaluated against unseen-by-the-model attack families (benign-only AE / LOAO), not novel CVE zero-days | Request guide approval of 'Unseen Attacks' wording (Q5) |

## Owner: `USER-INPUT` (1 items)

| Priority | Effort | ID | Verdict | Evidence | Gap | Exact Closing Action / Command |
| --- | --- | --- | --- | --- | --- | --- |
| `P1` | `S` | `R1-S4` | `PARTIAL` | `UNIT` | Source Review-1 .pptx missing from docs/source_documents/ | User to upload original .pptx (TODO_USER) |
