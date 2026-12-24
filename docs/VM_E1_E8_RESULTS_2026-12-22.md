# Live E1-E8 `--quick` run on the VM (`USER-REPORTED-VM`, 2026-12-22)

> **WITHDRAWN IN PART (2026-12-24).** The engine loaded no ONNX model in that run (it looked for a git-ignored model card) and scored with a placeholder at threshold 0.25. The E2, E3 and E6 detection results, all inference and time-to-verdict latencies, the score/AUROC diagnostics and the E8 memory peak below do **not** describe the trained models. The explanations offered for E3 are moot. Kept as a record; see `PREREG_LIVE_DETECTION.md`.

Source: user-pasted `analyze_linux_results.py` output and `manifest.json`, commit `0a6c640`, Ubuntu VM under VirtualBox
(kernel `7.0.0-48-generic`, i5-1235U host CPU), generic (SKB-mode) XDP on veth, `--quick` durations, 12-device lab-emulated
fleet at time-scale 0.02. Nothing below was measured by the authoring sandbox. An earlier run on commit `70f7420` is **not**
valid evidence (engine enforce-mode crash, fixed in `0a6c640`; see `docs/P16_STATE.md`).

## Phase status
E1, E2, E3, E4, E5, E6, E8 = PASS (harness completed and produced its artifacts); E7 = synthetic, excluded from live results.
PASS means the harness ran and produced artifacts, **not** that a target was met.

## Results

| Phase | Result (`USER-REPORTED-VM`) | Reading |
|---|---|---|
| E2 benign fleet, ENFORCE | 1540 evaluated flows, 0 flagged, 0 dropped (95% Wilson upper bound 0.25%); TTV p50/p95 4.1 / 971 ms; inference p50/p95 0.067 / 0.253 ms | No false positives observed on this accelerated lab fleet; not a real-network FPR |
| E3 attacks A1-A5, ENFORCE | **0 flagged, 0 dropped in all five families** (flows: A1 138, A2 15, A3 9, A4 1, A5 30) | **Negative result**: with the frozen model/thresholds the live inline path detected none of these lab-emulated attacks in the quick run. Small samples for A2-A4. Do not tune on this run. |
| E5 throughput | iperf3 28089 Mbit/s detached vs 4472 attached = **84% throughput loss**; ping RTT delta -0.15 ms | Large overhead for generic XDP + engine on veth inside a VM; not representative of native XDP or real hardware |
| E6 netem (OBSERVE) | 35-46 flows per profile, 0 flagged; TTV p50 3.3 ms (clean) -> 190 ms (severe_wan) | Time-to-verdict grows with injected delay, as expected |
| E8 cgroups | **S (30%, 256M): engine did not start** (`could not open bpf map: events, error: Cannot allocate memory`). M (50%, 512M) and L (200%, 1G): started, peak 492 MB, 75-77 flows, inference p50 ~0.07 ms. S512 (30%, 512M, supplementary): 81 flows, throttled 9.5 s, inference p95 0.64 ms | The BCC-based engine needs roughly 0.5 GB under a cgroup cap; profile S as specified is infeasible with BCC. |

## Honest caveats
- E8-S cause is **hypothesis**: BPF maps are charged to the cgroup memory limit; no OOM-kill line was found in `dmesg`.
  The identical ~492 MB peak across M, L and S512 suggests a startup/compile footprint, but `memory.peak` includes page cache.
- E3 detected nothing. Score evidence (`USER-REPORTED-VM`, same run): benign fleet score p50/p95/max = 0.1668 / 0.2106 / 0.2147;
  attack-family score maxima = 0.2150 (A1), 0.2111 (A2), 0.2102 (A3), 0.2097 (A4), 0.2124 (A5); frozen threshold p50 = 0.2500.
  Attack scores overlap the benign range and every score is below the threshold, so this is **not** a near-miss: the model on
  early-flow (k=4/8/16) features does not separate these scripts from benign traffic in this run. Likely reasons are
  **hypotheses, untested**: (a) early checkpoints see mostly the TLS handshake, which these scripts reproduce like benign
  clients; attack behaviour (volume, periodicity) appears later or in flow-rate features; (b) the A1 flood rate (about
  7 connections/s) is below the Tier-0 SYN token-bucket rate (50/s), so Tier-0 never engaged; (c) domain shift between the
  public-data training/calibration and this lab traffic (threshold 0.25 sits above the lab benign maximum 0.2147).
  The threshold is **not** to be lowered using this run (that would be tuning on test data). The analyzer prints an AUROC
  separability diagnostic for the same run; it is not used to set any threshold.
  Measured separability (`USER-REPORTED-VM`, AUROC of attacker-flow max score vs the 1540 benign flows, diagnostic only):
  A1 0.405 (138 flows), A2 0.625 (15), A3 0.470 (9), A4 0.714 (1 flow, not interpretable), A5 0.525 (30). These are close to
  chance (0.5); A1 is slightly *below* chance (attack flows scored a little lower than benign). With 1-30 flows for
  A2-A5 the estimates are very uncertain, so only A1 (138 flows) supports a firm statement: no separation.
- E1 equivalence numbers for this run have not been pasted; S6 remains FAIL per `docs/S6_DIAGNOSIS.md`.
- All numbers: quick run, single VM, one repetition. No confidence statement beyond the Wilson bounds shown.
