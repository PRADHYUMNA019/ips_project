# Pre-registration: live detection tests (written 2026-12-24, before any run with the trained models)

## Why
Until commit `d34788f` the live engine never loaded the trained autoencoders. It looked for the git-ignored
`models/model_card.json`, found none and scored with the built-in placeholder at threshold 0.25. The live detection,
false-positive and inference-latency numbers of 2026-12-22 therefore do not describe the model. No score from the
trained models has been observed on the testbed at the time of writing.

## Frozen inputs
| file | SHA-256 |
|---|---|
| `ae_ckpt_k16_int8.onnx` | `35f84bfe6d2679a33bc69bbf5a9c8292c55da80066788be76d2a7cb52c86352c` |
| `ae_ckpt_k4_int8.onnx` | `9c2311f1189d3df10ea85c29b73fb32c95d189ccad09a95cc85e66c94addab0c` |
| `ae_ckpt_k8_int8.onnx` | `1957fae69548dc01966901d8bfbcbd33df4d466cd6958da2bf1325e3fe290749` |
| `manifest.json` | `df31aee4e81a901b7a9988e25d56da427474a5c32030d036e14c40dad7dce6e4` |

- Thresholds: primary `tau_equal_1e3` (configured target FPR 0.001); secondary `tau_equal_1e2` (0.01), applied to the
  same logged scores. A flow is flagged if any checkpoint it reaches exceeds that checkpoint's threshold.
- Tier-2: alert only, 8 connections, CV <= 0.35, spectral 3.5.
- Replay sample: 200 C2 + 200 benign flows from the held-out TQH-C2 D test split, seed 20261224. Payload sizes are
  capped at 1448 bytes and gaps at 30 s; offline scores are reported both with and without these changes.
- 3 repetitions. No model, threshold, sample or parameter changes after the first full run. A rerun is allowed only
  for a harness error, and the failed run is kept and reported.

## Tests and how each is judged
| id | what | judged by |
|---|---|---|
| L1 | 12-device benign fleet, observe | flow false-positive rate (both thresholds), Tier-2 false alerts. Reported, no pass mark |
| L2 | replay of held-out flows, observe x3, enforce x1 | C2 recall and benign FPR, live vs offline on the same flows |
| L3 | attack scripts A1-A5, observe | flows flagged per family. Reported, no pass mark |
| L4 | Tier-0 SYN flood (32 workers) | PASS if the kernel drops flood packets and >= 95 % of 20 bystander connections succeed |
| L5 | one TLS connection every 15 s, 10 % jitter, 200 s | does Tier-2 alert on the pair |
| L6 | iperf3 + ping: detached, XDP_PASS, engine | reported; separates generic-XDP cost from engine cost |

**L2 validity gate:** at least 95 % of flows with 4 or more packets produce a kernel event, and at least 95 % of those
match the sent sizes and directions exactly, the engine must report the frozen models, and Tier-0 must have dropped nothing\n(the replay client starts at most 20 connections per second). An invalid repetition supports no detection claim.

**L2 success statement (primary threshold):** the live path reproduces the offline result if live/offline agreement is
at least 0.95 in all 3 repetitions. Detection is only described as working if live C2 recall is at least 0.80 and live
benign FPR at most 0.05 in all 3 repetitions. Otherwise the result is reported as it is.

## Changes before the first full run
- 2026-12-26: replay concurrency raised from 4 to 16 flows to shorten L2. Recorded gaps, sample, thresholds, pacing
  (20 new connections per second) and the validity gate are unchanged. Only a `--quick` run had been started.
- 2026-12-26: reverted to 4. In `--quick` observe runs the exact size/direction fraction was 0.9933 with 4 (partial run,
  299 flows) and 0.9496 with 16 (397 flows, below the 0.95 gate).
- 2026-12-26: before the first full run, L1 shortened from 300 s to 120 s and each L3 attack from 90 s to 45 s per
  repetition, to save time. Both phases are report-only (no pass mark). Three repetitions are kept.
- 2026-12-26 (branch `p17-review-fixes`): kernel ring buffer reduced from 65536 pages to 16 pages (64 KiB), verdict now
  written before the raw-event log, TLS server handshake moved off the accept loop. Runs made with and without these
  changes are reported separately, never pooled.

## Added diagnostics (no change to pass/fail rules)

- The analyzer also reports scored flows per checkpoint (L2) and kernel-to-verdict latency. Both are descriptive; the validity gate and success criteria above are unchanged.

## Engine changes on branch `p18-engine-fixes` (2026-12-26)
- The kernel checkpoint index selects the model; the watchdog no longer keeps a stale lag; decision history is bounded.
- The L2 validity gate additionally requires a model decision for at least 95 % of eligible flows (stricter).
- Runs from commits with and without these changes are reported separately, never pooled.

## What these tests cannot show
- Replay reproduces sizes, directions and timing over plain TCP, not the original TLS stacks or a real network.
- The replayed flows come from the same public testbed family as the training data: within-domain, not zero-day in the wild.
- L4 and L5 test rule-based mechanisms, not the autoencoder.
- Flows with fewer than 4 payload packets are never scored and count as not detected.
- Everything runs on veth interfaces in a VM. The attach mode is recorded from the engine log.

## Speed changes on branch `p19-performance`

- `scripts/demo_live.py` is a short demonstration and is never evidence: it picks a few flows by replay time.

- Run changes, made before any completed full run: L2 sends each flow only up to the last checkpoint it reaches (4, 8
  or 16 packets), so every packet any model reads is still sent with its recorded size, direction and gap. Longer
  flows start first. `--quick` replays 80 of the 400 flows. The fixed engine waits (1 s and 3 s) became a ready
  signal plus 0.2 s, and a final ring-buffer drain plus 0.5 s. Concurrency, pacing, sample, repetitions, phase
  durations and pass rules are unchanged. These runs are reported separately from other branches.

- Faster feature building, event decoding and analysis. Outputs were compared with `p18-engine-fixes` and matched; no threshold, model, eBPF or replay setting changed.
- L2 analysis adds `evidence_complete` (at least 0.95 scored at every checkpoint). It is descriptive and does not change `valid`.
- The Linux experiment pack now counts a flow per connection (5-tuple plus first packet time), not per 5-tuple.

- 2027-01-02: `--concurrency` added to shorten L2 for rehearsals. The default stays 4. The value is in the run
  manifest, and runs at different values are reported separately, never pooled.
