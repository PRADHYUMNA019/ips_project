# Enforcement leakage: how much gets through before a drop takes effect

Fixed before the first run. Changes after that are listed at the end with their reason.

## Question

In enforce mode, what share of a flow's payload bytes reaches the other side, and how much of it is lost to
the delay between the checkpoint and the DROP entry?

## What was already known (REAL run 20261228T071649Z, not part of this test)

148 of 397 replayed flows got a DROP verdict and 81 of them still completed. Every one of those 81 had no
packet left to send, because the replay cut each flow at the last checkpoint it reached. So that run could not
measure what a drop prevents.

## Setup

* Flows: the same `results/replay/profiles.json` (200 C2 and 200 benign from the TQH-C2 D test split).
* Every recorded packet is sent (`--full-window`). Models, thresholds and eBPF code are unchanged.
* One observe pass (control), then 3 enforce passes, with the engine's default thresholds.
* The receiving application on each side counts the payload bytes it gets. The engine stays attached until
  every server connection has ended, so late retransmissions cannot slip through.

## Measures (C2 and benign reported separately, each pass on its own)

1. `delivered_share`: bytes received / bytes in the profiles.
2. For flows with a DROP at checkpoint k: `after_bytes`, the profile bytes in packets after packet k, and
   `after_delivered`, the part of them that still arrived. `stopped_share` = 1 - after_delivered / after_bytes.
3. Number of dropped flows with at least one packet left, and how many of those leaked at least one byte.
4. Kernel-to-verdict time of the DROP decisions, next to the recorded gap before packet k+1.

## Validity gate

The control pass must deliver every byte on at least 95 % of flows. Otherwise the run is not used.

## Limits, stated in advance

The dataset keeps only the first 16 packets of a flow. Nothing here says what happens after packet 16; a flow
dropped at checkpoint 16 therefore has nothing left to stop. Delivered bytes are payload bytes in a virtual
testbed. There is no pass or fail threshold: this is a measurement.

## Changes after the first version

* 2026-12-30, before any result was available: the summary also reports the two directions separately and counts
  dropped flows that stayed open longer than the 60 s DROP entry. Measures and data are unchanged.
* 2026-12-30, before any result was available: the validity gate is stricter. A run is used only if all four
  passes exist, every selected flow has a client record, every server connection that started also ended, each
  enforce pass has at least one engine decision, and no `ERROR.txt` was written.
* 2027-01-01, before any result was available: a run is also rejected for duplicate server records, a flow the
  client calls complete with no server record, or a profiles file that differs from the run's. Added measure:
  prevented share = 1 - delivered bytes in enforce / delivered bytes in control, per class and pass.
* 2027-01-02, after a 40-flow smoke check and before any full-run result: flows are replayed 16 at a time instead of 4,
  only to shorten the run. Each flow keeps its recorded gaps and the measures are unchanged, but the engine and
  the VM carry more concurrent flows, which can affect the kernel-to-verdict time. The value is in the manifest.
  The first full run (started 20270102T075915Z at 4) was stopped before it finished and is not used.
  Known risk, noted 2027-01-02 during the run: on 2026-12-26 a live detection replay at 16 matched sent sizes and
  directions on 0.9496 of flows, against 0.9933 at 4. The enforcement measures do not check this, so the result
  is reported with this caveat.
* 2027-01-02: the default is back to 4. A full run at 4 is the main result; the run at 16 is kept and reported beside it.
