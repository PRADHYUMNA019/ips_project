# Novelty verdict (2026-12-30)

## Verdict

**No novelty claim is established today.** The project is a working, honestly measured integration. Its individual
parts have close prior work, and the results that would separate it from that work are not there yet.

| Idea | Closest work known to us | Evidence in this repository | Verdict |
|---|---|---|---|
| Early-packet checkpoints in XDP | Bernaille et al. 2006; Bachl et al. 2021; A-THENA (arXiv 2604.21623) | Live verdicts on one VM; k=4 flagged nothing in the live replay | Incremental |
| Unsupervised autoencoder + calibrated threshold for IoT | Kitsune 2018; ConFID (Internet of Things, 2026) | Offline results on one C2 family; live C2 recall below the registered 80 % | Not new |
| Poisoning-aware threshold adaptation | ANTIDOTE 2009; SPOT/DSPOT 2017 | Blocks a demonstrated poisoning case; accepts no legitimate update offline | Incremental, incomplete |
| Site-specific training and qualification before enforcing | standard practice in anomaly detection | Pilot: local benign flags fall, local attacks are missed | Not shown to work |
| Receiver-counted prevented bytes | evaluation method rather than a mechanism | Tool built, not yet measured | Could be a reporting contribution |
| The combination of all of the above | HorusEye 2023; eBPF/ML gateway blockers (2026) | Partly verified | Narrow; do not claim "first" |

ConFID, A-THENA and the 2026 gateway blocker were seen in search summaries on 2026-12-30 and have **not been read in
full**. Read them before citing them, and add them to `paper/references.bib` only after checking the identifiers.

## What would change the verdict

1. A site-trained model that passes the pre-registered gate on fresh captures (benign <= 5 %, every attack family
   with at least 20 flows >= 80 %), including a second benign workload it has not seen.
2. Measured prevented bytes in enforce mode, with a matched observe control.
3. A second C2 family.
4. For adaptive intervention timing: a pre-registered policy that beats "confidence only" and "load only" on test
   data it was not chosen on.

If 1 fails again, that is still a result: it shows that lowering false alarms by local calibration or training can
remove detection. State it that way and claim an empirical study, not a new detector.

## Wording that is safe now

"An integrated eBPF/XDP and INT8 autoencoder prototype, with a pre-registered evaluation that reports where
detection, adaptation and site transfer fail."
