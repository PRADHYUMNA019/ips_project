# Site training: does training on the testbed's own traffic fix the live failure?

Fixed before the confirmatory captures are made. Changes after that are listed at the end with their reason.

## Pilot (EXPLORATORY, already seen)

Run on the captures of 20261228T071649Z: train on L1 rep1, calibrate on L1 rep2, test on L1 rep3 and the L3
attacks. Thresholds were partly extrapolated because one capture is too small for the stricter target. Results:
`results/exploratory/site_training_pilot/results.json`. The site-trained model raised few false alarms and
missed the testbed attacks. **The expectation for the confirmatory test is that it fails in the same way.**

## Confirmatory captures

Two separate runs of `run_live_detection.py --only L1 L3`, called `train` and `test`.

| Use | Files |
|---|---|
| Training | `train/L1/rep1` |
| Calibration | `train/L1/rep2`, `train/L1/rep3` |
| False alarms | `test/L1` rep1-3 |
| Detection | `test/L3` |

## Arms

1. `v1`: the frozen models.
2. `v1_site_thresholds`: the frozen models, thresholds recalibrated on the calibration captures.
3. `site_trained`: new autoencoders (seed 42, 50 epochs) from the training capture.
4. Isolation Forest, one-class SVM and Mahalanobis distance on the same features and captures.

All thresholds come from split conformal calibration on the calibration captures (except arm 1). Scores are
computed one flow at a time, as the engine does.

## Criterion (primary target 0.001, secondary 0.01)

An arm passes only if it flags at most 5 % of the benign test flows **and** at least 80 % of the flows of every
attack family with 20 or more flows. Smaller families are reported as counts. AUROC per checkpoint and family
is reported as a description, not as a criterion. No arm, threshold or setting is changed after the test
captures have been scored.

## Why the TQH-C2 replay is not part of the criterion

A model trained on this testbed should treat another network's traffic as unusual. In the pilot it flagged the
replayed benign flows about as often as the replayed C2 flows, so the replay cannot measure detection for it.

## Limits, stated in advance

Synthetic device traffic from one generator; attacks and devices share one TLS library and server, so their
handshakes look alike; virtual network. A pass here would say nothing about physical IoT hardware.

## Changes after the first version

* 2027-01-01, before any confirmatory capture was available: the criterion uses the equal allocation only. The
  optional front-loaded thresholds are left out of the site model where the calibration sample is too small,
  instead of stopping the training.
