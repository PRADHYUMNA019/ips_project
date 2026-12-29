# Controlled ablation: rules fixed before the run

Written 2026-12-29, before `scripts/run_controlled_ablation.py` was run on real data.

**Status: exploratory.** The TQH-C2 test split was already read by earlier experiments, so this is not a
first-look test. It replaces the causal reading of `results_ablation.csv`, whose arms differed in more than
one setting.

## Question
What does each of two design choices change when nothing else changes?

| Variant | Difference from `full` |
|---|---|
| `full` | none: valid-length mask on, log inter-arrival features scaled |
| `no_mask` | mask off in training and scoring |
| `raw_iat` | log inter-arrival features not divided by 7 (std: 3); values clipped at 1.5 stay clipped |

## Held identical across variants
Training, validation and calibration flows (those reaching packet k), test flows, architecture, optimizer,
learning rate, batch size, maximum epochs (50), early stopping, seeds 42-46, INT8 export, threshold method.

## Reporting rule
For each k and metric, take `variant - full` per seed. Report a direction only if all 5 seeds have the same
sign; otherwise report "no consistent effect". Seed spread covers training randomness only, not sampling of
captures. No setting is changed after seeing test results.

## Known by construction (seen in the synthetic check, before any real run)
Every flow used to train, validate and calibrate at checkpoint k has at least k payload packets, so the mask is
all ones on those flows and `no_mask` trains the same model as `full`. On the `reach_k` test subset the two are
therefore identical. The mask can only matter for test flows shorter than k (the `all_flows` subset).
