# Live detection results

git `9550cd32b724609ea89d2ce786cab6d95cf53dc4` (modified tracked files: 0), kernel 7.0.0-48-generic, 20261228T071649Z

Phase status: L1=PASS, L2=PASS, L3=PASS, L4=PASS, L5=PASS, L6=FAIL
Rates are flows flagged / flows, with 95% Wilson intervals. Repetitions share inputs and are not pooled.

## L1 benign fleet rep1 (models=manifest xdp=native-or-driver placeholder_scores=0)
flows scored: 1528
- false positives alpha_0.001: 1524/1528 = 99.7% [99.3, 99.9]
- false positives alpha_0.01: 1528/1528 = 100.0% [99.7, 100.0]
- Tier-2 alerts on benign traffic: 12

## L1 benign fleet rep2 (models=manifest xdp=native-or-driver placeholder_scores=0)
flows scored: 1638
- false positives alpha_0.001: 1634/1638 = 99.8% [99.4, 99.9]
- false positives alpha_0.01: 1638/1638 = 100.0% [99.8, 100.0]
- Tier-2 alerts on benign traffic: 12

## L1 benign fleet rep3 (models=manifest xdp=native-or-driver placeholder_scores=0)
flows scored: 1669
- false positives alpha_0.001: 1664/1669 = 99.7% [99.3, 99.9]
- false positives alpha_0.01: 1669/1669 = 100.0% [99.8, 100.0]
- Tier-2 alerts on benign traffic: 12

## L2 replay rep1 (models=manifest xdp=native-or-driver placeholder_scores=0) - VALID
- fidelity: coverage 1.000, exact sizes/directions 0.977, IAT error p50/p95 0.597039/4.383334300000007 ms
- transfers completed: 400/400
- scored by checkpoint (diagnostic, not a pass/fail rule): K4 397/397, K8 397/397, K16 282/282

| alpha_0.001 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 147/200 = 73.5% [67.0, 79.1] | 148/200 = 74.0% [67.5, 79.6] | 149/200 = 74.5% [68.0, 80.0] |
| benign_fpr | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] |

live/offline agreement: 399/400 = 99.8% [98.6, 100.0]

| alpha_0.01 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 190/200 = 95.0% [91.0, 97.3] | 191/200 = 95.5% [91.7, 97.6] | 191/200 = 95.5% [91.7, 97.6] |
| benign_fpr | 2/200 = 1.0% [0.3, 3.6] | 1/200 = 0.5% [0.1, 2.8] | 1/200 = 0.5% [0.1, 2.8] |

live/offline agreement: 398/400 = 99.5% [98.2, 99.9]

## L2 replay rep2 (models=manifest xdp=native-or-driver placeholder_scores=0) - VALID
- fidelity: coverage 1.000, exact sizes/directions 0.992, IAT error p50/p95 0.5197130000000003/2.881464800000003 ms
- transfers completed: 400/400
- scored by checkpoint (diagnostic, not a pass/fail rule): K4 397/397, K8 397/397, K16 282/282

| alpha_0.001 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 148/200 = 74.0% [67.5, 79.6] | 148/200 = 74.0% [67.5, 79.6] | 149/200 = 74.5% [68.0, 80.0] |
| benign_fpr | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] |

live/offline agreement: 400/400 = 100.0% [99.0, 100.0]

| alpha_0.01 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 191/200 = 95.5% [91.7, 97.6] | 191/200 = 95.5% [91.7, 97.6] | 191/200 = 95.5% [91.7, 97.6] |
| benign_fpr | 1/200 = 0.5% [0.1, 2.8] | 1/200 = 0.5% [0.1, 2.8] | 1/200 = 0.5% [0.1, 2.8] |

live/offline agreement: 400/400 = 100.0% [99.0, 100.0]

## L2 replay rep3 (models=manifest xdp=native-or-driver placeholder_scores=0) - VALID
- fidelity: coverage 1.000, exact sizes/directions 1.000, IAT error p50/p95 0.44249499999999997/2.6856184999996913 ms
- transfers completed: 400/400
- scored by checkpoint (diagnostic, not a pass/fail rule): K4 397/397, K8 396/397, K16 282/282

| alpha_0.001 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 148/200 = 74.0% [67.5, 79.6] | 148/200 = 74.0% [67.5, 79.6] | 149/200 = 74.5% [68.0, 80.0] |
| benign_fpr | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] |

live/offline agreement: 400/400 = 100.0% [99.0, 100.0]

| alpha_0.01 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 190/200 = 95.0% [91.0, 97.3] | 191/200 = 95.5% [91.7, 97.6] | 191/200 = 95.5% [91.7, 97.6] |
| benign_fpr | 1/200 = 0.5% [0.1, 2.8] | 1/200 = 0.5% [0.1, 2.8] | 1/200 = 0.5% [0.1, 2.8] |

live/offline agreement: 399/400 = 99.8% [98.6, 100.0]

## L2 replay enforce (models=manifest xdp=native-or-driver placeholder_scores=0) - VALID
- fidelity: coverage 1.000, exact sizes/directions 0.997, IAT error p50/p95 0.502849/2.873940500000077 ms
- transfers completed: 333/400
- scored by checkpoint (diagnostic, not a pass/fail rule): K4 397/397, K8 397/397, K16 216/216

| alpha_0.001 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 148/200 = 74.0% [67.5, 79.6] | 148/200 = 74.0% [67.5, 79.6] | 149/200 = 74.5% [68.0, 80.0] |
| benign_fpr | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] | 0/200 = 0.0% [0.0, 1.9] |

live/offline agreement: 400/400 = 100.0% [99.0, 100.0]

| alpha_0.01 | live | offline (as sent) | offline (original) |
|---|---|---|---|
| c2_recall | 190/200 = 95.0% [91.0, 97.3] | 191/200 = 95.5% [91.7, 97.6] | 191/200 = 95.5% [91.7, 97.6] |
| benign_fpr | 1/200 = 0.5% [0.1, 2.8] | 1/200 = 0.5% [0.1, 2.8] | 1/200 = 0.5% [0.1, 2.8] |

live/offline agreement: 399/400 = 99.8% [98.6, 100.0]

## L3 attack scripts
| run | flows | flagged (0.001) | flagged (0.01) | Tier-2 alerts |
|---|---|---|---|---|
| rep1_a1_flood | 270 | 25/270 = 9.3% [6.4, 13.3] | 270/270 = 100.0% [98.6, 100.0] | 1 |
| rep1_a2_slowloris | 15 | 15/15 = 100.0% [79.6, 100.0] | 15/15 = 100.0% [79.6, 100.0] | 1 |
| rep1_a3_c2_beacon | 22 | 22/22 = 100.0% [85.1, 100.0] | 22/22 = 100.0% [85.1, 100.0] | 1 |
| rep1_a4_exfiltration | 1 | 1/1 = 100.0% [20.7, 100.0] | 1/1 = 100.0% [20.7, 100.0] | 0 |
| rep1_a5_bruteforce | 30 | 3/30 = 10.0% [3.5, 25.6] | 30/30 = 100.0% [88.6, 100.0] | 1 |
| rep2_a1_flood | 268 | 24/268 = 9.0% [6.1, 13.0] | 268/268 = 100.0% [98.6, 100.0] | 1 |
| rep2_a2_slowloris | 15 | 15/15 = 100.0% [79.6, 100.0] | 15/15 = 100.0% [79.6, 100.0] | 1 |
| rep2_a3_c2_beacon | 23 | 23/23 = 100.0% [85.7, 100.0] | 23/23 = 100.0% [85.7, 100.0] | 1 |
| rep2_a4_exfiltration | 1 | 1/1 = 100.0% [20.7, 100.0] | 1/1 = 100.0% [20.7, 100.0] | 0 |
| rep2_a5_bruteforce | 30 | 4/30 = 13.3% [5.3, 29.7] | 30/30 = 100.0% [88.6, 100.0] | 1 |
| rep3_a1_flood | 273 | 25/273 = 9.2% [6.3, 13.2] | 273/273 = 100.0% [98.6, 100.0] | 1 |
| rep3_a2_slowloris | 15 | 15/15 = 100.0% [79.6, 100.0] | 15/15 = 100.0% [79.6, 100.0] | 1 |
| rep3_a3_c2_beacon | 24 | 24/24 = 100.0% [86.2, 100.0] | 24/24 = 100.0% [86.2, 100.0] | 1 |
| rep3_a4_exfiltration | 1 | 1/1 = 100.0% [20.7, 100.0] | 1/1 = 100.0% [20.7, 100.0] | 0 |
| rep3_a5_bruteforce | 30 | 4/30 = 13.3% [5.3, 29.7] | 30/30 = 100.0% [88.6, 100.0] | 1 |

## L4 Tier-0 flood
- rep1: packets dropped by Tier-0 558, bystander 19/20 = 95.0% [76.4, 99.1], PASS
- rep2: packets dropped by Tier-0 1194, bystander 20/20 = 100.0% [83.9, 100.0], PASS
- rep3: packets dropped by Tier-0 1857, bystander 20/20 = 100.0% [83.9, 100.0], PASS

## L5 slow beacon (Tier-2, alert only)
- rep1: beacon pair alerted = True
- rep2: beacon pair alerted = True
- rep3: beacon pair alerted = True

## L6 throughput and RTT
| condition | Mbit/s per rep | mean ping ms per rep |
|---|---|---|
| detached | 3276, 3053, n/a | 0.068, 0.062, n/a |
| xdp_pass | 2526, n/a, n/a | 0.085, n/a, n/a |
| engine | 3720, n/a, n/a | 0.764, n/a, n/a |

## Kernel-to-verdict latency, ms (diagnostic)
From the event's last packet timestamp until the verdict step finished. no_write rows enforce nothing.

| run | K | action | n | mean | p50 | p95 | p99 | max | missing |
|---|---|---|---|---|---|---|---|---|---|
| L1 rep1 | 4 | no_write | 1528 | 5.98 | 1.07 | 22.31 | 78.84 | 770.93 | 0 |
| L1 rep1 | 8 | no_write | 1528 | 6.62 | 0.82 | 24.17 | 84.68 | 770.14 | 0 |
| L1 rep1 | 16 | no_write | 1499 | 6.70 | 1.04 | 26.20 | 99.19 | 663.41 | 0 |
| L1 rep2 | 4 | no_write | 1638 | 3.44 | 0.94 | 19.91 | 49.84 | 113.37 | 0 |
| L1 rep2 | 8 | no_write | 1636 | 2.87 | 0.69 | 17.99 | 40.67 | 109.82 | 0 |
| L1 rep2 | 16 | no_write | 1610 | 2.70 | 0.93 | 14.42 | 35.84 | 93.42 | 0 |
| L1 rep3 | 4 | no_write | 1669 | 2.78 | 0.87 | 11.11 | 41.17 | 215.32 | 0 |
| L1 rep3 | 8 | no_write | 1669 | 2.78 | 0.63 | 11.18 | 56.18 | 282.70 | 0 |
| L1 rep3 | 16 | no_write | 1644 | 2.49 | 0.87 | 6.15 | 40.51 | 153.91 | 0 |
| L2 rep1 | 4 | no_write | 397 | 1.56 | 0.85 | 6.48 | 12.22 | 19.01 | 0 |
| L2 rep1 | 8 | no_write | 397 | 1.12 | 0.69 | 4.08 | 6.56 | 11.52 | 0 |
| L2 rep1 | 16 | no_write | 282 | 1.84 | 0.87 | 6.56 | 14.64 | 50.78 | 0 |
| L2 rep2 | 4 | no_write | 397 | 0.90 | 0.77 | 1.58 | 4.18 | 8.38 | 0 |
| L2 rep2 | 8 | no_write | 397 | 0.74 | 0.56 | 1.23 | 6.34 | 11.69 | 0 |
| L2 rep2 | 16 | no_write | 282 | 0.90 | 0.70 | 1.73 | 4.38 | 7.50 | 0 |
| L2 rep3 | 4 | no_write | 397 | 0.86 | 0.77 | 1.39 | 3.26 | 6.53 | 0 |
| L2 rep3 | 8 | no_write | 396 | 0.68 | 0.55 | 1.23 | 2.79 | 10.26 | 0 |
| L2 rep3 | 16 | no_write | 282 | 0.79 | 0.70 | 1.52 | 2.08 | 3.54 | 0 |
| L2 enforce | 4 | no_write | 397 | 0.85 | 0.81 | 1.32 | 1.61 | 5.72 | 0 |
| L2 enforce | 8 | map_write | 85 | 0.63 | 0.58 | 1.04 | 1.75 | 1.86 | 0 |
| L2 enforce | 8 | no_write | 312 | 0.69 | 0.59 | 1.20 | 1.96 | 6.20 | 0 |
| L2 enforce | 16 | map_write | 216 | 0.89 | 0.77 | 1.54 | 2.20 | 12.09 | 0 |
| L3 rep1_a1_flood | 4 | no_write | 270 | 1.06 | 0.80 | 2.18 | 6.16 | 8.72 | 0 |
| L3 rep1_a1_flood | 8 | no_write | 25 | 1.22 | 0.95 | 3.36 | 5.57 | 6.13 | 0 |
| L3 rep1_a2_slowloris | 4 | no_write | 15 | 0.62 | 0.55 | 0.98 | 1.30 | 1.37 | 0 |
| L3 rep1_a2_slowloris | 8 | no_write | 15 | 0.77 | 0.73 | 1.56 | 2.34 | 2.53 | 0 |
| L3 rep1_a2_slowloris | 16 | no_write | 15 | 6.09 | 6.61 | 8.35 | 8.49 | 8.52 | 0 |
| L3 rep1_a3_c2_beacon | 4 | no_write | 22 | 0.90 | 0.80 | 1.42 | 1.63 | 1.68 | 0 |
| L3 rep1_a3_c2_beacon | 8 | no_write | 22 | 0.88 | 0.70 | 2.61 | 2.74 | 2.75 | 0 |
| L3 rep1_a4_exfiltration | 4 | no_write | 1 | 0.84 | 0.84 | 0.84 | 0.84 | 0.84 | 0 |
| L3 rep1_a4_exfiltration | 8 | no_write | 1 | 0.24 | 0.24 | 0.24 | 0.24 | 0.24 | 0 |
| L3 rep1_a4_exfiltration | 16 | no_write | 1 | 0.69 | 0.69 | 0.69 | 0.69 | 0.69 | 0 |
| L3 rep1_a5_bruteforce | 4 | no_write | 30 | 1.01 | 0.91 | 1.75 | 2.12 | 2.26 | 0 |
| L3 rep1_a5_bruteforce | 8 | no_write | 3 | 0.68 | 0.64 | 0.82 | 0.83 | 0.84 | 0 |
| L3 rep2_a1_flood | 4 | no_write | 268 | 1.00 | 0.79 | 2.21 | 4.46 | 6.13 | 0 |
| L3 rep2_a1_flood | 8 | no_write | 24 | 1.13 | 0.92 | 2.92 | 3.25 | 3.28 | 0 |
| L3 rep2_a2_slowloris | 4 | no_write | 15 | 0.68 | 0.58 | 1.32 | 1.32 | 1.32 | 0 |
| L3 rep2_a2_slowloris | 8 | no_write | 15 | 0.70 | 0.66 | 1.12 | 1.37 | 1.43 | 0 |
| L3 rep2_a2_slowloris | 16 | no_write | 15 | 3.93 | 3.89 | 4.84 | 5.61 | 5.81 | 0 |
| L3 rep2_a3_c2_beacon | 4 | no_write | 23 | 0.99 | 0.90 | 1.56 | 2.15 | 2.31 | 0 |
| L3 rep2_a3_c2_beacon | 8 | no_write | 23 | 0.71 | 0.67 | 1.34 | 1.41 | 1.42 | 0 |
| L3 rep2_a4_exfiltration | 4 | no_write | 1 | 2.06 | 2.06 | 2.06 | 2.06 | 2.06 | 0 |
| L3 rep2_a4_exfiltration | 8 | no_write | 1 | 0.78 | 0.78 | 0.78 | 0.78 | 0.78 | 0 |
| L3 rep2_a4_exfiltration | 16 | no_write | 1 | 0.94 | 0.94 | 0.94 | 0.94 | 0.94 | 0 |
| L3 rep2_a5_bruteforce | 4 | no_write | 30 | 0.88 | 0.81 | 1.34 | 1.62 | 1.72 | 0 |
| L3 rep2_a5_bruteforce | 8 | no_write | 4 | 1.15 | 1.03 | 1.77 | 1.85 | 1.87 | 0 |
| L3 rep3_a1_flood | 4 | no_write | 273 | 1.12 | 0.85 | 2.18 | 7.63 | 9.23 | 0 |
| L3 rep3_a1_flood | 8 | no_write | 25 | 1.66 | 1.12 | 5.65 | 6.42 | 6.64 | 0 |
| L3 rep3_a2_slowloris | 4 | no_write | 15 | 0.68 | 0.59 | 1.06 | 1.31 | 1.37 | 0 |
| L3 rep3_a2_slowloris | 8 | no_write | 15 | 0.80 | 0.73 | 1.39 | 1.56 | 1.60 | 0 |
| L3 rep3_a2_slowloris | 16 | no_write | 15 | 3.64 | 3.35 | 4.93 | 5.12 | 5.17 | 0 |
| L3 rep3_a3_c2_beacon | 4 | no_write | 24 | 1.28 | 0.98 | 1.95 | 5.95 | 7.12 | 0 |
| L3 rep3_a3_c2_beacon | 8 | no_write | 24 | 1.09 | 0.64 | 3.87 | 6.97 | 7.77 | 0 |
| L3 rep3_a4_exfiltration | 4 | no_write | 1 | 1.17 | 1.17 | 1.17 | 1.17 | 1.17 | 0 |
| L3 rep3_a4_exfiltration | 8 | no_write | 1 | 0.71 | 0.71 | 0.71 | 0.71 | 0.71 | 0 |
| L3 rep3_a4_exfiltration | 16 | no_write | 1 | 0.85 | 0.85 | 0.85 | 0.85 | 0.85 | 0 |
| L3 rep3_a5_bruteforce | 4 | no_write | 30 | 1.71 | 0.94 | 2.21 | 15.24 | 20.55 | 0 |
| L3 rep3_a5_bruteforce | 8 | no_write | 4 | 1.31 | 1.16 | 1.82 | 1.91 | 1.94 | 0 |
| L4 rep1 | 4 | no_write | 907 | 10.71 | 6.50 | 30.55 | 68.62 | 254.80 | 0 |
| L4 rep1 | 8 | no_write | 89 | 9.10 | 4.05 | 24.55 | 43.27 | 63.80 | 0 |
| L4 rep2 | 4 | no_write | 597 | 7.53 | 4.46 | 22.07 | 30.04 | 47.72 | 0 |
| L4 rep2 | 8 | no_write | 53 | 6.77 | 5.89 | 17.26 | 25.45 | 28.48 | 0 |
| L4 rep3 | 4 | no_write | 163 | 3.02 | 1.32 | 12.24 | 26.67 | 31.48 | 0 |
| L4 rep3 | 8 | no_write | 36 | 1.73 | 0.91 | 6.83 | 8.94 | 9.19 | 0 |
| L5 rep1 | 4 | no_write | 14 | 1.38 | 0.90 | 3.34 | 6.09 | 6.77 | 0 |
| L5 rep1 | 8 | no_write | 14 | 0.86 | 0.58 | 2.59 | 2.89 | 2.96 | 0 |
| L5 rep2 | 4 | no_write | 14 | 1.23 | 1.07 | 2.36 | 2.60 | 2.66 | 0 |
| L5 rep2 | 8 | no_write | 14 | 1.12 | 0.80 | 2.84 | 3.42 | 3.56 | 0 |
| L5 rep3 | 4 | no_write | 14 | 1.06 | 1.04 | 1.39 | 1.55 | 1.59 | 0 |
| L5 rep3 | 8 | no_write | 14 | 0.69 | 0.51 | 1.75 | 2.20 | 2.31 | 0 |
