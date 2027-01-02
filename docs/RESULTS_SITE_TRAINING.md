# Site training: result of the pre-registered test (2027-01-02)

**All arms fail.** Rules: `PREREG_SITE_TRAINING.md`. Captures: LIVE-VM, `results/site/` (commit 80004ee, made at 5ac0db2).
Training and scoring were done offline. Full output: `results/site/evaluation.json`.

Flows flagged on the test captures at the 0.01 target (secondary; at the primary 0.001 target detection is lower):

| Arm | benign | flood | slowloris | beacon | exfiltration | bruteforce |
|---|---|---|---|---|---|---|
| frozen v1 | 4812/4814 | 1022/1022 | 45/45 | 62/62 | 3/3 | 90/90 |
| v1, site thresholds | 10/4814 | 3/1022 | 0/45 | 0/62 | 0/3 | 0/90 |
| site-trained autoencoder | 6/4814 | 9/1022 | 2/45 | 0/62 | 1/3 | 0/90 |
| isolation forest | 7/4814 | 3/1022 | 1/45 | 0/62 | 0/3 | 0/90 |
| one-class SVM | 17/4814 | 8/1022 | 44/45 | 0/62 | 3/3 | 1/90 |
| Mahalanobis | 12/4814 | 11/1022 | 18/45 | 0/62 | 1/3 | 0/90 |

Reading:

* Site data removes the false alarms and removes detection with them. The frozen models "catch" every attack only
  because they flag nearly everything.
* One-class SVM catches slowloris (a family of 45 flows) but not flood, beacon or bruteforce, so it fails too.
* At 8 packets the site-trained model ranks flood, slowloris, beacon and bruteforce no better than chance
  (AUROC 0.37 to 0.57), so no threshold would fix those. Slowloris at 16 packets is separable (AUROC 0.96);
  this is a description, not a reason to change the test.
* The expectation was written down in advance. Likely cause, not tested: attacks and devices share one TLS
  library and server.

Nothing is tuned on these captures. A different feature set or model needs new test captures and a new
pre-registration.
