# Live detection, poisoning demo and site calibration

Everything on this page was added after the pre-registration. It is exploratory: show it as a demonstration,
and keep the registered run (`scripts/run_live_detection.py`, adaptation off, frozen models) separate.
Status: the poisoning demo has been run once on the VM (`results/demo_poisoning/20261227T135028Z`).
Site recalibration has not been run.

In the commands, `ENVP` stands for `sudo env "PATH=$PATH"`.

## 1. Detection demo (unchanged, about half a minute)

    sudo env "PATH=$PATH" python3 scripts/demo_live.py --fpr 0.01

## 2. Poisoning demo: unguarded against guarded

Build the known-attack scores once, from the validation split (never the test split):

    python3 scripts/build_canary.py --data /mnt/ips/tqh_c2_d_val.parquet
    sudo env "PATH=$PATH" python3 scripts/demo_poisoning.py --canary results/canary/canary.json

Adjust `/mnt/ips` to where the processed files are. The script sends C2 flows, then many more from the same
host, then the first ones again, once with each adaptation mode.

What the design predicts, to be confirmed on the VM: unguarded raises its threshold and blocks fewer flows in
the last phase; guarded prints a rejection and keeps the threshold. If you see something else, report that.

What it does **not** show: several compromised devices at once (offline study only), or adaptation to
legitimate drift. In the offline drift scenarios the guard accepted no update at all.

## 3. Testbed false positives: recalibrate on your own benign traffic

    sudo env "PATH=$PATH" python3 scripts/run_live_detection.py --quick --only L1      # benign, observe mode
    python3 scripts/calibrate_site.py results/live_detection/<that run>/L1/*_telemetry.jsonl
    sudo env "PATH=$PATH" python3 scripts/run_live_detection.py --quick --model-dir results/models_site
    python3 scripts/analyze_live_detection.py results/live_detection/<the new run>

Judge it on the second run, and read **both** numbers: benign false positives and C2 recall. A threshold high
enough to silence benign traffic can also miss the attacks. Calibration is only safe if no attack was present.

## 4. Matched false-positive comparison

    python3 scripts/compare_matched_fpr.py --processed /mnt/ips

This reads the test split (logged in `TEST_ACCESS.log`). Report it as post-hoc, whichever method wins.
