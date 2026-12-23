# P16 state — E1–E8 experiment pack rewrite

Branch `p16-experiment-pack` (from `p13-complete` @ 4a93dd6). Labels: UNIT TEST / DRY-RUN only. No new VM measurements.

## Changed
- `scripts/run_all_experiments.sh` — rewritten (schema `ips_linux_experiments_v2`, DRY_RUN support, per-phase cleanup, artifact checks).
- `ips/eval/linux_pack.py` — new parsers (decisions per flow with Wilson CIs, ping/iperf3, cgroup snapshots, attacks, netem).
- `scripts/analyze_linux_results.py` — live summaries; synthetic phases excluded from live pass rate.
- `tests/test_linux_pack.py`, `tests/test_run_all_experiments_static.py` — UNIT TEST regression guards.

## Not done / needs the user's VM
- Live E1–E8 run and ingestion of its results (`docs/VM_RESULTS_INBOX/`).
- S6 timing remains FAIL against the pre-registered criterion; recorded as a limitation, thresholds unchanged.
- Full pytest could not run in the authoring sandbox (no torch); only the files above plus existing Linux-script tests were run.
- Merge to `main` only after VM results and guide sign-off.

## First live run (2026-12-22, USER-REPORTED-VM)
- Run on `70f7420`: E3 telemetry empty because `BCCKernelBackend` lacked `get_verdict` (enforce mode crashed on the real kernel); E8 profile S failed to start; analyzer hit root-owned files. All three fixed in `0a6c640`.
- Re-run on `0a6c640`: all phases produced artifacts; results and caveats in `docs/VM_E1_E8_RESULTS_2026-12-22.md` (E3 = 0 detections is a real negative result, not hidden).
