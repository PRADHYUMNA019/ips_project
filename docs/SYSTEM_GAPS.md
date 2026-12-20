# System Hardening Gaps Inventory (`docs/SYSTEM_GAPS.md`)

> **Prompt 13 C2**: Inventory of every operational/robustness capability finishable on Windows (zero Linux kernel needed), mapped to exact code, unit test, and mutant (`M1..M34`).

| Capability | Status | Implementation | Verification (Test / Mutant) |
| --- | --- | --- | --- |
| Fail-open watchdog (`cfg.shed = 1` on lag > 500 ms / drops > 100/s) | `DONE (V1 mock)` | `ips/engine/engine.py` | `tests/test_engine_closed_loop.py`, `tests/test_phase5_gaps_p10.py` |
| User-space event deduplication LRU `(flow_key, first_ts_ns, ckpt_idx)` | `DONE (V1)` | `ips/engine/engine.py` | `tests/test_phase5_gaps_p10.py` (`dedup_skipped_count`) |
| Schema-version mismatch refusal (`SchemaVersionMismatchError`) | `DONE (V1)` | `ips/engine/engine.py` | `tests/test_phase5_gaps_p10.py`, `M18` |
| Monotonic verdict TTL expiry (`DROP=60s`, `BYPASS=300s`) | `DONE (V1 mock)` | `ips/engine/engine.py` | `tests/test_engine_closed_loop.py`, `M13`, `M24` |
| Tier-0 SYN token bucket & Track B `THROTTLE` token bucket | `DONE (V1)` | `ips/engine/engine.py`, `ips/synopsis_track/policy.py` | `test_bugfixes_p10.py`, `test_trackb.py`, `M33` |
| `SlowC2Tracker` benign host-pair FP baseline (`CV <= 0.35`, `>=8` conns) | `DONE (REAL-offline)` | `demo/audit_tqh_c2_real.py`, `demo/run_phase5_studies_p10.py` | `0/157` TQH benign, `11/21` IoT-23 periodic benign (`docs/RESULTS_OFFLINE.md`) |
| Config validation & error messages | `DONE (V1)` | `ips/engine/schema.py` | `tests/test_schema_and_equivalence.py` |
| JSONL structured logs & `--metrics` export | `DONE (V1)` | `ips/engine/engine.py`, `ips/synopsis_track/policy.py` | `demo/evidence/real/engine_phase5_metrics.jsonl`, `tests/test_trackb.py` |
| Model hot-swap / rollback & `--dry-run` (no root/BCC) | `DONE (V1)` | `ips/drift/guard.py` (threshold rollback), `ips/engine/engine.py::run_cli` (`--dry-run`, `--metrics`) | `python -m ips.engine --dry-run` (verified JSON OK without root/BCC) |
| Graceful XDP detach | `CODE WRITTEN (V2)` | `ips/engine/engine.py` (`atexit` / `SIGTERM`), `scripts/xdp_selftest.sh` | `USER-REPORTED VM S4` PASS; E4 re-verifies |
