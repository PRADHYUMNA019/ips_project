# Prompt 15 State Tracker (`docs/P15_STATE.md`)

- **Branch:** `p13-complete`
- **Base Commit:** `13d3563` (Prompt 14 complete)
- **Constraint Checks:** `ebpf/ips_engine.c` and `ebpf/xdp_v1.c` untouched; pre-registered S6 thresholds unchanged.

| Task | Status | Commit | Notes |
| --- | --- | --- | --- |
| Task 1 & 4 — `scripts/equivalence_test.sh` (`TS_CAPTURE=ingress_both|legacy`, dual `-Q in`, `capture_meta.json`, 45-conn / 60s loop, `timeout -k 2`) + `benign_iot_generator.py` (`--max-connections`) + `engine.py` (`lan_ifindex`/`wan_ifindex` JSONL metadata) | DONE | `218aee6` | Verified with `test_generator.py` (10/10) + `test_linux_scripts_static.py` (10/10 incl. `bash -n`) |
| Task 2 & 3 — `ips/eval/equivalence.py` (multi-pcap merge, `Decimal` nano-ts fix, duplicate-segment rule, `mismatches.csv`, non-IAT worst-10, one-sided flows, `>1ms` outlier interface/dir log) | DONE | `b20052a` | `ruff`/`ruff format`/`mypy` clean; `test_schema_and_equivalence.py` 11/11 pass |
| Task 5 — Static tests (`test_linux_scripts_static.py`), multi-pcap & forensics unit tests (`test_schema_and_equivalence.py`), + 3 new mutants (`M34–M36` in `mutation_runner.py`) | DONE | `ca9fc0a` | Verified `OLD_ERRORS=8 -> NEW_ERRORS=0`, 12 static + 25 equiv/gen tests pass, `M30,M34-M36` KILLED |
| Task 6 — `docs/S6_DIAGNOSIS.md`, `docs/LINUX_RUNBOOK.md`, `demo/evidence/INDEX.md`, `docs/LINUX_EVIDENCE.md`, `docs/HANDOFF.md`, `scripts/vm_after_pull.sh` | DONE | `e4b3c0d` + *(P15.5)* | All docs updated with exact `USER-REPORTED-VM` `2026-12-20` observations and placeholder templates |
| Task 7 — Full CI verification (`ruff check`, `ruff format --check .`, `mypy`, `check_claims`, `check_netns_refs`, `pytest`, `mutation_runner`), push `p13-complete` | IN PROGRESS | — | Running exact `.github/workflows/ci.yml` sequence + full 37-mutant suite |
