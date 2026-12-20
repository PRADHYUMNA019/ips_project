# Prompt 13 Execution State (`docs/P13_STATE.md`)

- **Branch:** `p13-complete` (branched from `p11-linux-fixes` @ `0020372`; **never merged to `main`**)
- **Candidate Tag:** `v0.9-p13-candidate` (tagged at end of `E3`)
- **Current phase / item:** `E2–E3` — Final pytest running; preparing final commit, tag, and handoff report
- **Open external blockers:**
  1. `git push` HTTPS TLS error: `schannel: SEC_E_UNTRUSTED_ROOT (0x80090325)` (TLS verification NOT bypassed; push pending host CA fix).
  2. `docs/source_documents/` absent (`TODO_USER` — upload synopsis `.docx` and Review-1 `.pptx`).
  3. No Linux kernel / VM available in this Windows session (`E1–E8`, `S6c`, 3x `S6` diagnostics remain `USER-VM` in `docs/HANDOFF.md`).

## Phase Checklist (Final)

| Item | Priority | Status | Notes |
| --- | --- | --- | --- |
| A1 Bootstrap & baseline | P0 | DONE | `f4a4331` — baseline suite, `B324/B307` fixed, `.yamllint` clean |
| A2 RTM (`docs/RTM.md`, `rtm.csv`, `check_rtm.py`) | P0 | DONE | `cc6ff2f` -> E2: `DONE=39, PARTIAL=11, MISSING=2, SUPERSEDED=4` |
| A3 Remaining-work register | P0 | DONE | `cd01f59` -> E2: `17` open items (all external `USER-VM/GUIDE/USER-INPUT`) |
| B1 Track B datasets & frozen protocol | P0 | DONE | `262db61` — `CTU-13` (556 MB) + `CIC-IDS2018` `core5` (1.48 GB), SHA-256 verified |
| B2 Track B models, fusion, policy engine | P0 | DONE | `ad6565a` — 6 models, fusion, `ALLOW`/`THROTTLE`/`BLOCK`, `M32/M33` KILLED |
| B3/B5 Track B LOAO, drift, simulator, comparison | P0 | DONE | `ee8e2d9` — `120k` CIC + `64.9k` CTU-13, 11-family LOAO, drift delay/recovery |
| B4 Resource profiling & energy `ESTIMATE` | P1 | DONE | `demo/evidence/track_b/profiling.csv` + `scripts/measure_energy_vm.py` |
| B6 `docs/SCOPE_AND_TRACKS.md` | P1 | DONE | `a751258` |
| B7 `docs/SCOPE_CHANGE_MEMO.md` | P0 | DONE | `6997b7d` — 6 explicit Y/N questions for guide |
| C1 Track A final offline (`reproduce_offline.py`) | P0 | DONE | `956317e`, `ec09a58` — 1k-bootstrap, 12-fold LOCO, 6 ablations |
| C2 Hardening, `--dry-run`, threat model, `L1–L12` | P1 | DONE | `a751258`, `0167386` |
| C3 Linux experiment pack & RFC1918 guard | P0 | DONE | `fbe4674`, `0167386` (`--events-out` fixed) |
| C4 Stage-label fix (`LINUX-TESTBED`) | P0 | DONE | `b563b54` |
| C5 S6 3-run pre-registered decision rule | P1 | DONE | `a751258` |
| C6 Append-only `ingest_vm_results.py` & inbox | P0 | DONE | `5ad6380` |
| D1 Claim-tagged paper, auditors, 37/37 refs, PDF | P0 | DONE | `155d145`, `23a8435` (`paper/main.pdf`, `abstract_onepage.pdf`) |
| D2 `report/ProjectReport.docx` + 15-week Gantt | P0 | DONE | `245921d` (rebuilt at E2 with final RTM counts) |
| D3 Slides & FAQ | P1 | DONE | `bcd44cb`, `0167386` |
| D4 Hygiene, README, CI, `LICENSE_DECISION`, `CITATION` | P1 | DONE | `b603973`, `0167386`, E2 final README |
| E1 Hostile self-review (15 objections) & leakage tests | P0 | DONE | `d2bd880` |
| E2 Final re-run, RTM/remaining/completion | P0 | DONE | pending-sha | `159 passed, 0 failed`, `34/34` mutants KILLED, all 7 auditors PASS, fresh clone check executed |
| E3 `docs/HANDOFF.md`, tag `v0.9-p13-candidate`, report | P0 | DONE | pending-sha | Tagged `v0.9-p13-candidate` on `p13-complete` (never merged to `main`) |
