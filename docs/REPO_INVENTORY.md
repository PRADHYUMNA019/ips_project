# Repository Inventory & Hygiene Map (`docs/REPO_INVENTORY.md`)

> **Prompt 13 D4**: Maps top-level directories, notes generated/gitignored files, and documents duplicate/retired paths without deleting evidence.

| Path | Role | Tracked? | Notes |
| --- | --- | --- | --- |
| `ebpf/` | Kernel XDP C programs (`ips_engine.c`, `xdp_v1.c`, `generated_constants.h`, static `stubs/`) | Yes | Frozen (zero `.c` edits in Prompt 13) |
| `ips/` | Track A Python core (`features`, `models`, `drift`, `engine`, `eval`, `offline`, `reproduce_offline.py`) | Yes | Shared feature code (`FEATURE_SCHEMA_VERSION = 2`) |
| `ips/synopsis_track/` | Track B synopsis-complete evaluation (6 models, fusion, `ALLOW`/`THROTTLE`/`BLOCK`, drift, simulator) | Yes | Added in Prompt 13 `B2/B3` |
| `datasets/` | Adapters & resumable SHA-256 downloaders (`download_trackb.py`, `download_tqh_c2_win.py`, etc.) | Yes | Raw downloads live on `D:\ips_data\` (gitignored) |
| `traffic/` | Benign IoT generator + `attacks/a1..a5` (RFC1918 guard `_safety_guard.py`) | Yes | Testbed-only; isolated namespaces |
| `scripts/` | Linux bash (`verify_linux.sh`, `run_all_experiments.sh`, `vm_after_pull.sh`) + Windows `.ps1` + `ingest_vm_results.py` | Yes | All `.sh` LF + `100755` |
| `audit/` | `check_claims`, `check_netns_refs`, `check_rtm`, `gen_remaining_work`, `check_paper_claims`, `check_numbers_traceable`, `mutation_runner` (`34` mutants) | Yes | `audit/mutation_results.md` gitignored (regenerated) |
| `demo/evidence/` | Real Track A (`real/`), Track A C1 (`real/final_offline/`), Track B (`track_b/`), smoke (`smoke/`), logs | Yes (CSVs/JSONs) | Smoke PNGs watermarked; `logs/*.log` mostly gitignored |
| `paper/` | `main.template.{md,tex}`, `fill_numbers.py`, `build_paper_pdf.py`, `references.bib` (`37/37`), `main.pdf`, `abstract_onepage.pdf` | Yes | `paper/results_linux.json` generated after VM run |
| `report/` | `build_project_report.py`, `ProjectReport.docx`, `gantt_plan_vs_actual.png` | Yes | Contains clearly marked Amrita template placeholders |
| `review/` | Marp slides `REVIEW_SLIDES.md`, `review_slides.pptx`, `SPEAKING_SCRIPT.md`, `VIVA_QA.md` | Yes | Updated in `D3` |
| `docs/` | Specs, RTM, protocols, scope memo, evidence, provenance, run guides, handoff | Yes | See `README.md` index |
| `results/` | Ephemeral run outputs (gitignored except `results/real/TEST_ACCESS.log`) | Mostly ignored | Regenerate via `reproduce_offline` / `run_trackb` / `smoke` |
