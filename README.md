# Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks

> **Scope note (evaluation):** All inline gateway measurements are designed for an emulated resource-constrained Linux gateway (network namespaces + `veth`/bridge + cgroups; XDP in generic mode; no physical embedded hardware). On `2026-12-03` (`USER-REPORTED VM`, Ubuntu `7.0.0-38-generic`), stage-level XDP attach (`S4`) and verdict-map drop (`S6e`) passed (`V2`), whereas `S6` matched `sizes`/`dirs` (`100%`) but **FAILED pre-registered timing tail targets**, `S6c` awaits re-run, and **end-to-end live Linux ML detection/throughput/attack experiments have NOT run (`docs/LINUX_EVIDENCE.md`; honest weighted completion `68.0%` in `docs/COMPLETION_STATUS.md`)**. Title wording is pending guide approval (`TITLE_DECISION_PENDING`, see `docs/SCOPE_CHANGE_MEMO.md`).

## Dual-Track Overview (`docs/SCOPE_AND_TRACKS.md`)

- **Track A (Core Inline Systems Prototype — `ebpf/ips_engine.c`, `ips/`, `ips/reproduce_offline.py`):** eBPF/XDP fast path (`SCHEMA_VERSION = 4`, progressive checkpoints `k = 4, 8, 16`, canonical LRU flow tracking, TTL `BYPASS`/`DROP`, fail-open shedding) + `INT8` ONNX autoencoders (`FEATURE_SCHEMA_VERSION = 2`), EVT/split-conformal tails, `G1–G4` poisoning-aware drift guard, and `SlowC2Tracker`. Evaluated offline on `TQH-C2 v1.2.0 Testbed D` (1 C2 family Merlin, `11,046` flows) + `IoT-23` benign (`1,447` flows).
- **Track B (Synopsis-Complete Offline Evaluation — `ips/synopsis_track/run_trackb.py`):** Delivers the approved synopsis/Review-1 promises (`RandomForest`, `LinearSVC`, `HoeffdingTree`, `SmallNN_INT8`, `IsolationForest`, `Autoencoder_INT8`, validation-fitted risk fusion, `ALLOW`/`THROTTLE`/`BLOCK` token-bucket policy engine, 11-family LOAO unseen-class evaluation, `ADWIN`/`PageHinkley` drift delay/recovery, deterministic simulator). *Track B CSV results are NOT evidence about the eBPF/XDP fast path.*

## Honest Status Summary

| Component | Status | Verification Class & Evidence |
| --- | --- | --- |
| Track A offline (`TQH-C2 D`, `IoT-23`, C1) | ✅ Verified | `REAL-offline`: 1k-bootstrap CIs, 12-fold LOCO-CV (`0.9929–0.9994`), 6 ablations (`docs/RESULTS_TRACKA_FINAL.md`) |
| Track B offline (`CIC-IDS2018` `120k`, `CTU-13` `64.9k`) | ✅ Verified | `REAL-offline / SIMULATED`: Fused `F1=0.9161/0.9574`, 11-family LOAO, drift delay/recovery (`docs/RESULTS_TRACKB.md`) |
| Audits, tests & mutation suite | ✅ Verified | `UNIT (V1)`: `34/34` mutants KILLED, `ruff`/`mypy`/`vulture`/`yamllint`/`pip-audit -r` clean, `37/37` verified refs |
| Paper, Report & Slides | ✅ Draft built (`17` VM cells PENDING) | `paper/main.pdf`, `paper/abstract_onepage.pdf`, `report/ProjectReport.docx`, `review/review_slides.pptx` |
| Kernel fast path (`S4` & `S6e`) | ⚠️ Stage-level PASS (`USER-VM`) | `USER-REPORTED VM` (`2026-12-03`, pre-P11); `S2/S3/S8b` reclassified `LINUX-TESTBED`; `S6c` awaits re-run |
| Kernel-vs-offline equivalence (`S6`) | ⚠️ Partial **FAIL** | `USER-REPORTED VM`: `sizes/dirs=100%`, `p50=4.45 us`, **FAIL `p95=1277 us` / `diff=0.209`** (`docs/EQUIVALENCE_ANALYSIS.md`) |
| Live Linux ML testbed (`E1–E8`) | ❌ Pending User VM (`0%`) | `NEEDS-LINUX`: run `scripts/run_all_experiments.sh` (`docs/LINUX_RUN_GUIDE.md`, `docs/HANDOFF.md`) |

## Quick Start

### Windows PowerShell (V1 tests, audits, offline reproduction — no Linux needed)
```powershell
python -m pytest -q
python audit/check_claims.py
python audit/check_rtm.py
python audit/check_paper_claims.py
python audit/check_numbers_traceable.py
python -m ips.engine --dry-run
python -m ips.reproduce_offline --smoke
```

### Linux Ubuntu VM (22.04/24.04/26.04, no WSL2 — see `docs/LINUX_RUN_GUIDE.md`)
```bash
bash scripts/setup_linux_venv.sh && source .venv/bin/activate
sudo .venv/bin/python scripts/linux_preflight.py
sudo env "PATH=$PATH" bash scripts/vm_after_pull.sh
sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --quick
```

## Key Documents & Repo Map

- **Handoff & Decisions:** [`docs/HANDOFF.md`](docs/HANDOFF.md) · [`docs/SCOPE_CHANGE_MEMO.md`](docs/SCOPE_CHANGE_MEMO.md) · [`docs/TITLE_DECISION.md`](docs/TITLE_DECISION.md) · [`LICENSE_DECISION.md`](LICENSE_DECISION.md) · [`docs/REPO_INVENTORY.md`](docs/REPO_INVENTORY.md)
- **Traceability & Honesty:** [`docs/RTM.md`](docs/RTM.md) · [`docs/REMAINING_WORK.md`](docs/REMAINING_WORK.md) · [`docs/COMPLETION_STATUS.md`](docs/COMPLETION_STATUS.md) · [`docs/SELF_REVIEW.md`](docs/SELF_REVIEW.md) · [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) · [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- **Results & Provenance:** [`docs/RESULTS_TRACKA_FINAL.md`](docs/RESULTS_TRACKA_FINAL.md) · [`docs/RESULTS_TRACKB.md`](docs/RESULTS_TRACKB.md) · [`docs/DATA_PROVENANCE.md`](docs/DATA_PROVENANCE.md) · [`docs/LINUX_EVIDENCE.md`](docs/LINUX_EVIDENCE.md) · [`docs/LINUX_RUN_GUIDE.md`](docs/LINUX_RUN_GUIDE.md)
- **Deliverables:** [`paper/main.pdf`](paper/main.pdf) · [`paper/abstract_onepage.pdf`](paper/abstract_onepage.pdf) · [`report/ProjectReport.docx`](report/ProjectReport.docx) · [`review/review_slides.pptx`](review/review_slides.pptx)

Code license options are documented in [`LICENSE_DECISION.md`](LICENSE_DECISION.md) (current root `LICENSE` is MIT). Datasets remain under their upstream licences.
