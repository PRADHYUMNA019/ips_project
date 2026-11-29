# Contributing Guidelines (`CONTRIBUTING.md`)

## 1. Branch & Honesty Rules
- Never commit directly to or merge unverified experimental branches into `main`.
- Preserve the exact working title across `README.md`, `docs/spec.md`, and `docs/PAPER_OUTLINE.md` (`TITLE_DECISION_PENDING`).
- Label every new artefact honestly: `REAL PUBLIC DATA`, `SYNTHETIC SMOKE`, `UNIT TEST`, `STATIC ANALYSIS`, or `CI (Linux runner)`. Never present synthetic smoke outputs as empirical results.
- Pre-register real-data experiments in `docs/EXPERIMENT_PLAN.md` and commit before accessing any test split; read test splits exclusively via `ips.data.build_splits.load_test_split` so accesses are logged in `TEST_ACCESS.log`.
- Never commit raw pcaps, large binary datasets, or private TLS keys (`.gitignore` enforces this).

## 2. Required Verification Before Every Commit
Run on Windows (`.\scripts\audit.ps1` and `.\scripts\test.ps1`) or Linux (`make audit && make test`):

```powershell
python -m ruff check .
python -m ruff format --check .
python -m mypy ips datasets audit demo --ignore-missing-imports --explicit-package-bases
python audit/check_claims.py
python -m pytest -q
```

For bug fixes, write a failing regression test first (`RED`), implement the fix (`GREEN`), and log the defect in `docs/KNOWN_ISSUES.md`.
