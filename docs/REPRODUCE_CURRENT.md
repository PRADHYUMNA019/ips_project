# Reproducing the current work

Older guides describe earlier stages. This is the current order.

## Anywhere (no kernel)
```bash
pip install -r requirements.txt
PYTHONPATH=. python3 -m pytest -q
ruff check . && ruff format --check .
python3 audit/check_claims.py && python3 audit/check_paper_claims.py
```

## Ubuntu VM
1. `bash scripts/setup_linux_venv.sh && source .venv/bin/activate`
2. Replay profiles (needs the processed TQH-C2 data): `python3 scripts/export_replay_profiles.py`
3. `bash scripts/run_items_1_2.sh` (enforcement leakage, then training and test captures; allow about 1.5-2 hours)
4. `python3 scripts/check_site_captures.py results/site/train/L1/rep2_events.jsonl results/site/train/L1/rep3_events.jsonl`
5. Train and evaluate as in `docs/PREREG_SITE_TRAINING.md`.
6. Demo: `sudo env "PATH=$PATH" python3 scripts/demo_live.py --preflight`, then without `--preflight`.

## Common problems
- `results/site already exists`: move it away so runs are not mixed.
- `bcc` not found: the virtual environment must see system packages (the setup script does this).
- A run stops: keep the folder, copy the last 30 lines, do not edit results.
