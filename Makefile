# Makefile — ips_project Linux/POSIX build, test, audit, and evaluation targets (Prompt 10 §3.1).
# Windows users without GNU make should run the equivalent PowerShell scripts under scripts/*.ps1.

PYTHON ?= python3
DATA ?= results/smoke/smoke_train_sess.csv
TEST_DATA ?= results/smoke/smoke_quick_test.csv

.PHONY: setup test test-all audit demo smoke real-offline reproduce-offline paper clean \
        topo topo-down certs data-audit features train eval-offline eval-system reproduce

setup:
	$(PYTHON) -m pip install --upgrade pip
	@if [ "$$(uname -s 2>/dev/null)" = "Linux" ] || $(PYTHON) -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 14) else 1)"; then \
		$(PYTHON) -m pip install --only-binary=:all: -r requirements-linux.txt; \
	else \
		$(PYTHON) -m pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt; \
	fi

test:
	OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) -m pytest -q

test-all:
	sudo OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) -m pytest tests/ -v --tb=short

audit:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m mypy ips datasets audit demo --ignore-missing-imports --explicit-package-bases
	$(PYTHON) audit/check_netns_refs.py
	$(PYTHON) audit/check_canonical_key.py
	$(PYTHON) audit/check_claims.py
	$(PYTHON) audit/check_rtm.py

demo:
	OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) demo/run_smoke_pipeline.py --fast

smoke:
	OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) demo/run_smoke_pipeline.py --check-determinism

real-offline:
	OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) demo/run_real_offline_p10.py

reproduce-offline:
	OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) -m ips.reproduce_offline --real

paper:
	$(PYTHON) paper/fill_numbers.py

topo:
	sudo bash scripts/topology.sh create

topo-down:
	sudo bash scripts/topology.sh teardown

certs:
	bash scripts/gen_certs.sh

data-audit:
	$(PYTHON) datasets/audit_pcap.py datasets/raw --out docs/DATA_CARD.md

features:
	@echo "Extracting features from pcaps..."
	$(PYTHON) -c "import os, glob; [os.system(f'$(PYTHON) ips/offline/pcap_to_flows.py {p} --out {p}.csv') for p in glob.glob('results/**/*.pcap', recursive=True)]"

train:
	OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) ips/models/train.py --data $(DATA)

eval-offline:
	OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 $(PYTHON) ips/models/eval_offline.py --test-data $(TEST_DATA) --card models/model_card.json

eval-system:
	$(PYTHON) ips/eval/harness.py

reproduce:
	$(PYTHON) ips/eval/reproduce.py

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .mypy_cache .ruff_cache build dist *.egg-info results/zig_cache
