# CPU-only Python reproducibility image for ips_project (Prompt 10 §3.2)
# Scope: V1 Python unit/property tests, static analysis, and offline/smoke pipelines ONLY.
# Does NOT load or execute the Linux XDP/eBPF fast path (no kernel headers/BCC/privileged netns).
# Build status on Windows 11 development host: NOT BUILT HERE (Docker not installed on host).

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMP_NUM_THREADS=4 \
    MKL_NUM_THREADS=4 \
    IPS_DATA_ROOT=/data/ips_data

WORKDIR /workspace

COPY requirements.txt requirements-dev.txt constraints.txt pyproject.toml ./

RUN python -m pip install --no-cache-dir --upgrade pip && \
    python -m pip install --no-cache-dir -r requirements.txt -r requirements-dev.txt -c constraints.txt

COPY . .

CMD ["sh", "-c", "python audit/check_claims.py && python -m pytest -q && python demo/run_smoke_pipeline.py --fast"]
