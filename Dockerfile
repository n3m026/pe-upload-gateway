# syntax=docker/dockerfile:1
# Hardened runtime for the PE upload gateway.
#   * base image pinned by digest (python:3.12-slim-bookworm)
#   * dependencies pinned by requirements.txt, installed in a build stage
#   * runtime: non-root uid 10001, no pip, no compiler, no model baked in
# The model is mounted read-only at /app/models (see docker-compose.yml).

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
RUN python -m venv /opt/venv
COPY requirements.txt ./
RUN /opt/venv/bin/pip install -r requirements.txt
COPY pyproject.toml ./
COPY src ./src
# --no-deps: runtime deps come only from the lock (xgboost-cpu stands in for xgboost).
RUN /opt/venv/bin/pip install --no-deps . \
 && /opt/venv/bin/pip uninstall -y pip

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
# libgomp1: OpenMP runtime used by xgboost. pip is removed from the image entirely.
# `upgrade` applies Debian security fixes released after the pinned base digest
# (Trivy found fixable HIGH CVEs in libpam/zlib/libzstd otherwise). Trade-off: the
# image is patched at build time rather than byte-for-byte reproducible.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip \
 && groupadd --system --gid 10001 pegate \
 && useradd --system --uid 10001 --gid pegate --no-create-home --shell /usr/sbin/nologin pegate \
 && mkdir -p /app/models /app/data /app/quarantine \
 && chown pegate:pegate /app/data /app/quarantine \
 && chmod 0700 /app/data /app/quarantine
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PEGATE_MODELS_DIR=/app/models \
    PEGATE_DB=/app/data/scans.sqlite3 \
    PEGATE_QUARANTINE_DIR=/app/quarantine
WORKDIR /app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status != 200)"]
CMD ["uvicorn", "--factory", "pegate.gateway:create_app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
