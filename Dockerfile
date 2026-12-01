# syntax=docker/dockerfile:1
# SENTINEL single-container image: the FastAPI service serves the built dashboard.
# Build: docker compose build   (see docker-compose.yml; ports bind to 127.0.0.1 only)

# ---- 1. Dashboard build -------------------------------------------------------
FROM node:25-alpine AS dashboard
WORKDIR /web
COPY apps/dashboard/package.json apps/dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY apps/dashboard/ ./
RUN npm run build

# ---- 2. Runtime ---------------------------------------------------------------
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/services/api:/app/services/detector \
    DATA_DIR=/data \
    LOCAL_IMPORTS_DIR=/app/fixtures/imports
WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-compile -r requirements.txt

RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /data \
    && chown sentinel:sentinel /data

COPY services/api services/api
COPY services/detector services/detector
COPY fixtures/imports fixtures/imports
COPY --from=dashboard /web/dist apps/dashboard/dist

USER sentinel
EXPOSE 8740
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=5 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8740/health', timeout=2).status == 200 else 1)"]

# Serve with the least-privilege app role. Compose runs migrations in a separate
# one-shot container; for a standalone `docker run`, setting MIGRATION_DATABASE_URL
# migrates first (that container then holds owner credentials).
CMD ["sh", "-c", "if [ -n \"${MIGRATION_DATABASE_URL:-}\" ]; then python -m sentinel_api.cli migrate; fi && exec python -m sentinel_api.main"]
