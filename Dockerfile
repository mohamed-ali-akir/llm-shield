# Stage 1: build React + TypeScript + Tailwind frontend
FROM node:22-slim AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Minimal Python 3.12 runtime (no torch, datasets, or training scripts)
FROM python:3.12-slim AS runtime
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend

COPY backend/pyproject.toml backend/requirements.lock ./backend/
# Pinned, hash-checked dependencies (regenerate: see docs/EXPLOITATION.md), then the package itself.
RUN pip install --no-cache-dir --require-hashes -r ./backend/requirements.lock
COPY backend/llm_shield ./backend/llm_shield
RUN pip install --no-cache-dir --no-deps ./backend

COPY config ./config
COPY reports ./reports
# The injection classifier is a release asset: download it and check its pinned SHA-256.
COPY scripts/fetch_model.py ./scripts/fetch_model.py
RUN python scripts/fetch_model.py --dest /app/models
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

# Keep code, config, and models read-only for appuser; only /app/data is writable.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/data \
    && chown -R root:root /app \
    && chmod -R a+rX,a-w /app/backend /app/config /app/models /app/frontend /app/reports \
    && chown -R appuser:appuser /app/data

USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

# One worker (WEB_CONCURRENCY raises it): for N workers see docs/EXPLOITATION.md, "Workers uvicorn".
CMD ["uvicorn", "--factory", "llm_shield.main:create_app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
