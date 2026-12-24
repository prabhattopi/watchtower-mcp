FROM python:3.12-slim

# Copy uv binary from the official image (fast, reproducible installs)
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /uvx /bin/

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

# 1. Install runtime dependencies first for Docker layer caching
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# 2. Copy package source and install watchtower-mcp
COPY src ./src
RUN uv sync --frozen --no-dev

# 3. Run as a non-root user with a writable fallback directory for JSON state
RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /app/tmp \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

CMD ["sh", "-c", "exec /app/.venv/bin/uvicorn watchtower.api:app --host 0.0.0.0 --port ${PORT:-8000}"]