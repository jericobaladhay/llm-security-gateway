FROM python:3.12-slim

# Install uv from its official image
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0

WORKDIR /app

# Install dependencies first so Docker can cache this layer
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

# Then copy the source code and install the project itself
COPY src ./src
RUN uv sync --frozen --no-dev

# Run as a non-root user, a basic container security practice
RUN useradd --create-home appuser && mkdir /data && chown appuser /data
USER appuser

ENV PATH="/app/.venv/bin:$PATH" \
    AUDIT_DB_PATH=/data/audit.db

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

CMD ["uvicorn", "llm_security_gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]