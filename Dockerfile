FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/
WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev

COPY app ./app
COPY docs ./docs
COPY static ./static

ENV PATH="/app/.venv/bin:$PATH"
ENV USE_REDIS_FALLBACK=true
ENV SKIP_REDIS=true
ENV VECTOR_BACKEND=chroma
ENV CHROMA_PERSIST_DIR=/tmp/.chroma
EXPOSE 8000

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
