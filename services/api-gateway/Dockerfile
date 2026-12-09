# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.12.10@sha256:2bb3ebca0a796a155094a27773d290c4b074572e6107f171d88d086682fd2500 AS uvbin

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy
WORKDIR /app
COPY --from=uvbin /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev
COPY config ./config
COPY fixtures ./fixtures
RUN groupadd --system secanod && useradd --system --gid secanod --home /app secanod
USER secanod
ENV PATH="/app/.venv/bin:$PATH" \
    SECANOD_GW_CONFIG=/app/config/poc.yaml
EXPOSE 8000
CMD ["python", "-m", "secanod_api_gateway", "--host", "0.0.0.0", "--port", "8000"]
