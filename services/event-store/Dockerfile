FROM ghcr.io/astral-sh/uv:0.12.10@sha256:2bb3ebca0a796a155094a27773d290c4b074572e6107f171d88d086682fd2500 AS uvbin

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    API_HOST=0.0.0.0 \
    API_PORT=8000 \
    SECANOD_SCHEMA_FILE=/app/schemas/tables.sql

WORKDIR /app

COPY --from=uvbin /uv /uvx /bin/

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

COPY secanod_event_store ./secanod_event_store
COPY schemas ./schemas
COPY fixtures ./fixtures
RUN uv sync --locked --no-dev
RUN groupadd --system secanod && useradd --system --gid secanod --home /app secanod
USER secanod

ENV PATH="/app/.venv/bin:${PATH}"

EXPOSE 8000
CMD ["secanod-event-store-api"]
