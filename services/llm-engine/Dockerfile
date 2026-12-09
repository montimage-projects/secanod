# syntax=docker/dockerfile:1
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY schemas ./schemas
COPY profiles ./profiles
RUN pip install --no-cache-dir ".[kafka]"

USER nobody
ENTRYPOINT ["secanod-llm-engine"]
CMD ["consume"]
