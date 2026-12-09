FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY schemas ./schemas
COPY config ./config

RUN pip install --no-cache-dir .

USER nobody
ENTRYPOINT ["secanod-xai"]
CMD ["--help"]
