# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY demo/ ./demo/

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app"

WORKDIR /app

RUN groupadd --gid 10001 wguard \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home wguard \
    && mkdir -p /data \
    && chown -R wguard:wguard /data /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=wguard:wguard src/ ./src/
COPY --chown=wguard:wguard demo/ ./demo/
COPY --chown=wguard:wguard docker/wguard.docker.yaml /app/wguard.yaml

USER wguard

EXPOSE 8081

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/health', timeout=2).read()"

CMD ["wguard", "start", "--config", "/app/wguard.yaml", "--host", "0.0.0.0", "--port", "8081"]
