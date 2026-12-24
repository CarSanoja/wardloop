FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 wardloop \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin wardloop

WORKDIR /app

COPY pyproject.toml LICENSE NOTICE README.md ./
COPY src ./src

RUN pip install --no-deps . \
    && mkdir -p /var/lib/wardloop \
    && chown -R wardloop:wardloop /app /var/lib/wardloop

USER wardloop

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)"

ENTRYPOINT ["wardloop"]
CMD ["arena", "--host", "0.0.0.0", "--port", "8787", "--db", "/var/lib/wardloop/ledger.db"]
