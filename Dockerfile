FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

RUN groupadd --gid 10001 wardloop \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin wardloop

WORKDIR /app

COPY LICENSE NOTICE README.md ./
COPY src ./src

RUN mkdir -p /var/lib/wardloop \
    && chown -R wardloop:wardloop /app /var/lib/wardloop

USER wardloop

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)"

ENTRYPOINT ["python3", "-m", "wardloop"]
CMD ["arena", "--host", "0.0.0.0", "--port", "8787", "--db", "/var/lib/wardloop/ledger.db"]
