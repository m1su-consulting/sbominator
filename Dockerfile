FROM python:3.13-slim

LABEL org.opencontainers.image.title="SBOMinator" \
      org.opencontainers.image.description="Allow/block-list management of dependencies, fed by SBOMs" \
      org.opencontainers.image.vendor="M1SU Consulting" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/m1su-consulting/sbominator"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY sbominator ./sbominator
RUN pip install .

COPY alembic.ini ./
COPY migrations ./migrations

RUN useradd --system --uid 10001 --no-create-home app
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
CMD ["sh", "-c", "alembic upgrade head && python -m sbominator.cli init && exec uvicorn sbominator.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'"]
