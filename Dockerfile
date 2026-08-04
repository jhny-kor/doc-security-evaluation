FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KSECPROOF_TEMPLATE_ROOT=/app/templates \
    KSECPROOF_SCHEMA_ROOT=/app/migrations \
    KSECPROOF_JSON_SCHEMA_ROOT=/app/schemas
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY criteria-packs ./criteria-packs
COPY schemas ./schemas
COPY templates ./templates
COPY migrations ./migrations
COPY scripts ./scripts
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir .
RUN useradd --create-home --uid 10001 ksecproof && mkdir -p /app/var/objects && chown -R ksecproof:ksecproof /app
USER ksecproof
EXPOSE 8000
CMD ["uvicorn", "ksecproof.api:app", "--host", "0.0.0.0", "--port", "8000"]
