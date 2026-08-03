FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /worker
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY criteria-packs ./criteria-packs
RUN apt-get update \
    && apt-get install --no-install-recommends -y libexpat1 libfreetype6 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 parser \
    && mkdir -p /worker/input /worker/output \
    && chown -R parser:parser /worker
USER parser
ENTRYPOINT ["python", "-m", "ksecproof.parser_worker"]
