FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md requirements.lock ./
COPY src ./src
COPY corpus ./corpus
COPY examples/assessment ./examples/assessment
COPY docs/evidence ./docs/evidence
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
    && pip install --no-cache-dir --no-deps .

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"
# Binding beyond loopback needs KNG_API_TOKEN (>= 16 chars): docker run -e KNG_API_TOKEN=...
CMD ["keynonce-guard", "serve", "--host", "0.0.0.0", "--port", "8000"]

