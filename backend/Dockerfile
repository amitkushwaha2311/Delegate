FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    DELEGATE_X_KEYSTORE_DIR=/data/keys

WORKDIR /app

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /app/requirements.txt

COPY backend/alembic.ini /app/alembic.ini
COPY backend/alembic /app/alembic
COPY backend/delegate_x /app/delegate_x

RUN addgroup --system delegatex \
    && adduser --system --ingroup delegatex delegatex \
    && mkdir -p /data/keys \
    && chown -R delegatex:delegatex /app /data/keys

USER delegatex

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.getenv('PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)" || exit 1

CMD ["sh", "-c", "alembic upgrade head && exec uvicorn delegate_x.api:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers"]
