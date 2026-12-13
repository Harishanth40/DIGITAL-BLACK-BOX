# Digital Black Box — Production Public Cloud Container Image (Free-Tier Ready)
# Runs strictly in APP_MODE=cloud_public as a non-root user with zero local SQLite state.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_MODE=cloud_public \
    PUBLIC_SIGNUP_ENABLED=false \
    BILLING_ENFORCEMENT_MODE=beta_grandfather \
    BILLING_ENVIRONMENT=production \
    RAZORPAY_TEST_MODE_ENABLED=false \
    RAZORPAY_LIVE_MODE_ENABLED=false \
    BILLING_EMERGENCY_KILL_SWITCH=false \
    FORCE_HTTPS=1 \
    TRUST_PROXY_COUNT=1 \
    APP_RATE_LIMIT_ENABLED=1 \
    FLASK_DEBUG=0 \
    BLACKBOX_CLOUD_SYNC_ENABLED=0 \
    PORT=10000

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /app/requirements.txt

COPY app.py wsgi.py database.py analyzer.py monitor.py /app/
COPY cloud /app/cloud
COPY agent /app/agent
COPY installer /app/installer
COPY templates /app/templates
COPY static /app/static

RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 10000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"10000\")}/healthz', timeout=4)"

CMD ["sh", "-c", "gunicorn wsgi:application --workers 2 --threads 4 --timeout 60 --access-logfile - --error-logfile - --bind 0.0.0.0:${PORT:-10000}"]
