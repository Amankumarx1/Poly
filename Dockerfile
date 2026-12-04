FROM python:3.11-slim

# System setup
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=5000 \
    FLASK_ENV=production

WORKDIR /app

# Create non-root runtime user
RUN groupadd --system poly && useradd --system --gid poly --create-home poly

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY . .

# Ensure data and log directories exist with non-root ownership
RUN mkdir -p /app/logs /app/backups && chown -R poly:poly /app

USER poly

# Expose web port
EXPOSE 5000

# Container healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/health')" || exit 1

# Launch with Gunicorn + gevent async workers so hundreds of concurrent SSE streams never block
CMD ["sh", "-c", "exec gunicorn --worker-class gevent --workers ${GUNICORN_WORKERS:-2} --worker-connections ${GUNICORN_CONNECTIONS:-500} --timeout 180 --bind 0.0.0.0:${PORT:-5000} wsgi:app"]
