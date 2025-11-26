# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:debian AS base

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UPDATE_INTERVAL_HOURS=12

# Install JDK for index signing (jarsigner requires full JDK, not just JRE)
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-21-jdk-headless \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Create venv and install dependencies
COPY requirements.txt ./
RUN uv venv /app/.venv && \
    . /app/.venv/bin/activate && \
    uv pip install -r requirements.txt

# Ensure venv is used for all subsequent commands
ENV PATH="/app/.venv/bin:$PATH" \
    VIRTUAL_ENV="/app/.venv"

# Copy application source
COPY scripts ./scripts
COPY server.py ./
# apps.json and keystore.p12 expected to be mounted or copied separately

EXPOSE 8080

# Non-root optional (commented) -- ensure writable volumes if enabling
# RUN useradd -u 10001 appuser && chown -R appuser /app
# USER appuser

# Healthcheck: ensure index file exists
HEALTHCHECK --interval=5m --timeout=10s --start-period=30s CMD ["python","-c","import os,sys; sys.exit(0 if os.path.exists('repo/index-v1.json') else 1)"]

ENTRYPOINT ["python","server.py"]
