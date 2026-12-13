# ==============================================================================
# HawkEye-AI production dashboard
# Cloud Computing & Cyber Security SOC Platform
# ==============================================================================
FROM node:24-slim AS frontend
WORKDIR /web
COPY dashboard/web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/web/ ./
RUN npm run build

FROM python:3.12-slim AS base

# Set environment variables for Python in container
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Install system dependencies (curl for container healthcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libgomp1 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root SOC analyst user (Cloud Security Best Practice: Principle of Least Privilege)
RUN groupadd -g 10001 socgroup && \
    useradd -u 10001 -g socgroup -s /bin/bash -m socuser

WORKDIR /app
RUN install -d -o socuser -g socgroup /app/.review

# Copy dependency requirements first to leverage Docker layer caching
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY dashboard/requirements.txt /app/dashboard/requirements.txt
RUN pip install --no-cache-dir -r dashboard/requirements.txt

# Copy application source code
COPY --chown=socuser:socgroup . /app

COPY --from=frontend /web/dist /app/dashboard/web/dist

# Switch to non-root user
USER socuser

# Expose dashboard SOC dashboard port
EXPOSE 8501

# Container Healthcheck for Kubernetes / Docker Swarm
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8501/_stcore/health || exit 1

CMD ["python", "-m", "uvicorn", "dashboard.api:app", "--host", "0.0.0.0", "--port", "8501"]
