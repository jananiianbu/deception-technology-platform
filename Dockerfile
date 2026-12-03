# Multi-stage Dockerfile for Deception Technology Platform
# Stage 1: Build React + Vite + Recharts Frontend
FROM node:20-alpine AS frontend-builder
WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Python FastAPI + Scikit-learn + Live Deception Engine
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SERVER_HOST=0.0.0.0 \
    SERVER_PORT=8000 \
    ENABLE_LIVE_LISTENERS=true \
    SSH_HONEYPOT_HOST=0.0.0.0 \
    SSH_HONEYPOT_PORT=2222 \
    HTTP_HONEYPOT_HOST=0.0.0.0 \
    HTTP_HONEYPOT_PORT=8888

WORKDIR /app

# Install system libs for psycopg2 / reportlab
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY backend/ /app/
COPY --from=frontend-builder /frontend/dist /app/frontend_dist

RUN mkdir -p /app/honeyfiles_vault /app/ml_artifacts

EXPOSE 8000 2222 8888

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8000/api/health || exit 1

CMD ["python", "launcher.py", "--no-browser", "--host", "0.0.0.0", "--port", "8000"]
