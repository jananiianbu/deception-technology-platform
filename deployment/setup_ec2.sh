#!/usr/bin/env bash
# Docker-Free AWS EC2 Provisioning Script (Ubuntu 24.04 / 22.04 LTS)
set -euo pipefail

APP_DIR="/opt/deception-platform"

echo "[1/6] Installing system packages (Python, PostgreSQL, Nginx, Suricata, Zeek dependencies)..."
sudo apt-get update -y
sudo apt-get install -y python3 python3-venv python3-pip postgresql postgresql-contrib nginx git curl suricata

echo "[2/6] Installing Node.js 20 LTS for React production build..."
if ! command -v node >/dev/null 2>&1; then
  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
  sudo apt-get install -y nodejs
fi

echo "[3/6] Setting up PostgreSQL database..."
sudo -u postgres psql -tc "SELECT 1 FROM pg_roles WHERE rolname='deception_user'" | grep -q 1 || \
  sudo -u postgres psql -c "CREATE USER deception_user WITH PASSWORD 'ChangeMeStrongPass123!';"
sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='deception_db'" | grep -q 1 || \
  sudo -u postgres psql -c "CREATE DATABASE deception_db OWNER deception_user;"

echo "[4/6] Configuring Python FastAPI backend (Docker-free venv)..."
cd "$APP_DIR/backend"
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo "[5/6] Building React frontend static bundle..."
cd "$APP_DIR/frontend"
npm ci
npm run build

echo "[6/6] Enabling Systemd service & Nginx reverse proxy..."
sudo cp "$APP_DIR/deployment/systemd_deception_api.service" /etc/systemd/system/deception-api.service
sudo cp "$APP_DIR/deployment/nginx_deception.conf" /etc/nginx/sites-available/deception
sudo ln -sf /etc/nginx/sites-available/deception /etc/nginx/sites-enabled/deception
sudo rm -f /etc/nginx/sites-enabled/default

sudo systemctl daemon-reload
sudo systemctl enable deception-api
sudo systemctl restart deception-api
sudo nginx -t && sudo systemctl restart nginx

echo "Deployment complete (100% Docker-free)."
