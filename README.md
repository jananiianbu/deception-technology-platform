# Deception Technology — An Intelligent Cloud-Based Cyber Threat Detection & Analysis System

![Deception Technology Dashboard](docs/screenshots/01-dashboard.png)

> **All-in-One Cyber Deception Software** — Integrates **12 core deception, IDS, AI/ML, and reporting modules** inside one unified application (available as **Windows `.msi` / `.exe`**, **Docker / Docker Compose**, and **AWS EC2 Cloud Deployment**), with a real-time web interface served directly in your browser.
>
> - **Product Website (GitHub Pages):** https://jananiianbu.github.io/deception-technology-platform/
> - **Live AWS EC2 Product Site:** http://52.66.237.157/
> - **Live AWS EC2 12-Module Platform:** http://52.66.237.157:8000/
> - **Download Windows Installers (`.msi` / `.exe`):** [Latest Releases](https://github.com/jananiianbu/deception-technology-platform/releases/latest)

---

## Live Screenshots

| Centralized Security Dashboard (M11) | Organizational Honeynet Topology (M02) |
|---|---|
| ![Security Dashboard](docs/screenshots/01-dashboard.png) | ![Honeynet Topology](docs/screenshots/02-honeynet.png) |

| AI/ML Threat Engine & MITRE ATT&CK Mapping (M09) |
|---|
| ![AI ML Threat Engine](docs/screenshots/03-ml-engine.png) |

---

## 12 Integrated Core Modules (All Inside One Software)

| Module | Name | Capabilities |
|---|---|---|
| **M01** | Cloud Honeypot Management | Live async SSH (`:2222`) & HTTP (`:8888`) decoy listeners, Cowrie JSON & Heralding CSV/JSON log ingestion, unauthorized login detection |
| **M02** | Honeynet Management | Interactive simulated organizational network topology, interconnected decoy nodes, lateral movement detection |
| **M03** | Honeytoken Management | Synthetic AWS `AKIA` keys, API tokens, JWTs, DB credentials, Canary URL trap (`/api/canary/{token}`) |
| **M04** | Honeyfile Monitoring | Real artificial confidential documents on disk (`honeyfiles_vault/`), SHA-256 verification, `watchdog` FS monitor & HTTP download trap |
| **M05** | Decoy Database System | Synthetic `decoy_customers` & `decoy_employees` tables, interactive SQL query trap detecting `SQL_INJECTION`, `DROP_ATTEMPT`, `SCHEMA_RECON` |
| **M06** | Decoy Web Application | Hosted decoy Admin (`/decoy-portal/admin`) & Employee (`/decoy-portal/employee`) portals + decoy API endpoints (`/api/decoy/v1/...`) |
| **M07** | Cloud Decoy Infrastructure | AWS EC2, S3, Lambda, SQS & CloudWatch integration via `boto3` (with automatic local simulator fallback) |
| **M08** | Network Monitoring & IDS | Suricata `eve.json` & Zeek `conn.log` parser/ingestor + multi-port TCP reconnaissance scan detector |
| **M09** | Intelligent Threat Analysis | **Pandas + Scikit-learn** (`RandomForestClassifier` + `IsolationForest`), MITRE ATT&CK mapping, 0–100 risk score, live retraining |
| **M10** | Real-Time Alert Management | WebSocket live push notifications (`/ws/alerts`), severity filters, incident workflow (`Open` → `Investigating` → `Contained` → `Resolved`) |
| **M11** | Centralized Security Dashboard | Recharts real-time timeline, severity donut chart, module attack breakdown, active decoy status |
| **M12** | Security Reports & Analytics | Daily, weekly, and monthly analytics with downloadable **PDF** (ReportLab) and **CSV** exports |

---

## How the Software Works

1. **Active Deception Layer Starts Automatically:** Launching the single executable or Docker container starts the FastAPI server (`:8000`), live SSH (`:2222`) and HTTP (`:8888`) honeypot sockets, OS filesystem watcher on `honeyfiles_vault/`, decoy web portals, and armed honeytokens.
2. **Real-Time Threat Telemetry & ML Scoring:** Every unauthorized login, SQL injection query, canary URL hit, file read, or Suricata/Zeek IDS event is transformed into an 8-feature behavioral vector and classified by the Scikit-learn `RandomForestClassifier` + `IsolationForest` pipeline into risk score (`0–100`), severity (`Low`/`Medium`/`High`/`Critical`), kill-chain stage, and MITRE ATT&CK technique.
3. **Instant Browser Alerts & Cloud Forwarding:** Alerts persist to PostgreSQL (or local SQLite), stream immediately to open browsers via WebSockets (`/ws/alerts`), and optionally dispatch to AWS SQS & CloudWatch via `boto3`.
4. **Unified Web Console & Product Site:** Open `http://127.0.0.1:8000` in any browser to monitor attacks, run test simulations, retrain the ML model, and export PDF/CSV compliance reports.

---

## Installation Guide (MSI, EXE, Docker, and AWS EC2)

### Option 1: Windows `.msi` / `.exe` Installer (Single Software)
1. Download or build the installer in `dist/`:
   - `dist/DeceptionTechnology-Setup.msi` (Windows MSI Installer)
   - `dist/DeceptionTechnology-Setup.exe` (Windows Setup EXE)
   - `dist/DeceptionPlatform.exe` (Standalone Portable EXE — no installation required)
2. Install and double-click **Deception Technology** on the Desktop or Start Menu.
3. Your web browser opens **`http://127.0.0.1:8000`** automatically.
4. For headless Windows Server mode:
   ```powershell
   "C:\Program Files\Deception Technology\DeceptionPlatform.exe" --no-browser --host 0.0.0.0 --port 8000
   ```

### Option 2: Docker & Docker Compose (Full Stack + Website)
Runs **PostgreSQL 16**, **Deception Platform (`:8000`, `:2222`, `:8888`)**, and the **Product Website (`:8080`)**:
```bash
docker compose up -d --build
```
- **Deception Web Console:** `http://localhost:8000`
- **Product & Docs Website:** `http://localhost:8080`
- **SSH / HTTP Honeypot Traps:** `localhost:2222` / `localhost:8888`

### Option 3: AWS EC2 Deployment
- **Docker on EC2:** Launch an Ubuntu/Amazon Linux EC2 instance (open ports `80`, `8000`, `8080`, `2222`, `8888`), install Docker + Compose, clone this repo, and run `docker compose up -d --build`.
- **Docker-Free AWS Architecture:** Use [deployment/aws_cloudformation.yaml](deployment/aws_cloudformation.yaml) + [deployment/setup_ec2.sh](deployment/setup_ec2.sh) (EC2 + RDS PostgreSQL + S3 + SQS + Lambda + CloudWatch + Nginx + systemd).

---

## Building from Source & Running Tests

```powershell
# Backend tests (all 12 modules, ML engine, parsers, PDF/CSV export)
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Rebuild Frontend + Standalone EXE + MSI + Setup EXE
cd ..
.\packaging\build_all.ps1
```

---

## Project Structure

```text
├── backend/                  # FastAPI API, 12 deception modules, Scikit-learn ML, live socket listeners
├── frontend/                 # React + Vite + Recharts SOC Web Dashboard
├── website/                  # Product landing & documentation website
├── docs/screenshots/         # Verified product screenshots for GitHub & Website
├── packaging/                # PyInstaller spec, WiX .wxs (MSI), Inno Setup .iss, IExpress .sed
├── deployment/               # AWS CloudFormation, Lambda, Nginx, systemd, Cowrie/Heralding/Suricata configs
├── Dockerfile                # Multi-stage production container (React build + FastAPI + ML)
└── docker-compose.yml        # PostgreSQL + Deception Platform + Product Website
```
