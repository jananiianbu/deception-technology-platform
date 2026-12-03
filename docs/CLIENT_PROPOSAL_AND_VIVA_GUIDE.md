# DECEPTION TECHNOLOGY
## An Intelligent Cloud-Based Cyber Threat Detection and Analysis System
**Complete Client Proposal, Business Value Guide, Technical Architecture & Viva Q&A**

---

## 1. Executive Summary — What Is This Product?
**Deception Technology** is an all-in-one, intelligent cloud cybersecurity software platform designed to **detect attackers early, trap lateral movement, analyze attacker behavior using AI/ML, and generate real-time alerts** before real business assets are compromised.

Unlike traditional reactive tools that only trigger after known malware signatures appear, this platform proactively plants realistic **decoys** across the network, endpoints, databases, cloud storage, and web portals—turning the attacker's own reconnaissance into an instant, high-confidence, near-zero-false-positive alarm.

All **12 core cybersecurity modules** are packaged into **one single software** (Windows `.msi` / `.exe`, Docker stack, and AWS Cloud EC2 deployment) with an intuitive **Web Browser Console**.

- **Live Product Website & Downloads:** http://52.66.237.157/ | https://jananiianbu.github.io/deception-technology-platform/
- **Live 12-Module Platform Demo:** http://52.66.237.157:8000/
- **Source & Releases:** https://github.com/jananiianbu/deception-technology-platform

---

## 2. Why Use This System? (Problem vs. Solution)

| Traditional Security Gaps | How Deception Technology Solves It |
|---|---|
| **High False Positives:** Firewalls & SIEMs flood teams with thousands of noisy alerts daily. | **Near-Zero False Positives:** Legitimate users never touch decoy honeytokens, honeyfiles, or decoy admin portals—any interaction is inherently suspicious. |
| **Slow Breach Detection (Dwell Time):** Attackers spend weeks moving silently inside a network after phishing or credential theft. | **Instant Lateral-Movement Detection:** Honeynets, decoy DBs, and canary tokens catch attackers during their very first internal probe. |
| **Complex Multi-Tool Setup:** Teams usually have to stitch together separate tools for honeypots, IDS, ML, and reporting. | **All-in-One Software:** 12 integrated modules installable via one `.msi`/`.exe` or `docker compose up -d`, managed from a single web browser dashboard. |
| **Expensive Enterprise Licensing:** Commercial deception platforms cost tens of thousands of dollars per year. | **Cost-Effective & Customizable:** Built on open, cloud-native Python/React/ML architecture with AWS & Docker-free deployment options. |

---

## 3. Ultimate Goal of the Project
The ultimate goal of **Deception Technology** is to **shift cybersecurity from passive defense to active cyber deception**:
1. **Minimize Mean Time to Detect (MTTD)** from months/days down to **seconds**.
2. **Waste attacker time and resources** on realistic synthetic targets (decoy servers, fake customer/employee records, decoy AWS keys, fake confidential files) while keeping real production assets untouched.
3. **Automate threat intelligence** by classifying attacker TTPs (Tactics, Techniques, and Procedures) via **Scikit-learn AI/ML** mapped to **MITRE ATT&CK**.
4. **Provide executive visibility & compliance readiness** through real-time WebSocket alerts and downloadable **PDF/CSV security reports**.

---

## 4. Who Can Use This Software? (Target Audience & Industries)
1. **Small & Medium Enterprises (SMEs) & Startups:** Affordable early-warning intrusion detection without needing a large 24/7 SOC team.
2. **IT Service Companies & MSPs (Managed Security Providers):** Deploy per-client on Windows Servers or AWS EC2 to monitor client infrastructure and offer managed threat reporting.
3. **Banking, FinTech & Healthcare Organizations:** Protect sensitive customer/patient databases with decoy DB traps, honeyfiles, and PCI/HIPAA audit reports.
4. **Cloud & SaaS Teams (AWS Environments):** Monitor unauthorized IAM key usage (`AKIA` honeytokens), S3 decoy bucket probes, and EC2 SSH/HTTP scans.
5. **Educational Institutions, Cyber Ranges & Research Labs:** Teach offensive/defensive cyber security, honeypot telemetry, Cowrie/Heralding/Suricata/Zeek analysis, and ML threat modeling.

---

## 5. Business Value & Profit Model (For Developer/Vendor & Buyer/Client)

### A. Profit & Benefits for the Buyer / Client
- **Prevents Costly Data Breaches & Ransomware:** Catching an attacker at the reconnaissance or credential-probe stage prevents multi-lakh/multi-million breach damages, downtime, and regulatory fines.
- **Saves Tooling & Licensing Costs:** Replaces multiple disconnected tools (honeypot server + file integrity monitor + IDS viewer + reporting engine) with **one unified software**.
- **Reduces Analyst Workload:** AI/ML risk scoring (`0–100`) and severity classification prioritize critical threats automatically so small IT teams can act immediately.
- **Compliance & Audit Ready:** One-click daily, weekly, and monthly PDF & CSV reports satisfy management reviews and security audits.
- **Zero Disruption to Production:** Decoys run alongside production using synthetic data—never touching real customer records.

### B. Profit & Revenue Streams for the Developer / Solution Provider
- **Software Licensing (Per-Server / Per-Node):** Sell the Windows `.msi`/`.exe` or Docker package on an annual or perpetual license to SMEs and enterprises.
- **SaaS / Managed Hosting Subscription:** Host dedicated AWS EC2 instances (like our live `52.66.237.157` deployment) and charge monthly recurring revenue (MRR) for monitoring + weekly threat reports.
- **Custom Enterprise Deployment & Integration:** Charge professional service fees for custom AWS CloudFormation/IAM setup, custom decoy web portals matching a client's brand, or SIEM/Slack webhook integration.
- **Academic / Training Licensing:** License the platform to cybersecurity bootcamps and universities as a hands-on deception lab.

---

## 6. Technical Stack & 12-Module Architecture

### Technology Stack Used
| Layer | Technologies Implemented |
|---|---|
| **Frontend & Visualization** | React.js 18, Vite 6, Recharts (Area, Bar, Donut charts), Lucide Icons, WebSocket live notifications |
| **Backend & API** | Python 3.12 / 3.14, FastAPI, Uvicorn (ASGI), Pydantic v2, AsyncIO TCP/HTTP sockets |
| **Database & ORM** | PostgreSQL 16 (Production / Docker / AWS RDS) + SQLAlchemy ORM (with automatic SQLite local fallback) |
| **AI / Machine Learning** | Python, Pandas, NumPy, Scikit-learn (`RandomForestClassifier` + `IsolationForest` + `StandardScaler`), Joblib |
| **Honeypot & IDS Integration** | Built-in live async SSH (`:2222`) & HTTP (`:8888`) listeners, Cowrie JSON parser, Heralding CSV/JSON parser, Suricata `eve.json` & Zeek `conn.log` parsers |
| **File & Report Engines** | `watchdog` filesystem integrity observer, SHA-256 hashing, ReportLab (PDF generation), Python CSV |
| **Cloud Integration (AWS)** | Amazon AWS via `boto3` (EC2, S3, Lambda, SQS, CloudWatch) + local Cloud Simulator fallback |
| **Packaging & Deployment** | PyInstaller (`DeceptionPlatform.exe`), WiX Toolset 3.14 (`DeceptionTechnology-Setup.msi`), IExpress (`DeceptionTechnology-Setup.exe`), Docker & Docker Compose, AWS EC2 + CloudFormation + systemd + Nginx (Docker-free option) |

### All 12 Core Modules Summary
1. **M01 — Cloud Honeypot Management:** SSH/HTTP/HTTPS decoys, live socket listeners, unauthorized login detection, Cowrie & Heralding log ingestion.
2. **M02 — Honeynet Management:** Interactive organizational network topology graph, interconnected decoy nodes, lateral movement detection.
3. **M03 — Honeytoken Management:** Synthetic AWS `AKIA` keys, API keys, JWTs, DB credentials, and live `/api/canary/{token}` trap.
4. **M04 — Honeyfile Monitoring:** Real artificial confidential documents on disk (`honeyfiles_vault/`), SHA-256 verification, `watchdog` tamper/read monitor, download trap.
5. **M05 — Decoy Database System:** Synthetic `decoy_customers` & `decoy_employees` tables, SQL query trap detecting `SQL_INJECTION`, `DROP_ATTEMPT`, `SCHEMA_RECON`, `DATA_EXFILTRATION`.
6. **M06 — Decoy Web Application:** Hosted Admin & Employee login portals (`/decoy-portal/admin`, `/decoy-portal/employee`) and decoy API traps (`/api/decoy/v1/...`).
7. **M07 — Cloud Decoy Infrastructure:** AWS EC2, S3, Lambda, SQS, CloudWatch decoy management via `boto3`.
8. **M08 — Network Monitoring & Threat Detection:** Suricata & Zeek log ingestion + multi-port TCP reconnaissance scan detector.
9. **M09 — Intelligent Threat Analysis:** Scikit-learn 8-feature threat classifier + anomaly detector, MITRE ATT&CK mapping, kill-chain stage, `0–100` risk score, live retraining.
10. **M10 — Real-Time Alert Management:** WebSocket live push alerts (`/ws/alerts`), severity filtering, incident workflow (`Open` -> `Investigating` -> `Contained` -> `Resolved` -> `False Positive`).
11. **M11 — Centralized Security Dashboard:** Real-time KPIs, Recharts attack timeline, severity distribution, module breakdown, active decoy monitoring.
12. **M12 — Security Reports & Analytics:** Daily/weekly/monthly analytics aggregation with one-click PDF & CSV report exports.

---

## 7. Viva & Client Presentation Q&A (Important Questions & Answers)

**Q1. What is the main difference between a Firewall/IDS and Deception Technology?**
> **A:** Firewalls and IDS inspect traffic against known rules or signatures and often generate many false positives. Deception Technology plants fake high-value targets (honeypots, honeytokens, honeyfiles, decoy databases). Since legitimate users have no reason to touch decoys, any interaction is a high-confidence indicator of malicious intent with near-zero false positives.

**Q2. How does your AI/ML engine classify attacks in Module 09?**
> **A:** We use **Pandas** and **Scikit-learn** combining two models: a supervised **`RandomForestClassifier`** (inside a `StandardScaler` pipeline) trained on 8 behavioral features (`failed_logins`, `unique_ports_scanned`, `payload_suspicious_score`, `honeytoken_triggered`, `honeyfile_accessed`, `lateral_hops`, `requests_per_min`, `sql_injection_markers`) to classify 6 threat categories, and an unsupervised **`IsolationForest`** to compute an anomaly score. Together they compute a dynamic `0–100` risk score, severity level, and MITRE ATT&CK technique.

**Q3. Can the ML model learn from new attacks?**
> **A:** Yes. The `/api/ml/retrain` endpoint (`ml_engine.retrain_from_db`) combines newly logged database threat records with the baseline dataset, retrains the pipeline, updates accuracy/F1 metrics, and persists the updated bundle using `joblib`.

**Q4. Is real customer or company data exposed in the Decoy Database or Honeyfiles?**
> **A:** Never. Module 05 stores strictly synthetic records (`is_synthetic=True`) in isolated `decoy_customers` and `decoy_employees` tables, and Module 04 generates artificial decoy files in `honeyfiles_vault/`. Furthermore, the Decoy SQL query endpoint never executes destructive raw SQL against production tables.

**Q5. How do Honeytokens and Honeyfiles detect attackers in real time?**
> **A:** Honeytokens (`AKIA...`, API keys, Canary URLs) trigger an instant Critical alert when probed via `/api/honeytokens/trigger` or `/api/canary/{token}`. Honeyfiles are monitored both at the OS filesystem level using Python `watchdog` (detecting modifications/deletions and recomputing SHA-256 hashes) and via HTTP download traps.

**Q6. What happens if AWS credentials are not configured on a local test machine?**
> **A:** In `cloud_aws.py`, `AWSDeceptionBridge` checks for AWS credentials. When credentials are present, it uses `boto3` to interact with real AWS SQS, CloudWatch, and S3. When absent, it gracefully switches to local Cloud Simulation mode so every module continues working without crashing.

**Q7. How does real-time alerting work without refreshing the browser?**
> **A:** The FastAPI backend maintains active WebSocket connections at `/ws/alerts` (`AlertWebSocketManager`). Whenever any module creates an alert (`create_and_broadcast_alert`), it commits to the database, optionally forwards to AWS SQS/CloudWatch, and pushes a JSON event over WebSocket—immediately updating the React dashboard and displaying live toast notifications.

**Q8. How did you package a full-stack Python + React + ML app into a single `.msi` and `.exe`?**
> **A:** First, we built the React + Vite frontend into static assets (`frontend/dist`) and configured FastAPI (`main.py` & `config.py`) to serve those static files directly at `/`. Next, we compiled `launcher.py` + FastAPI + Scikit-learn + React `dist` into a single standalone `DeceptionPlatform.exe` using **PyInstaller**. Finally, we wrapped it into a Windows Installer (`DeceptionTechnology-Setup.msi`) using **WiX Toolset 3.14** and a setup executable (`DeceptionTechnology-Setup.exe`) using **IExpress**.

**Q9. How does it support both Docker and Docker-Free AWS Cloud Deployment?**
> **A:** For rapid container deployment (including our live AWS EC2 server at `52.66.237.157`), we provide `Dockerfile` and `docker-compose.yml` (PostgreSQL 16 + Platform + Nginx Product Website). For Docker-free environments as specified in the initial proposal, we provide `deployment/aws_cloudformation.yaml`, `deployment/setup_ec2.sh` (systemd + Nginx + Python venv + PostgreSQL + Suricata), and `deployment/lambda_alert_processor.py`.

**Q10. How can this platform scale for larger enterprise networks?**
> **A:** By connecting `DATABASE_URL` to **Amazon RDS PostgreSQL**, routing honeypot/IDS logs (Cowrie, Heralding, Zeek, Suricata) from distributed EC2 sensors into the FastAPI ingestion APIs, queuing alerts through **Amazon SQS**, processing enrichment in **AWS Lambda**, and visualizing metrics in **CloudWatch** alongside the centralized dashboard.
