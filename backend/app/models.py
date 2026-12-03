from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ---------------------------------------------------------------------------
# Module 01: Cloud Honeypot Management
# ---------------------------------------------------------------------------
class Honeypot(Base):
    __tablename__ = "honeypots"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False, unique=True)
    service_type = Column(String(30), nullable=False)  # SSH, HTTP, HTTPS, FTP
    host = Column(String(120), default="0.0.0.0")
    port = Column(Integer, nullable=False)
    status = Column(String(30), default="active")  # active, paused, compromised
    tool = Column(String(50), default="Built-in")  # Built-in, Cowrie, Heralding
    cloud_region = Column(String(50), default="us-east-1")
    aws_instance_id = Column(String(64), default="")
    interactions_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=utcnow)

    events = relationship("HoneypotEvent", back_populates="honeypot", cascade="all, delete-orphan")


class HoneypotEvent(Base):
    __tablename__ = "honeypot_events"

    id = Column(Integer, primary_key=True, index=True)
    honeypot_id = Column(Integer, ForeignKey("honeypots.id"), nullable=True)
    source_ip = Column(String(64), nullable=False, index=True)
    source_port = Column(Integer, default=0)
    username = Column(String(120), default="")
    password_attempted = Column(String(120), default="")
    command_or_path = Column(String(500), default="")
    user_agent = Column(String(255), default="")
    payload = Column(Text, default="")
    tool_source = Column(String(50), default="simulator")  # live_ssh, live_http, cowrie, heralding, simulator
    risk_score = Column(Float, default=50.0)
    severity = Column(String(20), default="Medium")
    created_at = Column(DateTime, default=utcnow, index=True)

    honeypot = relationship("Honeypot", back_populates="events")


# ---------------------------------------------------------------------------
# Module 02: Honeynet Management
# ---------------------------------------------------------------------------
class HoneynetNode(Base):
    __tablename__ = "honeynet_nodes"

    id = Column(Integer, primary_key=True, index=True)
    node_name = Column(String(100), nullable=False, unique=True)
    role = Column(String(80), nullable=False)
    subnet = Column(String(64), nullable=False)
    ip_address = Column(String(64), nullable=False)
    honeypot_id = Column(Integer, ForeignKey("honeypots.id"), nullable=True)
    status = Column(String(30), default="online")
    pos_x = Column(Integer, default=100)
    pos_y = Column(Integer, default=100)
    created_at = Column(DateTime, default=utcnow)


class HoneynetEdge(Base):
    __tablename__ = "honeynet_edges"

    id = Column(Integer, primary_key=True, index=True)
    source_node_id = Column(Integer, ForeignKey("honeynet_nodes.id"), nullable=False)
    target_node_id = Column(Integer, ForeignKey("honeynet_nodes.id"), nullable=False)
    protocol = Column(String(20), default="TCP")
    port = Column(Integer, default=22)
    suspicious_hops = Column(Integer, default=0)
    last_traversal_at = Column(DateTime, nullable=True)


class LateralMovementLog(Base):
    __tablename__ = "lateral_movement_logs"

    id = Column(Integer, primary_key=True, index=True)
    attacker_ip = Column(String(64), nullable=False, index=True)
    from_node = Column(String(100), nullable=False)
    to_node = Column(String(100), nullable=False)
    protocol = Column(String(30), default="SSH")
    technique = Column(String(150), default="Credential Relay")
    severity = Column(String(20), default="High")
    detected_at = Column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------------------
# Module 03: Honeytoken Management
# ---------------------------------------------------------------------------
class Honeytoken(Base):
    __tablename__ = "honeytokens"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    token_type = Column(String(50), nullable=False)  # AWS_ACCESS_KEY, API_KEY, JWT, DB_CREDENTIAL, CANARY_URL
    token_value = Column(String(255), nullable=False, unique=True, index=True)
    decoy_username = Column(String(120), default="svc_backup_admin")
    placed_location = Column(String(200), nullable=False)
    status = Column(String(30), default="armed")  # armed, triggered, revoked
    trigger_count = Column(Integer, default=0)
    last_triggered_ip = Column(String(64), default="")
    last_triggered_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    triggers = relationship("HoneytokenTrigger", back_populates="honeytoken", cascade="all, delete-orphan")


class HoneytokenTrigger(Base):
    __tablename__ = "honeytoken_triggers"

    id = Column(Integer, primary_key=True, index=True)
    honeytoken_id = Column(Integer, ForeignKey("honeytokens.id"), nullable=False)
    source_ip = Column(String(64), nullable=False)
    user_agent = Column(String(255), default="")
    context = Column(String(255), default="")
    triggered_at = Column(DateTime, default=utcnow, index=True)

    honeytoken = relationship("Honeytoken", back_populates="triggers")


# ---------------------------------------------------------------------------
# Module 04: Honeyfile Monitoring
# ---------------------------------------------------------------------------
class Honeyfile(Base):
    __tablename__ = "honeyfiles"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(150), nullable=False, unique=True)
    file_path = Column(String(300), nullable=False)
    classification = Column(String(50), default="Confidential")
    decoy_category = Column(String(80), default="Credentials")
    sha256_hash = Column(String(64), nullable=False)
    size_bytes = Column(Integer, default=0)
    access_count = Column(Integer, default=0)
    integrity_status = Column(String(30), default="intact")  # intact, accessed, modified
    last_accessed_by = Column(String(120), default="")
    last_accessed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    logs = relationship("HoneyfileAccessLog", back_populates="honeyfile", cascade="all, delete-orphan")


class HoneyfileAccessLog(Base):
    __tablename__ = "honeyfile_access_logs"

    id = Column(Integer, primary_key=True, index=True)
    honeyfile_id = Column(Integer, ForeignKey("honeyfiles.id"), nullable=False)
    event_type = Column(String(30), nullable=False)  # READ, DOWNLOAD, MODIFY, DELETE
    source_ip = Column(String(64), default="127.0.0.1")
    actor = Column(String(120), default="unknown")
    details = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow, index=True)

    honeyfile = relationship("Honeyfile", back_populates="logs")


# ---------------------------------------------------------------------------
# Module 05: Decoy Database System
# ---------------------------------------------------------------------------
class DecoyCustomer(Base):
    __tablename__ = "decoy_customers"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(150), nullable=False)
    phone = Column(String(50), nullable=False)
    account_number = Column(String(50), nullable=False)
    credit_tier = Column(String(30), default="Platinum")
    balance_usd = Column(Float, default=0.0)
    is_synthetic = Column(Boolean, default=True)


class DecoyEmployee(Base):
    __tablename__ = "decoy_employees"

    id = Column(Integer, primary_key=True, index=True)
    employee_code = Column(String(40), nullable=False, unique=True)
    full_name = Column(String(120), nullable=False)
    department = Column(String(80), nullable=False)
    role = Column(String(100), nullable=False)
    email = Column(String(150), nullable=False)
    salary_band = Column(String(50), nullable=False)
    is_synthetic = Column(Boolean, default=True)


class DecoyQueryLog(Base):
    __tablename__ = "decoy_query_logs"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(64), nullable=False)
    db_user = Column(String(80), default="decoy_ro")
    query_text = Column(Text, nullable=False)
    is_suspicious = Column(Boolean, default=False)
    attack_type = Column(String(60), default="NORMAL")
    rows_returned = Column(Integer, default=0)
    risk_score = Column(Float, default=10.0)
    created_at = Column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------------------
# Module 06: Decoy Web Application
# ---------------------------------------------------------------------------
class DecoyWebEvent(Base):
    __tablename__ = "decoy_web_events"

    id = Column(Integer, primary_key=True, index=True)
    portal_type = Column(String(50), nullable=False)  # admin_portal, employee_portal, decoy_api
    endpoint = Column(String(200), nullable=False)
    method = Column(String(10), default="POST")
    source_ip = Column(String(64), nullable=False)
    username_attempted = Column(String(120), default="")
    headers_summary = Column(Text, default="")
    payload = Column(Text, default="")
    is_suspicious = Column(Boolean, default=True)
    attack_type = Column(String(80), default="Credential Stuffing")
    status_code = Column(Integer, default=401)
    created_at = Column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------------------
# Module 07: Cloud Decoy Infrastructure (AWS EC2, S3, Lambda, SQS, CloudWatch)
# ---------------------------------------------------------------------------
class CloudDecoyResource(Base):
    __tablename__ = "cloud_decoy_resources"

    id = Column(Integer, primary_key=True, index=True)
    resource_name = Column(String(120), nullable=False, unique=True)
    resource_type = Column(String(30), nullable=False)  # EC2, S3, Lambda, SQS, CloudWatch
    aws_resource_id = Column(String(120), nullable=False)
    region = Column(String(40), default="us-east-1")
    status = Column(String(30), default="running")
    is_live_aws = Column(Boolean, default=False)
    access_count = Column(Integer, default=0)
    last_event = Column(String(255), default="Initialized")
    updated_at = Column(DateTime, default=utcnow)


class CloudAccessEvent(Base):
    __tablename__ = "cloud_access_events"

    id = Column(Integer, primary_key=True, index=True)
    resource_id = Column(Integer, ForeignKey("cloud_decoy_resources.id"), nullable=False)
    principal = Column(String(150), default="arn:aws:iam::000000000000:user/unknown")
    source_ip = Column(String(64), nullable=False)
    action = Column(String(120), nullable=False)
    status = Column(String(30), default="Denied")
    is_suspicious = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------------------
# Module 08: Network Monitoring & Threat Detection (Zeek / Suricata / Port Scan)
# ---------------------------------------------------------------------------
class NetworkEvent(Base):
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, index=True)
    source_tool = Column(String(40), nullable=False)  # Suricata, Zeek, PortScanner
    src_ip = Column(String(64), nullable=False, index=True)
    src_port = Column(Integer, default=0)
    dest_ip = Column(String(64), nullable=False)
    dest_port = Column(Integer, default=0)
    protocol = Column(String(20), default="TCP")
    signature = Column(String(200), nullable=False)
    bytes_transferred = Column(Integer, default=0)
    is_port_scan = Column(Boolean, default=False)
    severity = Column(String(20), default="Medium")
    raw_summary = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------------------
# Module 09: Intelligent Threat Analysis (AI/ML)
# ---------------------------------------------------------------------------
class ThreatAnalysis(Base):
    __tablename__ = "threat_analyses"

    id = Column(Integer, primary_key=True, index=True)
    source_module = Column(String(80), nullable=False)
    source_ip = Column(String(64), nullable=False, index=True)
    event_summary = Column(String(300), nullable=False)
    predicted_category = Column(String(80), nullable=False)
    confidence = Column(Float, default=0.0)
    anomaly_score = Column(Float, default=0.0)
    risk_score = Column(Float, default=0.0)
    severity = Column(String(20), default="Medium")
    mitre_tactic = Column(String(80), default="Initial Access")
    mitre_technique = Column(String(80), default="T1078 Valid Accounts")
    kill_chain_stage = Column(String(80), default="Exploitation")
    features_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=utcnow, index=True)


# ---------------------------------------------------------------------------
# Module 10: Real-Time Alert Management
# ---------------------------------------------------------------------------
class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    module_code = Column(String(10), nullable=False)  # M01 .. M12
    module_name = Column(String(100), nullable=False)
    source_ip = Column(String(64), default="0.0.0.0", index=True)
    severity = Column(String(20), nullable=False, index=True)  # Low, Medium, High, Critical
    risk_score = Column(Float, default=50.0)
    status = Column(String(30), default="Open", index=True)  # Open, Investigating, Contained, Resolved, False Positive
    assigned_to = Column(String(80), default="SOC Tier-1")
    analyst_notes = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow, index=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


# ---------------------------------------------------------------------------
# Module 12: Security Reports & Analytics
# ---------------------------------------------------------------------------
class SecurityReport(Base):
    __tablename__ = "security_reports"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    period = Column(String(30), default="daily")  # daily, weekly, monthly
    total_events = Column(Integer, default=0)
    critical_alerts = Column(Integer, default=0)
    high_alerts = Column(Integer, default=0)
    top_vector = Column(String(100), default="SSH Brute Force")
    avg_risk_score = Column(Float, default=0.0)
    summary_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=utcnow, index=True)
