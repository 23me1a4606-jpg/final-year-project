from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from database import db


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    full_name = db.Column(db.String(120), default="")
    organization = db.Column(db.String(120), default="RansomFed SOC")
    role = db.Column(db.String(32), default="analyst", nullable=False)  # admin, analyst, viewer
    reset_token = db.Column(db.String(128), nullable=True)
    reset_token_expiry = db.Column(db.DateTime, nullable=True)
    is_active_user = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=utcnow)
    last_login = db.Column(db.DateTime, nullable=True)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_active(self):
        return self.is_active_user

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "organization": self.organization,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
        }


class UploadedFile(db.Model):
    __tablename__ = "uploaded_files"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    file_extension = db.Column(db.String(32), default="")
    mime_type = db.Column(db.String(128), default="application/octet-stream")
    sha256_hash = db.Column(db.String(64), nullable=False, index=True)
    uploaded_at = db.Column(db.DateTime, default=utcnow)

    analysis = db.relationship("FileAnalysis", backref="uploaded_file", uselist=False, cascade="all, delete-orphan")
    detection = db.relationship("DetectionResult", backref="uploaded_file", uselist=False, cascade="all, delete-orphan")


class FileAnalysis(db.Model):
    __tablename__ = "file_analysis"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("uploaded_files.id"), nullable=False)
    entropy = db.Column(db.Float, nullable=False)
    suspicious_strings_count = db.Column(db.Integer, default=0)
    suspicious_indicators = db.Column(db.Text, default="[]")  # JSON list
    pe_header_anomaly = db.Column(db.Boolean, default=False)
    behavior_score = db.Column(db.Float, default=0.0)
    feature_vector_json = db.Column(db.Text, default="{}")
    analyzed_at = db.Column(db.DateTime, default=utcnow)


class DetectionResult(db.Model):
    __tablename__ = "detection_results"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("uploaded_files.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    status = db.Column(db.String(32), nullable=False)  # Benign, Suspicious, Ransomware
    threat_type = db.Column(db.String(100), default="None")
    risk_level = db.Column(db.String(32), default="Low")  # Low, Medium, High, Critical
    confidence_score = db.Column(db.Float, default=0.0)
    model_used = db.Column(db.String(64), default="Random Forest")
    prediction_source = db.Column(db.String(64), default="Trained ML Model")
    details = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=utcnow)


class ThreatRecord(db.Model):
    __tablename__ = "threat_records"

    id = db.Column(db.Integer, primary_key=True)
    detection_id = db.Column(db.Integer, db.ForeignKey("detection_results.id"), nullable=True)
    threat_name = db.Column(db.String(128), nullable=False)
    family = db.Column(db.String(64), default="Unknown")
    severity = db.Column(db.String(32), default="Medium")
    indicators = db.Column(db.Text, default="")
    source = db.Column(db.String(64), default="Static ML Scanner")
    status = db.Column(db.String(32), default="Active")
    detected_at = db.Column(db.DateTime, default=utcnow)


class FederatedClient(db.Model):
    __tablename__ = "federated_clients"

    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(64), unique=True, nullable=False)
    organization_name = db.Column(db.String(128), nullable=False)
    region = db.Column(db.String(64), default="US-East")
    status = db.Column(db.String(32), default="Active")  # Active, Syncing, Idle, Offline
    dataset_size = db.Column(db.Integer, default=500)
    local_accuracy = db.Column(db.Float, default=0.0)
    local_loss = db.Column(db.Float, default=0.0)
    communication_status = db.Column(db.String(64), default="Encrypted TLS 1.3")
    last_sync = db.Column(db.DateTime, default=utcnow)


class TrainingHistory(db.Model):
    __tablename__ = "training_history"

    id = db.Column(db.Integer, primary_key=True)
    round_number = db.Column(db.Integer, nullable=False)
    participating_clients = db.Column(db.Integer, default=5)
    global_accuracy = db.Column(db.Float, nullable=False)
    global_loss = db.Column(db.Float, nullable=False)
    avg_local_accuracy = db.Column(db.Float, nullable=False)
    aggregation_method = db.Column(db.String(64), default="FedAvg")
    status = db.Column(db.String(32), default="Completed")
    duration_ms = db.Column(db.Integer, default=420)
    created_at = db.Column(db.DateTime, default=utcnow)


class ThreatIntelligence(db.Model):
    __tablename__ = "threat_intelligence"

    id = db.Column(db.Integer, primary_key=True)
    indicator_hash = db.Column(db.String(128), nullable=False, index=True)
    indicator_type = db.Column(db.String(32), default="SHA-256")
    threat_name = db.Column(db.String(128), nullable=False)
    classification = db.Column(db.String(64), default="Ransomware")
    severity = db.Column(db.String(32), default="High")
    source_org = db.Column(db.String(128), default="FinTech Corp SOC")
    confidence = db.Column(db.Float, default=92.5)
    description = db.Column(db.Text, default="")
    shared_by_user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow)


class CICDPipeline(db.Model):
    __tablename__ = "cicd_pipeline_history"

    id = db.Column(db.Integer, primary_key=True)
    pipeline_name = db.Column(db.String(128), nullable=False)
    repository = db.Column(db.String(128), nullable=False)
    branch = db.Column(db.String(64), default="main")
    commit_sha = db.Column(db.String(40), default="a1b2c3d")
    trigger_user = db.Column(db.String(64), default="ci-bot")
    overall_status = db.Column(db.String(32), default="Passed")  # Passed, Warning, Blocked
    risk_score = db.Column(db.Float, default=12.0)
    stages_json = db.Column(db.Text, default="[]")
    vulnerabilities_count = db.Column(db.Integer, default=0)
    scan_summary = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=utcnow)


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(32), default="Medium")  # Critical, High, Medium, Low
    category = db.Column(db.String(64), default="Ransomware")
    source = db.Column(db.String(128), default="Detection Engine")
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utcnow)


class Report(db.Model):
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    report_type = db.Column(db.String(64), nullable=False)
    format = db.Column(db.String(16), nullable=False)  # PDF, CSV
    file_path = db.Column(db.String(255), nullable=False)
    generated_by = db.Column(db.String(80), default="system")
    summary = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=utcnow)


class MLModelMetric(db.Model):
    __tablename__ = "ml_model_metrics"

    id = db.Column(db.Integer, primary_key=True)
    model_name = db.Column(db.String(64), unique=True, nullable=False)
    algorithm = db.Column(db.String(64), nullable=False)
    accuracy = db.Column(db.Float, nullable=False)
    precision = db.Column(db.Float, nullable=False)
    recall = db.Column(db.Float, nullable=False)
    f1_score = db.Column(db.Float, nullable=False)
    confusion_matrix_json = db.Column(db.Text, default="[[0,0,0],[0,0,0],[0,0,0]]")
    training_samples = db.Column(db.Integer, default=1500)
    is_active = db.Column(db.Boolean, default=False)
    trained_at = db.Column(db.DateTime, default=utcnow)


class PlatformSetting(db.Model):
    __tablename__ = "platform_settings"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(64), unique=True, nullable=False)
    value = db.Column(db.String(255), nullable=False)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)
