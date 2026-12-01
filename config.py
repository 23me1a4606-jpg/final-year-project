import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "ransomfed-cicd-secret-key-2026-change-in-prod")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'ransomfed.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    REPORTS_FOLDER = os.path.join(BASE_DIR, "reports")
    ML_MODELS_FOLDER = os.path.join(BASE_DIR, "ml_models")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max upload size
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    ALLOWED_EXTENSIONS = {
        "txt", "log", "json", "xml", "yml", "yaml", "py", "js", "ts", "sh", "ps1",
        "bat", "exe", "dll", "bin", "zip", "tar", "gz", "pdf", "doc", "docx",
        "csv", "lock", "toml", "ini", "cfg", "enc", "locked", "crypt", "ransom"
    }
