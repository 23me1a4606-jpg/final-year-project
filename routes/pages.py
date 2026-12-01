import json
from flask import Blueprint, render_template, redirect, url_for
from flask_login import login_required, current_user
from models import (
    UploadedFile,
    DetectionResult,
    MLModelMetric,
    FederatedClient,
    TrainingHistory,
    ThreatIntelligence,
    CICDPipeline,
    Alert,
    Report,
    PlatformSetting,
)

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
@login_required
def dashboard():
    return render_template("dashboard.html")


@pages_bp.route("/detection")
@login_required
def detection():
    recent_detections = (
        DetectionResult.query.order_by(DetectionResult.created_at.desc()).limit(10).all()
    )
    active_setting = PlatformSetting.query.filter_by(key="active_ml_model").first()
    active_model = active_setting.value if active_setting else "Random Forest"
    models = MLModelMetric.query.all()
    return render_template(
        "detection.html",
        recent_detections=recent_detections,
        active_model=active_model,
        models=models,
    )


@pages_bp.route("/analysis")
@pages_bp.route("/analysis/<int:file_id>")
@login_required
def file_analysis(file_id=None):
    files = UploadedFile.query.order_by(UploadedFile.uploaded_at.desc()).all()
    selected = None
    indicators = []
    if file_id:
        selected = UploadedFile.query.get(file_id)
    elif files:
        selected = files[0]
    if selected and selected.analysis:
        try:
            indicators = json.loads(selected.analysis.suspicious_indicators or "[]")
        except Exception:
            indicators = []
    return render_template(
        "file_analysis.html",
        files=files,
        selected=selected,
        indicators=indicators,
    )


@pages_bp.route("/models")
@login_required
def models_page():
    metrics = MLModelMetric.query.all()
    return render_template("models.html", metrics=metrics)


@pages_bp.route("/federated")
@login_required
def federated_page():
    clients = FederatedClient.query.all()
    history = TrainingHistory.query.order_by(TrainingHistory.round_number.asc()).all()
    latest = history[-1] if history else None
    return render_template(
        "federated.html",
        clients=clients,
        history=history,
        latest=latest,
    )


@pages_bp.route("/threat-intel")
@login_required
def threat_intel():
    records = ThreatIntelligence.query.order_by(ThreatIntelligence.created_at.desc()).all()
    return render_template("threat_intel.html", records=records)


@pages_bp.route("/cicd")
@login_required
def cicd_page():
    pipelines = CICDPipeline.query.order_by(CICDPipeline.created_at.desc()).all()
    parsed = []
    for p in pipelines:
        try:
            stages = json.loads(p.stages_json or "[]")
        except Exception:
            stages = []
        parsed.append((p, stages))
    return render_template("cicd.html", pipelines=parsed)


@pages_bp.route("/alerts")
@login_required
def alerts_page():
    alerts = Alert.query.order_by(Alert.created_at.desc()).all()
    return render_template("alerts.html", alerts=alerts)


@pages_bp.route("/reports")
@login_required
def reports_page():
    reports = Report.query.order_by(Report.created_at.desc()).all()
    return render_template("reports.html", reports=reports)


@pages_bp.route("/settings")
@login_required
def settings_page():
    settings = {s.key: s.value for s in PlatformSetting.query.all()}
    models = MLModelMetric.query.all()
    return render_template("settings.html", settings=settings, models=models)
