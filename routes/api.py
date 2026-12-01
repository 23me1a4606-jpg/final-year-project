import json
import os
import random
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, request, current_app, send_file
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from database import db
from models import (
    UploadedFile,
    FileAnalysis,
    DetectionResult,
    ThreatRecord,
    FederatedClient,
    TrainingHistory,
    ThreatIntelligence,
    CICDPipeline,
    Alert,
    Report,
    MLModelMetric,
    PlatformSetting,
)
from services.analyzer import analyze_file_bytes
from services.cicd_scanner import simulate_pipeline_scan
from services.report_generator import generate_csv_report, generate_pdf_report
from ml_models.ml_engine import train_all_models
from federated_learning.fed_engine import run_federated_round, reset_federated_state

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _get_active_model() -> str:
    s = PlatformSetting.query.filter_by(key="active_ml_model").first()
    return s.value if s else "Random Forest"


@api_bp.route("/dashboard/stats")
@login_required
def dashboard_stats():
    total_files = UploadedFile.query.count()
    ransomware_count = DetectionResult.query.filter_by(status="Ransomware").count()
    suspicious_count = DetectionResult.query.filter_by(status="Suspicious").count()
    safe_count = DetectionResult.query.filter_by(status="Benign").count()
    total_threats = ransomware_count + suspicious_count

    fl_clients_active = FederatedClient.query.filter_by(status="Active").count()
    fl_latest = TrainingHistory.query.order_by(TrainingHistory.round_number.desc()).first()
    fl_history = TrainingHistory.query.order_by(TrainingHistory.round_number.asc()).all()

    active_model_name = _get_active_model()
    active_metric = MLModelMetric.query.filter_by(model_name=active_model_name).first()
    detection_accuracy = active_metric.accuracy if active_metric else 96.5

    pipelines = CICDPipeline.query.order_by(CICDPipeline.created_at.desc()).limit(8).all()
    blocked_pipes = sum(1 for p in pipelines if p.overall_status == "Blocked")
    warn_pipes = sum(1 for p in pipelines if p.overall_status == "Warning")
    cicd_status = "Critical" if blocked_pipes > 0 else ("Warning" if warn_pipes > 0 else "Healthy")

    # Daily security activity (last 7 days)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    daily_labels = []
    daily_benign = []
    daily_suspicious = []
    daily_ransomware = []
    all_detections = DetectionResult.query.all()
    for d in range(6, -1, -1):
        day = (now - timedelta(days=d)).date()
        daily_labels.append(day.strftime("%b %d"))
        day_items = [x for x in all_detections if x.created_at and x.created_at.date() == day]
        daily_benign.append(sum(1 for x in day_items if x.status == "Benign"))
        daily_suspicious.append(sum(1 for x in day_items if x.status == "Suspicious"))
        daily_ransomware.append(sum(1 for x in day_items if x.status == "Ransomware"))

    # Severity distribution
    sev_counts = {
        "Critical": DetectionResult.query.filter_by(risk_level="Critical").count(),
        "High": DetectionResult.query.filter_by(risk_level="High").count(),
        "Medium": DetectionResult.query.filter_by(risk_level="Medium").count(),
        "Low": DetectionResult.query.filter_by(risk_level="Low").count(),
    }

    return jsonify({
        "kpis": {
            "total_files": total_files,
            "total_threats": total_threats,
            "ransomware_detected": ransomware_count,
            "safe_files": safe_count,
            "suspicious_activities": suspicious_count,
            "fl_participants": fl_clients_active,
            "cicd_status": cicd_status,
            "detection_accuracy": detection_accuracy,
            "active_model": active_model_name,
            "fl_global_accuracy": fl_latest.global_accuracy if fl_latest else 0.0,
        },
        "charts": {
            "classification": {
                "labels": ["Benign", "Suspicious", "Ransomware"],
                "data": [safe_count, suspicious_count, ransomware_count],
            },
            "daily_activity": {
                "labels": daily_labels,
                "benign": daily_benign,
                "suspicious": daily_suspicious,
                "ransomware": daily_ransomware,
            },
            "severity": {
                "labels": ["Critical", "High", "Medium", "Low"],
                "data": [sev_counts["Critical"], sev_counts["High"], sev_counts["Medium"], sev_counts["Low"]],
            },
            "federated": {
                "labels": [f"Round {h.round_number}" for h in fl_history],
                "global_acc": [h.global_accuracy for h in fl_history],
                "avg_local_acc": [h.avg_local_accuracy for h in fl_history],
            },
            "cicd": {
                "labels": [p.pipeline_name[:18] for p in reversed(pipelines)],
                "risk_scores": [p.risk_score for p in reversed(pipelines)],
                "vulns": [p.vulnerabilities_count for p in reversed(pipelines)],
            },
        },
    })


@api_bp.route("/detection/upload", methods=["POST"])
@login_required
def upload_and_detect():
    if "file" not in request.files:
        return jsonify({"error": "No file part in request"}), 400
    f = request.files["file"]
    if not f or not f.filename:
        return jsonify({"error": "No file selected"}), 400

    filename = secure_filename(f.filename)
    file_bytes = f.read()
    os.makedirs(current_app.config["UPLOAD_FOLDER"], exist_ok=True)
    ts_prefix = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    stored_name = f"{ts_prefix}_{filename}"
    save_path = os.path.join(current_app.config["UPLOAD_FOLDER"], stored_name)
    with open(save_path, "wb") as out:
        out.write(file_bytes)

    selected_model = request.form.get("model_name") or _get_active_model()
    result = analyze_file_bytes(filename, file_bytes, active_model=selected_model)

    uf = UploadedFile(
        user_id=current_user.id,
        original_filename=filename,
        stored_filename=stored_name,
        file_size=result["file_size"],
        file_extension=result["file_extension"],
        mime_type=f.mimetype or "application/octet-stream",
        sha256_hash=result["sha256_hash"],
    )
    db.session.add(uf)
    db.session.flush()

    fa = FileAnalysis(
        file_id=uf.id,
        entropy=result["entropy"],
        suspicious_strings_count=result["suspicious_strings_count"],
        suspicious_indicators=json.dumps(result["indicators"]),
        pe_header_anomaly=result["pe_header_anomaly"],
        behavior_score=result["behavior_score"],
        feature_vector_json=json.dumps(result["features"]),
    )
    db.session.add(fa)

    dr = DetectionResult(
        file_id=uf.id,
        user_id=current_user.id,
        status=result["status"],
        threat_type=result["threat_type"],
        risk_level=result["risk_level"],
        confidence_score=result["confidence_score"],
        model_used=result["model_used"],
        prediction_source=result["prediction_source"],
        details=f"Static analysis completed via {result['model_used']} ({result['prediction_source']}).",
    )
    db.session.add(dr)
    db.session.flush()

    if result["status"] in ("Ransomware", "Suspicious"):
        db.session.add(
            ThreatRecord(
                detection_id=dr.id,
                threat_name=f"{result['status']}: {filename}",
                family="Static-ML-Detected",
                severity=result["risk_level"],
                indicators="; ".join(result["indicators"][:3]),
                source="Static ML Scanner",
            )
        )
        db.session.add(
            Alert(
                title=f"{result['status']} File Detected: {filename}",
                message=f"SHA-256 {result['sha256_hash'][:16]}... classified as {result['status']} ({result['confidence_score']}% confidence).",
                severity=result["risk_level"],
                category="Ransomware",
                source=result["model_used"],
            )
        )

    db.session.commit()

    return jsonify({
        "file_id": uf.id,
        "filename": filename,
        "sha256_hash": result["sha256_hash"],
        "file_size": result["file_size"],
        "file_extension": result["file_extension"],
        "entropy": result["entropy"],
        "behavior_score": result["behavior_score"],
        "indicators": result["indicators"],
        "status": result["status"],
        "threat_type": result["threat_type"],
        "risk_level": result["risk_level"],
        "confidence_score": result["confidence_score"],
        "model_used": result["model_used"],
        "prediction_source": result["prediction_source"],
        "timestamp": dr.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
    })


@api_bp.route("/detection/simulate", methods=["POST"])
@login_required
def simulate_sample_detection():
    """Safely generate an in-memory synthetic sample (benign, suspicious, or ransomware-like text/bytes)
    and run it through the real static analyzer + trained ML model."""
    data = request.get_json(silent=True) or {}
    kind = data.get("sample_type", "ransomware")
    selected_model = data.get("model_name") or _get_active_model()

    if kind == "ransomware":
        filename = f"sim_ransom_payload_{random.randint(100,999)}.enc"
        # High entropy + ransomware strings (harmless synthetic bytes)
        raw = os.urandom(2048) + b"vssadmin delete shadows /all /quiet CryptEncrypt Your files have been encrypted bitcoin tor browser"
    elif kind == "suspicious":
        filename = f"sim_obfuscated_script_{random.randint(100,999)}.ps1"
        raw = os.urandom(512) + b"Invoke-Expression AES_set_encrypt_key powershell -enc " * 3
    else:
        filename = f"sim_clean_config_{random.randint(100,999)}.json"
        raw = b'{"service": "ransomfed-api", "version": "2.1.0", "status": "healthy"}\n' * 12

    result = analyze_file_bytes(filename, raw, active_model=selected_model)

    uf = UploadedFile(
        user_id=current_user.id,
        original_filename=filename,
        stored_filename=f"sim_{filename}",
        file_size=result["file_size"],
        file_extension=result["file_extension"],
        mime_type="application/octet-stream",
        sha256_hash=result["sha256_hash"],
    )
    db.session.add(uf)
    db.session.flush()

    db.session.add(
        FileAnalysis(
            file_id=uf.id,
            entropy=result["entropy"],
            suspicious_strings_count=result["suspicious_strings_count"],
            suspicious_indicators=json.dumps(result["indicators"]),
            pe_header_anomaly=result["pe_header_anomaly"],
            behavior_score=result["behavior_score"],
            feature_vector_json=json.dumps(result["features"]),
        )
    )
    dr = DetectionResult(
        file_id=uf.id,
        user_id=current_user.id,
        status=result["status"],
        threat_type=result["threat_type"],
        risk_level=result["risk_level"],
        confidence_score=result["confidence_score"],
        model_used=result["model_used"],
        prediction_source=f"{result['prediction_source']} (Simulated Sample)",
        details="Simulated safe test artifact analyzed via static pipeline.",
    )
    db.session.add(dr)
    if result["status"] in ("Ransomware", "Suspicious"):
        db.session.add(
            Alert(
                title=f"Simulated {result['status']}: {filename}",
                message=f"Simulated test artifact classified as {result['status']} ({result['confidence_score']}% confidence).",
                severity=result["risk_level"],
                category="Ransomware",
                source=result["model_used"],
            )
        )
    db.session.commit()

    return jsonify({
        "file_id": uf.id,
        "filename": filename,
        "sha256_hash": result["sha256_hash"],
        "entropy": result["entropy"],
        "behavior_score": result["behavior_score"],
        "indicators": result["indicators"],
        "status": result["status"],
        "threat_type": result["threat_type"],
        "risk_level": result["risk_level"],
        "confidence_score": result["confidence_score"],
        "model_used": result["model_used"],
        "prediction_source": f"{result['prediction_source']} (Simulated Sample)",
        "timestamp": dr.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
    })


@api_bp.route("/models/metrics")
@login_required
def get_model_metrics():
    metrics = MLModelMetric.query.all()
    return jsonify([
        {
            "model_name": m.model_name,
            "algorithm": m.algorithm,
            "accuracy": m.accuracy,
            "precision": m.precision,
            "recall": m.recall,
            "f1_score": m.f1_score,
            "confusion_matrix": json.loads(m.confusion_matrix_json or "[]"),
            "training_samples": m.training_samples,
            "is_active": m.is_active,
        }
        for m in metrics
    ])


@api_bp.route("/models/retrain", methods=["POST"])
@login_required
def retrain_models():
    results = train_all_models(n_samples=1800, seed=random.randint(1, 999))
    active_name = _get_active_model()
    for m in results:
        row = MLModelMetric.query.filter_by(model_name=m["model_name"]).first()
        if not row:
            row = MLModelMetric(model_name=m["model_name"], algorithm=m["algorithm"])
            db.session.add(row)
        row.accuracy = m["accuracy"]
        row.precision = m["precision"]
        row.recall = m["recall"]
        row.f1_score = m["f1_score"]
        row.confusion_matrix_json = json.dumps(m["confusion_matrix"])
        row.training_samples = m["training_samples"]
        row.is_active = (m["model_name"] == active_name)
        row.trained_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.session.commit()
    return jsonify({"message": "All 5 ML/DL models retrained successfully.", "models": results})


@api_bp.route("/models/activate", methods=["POST"])
@login_required
def activate_model():
    data = request.get_json(silent=True) or {}
    model_name = data.get("model_name")
    row = MLModelMetric.query.filter_by(model_name=model_name).first()
    if not row:
        return jsonify({"error": "Model not found"}), 404
    for m in MLModelMetric.query.all():
        m.is_active = (m.model_name == model_name)
    setting = PlatformSetting.query.filter_by(key="active_ml_model").first()
    if setting:
        setting.value = model_name
    else:
        db.session.add(PlatformSetting(key="active_ml_model", value=model_name))
    db.session.commit()
    return jsonify({"message": f"{model_name} is now the active detection model."})


@api_bp.route("/federated/status")
@login_required
def federated_status():
    clients = FederatedClient.query.all()
    history = TrainingHistory.query.order_by(TrainingHistory.round_number.asc()).all()
    return jsonify({
        "clients": [
            {
                "client_id": c.client_id,
                "organization_name": c.organization_name,
                "region": c.region,
                "status": c.status,
                "dataset_size": c.dataset_size,
                "local_accuracy": c.local_accuracy,
                "local_loss": c.local_loss,
                "communication_status": c.communication_status,
                "last_sync": c.last_sync.strftime("%Y-%m-%d %H:%M:%S") if c.last_sync else "-",
            }
            for c in clients
        ],
        "history": [
            {
                "round_number": h.round_number,
                "participating_clients": h.participating_clients,
                "global_accuracy": h.global_accuracy,
                "global_loss": h.global_loss,
                "avg_local_accuracy": h.avg_local_accuracy,
                "aggregation_method": h.aggregation_method,
                "duration_ms": h.duration_ms,
                "created_at": h.created_at.strftime("%H:%M:%S") if h.created_at else "-",
            }
            for h in history
        ],
    })


@api_bp.route("/federated/run-round", methods=["POST"])
@login_required
def federated_run_round():
    active_clients = FederatedClient.query.filter_by(status="Active").all()
    if not active_clients:
        return jsonify({"error": "No active federated clients available."}), 400
    client_ids = [c.client_id for c in active_clients]
    res = run_federated_round(active_client_ids=client_ids, local_epochs=3)

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db.session.add(
        TrainingHistory(
            round_number=res["round_number"],
            participating_clients=res["participating_clients"],
            global_accuracy=res["global_accuracy"],
            global_loss=res["global_loss"],
            avg_local_accuracy=res["avg_local_accuracy"],
            aggregation_method=res["aggregation_method"],
            status="Completed",
            duration_ms=res["duration_ms"],
            created_at=now,
        )
    )
    for cm in res["client_metrics"]:
        c = FederatedClient.query.filter_by(client_id=cm["client_id"]).first()
        if c:
            c.local_accuracy = cm["local_accuracy"]
            c.local_loss = cm["local_loss"]
            c.last_sync = now

    db.session.add(
        Alert(
            title=f"Federated Round #{res['round_number']} Completed",
            message=f"FedAvg aggregated {res['participating_clients']} nodes. Global Accuracy: {res['global_accuracy']}%.",
            severity="Low",
            category="Federated Learning",
            source="FL Coordinator",
        )
    )
    db.session.commit()
    return jsonify(res)


@api_bp.route("/federated/toggle-client", methods=["POST"])
@login_required
def federated_toggle_client():
    data = request.get_json(silent=True) or {}
    client = FederatedClient.query.filter_by(client_id=data.get("client_id")).first()
    if not client:
        return jsonify({"error": "Client not found"}), 404
    client.status = "Idle" if client.status == "Active" else "Active"
    db.session.commit()
    return jsonify({"client_id": client.client_id, "status": client.status})


@api_bp.route("/federated/reset", methods=["POST"])
@login_required
def federated_reset():
    reset_federated_state()
    TrainingHistory.query.delete()
    res = run_federated_round(local_epochs=3)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db.session.add(
        TrainingHistory(
            round_number=res["round_number"],
            participating_clients=res["participating_clients"],
            global_accuracy=res["global_accuracy"],
            global_loss=res["global_loss"],
            avg_local_accuracy=res["avg_local_accuracy"],
            aggregation_method="FedAvg",
            status="Completed",
            duration_ms=res["duration_ms"],
            created_at=now,
        )
    )
    for cm in res["client_metrics"]:
        c = FederatedClient.query.filter_by(client_id=cm["client_id"]).first()
        if c:
            c.local_accuracy = cm["local_accuracy"]
            c.local_loss = cm["local_loss"]
            c.last_sync = now
    db.session.commit()
    return jsonify({"message": "Federated Learning state reset and Round 1 initialized."})


@api_bp.route("/threat-intel", methods=["GET", "POST"])
@login_required
def threat_intel_api():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        indicator_hash = (data.get("indicator_hash") or "").strip()
        threat_name = (data.get("threat_name") or "").strip()
        if not indicator_hash or not threat_name:
            return jsonify({"error": "Indicator hash and threat name are required."}), 400
        item = ThreatIntelligence(
            indicator_hash=indicator_hash,
            indicator_type=data.get("indicator_type", "SHA-256"),
            threat_name=threat_name,
            classification=data.get("classification", "Ransomware"),
            severity=data.get("severity", "High"),
            source_org=data.get("source_org") or current_user.organization or "RansomFed SOC",
            confidence=float(data.get("confidence", 90.0)),
            description=data.get("description", ""),
            shared_by_user_id=current_user.id,
        )
        db.session.add(item)
        db.session.add(
            Alert(
                title=f"New Threat Indicator Shared: {threat_name}",
                message=f"Shared by {item.source_org} ({item.severity} severity).",
                severity=item.severity,
                category="Threat Intel",
                source=item.source_org,
            )
        )
        db.session.commit()
        return jsonify({"id": item.id, "message": "Threat indicator shared across federated network."})

    q = (request.args.get("q") or "").strip().lower()
    sev = (request.args.get("severity") or "").strip()
    items = ThreatIntelligence.query.order_by(ThreatIntelligence.created_at.desc()).all()
    results = []
    for i in items:
        if q and q not in i.threat_name.lower() and q not in i.indicator_hash.lower() and q not in i.source_org.lower():
            continue
        if sev and sev != "All" and i.severity != sev:
            continue
        results.append({
            "id": i.id,
            "indicator_hash": i.indicator_hash,
            "indicator_type": i.indicator_type,
            "threat_name": i.threat_name,
            "classification": i.classification,
            "severity": i.severity,
            "source_org": i.source_org,
            "confidence": i.confidence,
            "description": i.description,
            "created_at": i.created_at.strftime("%Y-%m-%d %H:%M"),
        })
    return jsonify(results)


@api_bp.route("/threat-intel/<int:item_id>", methods=["DELETE"])
@login_required
def delete_threat_intel(item_id):
    item = ThreatIntelligence.query.get_or_404(item_id)
    db.session.delete(item)
    db.session.commit()
    return jsonify({"message": "Threat indicator removed."})


@api_bp.route("/cicd/scan", methods=["POST"])
@login_required
def cicd_trigger_scan():
    data = request.get_json(silent=True) or {}
    pipeline_name = (data.get("pipeline_name") or "cloud-app-pipeline").strip()
    repository = (data.get("repository") or "github.com/org/cloud-app").strip()
    branch = (data.get("branch") or "main").strip()
    scenario = data.get("scenario", "auto")

    scan = simulate_pipeline_scan(
        pipeline_name=pipeline_name,
        repository=repository,
        branch=branch,
        trigger_user=current_user.username,
        scenario=scenario,
    )
    record = CICDPipeline(
        pipeline_name=scan["pipeline_name"],
        repository=scan["repository"],
        branch=scan["branch"],
        commit_sha=scan["commit_sha"],
        trigger_user=scan["trigger_user"],
        overall_status=scan["overall_status"],
        risk_score=scan["risk_score"],
        stages_json=scan["stages_json"],
        vulnerabilities_count=scan["vulnerabilities_count"],
        scan_summary=scan["scan_summary"],
    )
    db.session.add(record)

    if scan["overall_status"] in ("Blocked", "Warning"):
        sev = "Critical" if scan["overall_status"] == "Blocked" else "High"
        db.session.add(
            Alert(
                title=f"CI/CD Pipeline {scan['overall_status']}: {pipeline_name}",
                message=scan["scan_summary"],
                severity=sev,
                category="CI/CD Pipeline",
                source="CI/CD Security Monitor",
            )
        )
    db.session.commit()
    return jsonify({"id": record.id, **scan})


@api_bp.route("/alerts/<int:alert_id>/read", methods=["POST"])
@login_required
def mark_alert_read(alert_id):
    a = Alert.query.get_or_404(alert_id)
    a.is_read = True
    db.session.commit()
    return jsonify({"message": "Alert marked as read."})


@api_bp.route("/alerts/read-all", methods=["POST"])
@login_required
def mark_all_alerts_read():
    Alert.query.update({Alert.is_read: True})
    db.session.commit()
    return jsonify({"message": "All alerts marked as read."})


@api_bp.route("/alerts/<int:alert_id>", methods=["DELETE"])
@login_required
def delete_alert(alert_id):
    a = Alert.query.get_or_404(alert_id)
    db.session.delete(a)
    db.session.commit()
    return jsonify({"message": "Alert deleted."})


@api_bp.route("/reports/generate", methods=["POST"])
@login_required
def generate_report():
    data = request.get_json(silent=True) or {}
    report_type = data.get("report_type", "Overall Security")
    fmt = (data.get("format", "PDF")).upper()
    if fmt not in ("PDF", "CSV"):
        fmt = "PDF"

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_slug = report_type.lower().replace(" ", "_").replace("/", "_")
    filename = f"{safe_slug}_{ts}.{fmt.lower()}"
    filepath = os.path.join(current_app.config["REPORTS_FOLDER"], filename)

    headers, rows, kpis = [], [], []
    if report_type == "Ransomware Detection":
        items = DetectionResult.query.order_by(DetectionResult.created_at.desc()).all()
        headers = ["ID", "Filename", "Status", "Risk", "Confidence", "Model"]
        rows = [[d.id, d.uploaded_file.original_filename, d.status, d.risk_level, f"{d.confidence_score}%", d.model_used] for d in items]
        kpis = [("Total Scanned", len(items)), ("Ransomware", sum(1 for x in items if x.status == "Ransomware"))]
    elif report_type == "Threat Classification":
        items = ThreatIntelligence.query.order_by(ThreatIntelligence.created_at.desc()).all()
        headers = ["ID", "Threat Name", "Class", "Severity", "Source Org", "Confidence"]
        rows = [[i.id, i.threat_name, i.classification, i.severity, i.source_org, f"{i.confidence}%"] for i in items]
        kpis = [("Shared Indicators", len(items))]
    elif report_type == "Federated Learning":
        items = TrainingHistory.query.order_by(TrainingHistory.round_number.asc()).all()
        headers = ["Round", "Clients", "Global Acc", "Avg Local Acc", "Loss", "Method"]
        rows = [[h.round_number, h.participating_clients, f"{h.global_accuracy}%", f"{h.avg_local_accuracy}%", h.global_loss, h.aggregation_method] for h in items]
        kpis = [("Total Rounds", len(items)), ("Latest Global Accuracy", f"{items[-1].global_accuracy}%" if items else "N/A")]
    elif report_type == "CI/CD Security":
        items = CICDPipeline.query.order_by(CICDPipeline.created_at.desc()).all()
        headers = ["ID", "Pipeline", "Branch", "Status", "Risk Score", "Vulns"]
        rows = [[p.id, p.pipeline_name, p.branch, p.overall_status, p.risk_score, p.vulnerabilities_count] for p in items]
        kpis = [("Pipelines Monitored", len(items)), ("Blocked", sum(1 for p in items if p.overall_status == "Blocked"))]
    else:
        report_type = "Overall Security"
        det_cnt = DetectionResult.query.count()
        ransom_cnt = DetectionResult.query.filter_by(status="Ransomware").count()
        fl_cnt = TrainingHistory.query.count()
        pipe_cnt = CICDPipeline.query.count()
        kpis = [
            ("Total Files Monitored", det_cnt),
            ("Ransomware Detected", ransom_cnt),
            ("FL Rounds Completed", fl_cnt),
            ("CI/CD Pipelines Scanned", pipe_cnt),
        ]
        headers = ["Category", "Metric", "Value"]
        rows = [[k, "Count", v] for k, v in kpis]

    if fmt == "CSV":
        generate_csv_report(filepath, headers, rows)
    else:
        generate_pdf_report(
            filepath,
            title=f"RansomFed - {report_type} Report",
            subtitle="Federated Ransomware Detection & CI/CD Supply Chain Security",
            kpis=kpis,
            headers=headers,
            rows=rows,
        )

    rep = Report(
        title=f"{report_type} Report ({fmt})",
        report_type=report_type,
        format=fmt,
        file_path=filepath,
        generated_by=current_user.username,
        summary=f"Generated {len(rows)} records in {fmt} format.",
    )
    db.session.add(rep)
    db.session.commit()
    return jsonify({"id": rep.id, "title": rep.title, "download_url": f"/api/reports/download/{rep.id}"})


@api_bp.route("/reports/download/<int:report_id>")
@login_required
def download_report(report_id):
    rep = Report.query.get_or_404(report_id)
    if not os.path.exists(rep.file_path):
        return jsonify({"error": "Report file missing on disk"}), 404
    return send_file(rep.file_path, as_attachment=True)


@api_bp.route("/settings/update", methods=["POST"])
@login_required
def update_settings():
    data = request.get_json(silent=True) or {}
    for k, v in data.items():
        s = PlatformSetting.query.filter_by(key=k).first()
        if s:
            s.value = str(v)
        else:
            db.session.add(PlatformSetting(key=k, value=str(v)))
        if k == "active_ml_model":
            for m in MLModelMetric.query.all():
                m.is_active = (m.model_name == str(v))
    db.session.commit()
    return jsonify({"message": "Platform settings saved successfully."})
