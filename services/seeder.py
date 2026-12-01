import json
import hashlib
from datetime import datetime, timedelta, timezone
from database import db
from models import (
    User,
    UploadedFile,
    FileAnalysis,
    DetectionResult,
    ThreatRecord,
    FederatedClient,
    TrainingHistory,
    ThreatIntelligence,
    CICDPipeline,
    Alert,
    MLModelMetric,
    PlatformSetting,
)
from ml_models.ml_engine import train_all_models, get_saved_models_status
from federated_learning.fed_engine import DEFAULT_CLIENTS, run_federated_round
from services.cicd_scanner import simulate_pipeline_scan


def seed_initial_data():
    """Populate database with initial users, trained ML models, FL rounds, and realistic demo telemetry."""
    if User.query.first() is not None:
        return

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    # 1. Default Users (RBAC: admin, analyst, viewer)
    admin = User(username="admin", email="admin@ransomfed.io", full_name="Dr. Elena Vance", organization="RansomFed Global SOC", role="admin")
    admin.set_password("Admin@123")
    analyst = User(username="analyst", email="analyst@ransomfed.io", full_name="Marcus Chen", organization="FinTech Corp SOC", role="analyst")
    analyst.set_password("Analyst@123")
    viewer = User(username="viewer", email="viewer@ransomfed.io", full_name="Sara Jenkins", organization="CloudOps Audit", role="viewer")
    viewer.set_password("Viewer@123")
    db.session.add_all([admin, analyst, viewer])
    db.session.flush()

    # 2. Platform Settings
    defaults = {
        "active_ml_model": "Random Forest",
        "entropy_threshold": "7.0",
        "auto_alert_on_ransomware": "true",
        "fl_aggregation_method": "FedAvg",
        "cicd_block_threshold": "80.0",
    }
    for k, v in defaults.items():
        db.session.add(PlatformSetting(key=k, value=v))

    # 3. Train ML Models if not already trained
    status = get_saved_models_status()
    metrics_list = train_all_models(n_samples=1800, seed=42) if len(status["available_models"]) < 5 else train_all_models(n_samples=1800, seed=42)
    for m in metrics_list:
        db.session.add(
            MLModelMetric(
                model_name=m["model_name"],
                algorithm=m["algorithm"],
                accuracy=m["accuracy"],
                precision=m["precision"],
                recall=m["recall"],
                f1_score=m["f1_score"],
                confusion_matrix_json=json.dumps(m["confusion_matrix"]),
                training_samples=m["training_samples"],
                is_active=(m["model_name"] == "Random Forest"),
            )
        )

    # 4. Federated Learning Clients & 3 Initial FedAvg Rounds
    for c in DEFAULT_CLIENTS:
        db.session.add(
            FederatedClient(
                client_id=c["client_id"],
                organization_name=c["organization_name"],
                region=c["region"],
                status="Active",
                dataset_size=c["dataset_size"],
                local_accuracy=0.0,
                local_loss=0.0,
                communication_status="Encrypted TLS 1.3",
                last_sync=now,
            )
        )
    db.session.flush()

    for r in range(3):
        round_res = run_federated_round(local_epochs=3)
        db.session.add(
            TrainingHistory(
                round_number=round_res["round_number"],
                participating_clients=round_res["participating_clients"],
                global_accuracy=round_res["global_accuracy"],
                global_loss=round_res["global_loss"],
                avg_local_accuracy=round_res["avg_local_accuracy"],
                aggregation_method=round_res["aggregation_method"],
                status="Completed",
                duration_ms=round_res["duration_ms"],
                created_at=now - timedelta(hours=3 - r),
            )
        )
        for cm in round_res["client_metrics"]:
            client = FederatedClient.query.filter_by(client_id=cm["client_id"]).first()
            if client:
                client.local_accuracy = cm["local_accuracy"]
                client.local_loss = cm["local_loss"]
                client.last_sync = now - timedelta(hours=3 - r)

    # 5. Seed Initial Safe Static File Analysis & Detection Records (Clearly labeled simulated baseline)
    sample_files = [
        ("build_artifact_v2.4.tar.gz", ".gz", 245120, 5.12, 0, False, 14.5, "Benign", "Benign", "Low", 96.4, "Trained ML Model", 5),
        ("invoice_macro_dropper.ps1", ".ps1", 18432, 6.45, 3, False, 58.0, "Suspicious", "Obfuscated / Anomalous Artifact", "Medium", 89.2, "Trained ML Model", 4),
        ("lockbit_sim_payload.enc", ".enc", 1048576, 7.89, 8, True, 94.0, "Ransomware", "File-Encrypting Ransomware Behavior", "Critical", 98.7, "Trained ML Model", 3),
        ("requirements_lock.json", ".json", 12800, 4.35, 0, False, 8.2, "Benign", "Benign", "Low", 99.1, "Trained ML Model", 2),
        ("crypto_locker_stub.exe", ".exe", 512000, 7.62, 6, True, 88.5, "Ransomware", "File-Encrypting Ransomware Behavior", "Critical", 95.8, "Trained ML Model", 1),
        ("ci_deploy_helper.sh", ".sh", 4096, 4.80, 1, False, 22.0, "Benign", "Benign", "Low", 94.0, "Trained ML Model", 1),
    ]
    for idx, (fname, ext, fsize, ent, sus_cnt, pe_anom, bscore, status_lbl, ttype, risk, conf, pred_src, days_ago) in enumerate(sample_files):
        ts = now - timedelta(days=days_ago, hours=idx * 2)
        sha = hashlib.sha256(f"{fname}-{idx}".encode()).hexdigest()
        uf = UploadedFile(
            user_id=admin.id,
            original_filename=fname,
            stored_filename=f"sim_{fname}",
            file_size=fsize,
            file_extension=ext,
            mime_type="application/octet-stream",
            sha256_hash=sha,
            uploaded_at=ts,
        )
        db.session.add(uf)
        db.session.flush()

        fa = FileAnalysis(
            file_id=uf.id,
            entropy=ent,
            suspicious_strings_count=sus_cnt,
            suspicious_indicators=json.dumps([f"Baseline simulated static sample (entropy={ent})"]),
            pe_header_anomaly=pe_anom,
            behavior_score=bscore,
            analyzed_at=ts,
        )
        db.session.add(fa)

        dr = DetectionResult(
            file_id=uf.id,
            user_id=admin.id,
            status=status_lbl,
            threat_type=ttype,
            risk_level=risk,
            confidence_score=conf,
            model_used="Random Forest",
            prediction_source=pred_src,
            details=f"Simulated baseline artifact ({fname}) classified as {status_lbl}.",
            created_at=ts,
        )
        db.session.add(dr)
        db.session.flush()

        if status_lbl in ("Ransomware", "Suspicious"):
            db.session.add(
                ThreatRecord(
                    detection_id=dr.id,
                    threat_name=f"{status_lbl}: {fname}",
                    family="LockBit-Sim" if status_lbl == "Ransomware" else "ObfuscatedScript",
                    severity=risk,
                    indicators=f"Entropy={ent}, SuspiciousStrings={sus_cnt}",
                    source="Static ML Scanner (Baseline)",
                    detected_at=ts,
                )
            )

    # 6. Threat Intelligence Feed
    intel_samples = [
        ("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "LockBit 3.0 CI/CD Dropper", "Ransomware", "Critical", "FinTech Corp SOC", 97.5, "Simulated IOC shared via Federated Threat Intelligence exchange."),
        ("4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce", "PyPI Typosquat Encryptor", "Supply Chain", "High", "DevSecOps Hub", 93.0, "Malicious setup.py hook attempting local workspace encryption."),
        ("6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b", "BlackCat Rust Artifact", "Ransomware", "Critical", "MedSecure Health", 96.2, "High-entropy ELF binary targeting cloud backup volumes."),
        ("d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35", "Anomalous Container Entrypoint", "Suspicious", "Medium", "CloudOps Labs", 84.5, "Obfuscated shell entrypoint detected during Docker build stage."),
    ]
    for h, tname, cls, sev, org, conf, desc in intel_samples:
        db.session.add(
            ThreatIntelligence(
                indicator_hash=h,
                indicator_type="SHA-256",
                threat_name=tname,
                classification=cls,
                severity=sev,
                source_org=org,
                confidence=conf,
                description=desc,
                shared_by_user_id=admin.id,
            )
        )

    # 7. CI/CD Pipeline History
    pipelines = [
        ("ransomfed-core-api", "github.com/ransomfed/core-api", "main", "clean", 3),
        ("payment-gateway-svc", "github.com/fintech/payment-svc", "release/v2", "vulnerable_deps", 2),
        ("ml-inference-worker", "github.com/cloudops/ml-worker", "feat/fl-sync", "supply_chain_attack", 1),
        ("auth-microservice", "github.com/ransomfed/auth-svc", "main", "container_cve", 0),
    ]
    for pname, repo, br, scen, hrs in pipelines:
        scan = simulate_pipeline_scan(pname, repo, branch=br, trigger_user="github-actions", scenario=scen)
        db.session.add(
            CICDPipeline(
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
                created_at=now - timedelta(hours=hrs * 4),
            )
        )

    # 8. Initial Security Alerts
    alerts = [
        ("Ransomware Artifact Detected", "lockbit_sim_payload.enc flagged as Ransomware (98.7% confidence, Entropy 7.89).", "Critical", "Ransomware", "Static ML Scanner"),
        ("CI/CD Supply Chain Gate Blocked", "ml-inference-worker blocked at Dependency Scanning stage (Risk Score 91.5).", "Critical", "CI/CD Pipeline", "CI/CD Security Monitor"),
        ("Container CVE Warning", "auth-microservice base image has unpatched OS library CVEs.", "High", "CI/CD Pipeline", "Container Scanner"),
        ("Federated Round #3 Completed", "FedAvg aggregation completed across 5 organizations with global model sync.", "Low", "Federated Learning", "FL Coordinator"),
    ]
    for title, msg, sev, cat, src in alerts:
        db.session.add(Alert(title=title, message=msg, severity=sev, category=cat, source=src))

    db.session.commit()
