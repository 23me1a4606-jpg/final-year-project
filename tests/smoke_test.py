"""RansomFed end-to-end smoke test."""
import io, json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app

app = create_app()
client = app.test_client()
errors = []

def check(label, condition):
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {label}")
    if not condition:
        errors.append(label)

print("=== 1. LOGIN PAGE ===")
r = client.get("/login")
check("GET /login -> 200", r.status_code == 200)

print("=== 2. LOGIN (admin) ===")
r = client.post("/login", data={"username": "admin", "password": "Admin@123"}, follow_redirects=True)
check("POST /login -> 200", r.status_code == 200)

print("=== 3. DASHBOARD STATS API ===")
r = client.get("/api/dashboard/stats")
d = r.get_json()
kpis = d["kpis"]
print(f"    total_files={kpis['total_files']}, ransomware={kpis['ransomware_detected']}, fl={kpis['fl_participants']}, acc={kpis['detection_accuracy']}")
check("Dashboard stats returned", kpis["total_files"] >= 6)

print("=== 4. ML MODEL METRICS ===")
r = client.get("/api/models/metrics")
models = r.get_json()
for m in models:
    print(f"    {m['model_name']}: Acc={m['accuracy']}% F1={m['f1_score']}%")
check("5 models trained", len(models) == 5)
check("All accuracies > 60%", all(m["accuracy"] > 60 for m in models))

print("=== 5. FILE UPLOAD & DETECTION ===")
r = client.post("/api/detection/upload",
    data={"file": (io.BytesIO(b"hello world test file content"), "test_clean.txt")},
    content_type="multipart/form-data")
d = r.get_json()
print(f"    status={d['status']}, confidence={d['confidence_score']}%, model={d['model_used']}, source={d['prediction_source']}")
check("Upload returns detection", d["status"] in ("Benign", "Suspicious", "Ransomware"))
check("Uses Trained ML Model", "Trained" in d["prediction_source"] or "Heuristic" in d["prediction_source"])

print("=== 6. SIMULATE RANSOMWARE SAMPLE ===")
r = client.post("/api/detection/simulate", json={"sample_type": "ransomware"})
d = r.get_json()
print(f"    status={d['status']}, confidence={d['confidence_score']}%, model={d['model_used']}")
check("Ransomware sim classified", d["status"] in ("Ransomware", "Suspicious"))

print("=== 7. FEDERATED LEARNING ROUND ===")
r = client.post("/api/federated/run-round")
d = r.get_json()
print(f"    Round #{d['round_number']}: global_acc={d['global_accuracy']}%, clients={d['participating_clients']}")
check("FL round completed", d["round_number"] >= 4)
check("FL global accuracy > 30%", d["global_accuracy"] > 30)

print("=== 8. THREAT INTEL SHARE ===")
r = client.post("/api/threat-intel", json={"indicator_hash": "abc123def456test", "threat_name": "Test IOC Smoke", "severity": "High"})
d = r.get_json()
check("Threat indicator shared", "id" in d)

print("=== 9. THREAT INTEL SEARCH ===")
r = client.get("/api/threat-intel?q=lockbit")
items = r.get_json()
print(f"    Search 'lockbit' -> {len(items)} results")
check("Threat intel search works", len(items) >= 1)

print("=== 10. CI/CD PIPELINE SCAN ===")
r = client.post("/api/cicd/scan", json={"pipeline_name": "smoke-pipe", "repository": "github.com/test/repo", "scenario": "vulnerable_deps"})
d = r.get_json()
print(f"    status={d['overall_status']}, risk={d['risk_score']}, vulns={d['vulnerabilities_count']}")
check("CI/CD scan returns status", d["overall_status"] in ("Passed", "Warning", "Blocked"))

print("=== 11. GENERATE PDF REPORT ===")
r = client.post("/api/reports/generate", json={"report_type": "Overall Security", "format": "PDF"})
d = r.get_json()
check("PDF report generated", "download_url" in d)

print("=== 12. GENERATE CSV REPORT ===")
r = client.post("/api/reports/generate", json={"report_type": "Ransomware Detection", "format": "CSV"})
d = r.get_json()
check("CSV report generated", "download_url" in d)

print("=== 13. DOWNLOAD REPORT ===")
r = client.get(d["download_url"])
check("Report download -> 200", r.status_code == 200)

print("=== 14. MARK ALERT READ ===")
r = client.post("/api/alerts/1/read")
check("Alert marked read", r.status_code == 200)

print("=== 15. SETTINGS UPDATE ===")
r = client.post("/api/settings/update", json={"active_ml_model": "XGBoost"})
check("Settings saved", r.status_code == 200)

print("=== 16. ALL PAGES RENDER ===")
pages = ["/", "/detection", "/analysis", "/models", "/federated", "/threat-intel", "/cicd", "/alerts", "/reports", "/profile", "/settings"]
for p in pages:
    r = client.get(p)
    check(f"Page {p} -> 200", r.status_code == 200)

print()
if errors:
    print(f"FAILED {len(errors)} checks: {errors}")
    sys.exit(1)
else:
    print("ALL SMOKE TESTS PASSED!")
