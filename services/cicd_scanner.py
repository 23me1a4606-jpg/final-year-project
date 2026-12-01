import json
import random
import hashlib
from datetime import datetime, timezone


STAGE_NAMES = [
    "Source Code",
    "Dependency Scanning",
    "Build",
    "Security Testing",
    "Container Scanning",
    "Deployment",
]


def simulate_pipeline_scan(
    pipeline_name: str,
    repository: str,
    branch: str = "main",
    trigger_user: str = "ci-bot",
    scenario: str = "auto",
) -> dict:
    """Simulate a 6-stage cloud CI/CD supply-chain security scan.
    Clearly marks results as simulated when external CI/CD webhooks are not connected."""
    commit_sha = hashlib.sha1(f"{repository}{branch}{datetime.now(timezone.utc).isoformat()}".encode()).hexdigest()[:8]

    if scenario == "auto":
        scenario = random.choices(
            ["clean", "vulnerable_deps", "supply_chain_attack", "container_cve"],
            weights=[0.45, 0.25, 0.15, 0.15],
        )[0]

    stages = []
    vulns = 0
    risk_score = 8.0
    overall_status = "Passed"
    summary_notes = []

    for idx, stage in enumerate(STAGE_NAMES):
        st_status = "Passed"
        findings = 0
        detail = "No issues detected."

        if scenario == "vulnerable_deps" and stage == "Dependency Scanning":
            st_status = "Warning"
            findings = random.randint(2, 5)
            vulns += findings
            risk_score = 54.0
            overall_status = "Warning"
            detail = f"Found {findings} outdated packages with medium/high CVEs (simulated SBOM check)."
            summary_notes.append(detail)
        elif scenario == "supply_chain_attack":
            if stage in ("Source Code", "Dependency Scanning"):
                st_status = "Failed"
                findings = random.randint(3, 7)
                vulns += findings
                risk_score = 91.5
                overall_status = "Blocked"
                detail = "Detected typosquatted dependency & suspicious post-install encryption hook (simulated)."
                summary_notes.append(detail)
            elif idx >= 2:
                st_status = "Blocked"
                detail = "Halted by supply-chain policy gate."
        elif scenario == "container_cve" and stage == "Container Scanning":
            st_status = "Warning"
            findings = random.randint(2, 4)
            vulns += findings
            risk_score = 62.0
            overall_status = "Warning"
            detail = f"Base image contains {findings} unpatched OS library CVEs (simulated Trivy scan)."
            summary_notes.append(detail)
        elif scenario == "container_cve" and stage == "Deployment":
            st_status = "Warning"
            detail = "Deployed to staging with security waiver."

        stages.append({
            "step": idx + 1,
            "name": stage,
            "status": st_status,
            "findings": findings,
            "duration_sec": random.randint(6, 48),
            "detail": detail,
        })

    if not summary_notes:
        summary_notes.append("All 6 CI/CD supply-chain gates passed cleanly (simulated pipeline telemetry).")

    return {
        "pipeline_name": pipeline_name,
        "repository": repository,
        "branch": branch,
        "commit_sha": commit_sha,
        "trigger_user": trigger_user,
        "overall_status": overall_status,
        "risk_score": risk_score,
        "stages_json": json.dumps(stages),
        "stages": stages,
        "vulnerabilities_count": vulns,
        "scan_summary": " ".join(summary_notes),
    }
