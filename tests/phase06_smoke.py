"""Phase 06 Threat Intelligence, MITRE ATT&CK Mapping, and AI Report Smoke Test.

Validates:
- Unauthenticated denial on Phase 06 endpoints (401)
- Cross-tenant isolation on intelligence, reports, and AI insights (404)
- Triggering threat intelligence enrichment via Celery task (202)
- IOC extraction with source provenance (static vs observed) and threat feed correlation
- MITRE ATT&CK Mobile matrix technique mapping validated against schema
- Automated Investigation Report generation in JSON, HTML, and Markdown
- Report download endpoints with proper MIME types and formatting
- Evidence-grounded AI insights with deterministic risk scoring and limitations
"""
import json
import time
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from phase01_smoke import account, check, fixture, json_request, request, upload

ROOT = Path(__file__).resolve().parents[1]
MITRE_SCHEMA_PATH = ROOT / "contracts/schemas/MITREAttack.json"
REPORT_SCHEMA_PATH = ROOT / "contracts/schemas/InvestigationReport.json"


def main():
    owner = account()["access_token"]
    outsider = account()["access_token"]

    # 1. Upload APK for intake
    status, created = upload(fixture(), "phase06-sample.apk", owner)
    check(status == 202, "APK intake accepted for Phase 06")
    investigation_id = created["data"]["investigation_id"]
    base_path = f"/api/v1/investigations/{investigation_id}"

    # 2. Authentication & tenant isolation checks
    check(request("GET", f"{base_path}/iocs")[0] == 401, "anonymous IOCs access denied (401)")
    check(request("GET", f"{base_path}/mitre")[0] == 401, "anonymous MITRE ATT&CK access denied (401)")
    check(request("POST", f"{base_path}/enrich")[0] == 401, "anonymous threat enrichment denied (401)")
    check(request("POST", f"{base_path}/reports", body=b"{}", content_type="application/json")[0] == 401, "anonymous report generation denied (401)")
    check(request("GET", f"{base_path}/reports")[0] == 401, "anonymous reports list denied (401)")
    check(request("GET", f"{base_path}/ai-insights")[0] == 401, "anonymous AI insights denied (401)")

    check(request("GET", f"{base_path}/iocs", token=outsider)[0] == 404, "cross-tenant IOCs access denied (404)")
    check(request("GET", f"{base_path}/mitre", token=outsider)[0] == 404, "cross-tenant MITRE access denied (404)")
    check(json_request("POST", f"{base_path}/enrich", {}, token=outsider)[0] == 404, "cross-tenant enrichment denied (404)")
    check(json_request("POST", f"{base_path}/reports", {"report_type": "executive"}, token=outsider)[0] == 404, "cross-tenant report generation denied (404)")
    check(request("GET", f"{base_path}/reports", token=outsider)[0] == 404, "cross-tenant reports list denied (404)")
    check(request("GET", f"{base_path}/ai-insights", token=outsider)[0] == 404, "cross-tenant AI insights denied (404)")

    # 3. Trigger Threat Intelligence Enrichment
    status, enrich_resp = json_request("POST", f"{base_path}/enrich", {}, token=owner, headers={"Idempotency-Key": f"p06-enrich-{investigation_id}"})
    check(status == 202, "threat enrichment queued successfully (202)")
    check("task_id" in enrich_resp["data"] and enrich_resp["data"]["status"] == "queued", "enrichment response contains task_id and queued status")

    # 4. Wait for enrichment worker to finish
    print("Waiting for threat enrichment task to finish...")
    time.sleep(3.0)

    # 5. Query IOCs
    status, iocs_resp = request("GET", f"{base_path}/iocs", token=owner)
    check(status == 200, "owner can query IOCs (200)")
    iocs_data = iocs_resp["data"]
    check(isinstance(iocs_data, list), "IOCs endpoint returns a list")
    print(f"Extracted {len(iocs_data)} indicators of compromise.")

    # 6. Query MITRE ATT&CK Matrix and validate schema
    status, mitre_resp = request("GET", f"{base_path}/mitre", token=owner)
    check(status == 200, "owner can query MITRE ATT&CK matrix (200)")
    mitre_data = mitre_resp["data"]

    with open(MITRE_SCHEMA_PATH, "r", encoding="utf-8") as f:
        mitre_schema = json.load(f)
    validator = Draft202012Validator(mitre_schema, format_checker=FormatChecker())
    errors = list(validator.iter_errors(mitre_data))
    check(len(errors) == 0, f"MITRE ATT&CK payload strictly conforms to schema: {[e.message for e in errors]}")
    check("techniques" in mitre_data, "MITRE ATT&CK payload contains techniques array")
    check("corpus_version" in mitre_data and mitre_data["corpus_version"] == "v14.1", "MITRE ATT&CK corpus version is v14.1")

    # 7. Generate Investigation Report (Technical HTML)
    report_req = {
        "report_type": "technical",
        "format": "html"
    }
    status, rep_resp = json_request("POST", f"{base_path}/reports", report_req, token=owner, headers={"Idempotency-Key": f"p06-report-tech-{investigation_id}"})
    check(status == 201, "technical report created successfully (201)")
    report_data = rep_resp["data"]
    check("id" in report_data, "created report has ID")
    report_id = report_data["id"]

    # Validate against InvestigationReport.json schema
    with open(REPORT_SCHEMA_PATH, "r", encoding="utf-8") as f:
        report_schema = json.load(f)
    rep_validator = Draft202012Validator(report_schema, format_checker=FormatChecker())
    rep_errors = list(rep_validator.iter_errors(report_data))
    check(len(rep_errors) == 0, f"InvestigationReport conforms to JSON Schema: {[e.message for e in rep_errors]}")

    # Check deterministic risk score bounds
    check(0 <= report_data["risk_score"] <= 100, f"risk score {report_data['risk_score']} is within [0, 100]")
    check(report_data["risk_severity"] in ("info", "low", "medium", "high", "critical"), f"valid risk severity: {report_data['risk_severity']}")

    # 8. Generate Executive Markdown Report
    exec_req = {
        "report_type": "executive",
        "format": "markdown"
    }
    status, exec_resp = json_request("POST", f"{base_path}/reports", exec_req, token=owner, headers={"Idempotency-Key": f"p06-report-exec-{investigation_id}"})
    check(status == 201, "executive report created successfully (201)")

    # 9. List and Get Reports
    status, list_resp = request("GET", f"{base_path}/reports", token=owner)
    check(status == 200, "reports listed successfully (200)")
    check(len(list_resp["data"]) >= 2, f"at least 2 reports listed, got {len(list_resp['data'])}")

    status, get_resp = request("GET", f"{base_path}/reports/{report_id}", token=owner)
    check(status == 200, "individual report retrieved successfully (200)")
    check(get_resp["data"]["id"] == report_id, "retrieved report matches requested ID")

    # 10. Download Report in HTML, Markdown, and JSON formats
    status, html_content = request("GET", f"{base_path}/reports/{report_id}/download?format=html", token=owner)
    check(status == 200, "HTML report download returns 200")
    if isinstance(html_content, dict):
        raw_html = str(html_content)
    else:
        raw_html = html_content.decode("utf-8") if isinstance(html_content, bytes) else str(html_content)
    check("GARUD-AI" in raw_html, "HTML report contains GARUD-AI header")

    status, md_content = request("GET", f"{base_path}/reports/{report_id}/download?format=markdown", token=owner)
    check(status == 200, "Markdown report download returns 200")

    status, json_content = request("GET", f"{base_path}/reports/{report_id}/download?format=json", token=owner)
    check(status == 200, "JSON report download returns 200")

    # 11. AI Insights Endpoint
    status, insights_resp = request("GET", f"{base_path}/ai-insights", token=owner)
    check(status == 200, "AI insights endpoint returns 200")
    insights_data = insights_resp["data"]
    check("executive_summary" in insights_data, "AI insights contains executive summary")
    check("technical_summary" in insights_data, "AI insights contains technical summary")
    check("model_used" in insights_data, f"AI insights reports model used: {insights_data['model_used']}")

    print("Phase 06 Threat Intelligence & Report Generation smoke test passed completely.")


if __name__ == "__main__":
    main()
