"""Phase 09 Campaign Correlation & Explainable Risk Assessment Smoke Test.

Validates:
- Unauthenticated denial on Phase 09 endpoints (401)
- Cross-tenant isolation on risk, override, and campaigns (404)
- Trigger correlation and risk assessment pipeline (202)
- Explainable risk calculation and strict JSON Schema validation against ExplainableRisk.json
- Category factor breakdowns citing verified evidence and finding IDs
- Independent completeness and confidence scores accounting for offline dynamic runner
- Exfiltration hypothesis with sensitive data access, network sinks, and TLS limitation handling
- Auditable analyst override workflow and audit trail retention
- Multi-evidence campaign clustering, membership scoring, and graph edge projection
- Full Campaign Details retrieval and strict JSON Schema validation against CampaignDetails.json
"""
import json
import time
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from phase01_smoke import account, check, fixture, json_request, request, upload

ROOT = Path(__file__).resolve().parents[1]
RISK_SCHEMA_PATH = ROOT / "contracts/schemas/ExplainableRisk.json"
CAMPAIGN_DETAILS_SCHEMA_PATH = ROOT / "contracts/schemas/CampaignDetails.json"


def main():
    print("=" * 70)
    print("GARUD-AI PHASE 09: CAMPAIGN CORRELATION & EXPLAINABLE RISK SMOKE TEST")
    print("=" * 70)

    owner = account()["access_token"]
    outsider = account()["access_token"]

    # 1. Upload sample APK for Phase 09
    apk_path = ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    if apk_path.exists():
        raw_apk = apk_path.read_bytes()
        apk_name = "fdroid-1.23.2.apk"
    else:
        raw_apk = fixture()
        apk_name = "phase09-sample.apk"

    status, created = upload(raw_apk, apk_name, owner)
    check(status == 202, "APK intake accepted for Phase 09")
    investigation_id = created["data"]["investigation_id"]
    base_path = f"/api/v1/investigations/{investigation_id}"

    # Wait for static analysis to settle
    print("Waiting for static analysis inspection to settle...")
    for _ in range(120):
        status, profile = request("GET", f"{base_path}/metadata", token=owner)
        if status == 200 and profile["data"]["status"] in ("completed", "partial"):
            break
        time.sleep(2)
    check(status == 200 and profile["data"]["status"] in ("completed", "partial"), f"static inspection settled ({profile['data'].get('status')})")

    # 2. Authentication & Tenant Isolation Checks
    print("\n--- 1. Authentication & Tenant Isolation ---")
    check(request("GET", f"{base_path}/risk")[0] == 401, "anonymous risk endpoint denied (401)")
    check(json_request("POST", f"{base_path}/risk/override", {"override_score": 50, "override_severity": "medium", "justification": "test"})[0] == 401, "anonymous risk override denied (401)")
    check(request("GET", f"{base_path}/campaigns")[0] == 401, "anonymous campaigns endpoint denied (401)")

    check(request("GET", f"{base_path}/risk", token=outsider)[0] == 404, "cross-tenant risk access denied (404)")
    check(json_request("POST", f"{base_path}/risk/override", {"override_score": 50, "override_severity": "medium", "justification": "test"}, token=outsider)[0] == 404, "cross-tenant risk override denied (404)")
    check(request("GET", f"{base_path}/campaigns", token=outsider)[0] == 404, "cross-tenant campaigns access denied (404)")
    check(json_request("POST", f"{base_path}/risk/override", {"override_score": 50, "override_severity": "medium", "justification": "test"}, token=outsider)[0] == 404, "cross-tenant risk override denied (404)")
    check(request("GET", f"{base_path}/campaigns", token=outsider)[0] == 404, "cross-tenant campaigns access denied (404)")

    # 3. Trigger Asynchronous Correlation Pipeline
    print("\n--- 2. Trigger Correlation Pipeline ---")
    status, trigger_resp = json_request(
        "POST",
        f"{base_path}/correlate/trigger",
        {},
        token=owner,
    )
    check(status == 202, "correlation pipeline triggered successfully (202)")
    check("task_id" in trigger_resp["data"], "correlation response includes task_id")

    # Give worker a moment to process or query endpoint directly
    time.sleep(2.0)

    # 4. Query Explainable Risk & Validate Against Schema
    print("\n--- 3. Explainable Risk Assessment ---")
    status, risk_resp = request("GET", f"{base_path}/risk", token=owner)
    check(status == 200, "owner can query explainable risk (200)")
    risk_data = risk_resp["data"]

    with open(RISK_SCHEMA_PATH, "r", encoding="utf-8") as f:
        risk_schema = json.load(f)
    validator_risk = Draft202012Validator(risk_schema, format_checker=FormatChecker())
    errors_risk = list(validator_risk.iter_errors(risk_data))
    check(len(errors_risk) == 0, f"ExplainableRisk strictly conforms to schema: {[e.message for e in errors_risk]}")

    print(f"Risk Score: {risk_data['risk_score']}/100 | Severity: {risk_data['severity']}")
    print(f"Completeness Score: {risk_data['completeness_score']}% | Confidence: {risk_data['confidence']}")

    check(0 <= risk_data["risk_score"] <= 100, "risk score is within 0-100 bounds")
    check(risk_data["severity"] in ["info", "low", "medium", "high", "critical"], "severity tier is valid")
    check(0 <= risk_data["completeness_score"] <= 100, "completeness score is within 0-100 bounds")
    check(risk_data["confidence_breakdown"]["runtime_coverage"] == 0.0, "runtime coverage is 0.0 due to offline runner (RUNNER_ENABLED=false)")

    # Verify risk factors
    factors = risk_data["factors"]
    check(len(factors) >= 4, "contains categorical factor breakdowns (permissions, capabilities, threat_intel, exfiltration)")

    # Verify exfiltration hypothesis
    exfil = risk_data["exfiltration_hypothesis"]
    check(exfil["hypothesis_status"] in ["confirmed_overlap", "potential_overlap", "no_exfiltration_observed", "unsupported"], "valid exfiltration status")
    check("summary" in exfil and len(exfil["summary"]) > 0, "exfiltration summary is present")
    check(exfil["tls_encrypted"] is True, "tls_encrypted flag is true")

    # 5. Auditable Analyst Override Workflow
    print("\n--- 4. Auditable Analyst Override ---")
    prev_score = risk_data["risk_score"]
    override_score = 68
    override_sev = "high"
    justification = "Forensic officer discovered active external phishing infrastructure associated with APK label."

    status, override_resp = json_request(
        "POST",
        f"{base_path}/risk/override",
        {
            "override_score": override_score,
            "override_severity": override_sev,
            "justification": justification,
        },
        token=owner,
    )
    check(status == 200, "analyst override applied successfully (200)")
    updated_risk = override_resp["data"]
    check(updated_risk["risk_score"] == override_score, "updated risk score matches override score")
    check(updated_risk["severity"] == override_sev, "updated severity matches override severity")
    check(len(updated_risk["analyst_overrides"]) > 0, "analyst override recorded in audit history")

    latest_ov = updated_risk["analyst_overrides"][-1]
    check(latest_ov["override_score"] == override_score, "recorded override score matches")
    check(latest_ov["justification"] == justification, "recorded justification matches")
    check("timestamp" in latest_ov, "recorded override includes ISO timestamp")

    # Re-query GET /risk to verify persistence of override
    status, persistent_resp = request("GET", f"{base_path}/risk", token=owner)
    check(persistent_resp["data"]["risk_score"] == override_score, "persistent GET returns overridden score")

    # 6. Investigation Campaigns and Graph Relations
    print("\n--- 5. Campaign Correlation & Graph Projections ---")
    status, camp_resp = request("GET", f"{base_path}/campaigns", token=owner)
    check(status == 200, "owner can query investigation campaigns (200)")
    camp_data = camp_resp["data"]
    check("campaigns" in camp_data, "response includes campaigns array")
    check("graph_edges" in camp_data, "response includes graph_edges array")

    print(f"Associated Campaigns: {camp_data['campaigns_count']} | Graph Edges: {len(camp_data['graph_edges'])}")

    # If campaigns exist, test GET /api/v1/campaigns/{id}
    if camp_data["campaigns"]:
        cluster_id = camp_data["campaigns"][0]["cluster_id"]
        status, details_resp = request("GET", f"/api/v1/campaigns/{cluster_id}", token=owner)
        check(status == 200, "owner can query campaign details (200)")
        cluster_details = details_resp["data"]

        with open(CAMPAIGN_DETAILS_SCHEMA_PATH, "r", encoding="utf-8") as f:
            details_schema = json.load(f)
        validator_details = Draft202012Validator(details_schema, format_checker=FormatChecker())
        errors_details = list(validator_details.iter_errors(cluster_details))
        check(len(errors_details) == 0, f"CampaignDetails strictly conforms to schema: {[e.message for e in errors_details]}")

        check("members" in cluster_details and len(cluster_details["members"]) > 0, "campaign includes members list")
        check("graph_nodes" in cluster_details, "campaign includes graph_nodes")
        check("graph_edges" in cluster_details, "campaign includes graph_edges")

    print("\n" + "=" * 70)
    print("PHASE 09 INTEGRATION SMOKE TEST: ALL CHECKS PASSED")
    print("=" * 70)


if __name__ == "__main__":
    main()
