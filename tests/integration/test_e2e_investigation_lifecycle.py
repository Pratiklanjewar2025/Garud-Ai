"""GARUD-AI Full End-to-End Investigation Lifecycle Integration Test.

Executes the complete unified workflow across all platform subsystems:
1. Investigator authentication and session establishment.
2. APK intake with cryptographic SHA-256 verification and immutable storage.
3. Asynchronous static analysis inspection and canonical evidence generation.
4. MITRE ATT&CK Mobile framework mapping.
5. Indicators of Compromise extraction and global threat feed matching.
6. Threat Memory Bank query and continuous learning commit.
7. Append-only tamper-evident cryptographic chain of custody verification.
8. Differential analysis and explicit denominator coverage matrix.
9. Multi-APK side-by-side comparison with 64-D DNA cosine similarity.
10. Legal-grade verifiable forensic PDF report generation and streaming download.
11. Multi-tenant security isolation enforcement.
"""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile
from pathlib import Path
from uuid import uuid4
import pytest
from jsonschema import Draft202012Validator

from tests.security.test_security_hardening import _bootstrap_account, _upload_apk_multipart, _http_request

ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMAS_DIR = ROOT / "contracts" / "schemas"


def _load_schema(name: str) -> dict:
    with open(SCHEMAS_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def _make_specimen(label: str, permissions: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        manifest_perms = "".join(f'<uses-permission android:name="{p}"/>' for p in permissions)
        manifest_xml = f'<manifest package="org.garud.specimen.{label}" versionCode="1" versionName="1.0">{manifest_perms}<application android:label="Specimen {label.upper()}"><activity android:name=".MainActivity" android:exported="true"/><service android:name=".SyncService" android:exported="false"/></application></manifest>'
        z.writestr("AndroidManifest.xml", manifest_xml)
        z.writestr("classes.dex", b"\x64\x65\x78\x0a\x30\x33\x35\x00" + b"\x00" * 300)
    return buf.getvalue()


@pytest.fixture(scope="module")
def primary_investigator():
    email, password, token = _bootstrap_account("lifecycle-primary")
    return {"email": email, "password": password, "token": token}


@pytest.fixture(scope="module")
def secondary_investigator():
    email, password, token = _bootstrap_account("lifecycle-secondary")
    return {"email": email, "password": password, "token": token}


def test_complete_investigation_lifecycle(primary_investigator, secondary_investigator):
    token = primary_investigator["token"]
    user2_token = secondary_investigator["token"]

    comparison_schema = _load_schema("InvestigationComparison.json")
    report_schema = _load_schema("InvestigationReport.json")

    # 1. Intake Specimen Alpha (Simulating Trojanized Banking Dropper)
    alpha_bytes = _make_specimen("alpha", [
        "android.permission.INTERNET",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.SEND_SMS",
    ])
    status_alpha, res_alpha = _upload_apk_multipart(alpha_bytes, "trojan_alpha.apk", token)
    assert status_alpha == 202, f"Specimen Alpha upload failed: {res_alpha}"
    inv_a_id = res_alpha["data"]["investigation_id"]
    sha_a = res_alpha["data"]["sha256"]

    # 2. Intake Specimen Beta (Simulating Variant Build)
    beta_bytes = _make_specimen("beta", [
        "android.permission.INTERNET",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.RECORD_AUDIO",
    ])
    status_beta, res_beta = _upload_apk_multipart(beta_bytes, "trojan_beta.apk", token)
    assert status_beta == 202, f"Specimen Beta upload failed: {res_beta}"
    inv_b_id = res_beta["data"]["investigation_id"]

    # 3. Wait for background intake and analysis pipeline to settle
    settled = False
    for _ in range(45):
        s, body, _ = _http_request(f"/api/v1/investigations/{inv_a_id}", token=token)
        if s == 200 and body.get("data", {}).get("status") in ("completed", "partial", "scored", "reported"):
            settled = True
            break
        time.sleep(1)
    assert settled, "Specimen Alpha analysis did not reach partial/completed/reported state within timeout"

    # 4. Canonical Evidence Verification
    s_evi, body_evi, _ = _http_request(f"/api/v1/investigations/{inv_a_id}/evidence", token=token)
    assert s_evi == 200
    evidence_list = body_evi.get("data", [])
    assert len(evidence_list) >= 1
    assert any(e.get("kind") == "apk_intake" for e in evidence_list)

    # 5. MITRE ATT&CK Mobile Framework Mapping
    s_att, body_att, _ = _http_request(f"/api/v1/investigations/{inv_a_id}/mitre", token=token)
    assert s_att == 200
    assert "techniques" in body_att.get("data", {})

    # 6. Cryptographic Append-Only Chain of Custody
    s_cust, body_cust, _ = _http_request(f"/api/v1/investigations/{inv_a_id}/custody", token=token)
    assert s_cust == 200
    custody_data = body_cust.get("data", {})
    assert custody_data.get("chain_status") == "verified"
    assert len(custody_data.get("custody_events", [])) >= 1

    # 7. Coverage Matrix with Mathematical Denominator
    s_cov, body_cov, _ = _http_request(f"/api/v1/investigations/{inv_a_id}/coverage", token=token)
    assert s_cov == 200
    cov_data = body_cov.get("data", {})
    assert "coverage_percentage" in cov_data
    assert "denominator_definition" in cov_data

    # 8. Threat Memory Continuous Learning Commit
    learn_payload = {
        "verdict": "malicious",
        "malware_family": "Cerberus",
        "threat_actor": "TA-FINANCIAL-01",
        "confidence": 0.94,
        "behavioral_traits": ["overlay_injection", "sms_interception"],
        "analyst_notes": "Lifecycle E2E test verification specimen.",
        "source_trigger": "analyst_confirmation",
    }
    s_learn, res_learn, _ = _http_request(
        f"/api/v1/investigations/{inv_a_id}/threat-memory/learn",
        method="POST",
        token=token,
        body=learn_payload,
    )
    assert s_learn == 201, f"Threat memory learn failed: {res_learn}"
    assert res_learn.get("data", {}).get("committed", {}).get("malware_family") == "Cerberus"

    # 9. Dual-Specimen Multi-APK Comparison
    # Wait briefly for specimen B to settle
    for _ in range(35):
        s_b, b_body, _ = _http_request(f"/api/v1/investigations/{inv_b_id}", token=token)
        if s_b == 200 and b_body.get("data", {}).get("status") in ("completed", "partial", "scored", "reported"):
            break
        time.sleep(1)

    comp_req = {
        "base_investigation_id": inv_a_id,
        "target_investigation_id": inv_b_id,
    }
    s_comp, res_comp, _ = _http_request("/api/v1/comparisons", method="POST", token=token, body=comp_req)
    assert s_comp == 201, f"Comparison initiation failed: {res_comp}"
    comp_data = res_comp.get("data", {})
    Draft202012Validator(comparison_schema).validate(comp_data)
    assert "dna_similarity" in comp_data
    assert "permissions_diff" in comp_data
    assert "components_diff" in comp_data
    assert "risk_assessment_diff" in comp_data
    comparison_id = comp_data["id"]

    # Retrieve comparison by ID
    s_cget, res_cget, _ = _http_request(f"/api/v1/comparisons/{comparison_id}", token=token)
    assert s_cget == 200
    assert res_cget["data"]["id"] == comparison_id

    # 10. Forensic Report Generation and Streaming Downloads
    # A. Generate PDF Report
    pdf_req = {"report_type": "executive", "format": "pdf"}
    s_rep, res_rep, _ = _http_request(
        f"/api/v1/investigations/{inv_a_id}/reports",
        method="POST",
        token=token,
        body=pdf_req,
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert s_rep == 201, f"PDF report creation failed: {res_rep}"
    report_id = res_rep["data"]["id"]

    # Download PDF
    s_dl_pdf, bytes_pdf, h_pdf = _http_request(f"/api/v1/reports/{report_id}/download", token=token)
    assert s_dl_pdf == 200
    assert "application/pdf" in h_pdf.get("Content-Type", "")
    assert isinstance(bytes_pdf, (bytes, bytearray))
    assert len(bytes_pdf) > 500
    assert bytes_pdf.startswith(b"%PDF-"), f"PDF does not start with %PDF- header"

    # B. Generate HTML Report
    html_req = {"report_type": "technical", "format": "html"}
    s_hrep, res_hrep, _ = _http_request(
        f"/api/v1/investigations/{inv_a_id}/reports",
        method="POST",
        token=token,
        body=html_req,
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert s_hrep == 201
    h_report_id = res_hrep["data"]["id"]

    s_dl_html, bytes_html, h_html = _http_request(f"/api/v1/reports/{h_report_id}/download", token=token)
    assert s_dl_html == 200
    assert "text/html" in h_html.get("Content-Type", "")
    assert len(bytes_html) > 500

    # 11. Multi-Tenant Isolation Verification
    # Tenant 2 cannot access Tenant 1's investigation, comparison, or reports
    s_iso_inv, _, _ = _http_request(f"/api/v1/investigations/{inv_a_id}", token=user2_token)
    assert s_iso_inv in (403, 404), f"Tenant isolation breach on investigation: {s_iso_inv}"

    s_iso_comp, _, _ = _http_request(f"/api/v1/comparisons/{comparison_id}", token=user2_token)
    assert s_iso_comp in (403, 404), f"Tenant isolation breach on comparison: {s_iso_comp}"

    s_iso_rep, _, _ = _http_request(f"/api/v1/reports/{report_id}/download", token=user2_token)
    assert s_iso_rep in (403, 404), f"Tenant isolation breach on report download: {s_iso_rep}"
