"""
Unit tests for GARUD-AI Phase 11: Comparison Engine and Forensic Reports.
Verifies:
1. Multi-APK side-by-side comparison engine (permissions, components, 64-D DNA similarity, IOCs).
2. JSON schema validation against InvestigationComparison.json and InvestigationReport.json.
3. Server-side forensic PDF builder (ReportLab) generating valid PDF byte streams.
4. Multi-format export (HTML, Markdown, JSON).
"""

import json
from pathlib import Path
import pytest
import jsonschema

from analysis.comparison.engine import (
    compute_investigation_comparison,
    cosine_similarity,
    classify_relationship,
)
from report.build import (
    build_forensic_report_pdf,
    build_forensic_report_markdown,
    build_forensic_report_html,
    build_forensic_report_json,
)

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "contracts" / "schemas"


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def test_cosine_similarity_and_classification():
    # Identical vectors
    v1 = [1.0] * 64
    assert pytest.approx(cosine_similarity(v1, v1), rel=1e-5) == 1.0
    assert classify_relationship(1.0, False) == "EXACT_MATCH"

    # Variant thresholds
    assert classify_relationship(0.92, False) == "KNOWN_VARIANT"
    assert classify_relationship(0.78, False) == "SUSPECTED_VARIANT"
    assert classify_relationship(0.55, False) == "RELATED_FAMILY"
    assert classify_relationship(0.30, False) == "DISTANT"
    assert classify_relationship(0.10, False) == "UNRELATED"

    # Orthogonal vectors
    v2 = [1.0 if i < 32 else 0.0 for i in range(64)]
    v3 = [0.0 if i < 32 else 1.0 for i in range(64)]
    assert pytest.approx(cosine_similarity(v2, v3), rel=1e-5) == 0.0

    # Empty vectors fallback
    assert cosine_similarity([], []) == 0.0
    assert cosine_similarity([1.0, 2.0], [1.0]) == 0.0


def test_comparison_engine_deltas_and_schema():
    comparison_schema = load_schema("InvestigationComparison.json")

    inv_a = {
        "id": "11111111-1111-1111-1111-111111111111",
        "case_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "status": "completed",
        "coverage_status": "full",
        "sample_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
    }
    inv_b = {
        "id": "22222222-2222-2222-2222-222222222222",
        "case_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "status": "completed",
        "coverage_status": "full",
        "sample_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
    }

    meta_a = {
        "package_name": "com.target.bank",
        "version_name": "1.0.0",
        "version_code": 100,
        "min_sdk": 26,
        "target_sdk": 33,
        "size_bytes": 15000000,
        "debuggable": False,
        "label": "Target Bank",
        "sha256": "1111111111111111111111111111111111111111111111111111111111111111",
    }
    meta_b = {
        "package_name": "com.target.bank.clone",
        "version_name": "1.0.1",
        "version_code": 101,
        "min_sdk": 26,
        "target_sdk": 34,
        "size_bytes": 16500000,
        "debuggable": True,
        "label": "Target Bank Secure",
        "sha256": "2222222222222222222222222222222222222222222222222222222222222222",
    }

    perms_a = [
        {"name": "android.permission.INTERNET", "category": "normal", "sensitive": False},
        {"name": "android.permission.READ_SMS", "category": "dangerous", "sensitive": True},
    ]
    perms_b = [
        {"name": "android.permission.INTERNET", "category": "normal", "sensitive": False},
        {"name": "android.permission.SEND_SMS", "category": "dangerous", "sensitive": True},
        {"name": "android.permission.RECORD_AUDIO", "category": "dangerous", "sensitive": True},
    ]

    comps_a = [
        {"name": "com.target.bank.MainActivity", "kind": "activity", "exported": True},
        {"name": "com.target.bank.AuthService", "kind": "service", "exported": False},
    ]
    comps_b = [
        {"name": "com.target.bank.MainActivity", "kind": "activity", "exported": True},
        {"name": "com.target.bank.CloneReceiver", "kind": "receiver", "exported": True},
    ]

    evasion_a = []
    evasion_b = [
        {"rule_id": "EVASION_EMULATOR_CHECK", "title": "Emulator Detection Detected", "severity": "high"}
    ]

    # Deterministic DNA vectors
    dna_a = [0.1] * 64
    dna_b = [0.1] * 32 + [0.2] * 32

    feeds_a = [{"indicator": "192.168.1.1", "source": "AbuseIPDB", "confidence": 85}]
    feeds_b = [
        {"indicator": "192.168.1.1", "source": "AbuseIPDB", "confidence": 85},
        {"indicator": "http://evil.com/payload.apk", "source": "URLhaus", "confidence": 95},
    ]

    diff = compute_investigation_comparison(
        inv_a=inv_a,
        inv_b=inv_b,
        meta_a=meta_a,
        meta_b=meta_b,
        perms_a=perms_a,
        perms_b=perms_b,
        comps_a=comps_a,
        comps_b=comps_b,
        evasion_a=evasion_a,
        evasion_b=evasion_b,
        dna_a=dna_a,
        dna_b=dna_b,
        feeds_a=feeds_a,
        feeds_b=feeds_b,
        risk_a=35.0,
        risk_b=82.0,
        attack_a=["T1418", "T1437"],
        attack_b=["T1418", "T1628", "T1629"],
        comparison_id="33333333-3333-3333-3333-333333333333",
        created_at="2026-10-23T12:00:00Z",
    )

    # Validate deltas
    assert "android.permission.INTERNET" in diff["permissions_diff"]["shared"]
    assert "android.permission.SEND_SMS" in diff["permissions_diff"]["added"]
    assert "android.permission.READ_SMS" in diff["permissions_diff"]["removed"]
    assert diff["permissions_diff"]["added_count"] == 2
    assert diff["permissions_diff"]["removed_count"] == 1

    # Validate components delta
    assert diff["components_diff"]["added_count"] == 1
    assert diff["components_diff"]["removed_count"] == 1
    assert diff["components_diff"]["shared_count"] == 1

    # Validate DNA cosine similarity
    assert 0.0 < diff["dna_similarity"]["similarity_score"] <= 1.0

    # Validate Risk shift
    assert diff["risk_assessment_diff"]["score_delta"] == 47.0
    assert diff["risk_assessment_diff"]["base_severity"] == "medium"
    assert diff["risk_assessment_diff"]["target_severity"] == "critical"

    # Validate ATT&CK overlap
    assert diff["mitre_attack_diff"]["shared_techniques"] == ["T1418"]
    assert "T1628" in diff["mitre_attack_diff"]["target_only"]

    # Validate narrative summary is present
    assert len(diff["comparison_summary"]["narrative"]) > 20

    # Validate against JSON schema
    jsonschema.validate(instance=diff, schema=comparison_schema)


def test_forensic_pdf_generation():
    report_data = {
        "title": "GARUD-AI Executive Forensic Report — org.cybergarud.sample",
        "case_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "run_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "sample_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "report_type": "executive",
        "format": "pdf",
        "risk_score": 78,
        "risk_severity": "high",
        "summary": "Sample demonstrates high risk cleartext and evasion indicators.",
        "executive_summary": "High risk specimen analyzed under isolated conditions.",
        "ai_insights": {
            "executive_summary": "High risk specimen analyzed under isolated conditions.",
            "technical_summary": "Sample demonstrates high risk cleartext and evasion indicators.",
            "critical_capabilities": ["Cleartext communication", "Emulator detection"],
            "attribution_cues": ["BankBot family indicators"],
            "recommended_defenses": ["Enforce network security config"],
        },
        "attack_matrix": {
            "techniques": [{"id": "T1418", "name": "Application Discovery", "tactic": "Discovery"}],
            "tactics": ["Discovery"],
        },
        "ioc_summary": {"total": 1, "items": [{"kind": "domain", "canonical_value": "malware.domain.evil"}]},
        "limitations": ["Enclave offline mode", "Dynamic runner offline"],
        "evidence_manifest": [{"name": "Static Manifest", "points": 10}],
        "created_at": "2026-10-23T12:00:00Z",
    }

    # Generate PDF
    pdf_bytes = build_forensic_report_pdf(report_data)
    assert isinstance(pdf_bytes, (bytes, bytearray))
    assert len(pdf_bytes) > 200
    assert pdf_bytes.startswith(b"%PDF-")


def test_report_exporters_and_schema():
    report_schema = load_schema("InvestigationReport.json")

    report_data = {
        "schema_version": "1.0.0",
        "id": "44444444-4444-4444-4444-444444444444",
        "case_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "run_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "sample_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "report_type": "technical",
        "format": "pdf",
        "title": "GARUD-AI Technical Forensic Report — org.cybergarud.sample",
        "risk_score": 65,
        "risk_severity": "high",
        "summary": "Technical decompilation observed suspicious API references.",
        "executive_summary": "Technical review completed.",
        "ai_insights": {
            "technical_summary": "Technical decompilation observed suspicious API references.",
            "critical_capabilities": ["Dynamic reflection"],
            "recommended_defenses": ["Code hardening"],
        },
        "attack_matrix": {
            "techniques": [{"id": "T1418", "name": "Application Discovery", "tactic": "Discovery"}],
            "tactics": ["Discovery"],
        },
        "ioc_summary": {"total": 0, "items": []},
        "limitations": ["Dynamic runner disabled (RUNNER_ENABLED=false)"],
        "evidence_manifest": [{"name": "Bytecode Scan", "points": 25}],
        "created_at": "2026-10-23T12:00:00Z",
    }

    # Markdown export
    md = build_forensic_report_markdown(report_data)
    assert "GARUD-AI Technical Forensic Report" in md

    # HTML export
    html = build_forensic_report_html(report_data)
    assert "<!DOCTYPE html>" in html

    # JSON export
    raw_json = build_forensic_report_json(report_data)
    loaded = json.loads(raw_json)
    assert loaded["report_type"] == "technical"

    # Schema validation against InvestigationReport.json
    jsonschema.validate(instance=report_data, schema=report_schema)
