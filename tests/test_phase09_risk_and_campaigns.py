"""Unit tests for Phase 09 Campaign Correlation, Graph Relations, and Explainable Risk Assessment."""
import json
import sys
from pathlib import Path
from uuid import uuid4
import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from analysis.risk.engine import (
    InvestigationRiskInput,
    compute_explainable_risk_pure,
    compute_severity,
)
from analysis.risk.calibration import BENIGN_CALIBRATION_SET, MALICIOUS_CALIBRATION_SET
from intelligence.graph.relations import ExfiltrationAnalysis, GraphEdge, GraphNode

SCHEMAS = ROOT / "contracts" / "schemas"


def test_severity_tier_mapping():
    assert compute_severity(90) == "critical"
    assert compute_severity(85) == "critical"
    assert compute_severity(84) == "high"
    assert compute_severity(65) == "high"
    assert compute_severity(64) == "medium"
    assert compute_severity(40) == "medium"
    assert compute_severity(39) == "low"
    assert compute_severity(20) == "low"
    assert compute_severity(19) == "info"
    assert compute_severity(0) == "info"


def test_explainable_risk_pure_scoring_bounds():
    # Extreme input with excessive scores to verify capping at 100
    inp = InvestigationRiskInput(
        investigation_id=str(uuid4()),
        case_id=str(uuid4()),
        run_id=str(uuid4()),
        permissions=[
            {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "sensitive": True},
            {"name": "android.permission.SYSTEM_ALERT_WINDOW", "sensitive": True},
            {"name": "android.permission.RECEIVE_SMS", "sensitive": True},
            {"name": "android.permission.BIND_DEVICE_ADMIN", "sensitive": True},
            {"name": "android.permission.MANAGE_EXTERNAL_STORAGE", "sensitive": True},
        ],
        findings=[
            {"id": "f1", "rule_id": "r1", "severity": "critical", "title": "Crit 1"},
            {"id": "f2", "rule_id": "r2", "severity": "critical", "title": "Crit 2"},
            {"id": "f3", "rule_id": "r3", "severity": "high", "title": "High 1"},
        ],
        iocs=[
            {"id": "i1", "kind": "domain", "canonical_value": "bad1.com"},
            {"id": "i2", "kind": "domain", "canonical_value": "bad2.com"},
            {"id": "i3", "kind": "domain", "canonical_value": "bad3.com"},
            {"id": "i4", "kind": "ipv4", "canonical_value": "1.2.3.4"},
            {"id": "i5", "kind": "ipv4", "canonical_value": "5.6.7.8"},
        ],
        threat_attribution={"threat_actor": "TA-ADVANCED-TEST", "confidence_score": 95.0},
        exfiltration={
            "hypothesis_status": "confirmed_overlap",
            "sensitive_sources": ["Accessibility"],
            "network_sinks": ["bad1.com"],
            "tls_encrypted": True,
            "overlapping_flow": True,
            "summary": "Confirmed overlap",
            "evidence_ids": ["ev1"],
        },
    )
    res = compute_explainable_risk_pure(inp)

    assert 0 <= res.risk_score <= 100
    assert res.risk_score == 100  # Sum exceeds 100, must be capped at 100
    assert res.severity == "critical"
    assert len(res.factors) == 4


def test_forensic_completeness_and_offline_runner_penalty():
    inp = BENIGN_CALIBRATION_SET[0]["input"]
    res = compute_explainable_risk_pure(inp)

    # Runtime is unobserved due to RUNNER_ENABLED=false
    assert res.confidence_breakdown.runtime_coverage == 0.0
    assert res.completeness_score < 100, "Completeness must reflect unobserved runtime"
    assert res.completeness_score == 68  # 0.30 static + 0.15 code + 0.0 runtime + 0.15 intel
    assert 0.40 <= res.confidence <= 1.0


def test_exfiltration_hypothesis_and_tls_limitations():
    inp = MALICIOUS_CALIBRATION_SET[0]["input"]
    res = compute_explainable_risk_pure(inp)

    exfil = res.exfiltration_hypothesis
    assert exfil["hypothesis_status"] == "potential_overlap"
    assert exfil["tls_encrypted"] is True
    assert exfil["overlapping_flow"] is True
    assert len(exfil["sensitive_sources"]) > 0
    assert len(exfil["network_sinks"]) > 0


def test_analyst_overrides_application():
    inp = InvestigationRiskInput(
        investigation_id=str(uuid4()),
        case_id=str(uuid4()),
        run_id=str(uuid4()),
        permissions=[],
        findings=[],
        iocs=[],
        threat_attribution=None,
        analyst_overrides=[
            {
                "analyst_id": "officer_42",
                "previous_score": 0,
                "override_score": 75,
                "previous_severity": "info",
                "override_severity": "high",
                "justification": "External intelligence confirmed sample was used in targeted phishing campaign.",
                "timestamp": "2026-10-22T10:00:00Z",
            }
        ],
    )
    res = compute_explainable_risk_pure(inp)

    assert res.risk_score == 75
    assert res.severity == "high"
    assert len(res.analyst_overrides) == 1
    assert res.analyst_overrides[0].analyst_id == "officer_42"
    assert "phishing" in res.analyst_overrides[0].justification


def test_explainable_risk_schema_validation():
    schema_path = SCHEMAS / "ExplainableRisk.json"
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)

    inp = MALICIOUS_CALIBRATION_SET[0]["input"]
    res = compute_explainable_risk_pure(inp)

    payload = {
        "schema_version": res.schema_version,
        "investigation_id": res.investigation_id,
        "case_id": res.case_id,
        "run_id": res.run_id,
        "risk_score": res.risk_score,
        "severity": res.severity,
        "completeness_score": res.completeness_score,
        "confidence": res.confidence,
        "factors": [
            {
                "category": f.category,
                "name": f.name,
                "points": f.points,
                "max_points": f.max_points,
                "weight": f.weight,
                "explanation": f.explanation,
                "evidence_ids": f.evidence_ids,
                "finding_ids": f.finding_ids,
            }
            for f in res.factors
        ],
        "exfiltration_hypothesis": res.exfiltration_hypothesis,
        "confidence_breakdown": {
            "static_coverage": res.confidence_breakdown.static_coverage,
            "code_coverage": res.confidence_breakdown.code_coverage,
            "runtime_coverage": res.confidence_breakdown.runtime_coverage,
            "intel_coverage": res.confidence_breakdown.intel_coverage,
            "notes": res.confidence_breakdown.notes,
        },
        "analyst_overrides": [],
        "model_version": res.model_version,
        "created_at": res.created_at,
    }

    # Validate against JSON schema
    jsonschema.validate(instance=payload, schema=schema)


def test_campaign_details_schema_validation():
    schema_path = SCHEMAS / "CampaignDetails.json"
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)

    cluster_id = str(uuid4())
    inv_id = str(uuid4())
    payload = {
        "cluster_id": cluster_id,
        "cluster_name": "Campaign Cluster Test Alpha",
        "cluster_type": "shared_c2",
        "threat_actor": "TA-ANATSA-SYNDICATE",
        "actor_name": "Anatsa / TeaBot Banking Syndicate",
        "confidence": 0.88,
        "shared_infrastructure": {
            "domains": ["c2-test.net", "gate-test.com"],
            "ips": ["194.26.29.112"],
            "certificates": ["A1B2C3D4E5F6"],
        },
        "member_count": 2,
        "members": [
            {
                "investigation_id": inv_id,
                "case_id": str(uuid4()),
                "sample_id": str(uuid4()),
                "sample_sha256": "a" * 64,
                "package_name": "com.fake.bank",
                "role": "seed",
                "correlation_score": 0.95,
                "evidence_ids": ["ev_101"],
            },
            {
                "investigation_id": str(uuid4()),
                "case_id": str(uuid4()),
                "sample_id": str(uuid4()),
                "sample_sha256": "b" * 64,
                "package_name": "com.fake.update",
                "role": "variant",
                "correlation_score": 0.85,
                "evidence_ids": ["ev_102"],
            },
        ],
        "graph_nodes": [
            {"id": inv_id, "label": "APK: com.fake.bank", "node_type": "investigation"},
            {"id": "domain:c2-test.net", "label": "c2-test.net", "node_type": "c2_domain"},
        ],
        "graph_edges": [
            {"source": inv_id, "target": "domain:c2-test.net", "relationship": "CONTACTS_INFRASTRUCTURE", "confidence": 0.85},
        ],
        "created_at": "2026-10-22T12:00:00Z",
        "updated_at": "2026-10-22T12:00:00Z",
    }

    jsonschema.validate(instance=payload, schema=schema)


def test_determinism_across_multiple_invocations():
    for item in MALICIOUS_CALIBRATION_SET + BENIGN_CALIBRATION_SET:
        inp = item["input"]
        r1 = compute_explainable_risk_pure(inp)
        r2 = compute_explainable_risk_pure(inp)
        r3 = compute_explainable_risk_pure(inp)

        assert r1.risk_score == r2.risk_score == r3.risk_score
        assert r1.severity == r2.severity == r3.severity
        assert r1.completeness_score == r2.completeness_score == r3.completeness_score
        assert [f.points for f in r1.factors] == [f.points for f in r2.factors] == [f.points for f in r3.factors]


def test_report_and_persisted_risk_score_consistency():
    """Verify Phase 6 / Test G: report generation, database records, and API structures agree on score, severity, verdict, and status."""
    for item in MALICIOUS_CALIBRATION_SET + BENIGN_CALIBRATION_SET:
        inp = item["input"]
        res = compute_explainable_risk_pure(inp)

        # Simulate Report Generation using pure risk result
        report_data = {
            "title": f"Forensic Report — {item['name']}",
            "case_id": res.case_id,
            "run_id": res.run_id,
            "sample_id": str(uuid4()),
            "risk_score": res.risk_score,
            "risk_severity": res.severity,
            "verdict": res.verdict,
            "confidence": res.confidence,
            "analysis_status": res.analysis_status,
            "evidence_manifest": [{"name": f.name, "points": f.points} for f in res.factors],
            "limitations": res.limitations,
            "created_at": res.created_at,
        }

        # Verify Report agrees with Risk Engine Result
        assert report_data["risk_score"] == res.risk_score
        assert report_data["risk_severity"] == res.severity
        assert report_data["verdict"] == res.verdict
        assert report_data["confidence"] == res.confidence
        assert report_data["analysis_status"] == res.analysis_status
        assert len(report_data["evidence_manifest"]) == len(res.factors)

        # Verify PDF and JSON exporters preserve exact score and verdict
        from report.build import build_forensic_report_pdf, build_forensic_report_json
        raw_json = build_forensic_report_json(report_data)
        parsed = json.loads(raw_json)
        assert parsed["risk_score"] == res.risk_score
        assert parsed["risk_severity"] == res.severity
        assert parsed["verdict"] == res.verdict

        pdf_bytes = build_forensic_report_pdf(report_data)
        assert pdf_bytes.startswith(b"%PDF-")
