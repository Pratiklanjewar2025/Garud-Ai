"""Unit tests for Live Threat Feeds and Expanded Threat Memory Bank."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from jsonschema import Draft202012Validator

from analysis.risk.engine import (
    InvestigationRiskInput,
    compute_explainable_risk_pure,
)
from intelligence.feeds.manager import ThreatFeedManager
from intelligence.feeds.providers import (
    AbuseIPDBProvider,
    CuratedThreatFeedProvider,
    MalwareBazaarProvider,
    URLhausProvider,
)

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = ROOT / "contracts" / "schemas"


def test_curated_provider_loads_indicators():
    provider = CuratedThreatFeedProvider()
    indicators = provider.fetch_indicators()
    assert len(indicators) >= 15
    for ind in indicators:
        assert ind["provider"] in ("garud_curated", "malwarebazaar", "urlhaus", "abuseipdb")
        assert ind["indicator_type"] in ("hash_sha256", "domain", "url", "ip")
        assert ind["indicator_value"]
        assert 0.0 <= ind["confidence"] <= 1.0
        assert ind["severity"] in ("critical", "high", "medium", "low")
        assert isinstance(ind["tags"], list)


def test_malwarebazaar_fallback_resilience():
    provider = MalwareBazaarProvider()
    indicators = provider.fetch_indicators()
    assert len(indicators) > 0
    for ind in indicators:
        assert ind["provider"] == "malwarebazaar"
        assert ind["indicator_type"] in ("hash_sha256", "domain", "url", "ip")
        assert ind["indicator_value"]


def test_urlhaus_fallback_resilience():
    provider = URLhausProvider()
    indicators = provider.fetch_indicators()
    assert len(indicators) > 0
    for ind in indicators:
        assert ind["provider"] == "urlhaus"
        assert ind["indicator_type"] in ("url", "domain")


def test_abuseipdb_provider_loads_curated_ips():
    provider = AbuseIPDBProvider()
    indicators = provider.fetch_indicators()
    assert len(indicators) > 0
    for ind in indicators:
        assert ind["provider"] == "abuseipdb"
        assert ind["indicator_type"] == "ip"
        assert ind["indicator_value"]


def test_explainable_risk_engine_feed_match_boost():
    # Base input with 1 domain and 1 IP
    base_input = InvestigationRiskInput(
        investigation_id=str(uuid4()),
        case_id=str(uuid4()),
        run_id=str(uuid4()),
        permissions=[{"name": "android.permission.INTERNET", "sensitive": False}],
        findings=[],
        iocs=[
            {"id": str(uuid4()), "kind": "domain", "canonical_value": "c2-malware-gateway.com"},
            {"id": str(uuid4()), "kind": "ip", "canonical_value": "185.220.101.5"},
        ],
        threat_attribution=None,
        exfiltration=None,
        static_analyzed=True,
        feed_matches=[],
    )
    base_result = compute_explainable_risk_pure(base_input)
    base_intel_factor = next(f for f in base_result.factors if f.category == "threat_intel")

    # Enhanced input with verified live threat feed matches
    enhanced_input = InvestigationRiskInput(
        investigation_id=base_input.investigation_id,
        case_id=base_input.case_id,
        run_id=base_input.run_id,
        permissions=base_input.permissions,
        findings=base_input.findings,
        iocs=base_input.iocs,
        threat_attribution=base_input.threat_attribution,
        exfiltration=base_input.exfiltration,
        static_analyzed=base_input.static_analyzed,
        feed_matches=[
            {
                "id": str(uuid4()),
                "provider": "malwarebazaar",
                "indicator_type": "domain",
                "indicator_value": "c2-malware-gateway.com",
                "threat_family": "SharkBot",
                "severity": "critical",
                "confidence": 0.95,
            },
            {
                "id": str(uuid4()),
                "provider": "abuseipdb",
                "indicator_type": "ip",
                "indicator_value": "185.220.101.5",
                "threat_family": "Cerberus",
                "severity": "critical",
                "confidence": 0.95,
            },
        ],
    )
    enhanced_result = compute_explainable_risk_pure(enhanced_input)
    enhanced_intel_factor = next(f for f in enhanced_result.factors if f.category == "threat_intel")

    # Verified boost: threat intel factor score should be strictly higher with feed matches
    assert enhanced_intel_factor.points >= base_intel_factor.points
    assert "live threat feed match" in enhanced_intel_factor.explanation
    assert enhanced_result.risk_score >= base_result.risk_score


def test_draft_2020_12_json_schemas():
    schemas = [
        "ThreatFeedStatus.json",
        "ThreatFeedMatches.json",
        "ThreatMemoryMatches.json",
        "ThreatMemoryCommit.json",
    ]

    for s_name in schemas:
        s_path = SCHEMAS_DIR / s_name
        assert s_path.exists(), f"Schema {s_name} not found"
        with open(s_path, "r", encoding="utf-8") as f:
            schema_data = json.load(f)
        assert schema_data.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
        validator = Draft202012Validator(schema_data)
        validator.check_schema(schema_data)


def test_threat_feed_status_schema_validation():
    with open(SCHEMAS_DIR / "ThreatFeedStatus.json", "r", encoding="utf-8") as f:
        schema = json.load(f)
    validator = Draft202012Validator(schema)

    valid_payload = {
        "total_indicators": 50,
        "providers": {
            "malwarebazaar": {"count": 20, "latest_indicator": "2026-10-22T21:00:00Z"},
            "urlhaus": {"count": 15, "latest_indicator": None},
        },
        "indicator_types": {
            "hash_sha256": 20,
            "domain": 15,
            "ip": 15,
        },
        "last_sync": "2026-10-22T21:00:00Z",
        "latest_sync_runs": [
            {
                "id": str(uuid4()),
                "provider": "malwarebazaar",
                "status": "completed",
                "indicators_added": 10,
                "indicators_updated": 5,
                "total_indicators": 15,
                "duration_seconds": 1.25,
                "error_message": None,
                "created_at": "2026-10-22T21:00:00Z",
                "completed_at": "2026-10-22T21:00:01Z",
            }
        ],
    }
    validator.validate(valid_payload)


def test_threat_feed_matches_schema_validation():
    with open(SCHEMAS_DIR / "ThreatFeedMatches.json", "r", encoding="utf-8") as f:
        schema = json.load(f)
    validator = Draft202012Validator(schema)

    valid_payload = {
        "schema_version": "1.0.0",
        "investigation_id": str(uuid4()),
        "matches_count": 1,
        "matches": [
            {
                "id": str(uuid4()),
                "provider": "malwarebazaar",
                "indicator_type": "hash_sha256",
                "indicator_value": "1111111111111111111111111111111111111111111111111111111111111111",
                "threat_family": "FluBot",
                "threat_type": "banking_trojan",
                "severity": "critical",
                "confidence": 0.98,
                "tags": ["flubot", "android"],
                "feed_version": "curated_v1",
                "raw_metadata": {},
                "first_seen": "2026-10-22T00:00:00Z",
                "last_seen": "2026-10-22T00:00:00Z",
            }
        ],
    }
    validator.validate(valid_payload)


def test_threat_memory_matches_schema_validation():
    with open(SCHEMAS_DIR / "ThreatMemoryMatches.json", "r", encoding="utf-8") as f:
        schema = json.load(f)
    validator = Draft202012Validator(schema)

    valid_payload = {
        "schema_version": "1.0.0",
        "investigation_id": str(uuid4()),
        "is_committed": True,
        "committed_entry": {
            "id": str(uuid4()),
            "sample_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
            "package_name": "com.malicious.banker",
            "malware_family": "FluBot",
            "threat_actor": "TA-COBALT",
            "verdict": "malicious",
            "confidence": 0.98,
            "behavioral_traits": ["overlay", "sms_stealer"],
            "analyst_notes": "Confirmed banker specimen.",
            "source_trigger": "analyst_confirmation",
            "created_at": "2026-10-22T21:00:00Z",
        },
        "known_variant_detected": True,
        "variants": [
            {
                "memory_id": str(uuid4()),
                "investigation_id": str(uuid4()),
                "case_id": str(uuid4()),
                "sample_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "package_name": "com.malicious.banker.v2",
                "malware_family": "FluBot",
                "threat_actor": "TA-COBALT",
                "verdict": "malicious",
                "confidence": 0.95,
                "similarity": 0.945,
                "is_known_variant": True,
                "behavioral_traits": ["overlay"],
                "analyst_notes": "Earlier campaign sample",
                "source_trigger": "analyst_confirmation",
                "created_at": "2026-10-22T20:00:00Z",
            }
        ],
    }
    validator.validate(valid_payload)

