"""Unit tests for Phase 07 Malware DNA Fingerprinting, Similarity Engine, and Threat Memory."""
import json
from pathlib import Path
from uuid import uuid4
import jsonschema
import pytest

from intelligence.dna.features import (
    VECTOR_DIMENSIONS,
    PROFILE_VERSION,
    extract_dna_profile,
    _l2_normalize,
)
from intelligence.dna.index import (
    vector_cosine_similarity,
    compute_feature_contributions,
    classify_relationship,
)
from intelligence.cache import compute_cache_key

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "contracts" / "schemas"


def test_dna_vector_extraction_and_dimensions():
    sample_sha = "a" * 64
    static_results = {
        "permissions": [
            {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "sensitive": True},
            {"name": "android.permission.SYSTEM_ALERT_WINDOW", "sensitive": True},
            {"name": "android.permission.RECEIVE_SMS", "sensitive": True},
            {"name": "android.permission.INTERNET", "sensitive": False},
        ],
        "items": {
            "package_name": "com.garud.testsample",
            "version_name": "1.0.0",
            "uses_cleartext_traffic": True,
            "debuggable": False,
            "allow_backup": True,
            "size_bytes": 1048576,
        },
        "components": [
            {"kind": "activity", "name": ".MainActivity", "exported": True},
            {"kind": "service", "name": ".MaliciousService", "exported": False},
        ],
    }

    code_results = {
        "items": [
            {
                "rule_id": "DEX_CLASS_LOADER",
                "title": "Dynamic Code Loading",
                "explanation": "Invokes dalvik.system.DexClassLoader",
            },
            {
                "rule_id": "OVERLAY_INJECTION",
                "title": "Screen Cloaking",
                "explanation": "Inflates TYPE_APPLICATION_OVERLAY window",
            },
        ]
    }

    certs = [
        {
            "fingerprint_sha256": "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "subject": "CN=TestSigner, O=GarudLab",
            "issuer": "CN=TestSigner, O=GarudLab",
        }
    ]

    iocs = [
        {
            "kind": "domain",
            "canonical_value": "anatsa-c2.top",
            "source_kind": "static",
            "enrichment": {"verdict": "malicious", "threat_family": "Anatsa"},
        }
    ]

    mitre_attack = {
        "techniques": [
            {"technique_id": "T1437.001", "technique_name": "Accessibility Service", "tactic": "Privilege Escalation"},
            {"technique_id": "T1411", "technique_name": "Input Prompt / Overlay Injection", "tactic": "Credential Access"},
        ]
    }

    vec, f_map, mask = extract_dna_profile(
        sample_sha256=sample_sha,
        static_results=static_results,
        code_results=code_results,
        certificates=certs,
        findings=code_results["items"],
        iocs=iocs,
        mitre_attack=mitre_attack,
        runtime_observations=None,
    )

    # 1. Dimension and normalization verification
    assert len(vec) == VECTOR_DIMENSIONS
    assert VECTOR_DIMENSIONS == 64

    # Vector is L2 normalized: magnitude should be approximately 1.0
    magnitude = sum(x * x for x in vec) ** 0.5
    assert abs(magnitude - 1.0) < 1e-4

    # 2. Key feature detections
    assert "android.permission.BIND_ACCESSIBILITY_SERVICE" in f_map["sensitive_permissions"]
    assert "DEX_CLASS_LOADER" in f_map["code_rules"]
    assert "T1437.001" in f_map["mitre_techniques"]
    assert "Anatsa" in f_map["ioc_summary"]["threat_families"]

    # 3. Availability mask checks
    assert mask["permissions"] is True
    assert mask["code_rules"] is True
    assert mask["signing_certificates"] is True
    assert mask["threat_intel_iocs"] is True
    assert mask["mitre_attack"] is True
    # Crucial safety check: when runtime observations are absent, mask must explicitly be false
    assert mask["runtime_telemetry"] is False


def test_dna_schema_validation():
    case_id = str(uuid4())
    run_id = str(uuid4())
    sample_id = str(uuid4())
    sample_sha = "b" * 64

    vec, f_map, mask = extract_dna_profile(
        sample_sha256=sample_sha,
        static_results={"permissions": [{"name": "android.permission.INTERNET", "sensitive": False}]},
    )

    dna_payload = {
        "schema_version": "1.0.0",
        "id": str(uuid4()),
        "case_id": case_id,
        "run_id": run_id,
        "sample_id": sample_id,
        "sample_sha256": sample_sha,
        "profile_version": PROFILE_VERSION,
        "dimensions": VECTOR_DIMENSIONS,
        "feature_vector": vec,
        "feature_map": f_map,
        "availability_mask": mask,
        "created_at": "2026-10-22T00:00:00Z",
        "updated_at": "2026-10-22T00:00:00Z",
    }

    schema_path = SCHEMAS / "MalwareDNA.json"
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)

    jsonschema.validate(instance=dna_payload, schema=schema)


def test_similarity_contributions_and_variants():
    # Sample A: Banking Trojan Original (Anatsa)
    map_a = {
        "sensitive_permissions": ["SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "RECEIVE_SMS"],
        "code_rules": ["DEX_CLASS_LOADER", "OVERLAY_INJECTION", "ACCESSIBILITY_SERVICE_ABUSE"],
        "certificates": [{"fingerprint_sha256": "aaaa1111", "subject": "CN=TrojanDev"}],
        "native_architectures": ["arm64-v8a"],
        "mitre_techniques": ["T1437.001", "T1411", "T1412"],
        "ioc_summary": {"threat_families": ["Anatsa"]},
    }

    # Sample B: Mutated Variant of Sample A (shared core, repackaged key, added sideload)
    map_b = {
        "sensitive_permissions": ["SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "RECEIVE_SMS", "REQUEST_INSTALL_PACKAGES"],
        "code_rules": ["DEX_CLASS_LOADER", "OVERLAY_INJECTION", "ACCESSIBILITY_SERVICE_ABUSE", "ROOT_EVASION"],
        "certificates": [{"fingerprint_sha256": "bbbb2222", "subject": "CN=DifferentDev"}],
        "native_architectures": ["arm64-v8a"],
        "mitre_techniques": ["T1437.001", "T1411", "T1412", "T1474"],
        "ioc_summary": {"threat_families": ["Anatsa"]},
    }

    # Sample C: Completely Unrelated Benign App (Calculator)
    map_c = {
        "sensitive_permissions": [],
        "code_rules": [],
        "certificates": [{"fingerprint_sha256": "cccc3333", "subject": "CN=LegitCalculator"}],
        "native_architectures": [],
        "mitre_techniques": [],
        "ioc_summary": {"threat_families": []},
    }

    # Test Sample A vs Mutated Variant B
    contribs_ab, shared_ab, diff_ab = compute_feature_contributions(map_a, map_b)
    assert contribs_ab["permissions"] >= 0.70  # 3 shared / 4 total
    assert contribs_ab["code_capabilities"] >= 0.70  # 3 shared / 4 total
    assert any("SYSTEM_ALERT_WINDOW" in s for s in shared_ab)
    assert any("Anatsa" in s for s in shared_ab)
    assert any("REQUEST_INSTALL_PACKAGES" in d for d in diff_ab)

    # Test Sample A vs Benign App C
    contribs_ac, shared_ac, diff_ac = compute_feature_contributions(map_a, map_c)
    assert contribs_ac["permissions"] == 0.0
    assert contribs_ac["code_capabilities"] == 0.0
    assert contribs_ac["threat_and_mitre"] == 0.0

    # Relationship classification tests
    assert classify_relationship(1.0, is_same_hash=True, cert_lineage_sim=1.0) == "EXACT_MATCH"
    assert classify_relationship(0.85, is_same_hash=False, cert_lineage_sim=0.0) == "LIKELY_VARIANT"
    assert classify_relationship(0.60, is_same_hash=False, cert_lineage_sim=0.0) == "RELATED_CAPABILITY"
    assert classify_relationship(0.20, is_same_hash=False, cert_lineage_sim=0.0) == "DISTANT_OR_UNRELATED"


def test_exact_cache_key_determinism():
    sample_sha = "c" * 64
    k1 = compute_cache_key(sample_sha, "garud-analyzer/1.0.0", "garud-rules/1.0.0", "garud-mitre-v14.1")
    k2 = compute_cache_key(sample_sha, "garud-analyzer/1.0.0", "garud-rules/1.0.0", "garud-mitre-v14.1")
    assert k1 == k2

    # Different ruleset version produces distinct cache key (version invalidation)
    k_diff = compute_cache_key(sample_sha, "garud-analyzer/1.0.0", "garud-rules/2.0.0", "garud-mitre-v14.1")
    assert k1 != k_diff


def test_similar_sample_schema_validation():
    case_id = str(uuid4())
    run_id = str(uuid4())
    sample_sha = "d" * 64

    similar_payload = {
        "schema_version": "1.0.0",
        "target_case_id": case_id,
        "target_run_id": run_id,
        "target_sample_sha256": sample_sha,
        "total_candidates_searched": 1,
        "similar_samples": [
            {
                "sample_id": str(uuid4()),
                "case_id": str(uuid4()),
                "run_id": str(uuid4()),
                "sample_sha256": "e" * 64,
                "package_name": "com.variant.banker",
                "similarity_score": 0.88,
                "similarity_percentage": 88,
                "relationship_type": "LIKELY_VARIANT",
                "is_exact_match": False,
                "feature_contributions": {
                    "permissions": 0.90,
                    "code_capabilities": 0.85,
                    "certificate_lineage": 0.0,
                    "native_binaries": 1.0,
                    "threat_and_mitre": 0.80,
                },
                "shared_features": ["SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE"],
                "differing_features": ["Signer key differs"],
                "historical_verdict": "confirmed",
                "threat_family": "Anatsa",
                "similarity_verdict_note": "Similarity indicates shared structural lineage or capabilities. It does not independently prove malicious intent without confirmed evidence.",
            }
        ],
        "generated_at": "2026-10-22T00:00:00Z",
    }

    schema_path = SCHEMAS / "SimilarSample.json"
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)

    jsonschema.validate(instance=similar_payload, schema=schema)


def test_finding_review_schema_validation():
    review_payload = {
        "schema_version": "1.0.0",
        "id": str(uuid4()),
        "finding_id": str(uuid4()),
        "case_id": str(uuid4()),
        "sample_id": str(uuid4()),
        "analyst_id": str(uuid4()),
        "verdict": "false_positive",
        "is_false_positive": True,
        "hypothesis": "Legitimate accessibility service for blind users",
        "notes": "Reviewed decompiled code; UI actions are triggered only by explicit user touch events.",
        "revision": 1,
        "created_at": "2026-10-22T00:00:00Z",
        "updated_at": "2026-10-22T00:00:00Z",
    }

    schema_path = SCHEMAS / "FindingReview.json"
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)

    jsonschema.validate(instance=review_payload, schema=schema)

