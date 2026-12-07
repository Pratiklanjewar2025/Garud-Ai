import copy
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest
import yaml
try:
    from openapi_spec_validator import OpenAPIV31SpecValidator
except ImportError:
    OpenAPIV31SpecValidator = None

from contracts.state import may_transition

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "contracts" / "schemas"
FIXTURES = ROOT / "tests" / "fixtures"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate(name, record):
    schema = load(SCHEMAS / f"{name}.json")
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(record)


@pytest.mark.parametrize("name,file,collection", [
    ("Investigation", "investigation.json", False),
    ("Investigation", "incomplete-investigation.json", False),
    ("AnalysisRun", "analysis-run.json", False),
    ("AnalysisRun", "failed-run.json", False),
    ("Finding", "findings.json", True),
    ("Evidence", "evidence.json", True),
])
def test_fixture_schema(name, file, collection):
    records = load(FIXTURES / file)
    for record in records if collection else [records]:
        validate(name, record)


EXPECTED_SCHEMAS = {
    "AIInvestigation", "AnalysisRun", "BehaviorEvent", "CampaignCluster", "CampaignDetails",
    "Certificate", "CodeProfile", "CoverageMatrix", "CustodyChain", "DifferentialRun",
    "Evidence", "ExplainableRisk", "Finding", "FindingReview", "Investigation",
    "InvestigationComparison", "InvestigationQA", "InvestigationReport", "IOC", "Library",
    "MalwareDNA", "MITREAttack", "NetworkObservation", "ReplayManifest", "RiskAssessment",
    "RuntimeProfile", "SimilarSample", "StaticProfile", "ThreatFeedMatches", "ThreatFeedStatus",
    "ThreatMemoryCommit", "ThreatMemoryMatches", "UIGraph", "UIState",
}


def test_all_schema_documents_are_valid():
    schema_files = {p.stem for p in SCHEMAS.glob("*.json")}
    missing = EXPECTED_SCHEMAS - schema_files
    assert not missing, f"Missing required contract schemas: {missing}"
    assert len(schema_files) == len(EXPECTED_SCHEMAS), f"Expected {len(EXPECTED_SCHEMAS)} schemas, found {len(schema_files)}"
    for path in SCHEMAS.glob("*.json"):
        jsonschema.Draft202012Validator.check_schema(load(path))


def test_future_record_shape_examples():
    for name, record in load(FIXTURES / "contract-examples.json").items():
        validate(name, record)


def test_observed_finding_requires_evidence():
    finding = copy.deepcopy(load(FIXTURES / "findings.json")[0])
    finding["observation_kind"] = "observed"
    finding["evidence_ids"] = []
    with pytest.raises(jsonschema.ValidationError):
        validate("Finding", finding)
    finding["evidence_ids"] = [load(FIXTURES / "evidence.json")[0]["id"]]
    validate("Finding", finding)


def test_provenance_and_hash_integrity():
    run = load(FIXTURES / "analysis-run.json")
    investigation = load(FIXTURES / "investigation.json")
    evidence = load(FIXTURES / "evidence.json")[0]
    findings = load(FIXTURES / "findings.json")
    assert run["case_id"] == investigation["case_id"] == evidence["case_id"]
    assert run["id"] == investigation["latest_run_id"] == evidence["run_id"]
    manifest_bytes = (FIXTURES / "AndroidManifest.xml").read_bytes().replace(b"\r\n", b"\n")
    assert evidence["sha256"] == hashlib.sha256(manifest_bytes).hexdigest()
    assert evidence["byte_length"] == len(manifest_bytes)
    assert findings[0]["evidence_ids"] == [evidence["id"]]
    assert all(item["observation_kind"] != "observed" for item in findings)


def test_state_machine_requires_explicit_dynamic_gap():
    assert may_transition("queued", "intake")
    assert may_transition("static", "dynamic")
    assert not may_transition("static", "correlation")
    assert may_transition("static", "correlation", dynamic_result="unsupported")
    assert may_transition("dynamic", "partial")
    assert not may_transition("reported", "static")


def test_openapi_routes_and_version():
    spec = yaml.safe_load((ROOT / "contracts" / "openapi.yaml").read_text(encoding="utf-8"))
    if OpenAPIV31SpecValidator:
        OpenAPIV31SpecValidator(spec).validate()
    assert spec["openapi"] == "3.1.0"
    assert spec["info"]["version"] == "1.0.0"
    assert "/api/v1/investigations/{investigation_id}" in spec["paths"]
    assert "EvidencePublic" in spec["components"]["schemas"]
    assert "object_key" not in spec["components"]["schemas"]["EvidencePublic"]["properties"]


def test_phase03_openapi_snapshot():
    spec = load(ROOT / "contracts/openapi-phase03.json")
    if OpenAPIV31SpecValidator:
        OpenAPIV31SpecValidator(spec).validate()
    for route in ("code", "evasion", "libraries", "static-findings"):
        assert f"/api/v1/investigations/{{investigation_id}}/{route}" in spec["paths"]


def test_phase04_openapi_snapshot():
    spec = load(ROOT / "contracts/openapi-phase04.json")
    if OpenAPIV31SpecValidator:
        OpenAPIV31SpecValidator(spec).validate()
    for route in ("lease", "{job_id}/heartbeat", "{job_id}/artifacts"):
        assert f"/api/v1/internal/runner/{route}" in spec["paths"]
    assert "/api/v1/investigations/{investigation_id}/timeline" in spec["paths"]
    assert "/api/v1/investigations/{investigation_id}/dynamic" in spec["paths"]


def test_phase05_openapi_snapshot():
    spec = load(ROOT / "contracts/openapi-phase05.json")
    if OpenAPIV31SpecValidator:
        OpenAPIV31SpecValidator(spec).validate()
    assert "/api/v1/investigations/{investigation_id}/explorations" in spec["paths"]
    assert "/api/v1/investigations/{investigation_id}/ui-graph" in spec["paths"]
    assert "/api/v1/investigations/{investigation_id}/replay/{run_id}" in spec["paths"]


def test_phase06_openapi_snapshot():
    spec = load(ROOT / "contracts/openapi-phase06.json")
    if OpenAPIV31SpecValidator:
        OpenAPIV31SpecValidator(spec).validate()
    for route in ("iocs", "mitre", "enrich", "reports", "ai-insights"):
        assert f"/api/v1/investigations/{{investigation_id}}/{route}" in spec["paths"]


