"""Deterministic synthetic records. This does not build or execute an APK."""

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
STAMP = "2026-01-01T00:00:00Z"
CASE = "10000000-0000-4000-8000-000000000001"
SAMPLE = "10000000-0000-4000-8000-000000000002"
INVESTIGATION = "10000000-0000-4000-8000-000000000003"
RUN = "10000000-0000-4000-8000-000000000004"
EVIDENCE = "10000000-0000-4000-8000-000000000005"
FINDING = "10000000-0000-4000-8000-000000000006"


def save(name, value):
    (HERE / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.example.garud.fixture">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="Synthetic training fixture">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
"""
(HERE / "AndroidManifest.xml").write_text(manifest, encoding="utf-8", newline="\n")
raw = (HERE / "AndroidManifest.xml").read_bytes()
sha = hashlib.sha256(raw).hexdigest()

save("manifest.json", {
    "fixture_type": "synthetic_manifest_reference", "apk_available": False,
    "sample_id": SAMPLE, "package_name": "org.example.garud.fixture",
    "source_file": "AndroidManifest.xml", "source_sha256": sha,
    "note": "Human-readable XML reference only; Android APK manifests are normally compiled binary XML. No APK is supplied or scanned."
})
save("investigation.json", {
    "schema_version": "1.0.0", "id": INVESTIGATION, "case_id": CASE,
    "sample_id": SAMPLE, "latest_run_id": RUN, "status": "partial",
    "coverage_status": "partial", "created_at": STAMP, "updated_at": STAMP,
})
save("analysis-run.json", {
    "schema_version": "1.0.0", "id": RUN, "case_id": CASE, "sample_id": SAMPLE,
    "investigation_id": INVESTIGATION, "status": "partial", "analyzer_profile": "synthetic-contract-preview",
    "tool_versions": {"fixture-generator": "1.0.0"}, "sandbox_profile": None,
    "trace_id": "synthetic-preview", "started_at": STAMP, "ended_at": STAMP,
    "created_at": STAMP,
})
save("evidence.json", [{
    "schema_version": "1.0.0", "id": EVIDENCE, "case_id": CASE, "run_id": RUN,
    "kind": "manifest_reference", "observation_kind": "static", "sha256": sha,
    "byte_length": len(raw), "mime": "application/xml",
    "object_key": "fixtures/AndroidManifest.xml", "source_tool": "fixture-generator",
    "tool_version": "1.0.0", "source_locator": {"file": "AndroidManifest.xml", "line": 4},
    "chain_event_id": None, "validation_result": "verified", "created_at": STAMP,
}])
save("findings.json", [
    {"schema_version": "1.0.0", "id": FINDING, "case_id": CASE, "run_id": RUN,
     "rule_id": "FIXTURE_PERMISSION_INTERNET", "title": "Internet permission in synthetic manifest",
     "observation_kind": "static", "status": "supported", "severity": "info",
     "confidence": 1.0, "evidence_ids": [EVIDENCE], "tool_version": "fixture-generator/1.0.0",
     "created_at": STAMP, "limitations": ["This is a hand-authored XML reference, not an APK scan."],
     "explanation": "The synthetic manifest reference contains INTERNET permission."},
])
save("empty-findings.json", [])
save("incomplete-investigation.json", {
    "schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000008",
    "case_id": CASE, "sample_id": SAMPLE, "latest_run_id": None,
    "status": "queued", "coverage_status": "not_run", "created_at": STAMP, "updated_at": STAMP,
})
save("failed-run.json", {
    "schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000009",
    "case_id": CASE, "sample_id": SAMPLE, "investigation_id": INVESTIGATION,
    "status": "failed", "analyzer_profile": "synthetic-contract-preview",
    "tool_versions": {}, "sandbox_profile": None, "trace_id": "synthetic-failure",
    "started_at": STAMP, "ended_at": STAMP, "created_at": STAMP,
})
save("contract-examples.json", {
    "IOC": {"schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000010",
            "case_id": CASE, "run_id": RUN, "kind": "domain", "canonical_value": "example.test",
            "source_kind": "static", "evidence_ids": [EVIDENCE], "first_seen": STAMP,
            "verification_status": "unverified"},
    "Certificate": {"schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000011",
                    "case_id": CASE, "run_id": RUN, "sample_id": SAMPLE, "scheme": "v2",
                    "fingerprint_sha256": "0" * 64, "subject": "Synthetic only", "issuer": "Synthetic only",
                    "verification_status": "unknown", "evidence_ids": [], "created_at": STAMP},
    "Library": {"schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000012",
                "case_id": CASE, "run_id": RUN, "sample_id": SAMPLE, "name": "synthetic-library",
                "purl": None, "version": None, "detection_confidence": 0, "evidence_ids": [], "created_at": STAMP},
    "UIState": {"schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000013",
                "case_id": CASE, "run_id": RUN, "state_hash": "0" * 64, "activity": "",
                "screenshot_evidence_id": None, "ui_xml_evidence_id": None, "captured_at": STAMP,
                "coverage_status": "unsupported"},
    "BehaviorEvent": {"schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000014",
                      "case_id": CASE, "run_id": RUN, "event_type": "not_observed",
                      "timestamp": STAMP, "source": "schema-example", "observation_kind": "inferred",
                      "evidence_ids": [], "payload": {}},
    "RiskAssessment": {"schema_version": "1.0.0", "id": "10000000-0000-4000-8000-000000000015",
                       "case_id": CASE, "run_id": RUN, "score": 0, "severity": "info",
                       "confidence": 0, "model_version": "schema-example-only",
                       "factors": [], "limitations": ["Schema example; no risk assessment was run."],
                       "created_at": STAMP},
})
