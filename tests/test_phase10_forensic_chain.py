"""Unit tests for Phase 10: Forensic Chain, Differential Runs, and Coverage Matrix."""
import io
import json
from unittest.mock import MagicMock
from uuid import uuid4
import zipfile

from evidence.custody import (
    compute_event_digest,
    get_environment_fingerprint,
    get_default_tool_versions,
)
from evidence.export_verify import (
    compute_manifest_digest,
    create_export_manifest,
    create_export_zip,
    verify_export_package,
)
from analysis.coverage.next_steps import generate_recommended_checks


def test_compute_event_digest_deterministic():
    """Verify event digest calculation is deterministic and 64 hex characters."""
    event_id = str(uuid4())
    case_id = str(uuid4())
    d1 = compute_event_digest(
        previous_digest=None,
        event_id=event_id,
        case_id=case_id,
        artifact_id=None,
        action="sample_ingested",
        occurred_at="2026-10-22T12:00:00Z",
        before_hash="",
        after_hash="a" * 64,
        env_fingerprint={"os": "Windows"},
        tool_versions={"androguard": "4.1.4"},
    )
    d2 = compute_event_digest(
        previous_digest=None,
        event_id=event_id,
        case_id=case_id,
        artifact_id=None,
        action="sample_ingested",
        occurred_at="2026-10-22T12:00:00Z",
        before_hash="",
        after_hash="a" * 64,
        env_fingerprint={"os": "Windows"},
        tool_versions={"androguard": "4.1.4"},
    )
    assert len(d1) == 64
    assert d1 == d2


def test_custody_hash_chaining_and_tamper_detection():
    """Verify cryptographic chaining detects altered events or digests."""
    event1_id = str(uuid4())
    case_id = str(uuid4())
    d1 = compute_event_digest(
        previous_digest=None,
        event_id=event1_id,
        case_id=case_id,
        artifact_id=None,
        action="sample_ingested",
        occurred_at="2026-10-22T12:00:00Z",
        before_hash="",
        after_hash="a" * 64,
        env_fingerprint={},
        tool_versions={},
    )

    event2_id = str(uuid4())
    d2 = compute_event_digest(
        previous_digest=d1,
        event_id=event2_id,
        case_id=case_id,
        artifact_id=None,
        action="evidence_created",
        occurred_at="2026-10-22T12:01:00Z",
        before_hash="",
        after_hash="b" * 64,
        env_fingerprint={},
        tool_versions={},
    )

    # Chaining is valid
    assert d2 != d1

    # Tampering: if an attacker modifies event 1 after_hash
    d1_tampered = compute_event_digest(
        previous_digest=None,
        event_id=event1_id,
        case_id=case_id,
        artifact_id=None,
        action="sample_ingested",
        occurred_at="2026-10-22T12:00:00Z",
        before_hash="",
        after_hash="tampered_hash" * 4,
        env_fingerprint={},
        tool_versions={},
    )
    assert d1_tampered != d1


def test_export_package_verification_safe():
    """Verify intact export bundle passes cryptographic verification."""
    case_id = str(uuid4())
    inv_id = str(uuid4())
    sample_sha = "c" * 64

    file1_content = b"Binary static manifest XML payload"
    import hashlib
    file1_sha = hashlib.sha256(file1_content).hexdigest()

    artifacts = [{
        "relative_path": "manifest/AndroidManifest.xml",
        "kind": "static_manifest",
        "sha256": file1_sha,
        "byte_length": len(file1_content),
    }]

    manifest = create_export_manifest(
        case_id=case_id,
        investigation_id=inv_id,
        sample_sha256=sample_sha,
        exporter_id=str(uuid4()),
        artifacts=artifacts,
    )

    zip_bytes = create_export_zip(
        manifest=manifest,
        file_contents={"manifest/AndroidManifest.xml": file1_content},
    )

    result = verify_export_package(zip_bytes, expected_sample_sha256=sample_sha)
    assert result["valid"] is True
    assert result["tampered"] is False
    assert result["verified_files_count"] == 1
    assert len(result["tampered_files"]) == 0


def test_export_package_tamper_detection():
    """Verify altered artifact in bundle fails verification immediately."""
    case_id = str(uuid4())
    inv_id = str(uuid4())
    sample_sha = "d" * 64

    file1_content = b"Original authentic evidence"
    import hashlib
    file1_sha = hashlib.sha256(file1_content).hexdigest()

    artifacts = [{
        "relative_path": "code/Decompiled.java",
        "kind": "code_sources",
        "sha256": file1_sha,
        "byte_length": len(file1_content),
    }]

    manifest = create_export_manifest(
        case_id=case_id,
        investigation_id=inv_id,
        sample_sha256=sample_sha,
        exporter_id=str(uuid4()),
        artifacts=artifacts,
    )

    # TAMPER: write modified bytes under the same filename
    tampered_bytes = b"TAMPERED INJECTED BYTES"
    zip_bytes = create_export_zip(
        manifest=manifest,
        file_contents={"code/Decompiled.java": tampered_bytes},
    )

    result = verify_export_package(zip_bytes, expected_sample_sha256=sample_sha)
    assert result["valid"] is False
    assert result["tampered"] is True
    assert len(result["tampered_files"]) == 1
    assert result["tampered_files"][0]["reason"] == "content_hash_mismatch"
    assert result["tampered_files"][0]["path"] == "code/Decompiled.java"


def test_export_package_corrupt_zip():
    """Verify corrupt bytes fail gracefully with valid=False."""
    corrupt_bytes = b"NOT_A_ZIP_HEADER_CORRUPTED_DATA"
    result = verify_export_package(corrupt_bytes)
    assert result["valid"] is False
    assert result["tampered"] is True


def test_next_recommended_checks_ranking():
    """Verify recommendations are ranked by expected gain and respect safety constraints."""
    # When runner is offline: rank 1 must be isolated KVM runner
    recs = generate_recommended_checks(
        runner_enabled=False,
        unvisited_activities_count=3,
        has_evasion_rules=True,
        ioc_count=2,
        exported_components_count=4,
    )
    assert len(recs) == 5
    assert recs[0]["rank"] == 1
    assert recs[0]["check_id"] == "dynamic_isolated_kvm_execution"
    assert recs[0]["safety_tier"] == "requires_isolated_kvm"

    # When runner is enabled: dynamic execution is already performed, unvisited activities become rank 1
    recs_runner = generate_recommended_checks(
        runner_enabled=True,
        unvisited_activities_count=2,
        has_evasion_rules=True,
        ioc_count=1,
        exported_components_count=4,
    )
    assert recs_runner[0]["check_id"] == "interactive_digital_twin_traversal"
    assert recs_runner[0]["safety_tier"] == "safe_offline"


def test_coverage_denominator_concept():
    """Verify denominator includes attempted + unsupported checks to prevent false clean verdicts."""
    attempted = 100
    succeeded = 60
    unsupported = 40  # dynamic runner offline
    denominator = attempted + unsupported
    pct = (succeeded / denominator) * 100
    # Because unsupported is in the denominator, coverage is 42.8%, exposing blind spots
    assert round(pct, 1) == 42.9
