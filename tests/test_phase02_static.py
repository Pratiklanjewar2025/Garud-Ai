import hashlib
import json
import zipfile
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker
import pytest

from analysis.static.manifest import inspect_manifest
from analysis.static.permissions import classify
from analysis.static.strings import extract_indicators, inspect_dex_strings
from analysis.static.certificates import verify_signing

ROOT = Path(__file__).resolve().parents[1]


def test_manifest_permission_and_export_line():
    xml = (ROOT / "tests/fixtures/AndroidManifest.xml").read_bytes()
    facts = inspect_manifest(xml)
    assert facts["package_name"] == "org.example.garud.fixture"
    assert facts["components"][0]["exported"] is True
    assert facts["components"][0]["source"]["line"] > 1
    categories = classify(facts["permissions"])
    assert categories == sorted(categories, key=lambda p: (p["category"], p["name"]))
    assert categories[0]["name"] == "android.permission.INTERNET"


def test_sensitive_indicator_is_redacted_and_noise_rejected():
    text = 'api_key="verySecret123" https://example.com/path?token=private 192.0.2.1 android.permission.INTERNET'
    values = extract_indicators(text, {"file": "assets/config.txt"})
    serialized = json.dumps(values)
    assert "verySecret123" not in serialized and "private" not in serialized
    assert any(value["kind"] == "credential" and value["display"] == "[REDACTED]" for value in values)
    assert any(value["kind"] == "ip" and value["display"] == "192.0.2.1" for value in values)
    assert not any(value["display"] == "android.permission.INTERNET" for value in values)
    assert all(value["value_sha256"] for value in values)


def test_bounded_dex_string_source_uses_byte_offset(tmp_path):
    path = tmp_path / "strings.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("classes.dex", b"dex\n035\x00padding https://example.org/path?key=private")
    indicators, sources, gaps = inspect_dex_strings(str(path))
    assert not gaps and sources[0]["file"] == "classes.dex"
    assert any(item["kind"] == "url" and item["source"]["offset"] > 0 for item in indicators)
    assert "private" not in json.dumps(indicators)


def test_bad_signature_is_verification_result_not_malware(tmp_path):
    apk = tmp_path / "unsigned.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", (ROOT / "tests/fixtures/AndroidManifest.xml").read_bytes())
        archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
    result = verify_signing(str(apk))
    assert result["status"] in ("invalid", "unknown")
    assert "malware" not in json.dumps(result).lower()


@pytest.mark.parametrize("status,reason", [("partial", "resource unavailable"), ("failed", "parser failed"), ("unsupported", "tool unavailable")])
def test_static_profile_partial_failure_contract(status, reason):
    schema = json.loads((ROOT / "contracts/schemas/StaticProfile.json").read_text(encoding="utf-8"))
    record = {"schema_version": "1.0.0", "sample_id": "10000000-0000-4000-8000-000000000002", "analysis_run_id": "10000000-0000-4000-8000-000000000004", "case_id": "10000000-0000-4000-8000-000000000001",
              "status": status, "reason": reason, "metadata": {}, "permissions": [], "components": [],
              "resources": {}, "signing": {}, "indicators": [], "gaps": [reason], "tool_versions": {"rules": "static-v1"}}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(record)


def test_authorized_apk_identity_if_fixture_present():
    path = ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    if not path.exists():
        return
    from analysis.static.scan import scan_apk
    result = scan_apk(str(path), "10000000-0000-4000-8000-000000000002", "10000000-0000-4000-8000-000000000004", "10000000-0000-4000-8000-000000000001")
    profile = {key: value for key, value in result.items() if key not in ("findings", "manifest_xml")}
    schema = json.loads((ROOT / "contracts/schemas/StaticProfile.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(profile)
    assert result["metadata"]["package_name"] == "org.fdroid.fdroid"
    assert result["metadata"]["version_name"] == "1.23.2"
    assert result["metadata"]["size_bytes"] == path.stat().st_size
    assert result["permissions"] == sorted(result["permissions"], key=lambda p: (p["category"], p["name"]))
    assert all(f["source"]["file"] == "AndroidManifest.xml" for f in result["findings"] if f["rule_id"] == "EXPORTED_UNPROTECTED_COMPONENT")
    assert all(f["severity"] == "info" for f in result["findings"] if f["rule_id"] == "EXPORTED_UNPROTECTED_COMPONENT")
    assert hashlib.sha256(path.read_bytes()).hexdigest() == "985f5181d48bb6bafd54083a048b391271e0ab28385881cc41294fb01a222762"
