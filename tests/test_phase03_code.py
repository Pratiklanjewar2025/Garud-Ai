"""Phase 03 deterministic rule, boundary, contract and inventory tests."""
import json
import subprocess
import zipfile
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
import pytest

from analysis.static import decompile
from analysis.static.evasion import load_rules, scan_sources
from analysis.static.native import inspect_native
from analysis.static.sbom import inventory
from analysis.static.vulns import match_vulnerabilities
from analysis.static import code_scan

ROOT = Path(__file__).resolve().parents[1]

SAMPLES = {
    "SMS_OTP_API": "SmsManager.sendTextMessage();",
    "ACCESSIBILITY_API": "AccessibilityService service;",
    "OVERLAY_API": "window.TYPE_APPLICATION_OVERLAY;",
    "DEVICE_ADMIN_API": "DevicePolicyManager policy;",
    "CONTACTS_API": "ContactsContract.Contacts;",
    "CAMERA_API": "CameraManager camera;",
    "MICROPHONE_API": "AudioRecord recorder;",
    "CLIPBOARD_API": "ClipboardManager clipboard;",
    "FILE_API": "FileInputStream input;",
    "SHELL_API": "Runtime.getRuntime().exec(command);",
    "REFLECTION_API": "Class.forName(name);",
    "DYNAMIC_DEX_LOADER": "DexClassLoader loader;",
    "CODE_DOWNLOAD_CANDIDATE": "downloadDex(url);",
    "NATIVE_LIBRARY_LOAD": 'System.loadLibrary("native");',
    "PACKER_CANDIDATE": "com.qihoo.util.StubApp wrapper;",
    "ENCRYPTED_STRING_CANDIDATE": "Base64.decode(data);",
    "DEBUGGER_CHECK": "Debug.isDebuggerConnected();",
    "EMULATOR_PROBE": 'String path="/dev/qemu_pipe";',
}


def test_committed_synthetic_fixture_covers_all_rule_ids():
    groups, _, gaps = scan_sources(ROOT / "tests/fixtures/phase03")
    ids = {item["rule_id"] for pack in groups.values() for item in pack}
    assert ids == SAMPLES.keys() and not gaps
    assert all(item["source"]["file"] == "CapabilityFixture.java" for pack in groups.values() for item in pack)


@pytest.mark.parametrize("pack", ["capabilities", "evasion"])
def test_every_rule_has_positive_and_benign_fixture(tmp_path, pack):
    rules = load_rules(pack)
    assert {rule["id"] for rule, _ in rules} <= SAMPLES.keys()
    for rule, _ in rules:
        code = tmp_path / "sources" / "Example.java"
        code.parent.mkdir(parents=True, exist_ok=True)
        code.write_text("class Example { void inspect() { " + SAMPLES[rule["id"]] + " } }\n", encoding="utf-8")
        groups, mapping, gaps = scan_sources(tmp_path)
        hit = [item for item in groups[pack] if item["rule_id"] == rule["id"]]
        assert len(hit) == 1 and hit[0]["source"]["line"] == 1 and mapping and not gaps
        assert hit[0]["assertion"] in ("capability", "indicator")
        code.write_text("class Example { void inspect() { int value = 1; } } // harmless\n", encoding="utf-8")
        groups, _, _ = scan_sources(tmp_path)
        assert not [item for item in groups[pack] if item["rule_id"] == rule["id"]]


def test_comments_do_not_create_hits_and_repeat_lines_deduplicate(tmp_path):
    path = tmp_path / "Sample.java"
    path.write_text("// SmsManager\n/* DexClassLoader */\nSmsManager.send();\nSmsManager.send();\n", encoding="utf-8")
    groups, _, _ = scan_sources(tmp_path)
    assert [x["rule_id"] for x in groups["capabilities"]].count("SMS_OTP_API") == 1
    assert not any(x["rule_id"] == "DYNAMIC_DEX_LOADER" for x in groups["evasion"])


def test_decompiler_timeout_is_partial(monkeypatch):
    class FakeProcess:
        pid = 42
        calls = 0
        def wait(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                raise subprocess.TimeoutExpired("jadx", timeout)
            return -9
    monkeypatch.setattr(decompile.subprocess, "Popen", lambda *args, **kwargs: FakeProcess())
    monkeypatch.setattr(decompile.os, "killpg", lambda *args: None, raising=False)
    result = decompile._run(["jadx", "fixture.apk"], 1)
    assert result["status"] == "partial" and "time limit" in result["reason"]


def test_decompiler_archive_budget_rejects_bomb_header(tmp_path):
    path = tmp_path / "bomb.apk"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", bytes(101 * 1024 * 1024))
    with pytest.raises(ValueError, match="budget"):
        decompile.validate_archive(str(path))


def test_native_invalid_elf_is_coverage_gap(tmp_path):
    path = tmp_path / "native.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("lib/arm64-v8a/libx.so", b"not an ELF")
    items, gaps = inspect_native(str(path))
    assert not items and gaps


def test_verified_maven_component_and_exact_osv_match(tmp_path):
    path = tmp_path / "metadata.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("META-INF/maven/org.example/widget/pom.properties", "groupId=org.example\nartifactId=widget\nversion=1.2.3\n")
        archive.writestr("META-INF/maven/org.example/widget/pom.xml", "<project><licenses><license><name>Apache-2.0</name></license></licenses></project>")
    libs = inventory(str(path), tmp_path / "missing", [])
    assert len(libs) == 1 and libs[0]["purl"] == "pkg:maven/org.example/widget@1.2.3"
    assert libs[0]["license"] == "Apache-2.0"
    assert libs[0]["source_confidence"] == "confirmed_metadata"
    advisory = {"id": "GHSA-abcd-1234-efgh", "purl": libs[0]["purl"], "version": "1.2.3",
                "source_url": "https://osv.dev/vulnerability/GHSA-abcd-1234-efgh"}
    snapshot = tmp_path / "osv.json"
    snapshot.write_text(json.dumps({"schema_version": "1.0.0", "source": "OSV", "retrieved_at": "2026-10-20", "advisories": [advisory]}))
    matches, status, _ = match_vulnerabilities(libs, str(snapshot))
    assert status == "partial" and [m["vuln_id"] for m in matches] == [advisory["id"]]
    wrong = [{**libs[0], "version": "1.2.4"}, {**libs[0], "source_confidence": "namespace_candidate"}]
    assert match_vulnerabilities(wrong, str(snapshot))[0] == []
    assert match_vulnerabilities(libs, str(tmp_path / "missing.json"))[1] == "unsupported"


def test_code_profile_partial_contract_and_no_runtime_claim(monkeypatch, tmp_path):
    source = tmp_path / "jadx" / "sources"
    source.mkdir(parents=True)
    (source / "Example.java").write_text("SmsManager.sendTextMessage();\n", encoding="utf-8")
    monkeypatch.setattr(code_scan, "decompile", lambda *args: ({"jadx": {"status": "partial", "reason": "Decompiler time limit exceeded", "seconds": 1.0, "version": "1.5.3"},
                                                               "apktool": {"status": "completed", "reason": None, "seconds": 0.1, "version": "2.7.0"}}, tmp_path / "jadx", tmp_path / "apktool"))
    (tmp_path / "apktool").mkdir()
    monkeypatch.setattr(code_scan, "inspect_native", lambda *args: ([], []))
    monkeypatch.setattr(code_scan, "inventory", lambda *args: [])
    monkeypatch.setattr(code_scan, "match_vulnerabilities", lambda *args: ([], "unsupported", "OSV unavailable"))
    ids = ["10000000-0000-4000-8000-000000000002", "10000000-0000-4000-8000-000000000004", "10000000-0000-4000-8000-000000000001"]
    result = code_scan.scan_code("fixture.apk", tmp_path / "output", *ids)
    record = {key: value for key, value in result.items() if key not in ("findings", "source_archive", "archived_sources")}
    schema = json.loads((ROOT / "contracts/schemas/CodeProfile.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(record)
    assert result["status"] == "partial" and any("time limit" in gap for gap in result["gaps"])
    assert result["capabilities"][0]["assertion"] == "capability"
    assert all(item["assertion"] != "observed" for item in result["findings"])


@pytest.mark.parametrize("status,reason", [("completed", None), ("partial", "Decompiler time limit exceeded"), ("failed", "Parser failed")])
def test_empty_code_result_contract(status, reason):
    schema = json.loads((ROOT / "contracts/schemas/CodeProfile.json").read_text(encoding="utf-8"))
    record = {"schema_version": "1.0.0", "sample_id": "10000000-0000-4000-8000-000000000002",
              "analysis_run_id": "10000000-0000-4000-8000-000000000004", "case_id": "10000000-0000-4000-8000-000000000001",
              "status": status, "reason": reason,
              "decompilers": {name: {"status": "unsupported" if status == "failed" else status, "reason": reason,
                                     "seconds": 0, "version": version} for name, version in (("jadx", "1.5.3"), ("apktool", "2.7.0"))},
              "capabilities": [], "evasion": [], "native_libraries": [], "libraries": [], "vulnerabilities": [],
              "vulnerability_status": "partial", "source_mapping": [], "gaps": [reason] if reason else [], "tool_versions": {"rules": "code-rules-v1"}}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(record)
