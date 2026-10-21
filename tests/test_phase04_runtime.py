"""Synthetic parser and safety tests; these are not an APK runtime smoke test."""
import json
import base64
import hashlib
import struct
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from analysis.dynamic.events import coverage, finalize_status, logcat_events
from analysis.dynamic.network import parse_pcap
from analysis.dynamic.artifacts import ArtifactError, decode_artifacts
from sandbox.runner import agent, protocol

ROOT = Path(__file__).resolve().parents[1]


def packet(payload: bytes, protocol=17, destination=53):
    ip = bytearray(20)
    ip[0], ip[9] = 0x45, protocol
    ip[12:16], ip[16:20] = b"\x0a\x00\x00\x02", b"\x0a\x00\x00\x03"
    body = struct.pack("!HHHH", 40000, destination, len(payload) + 8, 0) + payload
    frame = b"\x00" * 12 + b"\x08\x00" + bytes(ip) + body
    return b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1700000000, 123000, len(frame), len(frame)) + frame


def test_pcap_dns_observation_and_no_plaintext_claim():
    query = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01"
    records, gaps = parse_pcap(packet(query))
    assert not gaps and len(records) == 1
    assert records[0]["protocol"] == "DNS" and records[0]["dns_name"] == "example.test"
    assert records[0]["destination_ip"] == "10.0.0.3" and records[0]["http_metadata"] == {}
    tls, _ = parse_pcap(packet(b"encrypted", destination=443))
    assert tls[0]["protocol"] == "UDP" and tls[0]["http_metadata"] == {}
    with pytest.raises(ValueError, match="PCAP"):
        parse_pcap(b"not a packet capture")


def test_logcat_trace_is_package_scoped_and_bounded():
    raw = b"10-20 10:02:03.123  123  456 I ActivityManager: Start proc org.example.app\n10-20 10:02:03.124  123  456 I ActivityManager: Other app\n"
    records = logcat_events(raw, 2026, "org.example.app")
    assert len(records) == 1 and records[0]["event_type"] == "process"
    assert records[0]["timestamp"].endswith("+00:00")


def test_coverage_and_no_launch_never_mean_clean():
    tracked = coverage({"install", "logcat"}, ["install", "launch"], ["logcat", "api_trace"])
    status, gaps = finalize_status("succeeded", "not_run", tracked, [], False)
    assert status == "partial" and any("not observed" in x for x in gaps)
    status, gaps = finalize_status("succeeded", "succeeded", tracked, [], True)
    assert status == "partial" and any("time limit" in x for x in gaps)
    complete = coverage({"install", "launch"}, ["install", "launch"], [])
    status, gaps = finalize_status("succeeded", "succeeded", complete, ["Synthetic account unavailable"], False)
    assert status == "partial" and gaps


def test_logcat_without_package_does_not_claim_observation():
    raw = b"10-20 10:02:03.123  123  456 I ActivityManager: Start proc org.example.app\n"
    assert logcat_events(raw, 2026, "") == []


def test_contact_seeding_reports_unverified_fields(monkeypatch):
    monkeypatch.setattr(agent, "adb", lambda *args, **kwargs: b"Error: unavailable")
    profile = json.loads((ROOT / "sandbox/profiles/default.json").read_text(encoding="utf-8"))
    gaps = agent.seed_identity(profile, {})
    assert any("contact" in gap for gap in gaps)
    assert any("SMS" in gap for gap in gaps)
    assert any("account" in gap for gap in gaps)


def test_ephemeral_avd_descriptor_never_points_to_base(tmp_path):
    base = tmp_path / "trusted.avd"
    base.mkdir()
    (base / "config.ini").write_text("abi.type=x86_64\n")
    workspace = tmp_path / "run"
    workspace.mkdir()
    home = agent.ephemeral_avd(base, workspace, "garud_test")
    descriptor = (home / "garud_test.ini").read_text()
    assert f"path={home / 'garud_test.avd'}" in descriptor
    assert str(base) not in descriptor
    assert (home / "garud_test.avd/config.ini").read_text() == "abi.type=x86_64\n"


def test_artifact_decoder_rejects_bad_encoding_and_hash():
    payload = b'{"schema_version":"1.0.0"}'
    good = SimpleNamespace(sha256=hashlib.sha256(payload).hexdigest(), data_base64=base64.b64encode(payload).decode())
    assert decode_artifacts({"runtime_trace": good}) == {"runtime_trace": payload}
    with pytest.raises(ArtifactError) as bad_encoding:
        decode_artifacts({"runtime_trace": SimpleNamespace(sha256=good.sha256, data_base64="not base64!")})
    assert bad_encoding.value.code == "ARTIFACT_INVALID"
    with pytest.raises(ArtifactError) as bad_hash:
        decode_artifacts({"runtime_trace": SimpleNamespace(sha256="0" * 64, data_base64=good.data_base64)})
    assert bad_hash.value.code == "ARTIFACT_INVALID"


def test_runner_signature_binds_path_body_and_time():
    key, path, nonce = "x" * 32, "/api/v1/internal/runner/lease", uuid4().hex
    signed = protocol.signature(key, "POST", path, "1000", nonce, b"{}")
    assert protocol.verify(key, "POST", path, "1000", nonce, b"{}", signed, now=1000)
    assert not protocol.verify(key, "POST", path, "1000", nonce, b"{ }", signed, now=1000)
    assert not protocol.verify(key, "POST", path + "x", "1000", nonce, b"{}", signed, now=1000)
    assert not protocol.verify(key, "POST", path, "1000", nonce, b"{}", signed, now=1100)


def test_host_agent_refuses_non_linux(monkeypatch):
    monkeypatch.setattr(agent.sys, "platform", "win32")
    with pytest.raises(RuntimeError, match="Linux/KVM"):
        agent.verify_host("0" * 64)


@pytest.mark.parametrize("status,reason", [("unsupported", "KVM unavailable"), ("partial", "No launch"), ("failed", "Runner error")])
def test_runtime_contract_carries_explicit_gap(status, reason):
    schema = json.loads((ROOT / "contracts/schemas/RuntimeProfile.json").read_text(encoding="utf-8"))
    record = {"schema_version": "1.0.0", "sample_id": str(uuid4()), "analysis_run_id": str(uuid4()),
              "case_id": str(uuid4()), "status": status, "reason": reason,
              "environment": {}, "coverage": {"launch": "unavailable"},
              "install_status": "not_run", "launch_status": "not_run", "gaps": [reason], "tool_versions": {}}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(record)
