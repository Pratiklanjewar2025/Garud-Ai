"""GARUD-AI Production Security Hardening & Vulnerability Resistance Tests.

Validates defensive boundaries:
1. Malicious APK intake rejection (zip slip, expansion bombs, path traversal, extension spoofing).
2. Strict multi-tenant isolation across cases, investigations, evidence, and comparisons.
3. Unauthenticated access prevention (401 across all sensitive routes).
4. Edge proxy internal endpoint shielding (/api/v1/internal/ returns 404).
5. Secret redaction in error envelopes.
"""
from __future__ import annotations

import io
import json
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from uuid import uuid4
import pytest

BASE_URL = "http://127.0.0.1:4173"
ROOT = Path(__file__).resolve().parent.parent.parent


def _http_request(
    path: str,
    method: str = "GET",
    token: str | None = None,
    body: dict | None = None,
    raw_data: bytes | None = None,
    content_type: str | None = None,
    headers: dict | None = None,
) -> tuple[int, dict | bytes, dict]:
    url = f"{BASE_URL}{path}"
    req_headers = {"X-Request-ID": str(uuid4()), **(headers or {})}
    data = None

    if token:
        req_headers["Authorization"] = f"Bearer {token}"

    if body is not None:
        req_headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    elif raw_data is not None:
        if content_type:
            req_headers["Content-Type"] = content_type
        data = raw_data

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status = resp.status
            resp_headers = dict(resp.headers)
            raw = resp.read()
            c_type = resp_headers.get("Content-Type", "")
            if "application/json" in c_type or "application/problem+json" in c_type:
                return status, json.loads(raw.decode("utf-8")), resp_headers
            return status, raw, resp_headers
    except urllib.error.HTTPError as e:
        status = e.code
        resp_headers = dict(e.headers)
        raw = e.read()
        try:
            return status, json.loads(raw.decode("utf-8")), resp_headers
        except Exception:
            return status, raw, resp_headers


def _bootstrap_account(prefix: str = "sec") -> tuple[str, str, str]:
    email = f"{prefix}-{secrets.token_hex(6)}@example.com"
    password = secrets.token_urlsafe(24)
    cmd = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap",
        email, "--stdin-password",
    ]
    subprocess.run(cmd, input=password + "\n", text=True, capture_output=True, cwd=ROOT, check=True)

    # Login to get token
    login_body = {"email": email, "password": password}
    status, res, _ = _http_request("/api/v1/auth/login", method="POST", body=login_body)
    assert status == 200, f"Login failed: {res}"
    token = res["data"]["access_token"]
    return email, password, token


def _upload_apk_multipart(raw_bytes: bytes, filename: str, token: str) -> tuple[int, dict]:
    boundary = f"----WebKitFormBoundary{secrets.token_hex(16)}"
    body_io = io.BytesIO()
    body_io.write(f"--{boundary}\r\n".encode())
    body_io.write(f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode())
    body_io.write(b"Content-Type: application/vnd.android.package-archive\r\n\r\n")
    body_io.write(raw_bytes)
    body_io.write(f"\r\n--{boundary}\r\n".encode())
    body_io.write(b'Content-Disposition: form-data; name="title"\r\n\r\n')
    body_io.write(f"Security Test Case {filename}".encode())
    body_io.write(f"\r\n--{boundary}--\r\n".encode())

    data = body_io.getvalue()
    content_type = f"multipart/form-data; boundary={boundary}"
    status, res, _ = _http_request("/api/v1/apks", method="POST", token=token, raw_data=data, content_type=content_type)
    return status, res


def _make_zip(files: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in files:
            z.writestr(name, data)
    return buf.getvalue()


@pytest.fixture(scope="function")
def tenant_tokens():
    _, _, token_a = _bootstrap_account("tenant-a")
    _, _, token_b = _bootstrap_account("tenant-b")
    return token_a, token_b


def test_unauthenticated_requests_denied():
    """Verify that all sensitive API routes enforce authentication with 401 Unauthorized."""
    protected_routes = [
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/cases"),
        ("GET", "/api/v1/investigations"),
        ("POST", "/api/v1/investigations"),
        ("GET", "/api/v1/evidence/00000000-0000-0000-0000-000000000000/download"),
        ("POST", "/api/v1/comparisons"),
        ("GET", "/api/v1/threat-feeds/status"),
        ("POST", "/api/v1/threat-feeds/sync"),
    ]

    for method, path in protected_routes:
        status, res, _ = _http_request(path, method=method)
        assert status == 401, f"Expected 401 on unauthenticated {method} {path}, got {status}: {res}"


def test_internal_runner_shielded_from_external_proxy():
    """Verify that proxy shields the internal runner API path from external access."""
    status, _, _ = _http_request("/api/v1/internal/runner/ping")
    assert status == 404, f"Internal runner route leaked through proxy with status {status}"


def test_malicious_filename_and_traversal_rejected(tenant_tokens):
    """Verify that path traversal in filenames and invalid extensions are rejected with 422."""
    token, _ = tenant_tokens
    valid_payload = _make_zip([("AndroidManifest.xml", b"manifest"), ("classes.dex", b"dex")])

    bad_filenames = [
        "../../etc/passwd.apk",
        "..\\..\\windows\\system32\\cmd.apk",
        "malware.exe",
        "script.sh",
        "trojan.apk.exe",
        "traversal/../escape.apk",
        "dot..dot.apk",
        "nullbyte\x00.apk",
        "a" * 150 + ".apk",
    ]

    for fname in bad_filenames:
        status, res = _upload_apk_multipart(valid_payload, fname, token)
        assert status == 422, f"Expected 422 for bad filename '{fname}', got {status}: {res}"
        assert res.get("code") in ("INVALID_FILENAME", "INVALID_SCHEMA"), f"Unexpected error code: {res}"


def test_legitimate_browser_filenames_accepted(tenant_tokens):
    """Verify that forensic APK filenames with spaces and duplicate parentheses are accepted safely."""
    token, _ = tenant_tokens
    valid_payload = _make_zip([("AndroidManifest.xml", b"manifest"), ("classes.dex", b"dex")])

    legitimate_filenames = [
        "sample (1).apk",
        "Specimen 103.216.146.58 (2).apk",
        "WEDDING INVITATION CARD (2).apk",
        "Banking_Trojan-v2.1.apk",
    ]

    for fname in legitimate_filenames:
        status, res = _upload_apk_multipart(valid_payload, fname, token)
        assert status == 202, f"Expected 202 for legitimate filename '{fname}', got {status}: {res}"
        assert "investigation_id" in res.get("data", {}), f"Missing investigation_id in response: {res}"


def test_zip_slip_and_bomb_rejected(tenant_tokens):
    """Verify that zip-slip traversal entries and expansion bombs fail intake validation."""
    token, _ = tenant_tokens

    # Zip slip attempt: archive contains member with parent traversal
    zip_slip_bytes = _make_zip([
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", b"dex"),
        ("../../../evil_escape.sh", b"malicious"),
    ])
    status, res = _upload_apk_multipart(zip_slip_bytes, "zip_slip.apk", token)
    assert status == 422, f"Zip-slip payload accepted with status {status}"
    assert res.get("code") == "INVALID_APK"

    # Zip expansion bomb: massive uncompressed size compared to compressed size
    bomb_bytes = _make_zip([
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", b"0" * 2_500_000),  # > 2.5MB repeating zeroes
    ])
    status_bomb, res_bomb = _upload_apk_multipart(bomb_bytes, "bomb.apk", token)
    assert status_bomb == 422, f"Zip bomb accepted with status {status_bomb}"
    assert res_bomb.get("code") == "INVALID_APK"


def test_multi_tenant_investigation_isolation(tenant_tokens):
    """Verify that Tenant B cannot access or download Tenant A's investigations or evidence."""
    token_a, token_b = tenant_tokens

    # Tenant A uploads an APK
    valid_payload = _make_zip([("AndroidManifest.xml", b"<manifest/>"), ("classes.dex", b"dex_code")])
    status_a, res_a = _upload_apk_multipart(valid_payload, "tenant_a_sample.apk", token_a)
    assert status_a == 202, f"Tenant A upload failed: {res_a}"
    inv_id = res_a["data"]["investigation_id"]

    # Tenant B attempts to read Tenant A's investigation
    status_b, res_b, _ = _http_request(f"/api/v1/investigations/{inv_id}", token=token_b)
    assert status_b in (403, 404), f"Tenant B accessed Tenant A's investigation (got {status_b}): {res_b}"

    # Tenant B attempts to access metadata
    status_meta, _, _ = _http_request(f"/api/v1/investigations/{inv_id}/metadata", token=token_b)
    assert status_meta in (403, 404), f"Tenant B accessed Tenant A's metadata (got {status_meta})"

    # Tenant B attempts to access custody chain
    status_custody, _, _ = _http_request(f"/api/v1/investigations/{inv_id}/custody", token=token_b)
    assert status_custody in (403, 404), f"Tenant B accessed Tenant A's custody chain (got {status_custody})"


def test_secret_redaction_in_error_envelopes():
    """Verify that system credentials and keys never appear in problem envelopes or response headers."""
    status, res, headers = _http_request("/api/v1/nonexistent-route-triggering-404")
    assert status == 404

    # Convert entire response body and headers to string
    response_str = json.dumps(res).lower()
    header_str = json.dumps(headers).lower()

    forbidden_patterns = [
        "postgres_password",
        "jwt_signing_key",
        "minio_root_password",
        "artifact_encryption_key",
        "redis_password",
    ]

    for secret_name in forbidden_patterns:
        assert secret_name not in response_str, f"Secret pattern '{secret_name}' leaked in error response body"
        assert secret_name not in header_str, f"Secret pattern '{secret_name}' leaked in response headers"
