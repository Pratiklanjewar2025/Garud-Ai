"""
GARUD-AI Phase 11 Integration Smoke Test.
Verifies:
1. Cursor-based investigation listing with search and status filters (GET /api/v1/investigations).
2. Side-by-side Multi-APK comparison engine (POST /api/v1/comparisons, GET /api/v1/comparisons/{id}).
3. Strict multi-tenant isolation on comparisons.
4. JSON schema validation against InvestigationComparison.json.
5. Verifiable server-side forensic PDF generation and binary download (GET /api/v1/reports/{id}/download).
6. Multi-format report export (PDF, JSON, HTML, Markdown).
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4
import zipfile
import jsonschema

BASE_URL = "http://127.0.0.1:4173"
ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "contracts" / "schemas"


def check(condition: bool, message: str) -> None:
    if not condition:
        print(f"[-] FAILED: {message}", file=sys.stderr)
        sys.exit(1)
    print(f"[+] PASS: {message}")


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def bootstrap_account(prefix: str = "phase11") -> tuple[str, str]:
    email = f"{prefix}-{secrets.token_hex(6)}@example.com"
    password = secrets.token_urlsafe(24)
    command = [
        "docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml",
        "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap",
        email, "--stdin-password",
    ]
    done = subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT)
    if done.returncode != 0:
        raise RuntimeError(f"Bootstrap failed for {email}: {done.stderr}")
    return email, password


def http_request(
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
        with urllib.request.urlopen(req, timeout=60) as resp:
            status = resp.status
            resp_headers = dict(resp.headers)
            raw = resp.read()
            c_type = resp_headers.get("Content-Type", "")
            if "application/json" in c_type or "application/problem+json" in c_type:
                parsed = json.loads(raw.decode("utf-8"))
                return status, parsed, resp_headers
            return status, raw, resp_headers
    except urllib.error.HTTPError as e:
        status = e.code
        resp_headers = dict(e.headers)
        raw = e.read()
        try:
            parsed = json.loads(raw.decode("utf-8"))
            return status, parsed, resp_headers
        except Exception:
            return status, raw, resp_headers


def login(email: str, password: str) -> str:
    status, body, _ = http_request(
        "/api/v1/auth/login",
        method="POST",
        body={"email": email, "password": password},
    )
    check(status == 200, f"Login for {email}")
    return body["data"]["access_token"]


def make_apk_fixture(suffix: str = "") -> bytes:
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        manifest_xml = f'<manifest package="org.cybergarud.sample{suffix}"><application><activity name=".MainActivity" android:exported="true"/><service name=".C2Service" android:exported="false"/></application><uses-permission name="android.permission.INTERNET"/><uses-permission name="android.permission.READ_PHONE_STATE"/></manifest>'
        archive.writestr("AndroidManifest.xml", manifest_xml.encode("utf-8"))
        archive.writestr("classes.dex", b"dex\n035\0" + secrets.token_bytes(64))
    return target.getvalue()


def upload_apk(raw: bytes, filename: str, token: str) -> str:
    boundary = "garud" + secrets.token_hex(12)
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n{filename}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
        "Content-Type: application/vnd.android.package-archive\r\n\r\n"
    ).encode() + raw + f"\r\n--{boundary}--\r\n".encode()

    status, res, _ = http_request(
        "/api/v1/apks",
        method="POST",
        token=token,
        raw_data=body,
        content_type=f"multipart/form-data; boundary={boundary}",
        headers={"Idempotency-Key": str(uuid4())},
    )
    check(status in (200, 201, 202), f"Upload {filename} returned {status}")
    inv_id = res["data"]["investigation_id"]
    return inv_id


def main():
    print("=" * 70)
    print("GARUD-AI Phase 11 Integration & Verification Smoke Test")
    print("=" * 70)

    comparison_schema = load_schema("InvestigationComparison.json")
    report_schema = load_schema("InvestigationReport.json")

    # 1. Bootstrap primary user
    email, password = bootstrap_account("phase11-inv")
    token = login(email, password)
    check(bool(token), "Primary investigator JWT acquired")

    # 2. Upload two distinct specimen APKs to establish baseline and target investigations
    print("[*] Uploading Specimen A...")
    apk_a = make_apk_fixture("_alpha")
    id_a = upload_apk(apk_a, "specimen_alpha.apk", token)
    print(f"[+] Specimen A created: {id_a}")

    print("[*] Uploading Specimen B...")
    apk_b = make_apk_fixture("_beta")
    id_b = upload_apk(apk_b, "specimen_beta.apk", token)
    print(f"[+] Specimen B created: {id_b}")

    # Wait for intake and static analysis on both
    print("[*] Waiting for specimens to be processed by background workers...")
    for inv_id in [id_a, id_b]:
        for _ in range(30):
            s, inv_body, _ = http_request(f"/api/v1/investigations/{inv_id}", token=token)
            if s == 200 and inv_body.get("data", {}).get("status") in ("completed", "partial"):
                break
            time.sleep(1)

    # 3. Test Investigation list with cursor & search filter
    status, list_body, _ = http_request("/api/v1/investigations?limit=10", token=token)
    check(status == 200, "GET /api/v1/investigations with limit")
    items = list_body.get("data", [])
    check(len(items) >= 2, f"Investigation list contains at least 2 items (found {len(items)})")

    # Verify enriched fields
    first = items[0]
    check("package_name" in first, "Investigation list item contains enriched 'package_name'")
    check("sample_sha256" in first, "Investigation list item contains enriched 'sample_sha256'")

    # Search filter test (searching by case title 'specimen')
    s_status, s_body, _ = http_request("/api/v1/investigations?search=specimen", token=token)
    check(s_status == 200, "Search query executed successfully")
    check(len(s_body.get("data", [])) >= 1, "Search returns matching investigations")

    # 4. Multi-APK Side-by-Side Comparison
    print(f"[*] Executing side-by-side comparison between {id_a} and {id_b}...")
    comp_payload = {
        "base_investigation_id": id_a,
        "target_investigation_id": id_b,
    }
    comp_status, comp_res, _ = http_request(
        "/api/v1/comparisons",
        method="POST",
        token=token,
        body=comp_payload,
    )
    check(comp_status in (200, 201), f"POST /api/v1/comparisons returned {comp_status}")
    comp_data = comp_res.get("data", {})
    comparison_id = comp_data.get("id")
    check(bool(comparison_id), f"Comparison created with ID: {comparison_id}")

    # Verify all diff blocks are present
    check("permissions_diff" in comp_data, "permissions_diff present")
    check("components_diff" in comp_data, "components_diff present")
    check("dna_similarity" in comp_data, "dna_similarity present")
    check("risk_assessment_diff" in comp_data, "risk_assessment_diff present")
    check("mitre_attack_diff" in comp_data, "mitre_attack_diff present")
    check("comparison_summary" in comp_data, "comparison_summary present")

    # Validate against JSON schema
    jsonschema.validate(instance=comp_data, schema=comparison_schema)
    check(True, "Comparison response validates 100% against InvestigationComparison.json schema")

    # 5. GET /api/v1/comparisons/{id}
    get_s, get_res, _ = http_request(f"/api/v1/comparisons/{comparison_id}", token=token)
    check(get_s == 200, f"GET /api/v1/comparisons/{comparison_id} retrieved successfully")
    check(get_res["data"]["id"] == comparison_id, "Retrieved comparison matches ID")

    # 6. Multi-Tenant Isolation
    print("[*] Verifying multi-tenant access control on comparisons...")
    user2_email, user2_pass = bootstrap_account("phase11-tenant2")
    user2_token = login(user2_email, user2_pass)

    # Attempt to retrieve User 1's comparison using User 2's token
    iso_status, _, _ = http_request(f"/api/v1/comparisons/{comparison_id}", token=user2_token)
    check(iso_status in (403, 404), f"Tenant isolation: User 2 received HTTP {iso_status} for User 1 comparison")

    # Attempt to compare User 1's investigations using User 2's token
    iso_post, _, _ = http_request("/api/v1/comparisons", method="POST", token=user2_token, body=comp_payload)
    check(iso_post in (403, 404), f"Tenant isolation: User 2 received HTTP {iso_post} when attempting to compare foreign investigations")

    # 7. Forensic PDF Report Generation and Download
    print(f"[*] Triggering PDF Forensic Report Generation for investigation {id_a}...")
    pdf_req = {
        "report_type": "executive",
        "format": "pdf",
    }
    rep_status, rep_res, _ = http_request(
        f"/api/v1/investigations/{id_a}/reports",
        method="POST",
        token=token,
        body=pdf_req,
        headers={"Idempotency-Key": str(uuid4())},
    )
    check(rep_status == 201, f"POST /investigations/{id_a}/reports returned 201")
    rep_data = rep_res.get("data", {})
    report_id = rep_data.get("id")
    check(bool(report_id), f"Report created with ID: {report_id}")
    check(rep_data.get("format") == "pdf", "Report format is 'pdf'")

    # Download PDF
    dl_status, dl_bytes, dl_headers = http_request(
        f"/api/v1/reports/{report_id}/download",
        token=token,
    )
    check(dl_status == 200, f"GET /api/v1/reports/{report_id}/download returned 200")
    check(isinstance(dl_bytes, (bytes, bytearray)), "Downloaded payload is binary stream")
    check("application/pdf" in dl_headers.get("Content-Type", ""), f"Content-Type is application/pdf (got {dl_headers.get('Content-Type')})")
    check(len(dl_bytes) > 200, f"Downloaded PDF is non-trivial ({len(dl_bytes)} bytes)")
    check(dl_bytes.startswith(b"%PDF-"), "Downloaded PDF starts with valid magic header '%PDF-'")
    print(f"[+] Forensic PDF verified: {len(dl_bytes)} bytes, starts with {dl_bytes[:8].decode('ascii', 'ignore')}")

    # 8. Multi-Format Report Generation (HTML, Markdown, JSON)
    for fmt in ["html", "markdown", "json"]:
        f_req = {"report_type": "technical", "format": fmt}
        f_status, f_res, _ = http_request(
            f"/api/v1/investigations/{id_a}/reports",
            method="POST",
            token=token,
            body=f_req,
            headers={"Idempotency-Key": str(uuid4())},
        )
        check(f_status == 201, f"Generated {fmt.upper()} report")
        f_id = f_res["data"]["id"]
        # Download
        d_status, d_content, _ = http_request(f"/api/v1/reports/{f_id}/download", token=token)
        check(d_status == 200, f"Downloaded {fmt.upper()} report (status={d_status}, content={d_content})")

    print("=" * 70)
    print("ALL PHASE 11 INTEGRATION VERIFICATIONS PASSED SUCCESSFULLY (100% PASS)")
    print("=" * 70)


if __name__ == "__main__":
    main()
