"""Core Compose integration smoke: python tests/phase02_smoke.py tests/fixtures/fdroid-1.23.2.apk"""
import hashlib
import io
import json
import sys
import time
import zipfile
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from phase01_smoke import account, check, db_scalar, request, upload, ROOT


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    raw = path.read_bytes()
    owner, stranger = account()["access_token"], account()["access_token"]
    status, body = upload(raw, path.name, owner)
    check(status == 202, "authorized real APK accepted")
    inv = body["data"]["investigation_id"]
    routes = ("metadata", "permissions", "components", "certificates", "resources", "findings", "static-findings", "evidence")
    for route in routes:
        check(request("GET", f"/api/v1/investigations/{inv}/{route}")[0] == 401, f"anonymous {route} denied")
        check(request("GET", f"/api/v1/investigations/{inv}/{route}", token=stranger)[0] == 404, f"cross-user {route} denied")
    check(request("POST", f"/api/v1/investigations/{inv}/static", headers={"Idempotency-Key": "anonymous"})[0] == 401, "anonymous static trigger denied")
    check(request("POST", f"/api/v1/investigations/{inv}/static", token=stranger, headers={"Idempotency-Key": "stranger"})[0] == 404, "cross-user static trigger denied")
    for _ in range(120):
        status, profile = request("GET", f"/api/v1/investigations/{inv}/metadata", token=owner)
        if profile["data"]["status"] in ("completed", "partial", "failed"):
            break
        time.sleep(2)
    check(status == 200 and profile["data"]["status"] in ("completed", "partial"), f"static worker completed ({profile})")
    check(db_scalar("SELECT tool_versions->>'garud_intake' FROM analysis_runs WHERE id=%s", body["data"]["analysis_run_id"]) == "1.0.0", "intake tool provenance preserved")
    identity = profile["data"]["items"]
    check(identity["package_name"] == "org.fdroid.fdroid" and identity["version_name"] == "1.23.2", "package and version match fixture")
    check(identity["size_bytes"] == len(raw) and hashlib.sha256(raw).hexdigest() == "985f5181d48bb6bafd54083a048b391271e0ab28385881cc41294fb01a222762", "APK size and hash match fixture")
    status, perms = request("GET", f"/api/v1/investigations/{inv}/permissions", token=owner)
    check(status == 200 and perms["data"]["items"] == sorted(perms["data"]["items"], key=lambda p: (p["category"], p["name"])), "permissions classified and sorted")
    status, comps = request("GET", f"/api/v1/investigations/{inv}/components", token=owner)
    check(status == 200 and any(c["exported"] for c in comps["data"]["items"]), "exported components decoded")
    status, certs = request("GET", f"/api/v1/investigations/{inv}/certificates", token=owner)
    check(status == 200 and certs["data"]["verification"]["status"] == "valid" and certs["data"]["items"], "APK signature and certificate verified")
    check(all(len(c["fingerprint_sha256"]) == 64 and c["subject"] and c["issuer"] and c["valid_from"] and c["valid_until"] for c in certs["data"]["items"]), "certificate fingerprint, issuer, subject and validity persisted")
    certificate_schema = json.loads((ROOT / "contracts/schemas/Certificate.json").read_text(encoding="utf-8"))
    for certificate in certs["data"]["items"]:
        Draft202012Validator(certificate_schema, format_checker=FormatChecker()).validate(certificate)
    check(True, "certificates validate against canonical schema")
    status, findings = request("GET", f"/api/v1/investigations/{inv}/findings", token=owner)
    check(status == 200 and all(f["observation_kind"] == "static" and f["evidence_ids"] for f in findings["data"]), "findings linked to static evidence")
    check(any(f["rule_id"] == "EXPORTED_UNPROTECTED_COMPONENT" and f["source_locator"]["line"] > 0 for f in findings["data"]), "exported component finding links to manifest line")
    evidence = request("GET", f"/api/v1/investigations/{inv}/evidence", token=owner)[1]["data"]
    manifest = next(e for e in evidence if e["kind"] == "static_manifest")
    check(request("GET", f"/api/v1/evidence/{manifest['id']}/download", token=owner)[0] == 422, "manifest export requires reason")
    check(request("GET", f"/api/v1/evidence/{manifest['id']}/download", token=stranger)[0] == 404, "cross-user manifest export denied")
    state, manifest_xml = request("GET", f"/api/v1/evidence/{manifest['id']}/download", token=owner, headers={"X-Sensitive-Export-Reason": "Authorized fixture verification"})
    check(state == 200 and hashlib.sha256(manifest_xml).hexdigest() == manifest["sha256"], "authorized manifest export hash verified")
    status, data = request("GET", f"/api/v1/investigations/{inv}/resources", token=owner)
    check(status == 200 and "indicators" in data["data"] and all("value_sha256" in x for x in data["data"]["indicators"]), "redacted indicators persisted")
    check("object_key" not in json.dumps(data) and "object_key" not in json.dumps(evidence), "internal object keys hidden")
    check(request("POST", f"/api/v1/investigations/{inv}/static", token=owner, headers={"Idempotency-Key": "repeat-static"})[1]["data"]["status"] in ("completed", "partial"), "repeat static trigger idempotent")
    schema = json.loads((ROOT / "contracts/schemas/Finding.json").read_text(encoding="utf-8"))
    for finding in findings["data"]:
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(finding)
    check(True, "findings validate against canonical schema")
    # A harmless structure-only ZIP carries the authorized fixture manifest and a
    # non-executable DEX stub. It must be reported as unsigned, not as malware.
    with zipfile.ZipFile(io.BytesIO(raw)) as source:
        manifest_bytes = source.read("AndroidManifest.xml")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest_bytes)
        archive.writestr("classes.dex", b"dex\n035\x00" + bytes(64))
    state, unsigned = upload(output.getvalue(), "unsigned-structure.apk", owner)
    check(state == 202, "safe unsigned structure fixture accepted")
    unsigned_id = unsigned["data"]["investigation_id"]
    for _ in range(60):
        state, verification = request("GET", f"/api/v1/investigations/{unsigned_id}/certificates", token=owner)
        if verification["data"]["status"] in ("completed", "partial", "failed"):
            break
        time.sleep(2)
    check(state == 200 and verification["data"]["verification"]["status"] == "invalid", "unsigned APK reported as signature verification failure")
    unsigned_findings = request("GET", f"/api/v1/investigations/{unsigned_id}/findings", token=owner)[1]["data"]
    check(all("SIGNATURE" not in item["rule_id"] for item in unsigned_findings), "bad signature did not become a malware finding")
    print("PASS Phase 02 Docker integration smoke")


if __name__ == "__main__":
    main()
