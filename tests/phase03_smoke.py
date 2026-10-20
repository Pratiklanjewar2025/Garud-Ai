"""Run after core Compose starts: python tests/phase03_smoke.py tests/fixtures/fdroid-1.23.2.apk"""
import hashlib
import json
import sys
import time
import io
import zipfile
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

from phase01_smoke import account, check, db_scalar, request, upload, ROOT


def main():
    sample = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    owner, stranger = account()["access_token"], account()["access_token"]
    state, intake = upload(sample.read_bytes(), sample.name, owner)
    check(state == 202, "authorized APK queued for Phase 03")
    inv = intake["data"]["investigation_id"]
    run = intake["data"]["analysis_run_id"]
    for route in ("code", "evasion", "libraries", "static-findings", "evidence"):
        path = f"/api/v1/investigations/{inv}/{route}"
        check(request("GET", path)[0] == 401, f"anonymous {route} denied")
        check(request("GET", path, token=stranger)[0] == 404, f"cross-user {route} denied")
    check(request("POST", f"/api/v1/investigations/{inv}/code", headers={"Idempotency-Key": "anonymous"})[0] == 401, "anonymous code trigger denied")
    check(request("POST", f"/api/v1/investigations/{inv}/code", token=stranger, headers={"Idempotency-Key": "foreign"})[0] == 404, "cross-user code trigger denied")
    for _ in range(180):
        state, code = request("GET", f"/api/v1/investigations/{inv}/code", token=owner)
        if code["data"]["status"] in ("completed", "partial", "failed"):
            break
        time.sleep(2)
    check(state == 200 and code["data"]["status"] in ("completed", "partial"), f"code worker result {code['data'].get('status')}: {code['data'].get('reason')}")
    check(code["data"]["decompilers"]["jadx"]["version"] == "1.5.3", "JADX actually ran with pinned version")
    check(code["data"]["decompilers"]["apktool"]["version"].startswith("2.7.0-dirty"), "Apktool reports pinned Debian build")
    check(code["data"]["source_mapping"], "decompiled source file hashes persisted")
    check(db_scalar("SELECT tool_versions->>'garud_intake' FROM analysis_runs WHERE id=%s", run) == "1.0.0", "intake provenance retained")
    check(db_scalar("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='code'", run) in ("completed", "partial"), "code stage persisted")
    check(str(db_scalar("SELECT count(*) FROM code_results WHERE run_id=%s", run)) == "1", "one versioned code result")
    state, evasion = request("GET", f"/api/v1/investigations/{inv}/evasion", token=owner)
    check(state == 200 and isinstance(evasion["data"]["items"], list), "evasion API returns actual run data")
    state, libraries = request("GET", f"/api/v1/investigations/{inv}/libraries", token=owner)
    check(state == 200 and isinstance(libraries["data"]["items"], list) and isinstance(libraries["data"]["native_libraries"], list), "software and native inventory available")
    library_schema = json.loads((ROOT / "contracts/schemas/Library.json").read_text(encoding="utf-8"))
    for item in libraries["data"]["items"]:
        Draft202012Validator(library_schema, format_checker=FormatChecker()).validate(item)
    check(True, "library records validate against canonical schema")
    if libraries["data"]["vulnerability_status"] == "unsupported":
        check(any("OSV" in gap for gap in libraries["data"]["gaps"]), "offline advisory coverage shown as gap")
    check(all(item["purl"] is None or item["version"] for item in libraries["data"]["items"]), "no invented component versions")
    check(all(item["source_url"].endswith(item["vuln_id"]) for item in libraries["data"]["vulnerabilities"]), "advisories include verifiable references")
    findings = request("GET", f"/api/v1/investigations/{inv}/static-findings", token=owner)[1]["data"]
    code_findings = [item for item in findings if item["tool_version"] == "code-rules-v1"]
    check(code_findings and all(item["observation_kind"] == "static" and item["evidence_ids"] for item in code_findings), "real code findings are static and evidence-linked")
    evidence = request("GET", f"/api/v1/investigations/{inv}/evidence", token=owner)[1]["data"]
    for kind in ("code_profile", "code_native", "code_inventory", "code_sources"):
        check(any(item["kind"] == kind and item["validation_result"] == "verified" for item in evidence), f"{kind} artifact persisted")
    sources = next(item for item in evidence if item["kind"] == "code_sources")
    path = f"/api/v1/evidence/{sources['id']}/download"
    check(request("GET", path, token=owner)[0] == 422, "source export requires a reason")
    check(request("GET", path, token=stranger)[0] == 404, "cross-user source export denied")
    state, raw = request("GET", path, token=owner, headers={"X-Sensitive-Export-Reason": "Authorized Phase 03 fixture verification"})
    check(state == 200 and hashlib.sha256(raw).hexdigest() == sources["sha256"], "encrypted source export hash verified")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        mapped = {item["file"]: item["sha256"] for item in code["data"]["source_mapping"]}
        names = archive.namelist()
        check(names and all(hashlib.sha256(archive.read(name)).hexdigest() == mapped[name] for name in names), "decompiled source mapping matches exported file hashes")
    state, repeat = request("POST", f"/api/v1/investigations/{inv}/code", token=owner, headers={"Idempotency-Key": "repeat-code"})
    check(state == 202 and repeat["data"]["status"] in ("completed", "partial"), "code trigger idempotent")
    print("PASS Phase 03 Docker integration smoke")


if __name__ == "__main__":
    main()
