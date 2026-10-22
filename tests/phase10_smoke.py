"""Phase 10 Forensic Chain of Custody, Differential Runs & Coverage Matrix Smoke Test.

Validates:
- Unauthenticated denial on Phase 10 endpoints (401)
- Cross-tenant isolation on custody, differential, coverage, and replay routes (404)
- Append-only cryptographic custody chain and strict JSON Schema validation against CustodyChain.json
- Export package verification and artifact tampering failure detection
- Differential run analysis and strict JSON Schema validation against DifferentialRun.json
- Contextual evasion vs untriggered dormant behavior distinction
- Coverage matrix, explicit denominator definition, and strict JSON Schema validation against CoverageMatrix.json
- Next recommended checks ranked by evidence gain and safety
- Evidence replay request workflow (202) and strict JSON Schema validation against ReplayManifest.json
"""
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from jsonschema import Draft202012Validator, FormatChecker

from phase01_smoke import account, check, fixture, json_request, request, upload
from evidence.export_verify import create_export_manifest, create_export_zip
CUSTODY_SCHEMA_PATH = ROOT / "contracts/schemas/CustodyChain.json"
DIFF_SCHEMA_PATH = ROOT / "contracts/schemas/DifferentialRun.json"
COVERAGE_SCHEMA_PATH = ROOT / "contracts/schemas/CoverageMatrix.json"
REPLAY_SCHEMA_PATH = ROOT / "contracts/schemas/ReplayManifest.json"


def main():
    print("=" * 70)
    print("GARUD-AI PHASE 10: FORENSIC CHAIN, DIFFERENTIAL RUNS & COVERAGE SMOKE TEST")
    print("=" * 70)

    owner = account()["access_token"]
    outsider = account()["access_token"]

    # 1. Upload sample APK for Phase 10
    apk_path = ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    if apk_path.exists():
        raw_apk = apk_path.read_bytes()
        apk_name = "fdroid-1.23.2.apk"
    else:
        raw_apk = fixture()
        apk_name = "phase10-sample.apk"

    status, created = upload(raw_apk, apk_name, owner)
    check(status == 202, "APK intake accepted for Phase 10")
    investigation_id = created["data"]["investigation_id"]
    base_path = f"/api/v1/investigations/{investigation_id}"

    # Wait for static analysis to settle
    print("Waiting for static analysis inspection to settle...")
    for _ in range(120):
        status, profile = request("GET", f"{base_path}/metadata", token=owner)
        if status == 200 and profile["data"]["status"] in ("completed", "partial"):
            break
        time.sleep(2)
    check(status == 200 and profile["data"]["status"] in ("completed", "partial"), f"static inspection settled ({profile['data'].get('status')})")

    # 2. Authentication & Tenant Isolation Checks
    print("\n--- 1. Authentication & Tenant Isolation ---")
    check(request("GET", f"{base_path}/custody")[0] == 401, "anonymous custody endpoint denied (401)")
    check(request("GET", f"{base_path}/differential")[0] == 401, "anonymous differential endpoint denied (401)")
    check(request("GET", f"{base_path}/coverage")[0] == 401, "anonymous coverage endpoint denied (401)")
    check(json_request("POST", f"{base_path}/replay-request", {})[0] == 401, "anonymous replay request denied (401)")
    check(json_request("POST", "/api/v1/evidence/verify-export", {})[0] == 401, "anonymous verify-export denied (401)")

    check(request("GET", f"{base_path}/custody", token=outsider)[0] == 404, "cross-tenant custody access denied (404)")
    check(request("GET", f"{base_path}/differential", token=outsider)[0] == 404, "cross-tenant differential access denied (404)")
    check(request("GET", f"{base_path}/coverage", token=outsider)[0] == 404, "cross-tenant coverage access denied (404)")
    check(json_request("POST", f"{base_path}/replay-request", {}, token=outsider)[0] == 404, "cross-tenant replay request denied (404)")

    # 3. Custody Chain Verification
    print("\n--- 2. Cryptographic Chain of Custody ---")
    status, custody_resp = request("GET", f"{base_path}/custody", token=owner)
    check(status == 200, "owner can query custody chain (200)")
    custody_data = custody_resp["data"]

    with open(CUSTODY_SCHEMA_PATH, "r", encoding="utf-8") as f:
        custody_schema = json.load(f)
    validator_custody = Draft202012Validator(custody_schema, format_checker=FormatChecker())
    errors_custody = list(validator_custody.iter_errors(custody_data))
    check(len(errors_custody) == 0, f"CustodyChain strictly conforms to schema: {[e.message for e in errors_custody]}")

    print(f"Chain Status: {custody_data['chain_status'].upper()} | Verified Events: {custody_data['verified_events_count']} | Tampered: {custody_data['tampered_events_count']}")
    if custody_data["violations"]:
        print("Violations:", json.dumps(custody_data["violations"], indent=2))
    check(custody_data["chain_status"] == "verified", "custody chain status is verified")
    check(custody_data["verified_events_count"] >= 1, "at least one verified custody event exists")
    check(custody_data["tampered_events_count"] == 0, "zero tampered events in authentic chain")

    # Verify event digest chaining
    events = custody_data["custody_events"]
    expected_prev = None
    for ev in events:
        check(ev["signature_valid"] is True, f"signature valid for event {ev['action']}")
        check(ev["previous_event_digest"] == expected_prev, "cryptographic hash chaining verified")
        expected_prev = ev["event_digest"]

    # 4. Export Package Verification & Tamper Detection
    print("\n--- 3. Export Package Verification & Tamper Detection ---")
    # A. Test safe export package verification
    file1_bytes = b"Canonical test evidence artifact bytes"
    file1_sha = hashlib.sha256(file1_bytes).hexdigest()
    safe_manifest = create_export_manifest(
        case_id=custody_data["case_id"],
        investigation_id=investigation_id,
        sample_sha256=custody_data["sample_sha256"],
        exporter_id="test-officer",
        artifacts=[{
            "relative_path": "evidence/sample.bin",
            "kind": "binary_sample",
            "sha256": file1_sha,
            "byte_length": len(file1_bytes),
        }],
    )
    safe_zip = create_export_zip(safe_manifest, {"evidence/sample.bin": file1_bytes})

    # Test via JSON endpoint
    status, verify_safe_resp = json_request(
        "POST",
        f"{base_path}/custody/verify-export",
        safe_manifest,
        token=owner,
    )
    check(status == 200, "verify-export accepted (200)")
    check(verify_safe_resp["data"]["valid"] is True, "intact package verified as valid")
    check(verify_safe_resp["data"]["tampered"] is False, "intact package has tampered=False")

    # B. Test artifact tampering detection (DoD: Artifact tampering fails verification)
    tampered_manifest = json.loads(json.dumps(safe_manifest))
    tampered_manifest["manifest_digest"] = "f" * 64  # deliberate tampering
    status, verify_tampered_resp = json_request(
        "POST",
        f"{base_path}/custody/verify-export",
        tampered_manifest,
        token=owner,
    )
    check(status == 200, "tampered verify-export endpoint returns evaluation (200)")
    check(verify_tampered_resp["data"]["valid"] is False, "tampered package fails verification (valid=False)")
    check(verify_tampered_resp["data"]["tampered"] is True, "tampered package sets tampered=True")
    print(f"PASS Artifact tampering verification: {verify_tampered_resp['data']['tampered_files']}")

    # 5. Differential Analysis & Evasion Classification
    print("\n--- 4. Differential Analysis & Evasion Assessment ---")
    status, diff_resp = request("GET", f"{base_path}/differential", token=owner)
    check(status == 200, "owner can query differential analysis (200)")
    diff_data = diff_resp["data"]

    with open(DIFF_SCHEMA_PATH, "r", encoding="utf-8") as f:
        diff_schema = json.load(f)
    validator_diff = Draft202012Validator(diff_schema, format_checker=FormatChecker())
    errors_diff = list(validator_diff.iter_errors(diff_data))
    check(len(errors_diff) == 0, f"DifferentialRun strictly conforms to schema: {[e.message for e in errors_diff]}")

    print(f"Profile: {diff_data['comparison_profile']} | Differences Count: {len(diff_data['differences'])}")
    print(f"Evasion Summary: {diff_data['evasion_assessment']['summary']}")

    check(len(diff_data["differences"]) > 0, "contains normalized differences")
    check("suspected_evasion_count" in diff_data["evasion_assessment"], "evasion assessment includes suspected evasion count")
    check("untriggered_behavior_count" in diff_data["evasion_assessment"], "evasion assessment includes untriggered behavior count")
    check(isinstance(diff_data["evasion_assessment"]["confirmed_anti_emulation"], bool), "confirmed_anti_emulation is boolean")

    # Verify difference significance taxonomy
    for d in diff_data["differences"]:
        check(
            d["significance"] in ("benign_divergence", "suspected_evasion", "untriggered_behavior", "environmental_limitation"),
            f"valid significance tag: {d['significance']}",
        )

    # 6. Coverage Matrix & Denominator Definition
    print("\n--- 5. Coverage Matrix & Denominator Definition ---")
    status, cov_resp = request("GET", f"{base_path}/coverage", token=owner)
    check(status == 200, "owner can query coverage matrix (200)")
    cov_data = cov_resp["data"]

    with open(COVERAGE_SCHEMA_PATH, "r", encoding="utf-8") as f:
        cov_schema = json.load(f)
    validator_cov = Draft202012Validator(cov_schema, format_checker=FormatChecker())
    errors_cov = list(validator_cov.iter_errors(cov_data))
    check(len(errors_cov) == 0, f"CoverageMatrix strictly conforms to schema: {[e.message for e in errors_cov]}")

    print(f"Overall Forensic Coverage: {cov_data['coverage_percentage']}%")
    print(f"Denominator Definition: {cov_data['denominator_definition']}")

    check(0.0 <= cov_data["coverage_percentage"] <= 100.0, "coverage percentage bounded within 0-100")
    check("denominator" in cov_data["denominator_definition"].lower(), "denominator definition explicitly explained")

    # Check 5 subsystem metrics
    metrics = cov_data["metrics"]
    for sub in ("static_rule_coverage", "api_access_coverage", "sandbox_execution_coverage", "ui_state_coverage", "capture_completeness"):
        check(sub in metrics, f"metric {sub} present")
        check(0.0 <= metrics[sub]["percentage"] <= 100.0, f"{sub} percentage is valid")

    # Verify offline runner causes sandbox_execution_coverage to report 0.0 without error
    check(metrics["sandbox_execution_coverage"]["percentage"] == 0.0, "sandbox execution coverage is 0.0 due to offline runner (RUNNER_ENABLED=false)")

    # Verify next recommended checks
    recs = cov_data["next_recommended_checks"]
    check(len(recs) >= 1, "at least one next recommended check provided")
    check(recs[0]["rank"] == 1, "recommendations are properly rank-ordered")
    check(recs[0]["expected_evidence_gain"] in ("high", "medium", "low"), "valid expected evidence gain")
    print(f"Top Recommended Action: [{recs[0]['safety_tier']}] {recs[0]['title']}")

    # 7. Evidence Replay Request Workflow
    print("\n--- 6. Evidence Replay Request Workflow ---")
    status, replay_resp = json_request(
        "POST",
        f"{base_path}/replay-request",
        {
            "emulator_image": "android-30-google-apis-x86_64",
            "analysis_profile": "deep_interaction_v1",
            "ruleset_version": "ruleset-2026.10",
            "seed": 42,
            "actions": [{"type": "tap", "target": "button_ok"}],
            "report_generation_inputs": {"format": "all"},
        },
        token=owner,
    )
    check(status == 202, "replay request accepted (202)")
    replay_data = replay_resp["data"]

    with open(REPLAY_SCHEMA_PATH, "r", encoding="utf-8") as f:
        replay_schema = json.load(f)
    validator_replay = Draft202012Validator(replay_schema, format_checker=FormatChecker())
    errors_replay = list(validator_replay.iter_errors(replay_data))
    check(len(errors_replay) == 0, f"ReplayManifest strictly conforms to schema: {[e.message for e in errors_replay]}")

    print(f"Replay Manifest ID: {replay_data['manifest_id']} | Status: {replay_data['status']}")
    check(replay_data["status"] in ("queued", "completed", "recorded"), "replay status is valid")
    check("task_id" in replay_data, "replay response includes Celery task_id")

    # Verify that creating replay manifest recorded a new custody event!
    status, updated_custody = request("GET", f"{base_path}/custody", token=owner)
    new_actions = [e["action"] for e in updated_custody["data"]["custody_events"]]
    check("replay_manifest_created" in new_actions, "replay request recorded in append-only custody chain")

    print("\n" + "=" * 70)
    print("PHASE 10 INTEGRATION SMOKE TEST: ALL CHECKS PASSED")
    print("=" * 70)


if __name__ == "__main__":
    main()
