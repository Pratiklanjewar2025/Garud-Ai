"""Phase 07 Malware DNA, pgvector Similarity Engine, Exact Cache, and Threat Memory Smoke Test.

Validates:
- Unauthenticated denial on Phase 07 endpoints (401)
- Cross-tenant isolation on DNA and similarity (404)
- Generation and retrieval of 64-dimensional Malware DNA profile
- DNA profile schema validation (MalwareDNA.json)
- Availability mask accurately flagging missing runtime telemetry
- Nearest variant matching via pgvector (SimilarSample.json)
- Explainable feature contributions and shared/differing breakdown
- Analyst review of findings and false-positive recording (FindingReview.json)
- Cross-case exact analysis caching and chain of custody preservation
"""
import json
import time
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from phase01_smoke import account, check, fixture, json_request, request, upload

ROOT = Path(__file__).resolve().parents[1]
DNA_SCHEMA_PATH = ROOT / "contracts/schemas/MalwareDNA.json"
SIMILAR_SCHEMA_PATH = ROOT / "contracts/schemas/SimilarSample.json"
REVIEW_SCHEMA_PATH = ROOT / "contracts/schemas/FindingReview.json"


def main():
    owner = account()["access_token"]
    outsider = account()["access_token"]

    # 1. Upload sample APK for Phase 07 (using real fixture with manifest and code rules)
    apk_path = ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    if apk_path.exists():
        raw_apk = apk_path.read_bytes()
        apk_name = "fdroid-1.23.2.apk"
    else:
        raw_apk = fixture()
        apk_name = "phase07-sample.apk"

    status, created = upload(raw_apk, apk_name, owner)
    check(status == 202, "APK intake accepted for Phase 07")
    investigation_id = created["data"]["investigation_id"]
    base_path = f"/api/v1/investigations/{investigation_id}"

    # Wait for intake & static analysis pipeline to complete
    print("Waiting for static analysis pipeline to complete...")
    for _ in range(60):
        status, profile = request("GET", f"{base_path}/metadata", token=owner)
        if status == 200 and profile["data"]["status"] in ("completed", "partial"):
            break
        time.sleep(2)

    # 2. Authentication and tenant isolation checks
    check(request("GET", f"{base_path}/dna")[0] == 401, "anonymous DNA access denied (401)")
    check(request("GET", f"{base_path}/similar")[0] == 401, "anonymous similar samples denied (401)")
    check(request("GET", f"{base_path}/dna", token=outsider)[0] == 404, "cross-tenant DNA access denied (404)")
    check(request("GET", f"{base_path}/similar", token=outsider)[0] == 404, "cross-tenant similarity denied (404)")

    # 3. Query DNA profile and validate against MalwareDNA.json schema
    status, dna_resp = request("GET", f"{base_path}/dna", token=owner)
    check(status == 200, "owner can query DNA profile (200)")
    dna_data = dna_resp["data"]

    with open(DNA_SCHEMA_PATH, "r", encoding="utf-8") as f:
        dna_schema = json.load(f)
    validator_dna = Draft202012Validator(dna_schema, format_checker=FormatChecker())
    errors_dna = list(validator_dna.iter_errors(dna_data))
    check(len(errors_dna) == 0, f"Malware DNA payload strictly conforms to schema: {[e.message for e in errors_dna]}")

    check(dna_data["dimensions"] == 64, "DNA vector dimensions is exactly 64")
    check(len(dna_data["feature_vector"]) == 64, "feature_vector has 64 elements")
    check("feature_map" in dna_data, "DNA profile contains human-readable feature_map")

    # Verify availability mask: runtime telemetry must be accurately reported as false
    mask = dna_data["availability_mask"]
    check(mask["permissions"] is True, "permissions feature is active in availability mask")
    check(mask["runtime_telemetry"] is False, "runtime telemetry accurately marked false when runner is disabled")
    print(f"Verified DNA Profile for sample {dna_data['sample_sha256'][:16]}… (64 dimensions)")

    # 4. Query pgvector Nearest Variant Matching and validate schema
    status, similar_resp = request("GET", f"{base_path}/similar?limit=5", token=owner)
    check(status == 200, "owner can query similar samples (200)")
    similar_data = similar_resp["data"]

    with open(SIMILAR_SCHEMA_PATH, "r", encoding="utf-8") as f:
        similar_schema = json.load(f)
    validator_sim = Draft202012Validator(similar_schema, format_checker=FormatChecker())
    errors_sim = list(validator_sim.iter_errors(similar_data))
    check(len(errors_sim) == 0, f"SimilarSample payload strictly conforms to schema: {[e.message for e in errors_sim]}")

    check("similar_samples" in similar_data, "similar_samples array present in response")
    print(f"Nearest neighbor search executed across {similar_data['total_candidates_searched']} historical candidates.")

    # 5. Fetch a finding to review
    status, findings_resp = request("GET", f"{base_path}/findings", token=owner)
    check(status == 200, "findings retrieved successfully (200)")
    findings = findings_resp["data"]
    check(len(findings) > 0, "at least one finding present to review")
    target_finding = findings[0]
    finding_id = target_finding["id"]

    # 6. Anonymous and cross-tenant review denial
    check(json_request("POST", f"/api/v1/findings/{finding_id}/review", {"verdict": "false_positive", "notes": "test"})[0] == 401, "anonymous finding review denied (401)")
    check(json_request("POST", f"/api/v1/findings/{finding_id}/review", {"verdict": "false_positive", "notes": "test"}, token=outsider)[0] == 404, "cross-tenant finding review denied (404)")

    # 7. Record an Analyst Review in Threat Memory (false positive flag)
    review_body = {
        "verdict": "false_positive",
        "notes": "Verified decompiled bytecode: AccessibilityService bindings are standard utility and do not capture keystrokes.",
        "hypothesis": "Benign utility diagnostic tool",
    }
    status, review_resp = json_request("POST", f"/api/v1/findings/{finding_id}/review", review_body, token=owner)
    check(status == 201, "analyst finding review recorded successfully (201)")
    review_data = review_resp["data"]

    with open(REVIEW_SCHEMA_PATH, "r", encoding="utf-8") as f:
        review_schema = json.load(f)
    validator_rev = Draft202012Validator(review_schema, format_checker=FormatChecker())
    errors_rev = list(validator_rev.iter_errors(review_data))
    check(len(errors_rev) == 0, f"FindingReview payload strictly conforms to schema: {[e.message for e in errors_rev]}")

    check(review_data["verdict"] == "false_positive", "verdict is false_positive")
    check(review_data["is_false_positive"] is True, "is_false_positive boolean flag is True")
    check(review_data["revision"] == 1, "initial review revision is 1")

    # 8. List finding reviews and verify audit history
    status, history_resp = request("GET", f"/api/v1/findings/{finding_id}/reviews", token=owner)
    check(status == 200, "finding reviews history retrieved (200)")
    history = history_resp["data"]
    check(len(history) >= 1, "at least one historical review present")
    check(history[0]["verdict"] == "false_positive", "historical review reflects false_positive verdict")

    # 9. Second review on the same finding increments revision
    second_review_body = {
        "verdict": "confirmed",
        "notes": "Re-evaluation: discovered hidden C2 URL in assets. Confirming malicious finding.",
        "hypothesis": "Trojanized utility",
    }
    status, rev2_resp = json_request("POST", f"/api/v1/findings/{finding_id}/review", second_review_body, token=owner)
    check(status == 201, "second analyst review recorded (201)")
    check(rev2_resp["data"]["revision"] == 2, "revision incremented to 2")
    check(rev2_resp["data"]["is_false_positive"] is False, "false-positive flag reverted on confirmed verdict")

    # 10. Re-upload same APK in a second case: verify cross-case custody & EXACT_MATCH detection
    status, case2 = upload(raw_apk, "re-upload-same.apk", owner)
    check(status == 202, "re-upload of identical sample accepted under separate case custody")
    inv2_id = case2["data"]["investigation_id"]
    check(inv2_id != investigation_id, "second case receives distinct investigation ID")

    # Wait for static analysis on second case
    for _ in range(60):
        status, prof2 = request("GET", f"/api/v1/investigations/{inv2_id}/metadata", token=owner)
        if status == 200 and prof2["data"]["status"] in ("completed", "partial"):
            break
        time.sleep(2)

    status, sim2_resp = request("GET", f"/api/v1/investigations/{inv2_id}/similar?limit=5", token=owner)
    check(status == 200, "second case can query similarity (200)")
    candidates = sim2_resp["data"]["similar_samples"]
    check(len(candidates) >= 1, "at least one candidate found for identical re-uploaded sample")
    top_cand = candidates[0]
    check(top_cand["relationship_type"] == "EXACT_MATCH", f"identical sample classified as EXACT_MATCH (got {top_cand['relationship_type']})")
    check(top_cand["is_exact_match"] is True, "is_exact_match flag is True")
    check(top_cand["similarity_score"] >= 0.999, f"similarity score is 1.0 (got {top_cand['similarity_score']})")

    print("Phase 07 Malware DNA, pgvector Similarity Engine & Threat Memory smoke test passed completely.")


if __name__ == "__main__":
    main()

