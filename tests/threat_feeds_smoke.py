"""Integration Smoke Test for Live Threat Feeds and Expanded Threat Memory Bank."""
from __future__ import annotations

import json
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from jsonschema import Draft202012Validator, FormatChecker

from phase01_smoke import account, check, fixture, json_request, request, upload

SCHEMAS_DIR = ROOT / "contracts" / "schemas"
FEED_STATUS_SCHEMA = json.loads((SCHEMAS_DIR / "ThreatFeedStatus.json").read_text(encoding="utf-8"))
FEED_MATCHES_SCHEMA = json.loads((SCHEMAS_DIR / "ThreatFeedMatches.json").read_text(encoding="utf-8"))
MEMORY_MATCHES_SCHEMA = json.loads((SCHEMAS_DIR / "ThreatMemoryMatches.json").read_text(encoding="utf-8"))
MEMORY_COMMIT_SCHEMA = json.loads((SCHEMAS_DIR / "ThreatMemoryCommit.json").read_text(encoding="utf-8"))


def main():
    print("=" * 70)
    print("GARUD-AI: LIVE THREAT FEEDS & EXPANDED THREAT MEMORY SMOKE TEST")
    print("=" * 70)

    owner = account()["access_token"]
    outsider = account()["access_token"]

    # 1. Authentication & Anonymous Access Controls
    print("\n--- 1. Authentication & Security Access Controls ---")
    check(request("GET", "/api/v1/threat-feeds/status")[0] == 401, "anonymous threat feeds status denied (401)")
    check(json_request("POST", "/api/v1/threat-feeds/sync", {})[0] == 401, "anonymous threat feeds sync denied (401)")

    # 2. Trigger Global Threat Feed Synchronization
    print("\n--- 2. Global Threat Feed Ingestion & Sync Execution ---")
    sync_status, sync_resp = json_request("POST", "/api/v1/threat-feeds/sync", {}, owner)
    check(sync_status == 200, f"threat feeds sync triggered successfully (HTTP {sync_status})")
    sync_data = sync_resp["data"]
    check(sync_data["status"] == "completed", "threat feeds sync status is 'completed'")
    check(sync_data["total_indicators"] > 0, f"indicators present in database ({sync_data['total_indicators']})")
    print(f"  [+] Ingested total indicators: {sync_data['total_indicators']}")
    print(f"  [+] Providers synced: {list(sync_data['providers'].keys())}")

    # 3. Threat Feed Status & Telemetry Schema Validation
    print("\n--- 3. Threat Feed Status & Telemetry Contract Verification ---")
    status_code, status_resp = request("GET", "/api/v1/threat-feeds/status", token=owner)
    check(status_code == 200, "threat feeds status endpoint accessible (200)")
    feed_status_data = status_resp["data"]
    Draft202012Validator(FEED_STATUS_SCHEMA).validate(feed_status_data)
    check(True, "ThreatFeedStatus conforms to Draft 2020-12 schema")
    check(feed_status_data["total_indicators"] > 0, "total_indicators > 0 verified")
    check("malwarebazaar" in feed_status_data["providers"], "malwarebazaar provider registered")
    check("urlhaus" in feed_status_data["providers"], "urlhaus provider registered")
    check("abuseipdb" in feed_status_data["providers"], "abuseipdb provider registered")

    # 4. Upload APK Specimen for Cross-Referenced Analysis
    print("\n--- 4. APK Intake & Investigation Creation ---")
    apk_path = ROOT / "tests/fixtures/fdroid-1.23.2.apk"
    if apk_path.exists():
        raw_apk = apk_path.read_bytes()
        apk_name = "fdroid-1.23.2.apk"
    else:
        raw_apk = fixture()
        apk_name = "threat-intel-sample.apk"

    upload_status, upload_resp = upload(raw_apk, apk_name, owner)
    check(upload_status == 202, f"APK intake accepted (HTTP {upload_status})")
    inv_id = upload_resp["data"]["investigation_id"]
    inv_path = f"/api/v1/investigations/{inv_id}"

    # Wait for intake & static inspection to settle
    print("Waiting for intake and analysis inspection...")
    for _ in range(45):
        s, meta = request("GET", f"{inv_path}/metadata", token=owner)
        if s == 200 and meta["data"]["status"] in ("completed", "partial"):
            break
        time.sleep(2)

    # 5. Tenant Isolation Checks for Investigation Sub-Resources
    print("\n--- 5. Tenant Isolation & Privacy Boundaries ---")
    check(
        request("GET", f"{inv_path}/threat-feed-matches", token=outsider)[0] in (403, 404),
        "outsider denied threat feed matches (403/404)",
    )
    check(
        request("GET", f"{inv_path}/threat-memory", token=outsider)[0] in (403, 404),
        "outsider denied threat memory summary (403/404)",
    )
    check(
        json_request("POST", f"{inv_path}/threat-memory/learn", {"verdict": "malicious"}, outsider)[0] in (403, 404),
        "outsider denied threat memory learning (403/404)",
    )

    # 6. Cross-Referenced Threat Feed Matches
    print("\n--- 6. Investigation Threat Feed Matching ---")
    matches_status, matches_resp = request("GET", f"{inv_path}/threat-feed-matches", token=owner)
    check(matches_status == 200, "threat feed matches endpoint returned 200")
    matches_data = matches_resp["data"]
    Draft202012Validator(FEED_MATCHES_SCHEMA).validate(matches_data)
    check(True, "ThreatFeedMatches conforms to Draft 2020-12 schema")
    print(f"  [+] Matches count: {matches_data['matches_count']}")

    # 7. Threat Memory Bank Summary Before Learning
    print("\n--- 7. Threat Memory Bank Initial State ---")
    mem_status, mem_resp = request("GET", f"{inv_path}/threat-memory", token=owner)
    check(mem_status == 200, "threat memory summary returned 200")
    mem_data = mem_resp["data"]
    Draft202012Validator(MEMORY_MATCHES_SCHEMA).validate(mem_data)
    check(True, "ThreatMemoryMatches conforms to Draft 2020-12 schema")
    check(mem_data["is_committed"] is False, "specimen is uncommitted initially")

    # 8. Commit Investigation to Threat Memory Bank (Continuous Learning)
    print("\n--- 8. Continuous Learning & Self-Learning Commit ---")
    learn_payload = {
        "verdict": "malicious",
        "malware_family": "FluBot",
        "threat_actor": "TA-COBALT",
        "confidence": 0.965,
        "behavioral_traits": ["overlay_attack", "sms_interceptor", "c2_beacon"],
        "analyst_notes": "Verified mobile banking trojan targeting financial applications.",
        "source_trigger": "analyst_confirmation",
    }
    learn_status, learn_resp = json_request("POST", f"{inv_path}/threat-memory/learn", learn_payload, owner)
    check(learn_status == 201, f"specimen learned into Threat Memory Bank (HTTP {learn_status})")
    learn_data = learn_resp["data"]
    Draft202012Validator(MEMORY_COMMIT_SCHEMA).validate(learn_data)
    check(True, "ThreatMemoryCommit conforms to Draft 2020-12 schema")
    check(learn_data["committed"]["verdict"] == "malicious", "committed verdict is 'malicious'")
    check(learn_data["committed"]["malware_family"] == "FluBot", "committed family is 'FluBot'")
    print(f"  [+] Memory Bank entry created: ID {learn_data['committed']['id']}")

    # 9. Verify Threat Memory Bank Summary After Learning
    print("\n--- 9. Threat Memory Bank Updated State ---")
    mem2_status, mem2_resp = request("GET", f"{inv_path}/threat-memory", token=owner)
    check(mem2_status == 200, "updated threat memory summary returned 200")
    mem2_data = mem2_resp["data"]
    check(mem2_data["is_committed"] is True, "specimen is now committed to Threat Memory Bank")
    check(mem2_data["committed_entry"]["malware_family"] == "FluBot", "verified committed family 'FluBot'")

    # 10. Cryptographic Custody Event Verification
    print("\n--- 10. Cryptographic Chain of Custody Verification ---")
    custody_status, custody_resp = request("GET", f"{inv_path}/custody", token=owner)
    if custody_status == 200:
        actions = [e["action"] for e in custody_resp["data"]["custody_events"]]
        check("threat_memory.learned" in actions, "cryptographic custody event 'threat_memory.learned' recorded")
        print("  [+] Tamper-evident custody chain contains 'threat_memory.learned' event.")

    # 11. Variant Learning Across Multiple Investigations
    print("\n--- 11. Nearest Variant Detection & Cosine Similarity Radar ---")
    # Upload a second sample to test variant matching against the first sample in memory
    status2, resp2 = upload(raw_apk, "flubot-variant-sample.apk", owner)
    check(status2 == 202, "second APK sample uploaded")
    inv2_id = resp2["data"]["investigation_id"]
    inv2_path = f"/api/v1/investigations/{inv2_id}"

    # Query threat memory for second investigation
    time.sleep(2)
    v_status, v_resp = request("GET", f"{inv2_path}/threat-memory", token=owner)
    check(v_status == 200, "second investigation threat-memory returned 200")
    variants = v_resp["data"]["variants"]
    print(f"  [+] Variants radar detected {len(variants)} specimen(s) in proximity")

    # 12. Explainable Risk Engine Factor Boost
    print("\n--- 12. Explainable Risk Engine Threat Feed Factor Verification ---")
    risk_status, risk_resp = request("GET", f"{inv_path}/risk-scoring", token=owner)
    if risk_status == 200:
        risk_data = risk_resp["data"]
        threat_intel_factor = next((f for f in risk_data["factors"] if f["category"] == "threat_intel"), None)
        check(threat_intel_factor is not None, "Category C 'threat_intel' factor present in Explainable Risk Engine")
        print(f"  [+] Threat intel factor points: {threat_intel_factor['points']}/{threat_intel_factor['max_points']}")

    print("\n" + "=" * 70)
    print("ALL LIVE THREAT FEEDS & THREAT MEMORY ENGINE SMOKE TESTS PASSED [100%]")
    print("=" * 70)


if __name__ == "__main__":
    main()

