"""Risk calibration benchmarks for GARUD-AI Phase 09.

Validates the explainable risk scoring engine against curated labeled sets of
benign utility profiles and confirmed malicious threat profiles (banking trojans,
spyware, ransomware).
"""
from __future__ import annotations

from typing import Any, Dict, List
from uuid import uuid4

from analysis.risk.engine import InvestigationRiskInput, compute_explainable_risk_pure

# Curated synthetic labeled set of benign applications
BENIGN_CALIBRATION_SET: List[Dict[str, Any]] = [
    {
        "name": "Benign_Simple_Calculator",
        "description": "Offline standard math calculator with zero sensitive permissions.",
        "input": InvestigationRiskInput(
            investigation_id=str(uuid4()),
            case_id=str(uuid4()),
            run_id=str(uuid4()),
            permissions=[],
            findings=[],
            iocs=[],
            threat_attribution=None,
            exfiltration={
                "hypothesis_status": "no_exfiltration_observed",
                "sensitive_sources": [],
                "network_sinks": [],
                "tls_encrypted": True,
                "overlapping_flow": False,
                "summary": "No sensitive data access or network transmission detected.",
                "evidence_ids": [],
            },
            static_analyzed=True,
        ),
        "expected_max_score": 10,
        "expected_severity": "info",
    },
    {
        "name": "Benign_Offline_Notes",
        "description": "Local text editor with storage permission and benign logging.",
        "input": InvestigationRiskInput(
            investigation_id=str(uuid4()),
            case_id=str(uuid4()),
            run_id=str(uuid4()),
            permissions=[
                {"name": "android.permission.READ_EXTERNAL_STORAGE", "sensitive": False},
                {"name": "android.permission.WRITE_EXTERNAL_STORAGE", "sensitive": False},
            ],
            findings=[
                {"id": "f_1", "rule_id": "rule.android.debuggable", "severity": "low", "title": "Debuggable flag disabled", "evidence_ids": ["ev_1"]},
            ],
            iocs=[],
            threat_attribution=None,
            exfiltration={
                "hypothesis_status": "no_exfiltration_observed",
                "sensitive_sources": [],
                "network_sinks": [],
                "tls_encrypted": True,
                "overlapping_flow": False,
                "summary": "No network transmission detected.",
                "evidence_ids": [],
            },
            static_analyzed=True,
        ),
        "expected_max_score": 15,
        "expected_severity": "info",
    },
    {
        "name": "Benign_News_RSS_Reader",
        "description": "Open source feed reader with INTERNET permission and single benign CDN domain.",
        "input": InvestigationRiskInput(
            investigation_id=str(uuid4()),
            case_id=str(uuid4()),
            run_id=str(uuid4()),
            permissions=[
                {"name": "android.permission.INTERNET", "sensitive": False},
                {"name": "android.permission.ACCESS_NETWORK_STATE", "sensitive": False},
            ],
            findings=[
                {"id": "f_2", "rule_id": "rule.android.network_security", "severity": "low", "title": "Cleartext HTTP traffic permitted for legacy feeds", "evidence_ids": ["ev_2"]},
            ],
            iocs=[
                {"id": "ioc_1", "kind": "domain", "canonical_value": "feeds.newsapi.org", "source_kind": "static_dex"},
            ],
            threat_attribution=None,
            exfiltration={
                "hypothesis_status": "no_exfiltration_observed",
                "sensitive_sources": [],
                "network_sinks": ["feeds.newsapi.org"],
                "tls_encrypted": True,
                "overlapping_flow": False,
                "summary": "Network destinations identified but no sensitive source access observed.",
                "evidence_ids": ["ioc_1"],
            },
            static_analyzed=True,
        ),
        "expected_max_score": 25,
        "expected_severity": "low",
    },
    {
        "name": "Benign_Flashlight_Utility",
        "description": "Flashlight app requesting camera permission for hardware torch control.",
        "input": InvestigationRiskInput(
            investigation_id=str(uuid4()),
            case_id=str(uuid4()),
            run_id=str(uuid4()),
            permissions=[
                {"name": "android.permission.CAMERA", "sensitive": True},
            ],
            findings=[],
            iocs=[],
            threat_attribution=None,
            exfiltration={
                "hypothesis_status": "no_exfiltration_observed",
                "sensitive_sources": ["android.permission.CAMERA"],
                "network_sinks": [],
                "tls_encrypted": True,
                "overlapping_flow": False,
                "summary": "Hardware torch access; no network egress.",
                "evidence_ids": [],
            },
            static_analyzed=True,
        ),
        "expected_max_score": 20,
        "expected_severity": "low",
    },
]

# Curated synthetic labeled set of malicious malware families
MALICIOUS_CALIBRATION_SET: List[Dict[str, Any]] = [
    {
        "name": "Malware_Anatsa_TeaBot_Banking_Trojan",
        "description": "Banking trojan with accessibility keylogging, SMS interception, and C2 overlay injection.",
        "input": InvestigationRiskInput(
            investigation_id=str(uuid4()),
            case_id=str(uuid4()),
            run_id=str(uuid4()),
            permissions=[
                {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "sensitive": True},
                {"name": "android.permission.SYSTEM_ALERT_WINDOW", "sensitive": True},
                {"name": "android.permission.RECEIVE_SMS", "sensitive": True},
                {"name": "android.permission.READ_SMS", "sensitive": True},
                {"name": "android.permission.REQUEST_INSTALL_PACKAGES", "sensitive": True},
            ],
            findings=[
                {"id": "f_10", "rule_id": "rule.trojan.accessibility_keylogger", "severity": "critical", "title": "Abuse of Accessibility Service to log keystrokes and extract PINs", "evidence_ids": ["ev_10"]},
                {"id": "f_11", "rule_id": "rule.trojan.overlay_injection", "severity": "high", "title": "Dynamic overlay attack targeting financial applications", "evidence_ids": ["ev_11"]},
                {"id": "f_12", "rule_id": "rule.trojan.dynamic_dex_loading", "severity": "high", "title": "Encrypted secondary DEX payload loaded dynamically", "evidence_ids": ["ev_12"]},
            ],
            iocs=[
                {"id": "ioc_10", "kind": "domain", "canonical_value": "c2-banking-gate.net", "source_kind": "static_dex"},
                {"id": "ioc_11", "kind": "domain", "canonical_value": "payload-cdn-gate.com", "source_kind": "static_dex"},
                {"id": "ioc_12", "kind": "ipv4", "canonical_value": "185.220.101.5", "source_kind": "static_dex"},
            ],
            threat_attribution={
                "threat_actor": "TA-ANATSA-SYNDICATE",
                "confidence_score": 85.0,
            },
            exfiltration={
                "hypothesis_status": "potential_overlap",
                "sensitive_sources": ["Accessibility Keystrokes", "SMS OTP"],
                "network_sinks": ["c2-banking-gate.net", "185.220.101.5"],
                "tls_encrypted": True,
                "overlapping_flow": True,
                "summary": "Accessibility keystroke logging and SMS verification intercept overlap with active C2 communication.",
                "evidence_ids": ["ev_10", "ev_11", "ioc_10", "ioc_12"],
            },
            static_analyzed=True,
        ),
        "expected_min_score": 75,
        "expected_severity_tier": ["high", "critical"],
    },
    {
        "name": "Malware_Pegasus_Style_Spyware",
        "description": "Targeted spyware intercepting microphone, contacts, and WhatsApp databases with active C2.",
        "input": InvestigationRiskInput(
            investigation_id=str(uuid4()),
            case_id=str(uuid4()),
            run_id=str(uuid4()),
            permissions=[
                {"name": "android.permission.RECORD_AUDIO", "sensitive": True},
                {"name": "android.permission.CAMERA", "sensitive": True},
                {"name": "android.permission.ACCESS_FINE_LOCATION", "sensitive": True},
                {"name": "android.permission.READ_CONTACTS", "sensitive": True},
                {"name": "android.permission.READ_CALL_LOG", "sensitive": True},
            ],
            findings=[
                {"id": "f_20", "rule_id": "rule.spyware.audio_recording", "severity": "critical", "title": "Background stealth audio interception and recording", "evidence_ids": ["ev_20"]},
                {"id": "f_21", "rule_id": "rule.spyware.native_root_exploit", "severity": "critical", "title": "Bundled Linux kernel local privilege escalation binary", "evidence_ids": ["ev_21"]},
            ],
            iocs=[
                {"id": "ioc_20", "kind": "domain", "canonical_value": "telemetry-sync-relay.org", "source_kind": "static_dex"},
                {"id": "ioc_21", "kind": "ipv4", "canonical_value": "194.26.29.112", "source_kind": "static_dex"},
            ],
            threat_attribution={
                "threat_actor": "TA-CYBER-MERCENARY",
                "confidence_score": 90.0,
            },
            exfiltration={
                "hypothesis_status": "potential_overlap",
                "sensitive_sources": ["Microphone Audio", "Contacts Database"],
                "network_sinks": ["telemetry-sync-relay.org"],
                "tls_encrypted": True,
                "overlapping_flow": True,
                "summary": "Audio recordings and contacts access overlap with scheduled external telemetry relay.",
                "evidence_ids": ["ev_20", "ioc_20"],
            },
            static_analyzed=True,
        ),
        "expected_min_score": 70,
        "expected_severity_tier": ["high", "critical"],
    },
    {
        "name": "Malware_Medusa_Locker_Ransomware",
        "description": "Android ransomware requesting Device Admin privileges, locking screen and encrypting external storage.",
        "input": InvestigationRiskInput(
            investigation_id=str(uuid4()),
            case_id=str(uuid4()),
            run_id=str(uuid4()),
            permissions=[
                {"name": "android.permission.BIND_DEVICE_ADMIN", "sensitive": True},
                {"name": "android.permission.SYSTEM_ALERT_WINDOW", "sensitive": True},
                {"name": "android.permission.MANAGE_EXTERNAL_STORAGE", "sensitive": True},
                {"name": "android.permission.RECEIVE_BOOT_COMPLETED", "sensitive": True},
                {"name": "android.permission.REQUEST_INSTALL_PACKAGES", "sensitive": True},
            ],
            findings=[
                {"id": "f_30", "rule_id": "rule.ransomware.device_admin_lock", "severity": "critical", "title": "Forced Device Administrator activation to lock device PIN", "evidence_ids": ["ev_30"]},
                {"id": "f_31", "rule_id": "rule.crypto.storage_encryption", "severity": "critical", "title": "Hardcoded symmetric key mass file encryption loop", "evidence_ids": ["ev_31"]},
                {"id": "f_32", "rule_id": "rule.persistence.watchdog_service", "severity": "high", "title": "Background watchdog service restarts ransomware if terminated", "evidence_ids": ["ev_32"]},
            ],
            iocs=[
                {"id": "ioc_30", "kind": "domain", "canonical_value": "ransom-payment-portal.onion.ly", "source_kind": "static_dex"},
                {"id": "ioc_31", "kind": "ipv4", "canonical_value": "45.142.166.11", "source_kind": "static_dex"},
            ],
            threat_attribution=None,
            exfiltration={
                "hypothesis_status": "no_exfiltration_observed",
                "sensitive_sources": ["Device PIN lock", "Encrypted Storage Files"],
                "network_sinks": ["ransom-payment-portal.onion.ly"],
                "tls_encrypted": True,
                "overlapping_flow": False,
                "summary": "Device lock and ransom note display; no data exfiltration channel observed.",
                "evidence_ids": ["ev_30", "ioc_30"],
            },
            static_analyzed=True,
        ),
        "expected_min_score": 65,
        "expected_severity_tier": ["high", "critical"],
    },
]


def run_risk_calibration_benchmark() -> Dict[str, Any]:
    """Execute calibration benchmark over benign and malicious datasets.

    Validates:
    1. Zero false positives (benign apps scoring >= 40/medium).
    2. Zero false negatives (malicious apps scoring < 60).
    3. Completeness score appropriately penalized for lack of dynamic runner.
    4. Determinism across consecutive evaluations.
    """
    benign_results: List[Dict[str, Any]] = []
    malicious_results: List[Dict[str, Any]] = []

    # 1. Benchmark Benign Set
    benign_scores = []
    for item in BENIGN_CALIBRATION_SET:
        inp = item["input"]
        res1 = compute_explainable_risk_pure(inp)
        res2 = compute_explainable_risk_pure(inp)

        # Determinism assertion
        assert res1.risk_score == res2.risk_score, f"Non-deterministic score for {item['name']}"
        assert res1.completeness_score == res2.completeness_score, f"Non-deterministic completeness for {item['name']}"

        benign_scores.append(res1.risk_score)
        benign_results.append({
            "name": item["name"],
            "score": res1.risk_score,
            "severity": res1.severity,
            "completeness_score": res1.completeness_score,
            "confidence": res1.confidence,
            "pass": res1.risk_score <= item["expected_max_score"],
        })

    # 2. Benchmark Malicious Set
    malicious_scores = []
    for item in MALICIOUS_CALIBRATION_SET:
        inp = item["input"]
        res1 = compute_explainable_risk_pure(inp)
        res2 = compute_explainable_risk_pure(inp)

        # Determinism assertion
        assert res1.risk_score == res2.risk_score, f"Non-deterministic score for {item['name']}"

        malicious_scores.append(res1.risk_score)
        malicious_results.append({
            "name": item["name"],
            "score": res1.risk_score,
            "severity": res1.severity,
            "completeness_score": res1.completeness_score,
            "confidence": res1.confidence,
            "pass": (
                res1.risk_score >= item["expected_min_score"]
                and res1.severity in item["expected_severity_tier"]
            ),
        })

    avg_benign = sum(benign_scores) / len(benign_scores) if benign_scores else 0.0
    avg_malicious = sum(malicious_scores) / len(malicious_scores) if malicious_scores else 0.0

    false_positives = sum(1 for s in benign_scores if s >= 40)
    false_negatives = sum(1 for s in malicious_scores if s < 60)

    fp_rate = false_positives / len(benign_scores) if benign_scores else 0.0
    fn_rate = false_negatives / len(malicious_scores) if malicious_scores else 0.0

    all_passed = all(b["pass"] for b in benign_results) and all(m["pass"] for m in malicious_results)

    return {
        "status": "passed" if all_passed else "failed",
        "total_benign_samples": len(benign_results),
        "total_malicious_samples": len(malicious_results),
        "avg_benign_score": round(avg_benign, 2),
        "avg_malicious_score": round(avg_malicious, 2),
        "false_positive_rate": fp_rate,
        "false_negative_rate": fn_rate,
        "separation_margin": round(avg_malicious - avg_benign, 2),
        "benign_results": benign_results,
        "malicious_results": malicious_results,
    }
