"""Deterministic evidence-grounded risk scoring and reasoning engine.

Provides mathematically auditable, non-hallucinating security evaluations
even when local or remote LLM backends are offline or unconfigured.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


def calculate_deterministic_risk(
    findings: List[Dict[str, Any]],
    iocs: List[Dict[str, Any]],
    permissions: List[Dict[str, Any]],
    certificates: List[Dict[str, Any]],
    ui_graph: Optional[Dict[str, Any]] = None,
) -> Tuple[int, str, List[Dict[str, Any]]]:
    """Calculate deterministic risk score (0-100), severity, and contributing factors.

    Points are allocated based on verified evidence weights with category ceilings:
    - Code finding severities (deduplicated by rule, max 30 pts): critical (15), high (10), medium (5), low (2).
    - Sensitive permissions (category max 25 pts): Device Admin (10), Package Install (5), System Alert (8), SMS (6), Accessibility (12).
    - Threat intelligence hits (category max 25 pts): Confirmed Malicious C2/Domain (25), Suspicious (10).
    - Certificate anomalies (category max 20 pts): Invalid/Broken signature (20), Self-signed debug (8).
    - Digital Twin security screen guards (category max 10 pts): Financial Guard (5), Admin Guard (5).
    """
    factors: List[Dict[str, Any]] = []

    # 1. Code & Static Findings (Deduplicate by rule_id, max 35 pts total)
    findings_by_rule: Dict[str, Dict[str, Any]] = {}
    rule_counts: Dict[str, int] = {}
    for f in findings:
        rid = f.get("rule_id") or f.get("id") or f.get("title") or "UNKNOWN_RULE"
        rule_counts[rid] = rule_counts.get(rid, 0) + 1
        if rid not in findings_by_rule:
            findings_by_rule[rid] = f
        else:
            # Keep higher severity if rule has multiple severities
            current_sev = findings_by_rule[rid].get("severity", "info").lower()
            new_sev = f.get("severity", "info").lower()
            sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
            if sev_rank.get(new_sev, 0) > sev_rank.get(current_sev, 0):
                findings_by_rule[rid] = f

    code_points = 0
    for rid, f in findings_by_rule.items():
        sev = f.get("severity", "info").lower()
        title = f.get("title", "Finding")
        evidence = f.get("evidence_ids", [])
        pts = 0

        if sev == "critical":
            pts = 20
        elif sev == "high":
            pts = 12
        elif sev == "medium":
            pts = 6
        elif sev == "low":
            pts = 2

        if pts > 0:
            count = rule_counts.get(rid, 1)
            count_note = f" ({count} instances observed in codebase)" if count > 1 else ""
            code_points += pts
            factors.append({
                "name": f"Rule hit: {title} ({sev.upper()}){count_note}",
                "points": pts,
                "evidence_ids": evidence,
            })

    code_points = min(35, code_points)

    # 2. Sensitive Permissions (Categorized and capped at max 25 pts)
    perm_points = 0
    sensitive_perms = [p for p in permissions if isinstance(p, dict) and p.get("sensitive")]
    for p in sensitive_perms:
        name = p.get("name", "")
        lower_p = name.lower()
        pts = 2
        if "bind_accessibility_service" in lower_p or "accessibility" in lower_p:
            pts = 12
        elif "bind_device_admin" in lower_p or "device_admin" in lower_p:
            pts = 10
        elif "system_alert_window" in lower_p or "alert_window" in lower_p:
            pts = 8
        elif "receive_sms" in lower_p or "read_sms" in lower_p or "send_sms" in lower_p:
            pts = 6
        elif "request_install_packages" in lower_p:
            pts = 5
        elif "manage_external_storage" in lower_p:
            pts = 6
        elif "boot_completed" in lower_p:
            pts = 4

        perm_points += pts
        factors.append({
            "name": f"Sensitive permission: {name}",
            "points": pts,
            "evidence_ids": [],
        })

    perm_points = min(25, perm_points)

    # 3. Threat Intelligence IOC matches (max 25 pts)
    intel_points = 0
    for ioc in iocs:
        enrichment = ioc.get("enrichment", {})
        verdict = enrichment.get("verdict", "unknown").lower()
        val = ioc.get("canonical_value", "")
        kind = ioc.get("kind", "")
        evidence = ioc.get("evidence_ids", [])

        if verdict == "malicious":
            pts = 25
            intel_points += pts
            factors.append({
                "name": f"Threat Feed Match: {kind.upper()} '{val}' flagged malicious ({enrichment.get('threat_family') or 'unnamed'})",
                "points": pts,
                "evidence_ids": evidence,
            })
        elif verdict == "suspicious":
            pts = 10
            intel_points += pts
            factors.append({
                "name": f"Suspicious indicator: {kind.upper()} '{val}'",
                "points": pts,
                "evidence_ids": evidence,
            })

    intel_points = min(25, intel_points)

    # 4. Certificate Validation (max 20 pts)
    cert_points = 0
    for c in certificates:
        status = c.get("verification_status", "valid")
        if status not in ("valid", None, ""):
            pts = 20 if "invalid" in status.lower() or "tampered" in status.lower() else 8
            cert_points += pts
            factors.append({
                "name": f"Signing verification issue: {status}",
                "points": pts,
                "evidence_ids": [c["evidence_id"]] if c.get("evidence_id") else [],
            })

    cert_points = min(20, cert_points)

    # 5. Digital Twin Guards (max 10 pts)
    dt_points = 0
    if ui_graph and "states" in ui_graph:
        for st in ui_graph.get("states", []):
            summary = st.get("structure_summary", {})
            guards = summary.get("guards", [])
            for g in guards:
                pts = 5
                dt_points += pts
                factors.append({
                    "name": f"Digital Twin guard activated: {g} on screen '{st.get('activity', '').split('.')[-1]}'",
                    "points": pts,
                    "evidence_ids": [st["ui_xml_evidence_id"]] if st.get("ui_xml_evidence_id") else [],
                })

    dt_points = min(10, dt_points)

    # Total Score (Category Bounded Sum 0-100)
    total_score = code_points + perm_points + intel_points + cert_points + dt_points
    final_score = min(100, max(0, total_score))

    # Determine severity (aligned with Phase 09 calibration)
    if final_score >= 85:
        severity = "critical"
    elif final_score >= 65:
        severity = "high"
    elif final_score >= 40:
        severity = "medium"
    elif final_score >= 20:
        severity = "low"
    else:
        severity = "info"

    return final_score, severity, factors


def generate_deterministic_insights(
    package_name: str,
    version_name: str,
    findings: List[Dict[str, Any]],
    iocs: List[Dict[str, Any]],
    attack_techniques: List[Dict[str, Any]],
    risk_score: int,
    risk_severity: str,
    limitations: List[str],
) -> Dict[str, Any]:
    """Generate structured, evidence-grounded security reasoning without hallucination."""
    high_findings = [f for f in findings if f.get("severity") in ("high", "critical")]
    malicious_iocs = [i for i in iocs if i.get("enrichment", {}).get("verdict") == "malicious"]

    # Synthesize Executive Summary
    if risk_score >= 60:
        exec_summary = (
            f"Investigation of '{package_name}' (version {version_name}) reveals elevated security risks "
            f"with an overall risk score of {risk_score}/100 ({risk_severity.upper()}). "
            f"The application exhibits {len(high_findings)} high-severity security findings, "
            f"{len(attack_techniques)} mapped MITRE ATT&CK Mobile techniques, and {len(malicious_iocs)} flagged indicators of compromise. "
            f"Immediate isolation, credential rotation, and forensic review are recommended before deployment in enterprise or sensitive environments."
        )
    elif risk_score >= 35:
        exec_summary = (
            f"Investigation of '{package_name}' (version {version_name}) indicates moderate security concerns "
            f"with a score of {risk_score}/100 ({risk_severity.upper()}). "
            f"Static decompilation and layout analysis identified {len(findings)} findings and {len(attack_techniques)} ATT&CK techniques. "
            f"Review declared capabilities and external communication channels to verify business necessity."
        )
    else:
        exec_summary = (
            f"Investigation of '{package_name}' (version {version_name}) concluded with a baseline risk score "
            f"of {risk_score}/100 ({risk_severity.upper()}). Discovered findings reflect standard framework capabilities "
            f"or development configurations. Note that runtime dynamic telemetry was not observed and should be confirmed if privileged use is expected."
        )

    # Synthesize Technical Summary
    tech_lines = [
        f"Automated forensic analysis of package '{package_name}' evaluated manifest declarations, disassembled bytecode, network configurations, and UI navigation graphs.",
        f"- Total Security Findings: {len(findings)} ({len(high_findings)} High/Critical)",
        f"- Identified MITRE ATT&CK Mobile Techniques: {len(attack_techniques)}",
        f"- Extracted Indicators of Compromise: {len(iocs)} ({len(malicious_iocs)} Malicious)",
    ]
    if attack_techniques:
        tech_lines.append(f"- Key ATT&CK Techniques: {', '.join(t['technique_id'] + ' (' + t['technique_name'] + ')' for t in attack_techniques[:5])}")

    tech_summary = "\n".join(tech_lines)

    # Grounded Hypotheses with Finding Citations
    hypotheses = []
    if any("accessibility" in f.get("title", "").lower() for f in findings):
        supporting = [f["id"] for f in findings if "accessibility" in f.get("title", "").lower() and f.get("id")]
        hypotheses.append({
            "hypothesis": "Application may leverage Accessibility Service bindings to observe screen contents and simulate user interaction.",
            "confidence": 0.88,
            "supporting_finding_ids": supporting,
            "threat_family": "Banking Trojan / Overlay Harvester",
        })

    if any("dynamic" in f.get("title", "").lower() or "dex" in f.get("title", "").lower() for f in findings):
        supporting = [f["id"] for f in findings if ("dynamic" in f.get("title", "").lower() or "dex" in f.get("title", "").lower()) and f.get("id")]
        hypotheses.append({
            "hypothesis": "Application includes dynamic code loading facilities (DexClassLoader / reflection), indicating potential staged payload delivery.",
            "confidence": 0.85,
            "supporting_finding_ids": supporting,
            "threat_family": "Dropper / Loader",
        })

    if any("sms" in f.get("title", "").lower() for f in findings):
        supporting = [f["id"] for f in findings if "sms" in f.get("title", "").lower() and f.get("id")]
        hypotheses.append({
            "hypothesis": "Application contains capabilities to inspect incoming SMS traffic, presenting risk of two-factor authentication (2FA) interception.",
            "confidence": 0.82,
            "supporting_finding_ids": supporting,
            "threat_family": "SMS Stealer",
        })

    if not hypotheses:
        hypotheses.append({
            "hypothesis": "Application exhibits standard utility behavior without confirmed trojanized capabilities.",
            "confidence": 0.70,
            "supporting_finding_ids": [f["id"] for f in findings[:2] if f.get("id")],
            "threat_family": "Unattributed / Benign Candidate",
        })

    # Recommendations
    recommendations = [
        "Restrict application installation on managed endpoint fleets until verified.",
        "Audit declared intent filters and restrict exported components via Android permissions.",
        "Ensure network traffic strictly enforces TLS 1.3 with pinned certificates.",
        "Validate integrity of signing certificates against authorized release keystores.",
    ]

    return {
        "model_used": "deterministic_reasoner/1.0",
        "is_llm_generated": False,
        "executive_summary": exec_summary,
        "technical_summary": tech_summary,
        "hypotheses": hypotheses,
        "mitigation_recommendations": recommendations,
        "limitations": limitations,
    }

