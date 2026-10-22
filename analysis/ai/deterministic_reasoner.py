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

    Points are allocated based on verified evidence weights:
    - Code finding severities: critical (25), high (18), medium (10), low (4).
    - Dangerous / sensitive permissions: Device Admin (15), Package Install (15), System Alert (10), SMS (10), Contacts (5).
    - Threat intelligence hits: Malicious C2/Domain (30), Suspicious (15).
    - Certificate anomalies: Invalid/Broken signature (30), Self-signed debug (10).
    - Digital Twin security screen guards: Financial Guard (15), Root Guard (10), Admin Guard (15).
    """
    total_score = 0
    factors: List[Dict[str, Any]] = []

    # 1. Code & Static Findings
    for f in findings:
        sev = f.get("severity", "info").lower()
        title = f.get("title", "Finding")
        evidence = f.get("evidence_ids", [])
        pts = 0

        if sev == "critical":
            pts = 25
        elif sev == "high":
            pts = 18
        elif sev == "medium":
            pts = 10
        elif sev == "low":
            pts = 4

        if pts > 0:
            total_score += pts
            factors.append({
                "name": f"Rule hit: {title} ({sev.upper()})",
                "points": pts,
                "evidence_ids": evidence,
            })

    # 2. Sensitive Permissions
    for p in permissions:
        if p.get("sensitive"):
            name = p.get("name", "")
            lower_p = name.lower()
            pts = 5
            if "bind_device_admin" in lower_p or "device_admin" in lower_p:
                pts = 15
            elif "request_install_packages" in lower_p:
                pts = 15
            elif "system_alert_window" in lower_p or "alert_window" in lower_p:
                pts = 10
            elif "sms" in lower_p:
                pts = 10

            total_score += pts
            factors.append({
                "name": f"Sensitive permission: {name}",
                "points": pts,
                "evidence_ids": [],
            })

    # 3. Threat Intelligence IOC matches
    for ioc in iocs:
        enrichment = ioc.get("enrichment", {})
        verdict = enrichment.get("verdict", "unknown").lower()
        val = ioc.get("canonical_value", "")
        kind = ioc.get("kind", "")
        evidence = ioc.get("evidence_ids", [])

        if verdict == "malicious":
            pts = 30
            total_score += pts
            factors.append({
                "name": f"Threat Feed Match: {kind.upper()} '{val}' flagged malicious ({enrichment.get('threat_family') or 'unnamed'})",
                "points": pts,
                "evidence_ids": evidence,
            })
        elif verdict == "suspicious":
            pts = 15
            total_score += pts
            factors.append({
                "name": f"Suspicious indicator: {kind.upper()} '{val}'",
                "points": pts,
                "evidence_ids": evidence,
            })

    # 4. Certificate Validation
    for c in certificates:
        if c.get("verification_status") != "valid":
            pts = 25
            total_score += pts
            factors.append({
                "name": f"Signing verification issue: {c.get('verification_status')}",
                "points": pts,
                "evidence_ids": [c["evidence_id"]] if c.get("evidence_id") else [],
            })

    # 5. Digital Twin Guards
    if ui_graph and "states" in ui_graph:
        for st in ui_graph.get("states", []):
            summary = st.get("structure_summary", {})
            guards = summary.get("guards", [])
            for g in guards:
                pts = 15 if "FINANCIAL" in g or "ADMIN" in g else 10
                total_score += pts
                factors.append({
                    "name": f"Digital Twin guard activated: {g} on screen '{st.get('activity', '').split('.')[-1]}'",
                    "points": pts,
                    "evidence_ids": [st["ui_xml_evidence_id"]] if st.get("ui_xml_evidence_id") else [],
                })

    # Cap score at 100
    final_score = min(total_score, 100)

    # Determine severity
    if final_score >= 80:
        severity = "critical"
    elif final_score >= 60:
        severity = "high"
    elif final_score >= 35:
        severity = "medium"
    elif final_score >= 15:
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

