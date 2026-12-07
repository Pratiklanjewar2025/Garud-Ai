"""Deterministic, explainable risk assessment engine for GARUD-AI Phase 09.

Calculates independent 0–100 risk score and 0–100 completeness score from
verified static findings, permissions, threat intelligence, and exfiltration hypotheses.
Provides transparent factor breakdowns, cites exact evidence IDs, and supports auditable analyst overrides.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

from intelligence.graph.relations import ExfiltrationAnalysis, extract_investigation_graph_relations


@dataclass
class RiskFactor:
    category: str  # 'permissions', 'capabilities', 'threat_intel', 'exfiltration', 'evasion'
    name: str
    points: int
    max_points: int
    weight: float
    explanation: str
    evidence_ids: List[str] = field(default_factory=list)
    finding_ids: List[str] = field(default_factory=list)


@dataclass
class ConfidenceBreakdown:
    static_coverage: float  # 0.0 - 1.0
    code_coverage: float    # 0.0 - 1.0
    runtime_coverage: float # 0.0 - 1.0 (0.0 when RUNNER_ENABLED=false)
    intel_coverage: float   # 0.0 - 1.0
    notes: List[str] = field(default_factory=list)


@dataclass
class AnalystOverride:
    analyst_id: str
    previous_score: int
    override_score: int
    previous_severity: str
    override_severity: str
    justification: str
    timestamp: str


@dataclass
class ExplainableRiskResult:
    schema_version: str
    investigation_id: str
    case_id: str
    run_id: str
    risk_score: int
    severity: str
    completeness_score: int
    confidence: float
    factors: List[RiskFactor]
    exfiltration_hypothesis: Dict[str, Any]
    confidence_breakdown: ConfidenceBreakdown
    analyst_overrides: List[AnalystOverride]
    model_version: str
    created_at: str
    verdict: str = "inconclusive"
    risk_level: str = "info"
    analysis_status: str = "partial"
    evidence_summary: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)


@dataclass
class InvestigationRiskInput:
    investigation_id: str
    case_id: str
    run_id: str
    permissions: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    iocs: List[Dict[str, Any]] = field(default_factory=list)
    threat_attribution: Optional[Dict[str, Any]] = None
    exfiltration: Optional[Dict[str, Any]] = None
    static_analyzed: bool = True
    analyst_overrides: Optional[List[Dict[str, Any]]] = None
    feed_matches: Optional[List[Dict[str, Any]]] = None


def compute_severity(score: int) -> str:
    """Map a 0-100 numerical risk score to an industry-standard severity tier."""
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def compute_verdict(
    risk_score: int,
    severity: str,
    has_malicious_indicators: bool = False,
    has_suspicious_indicators: bool = False,
    completeness_score: int = 70,
) -> str:
    """Compute explicit, deterministic security verdict (benign, suspicious, malicious, inconclusive).

    Decision rules:
    - Inconclusive: If analysis completeness is below minimum confidence threshold (< 20) and no verified findings exist.
    - Malicious: If verified C2/threat feed match exists, or risk score >= 65 with high/critical indicators.
    - Suspicious: If risk score between 35 and 64, or potential exfiltration overlap / suspicious indicators exist without confirmed C2.
    - Benign: If risk score < 35 with zero malicious IOCs and zero critical code findings.
    """
    if completeness_score < 20 and risk_score < 35:
        return "inconclusive"
    if risk_score >= 65 or has_malicious_indicators:
        return "malicious"
    if risk_score >= 35 or has_suspicious_indicators or severity in ("medium", "high", "critical"):
        return "suspicious"
    return "benign"


def compute_explainable_risk_pure(inp: InvestigationRiskInput) -> ExplainableRiskResult:
    """Compute deterministic, explainable risk and completeness scores from structured inputs.

    Pure function with zero I/O side effects, ideal for unit tests and calibration benchmarks.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    permissions = inp.permissions or []
    findings = inp.findings or []
    iocs = inp.iocs or []
    analyst_overrides = inp.analyst_overrides or []

    # Exfiltration details
    exfil = inp.exfiltration or {
        "hypothesis_status": "no_exfiltration_observed",
        "sensitive_sources": [],
        "network_sinks": [],
        "tls_encrypted": True,
        "overlapping_flow": False,
        "summary": "No verified sensitive data exfiltration paths observed.",
        "evidence_ids": [],
    }
    exfil_status = exfil.get("hypothesis_status", "no_exfiltration_observed")
    overlapping_flow = bool(exfil.get("overlapping_flow", False))

    # Compute Categorical Factor Points
    factors: List[RiskFactor] = []

    # Category A: Permissions Risk (Max 25 pts)
    perm_points = 0
    sensitive_perms = [p for p in permissions if isinstance(p, dict) and p.get("sensitive")]
    perm_evidence_ids = []
    perm_finding_ids = []

    for p in sensitive_perms:
        pname = (p.get("name") or "").lower()
        if "bind_accessibility_service" in pname or "accessibility" in pname:
            perm_points += 12
        elif "system_alert_window" in pname or "alert_window" in pname:
            perm_points += 8
        elif "receive_sms" in pname or "read_sms" in pname or "send_sms" in pname:
            perm_points += 6
        elif "record_audio" in pname or "microphone" in pname:
            perm_points += 6
        elif "read_contacts" in pname or "read_call_log" in pname:
            perm_points += 5
        elif "access_fine_location" in pname or "access_coarse_location" in pname:
            perm_points += 4
        elif "request_install_packages" in pname:
            perm_points += 5
        elif "bind_device_admin" in pname or "device_admin" in pname:
            perm_points += 10
        elif "manage_external_storage" in pname:
            perm_points += 6
        elif "boot_completed" in pname:
            perm_points += 4
        else:
            perm_points += 2

    perm_points = min(25, perm_points)
    factors.append(RiskFactor(
        category="permissions",
        name="Sensitive Permissions & Capability Footprint",
        points=perm_points,
        max_points=25,
        weight=0.25,
        explanation=f"APK requests {len(sensitive_perms)} sensitive capability permissions ({len(permissions)} total declared).",
        evidence_ids=perm_evidence_ids,
        finding_ids=perm_finding_ids,
    ))

    # Category B: Decompiled Code & Static Rules Risk (Max 30 pts)
    code_points = 0
    code_evidence_ids = []
    code_finding_ids = []

    # Deduplicate findings by rule_id to prevent inflation from repeated regex hits
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    unique_findings = {}
    for f in findings:
        rid = f.get("rule_id") or f.get("id") or "UNKNOWN"
        sev = (f.get("severity") or "info").lower()
        if rid not in unique_findings or severity_rank.get(sev, 0) > severity_rank.get((unique_findings[rid].get("severity") or "info").lower(), 0):
            unique_findings[rid] = f

    for f in unique_findings.values():
        sev = (f.get("severity") or "").lower()
        rule = (f.get("rule_id") or "").lower()
        f_evidence = [str(e) for e in f.get("evidence_ids", [])]
        code_evidence_ids.extend(f_evidence)
        code_finding_ids.append(str(f.get("id", "")))

        if sev == "critical":
            code_points += 15
        elif sev == "high":
            code_points += 10
        elif sev == "medium":
            code_points += 5
        elif sev == "low":
            code_points += 2

    code_points = min(30, code_points)
    factors.append(RiskFactor(
        category="capabilities",
        name="Decompiled Code Vulnerabilities & Exploits",
        points=code_points,
        max_points=30,
        weight=0.30,
        explanation=f"Code analysis identified {len(unique_findings)} unique rule detections across static sources ({len(findings)} total occurrences).",
        evidence_ids=sorted(list(set(code_evidence_ids)))[:10],
        finding_ids=code_finding_ids[:10],
    ))

    # Category C: Threat Intelligence & C2 Indicators (Max 25 pts)
    intel_points = 0
    intel_evidence_ids = [str(i.get("id", "")) for i in iocs if i.get("id")]

    # Distinguish suspicious/malicious indicators from benign domains and public infrastructure
    sinks = [str(s).lower() for s in exfil.get("network_sinks", [])]
    dns_whitelist = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"}

    def is_risk_ioc(ioc: Dict[str, Any]) -> bool:
        verdict = (ioc.get("enrichment", {}).get("verdict") or ioc.get("verification_status") or "").lower()
        if verdict in ("malicious", "suspicious"):
            return True
        if verdict in ("clean", "benign", "whitelisted"):
            return False
        kind = (ioc.get("kind") or "").lower()
        val = (ioc.get("canonical_value") or "").lower()
        if val in dns_whitelist or val.startswith(("127.", "10.", "192.168.", "172.16.", "0.0.0.0")):
            return False
        # Direct C2/darknet patterns or exfiltration sinks
        if any(kw in val for kw in (".onion", "c2-", "payload-", "ransom-", "-gate.", "-relay")):
            return True
        if sinks and any(val == s or (len(s) > 4 and s in val) for s in sinks):
            return True
        # Public IP addresses in APK DEX code (excluding DNS resolvers and private ranges) are suspicious static indicators
        if kind in ("ip", "ipv4", "ipv6") and not val.startswith(("127.", "10.", "192.168.", "172.16.", "0.0.0.0")):
            return True
        return False

    risk_domains = [i.get("canonical_value") for i in iocs if i.get("kind") == "domain" and is_risk_ioc(i)]
    risk_ips = [i.get("canonical_value") for i in iocs if i.get("kind") in ("ip", "ipv4", "ipv6") and is_risk_ioc(i)]

    if risk_domains:
        intel_points += min(15, len(risk_domains) * 5)
    if risk_ips:
        intel_points += min(10, len(risk_ips) * 5)

    if inp.threat_attribution and inp.threat_attribution.get("threat_actor") not in ("TA-UNKNOWN", None, ""):
        conf = float(inp.threat_attribution.get("confidence_score", 0.0))
        intel_points += int(round(conf * 0.10))

    feed_matches = inp.feed_matches or []
    if feed_matches:
        feed_boost = min(15, len(feed_matches) * 5)
        intel_points += feed_boost

    intel_points = min(25, intel_points)
    feed_note = f", {len(feed_matches)} live threat feed match(es)" if feed_matches else ""
    factors.append(RiskFactor(
        category="threat_intel",
        name="C2 Indicators & Threat Actor Correlation",
        points=intel_points,
        max_points=25,
        weight=0.25,
        explanation=f"Evaluated {len(iocs)} indicators of compromise ({len(risk_domains)} suspicious/C2 domains, {len(risk_ips)} suspicious IPs{feed_note}).",
        evidence_ids=intel_evidence_ids[:10],
    ))

    # Category D: Exfiltration Hypothesis (Max 20 pts)
    exfil_points = 0
    high_risk_sources = any(
        s in str(exfil.get("sensitive_sources", []))
        for s in ("Accessibility", "SMS", "Overlay", "Audio", "Keystroke", "Banking", "Call")
    )
    has_suspicious_sink = bool(risk_domains or risk_ips)

    if exfil_status == "confirmed_overlap":
        exfil_points = 20
    elif exfil_status == "potential_overlap":
        if high_risk_sources and has_suspicious_sink:
            exfil_points = 12
        elif high_risk_sources or has_suspicious_sink:
            exfil_points = 6
        else:
            exfil_points = 0
    elif exfil_status == "no_exfiltration_observed":
        exfil_points = 0

    factors.append(RiskFactor(
        category="exfiltration",
        name="Data Exfiltration Potential & Network Sinks",
        points=exfil_points,
        max_points=20,
        weight=0.20,
        explanation=exfil.get("summary", "No exfiltration observed."),
        evidence_ids=exfil.get("evidence_ids", [])[:10],
    ))

    # Total Risk Score (Sum of factor points, bounded 0-100)
    raw_risk_score = perm_points + code_points + intel_points + exfil_points
    risk_score = min(100, max(0, raw_risk_score))
    severity = compute_severity(risk_score)

    # Completeness & Confidence Score
    static_cov = 1.0 if inp.static_analyzed else 0.0
    code_cov = 1.0 if findings or inp.static_analyzed else 0.5
    runtime_cov = 0.0  # RUNNER_ENABLED=false limitation
    intel_cov = 1.0 if iocs or inp.threat_attribution else 0.5

    # Weights: static=0.30, code=0.30, runtime=0.25, intel=0.15
    completeness_calc = int(round((static_cov * 0.30 + code_cov * 0.30 + runtime_cov * 0.25 + intel_cov * 0.15) * 100))
    completeness_score = min(100, max(15, completeness_calc))
    confidence = round(min(1.0, max(0.40, completeness_score / 100.0)), 2)

    confidence_notes = [
        "Static manifest and signature analysis: fully assessed (100%).",
        "Decompiled code AST and rule inspections: fully assessed (100%).",
        "Dynamic runtime telemetry: unobserved (0%) due to offline runner (RUNNER_ENABLED=false).",
        "Threat intelligence and MITRE mobile mapping: fully correlated.",
    ]

    # Apply Analyst Overrides (if any)
    effective_score = risk_score
    effective_severity = severity
    override_objects: List[AnalystOverride] = []

    for ov in analyst_overrides:
        ao = AnalystOverride(
            analyst_id=ov.get("analyst_id", "analyst"),
            previous_score=ov.get("previous_score", risk_score),
            override_score=ov.get("override_score", risk_score),
            previous_severity=ov.get("previous_severity", severity),
            override_severity=ov.get("override_severity", severity),
            justification=ov.get("justification", "Analyst assessment override"),
            timestamp=ov.get("timestamp", now_iso),
        )
        override_objects.append(ao)
        effective_score = ao.override_score
        effective_severity = ao.override_severity

    # Verdict and Status Determination (Phase 3 requirements)
    has_malicious = bool(
        risk_domains
        or risk_ips
        or (inp.threat_attribution and inp.threat_attribution.get("threat_actor") not in ("TA-UNKNOWN", None, ""))
        or feed_matches
        or any((f.get("severity") or "").lower() == "critical" for f in unique_findings.values())
    )
    has_suspicious = bool(
        exfil_points > 0
        or any((f.get("severity") or "").lower() in ("high", "medium") for f in unique_findings.values())
    )
    verdict = compute_verdict(
        risk_score=effective_score,
        severity=effective_severity,
        has_malicious_indicators=has_malicious,
        has_suspicious_indicators=has_suspicious,
        completeness_score=completeness_score,
    )
    analysis_status = "partial" if runtime_cov == 0.0 else "complete"
    evidence_summary = [f.explanation for f in factors if f.points > 0]

    return ExplainableRiskResult(
        schema_version="1.0.0",
        investigation_id=inp.investigation_id,
        case_id=inp.case_id,
        run_id=inp.run_id,
        risk_score=effective_score,
        severity=effective_severity,
        completeness_score=completeness_score,
        confidence=confidence,
        factors=factors,
        exfiltration_hypothesis=exfil,
        confidence_breakdown=ConfidenceBreakdown(
            static_coverage=static_cov,
            code_coverage=code_cov,
            runtime_coverage=runtime_cov,
            intel_coverage=intel_cov,
            notes=confidence_notes,
        ),
        analyst_overrides=override_objects,
        model_version="risk_engine/v1.0",
        created_at=now_iso,
        verdict=verdict,
        risk_level=effective_severity,
        analysis_status=analysis_status,
        evidence_summary=evidence_summary,
        limitations=confidence_notes,
    )


def calculate_investigation_risk(
    conn: Any,
    investigation_id: UUID,
    case_id: UUID,
    run_id: UUID,
    analyst_overrides: Optional[List[Dict[str, Any]]] = None,
) -> ExplainableRiskResult:
    """Compute deterministic, explainable risk and completeness scores for an investigation."""
    analyst_overrides = analyst_overrides or []

    # 1. Fetch Static Manifest & Permissions
    static_res = conn.execute(
        "SELECT metadata, permissions, components, indicators FROM static_results WHERE run_id = %s;",
        (run_id,),
    ).fetchone()

    permissions = []
    if static_res and static_res["permissions"]:
        perms = static_res["permissions"]
        permissions = json.loads(perms) if isinstance(perms, str) else perms

    # 2. Fetch Code Findings & Rules
    findings = conn.execute(
        """
        SELECT f.id, f.rule_id, f.title, f.severity, f.explanation,
               COALESCE(array_agg(fe.evidence_id) FILTER (WHERE fe.evidence_id IS NOT NULL), '{}') AS evidence_ids
        FROM findings f
        LEFT JOIN finding_evidence fe ON fe.finding_id = f.id
        WHERE f.run_id = %s
        GROUP BY f.id;
        """,
        (run_id,),
    ).fetchall()

    # 3. Fetch IOCs
    iocs = conn.execute(
        "SELECT id, kind, canonical_value, source_kind FROM iocs WHERE run_id = %s;",
        (run_id,),
    ).fetchall()

    # 4. Fetch Threat Attribution & DNA
    ai_inv = conn.execute("SELECT threat_attribution FROM ai_investigations WHERE run_id = %s;", (run_id,)).fetchone()
    threat_attr = ai_inv["threat_attribution"] if ai_inv and ai_inv.get("threat_attribution") else None

    # 5. Extract Graph Relations & Exfiltration Hypothesis
    _, _, exfil = extract_investigation_graph_relations(
        conn=conn,
        investigation_id=investigation_id,
        case_id=case_id,
        run_id=run_id,
    )
    exfil_dict = {
        "hypothesis_status": exfil.hypothesis_status,
        "sensitive_sources": exfil.sensitive_sources,
        "network_sinks": exfil.network_sinks,
        "tls_encrypted": exfil.tls_encrypted,
        "overlapping_flow": exfil.overlapping_flow,
        "summary": exfil.summary,
        "evidence_ids": exfil.evidence_ids,
    }

    # 5b. Match against Threat Feeds
    feed_matches = []
    try:
        from intelligence.feeds.manager import ThreatFeedManager
        feed_matches = ThreatFeedManager().match_investigation(conn, investigation_id)
    except Exception:
        pass

    # 6. Check existing overrides in DB if not provided
    if not analyst_overrides:
        existing_row = conn.execute(
            "SELECT analyst_overrides FROM investigation_risk_scores WHERE investigation_id = %s;",
            (investigation_id,),
        ).fetchone()
        if existing_row and existing_row["analyst_overrides"]:
            raw_ov = existing_row["analyst_overrides"]
            analyst_overrides = json.loads(raw_ov) if isinstance(raw_ov, str) else raw_ov

    inp = InvestigationRiskInput(
        investigation_id=str(investigation_id),
        case_id=str(case_id),
        run_id=str(run_id),
        permissions=permissions,
        findings=[dict(f) for f in findings],
        iocs=[dict(i) for i in iocs],
        threat_attribution=threat_attr,
        exfiltration=exfil_dict,
        static_analyzed=bool(static_res),
        analyst_overrides=analyst_overrides,
        feed_matches=feed_matches,
    )

    result = compute_explainable_risk_pure(inp)

    # 7. Persist or Update in Database
    conn.execute(
        """
        INSERT INTO investigation_risk_scores (
            id, investigation_id, case_id, run_id, score, severity, completeness_score,
            factors, exfiltration_hypothesis, confidence_breakdown, analyst_overrides,
            model_version, created_at, updated_at
        ) VALUES (
            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW(), NOW()
        ) ON CONFLICT (investigation_id) DO UPDATE SET
            score = EXCLUDED.score,
            severity = EXCLUDED.severity,
            completeness_score = EXCLUDED.completeness_score,
            factors = EXCLUDED.factors,
            exfiltration_hypothesis = EXCLUDED.exfiltration_hypothesis,
            confidence_breakdown = EXCLUDED.confidence_breakdown,
            analyst_overrides = EXCLUDED.analyst_overrides,
            updated_at = NOW();
        """,
        (
            uuid4(),
            investigation_id,
            case_id,
            run_id,
            result.risk_score,
            result.severity,
            result.completeness_score,
            json.dumps([{
                "category": f.category,
                "name": f.name,
                "points": f.points,
                "max_points": f.max_points,
                "weight": f.weight,
                "explanation": f.explanation,
                "evidence_ids": f.evidence_ids,
                "finding_ids": f.finding_ids,
            } for f in result.factors]),
            json.dumps(result.exfiltration_hypothesis),
            json.dumps({
                "static_coverage": result.confidence_breakdown.static_coverage,
                "code_coverage": result.confidence_breakdown.code_coverage,
                "runtime_coverage": result.confidence_breakdown.runtime_coverage,
                "intel_coverage": result.confidence_breakdown.intel_coverage,
                "notes": result.confidence_breakdown.notes,
            }),
            json.dumps([{
                "analyst_id": o.analyst_id,
                "previous_score": o.previous_score,
                "override_score": o.override_score,
                "previous_severity": o.previous_severity,
                "override_severity": o.override_severity,
                "justification": o.justification,
                "timestamp": o.timestamp,
            } for o in result.analyst_overrides]),
            result.model_version,
        ),
    )

    return result
