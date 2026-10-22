"""Graph relations extraction and exfiltration intelligence for GARUD-AI Phase 09.

Constructs multi-entity typed graph linking APK investigations, IOCs, certificates,
threat actor hypotheses, UI components, and network exfiltration channels.
Strictly separates shared infrastructure from attributed threat actor identity.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4


@dataclass
class GraphNode:
    id: str
    label: str
    node_type: str  # 'investigation', 'threat_actor', 'c2_domain', 'c2_ip', 'certificate', 'component', 'sensitive_source', 'network_sink'
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphEdge:
    source_id: str
    target_id: str
    source_type: str
    target_type: str
    relationship: str
    confidence: float
    uncertainty: float
    evidence_ids: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ExfiltrationAnalysis:
    hypothesis_status: str  # 'confirmed_overlap', 'potential_overlap', 'no_exfiltration_observed', 'unsupported'
    sensitive_sources: List[str]
    network_sinks: List[str]
    tls_encrypted: bool
    overlapping_flow: bool
    summary: str
    evidence_ids: List[str]


def extract_investigation_graph_relations(
    conn: Any,
    investigation_id: UUID,
    case_id: UUID,
    run_id: UUID,
) -> Tuple[List[GraphNode], List[GraphEdge], ExfiltrationAnalysis]:
    """Extract all multi-entity graph nodes and typed edges for an investigation.

    Includes sensitive data access nodes, network sink nodes, IOCs, certificates,
    and constructs the exfiltration hypothesis with TLS limitation handling.
    """
    nodes: Dict[str, GraphNode] = {}
    edges: List[GraphEdge] = []
    inv_str = str(investigation_id)

    # 1. Target APK node
    inv_row = conn.execute(
        """
        SELECT i.id, i.case_id, s.sha256, s.package_name
        FROM investigations i
        JOIN apk_samples s ON s.id = i.sample_id
        WHERE i.id = %s;
        """,
        (investigation_id,),
    ).fetchone()

    pkg_label = inv_row["package_name"] if inv_row and inv_row["package_name"] else "Target APK"
    sha = inv_row["sha256"] if inv_row else ""

    nodes[inv_str] = GraphNode(
        id=inv_str,
        label=f"{pkg_label} ({sha[:8]}…)",
        node_type="investigation",
        metadata={"package_name": pkg_label, "sha256": sha},
    )

    # 2. Signing Certificates
    cert_rows = conn.execute(
        """
        SELECT id, fingerprint_sha256, subject, issuer, verification_status, evidence_id
        FROM certificates
        WHERE run_id = %s;
        """,
        (run_id,),
    ).fetchall()

    cert_fingerprints: List[str] = []
    for c in cert_rows:
        fp = c["fingerprint_sha256"]
        cert_fingerprints.append(fp)
        cert_node_id = f"cert_{fp[:16]}"
        nodes[cert_node_id] = GraphNode(
            id=cert_node_id,
            label=f"Cert {fp[:10]}… ({c['subject'][:24] if c['subject'] else 'Unknown'})",
            node_type="certificate",
            metadata={"fingerprint_sha256": fp, "issuer": c["issuer"], "verification_status": c["verification_status"]},
        )
        edges.append(GraphEdge(
            source_id=inv_str,
            target_id=cert_node_id,
            source_type="investigation",
            target_type="certificate",
            relationship="SIGNED_BY",
            confidence=1.0,
            uncertainty=0.0,
            evidence_ids=[str(c["evidence_id"])] if c.get("evidence_id") else [],
        ))

    # 3. Indicators of Compromise (IOCs)
    ioc_rows = conn.execute(
        """
        SELECT id, kind, canonical_value, source_kind
        FROM iocs
        WHERE run_id = %s;
        """,
        (run_id,),
    ).fetchall()

    observed_domains: List[str] = []
    observed_ips: List[str] = []

    for i in ioc_rows:
        val = i["canonical_value"]
        kind = i["kind"]
        ioc_node_id = f"ioc_{kind}_{val}"
        node_type = "c2_domain" if kind == "domain" else "c2_ip" if kind in ("ip", "ipv4", "ipv6") else "network_sink"

        if kind == "domain":
            observed_domains.append(val)
        elif kind in ("ip", "ipv4", "ipv6"):
            observed_ips.append(val)

        nodes[ioc_node_id] = GraphNode(
            id=ioc_node_id,
            label=val,
            node_type=node_type,
            metadata={"kind": kind, "source_kind": i["source_kind"]},
        )
        edges.append(GraphEdge(
            source_id=inv_str,
            target_id=ioc_node_id,
            source_type="investigation",
            target_type=node_type,
            relationship="CONTACTS_INFRASTRUCTURE",
            confidence=0.95,
            uncertainty=0.05,
            evidence_ids=[str(i["id"])],
        ))

    # 4. Sensitive Data Access Sources (SMS, Accessibility, Keystroke, Location, Contacts)
    finding_rows = conn.execute(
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

    sensitive_sources: List[str] = []
    exfil_evidence_ids: List[str] = []

    for f in finding_rows:
        rule = (f["rule_id"] or "").lower()
        title = (f["title"] or "").lower()
        expl = (f["explanation"] or "").lower()
        comb = f"{rule} {title} {expl}"

        # Detect sensitive data source capability
        source_name = None
        if "accessibility" in comb or "a11y" in comb or "keylog" in comb:
            source_name = "Accessibility Keystroke & UI Harvest"
        elif "sms" in comb or "telephony" in comb:
            source_name = "SMS & Telephony Messages"
        elif "contact" in comb:
            source_name = "User Contacts Database"
        elif "location" in comb or "gps" in comb:
            source_name = "Device Geolocation"
        elif "overlay" in comb or "window_alert" in comb:
            source_name = "Financial Screen Overlay Hijacking"

        if source_name and source_name not in sensitive_sources:
            sensitive_sources.append(source_name)
            node_id = f"src_{len(sensitive_sources)}"
            nodes[node_id] = GraphNode(
                id=node_id,
                label=source_name,
                node_type="sensitive_source",
                metadata={"rule_id": f["rule_id"], "title": f["title"]},
            )
            edges.append(GraphEdge(
                source_id=inv_str,
                target_id=node_id,
                source_type="investigation",
                target_type="sensitive_source",
                relationship="ACCESSES_SENSITIVE_DATA",
                confidence=0.90,
                uncertainty=0.10,
                evidence_ids=[str(e) for e in f["evidence_ids"]],
            ))
            exfil_evidence_ids.extend([str(e) for e in f["evidence_ids"]])

    # 5. Attributed Threat Actor or Hypothesis
    ai_inv = conn.execute(
        "SELECT threat_attribution FROM ai_investigations WHERE run_id = %s;",
        (run_id,),
    ).fetchone()

    threat_actor_id = "TA-UNKNOWN"
    actor_name = "Unknown Threat Actor"
    actor_conf = 0.0

    if ai_inv and ai_inv["threat_attribution"]:
        attr = ai_inv["threat_attribution"]
        threat_actor_id = attr.get("threat_actor", "TA-UNKNOWN")
        actor_name = attr.get("actor_name", "Unknown Threat Actor")
        actor_conf = float(attr.get("confidence_score", 0.0)) / 100.0

    actor_node_id = f"actor_{threat_actor_id}"
    nodes[actor_node_id] = GraphNode(
        id=actor_node_id,
        label=f"{actor_name} ({threat_actor_id})",
        node_type="threat_actor",
        metadata={"threat_actor": threat_actor_id, "actor_name": actor_name},
    )
    edges.append(GraphEdge(
        source_id=inv_str,
        target_id=actor_node_id,
        source_type="investigation",
        target_type="threat_actor",
        relationship="ATTRIBUTED_TO" if threat_actor_id != "TA-UNKNOWN" else "UNATTRIBUTED",
        confidence=actor_conf,
        uncertainty=round(1.0 - actor_conf, 2),
        metadata={"note": "Strict distinction: infrastructure reuse alone does not assign actor identity."},
    ))

    # 6. Exfiltration Analysis Synthesis
    # Correlate sensitive sources and network sinks
    network_sinks = observed_domains + observed_ips
    has_sources = len(sensitive_sources) > 0
    has_sinks = len(network_sinks) > 0
    overlapping_flow = has_sources and has_sinks

    # Explicit TLS Limitation: Dynamic runner offline means runtime TLS payload cannot be decrypted
    tls_encrypted = True  # Standard Android default
    if overlapping_flow:
        status = "potential_overlap"
        summary = (
            f"Observed {len(sensitive_sources)} sensitive data collection capabilities "
            f"({', '.join(sensitive_sources[:2])}) with {len(network_sinks)} external network destinations. "
            f"Because dynamic TLS payload interception is offline (RUNNER_ENABLED=false), "
            f"this is classified as a potential exfiltration capability rather than confirmed cleartext transfer."
        )
    elif has_sources:
        status = "potential_overlap"
        summary = (
            f"Sensitive data access capabilities detected ({', '.join(sensitive_sources)}), "
            f"but no external C2 indicators were directly resolved in static resources."
        )
    else:
        status = "no_exfiltration_observed"
        summary = "No overlapping sensitive data harvest and external exfiltration flow observed."

    exfil_analysis = ExfiltrationAnalysis(
        hypothesis_status=status,
        sensitive_sources=sensitive_sources,
        network_sinks=network_sinks,
        tls_encrypted=tls_encrypted,
        overlapping_flow=overlapping_flow,
        summary=summary,
        evidence_ids=sorted(list(set(exfil_evidence_ids))),
    )

    # 7. Persist graph edges to database for persistent graph analysis
    for edge in edges:
        conn.execute(
            """
            INSERT INTO graph_edges (
                id, case_id, run_id, source_id, target_id, source_type, target_type,
                relationship, confidence, uncertainty, evidence_ids, metadata, created_at
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW()
            );
            """,
            (
                uuid4(),
                case_id,
                run_id,
                edge.source_id,
                edge.target_id,
                edge.source_type,
                edge.target_type,
                edge.relationship,
                edge.confidence,
                edge.uncertainty,
                json.dumps(edge.evidence_ids),
                json.dumps(edge.metadata),
            ),
        )

    return list(nodes.values()), edges, exfil_analysis
