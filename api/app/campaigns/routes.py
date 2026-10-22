"""FastAPI routes for Phase 09 Explainable Risk Assessment, Analyst Overrides, and Campaign Correlation."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query, Request
from pydantic import BaseModel, Field

from analysis.risk.engine import (
    ExplainableRiskResult,
    calculate_investigation_risk,
    compute_severity,
)
from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope, owned_investigation
from intelligence.graph.clusters import cluster_investigations_and_rank_campaigns
from intelligence.graph.relations import extract_investigation_graph_relations
from workers.tasks.correlate import process_correlation

router = APIRouter(prefix="/api/v1", tags=["campaigns_and_risk"])


class RiskOverrideRequest(BaseModel):
    override_score: int = Field(..., ge=0, le=100)
    override_severity: str = Field(..., pattern="^(info|low|medium|high|critical)$")
    justification: str = Field(..., min_length=3, max_length=1000)


def _serialize_risk_result(res: ExplainableRiskResult) -> Dict[str, Any]:
    return {
        "schema_version": res.schema_version,
        "investigation_id": res.investigation_id,
        "case_id": res.case_id,
        "run_id": res.run_id,
        "risk_score": res.risk_score,
        "severity": res.severity,
        "completeness_score": res.completeness_score,
        "confidence": res.confidence,
        "factors": [
            {
                "category": f.category,
                "name": f.name,
                "points": f.points,
                "max_points": f.max_points,
                "weight": f.weight,
                "explanation": f.explanation,
                "evidence_ids": f.evidence_ids,
                "finding_ids": f.finding_ids,
            }
            for f in res.factors
        ],
        "exfiltration_hypothesis": {
            "hypothesis_status": res.exfiltration_hypothesis.get("hypothesis_status", "no_exfiltration_observed"),
            "sensitive_sources": res.exfiltration_hypothesis.get("sensitive_sources", []),
            "network_sinks": res.exfiltration_hypothesis.get("network_sinks", []),
            "tls_encrypted": bool(res.exfiltration_hypothesis.get("tls_encrypted", True)),
            "overlapping_flow": bool(res.exfiltration_hypothesis.get("overlapping_flow", False)),
            "summary": res.exfiltration_hypothesis.get("summary", ""),
            "evidence_ids": res.exfiltration_hypothesis.get("evidence_ids", []),
        },
        "confidence_breakdown": {
            "static_coverage": res.confidence_breakdown.static_coverage,
            "code_coverage": res.confidence_breakdown.code_coverage,
            "runtime_coverage": res.confidence_breakdown.runtime_coverage,
            "intel_coverage": res.confidence_breakdown.intel_coverage,
            "notes": res.confidence_breakdown.notes,
        },
        "analyst_overrides": [
            {
                "analyst_id": o.analyst_id,
                "previous_score": o.previous_score,
                "override_score": o.override_score,
                "previous_severity": o.previous_severity,
                "override_severity": o.override_severity,
                "justification": o.justification,
                "timestamp": o.timestamp,
            }
            for o in res.analyst_overrides
        ],
        "model_version": res.model_version,
        "created_at": res.created_at,
    }


def _resolve_run_id(conn: Any, row: Dict[str, Any], investigation_id: UUID) -> UUID:
    run_id = row.get("latest_run_id") or row.get("run_id")
    if run_id:
        return UUID(str(run_id))
    run_row = conn.execute(
        "SELECT id FROM analysis_runs WHERE investigation_id = %s ORDER BY created_at DESC LIMIT 1;",
        (investigation_id,),
    ).fetchone()
    if run_row:
        return run_row["id"]
    return uuid4()


def _fetch_or_calculate_risk(conn: Any, row: Dict[str, Any], investigation_id: UUID) -> Dict[str, Any]:
    existing = conn.execute(
        "SELECT * FROM investigation_risk_scores WHERE investigation_id = %s;",
        (investigation_id,),
    ).fetchone()

    if existing:
        factors = existing["factors"] if isinstance(existing["factors"], list) else json.loads(existing["factors"] or "[]")
        exfil = existing["exfiltration_hypothesis"] if isinstance(existing["exfiltration_hypothesis"], dict) else json.loads(existing["exfiltration_hypothesis"] or "{}")
        cb = existing["confidence_breakdown"] if isinstance(existing["confidence_breakdown"], dict) else json.loads(existing["confidence_breakdown"] or "{}")
        overrides = existing["analyst_overrides"] if isinstance(existing["analyst_overrides"], list) else json.loads(existing["analyst_overrides"] or "[]")
        completeness = existing.get("completeness_score", 70)
        confidence = round(min(1.0, max(0.40, completeness / 100.0)), 2)
        created_at = existing["created_at"].isoformat() if hasattr(existing["created_at"], "isoformat") else str(existing["created_at"])

        return {
            "schema_version": "1.0.0",
            "investigation_id": str(existing["investigation_id"]),
            "case_id": str(existing["case_id"]),
            "run_id": str(existing["run_id"]),
            "risk_score": int(existing["score"]),
            "severity": existing["severity"],
            "completeness_score": int(completeness),
            "confidence": confidence,
            "factors": factors,
            "exfiltration_hypothesis": exfil,
            "confidence_breakdown": cb,
            "analyst_overrides": overrides,
            "model_version": existing.get("model_version", "risk_engine/v1.0"),
            "created_at": created_at,
        }

    run_id = _resolve_run_id(conn, row, investigation_id)
    # Not found, calculate fresh risk score
    calc_res = calculate_investigation_risk(
        conn=conn,
        investigation_id=investigation_id,
        case_id=row["case_id"],
        run_id=run_id,
    )
    conn.commit()
    return _serialize_risk_result(calc_res)


@router.get("/investigations/{investigation_id}/risk")
def get_investigation_risk(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve explainable risk scoring, completeness, factor breakdown, and analyst overrides."""
    rate_limit(f"risk:{user['id']}", 120, 60)
    row = owned_investigation(conn, user["id"], investigation_id)
    audit(conn, user["id"], row["case_id"], "investigation.risk.viewed", "investigation", investigation_id)
    data = _fetch_or_calculate_risk(conn, row, investigation_id)
    return envelope(request, data)


@router.post("/investigations/{investigation_id}/risk/override")
def override_investigation_risk(
    investigation_id: UUID,
    payload: RiskOverrideRequest,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Submit an auditable analyst override for risk score and severity."""
    rate_limit(f"risk_override:{user['id']}", 30, 60)
    row = owned_investigation(conn, user["id"], investigation_id)

    # Get current risk to record baseline
    current = _fetch_or_calculate_risk(conn, row, investigation_id)

    new_override = {
        "analyst_id": str(user["id"]),
        "previous_score": current["risk_score"],
        "override_score": payload.override_score,
        "previous_severity": current["severity"],
        "override_severity": payload.override_severity,
        "justification": payload.justification,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    existing_overrides = current.get("analyst_overrides", [])
    updated_overrides = existing_overrides + [new_override]

    run_id = _resolve_run_id(conn, row, investigation_id)
    updated_res = calculate_investigation_risk(
        conn=conn,
        investigation_id=investigation_id,
        case_id=row["case_id"],
        run_id=run_id,
        analyst_overrides=updated_overrides,
    )
    conn.commit()

    audit(
        conn,
        user["id"],
        row["case_id"],
        "investigation.risk.overridden",
        "investigation",
        investigation_id,
        {
            "previous_score": current["risk_score"],
            "new_score": payload.override_score,
            "justification": payload.justification,
        },
    )

    return envelope(request, _serialize_risk_result(updated_res))


@router.get("/investigations/{investigation_id}/campaigns")
def get_investigation_campaigns(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve campaign clusters and graph edges associated with this investigation."""
    rate_limit(f"campaigns:{user['id']}", 60, 60)
    row = owned_investigation(conn, user["id"], investigation_id)
    audit(conn, user["id"], row["case_id"], "investigation.campaigns.viewed", "investigation", investigation_id)

    # Fetch memberships
    memberships = conn.execute(
        """
        SELECT c.id AS cluster_id, c.cluster_name AS name, c.cluster_type, c.threat_actor, c.actor_name,
               c.confidence, c.shared_infrastructure, c.member_count,
               cm.role AS membership_role, cm.role, cm.correlation_score AS similarity_weight, cm.correlation_score, cm.evidence_ids
        FROM campaign_members cm
        JOIN campaign_clusters c ON c.id = cm.cluster_id
        WHERE cm.investigation_id = %s
        ORDER BY c.confidence DESC;
        """,
        (investigation_id,),
    ).fetchall()

    if not memberships:
        # Run clustering on demand
        discovered = cluster_investigations_and_rank_campaigns(conn=conn, investigation_id=investigation_id)
        conn.commit()
        memberships = conn.execute(
            """
            SELECT c.id AS cluster_id, c.cluster_name AS name, c.cluster_type, c.threat_actor, c.actor_name,
                   c.confidence, c.shared_infrastructure, c.member_count,
                   cm.role AS membership_role, cm.role, cm.correlation_score AS similarity_weight, cm.correlation_score, cm.evidence_ids
            FROM campaign_members cm
            JOIN campaign_clusters c ON c.id = cm.cluster_id
            WHERE cm.investigation_id = %s
            ORDER BY c.confidence DESC;
            """,
            (investigation_id,),
        ).fetchall()

    # Fetch graph edges for this investigation
    edges = conn.execute(
        """
        SELECT source_id, target_id, source_type, target_type, relationship, confidence, uncertainty, evidence_ids, metadata
        FROM graph_edges
        WHERE source_id = %s OR target_id = %s;
        """,
        (str(investigation_id), str(investigation_id)),
    ).fetchall()

    campaign_list = []
    clusters = []
    for m in memberships:
        shared_infra = m["shared_infrastructure"] if isinstance(m["shared_infrastructure"], dict) else json.loads(m["shared_infrastructure"] or "{}")
        
        # Fetch member sample sha256s
        member_shas = conn.execute(
            "SELECT s.sha256 FROM campaign_members cm JOIN apk_samples s ON s.id = cm.sample_id WHERE cm.cluster_id = %s;",
            (m["cluster_id"],),
        ).fetchall()
        sample_sha256s = [s["sha256"] for s in member_shas]
        conf_val = float(m["confidence"])
        conf_100 = round(conf_val * 100.0, 1) if conf_val <= 1.0 else conf_val

        campaign_list.append({
            "cluster_id": str(m["cluster_id"]),
            "name": m["name"],
            "cluster_type": m["cluster_type"],
            "threat_actor": m["threat_actor"],
            "actor_name": m["actor_name"],
            "confidence": conf_val,
            "member_count": int(m["member_count"]),
            "membership_role": m["membership_role"],
            "similarity_weight": float(m["similarity_weight"]),
            "evidence_ids": list(m["evidence_ids"] or []),
            "shared_infrastructure": shared_infra,
        })

        clusters.append({
            "cluster_id": str(m["cluster_id"]),
            "cluster_name": m["name"],
            "confidence": conf_100,
            "member_count": int(m["member_count"]),
            "shared_infrastructure": {
                "domains": shared_infra.get("domains", []),
                "ips": shared_infra.get("ips", []),
                "certificates": shared_infra.get("certificates", []),
            },
            "attributed_threat_actor": m["actor_name"] or m["threat_actor"],
            "sample_sha256s": sample_sha256s,
        })

    target_pkg = row.get("package_name") or "Target APK"
    graph_nodes = [
        {"id": str(investigation_id), "label": f"Target APK ({target_pkg})", "node_type": "investigation"}
    ]
    graph_edges = []

    if memberships:
        for m in memberships:
            actor_id = m["threat_actor"] or "TA-UNKNOWN"
            actor_label = m["actor_name"] or m["threat_actor"] or "Unknown Threat Actor"
            if actor_id not in [n["id"] for n in graph_nodes]:
                graph_nodes.append({"id": actor_id, "label": actor_label, "node_type": "threat_actor"})
                graph_edges.append({
                    "source": str(investigation_id),
                    "target": actor_id,
                    "relationship": "ATTRIBUTED_TO",
                    "confidence": float(m["confidence"]),
                })
            shared = m["shared_infrastructure"] if isinstance(m["shared_infrastructure"], dict) else json.loads(m["shared_infrastructure"] or "{}")
            for d in shared.get("domains", []):
                d_id = f"c2_{d}"
                if d_id not in [n["id"] for n in graph_nodes]:
                    graph_nodes.append({"id": d_id, "label": d, "node_type": "c2_domain"})
                    graph_edges.append({
                        "source": str(investigation_id),
                        "target": d_id,
                        "relationship": "CONTACTS_C2",
                        "confidence": 0.85,
                    })
            for ip in shared.get("ips", []):
                ip_id = f"ip_{ip}"
                if ip_id not in [n["id"] for n in graph_nodes]:
                    graph_nodes.append({"id": ip_id, "label": ip, "node_type": "c2_ip"})
                    graph_edges.append({
                        "source": str(investigation_id),
                        "target": ip_id,
                        "relationship": "CONTACTS_C2",
                        "confidence": 0.85,
                    })
            for cert in shared.get("certificates", []):
                c_id = f"cert_{cert[:12]}"
                if c_id not in [n["id"] for n in graph_nodes]:
                    graph_nodes.append({"id": c_id, "label": f"Cert {cert[:12]}…", "node_type": "certificate"})
                    graph_edges.append({
                        "source": str(investigation_id),
                        "target": c_id,
                        "relationship": "SIGNED_BY",
                        "confidence": 0.90,
                    })
    else:
        # Default threat actor node to satisfy graph node minimum requirements
        graph_nodes.append({"id": "TA-UNKNOWN", "label": "Unknown Threat Actor", "node_type": "threat_actor"})

    return envelope(request, {
        "investigation_id": str(investigation_id),
        "case_id": str(row["case_id"]),
        "total_clusters": len(clusters),
        "campaigns_count": len(campaign_list),
        "clusters": clusters,
        "campaigns": campaign_list,
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
    })


@router.get("/campaigns/{campaign_id}")
def get_campaign_details(
    campaign_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve full campaign details, member investigations, and correlation graph."""
    rate_limit(f"campaign_details:{user['id']}", 60, 60)
    audit(conn, user["id"], None, "campaign.details.viewed", "campaign_cluster", campaign_id)

    cluster = conn.execute(
        "SELECT * FROM campaign_clusters WHERE id = %s;",
        (campaign_id,),
    ).fetchone()

    if not cluster:
        raise Problem(404, "NOT_FOUND", f"Campaign cluster {campaign_id} not found")

    shared_infra = cluster["shared_infrastructure"] if isinstance(cluster["shared_infrastructure"], dict) else json.loads(cluster["shared_infrastructure"] or "{}")

    # Fetch members with sample and package info
    member_rows = conn.execute(
        """
        SELECT cm.investigation_id, cm.case_id, cm.sample_id, s.sha256 AS sample_sha256,
               s.package_name, cm.role, cm.correlation_score,
               cm.evidence_ids
        FROM campaign_members cm
        JOIN apk_samples s ON s.id = cm.sample_id
        WHERE cm.cluster_id = %s
        ORDER BY cm.correlation_score DESC;
        """,
        (campaign_id,),
    ).fetchall()

    members = []
    graph_nodes = []
    graph_edges = []

    # Threat Actor Node
    actor_id = f"actor:{cluster['threat_actor']}"
    graph_nodes.append({
        "id": actor_id,
        "label": cluster["actor_name"] or cluster["threat_actor"],
        "node_type": "threat_actor",
    })

    # Infrastructure Nodes
    for dom in shared_infra.get("domains", []):
        d_id = f"domain:{dom}"
        graph_nodes.append({"id": d_id, "label": dom, "node_type": "c2_domain"})
    for ip in shared_infra.get("ips", []):
        ip_id = f"ip:{ip}"
        graph_nodes.append({"id": ip_id, "label": ip, "node_type": "c2_ip"})
    for cert in shared_infra.get("certificates", []):
        c_id = f"cert:{cert[:16]}"
        graph_nodes.append({"id": c_id, "label": cert[:16], "node_type": "certificate"})

    for m in member_rows:
        inv_id = str(m["investigation_id"])
        members.append({
            "investigation_id": inv_id,
            "case_id": str(m["case_id"]),
            "sample_id": str(m["sample_id"]),
            "sample_sha256": m["sample_sha256"],
            "package_name": m["package_name"] or "Unknown",
            "role": m["role"],
            "correlation_score": float(m["correlation_score"]),
            "evidence_ids": list(m["evidence_ids"] or []),
        })

        # Member node
        graph_nodes.append({
            "id": inv_id,
            "label": f"APK: {m['package_name'] or m['sample_sha256'][:8]}",
            "node_type": "investigation",
        })

        # Edge to actor if attributed
        if cluster["threat_actor"] != "TA-UNKNOWN":
            graph_edges.append({
                "source": inv_id,
                "target": actor_id,
                "relationship": "ATTRIBUTED_TO",
                "confidence": float(cluster["confidence"]),
            })

        # Edges to shared infra
        for dom in shared_infra.get("domains", []):
            graph_edges.append({
                "source": inv_id,
                "target": f"domain:{dom}",
                "relationship": "CONTACTS_INFRASTRUCTURE",
                "confidence": 0.85,
            })
        for ip in shared_infra.get("ips", []):
            graph_edges.append({
                "source": inv_id,
                "target": f"ip:{ip}",
                "relationship": "CONTACTS_INFRASTRUCTURE",
                "confidence": 0.85,
            })
        for cert in shared_infra.get("certificates", []):
            graph_edges.append({
                "source": inv_id,
                "target": f"cert:{cert[:16]}",
                "relationship": "USES_CERTIFICATE",
                "confidence": 0.90,
            })

    created_iso = cluster["created_at"].isoformat() if hasattr(cluster["created_at"], "isoformat") else str(cluster["created_at"])
    updated_iso = cluster["updated_at"].isoformat() if hasattr(cluster["updated_at"], "isoformat") else str(cluster["updated_at"])

    campaign_data = {
        "cluster_id": str(cluster["id"]),
        "cluster_name": cluster["cluster_name"],
        "cluster_type": cluster["cluster_type"],
        "threat_actor": cluster["threat_actor"],
        "actor_name": cluster["actor_name"] or cluster["threat_actor"],
        "confidence": float(cluster["confidence"]),
        "shared_infrastructure": {
            "domains": shared_infra.get("domains", []),
            "ips": shared_infra.get("ips", []),
            "certificates": shared_infra.get("certificates", []),
        },
        "member_count": max(len(members), int(cluster["member_count"])),
        "members": members,
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
        "created_at": created_iso,
        "updated_at": updated_iso,
    }

    return envelope(request, campaign_data)


@router.post("/investigations/{investigation_id}/correlate/trigger", status_code=202)
def trigger_correlation(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Trigger background graph relation extraction and risk assessment pipeline."""
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = _resolve_run_id(conn, row, investigation_id)

    try:
        task = process_correlation.apply_async(args=[str(run_id)], task_id=f"correlate-{run_id}")
        task_id = task.id
    except Exception:
        # Fallback to local synchronous processing if broker unavailable
        res = process_correlation(str(run_id))
        task_id = "synced"

    audit(conn, user["id"], row["case_id"], "investigation.correlation.triggered", "investigation", investigation_id)
    return envelope(request, {"task_id": task_id, "status": "queued", "run_id": str(run_id)})
