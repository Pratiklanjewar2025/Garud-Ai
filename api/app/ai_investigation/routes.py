"""FastAPI routes for Multi-Agent AI Cybersecurity Investigation, RAG Q&A, and Campaign Correlation."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query, Request
try:
    from psycopg.types.json import Jsonb
except ImportError:
    class Jsonb:  # type: ignore
        def __init__(self, data: Any):
            self.data = data

from pydantic import BaseModel, Field

from ai.agents.graph import execute_multi_agent_investigation
from ai.agents.validators import sanitize_for_prompt
from ai.retrieval.query import search_rag_documents
from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope, owned_investigation
from workers.tasks.ai import process_ai_investigation

router = APIRouter(prefix="/api/v1", tags=["ai_investigation"])


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=1000)


def _ensure_ai_investigation(conn: Any, row: Dict[str, Any], run_id: UUID) -> Dict[str, Any]:
    """Fetch existing multi-agent investigation result or execute and persist it."""
    existing = conn.execute(
        "SELECT * FROM ai_investigations WHERE run_id = %s;",
        (run_id,),
    ).fetchone()

    if existing:
        return {
            "id": str(existing["id"]),
            "investigation_id": str(existing["investigation_id"]),
            "case_id": str(existing["case_id"]),
            "run_id": str(existing["run_id"]),
            "status": existing["status"],
            "orchestrator_plan": dict(existing["orchestrator_plan"]) if existing["orchestrator_plan"] else {},
            "claims": list(existing["claims"]) if existing["claims"] else [],
            "threat_attribution": dict(existing["threat_attribution"]) if existing["threat_attribution"] else {},
            "campaign_correlation": dict(existing["campaign_correlation"]) if existing["campaign_correlation"] else {},
            "rag_citations": list(existing["rag_citations"]) if existing["rag_citations"] else [],
            "model_provenance": dict(existing["model_provenance"]) if existing["model_provenance"] else {},
            "created_at": existing["created_at"].isoformat() if hasattr(existing["created_at"], "isoformat") else str(existing["created_at"]),
            "updated_at": existing["updated_at"].isoformat() if hasattr(existing["updated_at"], "isoformat") else str(existing["updated_at"]),
        }

    # Execute multi-agent investigation
    sample_sha = row.get("sample_sha256", "0" * 64)
    result = execute_multi_agent_investigation(
        conn=conn,
        investigation_id=row["id"],
        case_id=row["case_id"],
        run_id=run_id,
        sample_sha256=sample_sha,
    )

    now = utcnow()
    ai_id = UUID(result["id"])
    conn.execute(
        """
        INSERT INTO ai_investigations (
            id, investigation_id, case_id, run_id, status,
            orchestrator_plan, claims, threat_attribution,
            campaign_correlation, rag_citations, model_provenance,
            created_at, updated_at
        ) VALUES (
            %s, %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s,
            %s, %s
        )
        ON CONFLICT (run_id) DO UPDATE SET
            status = EXCLUDED.status,
            orchestrator_plan = EXCLUDED.orchestrator_plan,
            claims = EXCLUDED.claims,
            threat_attribution = EXCLUDED.threat_attribution,
            campaign_correlation = EXCLUDED.campaign_correlation,
            rag_citations = EXCLUDED.rag_citations,
            model_provenance = EXCLUDED.model_provenance,
            updated_at = EXCLUDED.updated_at;
        """,
        (
            ai_id,
            row["id"],
            row["case_id"],
            run_id,
            result["status"],
            Jsonb(result["orchestrator_plan"]),
            Jsonb(result["claims"]),
            Jsonb(result["threat_attribution"]),
            Jsonb(result["campaign_correlation"]),
            Jsonb(result["rag_citations"]),
            Jsonb(result["model_provenance"]),
            now,
            now,
        ),
    )

    return result


@router.post("/investigations/{investigation_id}/ai-investigation", status_code=202)
def trigger_ai_investigation(
    investigation_id: UUID,
    request: Request,
    idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key"),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Trigger or queue multi-agent cybersecurity investigation."""
    rate_limit(f"ai_inv:{user['id']}", 30, 3600)
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active analysis run")

    # Queue Celery task
    task = process_ai_investigation.apply_async(args=[str(run_id)], task_id=f"ai-inv-{run_id}")

    return envelope(request, {
        "investigation_id": str(investigation_id),
        "run_id": str(run_id),
        "task_id": task.id,
        "status": "queued",
        "message": "Multi-agent cybersecurity investigation queued successfully",
    })


@router.get("/investigations/{investigation_id}/ai-investigation")
def get_ai_investigation(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve grounded multi-agent investigation results, threat attribution, and campaign correlation."""
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active analysis run")

    result = _ensure_ai_investigation(conn, row, run_id)
    return envelope(request, result)


@router.post("/investigations/{investigation_id}/ask")
def ask_investigation_question(
    investigation_id: UUID,
    body: AskRequest,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Interactive cybersecurity Q&A: answers questions strictly grounded in investigation evidence and RAG."""
    rate_limit(f"ask:{user['id']}", 60, 3600)
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active analysis run")

    sanitized_q = sanitize_for_prompt(body.question)

    # 1. Fetch existing investigation findings and manifest
    findings = conn.execute(
        """
        SELECT f.id, f.rule_id, f.title, f.severity, f.explanation,
               COALESCE(array_agg(fe.evidence_id) FILTER (WHERE fe.evidence_id IS NOT NULL), '{}') AS evidence_ids
        FROM findings f
        LEFT JOIN finding_evidence fe ON fe.finding_id = f.id
        WHERE f.run_id = %s
        GROUP BY f.id
        ORDER BY f.created_at ASC;
        """,
        (run_id,),
    ).fetchall()

    static_res = conn.execute("SELECT metadata FROM static_results WHERE run_id = %s;", (run_id,)).fetchone()
    pkg_name = "unknown"
    if static_res and static_res["metadata"]:
        meta = static_res["metadata"] if isinstance(static_res["metadata"], dict) else json.loads(static_res["metadata"])
        pkg_name = meta.get("package_name", "unknown")

    # 2. Query RAG knowledge store
    rag_docs = search_rag_documents(conn, query_text=sanitized_q, case_id=row["case_id"], limit=3)

    # 3. Grounded answer synthesis
    cited_evi: List[str] = []
    cited_find: List[str] = []
    claims: List[Dict[str, Any]] = []

    answer_parts: List[str] = []
    answer_parts.append(f"Regarding package '{pkg_name}' in investigation {investigation_id}:")

    # Match question keywords to findings
    q_lower = sanitized_q.lower()
    matching_findings = [
        f for f in findings
        if any(w in f["title"].lower() or w in (f["explanation"] or "").lower() or w in f["rule_id"].lower() for w in q_lower.split())
    ]

    if not matching_findings and findings:
        matching_findings = findings[:2]

    if matching_findings:
        answer_parts.append("\nVerified Analysis Evidence:")
        for mf in matching_findings:
            cited_find.append(str(mf["id"]))
            if mf.get("evidence_ids"):
                for eid in mf["evidence_ids"]:
                    cited_evi.append(str(eid))
            statement = f"Finding {mf['rule_id']} [{mf['severity'].upper()}]: {mf['title']} - {mf['explanation']}"
            answer_parts.append(f"• {statement}")
            claims.append({
                "statement": statement,
                "evidence_status": "factual",
                "citations": [str(mf["id"])],
            })
    else:
        answer_parts.append("\nNo conflicting or active malicious static findings observed matching the requested criteria.")
        claims.append({
            "statement": "No malicious rule detections matched the specific query terms in static analysis findings.",
            "evidence_status": "factual",
            "citations": [],
        })

    if rag_docs:
        answer_parts.append("\nRetrieved Cybersecurity Knowledge Base Citations:")
        for rd in rag_docs:
            statement = f"RAG [{rd['doc_type']}]: {rd['title']} (Relevance {int(rd['relevance_score'] * 100)}%)"
            answer_parts.append(f"• {statement}")
            claims.append({
                "statement": statement,
                "evidence_status": "inferred",
                "citations": [rd["doc_id"]],
            })

    full_answer = "\n".join(answer_parts)
    qa_id = uuid4()
    now = utcnow()

    conn.execute(
        """
        INSERT INTO investigation_qa (
            id, investigation_id, case_id, analyst_id,
            question, answer, cited_evidence_ids, cited_finding_ids,
            confidence, created_at
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s, %s,
            1.0, %s
        );
        """,
        (
            qa_id,
            investigation_id,
            row["case_id"],
            user["id"],
            sanitized_q,
            full_answer,
            Jsonb(sorted(list(set(cited_evi)))),
            Jsonb(sorted(list(set(cited_find)))),
            now,
        ),
    )

    return envelope(request, {
        "id": str(qa_id),
        "investigation_id": str(investigation_id),
        "case_id": str(row["case_id"]),
        "question": sanitized_q,
        "answer": full_answer,
        "cited_evidence_ids": sorted(list(set(cited_evi))),
        "cited_finding_ids": sorted(list(set(cited_find))),
        "confidence": 1.0,
        "claims": claims,
    })


@router.get("/investigations/{investigation_id}/campaigns")
def get_campaign_clusters(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve campaign correlation clusters and graph projection linking related APK investigations."""
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active analysis run")

    ai_data = _ensure_ai_investigation(conn, row, run_id)
    camp = ai_data.get("campaign_correlation", {})
    attr = ai_data.get("threat_attribution", {})

    clusters: List[Dict[str, Any]] = []
    graph_nodes: List[Dict[str, Any]] = [
        {"id": str(investigation_id), "label": f"Target APK ({row.get('package_name', 'APK')})", "node_type": "investigation"}
    ]
    graph_edges: List[Dict[str, Any]] = []

    # Threat Actor Node
    actor_id = attr.get("threat_actor", "TA-UNKNOWN")
    graph_nodes.append({"id": actor_id, "label": attr.get("actor_name", "Unknown Actor"), "node_type": "threat_actor"})
    graph_edges.append({
        "source": str(investigation_id),
        "target": actor_id,
        "relationship": "ATTRIBUTED_TO",
        "confidence": round(float(attr.get("confidence_score", 0.0)) / 100.0, 2),
    })

    # Shared C2 Nodes
    for dom in camp.get("shared_c2_indicators", []):
        node_id = f"c2_{dom}"
        graph_nodes.append({"id": node_id, "label": dom, "node_type": "c2_domain"})
        graph_edges.append({
            "source": str(investigation_id),
            "target": node_id,
            "relationship": "CONTACTS_C2",
            "confidence": 0.95,
        })

    # Shared Cert Nodes
    for cert in camp.get("shared_certificates", []):
        node_id = f"cert_{cert[:12]}"
        graph_nodes.append({"id": node_id, "label": f"Cert {cert[:12]}…", "node_type": "certificate"})
        graph_edges.append({
            "source": str(investigation_id),
            "target": node_id,
            "relationship": "SIGNED_BY",
            "confidence": 1.0,
        })

    # Linked Investigations
    linked = camp.get("linked_investigations", [])
    if camp.get("is_clustered") or linked:
        clusters.append({
            "cluster_id": f"cluster_{uuid4().hex[:8]}",
            "cluster_name": camp.get("campaign_name", "Cluster-Alpha"),
            "confidence": float(attr.get("confidence_score", 50.0)),
            "member_count": len(linked) + 1,
            "shared_infrastructure": {
                "domains": camp.get("shared_c2_indicators", []),
                "ips": [],
                "certificates": camp.get("shared_certificates", []),
            },
            "attributed_threat_actor": attr.get("actor_name", "Unknown Actor"),
            "sample_sha256s": [row.get("sample_sha256", "")] + [item.get("sample_sha256", "") for item in linked if item.get("sample_sha256")],
        })

        for link in linked:
            link_id = str(link["investigation_id"])
            graph_nodes.append({"id": link_id, "label": f"Linked Case ({link.get('package_name', 'APK')})", "node_type": "investigation"})
            graph_edges.append({
                "source": str(investigation_id),
                "target": link_id,
                "relationship": link.get("relationship", "CORRELATED"),
                "confidence": float(link.get("similarity_score", 0.85)),
            })

    return envelope(request, {
        "investigation_id": str(investigation_id),
        "case_id": str(row["case_id"]),
        "total_clusters": len(clusters),
        "clusters": clusters,
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
    })

