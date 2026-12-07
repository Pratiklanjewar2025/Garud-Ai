"""FastAPI endpoints for Live Threat Feeds and Expanded Threat Memory Bank."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, get_db
from api.app.investigations.routes import envelope, owned_investigation
from intelligence.feeds.manager import ThreatFeedManager
from intelligence.memory import (
    commit_investigation_to_memory,
    find_threat_memory_variants,
    emit_variant_findings_if_detected,
    get_investigation_memory_summary,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["threat_intel_and_memory"])


class ThreatMemoryLearnInput(BaseModel):
    verdict: str = Field(default="malicious")
    malware_family: Optional[str] = Field(default=None)
    threat_actor: Optional[str] = Field(default=None)
    confidence: float = Field(default=0.900, ge=0.0, le=1.0)
    behavioral_traits: List[str] = Field(default_factory=list)
    analyst_notes: str = Field(default="")
    source_trigger: str = Field(default="analyst_confirmation")


@router.get("/threat-feeds/status")
def get_threat_feed_status(
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve current synchronization status and telemetry for global threat intelligence feeds."""
    rate_limit(f"feeds_status:{user['id']}", 60, 60)
    mgr = ThreatFeedManager()
    status_data = mgr.get_status(conn)
    return envelope(request, status_data)


@router.post("/threat-feeds/sync")
def trigger_threat_feed_sync(
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Trigger synchronous or background ingestion run across all configured threat feed providers."""
    rate_limit(f"feeds_sync:{user['id']}", 10, 60)
    mgr = ThreatFeedManager()
    stats = mgr.sync_all(conn)
    conn.commit()

    audit(
        conn,
        actor_id=user["id"],
        case_id=None,
        action="threat_feeds.synced",
        resource_type="threat_feed",
        resource_id=uuid4(),
        metadata={
            "total_indicators": stats.get("total_indicators", 0),
            "added": stats.get("total_added", 0),
            "updated": stats.get("total_updated", 0),
        },
    )
    conn.commit()

    return envelope(request, stats)


@router.get("/threat-feeds/indicators")
def list_threat_indicators(
    request: Request,
    limit: int = 50,
    provider: Optional[str] = None,
    indicator_type: Optional[str] = None,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Query live threat intelligence indicators from threat feed cache."""
    rate_limit(f"feed_indicators:{user['id']}", 60, 60)
    clauses = []
    params: List[Any] = []
    if provider:
        clauses.append("provider = %s")
        params.append(provider)
    if indicator_type:
        clauses.append("indicator_type = %s")
        params.append(indicator_type)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(min(limit, 100))

    rows = conn.execute(
        f"""
        SELECT id, provider, indicator_type, indicator_value, threat_family, threat_type,
               severity, confidence, tags, first_seen, last_seen, created_at
        FROM threat_feed_indicators
        {where_sql}
        ORDER BY last_seen DESC
        LIMIT %s
        """,
        params,
    ).fetchall()

    results = []
    for r in rows:
        d = dict(r)
        d["id"] = str(d["id"])
        d["confidence"] = float(d["confidence"]) if d.get("confidence") is not None else 0.90
        d["first_seen"] = d["first_seen"].isoformat() if hasattr(d.get("first_seen"), "isoformat") else str(d.get("first_seen"))
        d["last_seen"] = d["last_seen"].isoformat() if hasattr(d.get("last_seen"), "isoformat") else str(d.get("last_seen"))
        d["created_at"] = d["created_at"].isoformat() if hasattr(d.get("created_at"), "isoformat") else str(d.get("created_at"))
        results.append(d)
    return envelope(request, results)


@router.get("/investigations/{investigation_id}/threat-feed-matches")
def get_investigation_threat_feed_matches(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Cross-reference investigation IOCs and sample hashes against live threat feed indicators."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"feed_matches:{user['id']}", 60, 60)

    mgr = ThreatFeedManager()
    matches = mgr.match_investigation(conn, investigation_id)

    audit(
        conn,
        actor_id=user["id"],
        case_id=row["case_id"],
        action="view_threat_feed_matches",
        resource_type="investigation",
        resource_id=investigation_id,
        metadata={"matches_count": len(matches)},
    )
    conn.commit()

    data = {
        "schema_version": "1.0.0",
        "investigation_id": str(investigation_id),
        "matches_count": len(matches),
        "matches": matches,
    }
    return envelope(request, data)


@router.get("/investigations/{investigation_id}/threat-memory")
def get_investigation_threat_memory(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve Threat Memory Bank committed state and nearest variant matches for an investigation."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"threat_memory:{user['id']}", 60, 60)

    summary = get_investigation_memory_summary(conn, investigation_id)

    audit(
        conn,
        actor_id=user["id"],
        case_id=row["case_id"],
        action="view_threat_memory",
        resource_type="investigation",
        resource_id=investigation_id,
        metadata={
            "is_committed": summary.get("is_committed", False),
            "variants_count": len(summary.get("variants", [])),
        },
    )
    conn.commit()

    data = {
        "schema_version": "1.0.0",
        "investigation_id": str(investigation_id),
        "is_committed": summary["is_committed"],
        "committed_entry": summary["committed_entry"],
        "known_variant_detected": summary["known_variant_detected"],
        "variants": summary["variants"],
    }
    return envelope(request, data)


@router.post("/investigations/{investigation_id}/threat-memory/learn", status_code=201)
def learn_investigation_into_threat_memory(
    investigation_id: UUID,
    body: ThreatMemoryLearnInput,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Commit investigation DNA profile and analyst verdict to Threat Memory Bank and detect variants."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"threat_memory_learn:{user['id']}", 30, 60)

    # 1. Commit to memory bank
    committed = commit_investigation_to_memory(
        conn=conn,
        investigation_id=investigation_id,
        analyst_id=user["id"],
        verdict=body.verdict,
        malware_family=body.malware_family,
        threat_actor=body.threat_actor,
        confidence=body.confidence,
        behavioral_traits=body.behavioral_traits,
        analyst_notes=body.analyst_notes,
        source_trigger=body.source_trigger,
    )

    # 2. Check for nearest variants and optionally emit finding
    finding_emitted = None
    if row.get("latest_run_id"):
        variants = find_threat_memory_variants(conn, investigation_id=investigation_id, threshold=0.900)
        finding_emitted = emit_variant_findings_if_detected(
            conn=conn,
            investigation_id=investigation_id,
            run_id=row["latest_run_id"],
            case_id=row["case_id"],
            matches=variants,
        )

    conn.commit()

    # 3. Retrieve updated summary
    summary = get_investigation_memory_summary(conn, investigation_id)

    audit(
        conn,
        actor_id=user["id"],
        case_id=row["case_id"],
        action="threat_memory.learned",
        resource_type="investigation",
        resource_id=investigation_id,
        metadata={
            "verdict": body.verdict,
            "malware_family": body.malware_family,
            "finding_emitted": finding_emitted is not None,
        },
    )
    conn.commit()

    data = {
        "schema_version": "1.0.0",
        "committed": committed,
        "finding_emitted": finding_emitted,
        "summary": summary,
    }
    return envelope(request, data)
