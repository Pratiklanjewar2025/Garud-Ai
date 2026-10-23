"""FastAPI routes for Multi-APK Side-by-Side Comparison."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from analysis.comparison.engine import compare_investigations
from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope

router = APIRouter(prefix="/api/v1", tags=["comparisons"])


class ComparisonRequest(BaseModel):
    base_investigation_id: UUID
    target_investigation_id: UUID
    case_id: Optional[UUID] = None


@router.post("/comparisons", status_code=201)
def create_comparison(
    body: ComparisonRequest,
    request: Request,
    idempotency_key: Optional[str] = Header(None),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Run side-by-side comparison between two investigations."""
    rate_limit(f"comparison:{user['id']}", 30, 3600)

    try:
        comparison_res = compare_investigations(
            conn,
            body.base_investigation_id,
            body.target_investigation_id,
            user["id"],
        )
    except ValueError as e:
        raise Problem(404, "NOT_FOUND", str(e))
    except Exception as e:
        raise Problem(500, "COMPARISON_FAILED", f"Comparison failed: {str(e)}")

    comparison_id = uuid4()
    now = utcnow()
    case_id = UUID(comparison_res["case_id"]) if not body.case_id else body.case_id

    # Format full response record
    record = {
        "schema_version": "1.0.0",
        "id": str(comparison_id),
        "case_id": str(case_id),
        "base_investigation_id": str(body.base_investigation_id),
        "target_investigation_id": str(body.target_investigation_id),
        "base_sample_sha256": comparison_res["base_sample_sha256"],
        "target_sample_sha256": comparison_res["target_sample_sha256"],
        "status": "completed",
        "comparison_summary": comparison_res["comparison_summary"],
        "metadata_diff": comparison_res["metadata_diff"],
        "permissions_diff": comparison_res["permissions_diff"],
        "components_diff": comparison_res["components_diff"],
        "dna_similarity": comparison_res["dna_similarity"],
        "code_evasion_diff": comparison_res["code_evasion_diff"],
        "threat_feeds_diff": comparison_res["threat_feeds_diff"],
        "risk_assessment_diff": comparison_res["risk_assessment_diff"],
        "mitre_attack_diff": comparison_res["mitre_attack_diff"],
        "created_at": now.isoformat(),
    }

    res_row = conn.execute(
        """
        INSERT INTO investigation_comparisons (
            id, case_id, user_id, base_investigation_id, target_investigation_id,
            schema_version, status, comparison_data, created_at, updated_at
        ) VALUES (
            %s, %s, %s, %s, %s,
            '1.0.0', 'completed', %s, %s, %s
        )
        ON CONFLICT (case_id, base_investigation_id, target_investigation_id)
        DO UPDATE SET
            comparison_data = EXCLUDED.comparison_data,
            updated_at = EXCLUDED.updated_at
        RETURNING id
        """,
        (
            comparison_id,
            case_id,
            user["id"],
            body.base_investigation_id,
            body.target_investigation_id,
            Jsonb(record),
            now,
            now,
        ),
    ).fetchone()

    if res_row:
        record["id"] = str(res_row["id"])
        # Update the embedded comparison_data with the matched id if it was reused
        if str(res_row["id"]) != str(comparison_id):
            conn.execute(
                "UPDATE investigation_comparisons SET comparison_data = jsonb_set(comparison_data, '{id}', to_jsonb(%s::text)) WHERE id = %s",
                (str(res_row["id"]), res_row["id"]),
            )

    audit(conn, user["id"], case_id, "comparison.create", "investigation_comparison", UUID(record["id"]))
    return envelope(request, record)


@router.get("/comparisons/{comparison_id}")
def get_comparison(
    comparison_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve an existing comparison by ID with ownership enforcement."""
    row = conn.execute(
        """
        SELECT c.* FROM investigation_comparisons c
        JOIN cases cs ON cs.id = c.case_id
        WHERE c.id = %s AND cs.owner_id = %s
        """,
        (comparison_id, user["id"]),
    ).fetchone()

    if not row:
        raise Problem(404, "NOT_FOUND", "Comparison not found")

    data = row["comparison_data"] if isinstance(row["comparison_data"], dict) else json.loads(row["comparison_data"])
    data["id"] = str(row["id"])
    return envelope(request, data)


@router.get("/comparisons")
def list_comparisons(
    request: Request,
    case_id: Optional[UUID] = None,
    limit: int = Query(20, ge=1, le=100),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """List historical comparisons for the authenticated user."""
    query = """
        SELECT c.* FROM investigation_comparisons c
        JOIN cases cs ON cs.id = c.case_id
        WHERE cs.owner_id = %s
    """
    params: List[Any] = [user["id"]]

    if case_id:
        query += " AND c.case_id = %s"
        params.append(case_id)

    query += " ORDER BY c.created_at DESC LIMIT %s"
    params.append(limit)

    rows = conn.execute(query, tuple(params)).fetchall()
    results = []
    for r in rows:
        d = r["comparison_data"] if isinstance(r["comparison_data"], dict) else json.loads(r["comparison_data"])
        d["id"] = str(r["id"])
        results.append(d)

    return envelope(request, results)

