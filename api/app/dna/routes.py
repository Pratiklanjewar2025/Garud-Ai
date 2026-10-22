"""FastAPI routes for Malware DNA, pgvector similarity search, exact cache, and threat memory."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, event, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope, owned_investigation
from intelligence.attack_mapping import map_findings_to_attack
from intelligence.cache import lookup_analysis_cache, store_analysis_cache
from intelligence.dna.features import VECTOR_DIMENSIONS, PROFILE_VERSION, extract_dna_profile
from intelligence.dna.index import search_similar_samples
from intelligence.memory import get_finding_reviews, record_finding_review

router = APIRouter(prefix="/api/v1", tags=["dna_memory"])


class ReviewRequest(BaseModel):
    verdict: str = Field(..., pattern="^(confirmed|false_positive|suspicious|under_review)$")
    notes: str = Field(..., min_length=1, max_length=2000)
    hypothesis: Optional[str] = Field(None, max_length=500)


def _ensure_dna_profile(conn: Any, row: Dict[str, Any], run_id: UUID) -> Dict[str, Any]:
    """Fetch existing DNA profile or compute and persist it on first read."""
    existing = conn.execute(
        "SELECT * FROM dna_profiles WHERE run_id=%s",
        (run_id,),
    ).fetchone()

    if existing:
        item = dict(existing)
        # Vector is returned as string '[0.1, 0.2, ...]'
        raw_vec = item["feature_vector"]
        if isinstance(raw_vec, str):
            vec_list = [float(x) for x in raw_vec.strip("[]").split(",") if x.strip()]
        else:
            vec_list = list(raw_vec)

        f_map = item["feature_map"] if isinstance(item["feature_map"], dict) else json.loads(item["feature_map"])
        a_mask = item["availability_mask"] if isinstance(item["availability_mask"], dict) else json.loads(item["availability_mask"])

        return {
            "schema_version": "1.0.0",
            "id": str(item["id"]),
            "case_id": str(item["case_id"]),
            "run_id": str(item["run_id"]),
            "sample_id": str(item["sample_id"]),
            "sample_sha256": row.get("sample_sha256", "0" * 64),
            "profile_version": item["profile_version"],
            "dimensions": item["dimensions"],
            "feature_vector": vec_list,
            "feature_map": f_map,
            "availability_mask": a_mask,
            "created_at": item["created_at"].isoformat() if hasattr(item["created_at"], "isoformat") else str(item["created_at"]),
            "updated_at": item["updated_at"].isoformat() if hasattr(item["updated_at"], "isoformat") else str(item["updated_at"]),
        }

    # Gather upstream evidence to build DNA profile
    now = utcnow()
    profile_id = uuid4()

    # 1. Static results
    static_row = conn.execute("SELECT * FROM static_results WHERE run_id=%s", (run_id,)).fetchone()
    static_res = dict(static_row) if static_row else {}

    # 2. Code results
    code_row = conn.execute("SELECT * FROM code_results WHERE run_id=%s", (run_id,)).fetchone()
    code_res = dict(code_row) if code_row else {}

    # 3. Certificates & Libraries
    certs = conn.execute("SELECT * FROM certificates WHERE run_id=%s", (run_id,)).fetchall()
    libs = conn.execute("SELECT * FROM libraries WHERE run_id=%s", (run_id,)).fetchall()
    raw_native = code_res.get("native_libraries", [])
    native_libs = json.loads(raw_native) if isinstance(raw_native, str) else (raw_native or [])

    # 4. Findings & Evidence
    findings_rows = conn.execute(
        "SELECT id, rule_id, title, observation_kind, severity, confidence, explanation FROM findings WHERE run_id=%s",
        (run_id,),
    ).fetchall()
    findings = [dict(f) for f in findings_rows]

    # 5. IOCs
    iocs_rows = conn.execute("SELECT * FROM iocs WHERE run_id=%s", (run_id,)).fetchall()
    iocs = []
    for r in iocs_rows:
        enrich = conn.execute(
            "SELECT verdict, threat_family, metadata FROM threat_intel_cache WHERE ioc_kind=%s AND canonical_value=%s",
            (r["kind"], r["canonical_value"]),
        ).fetchone()
        item = dict(r)
        if enrich:
            item["enrichment"] = dict(enrich)
        iocs.append(item)

    # 6. UI Graph & MITRE Attack
    ui_states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s", (run_id,)).fetchall()
    ui_graph = {"states": [dict(s) for s in ui_states]} if ui_states else None

    permissions = static_res.get("permissions", [])
    if isinstance(permissions, str):
        permissions = json.loads(permissions)

    mitre_attack = map_findings_to_attack(
        case_id=str(row["case_id"]),
        run_id=str(run_id),
        findings=findings,
        static_permissions=permissions if isinstance(permissions, list) else [],
        ui_graph=ui_graph,
    )

    sample_sha = row.get("sample_sha256", "0" * 64)

    feature_vector, feature_map, availability_mask = extract_dna_profile(
        sample_sha256=sample_sha,
        static_results=static_res,
        code_results=code_res,
        certificates=[dict(c) for c in certs],
        libraries=[dict(l) for l in libs],
        native_libraries=[dict(n) for n in native_libs],
        findings=findings,
        iocs=iocs,
        mitre_attack=mitre_attack,
        ui_graph=ui_graph,
    )

    vec_str = "[" + ",".join(str(x) for x in feature_vector) + "]"

    conn.execute(
        """
        INSERT INTO dna_profiles (
            id, case_id, run_id, sample_id, schema_version, profile_version,
            dimensions, feature_vector, feature_map, availability_mask,
            created_at, updated_at
        ) VALUES (
            %s, %s, %s, %s, '1.0.0', 'v1',
            %s, %s::vector, %s, %s,
            %s, %s
        )
        ON CONFLICT (run_id) DO UPDATE SET
            feature_vector = EXCLUDED.feature_vector,
            feature_map = EXCLUDED.feature_map,
            availability_mask = EXCLUDED.availability_mask,
            updated_at = EXCLUDED.updated_at;
        """,
        (
            profile_id,
            row["case_id"],
            run_id,
            row["sample_id"],
            VECTOR_DIMENSIONS,
            vec_str,
            Jsonb(feature_map),
            Jsonb(availability_mask),
            now,
            now,
        ),
    )

    return {
        "schema_version": "1.0.0",
        "id": str(profile_id),
        "case_id": str(row["case_id"]),
        "run_id": str(run_id),
        "sample_id": str(row["sample_id"]),
        "sample_sha256": sample_sha,
        "profile_version": "v1",
        "dimensions": VECTOR_DIMENSIONS,
        "feature_vector": feature_vector,
        "feature_map": feature_map,
        "availability_mask": availability_mask,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
    }


@router.get("/investigations/{investigation_id}/dna")
def get_investigation_dna(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve or compute the 64-dimensional Malware DNA profile and feature mask for an investigation."""
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active run")

    profile = _ensure_dna_profile(conn, row, run_id)
    return envelope(request, profile)


@router.get("/investigations/{investigation_id}/similar")
def get_similar_samples(
    investigation_id: UUID,
    request: Request,
    limit: int = Query(default=10, ge=1, le=50),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve nearest variant and exact matches across historical cases with explainable feature contributions."""
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active run")

    profile = _ensure_dna_profile(conn, row, run_id)
    similar_data = search_similar_samples(
        conn=conn,
        target_case_id=row["case_id"],
        target_run_id=run_id,
        target_sample_sha256=profile["sample_sha256"],
        target_vector=profile["feature_vector"],
        target_map=profile["feature_map"],
        limit=limit,
    )

    return envelope(request, similar_data)


@router.post("/findings/{finding_id}/review", status_code=201)
def review_finding(
    finding_id: UUID,
    body: ReviewRequest,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Record an auditable analyst review, hypothesis, and false-positive flag for a finding."""
    rate_limit(f"review:{user['id']}", 60, 3600)

    finding = conn.execute(
        """
        SELECT f.id, f.run_id, r.case_id, r.sample_id, c.owner_id
        FROM findings f
        JOIN analysis_runs r ON r.id = f.run_id
        JOIN cases c ON c.id = r.case_id
        WHERE f.id = %s;
        """,
        (finding_id,),
    ).fetchone()

    if not finding:
        raise Problem(404, "NOT_FOUND", "Finding not found")

    if str(finding["owner_id"]) != str(user["id"]):
        raise Problem(404, "NOT_FOUND", "Finding not found")

    review = record_finding_review(
        conn=conn,
        finding_id=finding_id,
        case_id=finding["case_id"],
        sample_id=finding["sample_id"],
        analyst_id=user["id"],
        verdict=body.verdict,
        notes=body.notes,
        hypothesis=body.hypothesis,
    )

    return envelope(request, review)


@router.get("/findings/{finding_id}/reviews")
def list_finding_reviews(
    finding_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve the revision history of reviews for a finding."""
    finding = conn.execute(
        """
        SELECT f.id, r.case_id, c.owner_id
        FROM findings f
        JOIN analysis_runs r ON r.id = f.run_id
        JOIN cases c ON c.id = r.case_id
        WHERE f.id = %s;
        """,
        (finding_id,),
    ).fetchone()

    if not finding:
        raise Problem(404, "NOT_FOUND", "Finding not found")

    if str(finding["owner_id"]) != str(user["id"]):
        raise Problem(404, "NOT_FOUND", "Finding not found")

    reviews = get_finding_reviews(conn, finding_id=finding_id)
    return envelope(request, reviews)

