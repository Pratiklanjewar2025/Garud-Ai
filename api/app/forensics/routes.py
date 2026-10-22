"""FastAPI routes for Phase 10 Forensic Chain of Custody, Differential Runs, Coverage Matrix, and Replay Manifests."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, Header, Query, Request, UploadFile
from pydantic import BaseModel, Field

from analysis.coverage.matrix import compute_coverage_matrix
from analysis.differential.compare import compare_analysis_profiles
from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope, owned_investigation
from evidence.custody import (
    record_custody_event,
    synthesize_investigation_custody,
    verify_custody_chain,
)
from evidence.export_verify import verify_export_package
from workers.tasks.forensics import process_replay_request

router = APIRouter(prefix="/api/v1", tags=["forensic_chain_and_coverage"])


class ReplayInput(BaseModel):
    emulator_image: str = Field(default="android-30-google-apis-x86_64")
    analysis_profile: str = Field(default="deep_interaction_v1")
    ruleset_version: str = Field(default="ruleset-2026.10")
    seed: int = Field(default=42, ge=0)
    actions: List[Dict[str, Any]] = Field(default_factory=list)
    report_generation_inputs: Dict[str, Any] = Field(default_factory=dict)


@router.get("/investigations/{investigation_id}/custody")
def get_custody_chain(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve the append-only cryptographic chain of custody for an investigation."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"custody:{user['id']}", 60, 60)

    chain = synthesize_investigation_custody(
        conn=conn,
        investigation_id=investigation_id,
        actor_id=user["id"],
    )

    audit(
        conn,
        actor_id=user["id"],
        case_id=row["case_id"],
        action="view_custody_chain",
        resource_type="investigation",
        resource_id=investigation_id,
        metadata={"chain_status": chain["chain_status"], "events_count": len(chain["custody_events"])},
    )

    return envelope(request, chain)


@router.get("/investigations/{investigation_id}/differential")
def get_differential_run(
    investigation_id: UUID,
    request: Request,
    comparison_profile: str = Query("static_vs_dynamic", description="Comparison profile type"),
    run_b_id: Optional[UUID] = Query(None, description="Optional second run ID for side-by-side comparison"),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve differential profile run comparison, highlighting normalized differences and evasion."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"diff:{user['id']}", 60, 60)

    run_a_id = row["latest_run_id"]
    if not run_a_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active analysis run")

    diff = compare_analysis_profiles(
        conn=conn,
        investigation_id=investigation_id,
        case_id=row["case_id"],
        run_a_id=run_a_id,
        run_b_id=run_b_id,
        comparison_profile=comparison_profile,
    )

    return envelope(request, diff)


@router.get("/investigations/{investigation_id}/coverage")
def get_coverage_matrix(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Retrieve forensic coverage matrix, denominator calculation, blind spots, and recommended next tests."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"coverage:{user['id']}", 60, 60)

    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active analysis run")

    matrix = compute_coverage_matrix(
        conn=conn,
        investigation_id=investigation_id,
        case_id=row["case_id"],
        run_id=run_id,
    )

    return envelope(request, matrix)


@router.post("/investigations/{investigation_id}/replay-request", status_code=202)
def request_evidence_replay(
    investigation_id: UUID,
    body: ReplayInput,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Record an evidence replay manifest capturing execution parameters, dispatching background validation."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"replay:{user['id']}", 20, 60)

    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active analysis run")

    sample = conn.execute(
        "SELECT sha256 FROM apk_samples WHERE id = %s",
        (row["sample_id"],),
    ).fetchone()
    apk_sha = sample["sha256"] if sample else "0" * 64

    manifest_id = uuid4()
    now = utcnow()

    conn.execute(
        """
        INSERT INTO replay_manifests (
            id, investigation_id, case_id, run_id,
            apk_sha256, emulator_image, analysis_profile,
            ruleset_version, seed, actions,
            report_generation_inputs, status, reproducible,
            deviations, created_at
        ) VALUES (
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s,
            %s, %s
        )
        """,
        (
            manifest_id,
            investigation_id,
            row["case_id"],
            run_id,
            apk_sha,
            body.emulator_image,
            body.analysis_profile,
            body.ruleset_version,
            body.seed,
            json.dumps(body.actions),
            json.dumps(body.report_generation_inputs),
            "queued",
            False,
            json.dumps([]),
            now,
        ),
    )

    # Record custody event for replay request
    record_custody_event(
        conn=conn,
        case_id=row["case_id"],
        investigation_id=investigation_id,
        actor_id=user["id"],
        action="replay_manifest_created",
        before_hash="",
        after_hash=str(manifest_id),
        occurred_at=now,
    )

    audit(
        conn,
        actor_id=user["id"],
        case_id=row["case_id"],
        action="create_replay_manifest",
        resource_type="replay_manifest",
        resource_id=manifest_id,
        metadata={"analysis_profile": body.analysis_profile, "seed": body.seed},
    )
    conn.commit()

    # Dispatch Celery worker task
    task_id = f"replay-{manifest_id}"
    try:
        task = process_replay_request.apply_async(
            args=[str(investigation_id), str(manifest_id)],
            task_id=task_id,
        )
        task_id = str(task.id)
    except Exception:
        # Fallback if queue is unavailable
        task_id = f"replay-{manifest_id}"

    manifest_data = {
        "manifest_id": str(manifest_id),
        "investigation_id": str(investigation_id),
        "case_id": str(row["case_id"]),
        "run_id": str(run_id),
        "apk_sha256": apk_sha,
        "emulator_image": body.emulator_image,
        "analysis_profile": body.analysis_profile,
        "ruleset_version": body.ruleset_version,
        "seed": body.seed,
        "recorded_actions_count": len(body.actions),
        "actions": body.actions,
        "report_generation_inputs": body.report_generation_inputs,
        "status": "queued",
        "reproducible": False,
        "deviations": [],
        "task_id": task_id,
        "created_at": now.isoformat(),
    }

    return envelope(request, manifest_data)


@router.post("/evidence/verify-export")
async def verify_export(
    request: Request,
    package: Optional[UploadFile] = File(None),
    user=Depends(current_user),
):
    """Verify cryptographic integrity of an exported evidence bundle, detecting any tampering."""
    rate_limit(f"verify_export:{user['id']}", 30, 60)

    if package:
        raw_bytes = await package.read()
        result = verify_export_package(raw_bytes)
    else:
        try:
            body = await request.json()
            result = verify_export_package(body)
        except Exception:
            raise Problem(400, "INVALID_INPUT", "Must provide multipart ZIP file or JSON manifest body")

    return envelope(request, result)


@router.post("/investigations/{investigation_id}/custody/verify-export")
async def verify_investigation_export(
    investigation_id: UUID,
    request: Request,
    package: Optional[UploadFile] = File(None),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    """Verify an export package against a specific investigation's sample hash."""
    row = owned_investigation(conn, user["id"], investigation_id)
    rate_limit(f"verify_export:{user['id']}", 30, 60)

    sample = conn.execute(
        "SELECT sha256 FROM apk_samples WHERE id = %s",
        (row["sample_id"],),
    ).fetchone()
    expected_sample_sha = sample["sha256"] if sample else None

    if package:
        raw_bytes = await package.read()
        result = verify_export_package(raw_bytes, expected_sample_sha256=expected_sample_sha)
    else:
        try:
            body = await request.json()
            result = verify_export_package(body, expected_sample_sha256=expected_sample_sha)
        except Exception:
            raise Problem(400, "INVALID_INPUT", "Must provide multipart ZIP file or JSON manifest body")

    return envelope(request, result)
