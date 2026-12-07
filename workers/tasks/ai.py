"""Celery task for executing asynchronous Multi-Agent Cybersecurity Investigations."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

try:
    from psycopg.types.json import Jsonb
except ImportError:
    class Jsonb:  # type: ignore
        def __init__(self, data: Any):
            self.data = data

from ai.agents.graph import execute_multi_agent_investigation
from api.app.db import connection, event, utcnow
from workers.celery_app import app


@app.task(name="garud.ai_investigation", bind=True, max_retries=2, default_retry_delay=10)
def process_ai_investigation(self, run_id: str):
    """Execute multi-agent cybersecurity investigation: planning, RAG retrieval, threat attribution,

    campaign correlation, and grounded claim generation.
    """
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute(
            """
            SELECT r.*, i.status AS investigation_status, i.id AS investigation_id, s.sha256 AS sample_sha256
            FROM analysis_runs r
            JOIN investigations i ON i.id = r.investigation_id
            JOIN apk_samples s ON s.id = r.sample_id
            WHERE r.id = %s
            FOR UPDATE OF r, i;
            """,
            (run_uuid,),
        ).fetchone()

        if not run or run["investigation_status"] == "cancelled":
            return "cancelled-or-missing"

        stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='ai_investigation'", (run_uuid,)).fetchone()
        if stage and stage["state"] == "completed":
            return "already-finished"
        if stage and stage["state"] == "running" and self.request.retries == 0:
            return "already-running"

        now = utcnow()
        conn.execute(
            """
            INSERT INTO analysis_stage_runs (
                id, run_id, stage, state, retry_no, coverage_status, created_at, updated_at
            ) VALUES (%s, %s, 'ai_investigation', 'running', 0, 'partial', %s, %s)
            ON CONFLICT (run_id, stage, retry_no)
            DO UPDATE SET state='running', updated_at=EXCLUDED.updated_at;
            """,
            (uuid4(), run_uuid, now, now),
        )
        event(
            conn,
            run["case_id"],
            run_uuid,
            "ai_investigation",
            "running",
            payload={"note": "Multi-agent cybersecurity investigation started"},
        )
        conn.commit()

        # Run multi-agent investigation workflow
        ai_result = execute_multi_agent_investigation(
            conn=conn,
            investigation_id=run["investigation_id"],
            case_id=run["case_id"],
            run_id=run_uuid,
            sample_sha256=run["sample_sha256"],
        )

        now = utcnow()
        ai_id = UUID(ai_result["id"])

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
                run["investigation_id"],
                run["case_id"],
                run_uuid,
                ai_result["status"],
                Jsonb(ai_result["orchestrator_plan"]),
                Jsonb(ai_result["claims"]),
                Jsonb(ai_result["threat_attribution"]),
                Jsonb(ai_result["campaign_correlation"]),
                Jsonb(ai_result["rag_citations"]),
                Jsonb(ai_result["model_provenance"]),
                now,
                now,
            ),
        )

        conn.execute(
            """
            UPDATE analysis_stage_runs
            SET state='completed', coverage_status='complete', updated_at=%s
            WHERE run_id=%s AND stage='ai_investigation' AND retry_no=0;
            """,
            (now, run_uuid),
        )
        event(
            conn,
            run["case_id"],
            run_uuid,
            "ai_investigation",
            "completed",
            payload={
                "threat_actor": ai_result["threat_attribution"].get("threat_actor"),
                "confidence_level": ai_result["threat_attribution"].get("confidence_level"),
                "claims_count": len(ai_result["claims"]),
            },
        )

        # Queue campaign correlation & explainable risk
        conn.execute(
            """
            INSERT INTO analysis_stage_runs (
                id, run_id, stage, state, retry_no, coverage_status, created_at, updated_at
            ) VALUES (%s, %s, 'correlation', 'pending', 0, 'not_run', %s, %s)
            ON CONFLICT (run_id, stage, retry_no) DO NOTHING;
            """,
            (uuid4(), run_uuid, now, now),
        )
        event(conn, run["case_id"], run_uuid, "correlation", "pending", "correlation.queued")
        conn.commit()

    try:
        from workers.tasks.correlate import process_correlation
        process_correlation.apply_async(args=[str(run_uuid)], task_id=f"correlate-{run_uuid}")
    except Exception:
        pass

    return "completed"

