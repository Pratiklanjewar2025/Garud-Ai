"""Celery task for Phase 09 Campaign Correlation and Explainable Risk Assessment."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict
from uuid import UUID, uuid4

try:
    from psycopg.types.json import Jsonb
except ImportError:
    class Jsonb:  # type: ignore
        def __init__(self, data: Any):
            self.data = data

from analysis.risk.engine import calculate_investigation_risk
from api.app.db import connection, event, utcnow
from intelligence.graph.clusters import cluster_investigations_and_rank_campaigns
from intelligence.graph.relations import extract_investigation_graph_relations
from workers.celery_app import app


@app.task(name="garud.correlate", bind=True, max_retries=2, default_retry_delay=10)
def process_correlation(self, run_id: str) -> Dict[str, Any]:
    """Execute graph relation extraction, campaign clustering, and explainable risk scoring."""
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
            return {"status": "cancelled-or-missing"}

        stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='correlation'", (run_uuid,)).fetchone()
        if stage and stage["state"] == "completed":
            return {"status": "already-finished"}
        if stage and stage["state"] == "running" and self.request.retries == 0:
            return {"status": "already-running"}

        now = utcnow()
        conn.execute(
            """
            INSERT INTO analysis_stage_runs (
                id, run_id, stage, state, retry_no, coverage_status, created_at, updated_at
            ) VALUES (%s, %s, 'correlation', 'running', 0, 'partial', %s, %s)
            ON CONFLICT (run_id, stage, retry_no)
            DO UPDATE SET state='running', updated_at=EXCLUDED.updated_at;
            """,
            (uuid4(), run_uuid, now, now),
        )
        investigation_id = run["investigation_id"]
        case_id = run["case_id"]

        event(
            conn,
            case_id,
            run_uuid,
            "correlation",
            "running",
            payload={"note": "Graph relation projection and campaign correlation started"},
        )
        conn.commit()

        # 1. Multi-entity graph projections & exfiltration hypothesis
        nodes, edges, exfil = extract_investigation_graph_relations(
            conn=conn,
            investigation_id=investigation_id,
            case_id=case_id,
            run_id=run_uuid,
        )

        # 2. Multi-evidence weighted campaign clustering and ranking
        campaign_clusters = cluster_investigations_and_rank_campaigns(
            conn=conn,
            target_investigation_id=investigation_id,
        )

        # 3. Deterministic explainable risk and completeness scoring
        risk_result = calculate_investigation_risk(
            conn=conn,
            investigation_id=investigation_id,
            case_id=case_id,
            run_id=run_uuid,
        )

        # 4. Mark stage completed
        now = utcnow()
        conn.execute(
            """
            UPDATE analysis_stage_runs
            SET state='completed', coverage_status='complete', updated_at=%s
            WHERE run_id=%s AND stage='correlation' AND retry_no=0;
            """,
            (now, run_uuid),
        )
        event(
            conn,
            case_id,
            run_uuid,
            "correlation",
            "completed",
            payload={
                "risk_score": risk_result.risk_score,
                "severity": risk_result.severity,
                "completeness_score": risk_result.completeness_score,
                "campaigns_count": len(campaign_clusters),
                "graph_edges_count": len(edges),
            },
        )

        # 5. Queue and trigger report generation
        conn.execute(
            """
            INSERT INTO analysis_stage_runs (
                id, run_id, stage, state, retry_no, coverage_status, created_at, updated_at
            ) VALUES (%s, %s, 'report', 'pending', 0, 'not_run', %s, %s)
            ON CONFLICT (run_id, stage, retry_no) DO NOTHING;
            """,
            (uuid4(), run_uuid, now, now),
        )
        event(conn, case_id, run_uuid, "report", "pending", "report.queued")
        conn.commit()

    try:
        from workers.tasks.enrich import process_report_generation
        process_report_generation.apply_async(args=[str(run_uuid)], task_id=f"report-{run_uuid}")
    except Exception:
        pass

    return {
        "status": "completed",
        "investigation_id": str(investigation_id),
        "run_id": str(run_uuid),
        "risk_score": risk_result.risk_score,
        "severity": risk_result.severity,
        "completeness_score": risk_result.completeness_score,
        "campaigns_detected": len(campaign_clusters),
        "graph_edges": len(edges),
    }

