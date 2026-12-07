"""Durable, idempotent intake. Does not execute or scan APK code."""
import hashlib
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from api.app.db import connection, event, utcnow
from api.app.storage.objects import read_decrypted
from workers.celery_app import app

@app.task(name="garud.dispatch")
def dispatch():
    with connection() as conn:
        event_types = [
            "intake.queued",
            "dynamic.queued",
            "static.queued",
            "code.queued",
            "enrichment.queued",
            "dna.queued",
            "ai_investigation.queued",
            "correlation.queued",
            "report.queued",
        ]
        rows = conn.execute(
            "SELECT id,run_id,event_type FROM outbox_events WHERE event_type = ANY(%s) AND published_at IS NULL ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED",
            (event_types,),
        ).fetchall()
        for row in rows:
            etype = row["event_type"]
            rid = str(row["run_id"])
            dispatched = False
            try:
                if etype == "intake.queued":
                    process_intake.apply_async(args=[rid], task_id=f"intake-{rid}")
                    dispatched = True
                elif etype == "dynamic.queued":
                    process_dynamic.apply_async(args=[rid], task_id=f"dynamic-{rid}")
                    dispatched = True
                elif etype == "static.queued":
                    process_static.apply_async(args=[rid], task_id=f"static-{rid}")
                    dispatched = True
                elif etype == "code.queued":
                    process_code.apply_async(args=[rid], task_id=f"code-{rid}")
                    dispatched = True
                elif etype == "enrichment.queued":
                    process_enrichment.apply_async(args=[rid], task_id=f"enrich-{rid}")
                    dispatched = True
                elif etype == "dna.queued":
                    process_dna.apply_async(args=[rid], task_id=f"dna-{rid}")
                    dispatched = True
                elif etype == "ai_investigation.queued":
                    process_ai_investigation.apply_async(args=[rid], task_id=f"ai-{rid}")
                    dispatched = True
                elif etype == "correlation.queued":
                    process_correlation.apply_async(args=[rid], task_id=f"correlate-{rid}")
                    dispatched = True
                elif etype == "report.queued":
                    process_report_generation.apply_async(args=[rid], task_id=f"report-{rid}")
                    dispatched = True
            except Exception:
                dispatched = False
            if dispatched:
                conn.execute("UPDATE outbox_events SET published_at=%s WHERE id=%s", (utcnow(), row["id"]))
    return len(rows)


@app.task(name="garud.intake", bind=True, max_retries=3, default_retry_delay=5)
def process_intake(self, run_id: str):
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute("SELECT r.*,i.status AS investigation_status,s.sha256,s.object_key,s.size FROM analysis_runs r JOIN investigations i ON i.id=r.investigation_id JOIN apk_samples s ON s.id=r.sample_id WHERE r.id=%s FOR UPDATE OF r,i", (run_uuid,)).fetchone()
        if not run or run["status"] in ("completed", "partial", "skipped") or run["investigation_status"] == "cancelled":
            return "already-finished"
        now = utcnow()
        conn.execute("UPDATE analysis_runs SET status='running',started_at=COALESCE(started_at,%s),updated_at=%s WHERE id=%s", (now, now, run_uuid))
        conn.execute("UPDATE investigations SET status='intake',updated_at=%s WHERE id=%s AND status='queued'", (now, run["investigation_id"]))
        conn.execute("UPDATE analysis_stage_runs SET state='running',updated_at=%s WHERE run_id=%s AND stage='intake' AND state='pending'", (now, run_uuid))
        event(conn, run["case_id"], run_uuid, "intake", "running")
    try:
        raw = read_decrypted(run["object_key"], run["sha256"], run["size"])
    except Exception as exc:
        if self.request.retries < self.max_retries:
            raise self.retry(exc=exc, countdown=5 * (2 ** self.request.retries))
        with connection() as conn:
            now = utcnow()
            conn.execute("UPDATE analysis_runs SET status='failed',ended_at=%s,updated_at=%s WHERE id=%s AND status='running'", (now, now, run_uuid))
            conn.execute("UPDATE investigations SET status='failed',coverage_status='unknown',updated_at=%s WHERE id=%s AND status='intake'", (now, run["investigation_id"]))
            conn.execute("UPDATE analysis_stage_runs SET state='failed',error_code='ARTIFACT_UNAVAILABLE',coverage_status='unknown',updated_at=%s WHERE run_id=%s AND stage='intake'", (now, run_uuid))
            event(conn, run["case_id"], run_uuid, "intake", "failed", payload={"code": "ARTIFACT_UNAVAILABLE"})
        return "failed"
    with connection() as conn:
        current = conn.execute("SELECT i.status FROM investigations i WHERE i.id=%s FOR UPDATE", (run["investigation_id"],)).fetchone()
        if current["status"] == "cancelled":
            return "cancelled"
        now, evidence_id = utcnow(), uuid4()
        conn.execute("INSERT INTO evidence_artifacts (id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0','apk_intake','static',%s,%s,'application/vnd.android.package-archive',%s,'garud-intake','1.0.0',%s,NULL,'verified',%s,%s) ON CONFLICT (run_id,kind) DO NOTHING",
                     (evidence_id, run["case_id"], run_uuid, run["sha256"], len(raw), run["object_key"], Jsonb({"sample_id": str(run["sample_id"])}), now, now))
        conn.execute("UPDATE analysis_stage_runs SET state='completed',coverage_status='complete',updated_at=%s WHERE run_id=%s AND stage='intake'", (now, run_uuid))
        # First start the dynamic analysis agent in the pipeline
        conn.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'dynamic','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO NOTHING", (uuid4(), run_uuid, now, now))
        conn.execute("UPDATE investigations SET status='dynamic',coverage_status='partial',updated_at=%s WHERE id=%s", (now, run["investigation_id"]))
        event(conn, run["case_id"], run_uuid, "intake", "completed", payload={"sha256": run["sha256"]})
        event(conn, run["case_id"], run_uuid, "dynamic", "pending", "dynamic.queued")
    try:
        from workers.tasks.dynamic import process_dynamic
        process_dynamic.apply_async(args=[str(run_uuid)], task_id=f"dynamic-{run_uuid}")
    except Exception:
        pass
    return "dynamic-queued"


from workers.tasks.dynamic import dynamic_watchdog, process_dynamic  # noqa: E402 - register on the shared Celery app
from workers.tasks.static import process_static  # noqa: E402 - register on the shared Celery app
from workers.tasks.code import process_code  # noqa: E402 - register on the shared Celery app
from workers.tasks.explore import process_exploration  # noqa: E402 - register on the shared Celery app
from workers.tasks.enrich import process_enrichment, process_report_generation  # noqa: E402 - register on the shared Celery app
from workers.tasks.dna import process_dna  # noqa: E402 - register on the shared Celery app
from workers.tasks.ai import process_ai_investigation  # noqa: E402 - register on the shared Celery app
from workers.tasks.correlate import process_correlation  # noqa: E402 - register on the shared Celery app
from workers.tasks.forensics import process_replay_request  # noqa: E402 - register on the shared Celery app
from workers.tasks.feeds import sync_threat_feeds_task  # noqa: E402 - register on the shared Celery app
