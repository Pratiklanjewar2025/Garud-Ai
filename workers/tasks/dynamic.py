"""Only supervises remote leases; never installs or executes an APK."""
from datetime import timedelta

from api.app.db import connection, event, utcnow
from workers.celery_app import app


@app.task(name="garud.dynamic_watchdog")
def dynamic_watchdog():
    now = utcnow()
    expired = 0
    with connection() as conn:
        pending = conn.execute("SELECT * FROM dynamic_jobs WHERE status='pending' AND created_at < %s FOR UPDATE SKIP LOCKED",
                               (now - timedelta(minutes=15),)).fetchall()
        for job in pending:
            reason = "No isolated runner accepted the job within 15 minutes"
            conn.execute("UPDATE dynamic_jobs SET status='unsupported',reason=%s,updated_at=%s WHERE id=%s", (reason, now, job["id"]))
            conn.execute("UPDATE analysis_stage_runs SET state='unsupported',coverage_status='not_run',error_code='RUNNER_UNAVAILABLE',updated_at=%s WHERE run_id=%s AND stage='dynamic'", (now, job["run_id"]))
            event(conn, job["case_id"], job["run_id"], "dynamic", "unsupported", payload={"reason": reason})
            expired += 1
        jobs = conn.execute("SELECT * FROM dynamic_jobs WHERE status IN ('leased','running') AND (lease_expires_at < %s OR deadline_at < %s) FOR UPDATE SKIP LOCKED", (now, now)).fetchall()
        for job in jobs:
            # A lease failure has unknown execution coverage; no observed events are invented.
            conn.execute("UPDATE dynamic_jobs SET status='partial',reason='Runner heartbeat or deadline expired',updated_at=%s WHERE id=%s", (now, job["id"]))
            conn.execute("UPDATE analysis_stage_runs SET state='partial',coverage_status='partial',error_code='RUNNER_TIMEOUT',updated_at=%s WHERE run_id=%s AND stage='dynamic'", (now, job["run_id"]))
            event(conn, job["case_id"], job["run_id"], "dynamic", "partial", payload={"reason": "Runner heartbeat or deadline expired"})
            expired += 1
    return expired
