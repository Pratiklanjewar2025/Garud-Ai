"""Exercise real DB watchdog transitions on test-owned cases only; no APK execution."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE = """from datetime import timedelta
from uuid import uuid4
from api.app.db import connection,utcnow
from workers.tasks.dynamic import dynamic_watchdog
with connection() as db:
 rows=db.execute("SELECT r.id,r.case_id,r.sample_id FROM analysis_runs r JOIN cases c ON c.id=r.case_id JOIN analysis_stage_runs s ON s.run_id=r.id AND s.stage='code' WHERE c.title='Smoke case' AND s.state IN ('completed','partial') AND NOT EXISTS (SELECT 1 FROM dynamic_jobs d WHERE d.run_id=r.id) ORDER BY r.created_at DESC LIMIT 2").fetchall()
 if len(rows)!=2: raise RuntimeError('Two completed test cases required')
 ids=[]; now=utcnow()
 for row,status in zip(rows,('pending','leased')):
  job=uuid4(); ids.append(job)
  db.execute("INSERT INTO dynamic_jobs (id,run_id,case_id,sample_id,status,profile_sha256,runner_id,lease_expires_at,deadline_at,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(job,row['id'],row['case_id'],row['sample_id'],status,'0'*64,'smoke' if status=='leased' else None,now-timedelta(minutes=1) if status=='leased' else None,now+timedelta(minutes=5) if status=='leased' else None,now-timedelta(minutes=16),now))
  db.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'dynamic',%s,0,'not_run',%s,%s)",(uuid4(),row['id'],status if status=='pending' else 'running',now,now))
dynamic_watchdog()
with connection() as db:
 states=[db.execute('SELECT status,reason FROM dynamic_jobs WHERE id=%s',(job,)).fetchone() for job in ids]
 assert states[0]['status']=='unsupported' and 'No isolated runner' in states[0]['reason'],states
 assert states[1]['status']=='partial' and 'heartbeat' in states[1]['reason'],states
 assert not db.execute('SELECT 1 FROM runtime_results WHERE run_id IN (SELECT run_id FROM dynamic_jobs WHERE id=ANY(%s))',(ids,)).fetchone()
print('PASS pending runner timeout and active lease expiry become explicit gaps; no runtime findings')
"""


def main():
    command = ["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api", "python", "-c", CODE]
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr[:1000])
    print(result.stdout.strip())


if __name__ == "__main__":
    main()
