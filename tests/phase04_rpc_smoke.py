"""Signed API orchestration test against a localhost-only, test-key API container.

This leases an existing *test* case and kills it before execution. It never sends
runtime findings or claims an APK was launched. Start the ephemeral API as documented
in docs/phase-04-verification.md before invoking this script.
"""
import hashlib
import base64
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sandbox.runner.protocol import signature

BASE = "http://127.0.0.1:4175"
SHARED = "phase04-smoke-shared-key-only-000000000000"
RUNNER = "phase04-smoke-client"


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message, flush=True)


def call(method, path, payload=None, *, lease=None, valid=True, nonce=None):
    body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else b""
    stamp, nonce = str(int(time.time())), nonce or secrets.token_hex(16)
    headers = {"X-Runner-ID": RUNNER, "X-Runner-Timestamp": stamp, "X-Runner-Nonce": nonce,
               "X-Runner-Signature": signature(SHARED if valid else "bad-key", method, path, stamp, nonce, body)}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if lease:
        headers["X-Runner-Lease"] = lease
    request = urllib.request.Request(BASE + path, body if method == "POST" else None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read()
            return response.status, raw if method == "GET" else json.loads(raw)["data"]
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def fixture_job(profile_hash):
    script = """import json,sys
from uuid import uuid4
from api.app.db import connection,utcnow
from psycopg.types.json import Jsonb
with connection() as db:
 row=db.execute("SELECT r.id,r.case_id,r.sample_id FROM analysis_runs r JOIN cases c ON c.id=r.case_id JOIN analysis_stage_runs s ON s.run_id=r.id AND s.stage='code' WHERE c.title='Smoke case' AND s.state IN ('completed','partial') AND NOT EXISTS (SELECT 1 FROM dynamic_jobs d WHERE d.run_id=r.id) ORDER BY r.created_at DESC LIMIT 1").fetchone()
 if not row: raise RuntimeError('No completed Phase 03 smoke case available')
 job=uuid4(); now=utcnow()
 db.execute("INSERT INTO dynamic_jobs (id,run_id,case_id,sample_id,status,profile_sha256,created_at,updated_at) VALUES (%s,%s,%s,%s,'pending',%s,%s,%s)",(job,row['id'],row['case_id'],row['sample_id'],sys.argv[1],now,now))
 db.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'dynamic','pending',0,'not_run',%s,%s)",(uuid4(),row['id'],now,now))
 print(json.dumps({'job_id':str(job),'run_id':str(row['id'])}))
"""
    result = subprocess.run(["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api",
                             "python", "-c", script, profile_hash], cwd=ROOT, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError("Could not create test-only lease job: " + result.stderr[:300])
    return json.loads(result.stdout)


def main():
    profile_hash = hashlib.sha256((ROOT / "sandbox/profiles/default.json").read_bytes()).hexdigest()
    path = "/api/v1/internal/runner/lease"
    payload = {"profile_sha256": profile_hash, "kvm_available": True, "isolation_verified": True}
    check(call("POST", path, payload, valid=False)[0] == 401, "bad runner signature denied")
    replay_nonce = secrets.token_hex(16)
    denied = {**payload, "isolation_verified": False}
    check(call("POST", path, denied, nonce=replay_nonce)[0] == 409, "failed isolation assertion denied")
    check(call("POST", path, denied, nonce=replay_nonce)[0] == 401, "runner nonce replay denied")
    fixture = fixture_job(profile_hash)
    state, leased = call("POST", path, payload)
    check(state == 200 and leased["status"] == "leased" and str(leased["job_id"]) == fixture["job_id"], "signed lease scopes test job")
    lease = leased["lease_token"]
    sample_path = f"/api/v1/internal/runner/{fixture['job_id']}/sample"
    state, apk = call("GET", sample_path, lease=lease)
    check(state == 200 and hashlib.sha256(apk).hexdigest() == leased["sample_sha256"], "leased APK download matches stored hash")
    check(call("GET", sample_path, lease="bad-lease")[0] == 401, "wrong lease denied")
    heartbeat_path = f"/api/v1/internal/runner/{fixture['job_id']}/heartbeat"
    state, progress = call("POST", heartbeat_path, {"lease_token": lease})
    check(state == 200 and not progress["kill"] and progress["lease_token"], "heartbeat renews lease")
    artifact_path = f"/api/v1/internal/runner/{fixture['job_id']}/artifacts"
    malformed = b"not a runtime trace"
    state, result = call("POST", artifact_path, {"lease_token": progress["lease_token"], "artifacts": {
        "runtime_trace": {"sha256": hashlib.sha256(malformed).hexdigest(),
                          "data_base64": base64.b64encode(malformed).decode()}}})
    check(state == 422 and result.get("code") == "RUNTIME_SCHEMA_INVALID", f"invalid runtime evidence rejected ({state}, {result.get('code')})")
    state, killed = call("POST", heartbeat_path, {"lease_token": progress["lease_token"], "kill": True})
    check(state == 200 and killed["kill"], "kill switch moves job to partial")
    check(call("GET", sample_path, lease=progress["lease_token"])[0] == 409, "terminated lease cannot read sample")
    print("PASS Phase 04 signed RPC smoke; simulated client only, no APK execution or runtime findings")


if __name__ == "__main__":
    main()
