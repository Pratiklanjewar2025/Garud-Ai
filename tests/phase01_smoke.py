"""Run after core Compose is healthy: python tests/phase01_smoke.py [authorized.apk]."""
import hashlib
import io
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

BASE = "http://127.0.0.1:4173"
ROOT = Path(__file__).resolve().parents[1]


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def request(method, path, *, token=None, body=None, content_type=None, headers=None):
    all_headers = {"X-Request-ID": secrets.token_hex(16), **(headers or {})}
    if token:
        all_headers["Authorization"] = "Bearer " + token
    if content_type:
        all_headers["Content-Type"] = content_type
    req = urllib.request.Request(BASE + path, data=body, headers=all_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            raw = response.read()
            return response.status, json.loads(raw) if response.headers.get_content_type() in ("application/json", "application/problem+json") else raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"code": "NON_JSON_RESPONSE", "message": raw[:120].decode(errors="replace")}


def json_request(method, path, body, token=None, headers=None):
    return request(method, path, token=token, body=json.dumps(body).encode(), content_type="application/json", headers=headers)


def upload(raw, filename, token, key=None):
    boundary = "garud" + secrets.token_hex(12)
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nSmoke case\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/vnd.android.package-archive\r\n\r\n").encode() + raw + f"\r\n--{boundary}--\r\n".encode()
    return request("POST", "/api/v1/apks", token=token, body=body, content_type=f"multipart/form-data; boundary={boundary}",
                   headers={"Idempotency-Key": key} if key else None)


def fixture(entries=None):
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in (entries or [("AndroidManifest.xml", b"<manifest/>",), ("classes.dex", b"dex\n035\0synthetic")]):
            archive.writestr(name, data)
    return target.getvalue()


def account():
    email = f"phase01-{secrets.token_hex(6)}@example.com"
    password = secrets.token_urlsafe(24)
    command = ["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api", "python", "-m", "api.app.auth.bootstrap", email, "--stdin-password"]
    done = subprocess.run(command, input=password + "\n", text=True, capture_output=True, cwd=ROOT)
    check(done.returncode == 0, "investigator account bootstrap")
    status, body = json_request("POST", "/api/v1/auth/login", {"email": email, "password": password})
    check(status == 200, f"investigator login ({status}, {body.get('code')}, {body.get('details')})")
    return body["data"]


def compose_action(action, service):
    done = subprocess.run(["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", action, service],
                          cwd=ROOT, capture_output=True, text=True)
    check(done.returncode == 0, f"Compose {action} {service}")


def db_scalar(sql, identifier=None):
    code = """import sys
from uuid import UUID
from api.app.db import connection
with connection() as conn:
 value=conn.execute(sys.argv[1],(UUID(sys.argv[2]),) if len(sys.argv)>2 else ()).fetchone()
 print(next(iter(value.values())))
"""
    command = ["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api", "python", "-c", code, sql]
    if identifier:
        command.append(str(identifier))
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    check(done.returncode == 0, "database scalar query")
    return done.stdout.strip()


def main():
    check(request("GET", "/ready")[0] == 200, "core readiness")
    check(db_scalar("SELECT version_num FROM alembic_version") in ("0006_runtime", "0007_digital_twin", "0008_intelligence_and_reports", "0009_malware_dna_and_memory", "0010_rag_and_multi_agent", "0011_campaign_and_risk", "0012_forensic_chain_and_coverage", "0013_threat_feeds_and_memory", "0014_investigation_comparisons"), "database migration at head")
    check(db_scalar("SELECT count(*) FROM pg_extension WHERE extname='vector'") == "1", "pgvector extension active")
    first, second = account(), account()
    a, b = first["access_token"], second["access_token"]
    check(request("GET", "/api/v1/auth/me", token=a)[0] == 200, "authenticated profile")
    case_key = secrets.token_hex(16)
    created = json_request("POST", "/api/v1/cases", {"title": "Case idempotency check"}, a, {"Idempotency-Key": case_key})
    same_case = json_request("POST", "/api/v1/cases", {"title": "Case idempotency check"}, a, {"Idempotency-Key": case_key})
    check(created[0] == same_case[0] == 201 and created[1]["data"]["id"] == same_case[1]["data"]["id"], "case creation idempotency")
    check(json_request("POST", "/api/v1/cases", {"title": "Other case"}, a, {"Idempotency-Key": case_key})[0] == 409, "case idempotency conflict rejected")
    check(upload(fixture(), "test.apk", None)[0] == 401, "unauthorized upload denied")
    check(upload(b"MZnotanapk", "renamed.apk", a)[0] == 422, "renamed non APK rejected")
    check(upload(fixture([("AndroidManifest.xml", b"x"), ("classes.dex", b"x"), ("../escape", b"x")]), "traversal.apk", a)[0] == 422, "archive traversal rejected")
    bomb = fixture([("AndroidManifest.xml", b"x"), ("classes.dex", b"0" * 2_000_000)])
    check(upload(bomb, "bomb.apk", a)[0] == 422, "archive expansion bomb rejected")
    raw = fixture()
    status, body = upload(raw, "synthetic.apk", a)
    check(status == 202, "synthetic APK accepted")
    result = body["data"]
    check(result["sha256"] == hashlib.sha256(raw).hexdigest(), "SHA-256 matches bytes")
    inv = result["investigation_id"]
    for _ in range(30):
        status, body = request("GET", f"/api/v1/investigations/{inv}", token=a)
        if status == 200 and body["data"]["status"] in ("partial", "failed"):
            break
        time.sleep(2)
    check(status == 200 and body["data"]["status"] == "partial", "background intake reached partial coverage")
    status, body = request("GET", f"/api/v1/investigations/{inv}/evidence", token=a)
    check(status == 200 and any(e["kind"] == "apk_intake" for e in body["data"]), "canonical intake evidence persisted")
    item = next(e for e in body["data"] if e["kind"] == "apk_intake")
    check("object_key" not in item and item["validation_result"] == "verified", "public evidence scoped and verified")
    schema = json.loads((ROOT / "contracts/schemas/Evidence.json").read_text())
    code = """import json,sys
from uuid import UUID
from api.app.db import connection
with connection() as conn:
 row=conn.execute('SELECT schema_version,id,case_id,run_id,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at FROM evidence_artifacts WHERE id=%s',(UUID(sys.argv[1]),)).fetchone()
 print(json.dumps({k:(str(v) if isinstance(v,UUID) else v.isoformat() if hasattr(v,'isoformat') else v) for k,v in row.items()}))
"""
    canonical = subprocess.run(["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "api", "python", "-c", code, item["id"]],
                               cwd=ROOT, capture_output=True, text=True)
    check(canonical.returncode == 0, "read canonical evidence")
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(json.loads(canonical.stdout))
    check(True, "persisted evidence matches versioned schema")
    status, downloaded = request("GET", f"/api/v1/evidence/{item['id']}/download", token=a)
    check(status == 200 and downloaded == raw, "encrypted object round trip")
    check(int(db_scalar("SELECT count(*) FROM audit_events WHERE case_id=%s", result["case_id"])) >= 4, "case audit events persisted")
    check(db_scalar("SELECT count(*) FROM outbox_events WHERE run_id=%s AND event_type='intake.queued' AND published_at IS NOT NULL", result["analysis_run_id"]) == "1", "durable queue event published")
    run_id = result["analysis_run_id"]
    replay_command = ["docker", "compose", "--env-file", ".env", "-f", "infra/compose.yaml", "exec", "-T", "worker", "python", "-c",
                      f"from workers.tasks.intake import process_intake; print(process_intake.apply(args=['{run_id}']).get())"]
    replay = subprocess.run(replay_command, text=True, capture_output=True, cwd=ROOT)
    check(replay.returncode == 0 and "already-finished" in replay.stdout, "duplicate worker task is idempotent")
    check(request("GET", f"/api/v1/evidence/{item['id']}/download", token=b)[0] == 404, "cross user evidence denied")
    check(request("GET", f"/api/v1/investigations/{inv}", token=b)[0] == 404, "cross user investigation denied")
    status, again = upload(raw, "duplicate.apk", a)
    check(status == 202 and again["data"]["sample_id"] == result["sample_id"] and again["data"]["case_id"] != result["case_id"], "dedup preserves separate case custody")
    upload_key = secrets.token_hex(16)
    replayed = upload(raw, "synthetic.apk", a, upload_key)
    repeated = upload(raw, "synthetic.apk", a, upload_key)
    check(replayed[0] == repeated[0] == 202 and replayed[1]["data"]["investigation_id"] == repeated[1]["data"]["investigation_id"], "upload idempotency replays same case")
    other = fixture([("AndroidManifest.xml", b"<manifest id='other'/>"), ("classes.dex", b"dex\n035\0other")])
    check(upload(other, "other.apk", a, upload_key)[0] == 409, "upload idempotency conflict rejected")
    key = secrets.token_hex(16)
    path = "/api/v1/investigations"
    payload = {"case_id": result["case_id"], "sample_id": result["sample_id"]}
    first_run = json_request("POST", path, payload, a, {"Idempotency-Key": key})
    repeat = json_request("POST", path, payload, a, {"Idempotency-Key": key})
    check(first_run[0] == repeat[0] == 202 and first_run[1]["data"]["id"] == repeat[1]["data"]["id"], "idempotent run creation")
    check(request("GET", "/api/v1/investigations?limit=1", token=a)[0] == 200, "investigation pagination")
    check(request("GET", f"/api/v1/investigations/{inv}/findings", token=a)[1]["data"] == [], "no fabricated findings")
    event_request = urllib.request.Request(BASE + f"/api/v1/investigations/{inv}/events", headers={"Authorization": "Bearer " + a, "Accept": "text/event-stream"})
    with urllib.request.urlopen(event_request, timeout=10) as stream:
        lines = [stream.readline().decode() for _ in range(4)]
    check(any(line.startswith("data: ") and '"stage": "intake"' in line for line in lines), "scoped SSE progress emitted")
    compose_action("stop", "beat")
    try:
        cancel_status, pending = json_request("POST", "/api/v1/investigations", payload, a, {"Idempotency-Key": secrets.token_hex(16)})
        check(cancel_status == 202, "cancellable run queued")
        cancel_id = pending["data"]["id"]
        check(request("POST", f"/api/v1/investigations/{cancel_id}/cancel", token=a)[0] == 200, "queued run cancelled")
    finally:
        compose_action("start", "beat")
    time.sleep(4)
    state, current = request("GET", f"/api/v1/investigations/{cancel_id}", token=a)
    check(state == 200 and current["data"]["status"] == "cancelled", "cancelled run stays cancelled after queue dispatch")
    status, rotated = json_request("POST", "/api/v1/auth/refresh", {"refresh_token": first["refresh_token"]})
    check(status == 200, "refresh rotation")
    check(request("GET", "/api/v1/auth/me", token=a)[0] == 401, "old access token revoked")
    check(json_request("POST", "/api/v1/auth/refresh", {"refresh_token": first["refresh_token"]})[0] == 401, "old refresh token revoked")
    new_token = rotated["data"]["access_token"]
    check(request("POST", "/api/v1/auth/logout", token=new_token)[0] == 200, "logout")
    check(request("GET", "/api/v1/auth/me", token=new_token)[0] == 401, "logout revokes session")
    if len(sys.argv) > 1:
        path = Path(sys.argv[1]); raw = path.read_bytes()
        real_status, real_body = upload(raw, path.name, b)
        check(real_status == 202, f"authorized real APK smoke upload ({real_status}, {real_body.get('code') if isinstance(real_body, dict) else ''}, {real_body.get('message') if isinstance(real_body, dict) else ''})")
        real_id = real_body["data"]["investigation_id"]
        for _ in range(30):
            state, progress = request("GET", f"/api/v1/investigations/{real_id}", token=b)
            if state == 200 and progress["data"]["status"] in ("partial", "failed"):
                break
            time.sleep(2)
        check(state == 200 and progress["data"]["status"] == "partial", "real APK intake completed without executing it")
        state, evidence_body = request("GET", f"/api/v1/investigations/{real_id}/evidence", token=b)
        intake_item = next(e for e in evidence_body["data"] if e["kind"] == "apk_intake")
        check(state == 200 and intake_item["sha256"] == hashlib.sha256(raw).hexdigest(), "real APK evidence hash verified")
        real_evidence_id = intake_item["id"]
        compose_action("restart", "api")
        for _ in range(15):
            try:
                if request("GET", "/ready")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(2)
        check(request("GET", "/ready")[0] == 200, "API ready after restart")
        status, persisted = request("GET", f"/api/v1/evidence/{real_evidence_id}/download", token=b)
        check(status == 200 and persisted == raw, "database and encrypted APK persist after API restart")
    print("Phase 01 integration smoke passed")


if __name__ == "__main__":
    main()
