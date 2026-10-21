"""Synthetic persistence test in a disposable database; never an Android execution claim."""
import base64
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sandbox.runner.protocol import signature

BASE = "http://127.0.0.1:4176"
SHARED = "phase04-smoke-shared-key-only-000000000000"
LEASE_KEY = "phase04-smoke-lease-key-only-000000000000"
RUNNER = "phase04-artifact-test"


def docker(*args, input=None):
    done = subprocess.run(["docker", *args], cwd=ROOT, input=input, text=True, capture_output=True)
    if done.returncode:
        raise RuntimeError(done.stderr[:800])
    return done.stdout.strip()


def compose(*args):
    return docker("compose", "--env-file", ".env", "-f", "infra/compose.yaml", *args)


def test_exec(container, *args, input=None):
    prefix = ("exec", "-i", container) if input is not None else ("exec", container)
    return docker(*prefix, "sh", "-ec", 'export DATABASE_URL="${DATABASE_URL%/*}/$GARUD_TEST_DB"; exec "$@"',
                  "runner", *args, input=input)


def request(method, path, payload=None, *, token=None, signed=False, lease=None):
    body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if signed:
        stamp, nonce = str(int(time.time())), secrets.token_hex(16)
        headers.update({"X-Runner-ID": RUNNER, "X-Runner-Timestamp": stamp, "X-Runner-Nonce": nonce,
                        "X-Runner-Signature": signature(SHARED, method, path, stamp, nonce, body or b"")})
    if lease:
        headers["X-Runner-Lease"] = lease
    req = urllib.request.Request(BASE + path, body, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as response:
        raw = response.read()
        return response.status, raw if response.headers.get_content_type() != "application/json" else json.loads(raw)["data"]


def apk_fixture(marker):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("AndroidManifest.xml", f"<manifest test='{marker}'/>".encode())
        archive.writestr("classes.dex", b"dex\n035\0synthetic")
    return stream.getvalue()


def main():
    suffix = secrets.token_hex(4)
    database, container = f"garud_p04_artifact_{suffix}", f"garud-p04-artifact-{suffix}"
    objects = []
    created_db = created_container = False
    try:
        compose("exec", "-T", "postgres", "createdb", "-U", "garud", database)
        created_db = True
        migration = "import os,sys; from alembic.config import Config; from alembic import command; os.environ['DATABASE_URL']=os.environ['DATABASE_URL'].rsplit('/',1)[0]+'/'+sys.argv[1]; command.upgrade(Config('db/alembic.ini'),'head')"
        compose("exec", "-T", "api", "python", "-c", migration, database)
        command = "export DATABASE_URL=\"${DATABASE_URL%/*}/$GARUD_TEST_DB\"; exec uvicorn api.app.main:app --host 0.0.0.0 --port 8000"
        compose("run", "-d", "--no-deps", "--name", container, "-p", "127.0.0.1:4176:8000",
                "-e", "RUNNER_ENABLED=true", "-e", f"RUNNER_SHARED_KEY={SHARED}",
                "-e", f"RUNNER_LEASE_KEY={LEASE_KEY}", "-e", f"GARUD_TEST_DB={database}",
                "api", "sh", "-ec", command)
        created_container = True
        docker("network", "connect", "infra_public-edge", container)
        for _ in range(30):
            try:
                if request("GET", "/ready")[0] == 200:
                    break
            except (urllib.error.URLError, urllib.error.HTTPError, ConnectionError):
                time.sleep(1)
        else:
            raise RuntimeError("Disposable API did not become ready")
        email, password = f"phase04-artifact-{suffix}@example.com", secrets.token_urlsafe(24)
        test_exec(container, "python", "-m", "api.app.auth.bootstrap", email, "--stdin-password", input=password + "\n")
        token = request("POST", "/api/v1/auth/login", {"email": email, "password": password})[1]["access_token"]
        boundary = "garud" + suffix
        multipart = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nArtifact test\r\n"
                     f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.apk\"\r\n"
                     "Content-Type: application/vnd.android.package-archive\r\n\r\n").encode() + apk_fixture(suffix) + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(BASE + "/api/v1/apks", multipart, method="POST", headers={
            "Authorization": "Bearer " + token, "Content-Type": f"multipart/form-data; boundary={boundary}"})
        with urllib.request.urlopen(req, timeout=30) as response:
            created = json.load(response)["data"]
        sample_hash = created["sha256"]
        objects.append(f"sha256/{sample_hash[:2]}/{sample_hash}.apk.enc")
        run, case, sample, investigation = (created[key] for key in ("analysis_run_id", "case_id", "sample_id", "investigation_id"))
        profile_hash = hashlib.sha256((ROOT / "sandbox/profiles/default.json").read_bytes()).hexdigest()
        insertion = """import sys
from uuid import uuid4,UUID
from api.app.db import connection,utcnow
with connection() as db:
 now=utcnow(); job=uuid4(); run,case,sample=map(UUID,sys.argv[1:4])
 db.execute("INSERT INTO dynamic_jobs (id,run_id,case_id,sample_id,status,profile_sha256,created_at,updated_at) VALUES (%s,%s,%s,%s,'pending',%s,%s,%s)",(job,run,case,sample,sys.argv[4],now,now))
 db.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'dynamic','pending',0,'not_run',%s,%s)",(uuid4(),run,now,now))
 print(job)
"""
        job = test_exec(container, "python", "-c", insertion, run, case, sample, profile_hash)
        lease = request("POST", "/api/v1/internal/runner/lease", {"profile_sha256": profile_hash,
                        "kvm_available": True, "isolation_verified": True}, signed=True)[1]
        assert str(lease["job_id"]) == job
        profile = lease["profile"]
        trace = {"schema_version": "1.0.0", "sample_id": sample, "analysis_run_id": run, "case_id": case,
                 "status": "partial", "reason": "Synthetic protocol test; no APK execution",
                 "environment": {"profile_sha256": profile_hash, "runner_id": RUNNER, "package_name": None,
                                 "android_api": profile["android_api"], "abi": profile["abi"]},
                 "coverage": {name: "unavailable" for name in profile["required_telemetry"] + profile["optional_telemetry"]},
                 "install_status": "not_run", "launch_status": "not_run",
                 "gaps": ["Synthetic protocol test; no APK execution"], "tool_versions": {"test_client": "1.0"}, "events": []}
        raw = json.dumps(trace, separators=(",", ":")).encode()
        digest = hashlib.sha256(raw).hexdigest()
        state, saved = request("POST", f"/api/v1/internal/runner/{job}/artifacts", {"lease_token": lease["lease_token"],
                               "artifacts": {"runtime_trace": {"sha256": digest, "data_base64": base64.b64encode(raw).decode()}}}, signed=True)
        assert state == 201 and saved["status"] == "partial" and len(saved["evidence_ids"]) == 1
        objects.append(f"runs/{run}/runtime_trace/{digest}.enc")
        view = request("GET", f"/api/v1/investigations/{investigation}/timeline", token=token)[1]
        assert view["status"] == "partial" and view["events"] == [] and view["network"] == []
        assert "PCAP unavailable" in view["gaps"]
        evidence_id = saved["evidence_ids"][0]
        binary_request = urllib.request.Request(BASE + f"/api/v1/evidence/{evidence_id}/download",
                                                headers={"Authorization": "Bearer " + token})
        with urllib.request.urlopen(binary_request, timeout=30) as response:
            downloaded = response.read()
            assert response.status == 200 and downloaded == raw and hashlib.sha256(downloaded).hexdigest() == digest
        print("PASS disposable DB runtime artifact, schema, encrypted round trip and explicit empty coverage; synthetic only")
    finally:
        try:
            if objects and created_container:
                cleanup = ('mc alias set local http://minio:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null\n'
                           + '\n'.join(f'mc rm --force --versions local/garud-quarantine/{item}' for item in objects))
                compose("run", "--rm", "--no-deps", "--entrypoint", "/bin/sh", "minio-init", "-ec", cleanup)
        finally:
            try:
                if created_container:
                    docker("rm", "-f", container)
            finally:
                if created_db:
                    compose("exec", "-T", "postgres", "dropdb", "-U", "garud", database)


if __name__ == "__main__":
    main()
