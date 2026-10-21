"""Isolated runner gateway. Core containers never install or execute an APK."""
import hashlib
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import Response
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field
from redis import Redis

from analysis.dynamic.events import logcat_events
from analysis.dynamic.network import parse_pcap
from analysis.dynamic.artifacts import ArtifactError, KINDS, decode_artifacts
from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, event, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope, owned_investigation
from api.app.storage.objects import read_decrypted, upload_artifact
from sandbox.runner import protocol

router = APIRouter(prefix="/api/v1", tags=["runtime"])
ROOT = Path(__file__).resolve().parents[3]
PROFILE_PATH = ROOT / "sandbox/profiles/default.json"
SCHEMA_PATH = ROOT / "contracts/schemas/RuntimeProfile.json"


def profile():
    raw = PROFILE_PATH.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def unavailable():
    if not protocol.enabled():
        raise Problem(503, "RUNNER_UNAVAILABLE", "Isolated Linux/KVM runner is not configured", retryable=False)


async def runner_auth(request: Request, x_runner_id: str = Header(""), x_runner_timestamp: str = Header(""),
                      x_runner_nonce: str = Header(""), x_runner_signature: str = Header("")):
    unavailable()
    if not x_runner_id or len(x_runner_id) > 80 or not protocol.verify(
        os.environ["RUNNER_SHARED_KEY"], request.method, request.url.path, x_runner_timestamp,
        x_runner_nonce, await request.body(), x_runner_signature):
        raise Problem(401, "RUNNER_AUTH_FAILED", "Runner authentication failed")
    cache = Redis.from_url(os.environ["REDIS_URL"])
    if not cache.set(f"runner-nonce:{x_runner_id}:{x_runner_nonce}", "1", nx=True, ex=120):
        raise Problem(401, "RUNNER_REPLAY", "Runner request replayed")
    return x_runner_id


def scoped_lease(token, job, runner_id):
    try:
        claims = protocol.read_lease(os.environ["RUNNER_LEASE_KEY"], token, str(job["id"]), runner_id)
    except Exception:
        raise Problem(401, "LEASE_INVALID", "Runner lease invalid or expired")
    if str(job["run_id"]) != claims["run_id"] or job["profile_sha256"] != claims["profile_sha256"] or job["runner_id"] != runner_id:
        raise Problem(403, "LEASE_SCOPE", "Runner lease scope mismatch")
    if not job["lease_expires_at"] or job["lease_expires_at"] < utcnow() or job["status"] not in ("leased", "running"):
        raise Problem(409, "LEASE_EXPIRED", "Runner lease is no longer active")
    return claims


class LeaseRequest(BaseModel):
    profile_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    kvm_available: bool
    isolation_verified: bool


@router.post("/internal/runner/lease")
def lease(body: LeaseRequest, request: Request, runner_id=Depends(runner_auth), conn=Depends(get_db)):
    configured, digest = profile()
    if body.profile_sha256 != digest or not body.kvm_available or not body.isolation_verified:
        raise Problem(409, "RUNNER_PROFILE_MISMATCH", "Runner profile or isolation check failed")
    job = conn.execute("SELECT * FROM dynamic_jobs WHERE status='pending' AND profile_sha256=%s ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED", (digest,)).fetchone()
    if not job:
        return envelope(request, {"status": "idle"})
    sample_row = conn.execute("SELECT package_name,sha256 FROM apk_samples WHERE id=%s", (job["sample_id"],)).fetchone()
    now = utcnow()
    expires = now + timedelta(seconds=90)
    deadline = now + timedelta(seconds=configured["max_runtime_seconds"] + 120)
    conn.execute("UPDATE dynamic_jobs SET status='leased',runner_id=%s,lease_expires_at=%s,heartbeat_at=%s,deadline_at=%s,attempt=attempt+1,updated_at=%s WHERE id=%s",
                 (runner_id, expires, now, deadline, now, job["id"]))
    conn.execute("UPDATE analysis_stage_runs SET state='running',updated_at=%s WHERE run_id=%s AND stage='dynamic'", (now, job["run_id"]))
    event(conn, job["case_id"], job["run_id"], "dynamic", "running", payload={"runner_id": runner_id})
    token = protocol.issue_lease(os.environ["RUNNER_LEASE_KEY"], str(job["id"]), str(job["run_id"]), runner_id, digest)
    return envelope(request, {"status": "leased", "job_id": job["id"], "run_id": job["run_id"],
                              "sample_id": job["sample_id"], "case_id": job["case_id"], "profile": configured,
                              "profile_sha256": digest, "sample_sha256": sample_row["sha256"],
                              "package_name": sample_row["package_name"], "lease_token": token, "heartbeat_seconds": 20})


@router.get("/internal/runner/{job_id}/sample")
def sample(job_id: UUID, request: Request, x_runner_lease: str = Header(""), runner_id=Depends(runner_auth), conn=Depends(get_db)):
    job = conn.execute("SELECT * FROM dynamic_jobs WHERE id=%s", (job_id,)).fetchone()
    if not job:
        raise Problem(404, "NOT_FOUND", "Runner job not found")
    scoped_lease(x_runner_lease, job, runner_id)
    item = conn.execute("SELECT sha256,object_key,size FROM apk_samples WHERE id=%s", (job["sample_id"],)).fetchone()
    raw = read_decrypted(item["object_key"], item["sha256"], item["size"])
    return Response(raw, media_type="application/vnd.android.package-archive",
                    headers={"X-Content-SHA256": item["sha256"], "Cache-Control": "no-store"})


class Heartbeat(BaseModel):
    lease_token: str = Field(min_length=20, max_length=2048)
    kill: bool = False


@router.post("/internal/runner/{job_id}/heartbeat")
def heartbeat(job_id: UUID, body: Heartbeat, request: Request, runner_id=Depends(runner_auth), conn=Depends(get_db)):
    job = conn.execute("SELECT * FROM dynamic_jobs WHERE id=%s FOR UPDATE", (job_id,)).fetchone()
    if not job:
        raise Problem(404, "NOT_FOUND", "Runner job not found")
    scoped_lease(body.lease_token, job, runner_id)
    now = utcnow()
    if body.kill or now > job["deadline_at"]:
        conn.execute("UPDATE dynamic_jobs SET status='partial',reason='Kill switch or deadline reached',updated_at=%s WHERE id=%s", (now, job_id))
        conn.execute("UPDATE analysis_stage_runs SET state='partial',coverage_status='partial',updated_at=%s WHERE run_id=%s AND stage='dynamic'", (now, job["run_id"]))
        event(conn, job["case_id"], job["run_id"], "dynamic", "partial", payload={"reason": "Kill switch or deadline reached"})
        return envelope(request, {"kill": True})
    expires = now + timedelta(seconds=90)
    conn.execute("UPDATE dynamic_jobs SET status='running',heartbeat_at=%s,lease_expires_at=%s,updated_at=%s WHERE id=%s", (now, expires, now, job_id))
    token = protocol.issue_lease(os.environ["RUNNER_LEASE_KEY"], str(job_id), str(job["run_id"]), runner_id, job["profile_sha256"])
    return envelope(request, {"kill": False, "lease_token": token, "deadline_at": job["deadline_at"]})


class ArtifactInput(BaseModel):
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    data_base64: str


class ArtifactUpload(BaseModel):
    lease_token: str = Field(min_length=20, max_length=2048)
    artifacts: dict[str, ArtifactInput]


@router.post("/internal/runner/{job_id}/artifacts", status_code=201)
def artifacts(job_id: UUID, body: ArtifactUpload, request: Request, runner_id=Depends(runner_auth), conn=Depends(get_db)):
    job = conn.execute("SELECT * FROM dynamic_jobs WHERE id=%s FOR UPDATE", (job_id,)).fetchone()
    if not job:
        raise Problem(404, "NOT_FOUND", "Runner job not found")
    scoped_lease(body.lease_token, job, runner_id)
    if conn.execute("SELECT 1 FROM runtime_results WHERE run_id=%s", (job["run_id"],)).fetchone():
        raise Problem(409, "ALREADY_COMPLETED", "Runtime result already stored")
    sample_row = conn.execute("SELECT package_name FROM apk_samples WHERE id=%s", (job["sample_id"],)).fetchone()
    try:
        raw = decode_artifacts(body.artifacts)
    except ArtifactError as exc:
        raise Problem(422, exc.code, str(exc))
    try:
        trace = json.loads(raw["runtime_trace"])
        items = trace.pop("events")
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(trace)
    except (ValueError, KeyError, TypeError, AttributeError, ValidationError):
        raise Problem(422, "RUNTIME_SCHEMA_INVALID", "Runtime profile failed validation")
    if (trace["analysis_run_id"] != str(job["run_id"]) or trace["case_id"] != str(job["case_id"])
            or trace["sample_id"] != str(job["sample_id"]) or trace["environment"].get("profile_sha256") != job["profile_sha256"]
            or trace["environment"].get("runner_id") != runner_id
            or trace["environment"].get("package_name") != sample_row["package_name"]
            or trace["environment"].get("android_api") != profile()[0]["android_api"]
            or trace["environment"].get("abi") != profile()[0]["abi"]):
        raise Problem(422, "RUNTIME_SCOPE_INVALID", "Runtime profile scope mismatch")
    configured, _ = profile()
    expected_sources = set(configured["required_telemetry"] + configured["optional_telemetry"])
    if (not isinstance(items, list) or len(items) > 500 or set(trace["coverage"]) != expected_sources
            or trace["status"] == "completed" and (trace["gaps"] or trace["install_status"] != "succeeded"
                or trace["launch_status"] != "succeeded"
                or any(value != "observed" for value in trace["coverage"].values()))
            or trace["status"] != "completed" and not trace["gaps"]):
        raise Problem(422, "RUNTIME_COVERAGE_INVALID", "Runtime status and coverage disagree")
    normalized = []
    for item in items:
        if (not isinstance(item, dict) or item.get("event_type") not in ("install", "launch", "process", "file_change", "api_trace")
                or item.get("source") not in ("adb", "instrumentation") or not isinstance(item.get("payload"), dict)
                or len(json.dumps(item)) > 3000):
            raise Problem(422, "RUNTIME_EVENT_INVALID", "Runtime event invalid")
        try:
            observed = datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
            if observed.tzinfo is None or abs((utcnow() - observed).total_seconds()) > 900:
                raise ValueError("Timestamp outside lease window")
        except (KeyError, AttributeError, TypeError, ValueError):
            raise Problem(422, "RUNTIME_EVENT_INVALID", "Runtime timestamp invalid")
        normalized.append(item)
    if trace["launch_status"] == "succeeded" and not any(x["event_type"] == "launch" and x["payload"].get("status") == "succeeded" for x in normalized):
        raise Problem(422, "RUNTIME_COVERAGE_INVALID", "Launch status has no trace event")
    if (trace["coverage"]["screenshot"] == "observed" and "runtime_screenshot" not in raw
            or trace["coverage"]["logcat"] == "observed" and "runtime_logcat" not in raw
            or trace["coverage"]["network"] == "observed" and "runtime_pcap" not in raw
            or trace["coverage"]["process"] == "observed" and not any(x["event_type"] == "process" for x in normalized)):
        raise Problem(422, "RUNTIME_COVERAGE_INVALID", "Observed source has no matching artifact")
    if "runtime_screenshot" in raw and not raw["runtime_screenshot"].startswith(b"\x89PNG\r\n\x1a\n"):
        raise Problem(422, "ARTIFACT_INVALID", "Screenshot is not PNG")
    if "runtime_logcat" in raw:
        normalized += logcat_events(raw["runtime_logcat"], utcnow().year, trace["environment"].get("package_name", ""))
    network, network_gaps = parse_pcap(raw["runtime_pcap"]) if "runtime_pcap" in raw else ([], ["PCAP unavailable"])
    if network_gaps and trace["status"] == "completed":
        raise Problem(422, "RUNTIME_COVERAGE_INVALID", "PCAP gaps require partial status")
    now = utcnow()
    evidence = {}
    for kind, blob in raw.items():
        key, digest = upload_artifact(blob, str(job["run_id"]), kind)
        evidence[kind] = uuid4()
        conn.execute("INSERT INTO evidence_artifacts (id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,'observed',%s,%s,%s,%s,'garud-runner','1.0.0',%s,NULL,'verified',%s,%s)",
                     (evidence[kind], job["case_id"], job["run_id"], kind, digest, len(blob), KINDS[kind][0], key, Jsonb({"runner_id": runner_id, "profile_sha256": job["profile_sha256"]}), now, now))
    for item in normalized[:500]:
        source_kind = "runtime_logcat" if item["source"] == "adb-logcat" else "runtime_trace"
        if source_kind not in evidence:
            continue
        conn.execute("INSERT INTO behavior_events (id,case_id,run_id,event_type,observed_at,source,payload,evidence_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                     (uuid4(), job["case_id"], job["run_id"], item["event_type"], item["timestamp"], item["source"], Jsonb(item["payload"]), evidence[source_kind]))
    for item in network:
        conn.execute("INSERT INTO network_observations (id,case_id,run_id,observed_at,protocol,destination_ip,destination_port,dns_name,http_metadata,evidence_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                     (uuid4(), job["case_id"], job["run_id"], item["timestamp"], item["protocol"], item["destination_ip"], item["destination_port"], item["dns_name"], Jsonb(item["http_metadata"]), evidence["runtime_pcap"]))
    observations = []
    if trace["launch_status"] == "succeeded":
        observations.append(("APP_LAUNCH_OBSERVED", "App launch observed in emulator", "The isolated runner recorded an app process after launch.",
                             ["Emulator execution does not establish behavior on a real device."], [evidence["runtime_trace"]]))
    if network:
        observations.append(("SANDBOX_NETWORK_TRAFFIC", "Sandbox network traffic observed", "The dedicated emulator capture interface recorded network packets.",
                             ["Destination metadata may include Android background services; attribution to the app is unconfirmed.", "TLS payload was not decrypted."], [evidence["runtime_pcap"]]))
    for rule_id, title, explanation, limitations, refs in observations:
        finding_id = uuid4()
        conn.execute("INSERT INTO findings (id,case_id,run_id,schema_version,rule_id,title,observation_kind,status,severity,confidence,tool_version,explanation,limitations,source_locator,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,'observed','supported','info',0.9,'garud-runner/1.0.0',%s,%s,%s,%s,%s)",
                     (finding_id, job["case_id"], job["run_id"], rule_id, title, explanation, Jsonb(limitations), Jsonb({"runner_id": runner_id}), now, now))
        for ref in refs:
            conn.execute("INSERT INTO finding_evidence (finding_id,evidence_id,relevance) VALUES (%s,%s,1)", (finding_id, ref))
    conn.execute("INSERT INTO runtime_results (run_id,case_id,sample_id,schema_version,status,reason,environment,coverage,install_status,launch_status,gaps,tool_versions,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                 (job["run_id"], job["case_id"], job["sample_id"], trace["status"], trace["reason"], Jsonb(trace["environment"]), Jsonb(trace["coverage"]), trace["install_status"], trace["launch_status"], Jsonb(trace["gaps"] + network_gaps), Jsonb(trace["tool_versions"]), now, now))
    conn.execute("UPDATE dynamic_jobs SET status=%s,reason=%s,updated_at=%s WHERE id=%s", (trace["status"], trace["reason"], now, job_id))
    conn.execute("UPDATE analysis_stage_runs SET state=%s,coverage_status=%s,updated_at=%s WHERE run_id=%s AND stage='dynamic'", (trace["status"], "partial" if trace["status"] != "completed" else "complete", now, job["run_id"]))
    conn.execute("UPDATE analysis_runs SET sandbox_profile=%s,updated_at=%s WHERE id=%s", (job["profile_sha256"], now, job["run_id"]))
    event(conn, job["case_id"], job["run_id"], "dynamic", trace["status"], payload={"event_count": len(normalized), "network_count": len(network)})
    return envelope(request, {"status": trace["status"], "evidence_ids": list(evidence.values())})


@router.post("/investigations/{investigation_id}/dynamic", status_code=202)
def queue_dynamic(investigation_id: UUID, request: Request, idempotency_key: str | None = Header(None),
                  user=Depends(current_user), conn=Depends(get_db)):
    rate_limit(f"dynamic:{user['id']}", 5, 3600)
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key required")
    row = owned_investigation(conn, user["id"], investigation_id)
    unavailable()
    prior = conn.execute("SELECT * FROM dynamic_jobs WHERE run_id=%s", (row["latest_run_id"],)).fetchone()
    if prior:
        return envelope(request, {"job_id": prior["id"], "status": prior["status"]})
    code = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='code'", (row["latest_run_id"],)).fetchone()
    if row["status"] == "cancelled" or not code or code["state"] not in ("completed", "partial"):
        raise Problem(409, "STATE_CONFLICT", "Completed code inspection required before runtime analysis")
    _, digest = profile()
    now, job_id = utcnow(), uuid4()
    conn.execute("INSERT INTO dynamic_jobs (id,run_id,case_id,sample_id,status,profile_sha256,created_at,updated_at) VALUES (%s,%s,%s,%s,'pending',%s,%s,%s)",
                 (job_id, row["latest_run_id"], row["case_id"], row["sample_id"], digest, now, now))
    conn.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'dynamic','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO NOTHING",
                 (uuid4(), row["latest_run_id"], now, now))
    event(conn, row["case_id"], row["latest_run_id"], "dynamic", "pending")
    audit(conn, user["id"], row["case_id"], "dynamic.queue", "analysis_run", row["latest_run_id"])
    return envelope(request, {"job_id": job_id, "status": "pending"})


@router.get("/investigations/{investigation_id}/timeline")
def timeline(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    result = conn.execute("SELECT * FROM runtime_results WHERE run_id=%s", (row["latest_run_id"],)).fetchone()
    job = conn.execute("SELECT status,reason FROM dynamic_jobs WHERE run_id=%s", (row["latest_run_id"],)).fetchone()
    events = conn.execute("SELECT * FROM behavior_events WHERE run_id=%s ORDER BY observed_at LIMIT 500", (row["latest_run_id"],)).fetchall()
    network = conn.execute("SELECT * FROM network_observations WHERE run_id=%s ORDER BY observed_at LIMIT 1000", (row["latest_run_id"],)).fetchall()
    return envelope(request, {"schema_version": "1.0.0", "status": result["status"] if result else job["status"] if job else "unsupported",
                              "runner_available": protocol.enabled(),
                              "reason": result["reason"] if result else job["reason"] if job else "Isolated Linux/KVM runner is not configured" if not protocol.enabled() else "Runtime analysis has not been queued",
                              "coverage": result["coverage"] if result else {}, "gaps": result["gaps"] if result else [job["reason"]] if job and job["reason"] else [],
                              "install_status": result["install_status"] if result else "not_run", "launch_status": result["launch_status"] if result else "not_run",
                              "events": [{"schema_version": "1.0.0", "id": x["id"], "case_id": x["case_id"], "run_id": x["run_id"], "event_type": x["event_type"], "timestamp": x["observed_at"], "source": x["source"], "observation_kind": "observed", "payload": x["payload"], "evidence_ids": [x["evidence_id"]]} for x in events],
                              "network": [{"schema_version": "1.0.0", "id": x["id"], "case_id": x["case_id"], "run_id": x["run_id"], "timestamp": x["observed_at"], "protocol": x["protocol"], "destination_ip": x["destination_ip"], "destination_port": x["destination_port"], "dns_name": x["dns_name"], "http_metadata": x["http_metadata"], "evidence_ids": [x["evidence_id"]]} for x in network]})
