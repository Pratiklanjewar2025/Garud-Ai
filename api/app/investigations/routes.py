import hashlib
import io
import json
import time
from datetime import datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, Form, Header, Request, UploadFile
from fastapi.responses import StreamingResponse
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, event, get_db, utcnow
from api.app.errors import Problem
from api.app.storage.apk import receive_apk
from api.app.storage.objects import read_decrypted, upload_encrypted

router = APIRouter(prefix="/api/v1", tags=["investigations"])


def envelope(request, data, **meta):
    return {"data": data, "meta": {"trace_id": request.state.trace_id, **meta}}


def as_investigation(row):
    return {"schema_version": "1.0.0", **{key: row[key] for key in ("id", "case_id", "sample_id", "latest_run_id", "status", "coverage_status", "created_at", "updated_at")}}


def owned_case(conn, user_id, case_id):
    row = conn.execute("SELECT * FROM cases WHERE id=%s AND owner_id=%s", (case_id, user_id)).fetchone()
    if not row:
        raise Problem(404, "NOT_FOUND", "Case not found")
    return row


def owned_investigation(conn, user_id, investigation_id):
    row = conn.execute("SELECT i.* FROM investigations i JOIN cases c ON c.id=i.case_id WHERE i.id=%s AND c.owner_id=%s",
                       (investigation_id, user_id)).fetchone()
    if not row:
        raise Problem(404, "NOT_FOUND", "Investigation not found")
    return row


def create_run(conn, user_id, case_id, sample_id, trace_id):
    now, inv_id, run_id = utcnow(), uuid4(), uuid4()
    conn.execute("INSERT INTO investigations (id,case_id,sample_id,latest_run_id,status,coverage_status,created_at,updated_at) VALUES (%s,%s,%s,NULL,'queued','not_run',%s,%s)",
                 (inv_id, case_id, sample_id, now, now))
    conn.execute("INSERT INTO analysis_runs (id,case_id,sample_id,investigation_id,analyzer_profile,tool_versions,sandbox_profile,trace_id,status,created_at,updated_at) VALUES (%s,%s,%s,%s,'intake-static-v1',%s,NULL,%s,'pending',%s,%s)",
                 (run_id, case_id, sample_id, inv_id, Jsonb({"garud_intake": "1.0.0"}), trace_id, now, now))
    conn.execute("UPDATE investigations SET latest_run_id=%s WHERE id=%s", (run_id, inv_id))
    conn.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'intake','pending',0,'not_run',%s,%s)",
                 (uuid4(), run_id, now, now))
    event(conn, case_id, run_id, "intake", "pending", "intake.queued", {"investigation_id": str(inv_id)})
    audit(conn, user_id, case_id, "investigation.create", "investigation", inv_id, {"run_id": str(run_id)})
    return inv_id, run_id


class CaseInput(BaseModel):
    title: str = Field(min_length=1, max_length=200)


@router.post("/cases", status_code=201)
def create_case(body: CaseInput, request: Request, idempotency_key: str | None = Header(None),
                user=Depends(current_user), conn=Depends(get_db)):
    rate_limit(f"case:{user['id']}", 30)
    if idempotency_key:
        if len(idempotency_key) > 128:
            raise Problem(422, "INVALID_SCHEMA", "Idempotency key is too long")
        request_hash = hashlib.sha256(body.title.encode()).hexdigest()
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (f"{user['id']}:case.create:{idempotency_key}",))
        prior = conn.execute("SELECT request_hash,response_json FROM idempotency_records WHERE owner_id=%s AND scope='case.create' AND key=%s", (user["id"], idempotency_key)).fetchone()
        if prior:
            if prior["request_hash"] != request_hash:
                raise Problem(409, "IDEMPOTENCY_CONFLICT", "Idempotency key was used for another case")
            return envelope(request, prior["response_json"])
    now, case_id = utcnow(), uuid4()
    case_no = f"GARUD-{now:%Y%m%d}-{str(case_id)[:8].upper()}"
    conn.execute("INSERT INTO cases (id,owner_id,case_no,title,status,created_at,updated_at) VALUES (%s,%s,%s,%s,'open',%s,%s)",
                 (case_id, user["id"], case_no, body.title, now, now))
    audit(conn, user["id"], case_id, "case.create", "case", case_id)
    data = {"id": str(case_id), "case_no": case_no, "title": body.title}
    if idempotency_key:
        conn.execute("INSERT INTO idempotency_records (id,owner_id,scope,key,request_hash,response_json,status_code,created_at) VALUES (%s,%s,'case.create',%s,%s,%s,201,%s)",
                     (uuid4(), user["id"], idempotency_key, request_hash, Jsonb(data), utcnow()))
    return envelope(request, data)


@router.get("/cases")
def cases(request: Request, cursor: datetime | None = None, limit: int = 20, user=Depends(current_user), conn=Depends(get_db)):
    if not 1 <= limit <= 100:
        raise Problem(422, "INVALID_SCHEMA", "Limit must be between 1 and 100")
    rows = conn.execute("SELECT id,case_no,title,status,created_at FROM cases WHERE owner_id=%s AND (%s::timestamptz IS NULL OR created_at < %s) ORDER BY created_at DESC LIMIT %s",
                        (user["id"], cursor, cursor, limit + 1)).fetchall()
    return envelope(request, rows[:limit], cursor=rows[limit - 1]["created_at"].isoformat() if len(rows) > limit else None)


@router.post("/apks", status_code=202)
def upload_apk(request: Request, file: UploadFile = File(...), case_id: UUID | None = Form(None),
               title: str = Form("APK intake"), idempotency_key: str | None = Header(None),
               user=Depends(current_user), conn=Depends(get_db)):
    rate_limit(f"upload:{user['id']}", 12, 3600)
    if len(title) > 200 or not title.strip():
        raise Problem(422, "INVALID_SCHEMA", "Case title is invalid")
    if case_id:
        owned_case(conn, user["id"], case_id)
    apk = receive_apk(file)
    try:
        if idempotency_key:
            if len(idempotency_key) > 128:
                raise Problem(422, "INVALID_SCHEMA", "Idempotency key is too long")
            request_hash = hashlib.sha256(f"{case_id}:{title}:{apk.sha256}".encode()).hexdigest()
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"{user['id']}:apk.upload:{idempotency_key}",))
            prior = conn.execute("SELECT request_hash,response_json FROM idempotency_records WHERE owner_id=%s AND scope='apk.upload' AND key=%s",
                                 (user["id"], idempotency_key)).fetchone()
            if prior:
                if prior["request_hash"] != request_hash:
                    raise Problem(409, "IDEMPOTENCY_CONFLICT", "Idempotency key was used for another upload")
                return envelope(request, prior["response_json"])
        # Advisory lock keeps object creation and sample metadata single-writer per digest.
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (apk.sha256,))
        sample = conn.execute("SELECT id,object_key FROM apk_samples WHERE sha256=%s", (apk.sha256,)).fetchone()
        if sample:
            sample_id = sample["id"]
        else:
            key = upload_encrypted(apk.path, apk.sha256)
            sample_id, now = uuid4(), utcnow()
            conn.execute("INSERT INTO apk_samples (id,sha256,sha1,md5,object_key,size,created_at,updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                         (sample_id, apk.sha256, apk.sha1, apk.md5, key, apk.size, now, now))
        if not case_id:
            case_id, now = uuid4(), utcnow()
            case_no = f"GARUD-{now:%Y%m%d}-{str(case_id)[:8].upper()}"
            conn.execute("INSERT INTO cases (id,owner_id,case_no,title,status,created_at,updated_at) VALUES (%s,%s,%s,%s,'open',%s,%s)",
                         (case_id, user["id"], case_no, title.strip(), now, now))
            audit(conn, user["id"], case_id, "case.create", "case", case_id)
        intake_id = uuid4()
        conn.execute("INSERT INTO sample_intakes (id,case_id,sample_id,uploader_id,sha256,created_at) VALUES (%s,%s,%s,%s,%s,%s)",
                     (intake_id, case_id, sample_id, user["id"], apk.sha256, utcnow()))
        audit(conn, user["id"], case_id, "apk.intake", "sample_intake", intake_id,
              {"sha256": apk.sha256, "size": apk.size, "deduplicated": bool(sample)})
        inv_id, run_id = create_run(conn, user["id"], case_id, sample_id, request.state.trace_id)
        data = {"case_id": str(case_id), "sample_id": str(sample_id), "sha256": apk.sha256,
                "sha1": apk.sha1, "md5": apk.md5, "investigation_id": str(inv_id),
                "analysis_run_id": str(run_id), "status": "queued"}
        if idempotency_key:
            conn.execute("INSERT INTO idempotency_records (id,owner_id,scope,key,request_hash,response_json,status_code,created_at) VALUES (%s,%s,'apk.upload',%s,%s,%s,202,%s)",
                         (uuid4(), user["id"], idempotency_key, request_hash, Jsonb(data), utcnow()))
        return envelope(request, data)
    except Problem:
        raise
    except Exception:
        raise Problem(503, "STORAGE_UNAVAILABLE", "Storage is temporarily unavailable", retryable=True)
    finally:
        apk.cleanup()


class InvestigationInput(BaseModel):
    case_id: UUID
    sample_id: UUID


@router.post("/investigations", status_code=202)
def create_investigation(body: InvestigationInput, request: Request, idempotency_key: str | None = Header(None),
                         user=Depends(current_user), conn=Depends(get_db)):
    rate_limit(f"investigation:{user['id']}", 30, 3600)
    owned_case(conn, user["id"], body.case_id)
    if not conn.execute("SELECT 1 FROM sample_intakes WHERE case_id=%s AND sample_id=%s", (body.case_id, body.sample_id)).fetchone():
        raise Problem(404, "NOT_FOUND", "Sample not found in case")
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key header required")
    request_hash = hashlib.sha256(f"{body.case_id}:{body.sample_id}".encode()).hexdigest()
    scope = "investigation.create"
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"{user['id']}:{scope}:{idempotency_key}",))
    prior = conn.execute("SELECT request_hash,response_json FROM idempotency_records WHERE owner_id=%s AND scope=%s AND key=%s",
                         (user["id"], scope, idempotency_key)).fetchone()
    if prior:
        if prior["request_hash"] != request_hash:
            raise Problem(409, "IDEMPOTENCY_CONFLICT", "Idempotency key was used for another request")
        return envelope(request, prior["response_json"])
    inv_id, run_id = create_run(conn, user["id"], body.case_id, body.sample_id, request.state.trace_id)
    data = {"id": str(inv_id), "analysis_run_id": str(run_id), "status": "queued"}
    conn.execute("INSERT INTO idempotency_records (id,owner_id,scope,key,request_hash,response_json,status_code,created_at) VALUES (%s,%s,%s,%s,%s,%s,202,%s)",
                 (uuid4(), user["id"], scope, idempotency_key, request_hash, Jsonb(data), utcnow()))
    return envelope(request, data)


@router.get("/investigations")
def investigations(
    request: Request,
    cursor: datetime | None = None,
    limit: int = 20,
    search: str | None = None,
    status: str | None = None,
    case_id: UUID | None = None,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    if not 1 <= limit <= 100:
        raise Problem(422, "INVALID_SCHEMA", "Limit must be between 1 and 100")

    query = """
        SELECT i.*, s.sha256 as sample_sha256, s.size as sample_size_bytes, c.title as case_title,
               sr.metadata->>'package_name' as package_name,
               sr.metadata->>'version_name' as version_name,
               sr.metadata->>'label' as label,
               irs.score as risk_score,
               irs.severity as risk_severity
        FROM investigations i
        JOIN cases c ON c.id = i.case_id
        LEFT JOIN apk_samples s ON s.id = i.sample_id
        LEFT JOIN static_results sr ON sr.run_id = i.latest_run_id
        LEFT JOIN investigation_risk_scores irs ON irs.investigation_id = i.id
        WHERE c.owner_id = %s
    """
    params = [user["id"]]

    if cursor:
        query += " AND i.created_at < %s"
        params.append(cursor)

    if case_id:
        query += " AND i.case_id = %s"
        params.append(case_id)

    if status:
        query += " AND i.status = %s"
        params.append(status)

    if search:
        s_term = f"%{search.strip().lower()}%"
        query += " AND (LOWER(c.title) LIKE %s OR LOWER(s.sha256) LIKE %s OR LOWER(COALESCE(sr.metadata->>'package_name', '')) LIKE %s OR LOWER(COALESCE(sr.metadata->>'label', '')) LIKE %s)"
        params.extend([s_term, s_term, s_term, s_term])

    query += " ORDER BY i.created_at DESC LIMIT %s"
    params.append(limit + 1)

    rows = conn.execute(query, tuple(params)).fetchall()

    def _fmt(row):
        d = as_investigation(row)
        d["sample_sha256"] = row.get("sample_sha256")
        d["sample_size_bytes"] = row.get("sample_size_bytes")
        d["case_title"] = row.get("case_title")
        d["package_name"] = row.get("package_name")
        d["version_name"] = row.get("version_name")
        d["label"] = row.get("label")
        is_done = row.get("status") in ("completed", "scored", "reported") or row.get("coverage_status") == "complete"
        d["risk_score"] = row.get("risk_score") if is_done else None
        d["risk_severity"] = row.get("risk_severity") if is_done else None
        return d

    data = [_fmt(row) for row in rows[:limit]]
    next_cursor = rows[limit - 1]["created_at"].isoformat() if len(rows) > limit else None
    return envelope(request, data, cursor=next_cursor)


@router.get("/investigations/{investigation_id}")
def investigation(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    query = """
        SELECT i.*, s.sha256 as sample_sha256, s.size as sample_size_bytes, c.title as case_title,
               sr.metadata->>'package_name' as package_name,
               sr.metadata->>'version_name' as version_name,
               sr.metadata->>'label' as label,
               irs.score as risk_score,
               irs.severity as risk_severity
        FROM investigations i
        JOIN cases c ON c.id = i.case_id
        LEFT JOIN apk_samples s ON s.id = i.sample_id
        LEFT JOIN static_results sr ON sr.run_id = i.latest_run_id
        LEFT JOIN investigation_risk_scores irs ON irs.investigation_id = i.id
        WHERE i.id = %s AND c.owner_id = %s
    """
    row = conn.execute(query, (investigation_id, user["id"])).fetchone()
    if not row:
        raise Problem(404, "NOT_FOUND", "Investigation not found")
    d = as_investigation(row)
    d["sample_sha256"] = row.get("sample_sha256")
    d["sample_size_bytes"] = row.get("sample_size_bytes")
    d["case_title"] = row.get("case_title")
    d["package_name"] = row.get("package_name")
    d["version_name"] = row.get("version_name")
    d["label"] = row.get("label")
    is_done = row.get("status") in ("completed", "scored", "reported") or row.get("coverage_status") == "complete"
    d["risk_score"] = row.get("risk_score") if is_done else None
    d["risk_severity"] = row.get("risk_severity") if is_done else None
    return envelope(request, d)


@router.post("/investigations/{investigation_id}/cancel")
def cancel(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    if row["status"] not in ("queued", "intake", "static"):
        raise Problem(409, "STATE_CONFLICT", "Only queued or running analysis can be cancelled")
    conn.execute("UPDATE investigations SET status='cancelled',updated_at=%s WHERE id=%s", (utcnow(), investigation_id))
    conn.execute("UPDATE analysis_runs SET status='skipped',ended_at=%s,updated_at=%s WHERE id=%s AND status IN ('pending','running')",
                 (utcnow(), utcnow(), row["latest_run_id"]))
    conn.execute("UPDATE analysis_stage_runs SET state='skipped',coverage_status='not_run',updated_at=%s WHERE run_id=%s AND stage IN ('intake','static','code') AND state IN ('pending','running')",
                 (utcnow(), row["latest_run_id"]))
    event(conn, row["case_id"], row["latest_run_id"], "static" if row["status"] == "static" else "intake", "skipped", "investigation.cancelled")
    audit(conn, user["id"], row["case_id"], "investigation.cancel", "investigation", investigation_id)
    return envelope(request, {"id": investigation_id, "status": "cancelled"})


@router.post("/investigations/{investigation_id}/static", status_code=202)
def queue_static(investigation_id: UUID, request: Request, idempotency_key: str | None = Header(None),
                 user=Depends(current_user), conn=Depends(get_db)):
    rate_limit(f"static:{user['id']}", 30, 3600)
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key header required")
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (f"static:{run_id}",))
    prior = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='static'", (run_id,)).fetchone()
    if prior:
        return envelope(request, {"analysis_run_id": run_id, "status": prior["state"]})
    intake = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='intake'", (run_id,)).fetchone()
    if row["status"] != "partial" or not intake or intake["state"] != "completed":
        raise Problem(409, "STATE_CONFLICT", "Verified intake required before static analysis")
    now = utcnow()
    conn.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'static','pending',0,'not_run',%s,%s)",
                 (uuid4(), run_id, now, now))
    conn.execute("UPDATE investigations SET status='static',updated_at=%s WHERE id=%s", (now, investigation_id))
    event(conn, row["case_id"], run_id, "static", "pending", "static.queued")
    audit(conn, user["id"], row["case_id"], "static.queue", "analysis_run", run_id)
    return envelope(request, {"analysis_run_id": run_id, "status": "pending"})


@router.post("/investigations/{investigation_id}/code", status_code=202)
def queue_code(investigation_id: UUID, request: Request, idempotency_key: str | None = Header(None),
               user=Depends(current_user), conn=Depends(get_db)):
    rate_limit(f"code:{user['id']}", 20, 3600)
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key header required")
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (f"code:{run_id}",))
    prior = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='code'", (run_id,)).fetchone()
    if prior:
        return envelope(request, {"analysis_run_id": run_id, "status": prior["state"]})
    static = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='static'", (run_id,)).fetchone()
    if row["status"] == "cancelled" or not static or static["state"] not in ("completed", "partial"):
        raise Problem(409, "STATE_CONFLICT", "Completed structural analysis required before code analysis")
    now = utcnow()
    conn.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'code','pending',0,'not_run',%s,%s)", (uuid4(), run_id, now, now))
    event(conn, row["case_id"], run_id, "code", "pending", "code.queued")
    audit(conn, user["id"], row["case_id"], "code.queue", "analysis_run", run_id)
    return envelope(request, {"analysis_run_id": run_id, "status": "pending"})


def code_view(request, conn, row, field, empty, kind):
    result = conn.execute("SELECT * FROM code_results WHERE run_id=%s", (row["latest_run_id"],)).fetchone()
    stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='code'", (row["latest_run_id"],)).fetchone()
    refs = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind=%s", (row["latest_run_id"], kind)).fetchall() if result else []
    if not result:
        return envelope(request, {"schema_version": "1.0.0", "status": stage["state"] if stage else "skipped", "reason": "Code analysis has not completed", "items": empty, "gaps": [], "evidence_ids": []})
    return envelope(request, {"schema_version": result["schema_version"], "status": result["status"], "reason": result["reason"],
                              "items": result[field], "gaps": result["gaps"], "tool_versions": result["tool_versions"],
                              "evidence_ids": [ref["id"] for ref in refs]})


@router.get("/investigations/{investigation_id}/code")
def code(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    response = code_view(request, conn, row, "capabilities", [], "code_sources")
    result = conn.execute("SELECT decompilers,vulnerability_status,source_mapping FROM code_results WHERE run_id=%s", (row["latest_run_id"],)).fetchone()
    response["data"].update({"decompilers": result["decompilers"] if result else {}, "vulnerability_status": result["vulnerability_status"] if result else "unsupported",
                             "source_mapping": result["source_mapping"] if result else []})
    return response


@router.get("/investigations/{investigation_id}/evasion")
def evasion(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    return code_view(request, conn, row, "evasion", [], "code_sources")


@router.get("/investigations/{investigation_id}/libraries")
def libraries(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    response = code_view(request, conn, row, "libraries", [], "code_inventory")
    stored = conn.execute("SELECT id,case_id,run_id,sample_id,name,purl,version,license,source_confidence,detection_confidence,source_locator,evidence_id,created_at FROM libraries WHERE run_id=%s ORDER BY name", (row["latest_run_id"],)).fetchall()
    response["data"]["items"] = [{"schema_version": "1.0.0", **{key: item[key] for key in ("id", "case_id", "run_id", "sample_id", "name", "purl", "version", "license", "source_confidence", "detection_confidence", "source_locator", "created_at")},
                                    "evidence_ids": [item["evidence_id"]]} for item in stored]
    result = conn.execute("SELECT native_libraries,vulnerabilities,vulnerability_status FROM code_results WHERE run_id=%s", (row["latest_run_id"],)).fetchone()
    response["data"].update({"native_libraries": result["native_libraries"] if result else [],
                             "vulnerabilities": result["vulnerabilities"] if result else [],
                             "vulnerability_status": result["vulnerability_status"] if result else "unsupported"})
    return response


def static_record(conn, row):
    return conn.execute("SELECT * FROM static_results WHERE run_id=%s", (row["latest_run_id"],)).fetchone()


def static_view(request, conn, run_id, result, field, empty, kind):
    if not result:
        return envelope(request, {"schema_version": "1.0.0", "status": "pending", "reason": "Static analysis has not completed", "items": empty, "evidence_ids": []})
    refs = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind=%s", (run_id, kind)).fetchall()
    return envelope(request, {"schema_version": result["schema_version"], "status": result["status"], "reason": result["reason"],
                              "items": result[field], "gaps": result["gaps"], "tool_versions": result["tool_versions"],
                              "evidence_ids": [ref["id"] for ref in refs]})


@router.get("/investigations/{investigation_id}/metadata")
def metadata(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    return static_view(request, conn, row["latest_run_id"], static_record(conn, row), "metadata", {}, "static_profile")


@router.get("/investigations/{investigation_id}/permissions")
def permissions(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    return static_view(request, conn, row["latest_run_id"], static_record(conn, row), "permissions", [], "static_manifest")


@router.get("/investigations/{investigation_id}/components")
def components(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    return static_view(request, conn, row["latest_run_id"], static_record(conn, row), "components", [], "static_manifest")


@router.get("/investigations/{investigation_id}/certificates")
def certificates(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    result = static_record(conn, row)
    certs = conn.execute("SELECT id,sample_id,run_id,case_id,scheme,fingerprint_sha256,subject,issuer,valid_from,valid_until,verification_status,evidence_id,created_at FROM certificates WHERE run_id=%s ORDER BY fingerprint_sha256", (row["latest_run_id"],)).fetchall()
    certs = [{"schema_version": "1.0.0", **{k: cert[k] for k in ("id", "sample_id", "run_id", "case_id", "scheme", "fingerprint_sha256", "subject", "issuer", "valid_from", "valid_until", "verification_status", "created_at")},
              "evidence_ids": [cert["evidence_id"]] if cert["evidence_id"] else []} for cert in certs]
    return envelope(request, {"schema_version": "1.0.0", "status": result["status"] if result else "pending",
                              "verification": result["signing"] if result else {"status": "unknown", "reason": "Not run"},
                              "items": certs, "gaps": result["gaps"] if result else []})


@router.get("/investigations/{investigation_id}/resources")
def resources(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    result = static_record(conn, row)
    refs = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind IN ('static_resources','static_indicators') ORDER BY kind", (row["latest_run_id"],)).fetchall() if result else []
    return envelope(request, {"schema_version": "1.0.0", "status": result["status"] if result else "pending",
                              "items": result["resources"] if result else {}, "indicators": result["indicators"] if result else [],
                              "gaps": result["gaps"] if result else [], "evidence_ids": [ref["id"] for ref in refs]})


@router.get("/investigations/{investigation_id}/findings")
@router.get("/investigations/{investigation_id}/static-findings")
def findings(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    rows = conn.execute("SELECT f.*,COALESCE(array_agg(fe.evidence_id) FILTER (WHERE fe.evidence_id IS NOT NULL),'{}') AS evidence_ids FROM findings f LEFT JOIN finding_evidence fe ON fe.finding_id=f.id WHERE f.run_id=%s GROUP BY f.id ORDER BY f.created_at,f.id", (row["latest_run_id"],)).fetchall()
    return envelope(request, [{"schema_version": r["schema_version"], **{k: r[k] for k in ("id", "case_id", "run_id", "rule_id", "title", "observation_kind", "status", "severity", "confidence", "tool_version", "explanation", "limitations", "source_locator", "created_at", "evidence_ids")}} for r in rows])


@router.get("/investigations/{investigation_id}/evidence")
def evidence(investigation_id: UUID, request: Request, user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    items = conn.execute("SELECT id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at FROM evidence_artifacts WHERE run_id=%s ORDER BY created_at",
                         (row["latest_run_id"],)).fetchall()
    return envelope(request, items)


@router.get("/evidence/{evidence_id}/download")
def download(evidence_id: UUID, x_sensitive_export_reason: str | None = Header(None), user=Depends(current_user), conn=Depends(get_db)):
    item = conn.execute("SELECT e.* FROM evidence_artifacts e JOIN cases c ON c.id=e.case_id WHERE e.id=%s AND c.owner_id=%s",
                        (evidence_id, user["id"])).fetchone()
    if not item:
        raise Problem(404, "NOT_FOUND", "Evidence not found")
    if item["kind"] in ("static_manifest", "code_sources") and (not x_sensitive_export_reason or not 8 <= len(x_sensitive_export_reason) <= 200):
        raise Problem(422, "EXPORT_REASON_REQUIRED", "Sensitive source export requires an explicit reason (8-200 characters)")
    rate_limit(f"download:{user['id']}", 30)
    try:
        raw = read_decrypted(item["object_key"], item["sha256"], item["byte_length"])
    except Exception:
        raise Problem(503, "ARTIFACT_UNAVAILABLE", "Evidence artifact unavailable", retryable=True)
    audit(conn, user["id"], item["case_id"], "evidence.download", "evidence", evidence_id,
          {"sensitive_export_reason": x_sensitive_export_reason} if item["kind"] in ("static_manifest", "code_sources") else None)
    stream = io.BytesIO(raw)
    suffix = ".apk" if item["kind"] == "apk_intake" else ".xml" if item["mime"] == "application/xml" else ".zip" if item["mime"] == "application/zip" else ".json"
    return StreamingResponse(iter(lambda: stream.read(1024 * 1024), b""), media_type=item["mime"],
                             headers={"Content-Disposition": f'attachment; filename="evidence-{evidence_id}{suffix}"',
                                      "Cache-Control": "no-store", "Content-Length": str(len(raw))})


@router.get("/investigations/{investigation_id}/events")
def events(investigation_id: UUID, request: Request, cursor: int = 0,
           user=Depends(current_user), conn=Depends(get_db)):
    row = owned_investigation(conn, user["id"], investigation_id)
    if cursor < 0:
        raise Problem(422, "INVALID_SCHEMA", "Cursor must be nonnegative")
    run_id = row["latest_run_id"]
    # A bounded stream reconnects using the last event ID; scoped before starting.
    def stream():
        from api.app.db import connection
        current = cursor
        for _ in range(30):
            with connection() as fresh:
                items = fresh.execute("SELECT id,event_type,stage,status,payload,created_at FROM outbox_events WHERE run_id=%s AND id>%s ORDER BY id LIMIT 100", (run_id, current)).fetchall()
            for item in items:
                current = item["id"]
                payload = {**item, "event_id": item["id"], "run_id": str(run_id),
                           "created_at": item["created_at"].isoformat()}
                yield f"id: {current}\nevent: progress\ndata: {json.dumps(payload)}\n\n"
            if not items:
                yield ": heartbeat\n\n"
            time.sleep(1)
    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})
