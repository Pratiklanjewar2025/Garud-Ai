"""Durable Phase 02 static worker. No APK code is executed."""
import json
import os
import tempfile
from pathlib import Path
from uuid import UUID, uuid4

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from minio.error import S3Error
from psycopg import OperationalError
from psycopg.types.json import Jsonb
from urllib3.exceptions import HTTPError as TransportError

from analysis.static.scan import scan_apk, PROFILE_VERSION
from api.app.db import connection, event, utcnow
from api.app.storage.objects import read_decrypted, upload_artifact
from workers.celery_app import app


def transient(exc):
    return isinstance(exc, (TimeoutError, ConnectionError, OperationalError, TransportError)) or (
        isinstance(exc, S3Error) and exc.code in ("InternalError", "SlowDown", "ServiceUnavailable", "RequestTimeout"))


def artifact(conn, run, kind, raw, mime, locator):
    key, digest = upload_artifact(raw, str(run["id"]), kind)
    item_id, now = uuid4(), utcnow()
    conn.execute("INSERT INTO evidence_artifacts (id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,'static',%s,%s,%s,%s,'garud-static',%s,%s,NULL,'verified',%s,%s) ON CONFLICT (run_id,kind) DO NOTHING",
                 (item_id, run["case_id"], run["id"], kind, digest, len(raw), mime, key, PROFILE_VERSION, Jsonb(locator), now, now))
    return conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind=%s", (run["id"], kind)).fetchone()["id"]


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def finish_failure(run, code, reason):
    with connection() as conn:
        row = conn.execute("SELECT status FROM investigations WHERE id=%s FOR UPDATE", (run["investigation_id"],)).fetchone()
        if not row or row["status"] == "cancelled":
            return
        now = utcnow()
        conn.execute("INSERT INTO static_results (run_id,case_id,sample_id,schema_version,status,reason,metadata,permissions,components,resources,signing,indicators,gaps,tool_versions,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0','failed',%s,'{}','[]','[]','{}','{}','[]',%s,%s,%s,%s) ON CONFLICT (run_id) DO NOTHING",
                     (run["id"], run["case_id"], run["sample_id"], reason, Jsonb([reason]), Jsonb({"rules": PROFILE_VERSION}), now, now))
        conn.execute("UPDATE analysis_stage_runs SET state='failed',error_code=%s,coverage_status='unknown',updated_at=%s WHERE run_id=%s AND stage='static'", (code, now, run["id"]))
        conn.execute("UPDATE analysis_runs SET status='partial',analyzer_profile='intake-static-v1',tool_versions=tool_versions || %s,ended_at=%s,updated_at=%s WHERE id=%s", (Jsonb({"rules": PROFILE_VERSION}), now, now, run["id"]))
        conn.execute("UPDATE investigations SET status='partial',coverage_status='partial',updated_at=%s WHERE id=%s", (now, run["investigation_id"]))
        event(conn, run["case_id"], run["id"], "static", "failed", payload={"code": code, "reason": reason})


@app.task(name="garud.static", bind=True, max_retries=2, default_retry_delay=10)
def process_static(self, run_id: str):
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute("SELECT r.*,i.status AS investigation_status,s.sha256,s.object_key,s.size FROM analysis_runs r JOIN investigations i ON i.id=r.investigation_id JOIN apk_samples s ON s.id=r.sample_id WHERE r.id=%s FOR UPDATE OF r,i", (run_uuid,)).fetchone()
        if not run or run["investigation_status"] == "cancelled":
            return "cancelled-or-missing"
        stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='static'", (run_uuid,)).fetchone()
        if not stage or stage["state"] in ("completed", "partial", "failed", "skipped"):
            return "already-finished"
        if stage["state"] == "running" and self.request.retries == 0:
            return "already-running"
        now = utcnow()
        conn.execute("UPDATE analysis_stage_runs SET state='running',updated_at=%s WHERE run_id=%s AND stage='static'", (now, run_uuid))
        conn.execute("UPDATE investigations SET status='static',updated_at=%s WHERE id=%s", (now, run["investigation_id"]))
        event(conn, run["case_id"], run_uuid, "static", "running")
    try:
        raw = read_decrypted(run["object_key"], run["sha256"], run["size"])
    except Exception as exc:
        if transient(exc) and self.request.retries < self.max_retries:
            raise self.retry(exc=exc, countdown=10 * (2 ** self.request.retries))
        finish_failure(run, "ARTIFACT_UNAVAILABLE", "Stored APK unavailable or hash verification failed")
        return "failed"
    with tempfile.NamedTemporaryFile(prefix="garud-static-", suffix=".apk", delete=False) as source:
        source.write(raw)
        path = source.name
    try:
        try:
            result = scan_apk(path, str(run["sample_id"]), str(run_uuid), str(run["case_id"]))
        except Exception:
            finish_failure(run, "STATIC_PARSE_FAILED", "Static parser could not inspect the APK")
            return "failed"
        profile_record = {key: value for key, value in result.items() if key not in ("findings", "manifest_xml")}
        schema_path = Path(__file__).resolve().parents[2] / "contracts" / "schemas" / "StaticProfile.json"
        try:
            Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8")), format_checker=FormatChecker()).validate(profile_record)
        except (ValidationError, OSError, ValueError):
            finish_failure(run, "STATIC_SCHEMA_INVALID", "Static result did not pass the versioned schema")
            return "failed"
        try:
            with connection() as conn:
                current = conn.execute("SELECT status FROM investigations WHERE id=%s FOR UPDATE", (run["investigation_id"],)).fetchone()
                if current["status"] == "cancelled":
                    return "cancelled"
                if conn.execute("SELECT 1 FROM static_results WHERE run_id=%s", (run_uuid,)).fetchone():
                    return "already-finished"
                manifest_id = artifact(conn, run, "static_manifest", result["manifest_xml"], "application/xml",
                                       {"file": "AndroidManifest.xml", "sample_sha256": run["sha256"]})
                profile = {key: result[key] for key in ("schema_version", "metadata", "permissions", "components", "gaps", "tool_versions", "status")}
                profile_id = artifact(conn, run, "static_profile", encode(profile), "application/json", {"file": "static-profile.json"})
                resources_id = artifact(conn, run, "static_resources", encode(result["resources"]), "application/json", {"file": "static-resources.json"})
                indicators_id = artifact(conn, run, "static_indicators", encode(result["indicators"]), "application/json", {"file": "static-indicators-redacted.json"})
                signing_id = artifact(conn, run, "static_signing", encode(result["signing"]), "application/json", {"file": "static-signing.json"})
                now = utcnow()
                conn.execute("INSERT INTO static_results (run_id,case_id,sample_id,schema_version,status,reason,metadata,permissions,components,resources,signing,indicators,gaps,tool_versions,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                             (run_uuid, run["case_id"], run["sample_id"], result["status"], result["reason"],
                              Jsonb(result["metadata"]), Jsonb(result["permissions"]), Jsonb(result["components"]),
                              Jsonb(result["resources"]), Jsonb(result["signing"]), Jsonb(result["indicators"]),
                              Jsonb(result["gaps"]), Jsonb(result["tool_versions"]), now, now))
                conn.execute("UPDATE apk_samples SET package_name=%s,manifest_json=%s,updated_at=%s WHERE id=%s",
                             (result["metadata"]["package_name"], Jsonb({"version_name": result["metadata"]["version_name"],
                              "target_sdk": result["metadata"]["target_sdk"]}), now, run["sample_id"]))
                for cert in result["signing"]["certificates"]:
                    schemes = [name for name, enabled in result["signing"]["schemes"].items() if enabled]
                    conn.execute("INSERT INTO certificates (id,sample_id,run_id,case_id,scheme,fingerprint_sha256,subject,issuer,valid_from,valid_until,verification_status,evidence_id,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (run_id,fingerprint_sha256) DO NOTHING",
                                 (uuid4(), run["sample_id"], run_uuid, run["case_id"], ",".join(schemes) or "unknown",
                                  cert["fingerprint_sha256"], cert["subject"], cert["issuer"], cert["valid_from"],
                                  cert["valid_until"], result["signing"]["status"], signing_id, now))
                for finding in result["findings"][:200]:
                    evidence_id = manifest_id if finding["source"]["file"] == "AndroidManifest.xml" else resources_id
                    finding_id = uuid4()
                    conn.execute("INSERT INTO findings (id,case_id,run_id,schema_version,rule_id,title,observation_kind,status,severity,confidence,tool_version,explanation,limitations,source_locator,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,'static','supported',%s,%s,%s,%s,%s,%s,%s,%s)",
                                 (finding_id, run["case_id"], run_uuid, finding["rule_id"], finding["title"], finding["severity"],
                                  finding["confidence"], PROFILE_VERSION, finding["explanation"], Jsonb(finding["limitations"]),
                                  Jsonb(finding["source"]), now, now))
                    conn.execute("INSERT INTO finding_evidence (finding_id,evidence_id,relevance) VALUES (%s,%s,1)", (finding_id, evidence_id))
                    intake_ref = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind='apk_intake'", (run_uuid,)).fetchone()
                    if intake_ref:
                        conn.execute("INSERT INTO finding_evidence (finding_id,evidence_id,relevance) VALUES (%s,%s,1)", (finding_id, intake_ref["id"]))
                conn.execute("UPDATE analysis_stage_runs SET state=%s,coverage_status=%s,updated_at=%s WHERE run_id=%s AND stage='static'",
                             (result["status"], "partial" if result["gaps"] else "complete", now, run_uuid))
                conn.execute("UPDATE analysis_runs SET status='partial',analyzer_profile='intake-static-v1',tool_versions=tool_versions || %s,ended_at=%s,updated_at=%s WHERE id=%s",
                             (Jsonb(result["tool_versions"]), now, now, run_uuid))
                conn.execute("UPDATE investigations SET status='partial',coverage_status='partial',updated_at=%s WHERE id=%s",
                             (now, run["investigation_id"]))
                event(conn, run["case_id"], run_uuid, "static", result["status"], payload={"finding_count": min(len(result["findings"]), 200), "gaps": result["gaps"][:5]})
                conn.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'code','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO NOTHING", (uuid4(), run_uuid, now, now))
                event(conn, run["case_id"], run_uuid, "code", "pending", "code.queued")
            try:
                from workers.tasks.code import process_code
                process_code.apply_async(args=[str(run_uuid)], task_id=f"code-{run_uuid}")
            except Exception:
                pass
            return result["status"]
        except Exception as exc:
            if transient(exc) and self.request.retries < self.max_retries:
                raise self.retry(exc=exc, countdown=10 * (2 ** self.request.retries))
            finish_failure(run, "STATIC_STORAGE_FAILED", "Static results could not be persisted")
            return "failed"
    finally:
        os.unlink(path)
