"""Phase 03 code analysis task; parsers inspect APK data, never execute APK code."""
import json
import os
import tempfile
from pathlib import Path
from uuid import UUID, uuid4

from jsonschema import Draft202012Validator, FormatChecker
from psycopg.types.json import Jsonb

from analysis.static.code_scan import scan_code
from analysis.static.evasion import RULE_VERSION
from api.app.db import connection, event, utcnow
from api.app.storage.objects import read_decrypted, upload_artifact
from workers.celery_app import app
from workers.tasks.static import transient, encode


def artifact(conn, run, kind, raw, mime, locator):
    key, digest = upload_artifact(raw, str(run["id"]), kind)
    now = utcnow()
    conn.execute("INSERT INTO evidence_artifacts (id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,'static',%s,%s,%s,%s,'garud-code',%s,%s,NULL,'verified',%s,%s) ON CONFLICT (run_id,kind) DO NOTHING",
                 (uuid4(), run["case_id"], run["id"], kind, digest, len(raw), mime, key, RULE_VERSION, Jsonb(locator), now, now))
    return conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind=%s", (run["id"], kind)).fetchone()["id"]


def fail(run, code, reason):
    with connection() as conn:
        current = conn.execute("SELECT status FROM investigations WHERE id=%s FOR UPDATE", (run["investigation_id"],)).fetchone()
        if not current or current["status"] == "cancelled":
            return
        now = utcnow()
        decompilers = {name: {"status": "unsupported", "reason": "Not run after code stage failure", "seconds": 0, "version": version}
                       for name, version in (("jadx", "1.5.3"), ("apktool", "2.7.0-dirty (Debian 2.7.0+dfsg-7)"))}
        conn.execute("INSERT INTO code_results (run_id,case_id,sample_id,schema_version,status,reason,decompilers,capabilities,evasion,native_libraries,libraries,vulnerabilities,vulnerability_status,source_mapping,gaps,tool_versions,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0','failed',%s,%s,'[]','[]','[]','[]','[]','unsupported','[]',%s,%s,%s,%s) ON CONFLICT (run_id) DO NOTHING",
                     (run["id"], run["case_id"], run["sample_id"], reason, Jsonb(decompilers), Jsonb([reason]), Jsonb({"rules": RULE_VERSION}), now, now))
        conn.execute("UPDATE analysis_stage_runs SET state='failed',error_code=%s,coverage_status='unknown',updated_at=%s WHERE run_id=%s AND stage='code'", (code, now, run["id"]))
        event(conn, run["case_id"], run["id"], "code", "failed", payload={"code": code, "reason": reason})


@app.task(name="garud.code", bind=True, max_retries=2, default_retry_delay=15)
def process_code(self, run_id: str):
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute("SELECT r.*,i.status AS investigation_status,s.sha256,s.object_key,s.size FROM analysis_runs r JOIN investigations i ON i.id=r.investigation_id JOIN apk_samples s ON s.id=r.sample_id WHERE r.id=%s FOR UPDATE OF r,i", (run_uuid,)).fetchone()
        if not run or run["investigation_status"] == "cancelled":
            return "cancelled-or-missing"
        stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='code'", (run_uuid,)).fetchone()
        if not stage or stage["state"] in ("completed", "partial", "failed", "skipped"):
            return "already-finished"
        if stage["state"] == "running" and self.request.retries == 0:
            return "already-running"
        now = utcnow()
        conn.execute("UPDATE analysis_stage_runs SET state='running',updated_at=%s WHERE run_id=%s AND stage='code'", (now, run_uuid))
        event(conn, run["case_id"], run_uuid, "code", "running")
    try:
        raw = read_decrypted(run["object_key"], run["sha256"], run["size"])
    except Exception as exc:
        if transient(exc) and self.request.retries < self.max_retries:
            raise self.retry(exc=exc, countdown=15 * (2 ** self.request.retries))
        fail(run, "ARTIFACT_UNAVAILABLE", "Stored APK unavailable or hash verification failed")
        return "failed"
    with tempfile.TemporaryDirectory(prefix="garud-code-") as tmp:
        path = Path(tmp) / "sample.apk"
        path.write_bytes(raw)
        try:
            result = scan_code(str(path), Path(tmp) / "output", str(run["sample_id"]), str(run_uuid), str(run["case_id"]))
            record = {key: value for key, value in result.items() if key not in ("findings", "source_archive", "archived_sources")}
            schema = json.loads((Path(__file__).resolve().parents[2] / "contracts/schemas/CodeProfile.json").read_text(encoding="utf-8"))
            Draft202012Validator(schema, format_checker=FormatChecker()).validate(record)
        except Exception:
            fail(run, "CODE_SCAN_FAILED", "Code inspection failed or exceeded its limits")
            return "failed"
        try:
            with connection() as conn:
                current = conn.execute("SELECT status FROM investigations WHERE id=%s FOR UPDATE", (run["investigation_id"],)).fetchone()
                if current["status"] == "cancelled":
                    return "cancelled"
                if conn.execute("SELECT 1 FROM code_results WHERE run_id=%s", (run_uuid,)).fetchone():
                    return "already-finished"
                profile_id = artifact(conn, run, "code_profile", encode(record), "application/json", {"file": "code-profile.json"})
                native_id = artifact(conn, run, "code_native", encode(result["native_libraries"]), "application/json", {"file": "native-inventory.json"})
                inventory_id = artifact(conn, run, "code_inventory", encode({"libraries": result["libraries"], "vulnerabilities": result["vulnerabilities"], "vulnerability_status": result["vulnerability_status"]}), "application/json", {"file": "software-inventory.json"})
                source_id = artifact(conn, run, "code_sources", result["source_archive"], "application/zip", {"file": "matched-sources.zip"}) if result["source_archive"] else profile_id
                now = utcnow()
                conn.execute("INSERT INTO code_results (run_id,case_id,sample_id,schema_version,status,reason,decompilers,capabilities,evasion,native_libraries,libraries,vulnerabilities,vulnerability_status,source_mapping,gaps,tool_versions,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                             (run_uuid, run["case_id"], run["sample_id"], result["status"], result["reason"], Jsonb(result["decompilers"]),
                              Jsonb(result["capabilities"]), Jsonb(result["evasion"]), Jsonb(result["native_libraries"]),
                              Jsonb(result["libraries"]), Jsonb(result["vulnerabilities"]), result["vulnerability_status"],
                              Jsonb(result["source_mapping"]), Jsonb(result["gaps"]), Jsonb(result["tool_versions"]), now, now))
                lib_ids = {}
                for lib in result["libraries"]:
                    item_id = uuid4()
                    conn.execute("INSERT INTO libraries (id,case_id,run_id,sample_id,name,purl,version,license,source_confidence,detection_confidence,source_locator,evidence_id,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                                 (item_id, run["case_id"], run_uuid, run["sample_id"], lib["name"], lib["purl"], lib["version"], lib["license"],
                                  lib["source_confidence"], lib["detection_confidence"], Jsonb(lib["source"]), inventory_id, now))
                    lib_ids[lib["name"]] = item_id
                for vuln in result["vulnerabilities"]:
                    conn.execute("INSERT INTO vulnerabilities (id,case_id,run_id,library_id,vuln_id,source,matched_version,evidence_id,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                                 (uuid4(), run["case_id"], run_uuid, lib_ids[vuln["library"]], vuln["vuln_id"], vuln["source"], vuln["version"], inventory_id, now))
                intake = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind='apk_intake'", (run_uuid,)).fetchone()
                for finding in result["findings"]:
                    source = finding["source"]
                    is_source = "line" in source
                    ref = source_id if is_source and source["file"] in result["archived_sources"] else native_id if finding["rule_id"] == "NATIVE_IMPORT_CANDIDATE" else inventory_id if finding["rule_id"] == "VETTED_LIBRARY_VULNERABILITY" else profile_id
                    locator = {**source, "file": f"jadx/{source['file']}" if is_source else source["file"], "assertion": finding["assertion"]}
                    finding_id = uuid4()
                    conn.execute("INSERT INTO findings (id,case_id,run_id,schema_version,rule_id,title,observation_kind,status,severity,confidence,tool_version,explanation,limitations,source_locator,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,'static','supported',%s,%s,%s,%s,%s,%s,%s,%s)",
                                 (finding_id, run["case_id"], run_uuid, finding["rule_id"], finding["title"], finding["severity"], finding["confidence"], RULE_VERSION, finding["explanation"], Jsonb(finding["limitations"]), Jsonb(locator), now, now))
                    for evidence_id in {ref, profile_id, intake["id"] if intake else profile_id}:
                        conn.execute("INSERT INTO finding_evidence (finding_id,evidence_id,relevance) VALUES (%s,%s,1)", (finding_id, evidence_id))
                conn.execute("UPDATE analysis_stage_runs SET state=%s,coverage_status=%s,updated_at=%s WHERE run_id=%s AND stage='code'", (result["status"], "partial" if result["gaps"] else "complete", now, run_uuid))
                conn.execute("UPDATE analysis_runs SET tool_versions=tool_versions || %s,updated_at=%s WHERE id=%s", (Jsonb(result["tool_versions"]), now, run_uuid))
                event(conn, run["case_id"], run_uuid, "code", result["status"], payload={"finding_count": len(result["findings"]), "library_count": len(result["libraries"]), "gaps": result["gaps"][:5]})
                conn.execute("INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'enrichment','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO NOTHING", (uuid4(), run_uuid, now, now))
                event(conn, run["case_id"], run_uuid, "enrichment", "pending", "enrichment.queued")
            try:
                from workers.tasks.enrich import process_enrichment
                process_enrichment.apply_async(args=[str(run_uuid)], task_id=f"enrich-{run_uuid}")
            except Exception:
                pass
            return result["status"]
        except Exception as exc:
            if transient(exc) and self.request.retries < self.max_retries:
                raise self.retry(exc=exc, countdown=15 * (2 ** self.request.retries))
            fail(run, "CODE_STORAGE_FAILED", "Code results could not be persisted")
            return "failed"
