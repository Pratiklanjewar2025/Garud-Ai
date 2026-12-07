"""Celery tasks for IOC extraction, threat enrichment, ATT&CK mapping and AI reporting."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from analysis.ai.deterministic_reasoner import calculate_deterministic_risk
from analysis.ai.llm_client import generate_ai_insights
from analysis.ai.report_generator import generate_report_html, generate_report_markdown
from api.app.db import connection, event, utcnow
from api.app.storage.objects import upload_artifact
from intelligence.attack_mapping import map_findings_to_attack
from intelligence.iocs import extract_iocs_from_evidence
from intelligence.providers.offline import lookup_offline_indicator
from workers.celery_app import app


def to_jsonable(obj: Any) -> Any:
    """Recursively convert UUIDs, datetimes, and non-serializable objects to JSON primitives."""
    if isinstance(obj, UUID):
        return str(obj)
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_jsonable(v) for v in obj]
    return obj



def save_intel_artifact(conn, run, kind: str, raw: bytes, mime: str, locator: dict) -> UUID:
    """Save an immutable encrypted intelligence artifact in MinIO and record in evidence_artifacts."""
    key, digest = upload_artifact(raw, str(run["id"]), kind)
    now = utcnow()
    art_id = uuid4()
    conn.execute(
        "INSERT INTO evidence_artifacts (id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,'inferred',%s,%s,%s,%s,'garud-intel','1.0.0',%s,NULL,'verified',%s,%s) ON CONFLICT (run_id,kind) DO NOTHING",
        (art_id, run["case_id"], run["id"], kind, digest, len(raw), mime, key, Jsonb(locator), now, now),
    )
    row = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind=%s", (run["id"], kind)).fetchone()
    return row["id"] if row else art_id


@app.task(name="garud.enrich", bind=True, max_retries=2, default_retry_delay=10)
def process_enrichment(self, run_id: str):
    """Extract IOCs, correlate with threat feeds, and map to MITRE ATT&CK Mobile matrix."""
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute(
            "SELECT r.*, i.status AS investigation_status, s.package_name, s.sha256 AS sample_sha256, s.id AS sample_id FROM analysis_runs r JOIN investigations i ON i.id=r.investigation_id JOIN apk_samples s ON s.id=r.sample_id WHERE r.id=%s FOR UPDATE OF r,i",
            (run_uuid,),
        ).fetchone()

        if not run or run["investigation_status"] == "cancelled":
            return "cancelled-or-missing"

        stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='enrichment'", (run_uuid,)).fetchone()
        if stage and stage["state"] == "completed":
            return "already-finished"
        if stage and stage["state"] == "running" and self.request.retries == 0:
            return "already-running"

        now = utcnow()
        conn.execute(
            "INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'enrichment','running',0,'partial',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO UPDATE SET state='running', updated_at=EXCLUDED.updated_at",
            (uuid4(), run_uuid, now, now),
        )
        event(conn, run["case_id"], run_uuid, "enrichment", "running")

        # 1. Fetch static results and indicators
        static_res = conn.execute("SELECT indicators, permissions FROM static_results WHERE run_id=%s", (run_uuid,)).fetchone()
        indicators = static_res["indicators"] if static_res and static_res["indicators"] else []
        if isinstance(indicators, str):
            indicators = json.loads(indicators)

        permissions = static_res["permissions"] if static_res and static_res["permissions"] else []
        if isinstance(permissions, str):
            permissions = json.loads(permissions)

        # 2. Fetch certificates
        certs = conn.execute(
            "SELECT id, fingerprint_sha256, scheme, subject, issuer, verification_status, evidence_id FROM certificates WHERE run_id=%s",
            (run_uuid,),
        ).fetchall()
        cert_items = [dict(c) for c in certs]

        # 3. Fetch runtime network observations
        network_obs = conn.execute(
            "SELECT id, destination_ip, protocol, destination_port, dns_name, observed_at AS timestamp, evidence_id FROM network_observations WHERE run_id=%s",
            (run_uuid,),
        ).fetchall()
        network_items = []
        for n in network_obs:
            item = dict(n)
            item["evidence_ids"] = [str(item["evidence_id"])] if item.get("evidence_id") else []
            network_items.append(item)

        # 4. Extract & normalize IOCs
        iocs = extract_iocs_from_evidence(
            case_id=str(run["case_id"]),
            run_id=str(run_uuid),
            sample_sha256=run["sample_sha256"],
            certificates=cert_items,
            indicators=indicators,
            network_observations=network_items,
            first_seen=now.isoformat(),
        )

        # 5. Persist extracted IOCs
        for item in iocs:
            ioc_id = UUID(item["id"])
            conn.execute(
                "INSERT INTO iocs (id,case_id,run_id,schema_version,kind,canonical_value,source_kind,verification_status,first_seen,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING",
                (ioc_id, run["case_id"], run_uuid, item["kind"], item["canonical_value"], item["source_kind"], item["verification_status"], now, now, now),
            )

            # Record threat intel cache
            enrichment = item.get("enrichment", {})
            if enrichment and enrichment.get("provider"):
                expires_at = datetime.fromtimestamp(now.timestamp() + 86400 * 7, tz=timezone.utc)
                conn.execute(
                    "INSERT INTO threat_intel_cache (id,ioc_kind,canonical_value,provider,verdict,threat_family,metadata,expires_at,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (ioc_kind,canonical_value,provider) DO UPDATE SET verdict=EXCLUDED.verdict, metadata=EXCLUDED.metadata, expires_at=EXCLUDED.expires_at",
                    (
                        uuid4(),
                        item["kind"],
                        item["canonical_value"],
                        enrichment["provider"],
                        enrichment.get("verdict", "unknown"),
                        enrichment.get("threat_family"),
                        Jsonb(enrichment),
                        expires_at,
                        now,
                    ),
                )

        # 6. Fetch findings and UI graph for ATT&CK mapping
        findings_rows = conn.execute(
            "SELECT id, rule_id, title, observation_kind, severity, confidence, explanation, limitations FROM findings WHERE run_id=%s",
            (run_uuid,),
        ).fetchall()
        findings = [dict(f) for f in findings_rows]

        # Fetch finding evidence links
        for f in findings:
            links = conn.execute("SELECT evidence_id FROM finding_evidence WHERE finding_id=%s", (f["id"],)).fetchall()
            f["evidence_ids"] = [str(link["evidence_id"]) for link in links]

        # Fetch UI graph
        ui_states_rows = conn.execute("SELECT activity, role, structure_summary, ui_xml_evidence_id FROM ui_states WHERE run_id=%s", (run_uuid,)).fetchall()
        ui_graph = {"states": [dict(s) for s in ui_states_rows]} if ui_states_rows else None

        # 7. Map to MITRE ATT&CK Mobile matrix
        attack_data = map_findings_to_attack(
            case_id=str(run["case_id"]),
            run_id=str(run_uuid),
            findings=findings,
            static_permissions=permissions,
            ui_graph=ui_graph,
        )

        # 8. Save encrypted artifacts in MinIO
        raw_iocs = json.dumps(to_jsonable({"schema_version": "1.0.0", "iocs": iocs}), default=str, separators=(",", ":")).encode("utf-8")
        save_intel_artifact(conn, run, "ioc_matrix", raw_iocs, "application/json", {"generator": "garud_iocs/1.0.0"})

        raw_attack = json.dumps(to_jsonable(attack_data), default=str, separators=(",", ":")).encode("utf-8")
        save_intel_artifact(conn, run, "mitre_attack", raw_attack, "application/json", {"generator": "garud_attack/1.0.0"})

        # Update stage status
        conn.execute(
            "UPDATE analysis_stage_runs SET state='completed', coverage_status='complete', updated_at=%s WHERE run_id=%s AND stage='enrichment'",
            (now, run_uuid),
        )
        event(
            conn,
            run["case_id"],
            run_uuid,
            "enrichment",
            "completed",
            payload={"iocs_count": len(iocs), "techniques_count": attack_data["techniques_count"]},
        )

        # Queue Malware DNA extraction (which sequentially triggers AI Investigation)
        conn.execute(
            "INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'dna','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO NOTHING",
            (uuid4(), run_uuid, now, now),
        )
        event(conn, run["case_id"], run_uuid, "dna", "pending", "dna.queued")

    try:
        from workers.tasks.dna import process_dna
        process_dna.apply_async(args=[str(run_uuid)], task_id=f"dna-{run_uuid}")
    except Exception:
        pass

    return "enrichment-completed"


@app.task(name="garud.report", bind=True, max_retries=2, default_retry_delay=10)
def process_report_generation(self, run_id: str, report_type: str = "executive", fmt: str = "json") -> str:
    """Generate and persist an automated investigation report."""
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute(
            "SELECT r.*, i.status AS investigation_status, s.package_name, s.sha256 AS sample_sha256, s.id AS sample_id FROM analysis_runs r JOIN investigations i ON i.id=r.investigation_id JOIN apk_samples s ON s.id=r.sample_id WHERE r.id=%s FOR UPDATE OF r,i",
            (run_uuid,),
        ).fetchone()

        if not run or run["investigation_status"] == "cancelled":
            return "missing-run"

        existing_rep = conn.execute(
            "SELECT id FROM investigation_reports WHERE run_id=%s AND report_type=%s AND format=%s ORDER BY created_at DESC LIMIT 1",
            (run_uuid, report_type, fmt),
        ).fetchone()
        stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='report'", (run_uuid,)).fetchone()
        if existing_rep and stage and stage["state"] == "completed":
            return str(existing_rep["id"])

        now = utcnow()

        # 1. Gather all evidence: findings, iocs, permissions, certs, attack
        findings_rows = conn.execute(
            "SELECT id, rule_id, title, observation_kind, severity, confidence, explanation, limitations FROM findings WHERE run_id=%s",
            (run_uuid,),
        ).fetchall()
        findings = [dict(f) for f in findings_rows]
        for f in findings:
            links = conn.execute("SELECT evidence_id FROM finding_evidence WHERE finding_id=%s", (f["id"],)).fetchall()
            f["evidence_ids"] = [str(l["evidence_id"]) for l in links]

        iocs_rows = conn.execute("SELECT * FROM iocs WHERE run_id=%s", (run_uuid,)).fetchall()
        iocs = []
        for row in iocs_rows:
            enrich = conn.execute(
                "SELECT * FROM threat_intel_cache WHERE ioc_kind=%s AND canonical_value=%s",
                (row["kind"], row["canonical_value"]),
            ).fetchone()
            item = dict(row)
            item["enrichment"] = dict(enrich) if enrich else {"verdict": "unknown", "threat_family": None}
            iocs.append(item)

        static_res = conn.execute("SELECT metadata, permissions FROM static_results WHERE run_id=%s", (run_uuid,)).fetchone()
        metadata = static_res["metadata"] if static_res and static_res["metadata"] else {}
        permissions = static_res["permissions"] if static_res and static_res["permissions"] else []
        certs = conn.execute("SELECT * FROM certificates WHERE run_id=%s", (run_uuid,)).fetchall()
        ui_states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s", (run_uuid,)).fetchall()
        ui_graph = {"states": [dict(s) for s in ui_states]} if ui_states else None

        pkg = run["package_name"] or "org.example.app"
        version_name = metadata.get("version_name", "1.0.0") if isinstance(metadata, dict) else "1.0.0"

        # 2. Map MITRE ATT&CK
        attack_data = map_findings_to_attack(
            case_id=str(run["case_id"]),
            run_id=str(run_uuid),
            findings=findings,
            static_permissions=permissions,
            ui_graph=ui_graph,
        )

        # 3. Calculate Risk Score (Use authoritative score if already computed)
        existing_risk = conn.execute(
            "SELECT score, severity, factors FROM investigation_risk_scores WHERE investigation_id=%s ORDER BY created_at DESC LIMIT 1",
            (run["investigation_id"],),
        ).fetchone()

        if existing_risk:
            risk_score = int(existing_risk["score"])
            risk_severity = existing_risk["severity"]
            raw_factors = existing_risk["factors"]
            factors = raw_factors if isinstance(raw_factors, list) else json.loads(raw_factors) if isinstance(raw_factors, str) else []
        else:
            risk_score, risk_severity, factors = calculate_deterministic_risk(
                findings=findings,
                iocs=iocs,
                permissions=permissions,
                certificates=[dict(c) for c in certs],
                ui_graph=ui_graph,
            )

        has_runtime = conn.execute(
            "SELECT 1 FROM runtime_results WHERE run_id=%s AND status='completed'",
            (run_uuid,),
        ).fetchone()
        limitations = [
            "Analysis executed within bounded isolated enclave.",
            "Dynamic sandbox behavioral telemetry captured and correlated." if has_runtime else "Dynamic runner is offline (RUNNER_ENABLED=false); runtime telemetry unobserved.",
            "Risk score is deterministically computed from verified code findings, permissions, and threat feeds.",
        ]

        # 4. Generate AI Insights (Ollama if available, or deterministic reasoner)
        ai_insights = generate_ai_insights(
            package_name=pkg,
            version_name=version_name,
            findings=findings,
            iocs=iocs,
            attack_techniques=attack_data["techniques"],
            risk_score=risk_score,
            risk_severity=risk_severity,
            limitations=limitations,
        )

        # 5. Build Report Manifest
        report_id = uuid4()
        title = f"GARUD-AI {report_type.capitalize()} Forensic Report — {pkg}"
        report_payload = {
            "schema_version": "1.0.0",
            "id": str(report_id),
            "case_id": str(run["case_id"]),
            "run_id": str(run_uuid),
            "sample_id": str(run["sample_id"]),
            "report_type": report_type,
            "format": fmt,
            "title": title,
            "risk_score": risk_score,
            "risk_severity": risk_severity,
            "summary": ai_insights.get("technical_summary", ""),
            "executive_summary": ai_insights.get("executive_summary", ""),
            "ai_insights": ai_insights,
            "attack_matrix": attack_data,
            "ioc_summary": {"total": len(iocs), "items": iocs[:50]},
            "limitations": limitations,
            "evidence_manifest": [
                {"name": f["name"], "points": f["points"]} for f in factors
            ],
            "created_at": now.isoformat(),
        }
        report_payload = to_jsonable(report_payload)

        # 6. Persist Report to database
        conn.execute(
            "INSERT INTO investigation_reports (id,case_id,run_id,sample_id,schema_version,report_type,format,title,risk_score,risk_severity,summary,executive_summary,ai_insights,attack_matrix,ioc_summary,limitations,evidence_manifest,created_at,updated_at) VALUES (%s,%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                report_id,
                run["case_id"],
                run_uuid,
                run["sample_id"],
                report_type,
                fmt,
                title,
                risk_score,
                risk_severity,
                report_payload["summary"],
                report_payload["executive_summary"],
                Jsonb(report_payload["ai_insights"]),
                Jsonb(report_payload["attack_matrix"]),
                Jsonb(report_payload["ioc_summary"]),
                Jsonb(report_payload["limitations"]),
                Jsonb(report_payload["evidence_manifest"]),
                now,
                now,
            ),
        )

        # 7. Generate export bytes and archive in MinIO
        if fmt == "html":
            raw_bytes = generate_report_html(report_payload).encode("utf-8")
            mime = "text/html"
        elif fmt == "markdown":
            raw_bytes = generate_report_markdown(report_payload).encode("utf-8")
            mime = "text/markdown"
        else:
            raw_bytes = json.dumps(report_payload, separators=(",", ":")).encode("utf-8")
            mime = "application/json"

        save_intel_artifact(conn, run, f"report_{report_type}_{fmt}", raw_bytes, mime, {"report_id": str(report_id)})

        # Update stage, run, and investigation status
        conn.execute(
            "UPDATE analysis_stage_runs SET state='completed', coverage_status='complete', updated_at=%s WHERE run_id=%s AND stage='report'",
            (now, run_uuid),
        )
        conn.execute("UPDATE analysis_runs SET status='completed', ended_at=%s, updated_at=%s WHERE id=%s", (now, now, run_uuid))
        conn.execute("UPDATE investigations SET status='reported', coverage_status='complete', updated_at=%s WHERE id=%s", (now, run["investigation_id"]))
        event(conn, run["case_id"], run_uuid, "report", "completed", payload={"report_id": str(report_id), "risk_score": risk_score})

    return str(report_id)
