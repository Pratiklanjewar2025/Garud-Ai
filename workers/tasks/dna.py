"""Celery task for Malware DNA extraction, fingerprint persistence, and analysis caching."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from api.app.db import connection, event, utcnow
from intelligence.attack_mapping import map_findings_to_attack
from intelligence.cache import store_analysis_cache
from intelligence.dna.features import VECTOR_DIMENSIONS, extract_dna_profile
from workers.celery_app import app


@app.task(name="garud.dna", bind=True, max_retries=2, default_retry_delay=10)
def process_dna(self, run_id: str):
    """Compute normalized 64-dimensional Malware DNA vector and populate analysis cache."""
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute(
            """
            SELECT r.*, i.status AS investigation_status, s.package_name, s.sha256 AS sample_sha256, s.id AS sample_id
            FROM analysis_runs r
            JOIN investigations i ON i.id = r.investigation_id
            JOIN apk_samples s ON s.id = r.sample_id
            WHERE r.id = %s
            FOR UPDATE OF r, i;
            """,
            (run_uuid,),
        ).fetchone()

        if not run or run["investigation_status"] == "cancelled":
            return "cancelled-or-missing"

        stage = conn.execute("SELECT state FROM analysis_stage_runs WHERE run_id=%s AND stage='dna'", (run_uuid,)).fetchone()
        if stage and stage["state"] == "completed":
            return "already-finished"
        if stage and stage["state"] == "running" and self.request.retries == 0:
            return "already-running"

        now = utcnow()
        conn.execute(
            """
            INSERT INTO analysis_stage_runs (
                id, run_id, stage, state, retry_no, coverage_status, created_at, updated_at
            ) VALUES (%s, %s, 'dna', 'running', 0, 'partial', %s, %s)
            ON CONFLICT (run_id, stage, retry_no)
            DO UPDATE SET state='running', updated_at=EXCLUDED.updated_at;
            """,
            (uuid4(), run_uuid, now, now),
        )
        event(conn, run["case_id"], run_uuid, "dna", "running")

        # 1. Fetch static results
        static_row = conn.execute("SELECT * FROM static_results WHERE run_id=%s", (run_uuid,)).fetchone()
        static_res = dict(static_row) if static_row else {}

        # 2. Fetch code results
        code_row = conn.execute("SELECT * FROM code_results WHERE run_id=%s", (run_uuid,)).fetchone()
        code_res = dict(code_row) if code_row else {}

        # 3. Fetch certificates & libraries
        certs = conn.execute("SELECT * FROM certificates WHERE run_id=%s", (run_uuid,)).fetchall()
        libs = conn.execute("SELECT * FROM libraries WHERE run_id=%s", (run_uuid,)).fetchall()
        raw_native = code_res.get("native_libraries", [])
        native_libs = json.loads(raw_native) if isinstance(raw_native, str) else (raw_native or [])

        # 4. Fetch findings
        findings_rows = conn.execute(
            "SELECT id, rule_id, title, observation_kind, severity, confidence, explanation FROM findings WHERE run_id=%s",
            (run_uuid,),
        ).fetchall()
        findings = [dict(f) for f in findings_rows]

        # 5. Fetch IOCs
        iocs_rows = conn.execute("SELECT * FROM iocs WHERE run_id=%s", (run_uuid,)).fetchall()
        iocs = []
        for r in iocs_rows:
            enrich = conn.execute(
                "SELECT verdict, threat_family, metadata FROM threat_intel_cache WHERE ioc_kind=%s AND canonical_value=%s",
                (r["kind"], r["canonical_value"]),
            ).fetchone()
            item = dict(r)
            if enrich:
                item["enrichment"] = dict(enrich)
            iocs.append(item)

        # 6. Fetch UI graph
        ui_states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s", (run_uuid,)).fetchall()
        ui_graph = {"states": [dict(s) for s in ui_states]} if ui_states else None

        permissions = static_res.get("permissions", [])
        if isinstance(permissions, str):
            permissions = json.loads(permissions)

        mitre_attack = map_findings_to_attack(
            case_id=str(run["case_id"]),
            run_id=str(run_uuid),
            findings=findings,
            static_permissions=permissions if isinstance(permissions, list) else [],
            ui_graph=ui_graph,
        )

        sample_sha = run["sample_sha256"]
        feature_vector, feature_map, availability_mask = extract_dna_profile(
            sample_sha256=sample_sha,
            static_results=static_res,
            code_results=code_res,
            certificates=[dict(c) for c in certs],
            libraries=[dict(l) for l in libs],
            native_libraries=[dict(n) for n in native_libs],
            findings=findings,
            iocs=iocs,
            mitre_attack=mitre_attack,
            ui_graph=ui_graph,
        )

        vec_str = "[" + ",".join(str(x) for x in feature_vector) + "]"
        profile_id = uuid4()

        conn.execute(
            """
            INSERT INTO dna_profiles (
                id, case_id, run_id, sample_id, schema_version, profile_version,
                dimensions, feature_vector, feature_map, availability_mask,
                created_at, updated_at
            ) VALUES (
                %s, %s, %s, %s, '1.0.0', 'v1',
                %s, %s::vector, %s, %s,
                %s, %s
            )
            ON CONFLICT (run_id) DO UPDATE SET
                feature_vector = EXCLUDED.feature_vector,
                feature_map = EXCLUDED.feature_map,
                availability_mask = EXCLUDED.availability_mask,
                updated_at = EXCLUDED.updated_at;
            """,
            (
                profile_id,
                run["case_id"],
                run_uuid,
                run["sample_id"],
                VECTOR_DIMENSIONS,
                vec_str,
                Jsonb(feature_map),
                Jsonb(availability_mask),
                now,
                now,
            ),
        )

        # Store in exact analysis cache for instant cross-case reuse
        store_analysis_cache(
            conn=conn,
            sample_sha256=sample_sha,
            source_case_id=run["case_id"],
            source_run_id=run_uuid,
            payload={
                "dna_profile_id": str(profile_id),
                "package_name": run["package_name"],
                "feature_map": feature_map,
                "mitre_tactics_count": mitre_attack.get("tactics_count", 0),
                "mitre_techniques_count": mitre_attack.get("techniques_count", 0),
                "findings_count": len(findings),
            },
        )

        conn.execute(
            "UPDATE analysis_stage_runs SET state='completed', coverage_status='complete', updated_at=%s WHERE run_id=%s AND stage='dna' AND retry_no=0",
            (now, run_uuid),
        )
        event(conn, run["case_id"], run_uuid, "dna", "completed")

        # Queue AI Investigation now that DNA profile is persisted
        conn.execute(
            "INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'ai_investigation','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO NOTHING",
            (uuid4(), run_uuid, now, now),
        )
        event(conn, run["case_id"], run_uuid, "ai_investigation", "pending", "ai_investigation.queued")

    try:
        from workers.tasks.ai import process_ai_investigation
        process_ai_investigation.apply_async(args=[str(run_uuid)], task_id=f"ai-{run_uuid}")
    except Exception:
        pass

    return "completed"

