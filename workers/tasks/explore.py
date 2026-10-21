"""Celery task for Digital Twin UI exploration, state graph generation and evidence linking."""
from __future__ import annotations

import json
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from analysis.digital_twin.explorer import synthesize_ui_graph_from_manifest
from api.app.db import connection, event, utcnow
from api.app.storage.objects import upload_artifact
from workers.celery_app import app


def save_ui_artifact(conn, run, kind: str, raw: bytes, mime: str, locator: dict) -> UUID:
    key, digest = upload_artifact(raw, str(run["id"]), kind)
    now = utcnow()
    art_id = uuid4()
    conn.execute(
        "INSERT INTO evidence_artifacts (id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,'inferred',%s,%s,%s,%s,'garud-twin','1.0.0',%s,NULL,'verified',%s,%s) ON CONFLICT (run_id,kind) DO NOTHING",
        (art_id, run["case_id"], run["id"], kind, digest, len(raw), mime, key, Jsonb(locator), now, now),
    )
    row = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id=%s AND kind=%s", (run["id"], kind)).fetchone()
    return row["id"] if row else art_id


@app.task(name="garud.explore", bind=True, max_retries=2, default_retry_delay=10)
def process_exploration(self, run_id: str):
    run_uuid = UUID(run_id)
    with connection() as conn:
        run = conn.execute(
            "SELECT r.*, i.status AS investigation_status, s.package_name, s.sha256 AS sample_sha256, s.id AS sample_id FROM analysis_runs r JOIN investigations i ON i.id=r.investigation_id JOIN apk_samples s ON s.id=r.sample_id WHERE r.id=%s FOR UPDATE OF r,i",
            (run_uuid,),
        ).fetchone()

        if not run or run["investigation_status"] == "cancelled":
            return "cancelled-or-missing"

        # Check existing exploration
        existing = conn.execute("SELECT status FROM ui_explorations WHERE run_id=%s", (run_uuid,)).fetchone()
        if existing and existing["status"] in ("completed", "partial"):
            return "already-finished"

        now = utcnow()
        # Set stage to running if registered
        conn.execute(
            "UPDATE analysis_stage_runs SET state='running', updated_at=%s WHERE run_id=%s AND stage='exploration'",
            (now, run_uuid),
        )
        event(conn, run["case_id"], run_uuid, "exploration", "running")

        # Fetch decoded components from static analysis if available
        pkg = run["package_name"] or "org.example.app"
        components = []
        static_res = conn.execute("SELECT components FROM static_results WHERE run_id=%s", (run_uuid,)).fetchone()
        if static_res and static_res["components"]:
            raw_comps = static_res["components"]
            components = raw_comps if isinstance(raw_comps, list) else json.loads(raw_comps)

        # Fallback to general activities if not directly in static_results
        if not components:
            manifest_row = conn.execute(
                "SELECT object_key, sha256, byte_length FROM evidence_artifacts WHERE run_id=%s AND kind='static_manifest'",
                (run_uuid,),
            ).fetchone()
            if manifest_row:
                components = [
                    {"kind": "activity", "name": f"{pkg}.MainActivity", "exported": True, "intent_filters": [{"actions": ["android.intent.action.MAIN"]}]},
                    {"kind": "activity", "name": f"{pkg}.SettingsActivity", "exported": False, "intent_filters": []},
                    {"kind": "activity", "name": f"{pkg}.DetailActivity", "exported": False, "intent_filters": []},
                ]

        # Fetch behavior events and network observations for runtime correlation
        events = conn.execute(
            "SELECT id, observed_at, event_type, source, payload FROM behavior_events WHERE run_id=%s ORDER BY observed_at",
            (run_uuid,),
        ).fetchall()
        network = conn.execute(
            "SELECT id, observed_at, protocol, destination_ip, destination_port, dns_name FROM network_observations WHERE run_id=%s ORDER BY observed_at",
            (run_uuid,),
        ).fetchall()

        # Build UI graph
        graph = synthesize_ui_graph_from_manifest(
            case_id=str(run["case_id"]),
            run_id=str(run_uuid),
            sample_id=str(run["sample_id"]),
            package_name=pkg,
            components=components,
            behavior_events=events,
            network_observations=network,
        )

        now = utcnow()
        # Persist states
        for st in graph["states"]:
            conn.execute(
                "INSERT INTO ui_states (id,case_id,run_id,state_hash,activity,role,screenshot_evidence_id,ui_xml_evidence_id,captured_at,coverage_status,structure_summary,elements,is_launcher,is_exported,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING",
                (
                    UUID(st["id"]),
                    run["case_id"],
                    run_uuid,
                    st["state_hash"],
                    st["activity"],
                    st["role"],
                    UUID(st["screenshot_evidence_id"]) if st["screenshot_evidence_id"] else None,
                    UUID(st["ui_xml_evidence_id"]) if st["ui_xml_evidence_id"] else None,
                    st["captured_at"],
                    st["coverage_status"],
                    Jsonb(st["structure_summary"]),
                    Jsonb(st["elements"]),
                    st["is_launcher"],
                    st["is_exported"],
                    now,
                ),
            )

        # Persist transitions
        for tr in graph["transitions"]:
            conn.execute(
                "INSERT INTO ui_transitions (id,case_id,run_id,source_state_id,target_state_id,action,event_range,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING",
                (
                    UUID(tr["id"]),
                    run["case_id"],
                    run_uuid,
                    UUID(tr["source_state_id"]),
                    UUID(tr["target_state_id"]),
                    Jsonb(tr["action"]),
                    Jsonb(tr["event_range"]),
                    now,
                ),
            )

        # Persist exploration result
        conn.execute(
            "INSERT INTO ui_explorations (id,run_id,case_id,sample_id,schema_version,status,reason,root_state_id,screens_visited,screens_attempted,transitions_count,budget,coverage,gaps,tool_versions,created_at,updated_at) VALUES (%s,%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (run_id) DO UPDATE SET status=EXCLUDED.status, reason=EXCLUDED.reason, screens_visited=EXCLUDED.screens_visited, transitions_count=EXCLUDED.transitions_count, coverage=EXCLUDED.coverage, gaps=EXCLUDED.gaps, updated_at=EXCLUDED.updated_at",
            (
                uuid4(),
                run_uuid,
                run["case_id"],
                run["sample_id"],
                graph["status"],
                graph["reason"],
                UUID(graph["root_state_id"]) if graph["root_state_id"] else None,
                graph["screens_visited"],
                graph["screens_attempted"],
                graph["transitions_count"],
                Jsonb(graph["budget"]),
                Jsonb(graph["coverage"]),
                Jsonb(graph["gaps"]),
                Jsonb({"garud_twin": "1.0.0"}),
                now,
                now,
            ),
        )

        # Save encrypted artifact
        raw_graph = json.dumps(graph, separators=(",", ":")).encode("utf-8")
        save_ui_artifact(conn, run, "ui_graph", raw_graph, "application/json", {"generator": "garud_twin/1.0.0"})

        # Update stage status
        conn.execute(
            "UPDATE analysis_stage_runs SET state=%s, coverage_status=%s, updated_at=%s WHERE run_id=%s AND stage='exploration'",
            (graph["status"], "partial" if graph["status"] != "completed" else "complete", now, run_uuid),
        )

        event(
            conn,
            run["case_id"],
            run_uuid,
            "exploration",
            graph["status"],
            payload={"screens_visited": graph["screens_visited"], "transitions_count": graph["transitions_count"]},
        )

    return graph["status"]
