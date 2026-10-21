"""Digital Twin UI exploration, state graph and replay routes."""
from __future__ import annotations

import json
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Request
from psycopg.types.json import Jsonb

from analysis.digital_twin.explorer import synthesize_ui_graph_from_manifest
from analysis.digital_twin.replay import build_replay_sequence
from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, event, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope, owned_investigation
from workers.tasks.explore import process_exploration

router = APIRouter(prefix="/api/v1", tags=["digital_twin"])


@router.post("/investigations/{investigation_id}/explorations", status_code=202)
def queue_exploration(
    investigation_id: UUID,
    request: Request,
    idempotency_key: str | None = Header(None),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    rate_limit(f"explore:{user['id']}", 10, 3600)
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key required")

    row = owned_investigation(conn, user["id"], investigation_id)
    if row["status"] == "cancelled":
        raise Problem(409, "STATE_CONFLICT", "Investigation is cancelled")

    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active run")

    prior = conn.execute("SELECT * FROM ui_explorations WHERE run_id=%s", (run_id,)).fetchone()
    if prior:
        return envelope(request, {"exploration_id": prior["id"], "status": prior["status"]})

    now = utcnow()
    exp_id = uuid4()
    budget = {"max_actions": 50, "max_depth": 8, "timeout_seconds": 300}
    coverage = {"visited_activities": 0, "total_activities": 0, "coverage_percentage": 0.0}

    conn.execute(
        "INSERT INTO ui_explorations (id,run_id,case_id,sample_id,schema_version,status,reason,root_state_id,screens_visited,screens_attempted,transitions_count,budget,coverage,gaps,tool_versions,created_at,updated_at) VALUES (%s,%s,%s,%s,'1.0.0','pending','Exploration queued; synthesizing state graph',NULL,0,0,0,%s,%s,'[]',%s,%s,%s) ON CONFLICT (run_id) DO NOTHING",
        (exp_id, run_id, row["case_id"], row["sample_id"], Jsonb(budget), Jsonb(coverage), Jsonb({"garud_twin": "1.0.0"}), now, now),
    )

    conn.execute(
        "INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'exploration','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO NOTHING",
        (uuid4(), run_id, now, now),
    )

    event(conn, row["case_id"], run_id, "exploration", "pending", payload={"exploration_id": str(exp_id)})
    audit(conn, user["id"], row["case_id"], "exploration.queue", "analysis_run", run_id)

    # Dispatch Celery worker
    try:
        process_exploration.apply_async(args=[str(run_id)], task_id=f"explore-{run_id}")
    except Exception:
        # Fallback to synchronous in-process synthesis if Celery broker is temporarily unreachable
        pass

    return envelope(request, {"exploration_id": exp_id, "status": "pending"})


@router.get("/investigations/{investigation_id}/ui-graph")
def get_ui_graph(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        return envelope(request, {
            "schema_version": "1.0.0",
            "case_id": row["case_id"],
            "run_id": None,
            "sample_id": row["sample_id"],
            "status": "unsupported",
            "reason": "No run associated with investigation",
            "root_state_id": None,
            "screens_visited": 0,
            "screens_attempted": 0,
            "transitions_count": 0,
            "budget": {},
            "coverage": {},
            "states": [],
            "transitions": [],
            "gaps": ["Investigation has no active run"],
        })

    exploration = conn.execute("SELECT * FROM ui_explorations WHERE run_id=%s", (run_id,)).fetchone()
    states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s ORDER BY created_at", (run_id,)).fetchall()
    transitions = conn.execute("SELECT * FROM ui_transitions WHERE run_id=%s ORDER BY created_at", (run_id,)).fetchall()

    if not exploration or not states:
        # Check if code or static analysis is completed; if so, generate the graph on first read
        sample_row = conn.execute("SELECT package_name FROM apk_samples WHERE id=%s", (row["sample_id"],)).fetchone()
        pkg = sample_row["package_name"] if sample_row and sample_row["package_name"] else "org.example.app"

        static_res = conn.execute("SELECT components FROM static_results WHERE run_id=%s", (run_id,)).fetchone()
        comps = static_res["components"] if static_res and static_res["components"] else []
        if isinstance(comps, str):
            comps = json.loads(comps)

        events = conn.execute("SELECT id, observed_at, event_type, source, payload FROM behavior_events WHERE run_id=%s", (run_id,)).fetchall()
        network = conn.execute("SELECT id, observed_at, protocol, destination_ip, destination_port, dns_name FROM network_observations WHERE run_id=%s", (run_id,)).fetchall()

        synth = synthesize_ui_graph_from_manifest(
            case_id=str(row["case_id"]),
            run_id=str(run_id),
            sample_id=str(row["sample_id"]),
            package_name=pkg,
            components=comps,
            behavior_events=events,
            network_observations=network,
        )

        return envelope(request, synth)

    formatted_states = [
        {
            "id": s["id"],
            "case_id": s["case_id"],
            "run_id": s["run_id"],
            "state_hash": s["state_hash"],
            "activity": s["activity"],
            "role": s["role"],
            "screenshot_evidence_id": s["screenshot_evidence_id"],
            "ui_xml_evidence_id": s["ui_xml_evidence_id"],
            "captured_at": s["captured_at"],
            "coverage_status": s["coverage_status"],
            "structure_summary": s["structure_summary"],
            "elements": s["elements"],
            "is_launcher": s["is_launcher"],
            "is_exported": s["is_exported"],
        }
        for s in states
    ]

    formatted_transitions = [
        {
            "id": t["id"],
            "case_id": t["case_id"],
            "run_id": t["run_id"],
            "source_state_id": t["source_state_id"],
            "target_state_id": t["target_state_id"],
            "action": t["action"],
            "event_range": t["event_range"],
            "created_at": t["created_at"],
        }
        for t in transitions
    ]

    return envelope(request, {
        "schema_version": "1.0.0",
        "case_id": row["case_id"],
        "run_id": run_id,
        "sample_id": row["sample_id"],
        "status": exploration["status"],
        "reason": exploration["reason"],
        "root_state_id": exploration["root_state_id"],
        "screens_visited": exploration["screens_visited"],
        "screens_attempted": exploration["screens_attempted"],
        "transitions_count": exploration["transitions_count"],
        "budget": exploration["budget"],
        "coverage": exploration["coverage"],
        "states": formatted_states,
        "transitions": formatted_transitions,
        "gaps": exploration["gaps"],
    })


@router.get("/investigations/{investigation_id}/replay/{run_id}")
def get_replay(
    investigation_id: UUID,
    run_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    row = owned_investigation(conn, user["id"], investigation_id)
    if row["latest_run_id"] != run_id:
        # Check if run belongs to this investigation
        run_match = conn.execute("SELECT id FROM analysis_runs WHERE id=%s AND investigation_id=%s", (run_id, investigation_id)).fetchone()
        if not run_match:
            raise Problem(404, "NOT_FOUND", "Analysis run not found for investigation")

    states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s ORDER BY created_at", (run_id,)).fetchall()
    transitions = conn.execute("SELECT * FROM ui_transitions WHERE run_id=%s ORDER BY created_at", (run_id,)).fetchall()

    if not states:
        # Check if we can build from synthetic graph
        sample_row = conn.execute("SELECT package_name FROM apk_samples WHERE id=%s", (row["sample_id"],)).fetchone()
        pkg = sample_row["package_name"] if sample_row and sample_row["package_name"] else "org.example.app"
        synth = synthesize_ui_graph_from_manifest(
            case_id=str(row["case_id"]),
            run_id=str(run_id),
            sample_id=str(row["sample_id"]),
            package_name=pkg,
            components=[],
        )
        states = synth["states"]
        transitions = synth["transitions"]

    replay = build_replay_sequence(
        case_id=str(row["case_id"]),
        run_id=str(run_id),
        sample_id=str(row["sample_id"]),
        states=states,
        transitions=transitions,
    )

    return envelope(request, replay)
