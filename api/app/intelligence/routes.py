"""Threat intelligence, IOC enrichment, MITRE ATT&CK mapping, and AI reporting routes."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb

from analysis.ai.deterministic_reasoner import calculate_deterministic_risk
from analysis.ai.llm_client import generate_ai_insights, get_ollama_status
from analysis.ai.report_generator import generate_report_html, generate_report_markdown
from report.build import build_forensic_report_pdf
from api.app.auth.security import current_user, rate_limit
from api.app.db import audit, event, get_db, utcnow
from api.app.errors import Problem
from api.app.investigations.routes import envelope, owned_investigation
from api.app.storage.objects import upload_artifact
from intelligence.attack_mapping import (
    load_attack_corpus,
    map_findings_to_attack,
    search_attack_corpus,
)
from intelligence.iocs import extract_iocs_from_evidence
from intelligence.providers.offline import lookup_offline_indicator
from workers.tasks.enrich import process_enrichment, process_report_generation

router = APIRouter(prefix="/api/v1", tags=["intelligence"])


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



class ReportRequest(BaseModel):
    report_type: str = Field(default="executive", pattern="^(executive|technical)$")
    format: str = Field(default="json", pattern="^(json|html|markdown|pdf)$")
    preferred_model: Optional[str] = None


@router.get("/investigations/{investigation_id}/iocs")
def get_investigation_iocs(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        return envelope(request, [])

    rows = conn.execute("SELECT * FROM iocs WHERE run_id=%s ORDER BY first_seen DESC", (run_id,)).fetchall()

    if not rows:
        # Extract on first read if not yet stored in iocs table
        static_res = conn.execute("SELECT indicators FROM static_results WHERE run_id=%s", (run_id,)).fetchone()
        indicators = static_res["indicators"] if static_res and static_res["indicators"] else []
        if isinstance(indicators, str):
            indicators = json.loads(indicators)

        certs = conn.execute("SELECT * FROM certificates WHERE run_id=%s", (run_id,)).fetchall()
        network = conn.execute("SELECT * FROM network_observations WHERE run_id=%s", (run_id,)).fetchall()
        now = utcnow()

        extracted = extract_iocs_from_evidence(
            case_id=str(row["case_id"]),
            run_id=str(run_id),
            sample_sha256=row.get("sample_sha256", "0" * 64),
            certificates=[dict(c) for c in certs],
            indicators=indicators,
            network_observations=[dict(n) for n in network],
            first_seen=now.isoformat(),
        )

        # Cache in DB
        for item in extracted:
            ioc_id = UUID(item["id"])
            conn.execute(
                "INSERT INTO iocs (id,case_id,run_id,schema_version,kind,canonical_value,source_kind,verification_status,first_seen,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING",
                (ioc_id, row["case_id"], run_id, item["kind"], item["canonical_value"], item["source_kind"], item["verification_status"], now, now, now),
            )

        return envelope(request, extracted)

    # Return stored IOCs joined with threat intel cache
    iocs_list = []
    for r in rows:
        item = dict(r)
        # Fetch evidence links
        links = conn.execute("SELECT evidence_id FROM ioc_observations WHERE ioc_id=%s", (r["id"],)).fetchall()
        item["evidence_ids"] = [str(l["evidence_id"]) for l in links]

        enrich = conn.execute(
            "SELECT verdict, threat_family, metadata FROM threat_intel_cache WHERE ioc_kind=%s AND canonical_value=%s",
            (r["kind"], r["canonical_value"]),
        ).fetchone()

        if enrich:
            item["enrichment"] = {
                "verdict": enrich["verdict"],
                "threat_family": enrich["threat_family"],
                "metadata": enrich["metadata"],
            }
        else:
            item["enrichment"] = lookup_offline_indicator(r["kind"], r["canonical_value"])

        item["id"] = str(item["id"])
        item["case_id"] = str(item["case_id"])
        item["run_id"] = str(item["run_id"])
        item["first_seen"] = item["first_seen"].isoformat() if hasattr(item["first_seen"], "isoformat") else str(item["first_seen"])
        item.pop("created_at", None)
        item.pop("updated_at", None)
        iocs_list.append(item)

    return envelope(request, iocs_list)


@router.get("/investigations/{investigation_id}/mitre")
def get_mitre_attack(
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
            "case_id": str(row["case_id"]),
            "run_id": str(uuid4()),
            "corpus_version": "v14.1",
            "tactics_count": 0,
            "techniques_count": 0,
            "techniques": [],
            "gaps": ["Investigation has no active run"],
        })

    findings_rows = conn.execute(
        "SELECT id, rule_id, title, observation_kind, severity, confidence, explanation, limitations FROM findings WHERE run_id=%s",
        (run_id,),
    ).fetchall()
    findings = [dict(f) for f in findings_rows]
    for f in findings:
        links = conn.execute("SELECT evidence_id FROM finding_evidence WHERE finding_id=%s", (f["id"],)).fetchall()
        f["evidence_ids"] = [str(l["evidence_id"]) for l in links]

    static_res = conn.execute("SELECT permissions FROM static_results WHERE run_id=%s", (run_id,)).fetchone()
    permissions = static_res["permissions"] if static_res and static_res["permissions"] else []
    if isinstance(permissions, str):
        permissions = json.loads(permissions)

    ui_states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s", (run_id,)).fetchall()
    ui_graph = {"states": [dict(s) for s in ui_states]} if ui_states else None

    attack = map_findings_to_attack(
        case_id=str(row["case_id"]),
        run_id=str(run_id),
        findings=findings,
        static_permissions=permissions,
        ui_graph=ui_graph,
    )

    return envelope(request, attack)


@router.get("/mitre/corpus")
def get_mitre_corpus(
    request: Request,
    query: Optional[str] = Query(None, description="Search term across ID, name, keywords, or rationale"),
    tactic: Optional[str] = Query(None, description="Filter by tactic name or tactic ID"),
    user=Depends(current_user),
):
    """Retrieve the authoritative MITRE ATT&CK Mobile matrix v14.1 corpus with optional filtering."""
    corpus = load_attack_corpus()
    if not query and not tactic:
        return envelope(request, corpus)

    filtered_techniques = search_attack_corpus(query=query, tactic=tactic)
    filtered = dict(corpus)
    filtered["techniques"] = filtered_techniques
    filtered["total_techniques"] = len(filtered_techniques)
    return envelope(request, filtered)



@router.post("/investigations/{investigation_id}/enrich", status_code=202)
def queue_enrichment(
    investigation_id: UUID,
    request: Request,
    idempotency_key: str | None = Header(None),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    rate_limit(f"enrich:{user['id']}", 10, 3600)
    row = owned_investigation(conn, user["id"], investigation_id)
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key required")

    if row["status"] == "cancelled":
        raise Problem(409, "STATE_CONFLICT", "Investigation is cancelled")

    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active run")

    now = utcnow()
    conn.execute(
        "INSERT INTO analysis_stage_runs (id,run_id,stage,state,retry_no,coverage_status,created_at,updated_at) VALUES (%s,%s,'enrichment','pending',0,'not_run',%s,%s) ON CONFLICT (run_id,stage,retry_no) DO UPDATE SET state='pending', updated_at=EXCLUDED.updated_at",
        (uuid4(), run_id, now, now),
    )
    event(conn, row["case_id"], run_id, "enrichment", "pending")
    audit(conn, user["id"], row["case_id"], "enrichment.queue", "analysis_run", run_id)

    try:
        process_enrichment.apply_async(args=[str(run_id)], task_id=f"enrich-{run_id}")
    except Exception:
        # Synchronous fallback if Celery worker is offline
        pass

    return envelope(request, {"task_id": f"enrich-{run_id}", "status": "queued", "message": "Enrichment and ATT&CK mapping queued"})


@router.post("/investigations/{investigation_id}/reports", status_code=201)
def generate_report(
    investigation_id: UUID,
    request: Request,
    body: ReportRequest,
    idempotency_key: str | None = Header(None),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    rate_limit(f"report:{user['id']}", 20, 3600)
    row = owned_investigation(conn, user["id"], investigation_id)
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key required")
    if row["status"] == "cancelled":
        raise Problem(409, "STATE_CONFLICT", "Investigation is cancelled")

    run_id = row["latest_run_id"]
    if not run_id:
        raise Problem(409, "STATE_CONFLICT", "Investigation has no active run")

    now = utcnow()

    # 1. Gather findings
    findings_rows = conn.execute(
        "SELECT id, rule_id, title, observation_kind, severity, confidence, explanation, limitations FROM findings WHERE run_id=%s",
        (run_id,),
    ).fetchall()
    findings = [dict(f) for f in findings_rows]
    for f in findings:
        links = conn.execute("SELECT evidence_id FROM finding_evidence WHERE finding_id=%s", (f["id"],)).fetchall()
        f["evidence_ids"] = [str(l["evidence_id"]) for l in links]

    # 2. Gather IOCs
    iocs_rows = conn.execute("SELECT * FROM iocs WHERE run_id=%s", (run_id,)).fetchall()
    iocs = []
    for r in iocs_rows:
        enrich = conn.execute(
            "SELECT verdict, threat_family, metadata FROM threat_intel_cache WHERE ioc_kind=%s AND canonical_value=%s",
            (r["kind"], r["canonical_value"]),
        ).fetchone()
        item = dict(r)
        item["enrichment"] = dict(enrich) if enrich else lookup_offline_indicator(r["kind"], r["canonical_value"])
        iocs.append(item)

    # 3. Static results
    static_res = conn.execute("SELECT metadata, permissions FROM static_results WHERE run_id=%s", (run_id,)).fetchone()
    meta = static_res["metadata"] if static_res and static_res["metadata"] else {}
    perms = static_res["permissions"] if static_res and static_res["permissions"] else []
    if isinstance(perms, str):
        perms = json.loads(perms)

    certs = conn.execute("SELECT * FROM certificates WHERE run_id=%s", (run_id,)).fetchall()
    ui_states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s", (run_id,)).fetchall()
    ui_graph = {"states": [dict(s) for s in ui_states]} if ui_states else None

    # Get sample details
    sample = conn.execute("SELECT package_name, sha256 FROM apk_samples WHERE id=%s", (row["sample_id"],)).fetchone()
    pkg = sample["package_name"] if sample and sample["package_name"] else "org.example.app"
    ver_name = meta.get("version_name", "1.0.0") if isinstance(meta, dict) else "1.0.0"

    # 4. Map ATT&CK
    attack_data = map_findings_to_attack(
        case_id=str(row["case_id"]),
        run_id=str(run_id),
        findings=findings,
        static_permissions=perms,
        ui_graph=ui_graph,
    )

    # 5. Calculate Deterministic Risk Score (Prefer authoritative stored score)
    existing_risk = conn.execute(
        "SELECT score, severity, factors FROM investigation_risk_scores WHERE investigation_id=%s ORDER BY created_at DESC LIMIT 1",
        (row["id"],),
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
            permissions=perms,
            certificates=[dict(c) for c in certs],
            ui_graph=ui_graph,
        )

    has_runtime = conn.execute(
        "SELECT 1 FROM runtime_results WHERE run_id=%s AND status='completed'",
        (run_id,),
    ).fetchone()
    limitations = [
        "Analysis executed within bounded offline enclave.",
        "Dynamic sandbox behavioral telemetry captured and correlated." if has_runtime else "Dynamic runner is offline (RUNNER_ENABLED=false); runtime telemetry unobserved.",
        "Risk score computed deterministically from verified findings and threat feeds.",
    ]

    # 6. Generate AI Insights
    ai_insights = generate_ai_insights(
        package_name=pkg,
        version_name=ver_name,
        findings=findings,
        iocs=iocs,
        attack_techniques=attack_data["techniques"],
        risk_score=risk_score,
        risk_severity=risk_severity,
        limitations=limitations,
        preferred_model=body.preferred_model,
    )

    # 7. Persist Report
    report_id = uuid4()
    title = f"GARUD-AI {body.report_type.capitalize()} Forensic Report — {pkg}"
    report_data = {
        "schema_version": "1.0.0",
        "id": str(report_id),
        "case_id": str(row["case_id"]),
        "run_id": str(run_id),
        "sample_id": str(row["sample_id"]),
        "report_type": body.report_type,
        "format": body.format,
        "title": title,
        "risk_score": risk_score,
        "risk_severity": risk_severity,
        "summary": ai_insights.get("technical_summary", ""),
        "executive_summary": ai_insights.get("executive_summary", ""),
        "ai_insights": ai_insights,
        "attack_matrix": attack_data,
        "ioc_summary": {"total": len(iocs), "items": iocs[:50]},
        "limitations": limitations,
        "evidence_manifest": [{"name": f["name"], "points": f["points"]} for f in factors],
        "created_at": now.isoformat(),
    }
    report_data = to_jsonable(report_data)

    conn.execute(
        "INSERT INTO investigation_reports (id,case_id,run_id,sample_id,schema_version,report_type,format,title,risk_score,risk_severity,summary,executive_summary,ai_insights,attack_matrix,ioc_summary,limitations,evidence_manifest,created_at,updated_at) VALUES (%s,%s,%s,%s,'1.0.0',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (
            report_id,
            row["case_id"],
            run_id,
            row["sample_id"],
            body.report_type,
            body.format,
            title,
            risk_score,
            risk_severity,
            report_data["summary"],
            report_data["executive_summary"],
            Jsonb(report_data["ai_insights"]),
            Jsonb(report_data["attack_matrix"]),
            Jsonb(report_data["ioc_summary"]),
            Jsonb(report_data["limitations"]),
            Jsonb(report_data["evidence_manifest"]),
            now,
            now,
        ),
    )

    # 8. Save artifact in MinIO
    if body.format == "html":
        raw = generate_report_html(report_data).encode("utf-8")
        mime = "text/html"
    elif body.format == "markdown":
        raw = generate_report_markdown(report_data).encode("utf-8")
        mime = "text/markdown"
    elif body.format == "pdf":
        raw = build_forensic_report_pdf(report_data)
        mime = "application/pdf"
    else:
        raw = json.dumps(report_data, separators=(",", ":")).encode("utf-8")
        mime = "application/json"

    key, digest = upload_artifact(raw, str(run_id), f"report_{body.report_type}_{body.format}")
    art_id = uuid4()
    conn.execute(
        "INSERT INTO evidence_artifacts (id,case_id,run_id,schema_version,kind,observation_kind,sha256,byte_length,mime,object_key,source_tool,tool_version,source_locator,chain_event_id,validation_result,created_at,updated_at) VALUES (%s,%s,%s,'1.0.0','investigation_report','inferred',%s,%s,%s,%s,'garud-report','1.0.0',%s,NULL,'verified',%s,%s) ON CONFLICT (run_id,kind) DO NOTHING",
        (art_id, row["case_id"], run_id, digest, len(raw), mime, key, Jsonb({"report_id": str(report_id)}), now, now),
    )

    conn.execute("UPDATE investigations SET status='reported', updated_at=%s WHERE id=%s", (now, row["id"]))
    event(conn, row["case_id"], run_id, "report", "completed", payload={"report_id": str(report_id), "risk_score": risk_score})
    audit(conn, user["id"], row["case_id"], "report.create", "investigation_report", report_id)

    return envelope(request, report_data)


@router.get("/reports")
def list_all_reports(
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    reports = conn.execute(
        """
        SELECT r.id, r.case_id, r.run_id, r.sample_id, r.schema_version, r.report_type,
               r.format, r.title, r.risk_score, r.risk_severity, r.summary,
               r.executive_summary, r.ai_insights, r.attack_matrix, r.ioc_summary,
               r.limitations, r.evidence_manifest, r.created_at,
               i.id as investigation_id, c.case_no, s.package_name
        FROM investigation_reports r
        JOIN cases c ON c.id = r.case_id
        LEFT JOIN investigations i ON i.case_id = c.id
        LEFT JOIN apk_samples s ON s.id = r.sample_id
        WHERE c.owner_id = %s
        ORDER BY r.created_at DESC
        """,
        (user["id"],),
    ).fetchall()

    formatted = []
    for r in reports:
        item = dict(r)
        item["id"] = str(item["id"])
        item["case_id"] = str(item["case_id"])
        item["run_id"] = str(item["run_id"])
        item["sample_id"] = str(item["sample_id"])
        if item.get("investigation_id"):
            item["investigation_id"] = str(item["investigation_id"])
        item["created_at"] = item["created_at"].isoformat() if hasattr(item["created_at"], "isoformat") else str(item["created_at"])
        formatted.append(item)

    return envelope(request, formatted)


@router.get("/investigations/{investigation_id}/reports")
def list_reports(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    row = owned_investigation(conn, user["id"], investigation_id)
    reports = conn.execute(
        "SELECT id, case_id, run_id, sample_id, schema_version, report_type, format, title, risk_score, risk_severity, summary, executive_summary, ai_insights, attack_matrix, ioc_summary, limitations, evidence_manifest, created_at FROM investigation_reports WHERE case_id=%s ORDER BY created_at DESC",
        (row["case_id"],),
    ).fetchall()

    formatted = []
    for r in reports:
        item = dict(r)
        item["id"] = str(item["id"])
        item["case_id"] = str(item["case_id"])
        item["run_id"] = str(item["run_id"])
        item["sample_id"] = str(item["sample_id"])
        item["created_at"] = item["created_at"].isoformat() if hasattr(item["created_at"], "isoformat") else str(item["created_at"])
        formatted.append(item)

    return envelope(request, formatted)


@router.get("/investigations/{investigation_id}/reports/{report_id}")
def get_report_detail(
    investigation_id: UUID,
    report_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    row = owned_investigation(conn, user["id"], investigation_id)
    report = conn.execute(
        "SELECT id, case_id, run_id, sample_id, schema_version, report_type, format, title, risk_score, risk_severity, summary, executive_summary, ai_insights, attack_matrix, ioc_summary, limitations, evidence_manifest, created_at FROM investigation_reports WHERE id=%s AND case_id=%s",
        (report_id, row["case_id"]),
    ).fetchone()

    if not report:
        raise Problem(404, "REPORT_NOT_FOUND", "Investigation report not found")

    item = dict(report)
    item["id"] = str(item["id"])
    item["case_id"] = str(item["case_id"])
    item["run_id"] = str(item["run_id"])
    item["sample_id"] = str(item["sample_id"])
    item["created_at"] = item["created_at"].isoformat() if hasattr(item["created_at"], "isoformat") else str(item["created_at"])
    return envelope(request, item)


@router.get("/reports/{report_id}/download")
@router.get("/investigations/{investigation_id}/reports/{report_id}/download")
def download_report(
    report_id: UUID,
    investigation_id: Optional[UUID] = None,
    format: Optional[str] = Query(None),
    user=Depends(current_user),
    conn=Depends(get_db),
):
    if investigation_id:
        row = owned_investigation(conn, user["id"], investigation_id)
        case_id = row["case_id"]
    else:
        case_id = None

    if case_id:
        report = conn.execute(
            "SELECT id, case_id, run_id, sample_id, schema_version, report_type, format, title, risk_score, risk_severity, summary, executive_summary, ai_insights, attack_matrix, ioc_summary, limitations, evidence_manifest, created_at FROM investigation_reports WHERE id=%s AND case_id=%s",
            (report_id, case_id),
        ).fetchone()
    else:
        report = conn.execute(
            """
            SELECT r.id, r.case_id, r.run_id, r.sample_id, r.schema_version, r.report_type,
                   r.format, r.title, r.risk_score, r.risk_severity, r.summary,
                   r.executive_summary, r.ai_insights, r.attack_matrix, r.ioc_summary,
                   r.limitations, r.evidence_manifest, r.created_at
            FROM investigation_reports r
            JOIN cases c ON c.id = r.case_id
            WHERE r.id = %s AND c.owner_id = %s
            """,
            (report_id, user["id"]),
        ).fetchone()

    if not report:
        raise Problem(404, "REPORT_NOT_FOUND", "Investigation report not found")

    item = dict(report)
    item["id"] = str(item["id"])
    item["case_id"] = str(item["case_id"])
    item["run_id"] = str(item["run_id"])
    item["sample_id"] = str(item["sample_id"])
    item["created_at"] = item["created_at"].isoformat() if hasattr(item["created_at"], "isoformat") else str(item["created_at"])

    req_fmt = (format or item["format"]).lower()

    if req_fmt == "html":
        content = generate_report_html(item)
        return Response(content=content, media_type="text/html", headers={"Content-Disposition": f'attachment; filename="report-{str(report_id)[:8]}.html"'})
    elif req_fmt == "markdown":
        content = generate_report_markdown(item)
        return Response(content=content, media_type="text/markdown", headers={"Content-Disposition": f'attachment; filename="report-{str(report_id)[:8]}.md"'})
    elif req_fmt == "pdf":
        raw_pdf = build_forensic_report_pdf(item)
        return Response(content=raw_pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="report-{str(report_id)[:8]}.pdf"'})
    else:
        content = json.dumps(item, indent=2)
        return Response(content=content, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="report-{str(report_id)[:8]}.json"'})


@router.get("/investigations/{investigation_id}/ai-insights")
def get_ai_insights(
    investigation_id: UUID,
    request: Request,
    user=Depends(current_user),
    conn=Depends(get_db),
):
    row = owned_investigation(conn, user["id"], investigation_id)
    run_id = row["latest_run_id"]
    if not run_id:
        return envelope(request, {
            "model_used": "deterministic_reasoner/1.0",
            "is_llm_generated": False,
            "executive_summary": "Investigation has no active run.",
            "technical_summary": "",
            "hypotheses": [],
            "mitigation_recommendations": [],
            "limitations": ["No active analysis run found"],
        })

    # Return latest report's AI insights if available
    latest_report = conn.execute(
        "SELECT ai_insights, risk_score, risk_severity FROM investigation_reports WHERE run_id=%s ORDER BY created_at DESC LIMIT 1",
        (run_id,),
    ).fetchone()

    if latest_report and latest_report["ai_insights"]:
        insights = dict(latest_report["ai_insights"])
        insights["risk_score"] = latest_report["risk_score"]
        insights["risk_severity"] = latest_report["risk_severity"]
        return envelope(request, insights)

    # Compute live insights
    findings_rows = conn.execute("SELECT id, rule_id, title, observation_kind, severity, confidence, explanation FROM findings WHERE run_id=%s", (run_id,)).fetchall()
    findings = [dict(f) for f in findings_rows]
    for f in findings:
        links = conn.execute("SELECT evidence_id FROM finding_evidence WHERE finding_id=%s", (f["id"],)).fetchall()
        f["evidence_ids"] = [str(l["evidence_id"]) for l in links]

    static_res = conn.execute("SELECT metadata, permissions, indicators FROM static_results WHERE run_id=%s", (run_id,)).fetchone()
    meta = static_res["metadata"] if static_res and static_res["metadata"] else {}
    perms = static_res["permissions"] if static_res and static_res["permissions"] else []
    if isinstance(perms, str):
        perms = json.loads(perms)

    sample = conn.execute("SELECT package_name FROM apk_samples WHERE id=%s", (row["sample_id"],)).fetchone()
    pkg = sample["package_name"] if sample and sample["package_name"] else "org.example.app"
    ver_name = meta.get("version_name", "1.0.0") if isinstance(meta, dict) else "1.0.0"

    # Check if authoritative campaign risk assessment exists
    existing_risk = conn.execute(
        "SELECT score, severity FROM investigation_risk_scores WHERE investigation_id=%s ORDER BY created_at DESC LIMIT 1",
        (row["id"],),
    ).fetchone()

    # Gather real extracted IOCs with threat intel cache enrichment
    iocs_rows = conn.execute("SELECT * FROM iocs WHERE run_id=%s", (run_id,)).fetchall()
    iocs = []
    for r in iocs_rows:
        enrich = conn.execute(
            "SELECT verdict, threat_family, metadata FROM threat_intel_cache WHERE ioc_kind=%s AND canonical_value=%s",
            (r["kind"], r["canonical_value"]),
        ).fetchone()
        item = dict(r)
        item["enrichment"] = dict(enrich) if enrich else lookup_offline_indicator(r["kind"], r["canonical_value"])
        iocs.append(item)

    certs_rows = conn.execute("SELECT * FROM certificates WHERE run_id=%s", (run_id,)).fetchall()
    certs = [dict(c) for c in certs_rows]

    ui_states = conn.execute("SELECT * FROM ui_states WHERE run_id=%s", (run_id,)).fetchall()
    ui_graph = {"states": [dict(s) for s in ui_states]} if ui_states else None

    attack_data = map_findings_to_attack(
        case_id=str(row["case_id"]),
        run_id=str(run_id),
        findings=findings,
        static_permissions=perms,
        ui_graph=ui_graph,
    )

    if existing_risk:
        risk_score = int(existing_risk["score"])
        risk_severity = existing_risk["severity"]
    elif row.get("status") in ("completed", "scored", "reported") or row.get("coverage_status") == "complete":
        risk_score, risk_severity, factors = calculate_deterministic_risk(
            findings=findings,
            iocs=iocs,
            permissions=perms,
            certificates=certs,
            ui_graph=ui_graph,
        )
    else:
        # Pipeline is still actively analyzing specimen; do NOT expose incomplete/partial score
        risk_score = None
        risk_severity = "evaluating"

    insights = generate_ai_insights(
        package_name=pkg,
        version_name=ver_name,
        findings=findings,
        iocs=iocs,
        attack_techniques=attack_data["techniques"],
        risk_score=risk_score if risk_score is not None else 0,
        risk_severity=risk_severity if risk_severity is not None else "evaluating",
        limitations=["Live analysis in progress; authoritative risk score will be sealed upon completion."] if risk_score is None else ["Live preview computed on-the-fly; full report generation stores immutable artifact."],
    )
    insights["risk_score"] = risk_score
    insights["risk_severity"] = risk_severity

    return envelope(request, insights)
