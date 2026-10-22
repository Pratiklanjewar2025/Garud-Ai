"""Forensic Evidence Custody Chain & Cryptographic Tamper-Evidence Verification.

Implements Phase 10 USP6:
- Append-only evidence custody events
- Cryptographic SHA-256 event chaining (hash of previous digest + event payload)
- Environment fingerprint & tool version tracking
- Full custody chain verification & tamper detection
"""
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
import sys
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4


def get_environment_fingerprint() -> Dict[str, Any]:
    """Capture runtime environment telemetry for forensic custody integrity."""
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "python_version": sys.version.split()[0],
        "runner_enabled": os.getenv("RUNNER_ENABLED", "false").lower() == "true",
        "container_id": os.getenv("HOSTNAME", "local-host"),
        "platform_machine": platform.machine(),
    }


def get_default_tool_versions() -> Dict[str, str]:
    """Capture tool and analyzer versions."""
    return {
        "androguard": "4.1.4",
        "apksigner": "0.9 (Debian 35.0.2-1)",
        "jadx": "1.5.0",
        "apktool": "2.9.3",
        "risk_engine": "risk_engine/v1.0",
        "forensic_chain": "custody/v1.0",
    }


def canonical_json(data: Any) -> str:
    """Deterministic JSON serialization with sorted keys."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def compute_event_digest(
    previous_digest: Optional[str],
    event_id: str,
    case_id: str,
    artifact_id: Optional[str],
    action: str,
    occurred_at: str,
    before_hash: str,
    after_hash: str,
    env_fingerprint: Dict[str, Any],
    tool_versions: Dict[str, Any],
) -> str:
    """Compute SHA-256 cryptographic digest of a custody event chained to the previous digest."""
    payload = canonical_json({
        "previous_digest": previous_digest or "GENESIS",
        "event_id": str(event_id),
        "case_id": str(case_id),
        "artifact_id": str(artifact_id) if artifact_id else None,
        "action": action,
        "occurred_at": str(occurred_at),
        "before_hash": before_hash or "",
        "after_hash": after_hash or "",
        "environment_fingerprint": env_fingerprint or {},
        "tool_versions": tool_versions or {},
    })
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def get_latest_custody_event(conn: Any, case_id: UUID) -> Optional[Dict[str, Any]]:
    """Retrieve the head of the custody event chain for a case (the event not yet referenced as previous)."""
    # Head of the chain is the row whose event_digest is not used as previous_event_digest by any other row
    row = conn.execute(
        """
        SELECT id, event_digest, occurred_at, created_at
        FROM custody_events
        WHERE case_id = %s
          AND event_digest NOT IN (
              SELECT previous_event_digest
              FROM custody_events
              WHERE case_id = %s AND previous_event_digest IS NOT NULL
          )
        ORDER BY created_at DESC, id DESC
        LIMIT 1
        """,
        (case_id, case_id),
    ).fetchone()
    if row:
        return dict(row)
    # Fallback to order by created_at DESC if empty or edge case
    row = conn.execute(
        """
        SELECT id, event_digest, occurred_at, created_at
        FROM custody_events
        WHERE case_id = %s
        ORDER BY created_at DESC, id DESC
        LIMIT 1
        """,
        (case_id,),
    ).fetchone()
    return dict(row) if row else None


def record_custody_event(
    conn: Any,
    case_id: UUID,
    actor_id: UUID,
    action: str,
    investigation_id: Optional[UUID] = None,
    artifact_id: Optional[UUID] = None,
    before_hash: str = "",
    after_hash: str = "",
    occurred_at: Optional[datetime] = None,
    environment_fingerprint: Optional[Dict[str, Any]] = None,
    tool_versions: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Append a new tamper-evident custody event into the cryptographic chain."""
    event_id = uuid4()
    now_occurred = occurred_at or datetime.now(timezone.utc)
    if now_occurred.tzinfo is None:
        now_occurred = now_occurred.replace(tzinfo=timezone.utc)
    now_iso = now_occurred.isoformat()
    now_created = datetime.now(timezone.utc)

    env = environment_fingerprint or get_environment_fingerprint()
    tools = tool_versions or get_default_tool_versions()

    # Find previous digest in this case's chain
    latest = get_latest_custody_event(conn, case_id)
    prev_digest = latest["event_digest"] if latest else None

    digest = compute_event_digest(
        previous_digest=prev_digest,
        event_id=str(event_id),
        case_id=str(case_id),
        artifact_id=str(artifact_id) if artifact_id else None,
        action=action,
        occurred_at=now_iso,
        before_hash=before_hash,
        after_hash=after_hash,
        env_fingerprint=env,
        tool_versions=tools,
    )

    conn.execute(
        """
        INSERT INTO custody_events (
            id, case_id, investigation_id, artifact_id, actor_id,
            action, occurred_at, before_hash, after_hash,
            previous_event_digest, event_digest,
            environment_fingerprint, tool_versions, created_at
        ) VALUES (
            %s, %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s,
            %s, %s, %s
        )
        """,
        (
            event_id,
            case_id,
            investigation_id,
            artifact_id,
            actor_id,
            action,
            now_occurred,
            before_hash,
            after_hash,
            prev_digest,
            digest,
            json.dumps(env),
            json.dumps(tools),
            now_created,
        ),
    )

    return {
        "event_id": str(event_id),
        "case_id": str(case_id),
        "investigation_id": str(investigation_id) if investigation_id else None,
        "artifact_id": str(artifact_id) if artifact_id else None,
        "actor_id": str(actor_id),
        "action": action,
        "occurred_at": now_iso,
        "before_hash": before_hash,
        "after_hash": after_hash,
        "previous_event_digest": prev_digest,
        "event_digest": digest,
        "environment_fingerprint": env,
        "tool_versions": tools,
        "signature_valid": True,
    }


def verify_custody_chain(conn: Any, case_id: UUID) -> Dict[str, Any]:
    """Verify cryptographic integrity of the append-only custody chain for a case.

    Returns:
        dict matching CustodyChain schema:
        - chain_status: 'verified' | 'tampered'
        - verified_events_count: int
        - tampered_events_count: int
        - custody_events: list of validated event objects
        - violations: list of failure details if tampered
    """
    rows = conn.execute(
        """
        SELECT ce.*, ea.sha256 as artifact_current_sha256, ea.kind as artifact_kind
        FROM custody_events ce
        LEFT JOIN evidence_artifacts ea ON ce.artifact_id = ea.id
        WHERE ce.case_id = %s
        """,
        (case_id,),
    ).fetchall()

    # Order rows by traversing the cryptographic chain from root (previous_event_digest is None) to head
    by_prev: Dict[Optional[str], Any] = {}
    for r in rows:
        prev = r["previous_event_digest"]
        by_prev[prev] = r

    ordered_rows = []
    curr_prev = None
    visited = set()
    while curr_prev in by_prev and curr_prev not in visited:
        next_row = by_prev[curr_prev]
        ordered_rows.append(next_row)
        dig = next_row["event_digest"]
        visited.add(dig)
        curr_prev = dig

    # If any unlinked rows exist (broken links or multiple heads), append remaining
    for r in rows:
        if r["event_digest"] not in visited:
            ordered_rows.append(r)

    events: List[Dict[str, Any]] = []
    violations: List[Dict[str, Any]] = []
    expected_prev_digest: Optional[str] = None

    for row in ordered_rows:
        eid = str(row["id"])
        occurred_dt = row["occurred_at"]
        if occurred_dt.tzinfo is None:
            occurred_dt = occurred_dt.replace(tzinfo=timezone.utc)
        occurred_iso = occurred_dt.isoformat()

        prev_digest = row["previous_event_digest"]
        recorded_digest = row["event_digest"]
        env = row["environment_fingerprint"] or {}
        tools = row["tool_versions"] or {}
        art_id = str(row["artifact_id"]) if row["artifact_id"] else None

        # 1. Verify hash chaining to previous event
        if prev_digest != expected_prev_digest:
            violations.append({
                "event_id": eid,
                "reason": f"Broken chain link: expected previous digest '{expected_prev_digest}', got '{prev_digest}'",
            })

        # 2. Recompute digest and compare
        recomputed = compute_event_digest(
            previous_digest=prev_digest,
            event_id=eid,
            case_id=str(row["case_id"]),
            artifact_id=art_id,
            action=row["action"],
            occurred_at=occurred_iso,
            before_hash=row["before_hash"] or "",
            after_hash=row["after_hash"] or "",
            env_fingerprint=env,
            tool_versions=tools,
        )

        sig_valid = (recomputed == recorded_digest)
        if not sig_valid:
            violations.append({
                "event_id": eid,
                "reason": f"Digest tampering: recorded '{recorded_digest}', recomputed '{recomputed}'",
            })

        # 3. If artifact linked, check for disk/DB artifact tampering
        if art_id and row.get("artifact_current_sha256"):
            if row["after_hash"] and row["after_hash"] != row["artifact_current_sha256"]:
                violations.append({
                    "event_id": eid,
                    "reason": f"Artifact payload modified after custody event: event recorded '{row['after_hash']}', current is '{row['artifact_current_sha256']}'",
                })
                sig_valid = False

        events.append({
            "event_id": eid,
            "occurred_at": occurred_iso,
            "actor_id": str(row["actor_id"]),
            "action": row["action"],
            "artifact_id": art_id,
            "artifact_kind": row.get("artifact_kind"),
            "before_hash": row["before_hash"] or "",
            "after_hash": row["after_hash"] or "",
            "previous_event_digest": prev_digest,
            "event_digest": recorded_digest,
            "environment_fingerprint": env,
            "tool_versions": tools,
            "signature_valid": sig_valid,
        })

        expected_prev_digest = recorded_digest

    chain_status = "verified" if len(violations) == 0 else "tampered"
    tampered_count = sum(1 for e in events if not e["signature_valid"])
    verified_count = len(events) - tampered_count

    return {
        "case_id": str(case_id),
        "chain_status": chain_status,
        "verified_events_count": verified_count,
        "tampered_events_count": tampered_count,
        "custody_events": events,
        "violations": violations,
    }


def synthesize_investigation_custody(
    conn: Any,
    investigation_id: UUID,
    actor_id: Optional[UUID] = None,
) -> Dict[str, Any]:
    """Ensure all investigation evidence artifacts and intake records are recorded in the custody chain,

    then returns the validated CustodyChain representation.
    """
    inv = conn.execute(
        """
        SELECT i.id, i.case_id, i.sample_id, s.sha256 as sample_sha256, c.owner_id, s.created_at as sample_created_at
        FROM investigations i
        JOIN cases c ON i.case_id = c.id
        JOIN apk_samples s ON i.sample_id = s.id
        WHERE i.id = %s
        """,
        (investigation_id,),
    ).fetchone()

    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found")

    case_id = inv["case_id"]
    default_actor = actor_id or inv["owner_id"]
    sample_sha = inv["sample_sha256"]
    sample_time = inv.get("sample_created_at") or datetime.now(timezone.utc)

    # 1. Check if sample intake event is recorded
    existing_events = conn.execute(
        "SELECT action, artifact_id FROM custody_events WHERE case_id = %s",
        (case_id,),
    ).fetchall()
    recorded_actions = {e["action"] for e in existing_events}
    recorded_artifacts = {str(e["artifact_id"]) for e in existing_events if e["artifact_id"]}

    # Sample intake event
    if "sample_ingested" not in recorded_actions:
        record_custody_event(
            conn=conn,
            case_id=case_id,
            investigation_id=investigation_id,
            actor_id=default_actor,
            action="sample_ingested",
            before_hash="",
            after_hash=sample_sha,
            occurred_at=sample_time,
        )

    # 2. Check evidence artifacts in chronological order
    artifacts = conn.execute(
        """
        SELECT id, kind, sha256, created_at, source_tool, tool_version
        FROM evidence_artifacts
        WHERE case_id = %s
        ORDER BY created_at ASC, id ASC
        """,
        (case_id,),
    ).fetchall()

    for art in artifacts:
        art_id_str = str(art["id"])
        if art_id_str not in recorded_artifacts:
            tools = {"source_tool": art["source_tool"], "tool_version": art["tool_version"]}
            record_custody_event(
                conn=conn,
                case_id=case_id,
                investigation_id=investigation_id,
                artifact_id=art["id"],
                actor_id=default_actor,
                action=f"evidence_created:{art['kind']}",
                before_hash="",
                after_hash=art["sha256"],
                occurred_at=art["created_at"],
                tool_versions=tools,
            )

    # 3. Verify and return full chain
    chain = verify_custody_chain(conn, case_id)
    chain["investigation_id"] = str(investigation_id)
    chain["sample_sha256"] = sample_sha
    return chain
