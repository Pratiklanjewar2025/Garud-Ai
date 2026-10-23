"""Threat Memory: Analyst reviews, hypothesis tracking, and continuous variant learning."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

try:
    from psycopg.types.json import Jsonb
except ImportError:
    def Jsonb(x: Any) -> Any:
        return x

from intelligence.memory.learning import (
    commit_investigation_to_memory,
    find_threat_memory_variants,
    emit_variant_findings_if_detected,
    get_investigation_memory_summary,
)


def record_finding_review(
    conn: Any,
    finding_id: UUID,
    case_id: UUID,
    sample_id: UUID,
    analyst_id: UUID,
    verdict: str,
    notes: str,
    hypothesis: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist an analyst review for a finding without altering original immutable evidence."""
    now = datetime.now(timezone.utc)
    is_false_positive = (verdict == "false_positive")

    # Fetch latest revision number if previously reviewed
    prev = conn.execute(
        "SELECT revision FROM finding_reviews WHERE finding_id=%s ORDER BY revision DESC LIMIT 1",
        (finding_id,),
    ).fetchone()
    revision = (prev["revision"] + 1) if prev else 1

    review_id = uuid4()
    conn.execute(
        """
        INSERT INTO finding_reviews (
            id, finding_id, case_id, sample_id, analyst_id,
            verdict, is_false_positive, hypothesis, notes,
            revision, created_at, updated_at
        ) VALUES (
            %s, %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s
        );
        """,
        (
            review_id,
            finding_id,
            case_id,
            sample_id,
            analyst_id,
            verdict,
            is_false_positive,
            hypothesis,
            notes,
            revision,
            now,
            now,
        ),
    )

    # Record audit event
    conn.execute(
        """
        INSERT INTO audit_events (
            id, actor_id, case_id, action, resource_type, resource_id, metadata, created_at, updated_at
        ) VALUES (
            %s, %s, %s, 'finding.review', 'finding', %s, %s, %s, %s
        );
        """,
        (
            uuid4(),
            analyst_id,
            case_id,
            finding_id,
            Jsonb({
                "verdict": verdict,
                "is_false_positive": is_false_positive,
                "hypothesis": hypothesis,
                "revision": revision,
            }),
            now,
            now,
        ),
    )

    return {
        "schema_version": "1.0.0",
        "id": str(review_id),
        "finding_id": str(finding_id),
        "case_id": str(case_id),
        "sample_id": str(sample_id),
        "analyst_id": str(analyst_id),
        "verdict": verdict,
        "is_false_positive": is_false_positive,
        "hypothesis": hypothesis,
        "notes": notes,
        "revision": revision,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
    }


def get_finding_reviews(
    conn: Any,
    finding_id: Optional[UUID] = None,
    case_id: Optional[UUID] = None,
) -> List[Dict[str, Any]]:
    """Retrieve historical analyst reviews for a specific finding or across an entire case."""
    if finding_id:
        rows = conn.execute(
            """
            SELECT r.*, u.email AS analyst_email
            FROM finding_reviews r
            JOIN users u ON u.id = r.analyst_id
            WHERE r.finding_id = %s
            ORDER BY r.revision DESC;
            """,
            (finding_id,),
        ).fetchall()
    elif case_id:
        rows = conn.execute(
            """
            SELECT r.*, u.email AS analyst_email
            FROM finding_reviews r
            JOIN users u ON u.id = r.analyst_id
            WHERE r.case_id = %s
            ORDER BY r.created_at DESC;
            """,
            (case_id,),
        ).fetchall()
    else:
        return []

    results: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        results.append({
            "schema_version": "1.0.0",
            "id": str(item["id"]),
            "finding_id": str(item["finding_id"]),
            "case_id": str(item["case_id"]),
            "sample_id": str(item["sample_id"]),
            "analyst_id": str(item["analyst_id"]),
            "analyst_email": item.get("analyst_email"),
            "verdict": item["verdict"],
            "is_false_positive": bool(item["is_false_positive"]),
            "hypothesis": item["hypothesis"],
            "notes": item["notes"],
            "revision": int(item["revision"]),
            "created_at": item["created_at"].isoformat() if hasattr(item["created_at"], "isoformat") else str(item["created_at"]),
            "updated_at": item["updated_at"].isoformat() if hasattr(item["updated_at"], "isoformat") else str(item["updated_at"]),
        })

    return results


def lookup_historical_threat_memory_for_rule(
    conn: Any,
    rule_id: str,
) -> Dict[str, Any]:
    """Retrieve threat memory statistics for a specific detection rule across all past investigations."""
    rows = conn.execute(
        """
        SELECT r.verdict, r.is_false_positive, COUNT(*) AS count
        FROM finding_reviews r
        JOIN findings f ON f.id = r.finding_id
        WHERE f.rule_id = %s
        GROUP BY r.verdict, r.is_false_positive;
        """,
        (rule_id,),
    ).fetchall()

    stats = {
        "rule_id": rule_id,
        "total_reviews": 0,
        "confirmed_count": 0,
        "false_positive_count": 0,
        "suspicious_count": 0,
        "under_review_count": 0,
    }

    for row in rows:
        cnt = int(row["count"])
        stats["total_reviews"] += cnt
        v = row["verdict"]
        if v == "confirmed":
            stats["confirmed_count"] += cnt
        elif v == "false_positive":
            stats["false_positive_count"] += cnt
        elif v == "suspicious":
            stats["suspicious_count"] += cnt
        elif v == "under_review":
            stats["under_review_count"] += cnt

    return stats


__all__ = [
    "record_finding_review",
    "get_finding_reviews",
    "lookup_historical_threat_memory_for_rule",
    "commit_investigation_to_memory",
    "find_threat_memory_variants",
    "emit_variant_findings_if_detected",
    "get_investigation_memory_summary",
]

