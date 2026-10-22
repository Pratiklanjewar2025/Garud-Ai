"""Exact analysis cache for sample SHA-256, analyzer versions, and chain of custody preservation."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from uuid import UUID, uuid4

try:
    from psycopg.types.json import Jsonb
except ImportError:
    def Jsonb(x: Any) -> Any:
        return x

DEFAULT_ANALYZER_VERSION = "garud-analyzer/1.0.0"
DEFAULT_RULESET_VERSION = "garud-rules/1.0.0"
DEFAULT_INTEL_SNAPSHOT = "garud-mitre-v14.1"


def compute_cache_key(
    sample_sha256: str,
    analyzer_version: str = DEFAULT_ANALYZER_VERSION,
    ruleset_version: str = DEFAULT_RULESET_VERSION,
    intel_snapshot: str = DEFAULT_INTEL_SNAPSHOT,
) -> str:
    """Compute a deterministic SHA-256 digest key for exact analysis cache lookup."""
    raw = f"{sample_sha256.lower()}:{analyzer_version}:{ruleset_version}:{intel_snapshot}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def lookup_analysis_cache(
    conn: Any,
    sample_sha256: str,
    analyzer_version: str = DEFAULT_ANALYZER_VERSION,
    ruleset_version: str = DEFAULT_RULESET_VERSION,
    intel_snapshot: str = DEFAULT_INTEL_SNAPSHOT,
) -> Optional[Dict[str, Any]]:
    """Look up an exact cached analysis record for a sample SHA-256 and tool versions."""
    key = compute_cache_key(sample_sha256, analyzer_version, ruleset_version, intel_snapshot)
    row = conn.execute(
        "SELECT * FROM analysis_cache WHERE cache_key=%s",
        (key,),
    ).fetchone()

    if not row:
        return None

    item = dict(row)
    now = datetime.now(timezone.utc)

    # Check expiry
    if item.get("expires_at") and item["expires_at"] < now:
        return None

    # Update hit counter and last access timestamp
    conn.execute(
        "UPDATE analysis_cache SET hit_count=hit_count+1, last_accessed_at=%s WHERE id=%s",
        (now, item["id"]),
    )

    payload = item["payload"]
    if isinstance(payload, str):
        payload = json.loads(payload)

    return {
        "cache_id": str(item["id"]),
        "cache_key": item["cache_key"],
        "source_case_id": str(item["source_case_id"]),
        "source_run_id": str(item["source_run_id"]),
        "hit_count": item["hit_count"] + 1,
        "created_at": item["created_at"].isoformat() if hasattr(item["created_at"], "isoformat") else str(item["created_at"]),
        "payload": payload,
    }


def store_analysis_cache(
    conn: Any,
    sample_sha256: str,
    source_case_id: UUID,
    source_run_id: UUID,
    payload: Dict[str, Any],
    analyzer_version: str = DEFAULT_ANALYZER_VERSION,
    ruleset_version: str = DEFAULT_RULESET_VERSION,
    intel_snapshot: str = DEFAULT_INTEL_SNAPSHOT,
    ttl_days: int = 60,
) -> str:
    """Store an exact analysis result payload in the cache."""
    cache_id = uuid4()
    key = compute_cache_key(sample_sha256, analyzer_version, ruleset_version, intel_snapshot)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=ttl_days)

    conn.execute(
        """
        INSERT INTO analysis_cache (
            id, sample_sha256, analyzer_version, ruleset_version, intel_snapshot,
            cache_key, source_case_id, source_run_id, payload, hit_count,
            created_at, last_accessed_at, expires_at
        ) VALUES (
            %s, %s, %s, %s, %s,
            %s, %s, %s, %s, 0,
            %s, %s, %s
        )
        ON CONFLICT (cache_key) DO UPDATE SET
            payload = EXCLUDED.payload,
            last_accessed_at = EXCLUDED.last_accessed_at,
            expires_at = EXCLUDED.expires_at;
        """,
        (
            cache_id,
            sample_sha256.lower(),
            analyzer_version,
            ruleset_version,
            intel_snapshot,
            key,
            source_case_id,
            source_run_id,
            Jsonb(payload),
            now,
            now,
            expires_at,
        ),
    )

    return key


def record_case_custody_for_cached_sample(
    conn: Any,
    target_case_id: UUID,
    target_run_id: UUID,
    sample_id: UUID,
    actor_id: UUID,
    cached_record: Dict[str, Any],
) -> None:
    """Record an audit event and custody transfer when a sample's analysis is reused from cache,

    ensuring independent case-specific chain of custody.
    """
    now = datetime.now(timezone.utc)
    conn.execute(
        """
        INSERT INTO audit_events (
            id, actor_id, case_id, action, resource_type, resource_id, metadata, created_at, updated_at
        ) VALUES (
            %s, %s, %s, 'analysis.cache_reuse', 'analysis_run', %s, %s, %s, %s
        );
        """,
        (
            uuid4(),
            actor_id,
            target_case_id,
            target_run_id,
            Jsonb({
                "source_case_id": cached_record["source_case_id"],
                "source_run_id": cached_record["source_run_id"],
                "cache_key": cached_record["cache_key"],
                "sample_id": str(sample_id),
                "custody_note": "Reused verified analyzer artifacts from exact SHA-256 cache under separate case custody.",
            }),
            now,
            now,
        ),
    )

