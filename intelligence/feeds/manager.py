"""Threat Feed Ingestion, Synchronization, and IOC Correlation Manager.

Orchestrates periodic ingestion of global threat intelligence feeds into PostgreSQL,
maintains sync execution logs, and performs sub-millisecond indicator matching for investigations.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

try:
    from psycopg.types.json import Jsonb
except ImportError:
    def Jsonb(x: Any) -> Any:
        return x

from intelligence.feeds.providers import (
    BaseFeedProvider,
    CuratedThreatFeedProvider,
    MalwareBazaarProvider,
    URLhausProvider,
    AbuseIPDBProvider,
)

logger = logging.getLogger(__name__)


class ThreatFeedManager:
    """Manages threat feed synchronization, indicator persistence, and correlation."""

    DEFAULT_PROVIDERS: List[BaseFeedProvider] = [
        CuratedThreatFeedProvider(),
        MalwareBazaarProvider(),
        URLhausProvider(),
        AbuseIPDBProvider(),
    ]

    def __init__(self, providers: Optional[List[BaseFeedProvider]] = None):
        self.providers = providers or self.DEFAULT_PROVIDERS

    def sync_all(self, conn: Any) -> Dict[str, Any]:
        """Fetch all feeds and upsert indicators into PostgreSQL, recording sync run metrics."""
        t0 = time.time()
        now = datetime.now(timezone.utc)
        overall_stats = {
            "status": "completed",
            "providers": {},
            "total_added": 0,
            "total_updated": 0,
            "total_indicators": 0,
            "duration_seconds": 0.0,
            "errors": [],
        }

        for provider in self.providers:
            prov_name = provider.name
            run_id = uuid4()
            prov_t0 = time.time()
            added = 0
            updated = 0

            # Log run initiation
            conn.execute(
                """
                INSERT INTO threat_feed_sync_runs (
                    id, provider, status, indicators_added, indicators_updated,
                    total_indicators, created_at
                ) VALUES (%s, %s, 'running', 0, 0, 0, %s)
                """,
                (run_id, prov_name, now),
            )

            try:
                indicators = provider.fetch_indicators()
                for ind in indicators:
                    # Upsert indicator
                    res = conn.execute(
                        """
                        INSERT INTO threat_feed_indicators (
                            id, provider, indicator_type, indicator_value,
                            threat_family, threat_type, severity, confidence,
                            tags, feed_version, raw_metadata, first_seen, last_seen, created_at
                        ) VALUES (
                            %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s
                        )
                        ON CONFLICT (provider, indicator_type, indicator_value)
                        DO UPDATE SET
                            threat_family = COALESCE(EXCLUDED.threat_family, threat_feed_indicators.threat_family),
                            threat_type = COALESCE(EXCLUDED.threat_type, threat_feed_indicators.threat_type),
                            severity = EXCLUDED.severity,
                            confidence = EXCLUDED.confidence,
                            tags = EXCLUDED.tags,
                            feed_version = EXCLUDED.feed_version,
                            raw_metadata = EXCLUDED.raw_metadata,
                            last_seen = EXCLUDED.last_seen
                        RETURNING (xmax = 0) AS is_inserted;
                        """,
                        (
                            uuid4(),
                            ind["provider"],
                            ind["indicator_type"],
                            ind["indicator_value"],
                            ind.get("threat_family"),
                            ind.get("threat_type"),
                            ind.get("severity", "high"),
                            ind.get("confidence", 0.900),
                            Jsonb(ind.get("tags", [])),
                            ind.get("feed_version", "v1"),
                            Jsonb(ind.get("raw_metadata", {})),
                            ind.get("first_seen", now),
                            ind.get("last_seen", now),
                            now,
                        ),
                    ).fetchone()

                    if res and res.get("is_inserted"):
                        added += 1
                    else:
                        updated += 1

                prov_dur = round(time.time() - prov_t0, 2)
                # Count current total for provider
                tot_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM threat_feed_indicators WHERE provider = %s",
                    (prov_name,),
                ).fetchone()
                provider_total = int(tot_row["cnt"]) if tot_row else (added + updated)

                # Update sync run record
                conn.execute(
                    """
                    UPDATE threat_feed_sync_runs
                    SET status = 'completed',
                        indicators_added = %s,
                        indicators_updated = %s,
                        total_indicators = %s,
                        duration_seconds = %s,
                        completed_at = %s
                    WHERE id = %s
                    """,
                    (added, updated, provider_total, prov_dur, datetime.now(timezone.utc), run_id),
                )

                overall_stats["providers"][prov_name] = {
                    "status": "completed",
                    "added": added,
                    "updated": updated,
                    "total": provider_total,
                    "duration_seconds": prov_dur,
                }
                overall_stats["total_added"] += added
                overall_stats["total_updated"] += updated

            except Exception as e:
                prov_dur = round(time.time() - prov_t0, 2)
                err_msg = str(e)
                logger.error(f"Error syncing provider {prov_name}: {err_msg}", exc_info=True)
                conn.execute(
                    """
                    UPDATE threat_feed_sync_runs
                    SET status = 'failed',
                        duration_seconds = %s,
                        error_message = %s,
                        completed_at = %s
                    WHERE id = %s
                    """,
                    (prov_dur, err_msg, datetime.now(timezone.utc), run_id),
                )
                overall_stats["providers"][prov_name] = {
                    "status": "failed",
                    "error": err_msg,
                    "duration_seconds": prov_dur,
                }
                overall_stats["errors"].append(f"{prov_name}: {err_msg}")

        # Final total across all providers
        tot_all = conn.execute("SELECT COUNT(*) AS cnt FROM threat_feed_indicators").fetchone()
        overall_stats["total_indicators"] = int(tot_all["cnt"]) if tot_all else 0
        overall_stats["duration_seconds"] = round(time.time() - t0, 2)

        return overall_stats

    def get_status(self, conn: Any) -> Dict[str, Any]:
        """Return high-level telemetry and status breakdown for threat intelligence feeds."""
        tot_all = conn.execute("SELECT COUNT(*) AS cnt FROM threat_feed_indicators").fetchone()
        total_indicators = int(tot_all["cnt"]) if tot_all else 0

        # Provider breakdown
        prov_rows = conn.execute(
            """
            SELECT provider, COUNT(*) AS count, MAX(last_seen) AS latest_indicator
            FROM threat_feed_indicators
            GROUP BY provider
            ORDER BY provider;
            """
        ).fetchall()
        providers = {}
        for r in prov_rows:
            providers[r["provider"]] = {
                "count": int(r["count"]),
                "latest_indicator": r["latest_indicator"].isoformat() if r.get("latest_indicator") else None,
            }

        # Indicator type breakdown
        type_rows = conn.execute(
            """
            SELECT indicator_type, COUNT(*) AS count
            FROM threat_feed_indicators
            GROUP BY indicator_type
            ORDER BY count DESC;
            """
        ).fetchall()
        indicator_types = {r["indicator_type"]: int(r["count"]) for r in type_rows}

        # Latest sync runs
        sync_rows = conn.execute(
            """
            SELECT id, provider, status, indicators_added, indicators_updated,
                   total_indicators, duration_seconds, error_message, created_at, completed_at
            FROM threat_feed_sync_runs
            ORDER BY created_at DESC
            LIMIT 10;
            """
        ).fetchall()
        latest_runs = []
        for s in sync_rows:
            latest_runs.append({
                "id": str(s["id"]),
                "provider": s["provider"],
                "status": s["status"],
                "indicators_added": int(s["indicators_added"]),
                "indicators_updated": int(s["indicators_updated"]),
                "total_indicators": int(s["total_indicators"]),
                "duration_seconds": float(s["duration_seconds"]) if s["duration_seconds"] is not None else 0.0,
                "error_message": s["error_message"],
                "created_at": s["created_at"].isoformat() if s.get("created_at") else None,
                "completed_at": s["completed_at"].isoformat() if s.get("completed_at") else None,
            })

        last_sync = latest_runs[0]["completed_at"] if latest_runs and latest_runs[0]["completed_at"] else None

        return {
            "total_indicators": total_indicators,
            "providers": providers,
            "indicator_types": indicator_types,
            "last_sync": last_sync,
            "latest_sync_runs": latest_runs,
        }

    def match_investigation(self, conn: Any, investigation_id: UUID) -> List[Dict[str, Any]]:
        """Retrieve and cross-reference all IOCs and sample hashes from an investigation against threat feeds."""
        # 1. Fetch sample hashes
        inv = conn.execute(
            """
            SELECT i.id, i.case_id, i.sample_id, s.sha256, s.sha1, s.md5, s.package_name
            FROM investigations i
            JOIN apk_samples s ON s.id = i.sample_id
            WHERE i.id = %s;
            """,
            (investigation_id,),
        ).fetchone()

        if not inv:
            return []

        case_id = inv["case_id"]
        sample_sha256 = (inv["sha256"] or "").lower()

        # 2. Fetch IOCs extracted for this case
        ioc_rows = conn.execute(
            """
            SELECT kind, canonical_value, source_kind, verification_status
            FROM iocs
            WHERE case_id = %s;
            """,
            (case_id,),
        ).fetchall()

        # Build list of search targets: (type_candidate, value)
        targets: List[Tuple[str, str]] = []
        if sample_sha256:
            targets.append(("hash_sha256", sample_sha256))

        for row in ioc_rows:
            val = (row["canonical_value"] or "").strip()
            kind = (row["kind"] or "").strip().lower()
            if not val:
                continue
            if kind in ("sha256", "hash_sha256", "hash"):
                targets.append(("hash_sha256", val.lower()))
            elif kind in ("domain", "hostname"):
                targets.append(("domain", val.lower()))
            elif kind in ("ip", "ipv4", "ipv6"):
                targets.append(("ip", val.lower()))
            elif kind in ("url", "uri"):
                targets.append(("url", val))

        if not targets:
            return []

        # Execute targeted lookup
        matched_results: List[Dict[str, Any]] = []
        seen_keys = set()

        for t_type, t_val in targets:
            rows = conn.execute(
                """
                SELECT id, provider, indicator_type, indicator_value,
                       threat_family, threat_type, severity, confidence,
                       tags, feed_version, raw_metadata, first_seen, last_seen
                FROM threat_feed_indicators
                WHERE indicator_type = %s AND indicator_value = %s;
                """,
                (t_type, t_val),
            ).fetchall()

            for r in rows:
                key = (r["provider"], r["indicator_type"], r["indicator_value"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    matched_results.append({
                        "id": str(r["id"]),
                        "provider": r["provider"],
                        "indicator_type": r["indicator_type"],
                        "indicator_value": r["indicator_value"],
                        "threat_family": r["threat_family"],
                        "threat_type": r["threat_type"],
                        "severity": r["severity"],
                        "confidence": float(r["confidence"]),
                        "tags": r["tags"] if isinstance(r["tags"], list) else [],
                        "feed_version": r["feed_version"],
                        "raw_metadata": r["raw_metadata"] if isinstance(r["raw_metadata"], dict) else {},
                        "first_seen": r["first_seen"].isoformat() if r.get("first_seen") else None,
                        "last_seen": r["last_seen"].isoformat() if r.get("last_seen") else None,
                    })

        return matched_results

