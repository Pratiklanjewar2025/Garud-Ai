"""Celery worker task for periodic and on-demand threat feed ingestion."""
from __future__ import annotations

import logging
from api.app.db import connection
from intelligence.feeds.manager import ThreatFeedManager
from workers.celery_app import app

logger = logging.getLogger(__name__)


@app.task(name="garud.threat_feed_sync", bind=True, max_retries=2)
def sync_threat_feeds_task(self):
    """Synchronize external and curated threat intelligence feeds."""
    logger.info("Executing threat feed synchronization...")
    try:
        with connection() as conn:
            mgr = ThreatFeedManager()
            stats = mgr.sync_all(conn)
            conn.commit()
        logger.info(f"Threat feed synchronization finished: {stats.get('total_added', 0)} added, {stats.get('total_updated', 0)} updated.")
        return stats
    except Exception as exc:
        logger.error(f"Threat feed sync failed: {exc}", exc_info=True)
        raise self.retry(exc=exc, countdown=60)

