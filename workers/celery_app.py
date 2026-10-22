"""Shared Celery configuration for intake and static tasks."""
from celery import Celery

from api.app.config import settings

app = Celery("garud", broker=settings().redis_url, backend=settings().redis_url)
app.conf.update(task_serializer="json", accept_content=["json"], result_serializer="json",
                task_acks_late=True, worker_prefetch_multiplier=1, task_time_limit=360,
                task_soft_time_limit=330, beat_schedule={"dispatch-stages": {"task": "garud.dispatch", "schedule": 3.0},
                                                         "runtime-watchdog": {"task": "garud.dynamic_watchdog", "schedule": 15.0},
                                                         "threat-feed-sync": {"task": "garud.threat_feed_sync", "schedule": 3600.0}})
