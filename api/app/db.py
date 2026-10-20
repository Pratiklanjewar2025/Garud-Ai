from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from api.app.config import settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@contextmanager
def connection():
    with psycopg.connect(settings().database_url, row_factory=dict_row, connect_timeout=5) as conn:
        yield conn


def get_db():
    with connection() as conn:
        yield conn


def audit(conn, actor_id: UUID, case_id: UUID | None, action: str, resource_type: str, resource_id: UUID, metadata: dict | None = None):
    now = utcnow()
    conn.execute(
        "INSERT INTO audit_events (id,actor_id,case_id,action,resource_type,resource_id,metadata,created_at,updated_at) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (uuid4(), actor_id, case_id, action, resource_type, resource_id, Jsonb(metadata or {}), now, now),
    )


def event(conn, case_id: UUID, run_id: UUID, stage: str, status: str, event_type: str = "investigation.stage.changed", payload: dict | None = None):
    conn.execute(
        "INSERT INTO outbox_events (case_id,run_id,event_type,stage,status,payload,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
        (case_id, run_id, event_type, stage, status, Jsonb(payload or {}), utcnow()),
    )
