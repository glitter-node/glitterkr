# pylint: disable=global-statement,broad-exception-caught,invalid-name,trailing-whitespace
"""
Eventing system for logging events and maintaining object truth in a MySQL database.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any, Callable
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.db import SessionLocal, engine
from app.core.logger import logger

DDL_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS event_log (
      event_id CHAR(36) NOT NULL,
      occurred_at DATETIME(6) NOT NULL,
      actor VARCHAR(128) NOT NULL,
      action VARCHAR(64) NOT NULL,
      object_type VARCHAR(64) NOT NULL,
      object_id VARCHAR(128) NOT NULL,
      request_id VARCHAR(128) NULL,
      trace_id VARCHAR(128) NULL,
      ip VARCHAR(45) NULL,
      ua VARCHAR(255) NULL,
      payload_json JSON NULL,
      tags JSON NULL,
      PRIMARY KEY (event_id),
      KEY ix_event_log_occurred_at (occurred_at),
      KEY ix_event_log_actor_occurred_at (actor, occurred_at),
      KEY ix_event_log_action_occurred_at (action, occurred_at),
      KEY ix_event_log_object_type_object_id_occurred_at (object_type, object_id, occurred_at),
      KEY ix_event_log_request_id (request_id),
      KEY ix_event_log_trace_id (trace_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS object_truth (
      object_type VARCHAR(64) NOT NULL,
      object_id VARCHAR(128) NOT NULL,
      updated_at DATETIME(6) NOT NULL,
      last_event_id CHAR(36) NOT NULL,
      payload_json JSON NULL,
      tags JSON NULL,
      PRIMARY KEY (object_type, object_id),
      KEY ix_object_truth_updated_at (updated_at),
      KEY ix_object_truth_last_event_id (last_event_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
)

INSERT_EVENT_SQL = text(
    """
    INSERT INTO event_log (
      event_id, occurred_at, actor, action, object_type, object_id,
      request_id, trace_id, ip, ua, payload_json, tags
    ) VALUES (
      :event_id, :occurred_at, :actor, :action, :object_type, :object_id,
      :request_id, :trace_id, :ip, :ua, :payload_json, :tags
    )
    """
)

UPSERT_TRUTH_SQL = text(
    """
    INSERT INTO object_truth (
      object_type, object_id, updated_at, last_event_id, payload_json, tags
    ) VALUES (
      :object_type, :object_id, :updated_at, :last_event_id, :payload_json, :tags
    )
    ON DUPLICATE KEY UPDATE
      updated_at = VALUES(updated_at),
      last_event_id = VALUES(last_event_id),
      payload_json = IF(
        VALUES(payload_json) IS NULL,
        object_truth.payload_json,
        VALUES(payload_json)
      ),
      tags = IF(VALUES(tags) IS NULL, object_truth.tags, VALUES(tags))
    """
)

SessionFactory = Callable[[], Session]


class EventIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(
        default_factory=lambda: str(uuid4()), min_length=36, max_length=36
    )
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    actor: str = Field(..., min_length=1, max_length=128)
    action: str = Field(..., min_length=1, max_length=64)
    object_type: str = Field(..., min_length=1, max_length=64)
    object_id: str = Field(..., min_length=1, max_length=128)
    request_id: str | None = Field(default=None, max_length=128)
    trace_id: str | None = Field(default=None, max_length=128)
    ip: str | None = Field(default=None, max_length=45)
    ua: str | None = Field(default=None, max_length=255)
    payload_json: dict[str, Any] | None = None
    tags: list[str] | None = None

    @field_validator("occurred_at")
    @classmethod
    def _validate_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


@dataclass
class EventingStats:
    queued: int = 0
    dropped_queue_full: int = 0
    dropped_flush_error: int = 0
    flushed: int = 0
    flush_errors: int = 0


@dataclass
class EnqueueResult:
    queued: bool
    reason: str


_DEFAULT_QUEUE_SIZE = 2000
_DEFAULT_BATCH_SIZE = 50
_DEFAULT_FLUSH_INTERVAL_SEC = 1.0

_event_queue: asyncio.Queue[EventIngestRequest] = asyncio.Queue(
    maxsize=_DEFAULT_QUEUE_SIZE
)
_stop_event = asyncio.Event()
_worker_task: asyncio.Task | None = None
_stats = EventingStats()


def ensure_eventing_tables() -> None:
    with engine.begin() as conn:
        for ddl in DDL_STATEMENTS:
            conn.exec_driver_sql(ddl)

def eventing_tables_ready() -> bool:
    sql = text(
        """
        SELECT COUNT(*) AS cnt
        FROM information_schema.tables
        WHERE table_schema = DATABASE()
          AND table_name IN ('event_log','object_truth')
        """
    )
    try:
        with engine.connect() as conn:
            cnt = conn.execute(sql).scalar_one()
        return int(cnt) == 2
    except Exception as exc:
        logger.warning("eventing_tables_check_failed error=%s", exc)
        return False            


def reset_eventing_for_tests(queue_maxsize: int = 2000) -> None:
    global _event_queue, _worker_task, _stats
    _event_queue = asyncio.Queue(maxsize=queue_maxsize)
    _worker_task = None
    _stats = EventingStats()
    _stop_event.clear()


def get_eventing_stats() -> EventingStats:
    return EventingStats(
        queued=_stats.queued,
        dropped_queue_full=_stats.dropped_queue_full,
        dropped_flush_error=_stats.dropped_flush_error,
        flushed=_stats.flushed,
        flush_errors=_stats.flush_errors,
    )


def is_loopback_client_host(host: str | None) -> bool:
    if not host:
        return False
    value = host.strip().lower()
    if value == "localhost":
        return True
    try:
        return ip_address(value).is_loopback
    except ValueError:
        return False


def merge_truth_payload(
    existing_payload: dict[str, Any] | None,
    incoming_payload: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if incoming_payload is None:
        return existing_payload
    return incoming_payload


def _json_dump_or_none(value: Any) -> str | None:
    if value is None:
        return None
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _to_naive_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    utc_value = value.astimezone(timezone.utc)
    return utc_value.replace(tzinfo=None)


def enqueue_event(
    event: EventIngestRequest,
    db_session_factory: SessionFactory | None = None,
) -> EnqueueResult:
    _ = db_session_factory
    try:
        _event_queue.put_nowait(event)
    except asyncio.QueueFull:
        _stats.dropped_queue_full += 1
        logger.warning(
            "eventing_drop_queue_full object=%s/%s", event.object_type, event.object_id
        )
        return EnqueueResult(queued=False, reason="queue_full")
    _stats.queued += 1
    return EnqueueResult(queued=True, reason="queued")


def _flush_batch_sync(
    batch: list[EventIngestRequest], db_session_factory: SessionFactory
) -> int:
    if not batch:
        return 0
    written = 0
    db = db_session_factory()
    try:
        for event in batch:
            payload_json = _json_dump_or_none(event.payload_json)
            tags_json = _json_dump_or_none(event.tags)
            occurred_at = _to_naive_utc(event.occurred_at)
            db.execute(
                INSERT_EVENT_SQL,
                {
                    "event_id": event.event_id,
                    "occurred_at": occurred_at,
                    "actor": event.actor,
                    "action": event.action,
                    "object_type": event.object_type,
                    "object_id": event.object_id,
                    "request_id": event.request_id,
                    "trace_id": event.trace_id,
                    "ip": event.ip,
                    "ua": event.ua,
                    "payload_json": payload_json,
                    "tags": tags_json,
                },
            )
            db.execute(
                UPSERT_TRUTH_SQL,
                {
                    "object_type": event.object_type,
                    "object_id": event.object_id,
                    "updated_at": occurred_at,
                    "last_event_id": event.event_id,
                    "payload_json": payload_json,
                    "tags": tags_json,
                },
            )
            written += 1
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return written


async def _event_worker_loop(
    *,
    db_session_factory: SessionFactory,
    batch_size: int,
    flush_interval_sec: float,
) -> None:
    while not _stop_event.is_set():
        batch: list[EventIngestRequest] = []
        try:
            first = await asyncio.wait_for(
                _event_queue.get(), timeout=flush_interval_sec
            )
            batch.append(first)
        except TimeoutError:
            continue

        while len(batch) < batch_size:
            try:
                batch.append(_event_queue.get_nowait())
            except asyncio.QueueEmpty:
                break

        try:
            written = await asyncio.to_thread(
                _flush_batch_sync, batch, db_session_factory
            )
            _stats.flushed += written
        except Exception as exc:
            _stats.flush_errors += 1
            _stats.dropped_flush_error += len(batch)
            logger.exception("eventing_flush_failed count=%s error=%s", len(batch), exc)


async def start_eventing_worker(
    *,
    db_session_factory: SessionFactory = SessionLocal,
    queue_maxsize: int = _DEFAULT_QUEUE_SIZE,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    flush_interval_sec: float = _DEFAULT_FLUSH_INTERVAL_SEC,
) -> None:
    global _event_queue, _worker_task
    if _worker_task is not None and not _worker_task.done():
        return

    if not eventing_tables_ready():
        logger.warning("eventing_disabled reason=tables_not_ready")
        return

    _event_queue = asyncio.Queue(maxsize=queue_maxsize)
    _stop_event.clear()
    _worker_task = asyncio.create_task(
        _event_worker_loop(
            db_session_factory=db_session_factory,
            batch_size=batch_size,
            flush_interval_sec=flush_interval_sec,
        )
    )


async def stop_eventing_worker() -> None:
    global _worker_task
    if _worker_task is None:
        return
    _stop_event.set()
    _worker_task.cancel()
    try:
        await _worker_task
    except asyncio.CancelledError:
        pass
    finally:
        _worker_task = None
