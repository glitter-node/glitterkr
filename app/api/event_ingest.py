from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import Select, select

from app.core.db import SessionLocal
from app.core.eventing import EventIngestRequest, enqueue_event, is_loopback_client_host
from app.core.models import EventLog, ObjectTruth

router = APIRouter(prefix="/_ops/event", tags=["eventing"])


def _require_loopback(request: Request) -> str:
    host = request.client.host if request.client else None
    if not is_loopback_client_host(host):
        raise HTTPException(status_code=403, detail="loopback_only")
    return host or ""


def _clean_header(value: str | None, max_len: int = 128) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    return text[:max_len]


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.post("/ingest")
async def ingest_event(request: Request, payload: EventIngestRequest):
    client_ip = _require_loopback(request)
    headers = request.headers

    event = payload.model_copy(
        update={
            "ip": payload.ip or client_ip,
            "ua": payload.ua or _clean_header(headers.get("user-agent"), 255),
            "request_id": payload.request_id
            or _clean_header(headers.get("x-request-id"), 128)
            or _clean_header(headers.get("x-correlation-id"), 128),
            "trace_id": payload.trace_id
            or _clean_header(headers.get("x-trace-id"), 128)
            or _clean_header(headers.get("traceparent"), 128),
        }
    )
    result = enqueue_event(event)
    if result.queued:
        return JSONResponse(status_code=202, content={"status": "queued"})
    return JSONResponse(
        status_code=200, content={"status": "dropped", "reason": result.reason}
    )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@router.get("/query")
# pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
async def query_events(
    request: Request,
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    minutes: int = Query(default=60, ge=1, le=1440),
    actor: str | None = Query(default=None),
    action: str | None = Query(default=None),
    object_type: str | None = Query(default=None),
    object_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
):
    _require_loopback(request)
    stmt: Select = select(EventLog)
    start_utc = _to_utc(start)
    end_utc = _to_utc(end)
    effective_start = start_utc
    effective_end = end_utc
    if effective_start is None:
        if effective_end is None:
            effective_end = _utc_now()
        effective_start = effective_end - timedelta(minutes=minutes)
    if effective_start is not None:
        stmt = stmt.where(EventLog.occurred_at >= effective_start)
    if effective_end is not None:
        stmt = stmt.where(EventLog.occurred_at <= effective_end)
    if actor:
        stmt = stmt.where(EventLog.actor == actor)
    if action:
        stmt = stmt.where(EventLog.action == action)
    if object_type:
        stmt = stmt.where(EventLog.object_type == object_type)
    if object_id:
        stmt = stmt.where(EventLog.object_id == object_id)
    stmt = stmt.order_by(EventLog.occurred_at.desc()).limit(limit)

    with SessionLocal() as db:
        rows = db.execute(stmt).scalars().all()
    return {
        "events": [
            {
                "event_id": row.event_id,
                "occurred_at": row.occurred_at.isoformat(),
                "actor": row.actor,
                "action": row.action,
                "object_type": row.object_type,
                "object_id": row.object_id,
                "request_id": row.request_id,
                "trace_id": row.trace_id,
                "ip": row.ip,
                "ua": row.ua,
                "payload_json": row.payload_json,
                "tags": row.tags,
            }
            for row in rows
        ]
    }


@router.get("/truth")
async def get_truth(
    request: Request,
    object_type: str = Query(..., min_length=1, max_length=64),
    object_id: str = Query(..., min_length=1, max_length=128),
):
    _require_loopback(request)
    stmt = select(ObjectTruth).where(
        ObjectTruth.object_type == object_type,
        ObjectTruth.object_id == object_id,
    )
    with SessionLocal() as db:
        row = db.execute(stmt).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return {
        "object_type": row.object_type,
        "object_id": row.object_id,
        "updated_at": row.updated_at.isoformat(),
        "last_event_id": row.last_event_id,
        "payload_json": row.payload_json,
        "tags": row.tags,
    }
