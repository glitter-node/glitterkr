from __future__ import annotations

from typing import Any

from fastapi import Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from app.core.db import SessionLocal
from app.core.ip_resolver import get_client_ip
from app.core.models import AuditLog

AUTH_EVENTS = {
    "login_success",
    "login_fail",
    "refresh_success",
    "refresh_fail",
    "email_verify_success",
    "email_verify_fail",
    "passkey_begin",
    "passkey_verify_fail",
}

SECURITY_EVENTS = {
    "ip_block_triggered",
    "sensitive_path_blocked",
    "media_access_denied",
    "media_signature_invalid",
    "rate_limit_triggered",
}

ADMIN_EVENTS = {
    "admin_login",
    "admin_action",
}

AUDIT_EVENT_TYPES = AUTH_EVENTS | SECURITY_EVENTS | ADMIN_EVENTS


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    user_id: int | None
    ip: str | None
    ua: str | None
    path: str | None
    method: str | None
    status_code: int | None
    detail: dict[str, Any] | None
    created_at: Any


def _fit_str(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:limit]


def _fit_method(value: Any) -> str | None:
    method = _fit_str(value, 10)
    if method is None:
        return None
    return method.upper()


def _fit_status_code(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except Exception:
        return None


def _fit_user_id(value: Any) -> int | None:
    if value is None:
        return None
    try:
        v = int(value)
    except Exception:
        return None
    if v < 0:
        return None
    return v


def _fit_detail(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    out: dict[str, Any] = {}
    for key, item in value.items():
        if key is None:
            continue
        k = str(key).strip()
        if not k:
            continue
        if isinstance(item, (str, int, float, bool)) or item is None:
            out[k] = item
            continue
        if isinstance(item, (list, tuple)):
            out[k] = [str(v)[:200] for v in item[:20]]
            continue
        out[k] = str(item)[:500]
    if not out:
        return None
    return out


def _session_for_audit(db: Session | None) -> Session:
    if db is None:
        return SessionLocal()
    bind = db.get_bind()
    local_session = sessionmaker(
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
        bind=bind,
        future=True,
    )
    return local_session()


def log_audit_event(
    *,
    event_type: str,
    request: Request | None = None,
    db: Session | None = None,
    user_id: int | None = None,
    status_code: int | None = None,
    detail: dict[str, Any] | None = None,
    ip: str | None = None,
    ua: str | None = None,
    path: str | None = None,
    method: str | None = None,
) -> None:
    entry = AuditLog(
        event_type=_fit_str(event_type, 50) or "unknown",
        user_id=_fit_user_id(user_id),
        ip=_fit_str(ip, 45),
        ua=_fit_str(ua, 255),
        path=_fit_str(path, 255),
        method=_fit_method(method),
        status_code=_fit_status_code(status_code),
        detail=_fit_detail(detail),
    )
    if request is not None:
        entry.ip = _fit_str(entry.ip or get_client_ip(request), 45)
        entry.ua = _fit_str(entry.ua or request.headers.get("user-agent"), 255)
        entry.path = _fit_str(entry.path or request.url.path, 255)
        entry.method = _fit_method(entry.method or request.method)
    session = None
    try:
        session = _session_for_audit(db)
        session.add(entry)
        session.commit()
    except Exception:
        if session is not None:
            try:
                session.rollback()
            except Exception:
                pass
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
