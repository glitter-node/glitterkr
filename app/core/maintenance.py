# pylint: disable=singleton-comparison
"""
app.core.maintenance Docstring
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.models import TempAccess, UploadGrant


def _get_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    raw = raw.strip()
    if not raw:
        return default
    try:
        v = int(raw)
    except ValueError:
        return default
    if v < 0:
        return 0
    return v


def purge_temp_access(db: Session) -> int:
    keep_used_days = _get_int_env("TEMP_ACCESS_PURGE_USED_DAYS", 7)
    keep_expired_days = _get_int_env("TEMP_ACCESS_PURGE_EXPIRED_DAYS", 1)

    now = datetime.now(timezone.utc)
    cutoff_used = now - timedelta(days=keep_used_days)
    cutoff_expired = now - timedelta(days=keep_expired_days)

    stmt = delete(TempAccess).where(
        (TempAccess.expires_at < cutoff_expired)
        | ((TempAccess.used == True) & (TempAccess.used_at != None) & (TempAccess.used_at < cutoff_used))
    )
    res = db.execute(stmt)
    db.commit()
    return int(res.rowcount or 0)

def purge_upload_grants(db: Session) -> int:
    keep_used_days = _get_int_env("UPLOAD_GRANT_PURGE_USED_DAYS", 7)
    keep_expired_days = _get_int_env("UPLOAD_GRANT_PURGE_EXPIRED_DAYS", 1)

    now = datetime.now(timezone.utc)
    cutoff_used = now - timedelta(days=keep_used_days)
    cutoff_expired = now - timedelta(days=keep_expired_days)

    stmt = delete(UploadGrant).where(
        (UploadGrant.expires_at < cutoff_expired)
        | ((UploadGrant.used_at != None) & (UploadGrant.used_at < cutoff_used))
    )
    res = db.execute(stmt)
    db.commit()
    return int(res.rowcount or 0)
