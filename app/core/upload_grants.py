"""
app.core.upload_grants Docstring
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth.token_hash import token_hash
from app.core.public import UploadGrant, settings
from app.core.security.blocked import enforce_upload_grant_block


def _now() -> datetime:
    return datetime.now(timezone.utc)

def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def issue_upload_grant(
    db: Session,
    user_no: int,
    purpose: str,
    allowed_prefix: str,
    allowed_mimes: list[str],
    max_bytes: int,
    ttl_sec: int,
    ip_address: str | None,
    user_agent: str | None,
) -> dict[str, str | int]:
    token = secrets.token_urlsafe(32)
    th = token_hash(token)
    now = _now()
    exp = now + timedelta(seconds=ttl_sec)

    grant = UploadGrant(
        user_no=user_no,
        purpose=purpose,
        token_hash=th,
        allowed_prefix=allowed_prefix,
        allowed_mimes=",".join(allowed_mimes),
        max_bytes=max_bytes,
        expires_at=exp,
        used=False,
        used_at=None,
        attempt_count=0,
        last_attempt_at=None,
        ip_address=ip_address,
        user_agent=user_agent,
        created_at=now,
    )
    db.add(grant)
    db.commit()

    return {
        "token": token,
        "expires_at": int(exp.timestamp()),
        "max_bytes": max_bytes,
    }


def load_valid_grant_for_use(
    db: Session,
    token: str,
    user_no: int,
    purpose: str,
    ip: str | None,
    user_agent: str | None,
    max_attempts: int = 3,
) -> UploadGrant:
    th = token_hash(token)
    grant = db.execute(select(UploadGrant).where(UploadGrant.token_hash == th)).scalar_one_or_none()
    enforce_upload_grant_block(
        grant=grant,
        user_no=user_no,
        purpose=purpose,
        ip=ip,
        user_agent=user_agent,
        max_attempts=max_attempts,
        require_user_no=True,
    )
    assert grant is not None
    return grant


def load_valid_grant_by_token(
    db: Session,
    token: str,
    purpose: str,
    ip: str | None,
    user_agent: str | None,
    max_attempts: int = 3,
) -> UploadGrant:
    th = token_hash(token)
    grant = db.execute(select(UploadGrant).where(UploadGrant.token_hash == th)).scalar_one_or_none()
    enforce_upload_grant_block(
        grant=grant,
        user_no=None,
        purpose=purpose,
        ip=ip,
        user_agent=user_agent,
        max_attempts=max_attempts,
        require_user_no=False,
    )
    assert grant is not None
    return grant


def bump_attempt(db: Session, grant: UploadGrant) -> None:
    grant.attempt_count = int(grant.attempt_count or 0) + 1
    grant.last_attempt_at = _now()
    db.add(grant)
    db.commit()


def consume_grant(db: Session, grant: UploadGrant) -> None:
    now = _now()
    grant.used = True
    grant.used_at = now
    db.add(grant)
    db.commit()
