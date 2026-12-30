"""
app.core.auth.tokens Docstring
"""
import secrets
from datetime import datetime, timedelta, timezone

import jwt

from app.core.settings import settings

from .env import SECRET_KEY
from .types import ALGORITHM


def _ensure_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _get_access_token_expires() -> timedelta:
    minutes = int(getattr(settings, "ACCESS_TOKEN_EXPIRE_MINUTES", 30) or 30)
    if minutes <= 0:
        minutes = 30
    return timedelta(minutes=minutes)


def _get_refresh_token_expires() -> timedelta:
    days = int(getattr(settings, "REFRESH_TOKEN_EXPIRE_DAYS", 14) or 14)
    if days <= 0:
        days = 14
    return timedelta(days=days)


def _get_refresh_expires_at() -> datetime:
    return datetime.now(timezone.utc) + _get_refresh_token_expires()


def create_access_token(subject: str) -> str:
    now = datetime.now(timezone.utc)
    expire = now + _get_access_token_expires()
    payload = {
        "sub": subject,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_verification_token() -> str:
    return secrets.token_urlsafe(32)


def create_refresh_token() -> str:
    return secrets.token_urlsafe(64)
