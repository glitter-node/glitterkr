"""
app.core.auth.temp_access Docstring
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Request
import jwt
from jwt.exceptions import PyJWTError

from .cookies import _get_temp_cookie_name
from .env import SECRET_KEY, _get_env, _split_csv_env
from .types import ALGORITHM, TEMP_COOKIE_TOKEN_TYPE, TEMP_URL_TOKEN_TYPE


def _normalize_path(p: str) -> str:
    x = (p or "").strip()
    if not x:
        return "/"
    if not x.startswith("/"):
        x = "/" + x
    while "//" in x:
        x = x.replace("//", "/")
    if len(x) > 1 and x.endswith("/"):
        x = x[:-1]
    return x


def _is_under_scope(scope_prefix: str, path: str) -> bool:
    s = _normalize_path(scope_prefix)
    p = _normalize_path(path)
    if s == "/":
        return True
    return p == s or p.startswith(s + "/")


def _get_temp_scope_mode() -> str:
    v = (_get_env("TEMP_ACCESS_SCOPE_MODE", "prefix") or "").lower()
    return v if v in {"prefix", "exact"} else "prefix"


def _is_allowed_temp_target_path(path: str) -> bool:
    allow = _split_csv_env("TEMP_ACCESS_ALLOWED_PREFIXES")
    if not allow:
        return True
    p = _normalize_path(path)
    return any(_is_under_scope(prefix, p) for prefix in allow)


def create_temp_access_token(email: str, target_path: str) -> tuple[str, datetime]:
    now = datetime.now(timezone.utc)
    ttl = int(_get_env("TEMP_ACCESS_EXPIRE_MINUTES", "30"))
    expires = now + timedelta(minutes=ttl)
    payload = {
        "typ": TEMP_URL_TOKEN_TYPE,
        "sub": email,
        "path": target_path,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token, expires


def create_temp_cookie_token(email: str, target_path: str, expires_at: datetime) -> str:
    now = datetime.now(timezone.utc)
    exp = expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    payload = {
        "typ": TEMP_COOKIE_TOKEN_TYPE,
        "sub": email,
        "path": target_path,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def has_temp_access(raw_cookie: Optional[str], target_path: str) -> bool:
    if not raw_cookie:
        return False
    try:
        payload = jwt.decode(raw_cookie, SECRET_KEY, algorithms=[ALGORITHM])
    except PyJWTError:
        return False
    if payload.get("typ") != TEMP_COOKIE_TOKEN_TYPE:
        return False

    scope = _normalize_path(payload.get("path") or "/")
    required = _normalize_path(target_path)

    if not _is_allowed_temp_target_path(scope):
        return False
    if not _is_allowed_temp_target_path(required):
        return False

    mode = _get_temp_scope_mode()
    return scope == required if mode == "exact" else _is_under_scope(scope, required)

def get_temp_access_email(request: Request, target_path: str) -> Optional[str]:
    raw_cookie = request.cookies.get(_get_temp_cookie_name())
    if not raw_cookie:
        return None
    try:
        payload = jwt.decode(raw_cookie, SECRET_KEY, algorithms=[ALGORITHM])
    except PyJWTError:
        return None
    if payload.get("typ") != TEMP_COOKIE_TOKEN_TYPE:
        return None

    scope = _normalize_path(payload.get("path") or "/")
    required = _normalize_path(target_path)

    if not _is_allowed_temp_target_path(scope):
        return None
    if not _is_allowed_temp_target_path(required):
        return None

    mode = _get_temp_scope_mode()
    ok = (scope == required) if mode == "exact" else _is_under_scope(scope, required)
    if not ok:
        return None

    sub = (payload.get("sub") or "").strip()
    return sub or None
