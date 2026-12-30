# pylint: disable=trailing-whitespace
"""
app.core.auth.cookies Docstring
"""

import secrets
from datetime import datetime, timezone
from typing import Optional, cast

from fastapi import Response

from .env import _get_bool_env, _get_env
from .tokens import _get_access_token_expires
from .types import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    TEMP_COOKIE_NAME,
    SameSite,
)


def _normalize_samesite(v: str, default: SameSite) -> SameSite:
    x = (v or "").strip().lower()
    if x in ("lax", "strict", "none"):
        return cast(SameSite, x)
    return default

def _get_cookie_domain(env_name: str) -> Optional[str]:
    v = _get_env(env_name)
    return v.strip() or None if v else None

def _get_cookie_domain_fallback(primary_env: str) -> Optional[str]:
    return _get_cookie_domain(primary_env) or _get_cookie_domain("COOKIE_DOMAIN")

def _get_cookie_path(env_name: str, default: str) -> str:
    v = _get_env(env_name)
    if not v:
        return default
    return v if v.startswith("/") else "/" + v

def _get_access_cookie_policy():
    secure = _get_bool_env("ACCESS_COOKIE_SECURE", _get_bool_env("COOKIE_SECURE", True))
    samesite = _normalize_samesite(_get_env("ACCESS_COOKIE_SAMESITE", "lax"), "lax")
    return (
        secure,
        samesite,
        _get_cookie_domain_fallback("ACCESS_COOKIE_DOMAIN"),
        _get_cookie_path("ACCESS_COOKIE_PATH", "/"),
    )

def _get_refresh_cookie_policy():
    secure = _get_bool_env(
        "REFRESH_COOKIE_SECURE", _get_bool_env("COOKIE_SECURE", True)
    )
    samesite = _normalize_samesite(
        _get_env("REFRESH_COOKIE_SAMESITE", "strict"), "strict"
    )
    return (
        secure,
        samesite,
        _get_cookie_domain_fallback("REFRESH_COOKIE_DOMAIN"),
        _get_cookie_path("REFRESH_COOKIE_PATH", "/auth"),
    )

def _get_access_cookie_name() -> str:
    return _get_env("ACCESS_COOKIE_NAME", ACCESS_COOKIE_NAME)

def _get_temp_cookie_policy():
    secure = _get_bool_env("TEMP_COOKIE_SECURE", _get_bool_env("COOKIE_SECURE", True))
    samesite = _normalize_samesite(_get_env("TEMP_COOKIE_SAMESITE", "lax"), "lax")
    domain = _get_cookie_domain_fallback("TEMP_COOKIE_DOMAIN")
    path = _get_cookie_path("TEMP_COOKIE_PATH", "/")
    return secure, samesite, domain, path

def _get_temp_cookie_name() -> str:
    return _get_env("TEMP_COOKIE_NAME", TEMP_COOKIE_NAME)

def _get_csrf_cookie_policy():
    secure = _get_bool_env("CSRF_COOKIE_SECURE", _get_bool_env("COOKIE_SECURE", True))
    samesite = _normalize_samesite(_get_env("CSRF_COOKIE_SAMESITE", "lax"), "lax")
    domain = _get_cookie_domain("CSRF_COOKIE_DOMAIN")
    path = _get_cookie_path("CSRF_COOKIE_PATH", "/")
    return secure, samesite, domain, path

def _get_csrf_cookie_name() -> str:
    return _get_env("CSRF_COOKIE_NAME", CSRF_COOKIE_NAME)

def create_csrf_token() -> str:
    return secrets.token_urlsafe(32)

def _set_csrf_cookie(response: Response, token: str | None = None) -> str:
    secure, samesite, domain, path = _get_csrf_cookie_policy()
    value = token or create_csrf_token()
    response.set_cookie(
        key=_get_csrf_cookie_name(),
        value=value,
        max_age=7200,
        path=path,
        domain=domain,
        secure=secure,
        httponly=False,
        samesite=samesite,
    )
    return value

def _clear_csrf_cookie(response: Response) -> None:
    _, _, domain, path = _get_csrf_cookie_policy()
    response.delete_cookie(key=_get_csrf_cookie_name(), path=path, domain=domain)

def _set_access_cookie(response: Response, token: str) -> None:
    secure, samesite, domain, path = _get_access_cookie_policy()
    max_age = int(_get_access_token_expires().total_seconds())
    expires_at = datetime.now(timezone.utc) + _get_access_token_expires()
    response.set_cookie(
        key=_get_access_cookie_name(),
        value=token,
        max_age=max_age,
        expires=expires_at,
        path=path,
        domain=domain,
        secure=secure,
        httponly=True,
        samesite=samesite,
    )

def _clear_access_cookie(response: Response) -> None:
    _, _, domain, path = _get_access_cookie_policy()
    response.delete_cookie(key=_get_access_cookie_name(), path=path, domain=domain)

def _set_refresh_cookie(response: Response, token: str, expires_at):
    secure, samesite, domain, path = _get_refresh_cookie_policy()
    ea = expires_at
    if ea is not None and getattr(ea, "tzinfo", None) is None:
        ea = ea.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    max_age = 0
    if ea is not None:
        max_age = max(int((ea - now).total_seconds()), 0)
    response.set_cookie(
        key=_get_env("REFRESH_COOKIE_NAME", REFRESH_COOKIE_NAME),
        value=token,
        max_age=max_age,
        expires=ea,
        path=path,
        domain=domain,
        secure=secure,
        httponly=True,
        samesite=samesite,
    )

def _clear_refresh_cookie(response: Response) -> None:
    _, _, domain, path = _get_refresh_cookie_policy()
    response.delete_cookie(
        key=_get_env("REFRESH_COOKIE_NAME", REFRESH_COOKIE_NAME),
        path=path,
        domain=domain,
    )
