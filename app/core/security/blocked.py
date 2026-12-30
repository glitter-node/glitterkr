# pylint: disable=no-member
"""
app.core.security.blocked Docstring
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any, Mapping, Optional
from urllib.parse import parse_qsl, urlparse

from fastapi import HTTPException, Request, status

import data.config._conf_ as const

from app.core.audit import log_audit_event
from app.core.auth.temp_access import get_temp_access_email
from app.core.ip_resolver import get_client_ip

_DENY_RE = re.compile(
    r"""
    (?ix)
    (?!^/\.well-known/)
    (?:
        ^/(?:app|venv|\.vscode)(?:/|$)
      | ^/data/config(?:/|$)
      | (?:^|/)
        (?:
            \.env(?:\.[^/]+)?
          | \.(?:git|hg|svn)(?:/|$)
          | \.(?:DS_Store|htaccess|htpasswd)$
          | \.aws/credentials$
          | \.ssh/(?:id_rsa|id_ed25519|authorized_keys|known_hosts)$
          | (?:_conf_|_config)\.py$
          | .*?\.(?:py|pyc|pyo)$
          | .*?\.(?:log|bak|old|swp|tmp|orig|save)$
          | .*~
          | .*?\.(?:sql|sqlite|db)$
          | .*?\.(?:pem|key|p12|pfx|kdbx)$
        )
        (?:$|/)
    )
    """.strip()
)

_DOWNLOAD_UA_MARKERS = ("curl", "wget", "aria2", "httpie", "python-requests", "okhttp", "libwww-perl")


@dataclass(frozen=True)
class BlockDecision:
    blocked: bool
    status_code: int
    reason: str
    detail: Optional[str]


def _allow(reason: str = "allowed") -> BlockDecision:
    return BlockDecision(blocked=False, status_code=200, reason=reason, detail=None)


def _block(status_code: int, reason: str, detail: Optional[str]) -> BlockDecision:
    return BlockDecision(blocked=True, status_code=status_code, reason=reason, detail=detail)


def _origin_host(value: str) -> str:
    try:
        u = urlparse((value or "").strip())
    except Exception:
        return ""
    return (u.hostname or "").strip().lower()


def _is_download_agent(ua: str) -> bool:
    v = (ua or "").lower()
    return any(x in v for x in _DOWNLOAD_UA_MARKERS)


def _is_browserish_direct(headers: dict[str, str]) -> bool:
    ua = (headers.get("user-agent", "") or "").lower()
    if any(x in ua for x in _DOWNLOAD_UA_MARKERS):
        return False
    if headers.get("sec-fetch-mode") or headers.get("sec-fetch-dest") or headers.get("sec-fetch-site"):
        return True
    if headers.get("accept-language"):
        return True
    return False


def _is_allowed_origin(referer: str, origin: str) -> bool:
    referer = (referer or "").strip()
    origin = (origin or "").strip()
    if origin.lower() == "null":
        origin = ""
    h1 = _origin_host(referer)
    h2 = _origin_host(origin)

    def ok(h: str) -> bool:
        return h == "glitter.kr" or h.endswith(".glitter.kr")

    return ok(h1) or ok(h2)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _scope_query(scope: Mapping[str, Any]) -> dict[str, str]:
    raw = (scope.get("query_string") or b"").decode("latin-1", "ignore")
    if not raw:
        return {}
    return {k: v for k, v in parse_qsl(raw, keep_blank_values=True, strict_parsing=False)}


def _media_sig_state(path: str, scope: Mapping[str, Any]) -> str:
    secret = (os.getenv("MEDIA_LINK_SECRET") or "").strip()
    if not secret:
        return "missing_secret"
    q = _scope_query(scope)
    exp_s = (q.get("exp") or "").strip()
    sig = (q.get("sig") or "").strip()
    if not exp_s and not sig:
        return "not_present"
    if not exp_s or not sig or not exp_s.isdigit():
        return "invalid_format"
    now = int(time.time())
    exp = int(exp_s)
    if exp < now - 30 or exp > now + 3600:
        return "expired"
    msg = f"{path}|{exp_s}".encode("utf-8")
    mac = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).digest()
    good = _b64url(mac)
    if hmac.compare_digest(good, sig):
        return "ok"
    return "invalid_signature"


def _client_ip_for_block(request: Request) -> str | None:
    ip = get_client_ip(request)
    return ip or None


def _scope_ip(scope: Mapping[str, Any], headers: dict[str, str]) -> str | None:
    xff = (headers.get("x-forwarded-for") or "").strip()
    if xff:
        first = xff.split(",", 1)[0].strip()
        if first:
            return first
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client:
        ip = str(client[0]).strip()
        if ip:
            return ip
    return None


def decide_media_block(*, scope: Mapping[str, Any], db: Any = None) -> BlockDecision:
    if scope.get("type") != "http":
        return _allow("media_not_http")
    path = scope.get("path") or ""
    if not path.startswith("/data/Media/"):
        return _allow("media_not_target")
    headers = dict((k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in (scope.get("headers") or []))
    ua = headers.get("user-agent", "")
    referer = headers.get("referer", "")
    origin = headers.get("origin", "")
    sig_state = _media_sig_state(path, scope)
    if sig_state in ("invalid_format", "expired", "invalid_signature"):
        log_audit_event(
            event_type="media_signature_invalid",
            db=db,
            ip=_scope_ip(scope, headers),
            ua=ua,
            path=path,
            method=scope.get("method"),
            status_code=404,
            detail={"reason": sig_state},
        )
    if sig_state == "ok":
        return _allow("media_sig_ok")
    if _is_download_agent(ua):
        log_audit_event(
            event_type="media_access_denied",
            db=db,
            ip=_scope_ip(scope, headers),
            ua=ua,
            path=path,
            method=scope.get("method"),
            status_code=404,
            detail={"reason": "download_agent"},
        )
        return _block(status.HTTP_404_NOT_FOUND, "media_download_agent", "Not Found")
    if _is_allowed_origin(referer, origin):
        return _allow("media_allowed_origin")
    if (not referer and not origin) and _is_browserish_direct(headers):
        return _allow("media_browser_direct")
    log_audit_event(
        event_type="media_access_denied",
        db=db,
        ip=_scope_ip(scope, headers),
        ua=ua,
        path=path,
        method=scope.get("method"),
        status_code=404,
        detail={"reason": "policy_block"},
    )
    return _block(status.HTTP_404_NOT_FOUND, "media_blocked", "Not Found")


def _decide_sensitive_path_block(request: Request, db: Any = None) -> BlockDecision:
    raw = request.scope.get("raw_path") or b""
    try:
        raw_s = raw.decode("latin-1", "ignore")
    except Exception:
        raw_s = ""
    raw_low = raw_s.lower()
    if "%2f" in raw_low or "%5c" in raw_low or "%00" in raw_low:
        log_audit_event(
            event_type="sensitive_path_blocked",
            request=request,
            db=db,
            status_code=404,
            detail={"reason": "encoded_path_marker"},
        )
        return _block(status.HTTP_404_NOT_FOUND, "encoded_path_marker", "Not Found")
    p = request.url.path or ""
    if p.startswith("//") or "\\" in p:
        log_audit_event(
            event_type="sensitive_path_blocked",
            request=request,
            db=db,
            status_code=404,
            detail={"reason": "invalid_slash_path"},
        )
        return _block(status.HTTP_404_NOT_FOUND, "invalid_slash_path", "Not Found")
    if "/../" in f"/{p.strip('/')}/" or "/./" in f"/{p.strip('/')}/":
        log_audit_event(
            event_type="sensitive_path_blocked",
            request=request,
            db=db,
            status_code=404,
            detail={"reason": "dot_segment_path"},
        )
        return _block(status.HTTP_404_NOT_FOUND, "dot_segment_path", "Not Found")
    p_norm = re.sub(r"/{2,}", "/", p)
    if p_norm.startswith(("/data/config", "/hwi/config")):
        log_audit_event(
            event_type="sensitive_path_blocked",
            request=request,
            db=db,
            status_code=404,
            detail={"reason": "sensitive_prefix_path"},
        )
        return _block(status.HTTP_404_NOT_FOUND, "sensitive_prefix_path", "Not Found")
    if _DENY_RE.search(p_norm.rstrip("/")):
        log_audit_event(
            event_type="sensitive_path_blocked",
            request=request,
            db=db,
            status_code=404,
            detail={"reason": "sensitive_pattern_path"},
        )
        return _block(status.HTTP_404_NOT_FOUND, "sensitive_pattern_path", "Not Found")
    return _allow("sensitive_path_allowed")


def _extract_blocked_nets(user: Any) -> tuple[Any, ...]:
    if isinstance(user, dict):
        nets = user.get("blocked_nets")
        if isinstance(nets, (list, tuple)):
            return tuple(nets)
    return tuple()


def _decide_ua_block(request: Request, db: Any = None) -> BlockDecision:
    ua = request.headers.get("user-agent", "").lower()
    matched = next(
        (marker for marker in const.BLOCK_UA if marker.lower() in ua),
        None,
    )

    if matched is None:
        return _allow("ua_allowed")

    log_audit_event(
        event_type="ua_block_triggered",
        request=request,
        db=db,
        status_code=403,
        detail={"matched_ua": matched},
    )

    return _block(
        status.HTTP_403_FORBIDDEN,
        f"ua_block:{matched}",
        "Forbidden",
    )


def _decide_referer_block(request: Request, db: Any = None) -> BlockDecision:
    referer = request.headers.get("referer", "")

    try:
        host = (urlparse(referer).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""

    matched = next(
        (
            domain for domain in const.BLOCK_UA
            if host == domain or host.endswith(f".{domain}")
        ),
        None,
    )

    if matched is None:
        return _allow("referer_allowed")

    log_audit_event(
        event_type="referer_block_triggered",
        request=request,
        db=db,
        status_code=403,
        detail={"matched_domain": matched},
    )

    return _block(
        status.HTTP_403_FORBIDDEN,
        f"referer_block:{matched}",
        "Forbidden",
    )


def _decide_ip_block(request: Request, user: Any, db: Any = None) -> BlockDecision:
    ip_txt = _client_ip_for_block(request)
    if ip_txt is None:
        return _allow("ip_unavailable")
    try:
        current_ip = ip_address(ip_txt)
    except ValueError:
        return _allow("ip_invalid")
    nets_snapshot = _extract_blocked_nets(user)
    matched_net = next((net for net in nets_snapshot if current_ip in net), None)
    if matched_net is None:
        return _allow("ip_allowed")
    log_audit_event(
        event_type="ip_block_triggered",
        request=request,
        db=db,
        status_code=403,
        detail={"matched_net": str(matched_net)},
    )
    return _block(status.HTTP_403_FORBIDDEN, f"ip_block:{current_ip}|{matched_net}", "Forbidden")


def _decide_temp_access_block(request: Request, user: Any, route_name: str) -> BlockDecision:
    if user is not None:
        return _allow("temp_access_user_ok")
    required_path_map = {
        "require_temp_or_login_works": "/works",
        "require_temp_or_login_infra": "/infra",
        "require_temp_or_login_lab": "/lab",
    }
    required_path = required_path_map.get(route_name)
    if not required_path:
        return _allow("temp_access_route_ignored")
    if get_temp_access_email(request, required_path):
        return _allow("temp_access_cookie_ok")
    return _block(status.HTTP_401_UNAUTHORIZED, "temp_access_missing", "Not authenticated")


def decide_upload_grant_block(
    *,
    grant: Any,
    user_no: Optional[int],
    purpose: str,
    ip: str | None,
    user_agent: str | None,
    max_attempts: int,
    require_user_no: bool,
) -> BlockDecision:
    now = datetime.now(timezone.utc)
    if grant is None:
        return _block(status.HTTP_401_UNAUTHORIZED, "upload_grant_missing", "Invalid token")
    if bool(getattr(grant, "used", False)) or grant.used_at is not None:
        return _block(status.HTTP_409_CONFLICT, "upload_grant_used", "Token already used")
    expires_at = getattr(grant, "expires_at", None)
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        else:
            expires_at = expires_at.astimezone(timezone.utc)
        if expires_at < now:
            return _block(status.HTTP_401_UNAUTHORIZED, "upload_grant_expired", "Token expired")
    if require_user_no and (user_no is None or int(grant.user_no) != int(user_no)):
        return _block(status.HTTP_403_FORBIDDEN, "upload_grant_user_mismatch", "Not allowed")
    if (grant.purpose or "") != (purpose or ""):
        return _block(status.HTTP_403_FORBIDDEN, "upload_grant_purpose_mismatch", "Not allowed")
    if (grant.ip_address or "") and ip and (grant.ip_address or "") != ip:
        return _block(status.HTTP_403_FORBIDDEN, "upload_grant_ip_mismatch", "Not allowed")
    if (grant.user_agent or "") and user_agent and (grant.user_agent or "") != user_agent:
        return _block(status.HTTP_403_FORBIDDEN, "upload_grant_ua_mismatch", "Not allowed")
    if int(grant.attempt_count or 0) >= int(max_attempts):
        return _block(status.HTTP_429_TOO_MANY_REQUESTS, "upload_grant_attempts_exceeded", "Too many attempts")
    return _allow("upload_grant_ok")


def decide_rate_limit_block(
    *,
    retry_after_sec: int,
    request: Request | None = None,
    scope: str | None = None,
    key: str | None = None,
    db: Any = None,
) -> BlockDecision:
    log_audit_event(
        event_type="rate_limit_triggered",
        request=request,
        db=db,
        status_code=429,
        detail={"retry_after_sec": int(retry_after_sec), "scope": scope, "key": key},
    )
    return _block(status.HTTP_429_TOO_MANY_REQUESTS, f"rate_limit:{int(retry_after_sec)}", "Too many requests")


def raise_rate_limit_block(
    *,
    retry_after_sec: int,
    request: Request | None = None,
    scope: str | None = None,
    key: str | None = None,
    db: Any = None,
) -> None:
    decide_rate_limit_block(
        retry_after_sec=retry_after_sec,
        request=request,
        scope=scope,
        key=key,
        db=db,
    )
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many requests",
        headers={"Retry-After": str(int(retry_after_sec))},
    )


def decide_block(
    *,
    request: Request,
    user: Any = None,
    route_name: str | None = None,
    db: Any = None,
) -> BlockDecision:
    if route_name == "deny_sensitive_paths":
        return _decide_sensitive_path_block(request, db=db)
    if route_name == "ua_block":
        return _decide_ua_block(request, db=db)
    if route_name == "referer_block":
        return _decide_referer_block(request, db=db)
    if route_name == "ip_block":
        return _decide_ip_block(request, user, db=db)
    if route_name in ("require_temp_or_login_works", "require_temp_or_login_infra", "require_temp_or_login_lab"):
        return _decide_temp_access_block(request, user, route_name)
    return _allow("no_route_rule")


def enforce_block(
    *,
    request: Request,
    user: Any = None,
    route_name: str | None = None,
    db: Any = None,
) -> None:
    decision = decide_block(request=request, user=user, route_name=route_name, db=db)
    if not decision.blocked:
        return
    raise HTTPException(status_code=decision.status_code, detail=decision.detail)


def enforce_upload_grant_block(
    *,
    grant: Any,
    user_no: Optional[int],
    purpose: str,
    ip: str | None,
    user_agent: str | None,
    max_attempts: int,
    require_user_no: bool,
) -> None:
    decision = decide_upload_grant_block(
        grant=grant,
        user_no=user_no,
        purpose=purpose,
        ip=ip,
        user_agent=user_agent,
        max_attempts=max_attempts,
        require_user_no=require_user_no,
    )
    if not decision.blocked:
        return
    raise HTTPException(status_code=decision.status_code, detail=decision.detail)
