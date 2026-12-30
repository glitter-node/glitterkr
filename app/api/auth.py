# pylint: disable=trailing-whitespace,singleton-comparison,raise-missing-from,unused-argument,redefined-builtin,mixed-line-endings,line-too-long,broad-exception-caught,too-many-return-statements,too-many-arguments,unused-import
"""
app.api.auth Docstring
"""
import base64
import hashlib
import hmac
import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import unquote, urlparse

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.audit import log_audit_event
from app.core.auth.public import (
    DUMMY_BCRYPT_HASH,
    REFRESH_COOKIE_NAME,
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    LoginUserInfo,
    LogoutResponse,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    RefreshResponse,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    _clear_access_cookie,
    _clear_refresh_cookie,
    _ensure_aware,
    _get_env,
    _get_refresh_expires_at,
    _set_access_cookie,
    _set_csrf_cookie,
    _set_refresh_cookie,
    create_access_token,
    create_verification_token,
    get_current_user,
    hash_password,
    token_hash,
    verify_password,
)
from app.core.eventing import EventIngestRequest, enqueue_event
from app.core.ip_resolver import get_client_ip
from app.core.mailer import password_reset_email_html
from app.core.mail_content import mail_language, mail_subject
from app.core.public import (
    EmailVerification,
    RefreshToken,
    User,
    get_db,
    send_email,
    verification_email_html,
)
from app.core.security.rate_limit import client_ip, enforce, public_post_rate_limit
from app.core.settings import settings

router = APIRouter(prefix="/auth", tags=["auth"])

logger = logging.getLogger(__name__)


def _base_url() -> str:
    v = (settings.BASE_URL or "").rstrip("/")
    if not v:
        raise HTTPException(status_code=500, detail="BASE_URL is not configured")
    return v


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _sign_sub(sub: str, ts: int) -> str:
    secret = (_get_env("AUTH_SECRET_KEY") or "").strip()
    if not secret:
        raise HTTPException(status_code=500, detail="Missing env")
    sig = hmac.new(secret.encode(), f"{sub}.{ts}".encode(), hashlib.sha256).digest()
    return _b64u(sig)


def _verify_signed_sub(sub: str, ts: int, sig: str) -> bool:
    if not sub or not sig:
        return False
    try:
        expected = _sign_sub(sub, ts)
    except Exception:
        return False
    return hmac.compare_digest(expected, sig)


def _is_fresh_ts(ts: int) -> bool:
    window_sec = int((_get_env("PASSKEY_TS_WINDOW_SEC") or "300").strip() or "300")
    now = int(time.time())
    return abs(now - ts) <= window_sec


def _sanitize_next_url(next_url: str, default_path: str = "/profile") -> str:
    raw = (next_url or "").strip()
    if not raw:
        return default_path
    if not raw.startswith("/"):
        return default_path
    if raw.startswith("//"):
        return default_path
    if "\\" in raw:
        return default_path
    if "\r" in raw or "\n" in raw or "\x00" in raw:
        return default_path
    decoded = raw
    for _ in range(2):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    if decoded.startswith("//"):
        return default_path
    if "\\" in decoded:
        return default_path
    if "\r" in decoded or "\n" in decoded or "\x00" in decoded:
        return default_path
    parsed = urlparse(raw)
    if parsed.scheme or parsed.netloc:
        return default_path
    norm_path = unquote(decoded if decoded.startswith("/") else parsed.path or "")
    segments = [s for s in norm_path.split("/") if s]
    if any(seg in (".", "..") for seg in segments):
        return default_path
    return raw


def _fit_header(value: str | None, limit: int = 128) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    return text[:limit]


def _require_csrf(request: Request) -> None:
    cookie_name = _get_env("CSRF_COOKIE_NAME", "csrf_token")
    cookie_value = (request.cookies.get(cookie_name) or "").strip()
    header_value = (request.headers.get("x-csrf-token") or "").strip()
    if not cookie_value or not header_value:
        raise HTTPException(status_code=403, detail="Invalid CSRF token")
    if not hmac.compare_digest(cookie_value, header_value):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def _emit_login_event(
    *,
    request: Request,
    action: str,
    actor: str,
    object_id: str,
    payload_json: dict,
    tags: list[str],
) -> None:
    try:
        ip = get_client_ip(request) or (request.client.host if request.client else None)
        event_object_type = "auth" if action == "auth.login_failed" else "user"
        event_object_id = "login" if action == "auth.login_failed" else object_id
        event = EventIngestRequest(
            actor=actor,
            action=action,
            object_type=event_object_type,
            object_id=event_object_id,
            request_id=_fit_header(request.headers.get("x-request-id"))
            or _fit_header(request.headers.get("x-correlation-id")),
            trace_id=_fit_header(request.headers.get("x-trace-id"))
            or _fit_header(request.headers.get("traceparent")),
            ip=ip,
            ua=request.headers.get("user-agent"),
            payload_json=payload_json,
            tags=tags,
        )
        enqueue_event(event)
    except Exception as exc:
        logger.warning("login_event_emit_failed action=%s error=%s", action, exc)


@router.post(
    "/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED
)
async def register(
    payload: RegisterRequest, request: Request, db: Session = Depends(get_db)
) -> RegisterResponse:
    await enforce(
        "auth_register",
        client_ip(request),
        limit=10,
        window_sec=60,
        request=request,
        db=db,
    )
    email_norm = payload.email.strip().lower()
    existing = db.execute(
        select(User).where(User.user_email == email_norm)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=400, detail="This email is already registered")
    user = User(
        user_id=email_norm,
        user_email=email_norm,
        password_hash=hash_password(payload.password),
        is_active=True,
        is_verified=False,
        is_superadmin=False,
        is_admin=False,
        display_name=payload.display_name.strip() if payload.display_name else None,
    )
    db.add(user)
    db.flush()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=24)
    token = create_verification_token()
    ev = EmailVerification(
        user_no=user.no,
        token_hash=token_hash(token),
        purpose="signup",
        expires_at=expires_at,
        used=False,
    )
    db.add(ev)
    db.commit()
    base_url = _base_url()
    verify_url = f"{base_url}/auth/verify?token={token}"
    try:
        language = mail_language(request)
        html = verification_email_html(verify_url, user.user_email, language=language)
        await send_email(to=user.user_email, subject=mail_subject("verification", language), html=html)
    except Exception:
        logger.exception("Failed to send verification email")
    return RegisterResponse(
        id=user.no, email=user.user_email, is_verified=user.is_verified
    )


@router.get("/verify")
async def verify_email(token: str, request: Request, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    ev = db.execute(
        select(EmailVerification).where(
            EmailVerification.token_hash == token_hash(token)
        )
    ).scalar_one_or_none()
    if ev is None or ev.used:
        log_audit_event(
            event_type="email_verify_fail",
            request=request,
            db=db,
            status_code=400,
            detail={"reason": "invalid_or_used_token"},
        )
        raise HTTPException(status_code=400, detail="Invalid verification token")
    expires_at = _ensure_aware(ev.expires_at)
    if expires_at < now:
        log_audit_event(
            event_type="email_verify_fail",
            request=request,
            db=db,
            user_id=ev.user_no,
            status_code=400,
            detail={"reason": "token_expired"},
        )
        raise HTTPException(status_code=400, detail="Token expired")
    user = db.get(User, ev.user_no)
    if not user or not user.is_active:
        log_audit_event(
            event_type="email_verify_fail",
            request=request,
            db=db,
            user_id=ev.user_no,
            status_code=400,
            detail={"reason": "user_invalid"},
        )
        raise HTTPException(status_code=400, detail="User invalid")
    user.is_verified = True
    ev.used = True
    db.commit()
    log_audit_event(
        event_type="email_verify_success",
        request=request,
        db=db,
        user_id=user.no,
        status_code=303,
    )
    base_url = _base_url()
    redirect_path = _get_env("POST_VERIFY_REDIRECT_PATH", "/") or "/"
    if not redirect_path.startswith("/"):
        redirect_path = "/" + redirect_path
    return RedirectResponse(url=base_url + redirect_path, status_code=303)


@router.post("/resend_verification", dependencies=[Depends(public_post_rate_limit)])
async def resend_verification(
    payload: ResendVerificationRequest, request: Request, db: Session = Depends(get_db)
):
    await enforce(
        "auth_resend",
        client_ip(request),
        limit=6,
        window_sec=60,
        request=request,
        db=db,
    )
    email_norm = payload.email.strip().lower()
    user = db.execute(
        select(User).where(User.user_email == email_norm)
    ).scalar_one_or_none()
    if not user:
        return {"ok": True}
    if user.is_verified:
        return {"ok": True}
    db.execute(
        update(EmailVerification)
        .where(
            EmailVerification.user_no == user.no,
            EmailVerification.purpose == "signup",
            EmailVerification.used == False,
        )
        .values(used=True)
    )

    expires_at = datetime.now(timezone.utc) + timedelta(hours=24)
    token = create_verification_token()
    ev = EmailVerification(
        user_no=user.no,
        token_hash=token_hash(token),
        purpose="signup",
        expires_at=expires_at,
        used=False,
    )
    db.add(ev)
    db.commit()

    base_url = _base_url()
    verify_url = f"{base_url}/auth/verify?token={token}"
    language = mail_language(request)
    html = verification_email_html(verify_url, user.user_email, language=language)
    await send_email(to=user.user_email, subject=mail_subject("verification", language), html=html)
    return {"ok": True}


@router.get("/passkey/begin")
async def passkey_begin(
    request: Request, email: str, next: str = "", db: Session = Depends(get_db)
):
    email_norm = (email or "").strip().lower()
    if not email_norm:
        log_audit_event(
            event_type="passkey_begin",
            request=request,
            db=db,
            status_code=400,
            detail={"result": "invalid_email"},
        )
        return JSONResponse({"detail": "invalid_email"}, status_code=400)

    state = (request.cookies.get("gkr_login_passkey_state") or "").strip()
    if not state:
        state = secrets.token_urlsafe(32)

    user = db.execute(
        select(User).where(User.user_email == email_norm)
    ).scalar_one_or_none()
    if not user:
        log_audit_event(
            event_type="passkey_begin",
            request=request,
            db=db,
            status_code=401,
            detail={"result": "user_not_found"},
        )
        return JSONResponse({"detail": "user_not_found"}, status_code=401)

    ts = int(time.time())
    sig = _sign_sub(email_norm, ts)

    base = (_get_env("PASSKEY_BRIDGE_BASE_URL") or "https://passkey.glitter.kr").rstrip(
        "/"
    )
    redirect_to = _sanitize_next_url(next, default_path="/profile")
    callback_url = f"{base}/callback?sub={email_norm}&ts={ts}&sig={sig}&state={state}&next={redirect_to}"
    log_audit_event(
        event_type="passkey_begin",
        request=request,
        db=db,
        user_id=user.no,
        status_code=200,
    )
    response = JSONResponse({"callback_url": callback_url}, status_code=200)
    response.set_cookie(
        key="gkr_login_passkey_state",
        value=state,
        max_age=300,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )
    return response


async def _issue_passkey_session(
    request: Request,
    response: Response,
    email_norm: str,
    db: Session,
):
    user = db.execute(
        select(User).where(User.user_email == email_norm)
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="User invalid")
    if not user.is_verified:
        raise HTTPException(status_code=403, detail="Email is not verified")

    user.last_login_at = datetime.now(timezone.utc)

    refresh_value = secrets.token_urlsafe(64)
    refresh_expires_at = _get_refresh_expires_at()
    rt = RefreshToken(
        user_no=user.no,
        token_hash=token_hash(refresh_value),
        ip_address=get_client_ip(request) or None,
        user_agent=request.headers.get("user-agent"),
        expires_at=refresh_expires_at,
        revoked=False,
    )
    db.add(rt)
    db.commit()
    log_audit_event(
        event_type="login_success",
        request=request,
        db=db,
        user_id=user.no,
        status_code=200,
        detail={"auth_method": "passkey"},
    )
    if user.is_admin or user.is_superadmin:
        log_audit_event(
            event_type="admin_login",
            request=request,
            db=db,
            user_id=user.no,
            status_code=200,
            detail={"auth_method": "passkey"},
        )

    _set_refresh_cookie(response, refresh_value, refresh_expires_at)
    access_token = create_access_token(str(user.no))
    _set_access_cookie(response, access_token)
    _set_csrf_cookie(response)    
    return access_token


def _extract_passkey_params(request: Request) -> tuple[str, int, str, str, str]:
    qp = request.query_params
    sub = (qp.get("sub") or qp.get("email") or "").strip().lower()
    ts_raw = (qp.get("ts") or "").strip()
    sig = (qp.get("sig") or "").strip()
    state = (qp.get("state") or "").strip()
    next_url = (qp.get("next") or "").strip()
    ts = 0
    try:
        ts = int(ts_raw) if ts_raw else 0
    except Exception:
        ts = 0
    return sub, ts, sig, state, next_url


def _validate_passkey_callback(
    request: Request, sub: str, ts: int, sig: str, state: str
):
    if not sub:
        raise HTTPException(status_code=400, detail="Missing sub")
    if not ts or not sig:
        raise HTTPException(status_code=400, detail="Missing signature")
    if not _is_fresh_ts(ts):
        raise HTTPException(status_code=400, detail="Expired signature")
    if not _verify_signed_sub(sub, ts, sig):
        raise HTTPException(status_code=400, detail="Invalid signature")

    cookie_state = (request.cookies.get("gkr_login_passkey_state") or "").strip()
    if not cookie_state or not state or cookie_state != state:
        raise HTTPException(status_code=400, detail="Invalid state")


@router.get("/passkey/finish")
async def passkey_finish_get(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    sub, ts, sig, state, next_url = _extract_passkey_params(request)
    try:
        _validate_passkey_callback(request, sub, ts, sig, state)
    except HTTPException as exc:
        log_audit_event(
            event_type="passkey_verify_fail",
            request=request,
            db=db,
            status_code=exc.status_code,
            detail={"reason": str(exc.detail)},
        )
        raise
    target = _sanitize_next_url(next_url, default_path="/profile")
    resp = RedirectResponse(url=target, status_code=303)
    try:
        await _issue_passkey_session(request, resp, sub, db)
    except HTTPException as exc:
        log_audit_event(
            event_type="passkey_verify_fail",
            request=request,
            db=db,
            status_code=exc.status_code,
            detail={"reason": str(exc.detail)},
        )
        raise
    return resp


@router.post("/passkey/finish")
async def passkey_finish_post(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    sub, ts, sig, state, _next_url = _extract_passkey_params(request)
    try:
        _validate_passkey_callback(request, sub, ts, sig, state)
    except HTTPException as exc:
        log_audit_event(
            event_type="passkey_verify_fail",
            request=request,
            db=db,
            status_code=exc.status_code,
            detail={"reason": str(exc.detail)},
        )
        raise
    try:
        token = await _issue_passkey_session(request, response, sub, db)
    except HTTPException as exc:
        log_audit_event(
            event_type="passkey_verify_fail",
            request=request,
            db=db,
            status_code=exc.status_code,
            detail={"reason": str(exc.detail)},
        )
        raise
    return {"access_token": token}


@router.post("/password_reset_request", dependencies=[Depends(public_post_rate_limit)])
async def password_reset_request(
    payload: PasswordResetRequest, request: Request, db: Session = Depends(get_db)
):
    await enforce(
        "auth_pwreset",
        client_ip(request),
        limit=6,
        window_sec=60,
        request=request,
        db=db,
    )
    email_norm = payload.email.strip().lower()
    user = db.execute(
        select(User).where(User.user_email == email_norm)
    ).scalar_one_or_none()
    if not user or not user.is_active:
        return {"ok": True}
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    token = create_verification_token()
    ev = EmailVerification(
        user_no=user.no,
        token_hash=token_hash(token),
        purpose="reset",
        expires_at=expires_at,
        used=False,
    )
    db.add(ev)
    db.commit()
    base_url = _base_url()
    reset_url = f"{base_url}/reset-password?token={token}"
    language = mail_language(request)
    html = password_reset_email_html(reset_url, user.user_email, language=language)
    try:
        await send_email(to=user.user_email, subject=mail_subject("password_reset", language), html=html)
    except Exception:
        logger.warning("Password reset email delivery failed")
    return {"ok": True}


@router.post("/password_reset_confirm")
async def password_reset_confirm(
    payload: PasswordResetConfirmRequest, db: Session = Depends(get_db)
):
    token = (payload.token or "").strip()
    if not token:
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    now = datetime.now(timezone.utc)
    th = token_hash(token)

    ev = db.execute(
        select(EmailVerification)
        .where(EmailVerification.token_hash == th)
        .where(EmailVerification.purpose == "reset")
        .where(EmailVerification.used == False)
        .where(EmailVerification.expires_at > now)
    ).scalar_one_or_none()

    if ev is None:
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    user = db.get(User, ev.user_no)
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="User not found")

    user.password_hash = hash_password(payload.new_password)
    ev.used = True
    db.commit()

    return {"ok": True}


@router.post("/logout_all", response_model=LogoutResponse)
async def logout_all(
    request: Request, response: Response, db: Session = Depends(get_db)
):
    _require_csrf(request)    
    raw = request.cookies.get(_get_env("REFRESH_COOKIE_NAME", REFRESH_COOKIE_NAME))
    user_no = None
    if raw:
        rt = db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash(raw))
        ).scalar_one_or_none()
        if rt:
            user_no = rt.user_no
    if user_no is not None:
        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.user_no == user_no,
                RefreshToken.revoked == False,
            )
            .values(revoked=True)
        )
        db.commit()
    _clear_refresh_cookie(response)
    _clear_access_cookie(response)
    return LogoutResponse(ok=True)


@router.post("/change_password", response_model=LogoutResponse)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _require_csrf(request)    
    if not verify_password(payload.old_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Incorrect password")
    current_user.password_hash = hash_password(payload.new_password)
    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_no == current_user.no,
            RefreshToken.revoked == False,
        )
        .values(revoked=True)
    )
    db.commit()
    _clear_refresh_cookie(response)
    _clear_access_cookie(response)
    return LogoutResponse(ok=True)


@router.post("/login", dependencies=[Depends(public_post_rate_limit)])
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> LoginResponse:
    await enforce(
        "auth_login",
        client_ip(request),
        limit=6,
        window_sec=60,
        request=request,
        db=db,
    )
    email_norm = payload.email.strip().lower()
    user = db.execute(
        select(User).where(User.user_email == email_norm)
    ).scalar_one_or_none()
    if user is None:
        verify_password(payload.password, DUMMY_BCRYPT_HASH)
        _emit_login_event(
            request=request,
            action="auth.login_failed",
            actor="anonymous",
            object_id=email_norm or "unknown",
            payload_json={
                "result": "fail",
                "reason": "invalid_credentials",
                "attempt": {"email": email_norm, "username": email_norm},
            },
            tags=["auth", "login", "fail"],
        )
        log_audit_event(
            event_type="login_fail",
            request=request,
            db=db,
            status_code=401,
            detail={"reason": "user_not_found"},
        )
        raise HTTPException(status_code=401, detail="Incorrect email or password")
    if not verify_password(payload.password, user.password_hash):
        _emit_login_event(
            request=request,
            action="auth.login_failed",
            actor="anonymous",
            object_id=str(user.no),
            payload_json={
                "result": "fail",
                "reason": "invalid_credentials",
                "attempt": {"email": email_norm, "username": user.user_id},
            },
            tags=["auth", "login", "fail"],
        )
        log_audit_event(
            event_type="login_fail",
            request=request,
            db=db,
            user_id=user.no,
            status_code=401,
            detail={"reason": "invalid_password"},
        )
        raise HTTPException(status_code=401, detail="Incorrect email or password")
    if not user.is_active:
        _emit_login_event(
            request=request,
            action="auth.login_failed",
            actor="anonymous",
            object_id=str(user.no),
            payload_json={
                "result": "fail",
                "reason": "user_inactive",
                "attempt": {"email": email_norm, "username": user.user_id},
            },
            tags=["auth", "login", "fail"],
        )
        log_audit_event(
            event_type="login_fail",
            request=request,
            db=db,
            user_id=user.no,
            status_code=400,
            detail={"reason": "user_inactive"},
        )
        raise HTTPException(status_code=400, detail="User inactive")
    if not user.is_verified:
        _emit_login_event(
            request=request,
            action="auth.login_failed",
            actor="anonymous",
            object_id=str(user.no),
            payload_json={
                "result": "fail",
                "reason": "email_not_verified",
                "attempt": {"email": email_norm, "username": user.user_id},
            },
            tags=["auth", "login", "fail"],
        )
        log_audit_event(
            event_type="login_fail",
            request=request,
            db=db,
            user_id=user.no,
            status_code=403,
            detail={"reason": "email_not_verified"},
        )
        raise HTTPException(status_code=403, detail="Email is not verified")
    user.last_login_at = datetime.now(timezone.utc)
    refresh_value = secrets.token_urlsafe(64)
    refresh_expires_at = _get_refresh_expires_at()
    rt = RefreshToken(
        user_no=user.no,
        token_hash=token_hash(refresh_value),
        ip_address=get_client_ip(request) or None,
        user_agent=request.headers.get("user-agent"),
        expires_at=refresh_expires_at,
        revoked=False,
    )
    db.add(rt)
    db.commit()
    _emit_login_event(
        request=request,
        action="auth.login_succeeded",
        actor=str(user.user_id or user.user_email or user.no),
        object_id=str(user.no),
        payload_json={
            "result": "ok",
            "auth_method": "password",
            "user_id": user.no,
            "email": user.user_email,
        },
        tags=["auth", "login", "success"],
    )
    log_audit_event(
        event_type="login_success",
        request=request,
        db=db,
        user_id=user.no,
        status_code=200,
    )
    if user.is_admin or user.is_superadmin:
        log_audit_event(
            event_type="admin_login",
            request=request,
            db=db,
            user_id=user.no,
            status_code=200,
            detail={"auth_method": "password"},
        )
    _set_refresh_cookie(response, refresh_value, refresh_expires_at)
    access_token = create_access_token(str(user.no))
    _set_access_cookie(response, access_token)
    _set_csrf_cookie(response)    
    info = LoginUserInfo(
        id=user.no,
        user_id=user.user_id,
        email=user.user_email,
        display_name=user.display_name,
        is_verified=user.is_verified,
        is_admin=user.is_admin,
        is_superadmin=user.is_superadmin,
        avatar_image=user.avatar_image,
        avatar_icon=user.avatar_icon,
    )
    return LoginResponse(user=info)


@router.post("/refresh", response_model=RefreshResponse)
async def refresh_access_token(
    request: Request, response: Response, db: Session = Depends(get_db)
) -> RefreshResponse:
    await enforce(
        "auth_refresh",
        client_ip(request),
        limit=30,
        window_sec=60,
        request=request,
        db=db,
    )
    raw = request.cookies.get(_get_env("REFRESH_COOKIE_NAME", REFRESH_COOKIE_NAME))
    if not raw:
        log_audit_event(
            event_type="refresh_fail",
            request=request,
            db=db,
            status_code=401,
            detail={"reason": "token_missing"},
        )
        raise HTTPException(status_code=401, detail="Refresh token missing")
    rt = db.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash(raw))
    ).scalar_one_or_none()
    if not rt or rt.revoked:
        log_audit_event(
            event_type="refresh_fail",
            request=request,
            db=db,
            status_code=401,
            detail={"reason": "token_invalid_or_revoked"},
        )
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    if _ensure_aware(rt.expires_at) < datetime.now(timezone.utc):
        log_audit_event(
            event_type="refresh_fail",
            request=request,
            db=db,
            user_id=rt.user_no,
            status_code=401,
            detail={"reason": "token_expired"},
        )
        raise HTTPException(status_code=401, detail="Refresh token expired")
    user = db.get(User, rt.user_no)
    if not user or not user.is_active:
        log_audit_event(
            event_type="refresh_fail",
            request=request,
            db=db,
            user_id=rt.user_no,
            status_code=400,
            detail={"reason": "user_invalid"},
        )
        raise HTTPException(status_code=400, detail="User invalid")
    rt.revoked = True
    new_value = secrets.token_urlsafe(64)
    new_expires_at = _get_refresh_expires_at()
    new_rt = RefreshToken(
        user_no=user.no,
        token_hash=token_hash(new_value),
        ip_address=rt.ip_address,
        user_agent=rt.user_agent,
        expires_at=new_expires_at,
        revoked=False,
    )
    db.add(new_rt)
    access_token = create_access_token(str(user.no))
    db.commit()
    log_audit_event(
        event_type="refresh_success",
        request=request,
        db=db,
        user_id=user.no,
        status_code=200,
    )
    _set_refresh_cookie(response, new_value, new_expires_at)
    _set_access_cookie(response, access_token)
    _set_csrf_cookie(response)    
    return RefreshResponse(ok=True)


@router.post("/logout", response_model=LogoutResponse)
async def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    _require_csrf(request)    
    raw = request.cookies.get(_get_env("REFRESH_COOKIE_NAME", REFRESH_COOKIE_NAME))
    if raw:
        rt = db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash(raw))
        ).scalar_one_or_none()
        if rt and not rt.revoked:
            rt.revoked = True
            db.commit()
    _clear_refresh_cookie(response)
    _clear_access_cookie(response)
    return LogoutResponse(ok=True)
