"""
app.api.temp Docstring
"""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session
from starlette.responses import RedirectResponse

from app.core.auth.public import (
    TempAccessRequest,
    _get_temp_cookie_name,
    _get_temp_cookie_policy,
    _is_allowed_temp_target_path,
    _normalize_path,
    create_temp_access_token,
    create_temp_cookie_token,
)
from app.core.auth.token_hash import token_hash
from app.core.ip_resolver import get_client_ip
from app.core.mail_content import mail_language, mail_subject
from app.core.public import TempAccess, User, get_db, send_email, temp_access_email_html
from app.core.security.rate_limit import client_ip, enforce, public_post_rate_limit
from app.core.settings import settings

router = APIRouter(prefix="/auth", tags=["auth"])

def _base_url() -> str:
    v = (settings.BASE_URL or "").rstrip("/")
    if not v:
        raise HTTPException(status_code=500, detail="BASE_URL is not configured")
    return v

def _as_utc_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

@router.post("/temp_request", dependencies=[Depends(public_post_rate_limit)])
async def temp_request(payload: TempAccessRequest, request: Request, db: Session = Depends(get_db)):
    await enforce(
        "auth_temp_request",
        client_ip(request),
        limit=6,
        window_sec=60,
        request=request,
        db=db,
    )    
    email_norm = payload.email.strip().lower()
    path = _normalize_path(payload.target_path)
    if not _is_allowed_temp_target_path(path):
        raise HTTPException(status_code=400, detail="Target path is not allowed")
    existing = db.execute(select(User).where(User.user_email == email_norm)).scalar_one_or_none()
    if existing is not None:
        return {"ok": True}
    token, expires_at = create_temp_access_token(email_norm, path)
    db.execute(
        text(
            "INSERT INTO temp_access "
            "(email, token_hash, target_path, expires_at, used, used_at, ip_address, user_agent) "
            "VALUES "
            "(:email, :token_hash, :target_path, :expires_at, :used, :used_at, :ip_address, :user_agent)"
        ),
        {
            "email": email_norm,
            "token_hash": token_hash(token),
            "target_path": path,
            "expires_at": expires_at,
            "used": 0,
            "used_at": None,
            "ip_address": get_client_ip(request) or None,
            "user_agent": request.headers.get("user-agent"),
        },
    )
    db.commit()
    base_url = _base_url()
    verify_url = f"{base_url}/auth/temp_verify?token={token}"
    language = mail_language(request)
    html = temp_access_email_html(verify_url, email_norm, language=language)
    await send_email(to=email_norm, subject=mail_subject("temporary_access", language), html=html)
    return {"ok": True}

@router.get("/temp_verify")
async def temp_verify(token: str, request: Request, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    ta = db.execute(select(TempAccess).where(TempAccess.token_hash == token_hash(token))).scalar_one_or_none()
    if not ta:
        raise HTTPException(status_code=400, detail="Invalid temp token")
    expires_at = _as_utc_aware(ta.expires_at)
    if ta.used or expires_at < now:
        raise HTTPException(status_code=400, detail="Invalid temp token")
    db.execute(
        update(TempAccess)
        .where(TempAccess.token_hash == token_hash(token))
        .values(used=True, used_at=now)
    )
    db.commit()
    base_url = _base_url()
    redirect_url = base_url.rstrip("/") + ta.target_path
    cookie_token = create_temp_cookie_token(ta.email, ta.target_path, expires_at)
    resp = RedirectResponse(url=redirect_url, status_code=303)
    secure, samesite, domain, path = _get_temp_cookie_policy()
    max_age = max(0, int((expires_at - now).total_seconds()))
    resp.set_cookie(
        key=_get_temp_cookie_name(),
        value=cookie_token,
        max_age=max_age,
        expires=expires_at,
        path=path,
        domain=domain,
        secure=secure,
        httponly=True,
        samesite=samesite,
    )
    return resp
