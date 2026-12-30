# pylint: disable=missing-docstring,unused-argument,not-callable,trailing-whitespace
"""
app.api.admin
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func as sa_func
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.album_admin import router as album_admin_router
from app.core.audit import AuditLogOut
from app.core.audit_digest import load_audit_digest_dashboard
from app.core.auth.cookies import _clear_access_cookie, _clear_refresh_cookie
from app.core.auth.token_hash import token_hash
from app.core.infra_status import get_infra_summary
from app.core.models import AuditLog, RefreshToken, User
from app.core.public import get_db, require_admin
from app.core.settings import settings

router = APIRouter(prefix="/api/admin", tags=["admin"])
router.include_router(album_admin_router)


@router.get("/infra/summary")
async def infra_summary(current_admin: User = Depends(require_admin)):
    data = await get_infra_summary(settings)
    return JSONResponse(data)


class AdminUserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: str
    email: str
    display_name: Optional[str]
    is_verified: bool
    is_admin: bool
    is_superadmin: bool
    is_active: bool


class AdminUserRoleUpdate(BaseModel):
    is_admin: Optional[bool] = None
    is_superadmin: Optional[bool] = None
    is_active: Optional[bool] = None


class AdminAuditLogListOut(BaseModel):
    items: List[AuditLogOut]
    total: int
    limit: int
    offset: int
    has_more: bool


class AdminAuditDigestOut(BaseModel):
    timeline: dict
    top_ips: list[dict]
    top_users: list[dict]
    top_paths: list[dict]
    anomalies: dict


@router.get("/audit", response_model=AdminAuditLogListOut)
def list_audit_logs(
    event_type: Optional[str] = None,
    user_id: Optional[int] = None,
    ip: Optional[str] = None,
    limit: int = Query(default=500, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> AdminAuditLogListOut:
    base_stmt = select(AuditLog)
    if event_type:
        base_stmt = base_stmt.where(AuditLog.event_type == event_type.strip())
    if user_id is not None:
        base_stmt = base_stmt.where(AuditLog.user_id == user_id)
    if ip:
        base_stmt = base_stmt.where(AuditLog.ip == ip.strip())

    total = db.execute(select(sa_func.count()).select_from(base_stmt.subquery())).scalar_one()
    stmt = base_stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).offset(offset).limit(limit)
    rows = db.execute(stmt).scalars().all()
    items = [AuditLogOut.model_validate(log) for log in rows]

    has_more = (offset + limit) < total

    return AdminAuditLogListOut(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=has_more,
    )


@router.get("/audit/digest", response_model=AdminAuditDigestOut)
def get_audit_digest(
    rule_a_threshold: int = Query(default=30, ge=1, le=100000),
    rule_b_threshold: int = Query(default=10, ge=1, le=100000),
    rule_c_threshold: int = Query(default=50, ge=1, le=100000),
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> AdminAuditDigestOut:
    payload = load_audit_digest_dashboard(
        db,
        now=datetime.now(),
        threshold_rule_a=int(rule_a_threshold),
        threshold_rule_b=int(rule_b_threshold),
        threshold_rule_c=int(rule_c_threshold),
    )
    return AdminAuditDigestOut(
        timeline=payload.get("timeline", {}),
        top_ips=payload.get("top_ips", []),
        top_users=payload.get("top_users", []),
        top_paths=payload.get("top_paths", []),
        anomalies=payload.get("anomalies", {}),
    )


def admin_logout(
    response: Response,
    db: Session = Depends(get_db),
    raw: Optional[str] = Cookie(default=None, alias="refresh_token"),    
):
    if raw:
        rt = db.execute(select(RefreshToken).where(RefreshToken.token_hash == token_hash(raw))).scalar_one_or_none()
        if rt and not rt.revoked:
            rt.revoked = True
            db.commit()
    _clear_refresh_cookie(response)
    _clear_access_cookie(response)
    return {"ok": True}


@router.get("/users", response_model=List[AdminUserOut])
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> list[AdminUserOut]:
    stmt = select(User).order_by(User.no.asc())
    rows = db.execute(stmt).scalars().all()
    return [
        AdminUserOut(
            id=u.no,
            user_id=u.user_id,
            email=u.user_email,
            display_name=u.display_name,
            is_verified=u.is_verified,
            is_admin=u.is_admin,
            is_superadmin=u.is_superadmin,
            is_active=u.is_active,
        )
        for u in rows
    ]
