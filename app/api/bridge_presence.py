"""
app.api.bridge_presence Docstring
"""
from __future__ import annotations

from typing import Protocol, cast

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.ip_resolver import get_client_ip
from app.core.public import get_current_user, get_db

router = APIRouter(prefix="/bridge", tags=["bridge-presence"])

class UserLike(Protocol):
    user_id: str | None
    email: str
    display_name: str | None

class PresenceSession(BaseModel):
    mb_id: str
    email: str
    display_name: str
    ip: str
    host: str
    room: str = "glitter"


def _strip_port(host: str) -> str:
    if not host:
        return host
    host = host.strip()
    if host.startswith("["):
        m = host.split("]")[0].lstrip("[")
        return m
    if host.count(":") == 1:
        h, maybe_port = host.split(":", 1)
        if maybe_port.isdigit():
            return h
    return host


@router.get("/presence_session", response_model=PresenceSession)
async def presence_session(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        user = get_current_user(request, db)
        user = cast(UserLike, user)
    except HTTPException as exc:
        if exc.status_code == 401:
            # guest 처리
            ip = get_client_ip(request)
            host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
            host = _strip_port(host)

            return PresenceSession(
                mb_id="",
                email="",
                display_name="guest",
                ip=ip,
                host=host,
                room="glitter",
            )
        raise

    ip = get_client_ip(request)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    host = _strip_port(host)

    mb_id = user.user_id or ""
    display = user.display_name or mb_id or user.email

    return PresenceSession(
        mb_id=mb_id,
        email=user.email,
        display_name=display,
        ip=ip,
        host=host,
        room="glitter",
    )
