"""
app.api.bridge Docstring
"""
from __future__ import annotations

import hmac
import json
from hashlib import sha256
from time import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.ip_resolver import get_client_ip
from app.core.public import get_current_user, get_db, settings

router = APIRouter(prefix="/bridge", tags=["bridge"])


class BridgeSession(BaseModel):
    ws_url: str
    token: str
    user_id: str
    display_name: Optional[str] = None
    email: Optional[str] = None
    ip: Optional[str] = None
    avatar_image: Optional[str] = None
    avatar_icon: Optional[str] = None


def build_bridge_token(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    key = settings.BRIDGE_SHARED_KEY.encode("utf-8")
    sig = hmac.new(key, raw, sha256).hexdigest()
    envelope = {"payload": payload, "sig": sig, "kid": settings.BRIDGE_ACTIVE_KID}
    return json.dumps(envelope, separators=(",", ":"))


def get_client_ip_from_request(request: Request) -> Optional[str]:
    ip = get_client_ip(request)
    return ip or None


def build_guest_session(client_ip: Optional[str]) -> BridgeSession:
    payload: Dict[str, Any] = {
        "sub": "",
        "name": "guest",
        "ip": client_ip or "",
        "iat": int(time()),
        "exp": int(time()) + int(settings.BRIDGE_TOKEN_TTL_SEC),        
    }
    token = build_bridge_token(payload)
    return BridgeSession(
        ws_url=settings.BRIDGE_WS_URL,
        token=token,
        user_id="",
        display_name="guest",
        email=None,
        ip=client_ip or "",
        avatar_image=None,
        avatar_icon=None,
    )


@router.get("/session", response_model=BridgeSession)
async def get_bridge_session(
    request: Request,
    db: Session = Depends(get_db),
):
    client_ip = get_client_ip_from_request(request)
    try:
        user = get_current_user(request, db)
    except HTTPException as exc:
        if exc.status_code == 401:
            return build_guest_session(client_ip)
        raise

    user_id = (
        getattr(user, "user_id", None)
        or getattr(user, "id", None)
        or getattr(user, "email", None)
        or ""
    )
    display_name = (
        getattr(user, "display_name", None)
        or getattr(user, "name", None)
        or getattr(user, "nickname", None)
        or user_id
    )
    email = getattr(user, "email", None)
    avatar_image = getattr(user, "avatar_image", None) or getattr(
        user, "avatar_url", None
    )
    avatar_icon = getattr(user, "avatar_icon", None)

    payload: Dict[str, Any] = {
        "sub": user_id,
        "name": display_name,
        "email": email or "",
        "ip": client_ip or "",
        "iat": int(time()),
        "exp": int(time()) + int(settings.BRIDGE_TOKEN_TTL_SEC),        
    }

    token = build_bridge_token(payload)

    return BridgeSession(
        ws_url=settings.BRIDGE_WS_URL,
        token=token,
        user_id=user_id,
        display_name=display_name,
        email=email,
        ip=client_ip or "",
        avatar_image=avatar_image,
        avatar_icon=avatar_icon,
    )


@router.get("/public_session", response_model=BridgeSession)
async def get_bridge_public_session(request: Request):
    client_ip = get_client_ip_from_request(request)
    return build_guest_session(client_ip)
