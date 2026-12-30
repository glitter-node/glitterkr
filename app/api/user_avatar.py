"""
app.api.user_avatar Docstring
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.auth.public import require_admin
from app.core.avatar_storage import save_avatar_image
from app.core.db import get_db
from app.core.models import User
from app.core.settings import settings

router = APIRouter(prefix="/users", tags=["admin-avatar"])


class AvatarResponse(BaseModel):
    user_no: int
    avatar_image: str | None
    avatar_icon: str | None


class AvatarIconRequest(BaseModel):
    avatar_icon: str | None = None


@router.post("/{user_no}/avatar", response_model=AvatarResponse)
async def upload_user_avatar(
    user_no: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    _: Any = Depends(require_admin),
) -> AvatarResponse:
    if file.content_type not in {"image/png", "image/jpeg", "image/webp"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported image type")

    data = await file.read()
    if not data:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty file")

    max_bytes = int(getattr(settings, "UPLOAD_AVATAR_MAX_BYTES", 2097152))
    if max_bytes > 0 and len(data) > max_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File too large")

    try:
        _, public_url = save_avatar_image(user_no=user_no, data=data)
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid image file")

    user = db.get(User, user_no)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    setattr(user, "avatar_image", public_url)
    db.add(user)
    db.commit()
    db.refresh(user)

    return AvatarResponse(user_no=user.no, avatar_image=user.avatar_image, avatar_icon=user.avatar_icon)


@router.post("/{user_no}/icon", response_model=AvatarResponse)
async def update_user_icon(
    user_no: int,
    payload: AvatarIconRequest,
    db: Session = Depends(get_db),
    _: Any = Depends(require_admin),
) -> AvatarResponse:
    user = db.get(User, user_no)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    user.avatar_icon = payload.avatar_icon.strip() if payload.avatar_icon else None
    db.add(user)
    db.commit()
    db.refresh(user)

    return AvatarResponse(user_no=user.no, avatar_image=user.avatar_image, avatar_icon=user.avatar_icon)
