"""
app.api.profile Docstring
"""
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.auth import _require_csrf
from app.core.auth.public import (
    ProfileResponse,
    ProfileUpdateRequest,
    get_current_user,
)
from app.core.public import User, get_db

router = APIRouter(prefix="/auth", tags=["auth"])

@router.get("/me", response_model=ProfileResponse)
async def read_me(current_user: User = Depends(get_current_user)) -> ProfileResponse:
    return ProfileResponse(
        id=current_user.no,
        user_id=current_user.user_id,
        email=current_user.user_email,
        display_name=current_user.display_name,
        is_verified=current_user.is_verified,
        is_admin=current_user.is_admin,
        is_superadmin=current_user.is_superadmin,
        avatar_image=current_user.avatar_image,
        avatar_icon=current_user.avatar_icon,
    )

@router.patch("/profile", response_model=ProfileResponse)
async def update_profile(
    request: Request,    
    payload: ProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _require_csrf(request)    

    if payload.display_name is not None:
        current_user.display_name = payload.display_name.strip()
    db.commit()
    db.refresh(current_user)
    return ProfileResponse(
        id=current_user.no,
        user_id=current_user.user_id,
        email=current_user.user_email,
        display_name=current_user.display_name,
        is_verified=current_user.is_verified,
        is_admin=current_user.is_admin,
        is_superadmin=current_user.is_superadmin,
        avatar_image=current_user.avatar_image,
        avatar_icon=current_user.avatar_icon,
    )
