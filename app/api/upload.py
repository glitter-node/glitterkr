"""
app.api.upload Docstring
"""
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.auth import _require_csrf
from app.core.auth.public import get_current_user
from app.core.public import get_db, issue_upload_grant, settings

router = APIRouter(prefix="/auth", tags=["auth"])

@router.post("/upload-grant")
async def create_avatar_upload_grant(
    request: Request,    
    current_user = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _require_csrf(request)
    return issue_upload_grant(
        db=db,
        user_no=int(current_user.no),
        purpose="avatar",
        allowed_prefix="/data/user/img/profiles/",
        allowed_mimes=["image/jpeg", "image/png", "image/webp"],
        max_bytes=int(settings.UPLOAD_AVATAR_MAX_BYTES),
        ttl_sec=int(settings.UPLOAD_GRANT_TTL_SEC),
        ip_address=None,
        user_agent=None,
    )
