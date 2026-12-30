# pylint: disable=trailing-whitespace,singleton-comparison,raise-missing-from,unused-argument
"""
app.api.avatar Docstring
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import (
    APIRouter,
    Depends,
    File,
    Header,
    HTTPException,
    Request,
    UploadFile,
    status,
)
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.auth import _require_csrf
from app.core.avatar_storage import save_avatar_image
from app.core.ip_resolver import get_client_ip
from app.core.public import User, get_current_user, get_db
from app.core.upload_grants import bump_attempt, load_valid_grant_by_token

router = APIRouter()

user_router = APIRouter(prefix="/auth", tags=["avatar"])

UNAUTHORIZED_DETAIL = "Unauthorized"

class AvatarResponse(BaseModel):
    user_no: int
    avatar_image: str | None
    avatar_icon: str | None


def _get_optional_user(request: Request, db: Session) -> User | None:
    try:
        return get_current_user(request, db)
    except HTTPException:
        return None


@user_router.post("/upload/avatar", response_model=AvatarResponse)
async def upload_my_avatar(
    request: Request,
    file: UploadFile = File(...),
    upload_token: str | None = Header(default=None, alias="X-Upload-Token"),
    db: Session = Depends(get_db),
) -> AvatarResponse:
    _require_csrf(request)    
    if not upload_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=UNAUTHORIZED_DETAIL)

    ip = get_client_ip(request) or None
    user_agent = request.headers.get("user-agent")
    try:
        grant = load_valid_grant_by_token(
            db=db,
            token=upload_token,
            purpose="avatar",
            ip=ip,
            user_agent=user_agent,
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=UNAUTHORIZED_DETAIL)
        raise

    current_user = _get_optional_user(request, db)
    if current_user is not None and int(current_user.no) != int(grant.user_no):
        bump_attempt(db, grant)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not allowed")

    allowed_mimes = {m.strip() for m in (grant.allowed_mimes or "").split(",") if m.strip()}
    if file.content_type not in allowed_mimes:
        bump_attempt(db, grant)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported image type")

    data = await file.read()
    if not data:
        bump_attempt(db, grant)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty file")

    if int(grant.max_bytes or 0) > 0 and len(data) > int(grant.max_bytes):
        bump_attempt(db, grant)
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File too large")

    try:
        _, public_url = save_avatar_image(user_no=int(grant.user_no), data=data)

    except Exception:
        bump_attempt(db, grant)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid image file")

    allowed_prefix = (grant.allowed_prefix or "").strip()
    if allowed_prefix and not allowed_prefix.endswith("/"):
        allowed_prefix = allowed_prefix + "/"
    if allowed_prefix and not public_url.startswith(allowed_prefix):
        bump_attempt(db, grant)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not allowed")

    user = db.get(User, int(grant.user_no))
    if not user:
        bump_attempt(db, grant)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    now = datetime.now(timezone.utc)
    user.avatar_image = public_url
    grant.used = True
    grant.used_at = now    
    db.add(user)
    db.add(grant)    
    db.commit()
    db.refresh(user)

    return AvatarResponse(
        user_no=user.no,
        avatar_image=user.avatar_image,
        avatar_icon=user.avatar_icon,
    )

router.include_router(user_router)
