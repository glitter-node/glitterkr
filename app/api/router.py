"""
app.api.router Docstring

Authentication and access-control routes for the service.

This package implements:
- Email-based registration and verification
- Login with access/refresh tokens and secure cookies
- Password reset via verification tokens
- Temporary access via emailed approval links and scoped cookies
- Avatar upload via short-lived upload grants

The public entrypoint is `router`, re-exported from `app.core.auth`.
"""
from fastapi import APIRouter

from .admin import router as admin_router
from .admin_guest_requests import router as admin_guest_requests_router
from .auth import router as auth_router
from .avatar import router as avatar_router
from .bridge import router as bridge_router
from .bridge_presence import router as bridge_presence_router
from .event_ingest import router as event_ingest_router
from .observability import router as observability_router
from .profile import router as profile_router
from .temp import router as temp_router
from .upload import router as upload_router
from .user_avatar import router as user_avatar_router

router = APIRouter()

router.include_router(admin_router)
router.include_router(admin_guest_requests_router)
router.include_router(auth_router)
router.include_router(avatar_router)
router.include_router(bridge_router)
router.include_router(bridge_presence_router)
router.include_router(event_ingest_router)
router.include_router(observability_router)
router.include_router(profile_router)
router.include_router(temp_router)
router.include_router(user_avatar_router)
router.include_router(upload_router)
