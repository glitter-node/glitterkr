"""
app.core.router Docstring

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

from .album_web import router as album_web_router
from .routers import router as web_router

router = APIRouter()

router.include_router(album_web_router)
router.include_router(web_router)
