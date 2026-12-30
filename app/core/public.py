"""
app.core.public Docstring
"""
from app.core.auth.public import get_current_user, require_admin
from app.core.db import SessionLocal, get_db
from app.core.infra import session_registry
from app.core.models import (
    EmailVerification,
    GuestServiceRequest,
    PasskeyCredential,
    RefreshToken,
    TempAccess,
    UploadGrant,
    User,
    WorkContract,
    WorkProject,
    WorkReviewResult,
)
from app.core.settings import settings

from .infra_status import get_infra_summary
from .ip_lookup import lookup_ip
from .logger import logger
from .mailer import (
    guest_request_approved_email_html,
    guest_request_submitted_email_html,
    send_email,
    temp_access_email_html,
    verification_email_html,
    vlog_message_email_html,
)
from .maintenance import purge_temp_access, purge_upload_grants
from .upload_grants import issue_upload_grant

__all__ = [
    "EmailVerification",
    "get_current_user",
    "get_db",
    "get_infra_summary",
    "guest_request_approved_email_html",
    "guest_request_submitted_email_html",
    "GuestServiceRequest",
    "lookup_ip",
    "issue_upload_grant",
    "logger",
    "PasskeyCredential",
    "purge_temp_access",
    "purge_upload_grants",
    "RefreshToken",
    "require_admin",
    "send_email",
    "session_registry",
    "SessionLocal",
    "settings",
    "TempAccess",
    "temp_access_email_html",
    "UploadGrant",
    "User",
    "verification_email_html",
    "vlog_message_email_html",
    "WorkContract",
    "WorkProject",
    "WorkReviewResult",
]
