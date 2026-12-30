"""
app.core.auth.public Docstring
"""
from app.core.db import get_db

from .cookies import (
    _clear_access_cookie,
    _clear_csrf_cookie,
    _clear_refresh_cookie,
    _get_temp_cookie_name,
    _get_temp_cookie_policy,
    _set_access_cookie,
    _set_csrf_cookie,
    _set_refresh_cookie,
)
from .crypto import DUMMY_BCRYPT_HASH, hash_password, verify_password
from .current_user import (
    get_current_user,
    require_admin,
    require_admin_dep,
    require_login,
    require_superadmin,
    require_verified,
)
from .env import _get_env
from .schemas import (
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    LoginUserInfo,
    LogoutResponse,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    ProfileResponse,
    ProfileUpdateRequest,
    RefreshResponse,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    TempAccessRequest,
)
from .temp_access import (
    _is_allowed_temp_target_path,
    _normalize_path,
    create_temp_access_token,
    create_temp_cookie_token,
    get_temp_access_email,
    has_temp_access,
)
from .token_hash import token_hash
from .tokens import (
    _ensure_aware,
    _get_refresh_expires_at,
    create_access_token,
    create_verification_token,
)
from .types import REFRESH_COOKIE_NAME

__all__ = [
    "_clear_access_cookie",
    "_clear_csrf_cookie",
    "_clear_refresh_cookie",
    "DUMMY_BCRYPT_HASH",
    "_ensure_aware",
    "_get_env",
    "_get_refresh_expires_at",
    "_get_temp_cookie_name",
    "_get_temp_cookie_policy",
    "_is_allowed_temp_target_path",
    "_normalize_path",
    "_set_access_cookie",
    "_set_csrf_cookie",
    "_set_refresh_cookie",
    "create_access_token",
    "create_verification_token",
    "create_temp_access_token",
    "create_temp_cookie_token",
    "get_db",
    "get_current_user",
    "require_login",
    "require_verified",
    "require_admin",
    "require_admin_dep",
    "require_superadmin",
    "get_temp_access_email",
    "has_temp_access",
    "hash_password",
    "ChangePasswordRequest",
    "LoginRequest",
    "LoginResponse",
    "LoginUserInfo",
    "LogoutResponse",
    "PasswordResetConfirmRequest",
    "PasswordResetRequest",
    "ProfileResponse",
    "ProfileUpdateRequest",
    "REFRESH_COOKIE_NAME",
    "RefreshResponse",
    "RegisterRequest",
    "RegisterResponse",
    "ResendVerificationRequest",
    "TempAccessRequest",
    "token_hash",
    "verify_password",
]
