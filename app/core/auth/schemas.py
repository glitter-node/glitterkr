"""
app.core.auth.schemas Docstring
"""
from typing import Optional

from pydantic import BaseModel, EmailStr

from .types import (
    DisplayNameStr,
    NewPasswordStr,
    NonEmptyStr,
    PasswordStr,
    PathStr,
    TokenStr,
)


class RegisterRequest(BaseModel):
    email: EmailStr
    password: PasswordStr
    display_name: Optional[DisplayNameStr] = None


class RegisterResponse(BaseModel):
    id: int
    email: EmailStr
    is_verified: bool


class LoginRequest(BaseModel):
    email: EmailStr
    password: NonEmptyStr


class LoginUserInfo(BaseModel):
    id: int
    user_id: str
    email: EmailStr
    display_name: Optional[str]
    is_verified: bool
    is_admin: bool
    is_superadmin: bool
    avatar_image: Optional[str] = None
    avatar_icon: Optional[str] = None


class LoginResponse(BaseModel):
    user: LoginUserInfo


class RefreshResponse(BaseModel):
    ok: bool


class LogoutResponse(BaseModel):
    ok: bool


class ProfileUpdateRequest(BaseModel):
    display_name: Optional[DisplayNameStr] = None


class ProfileResponse(BaseModel):
    id: int
    user_id: str
    email: EmailStr
    display_name: Optional[str]
    is_verified: bool
    is_admin: bool
    is_superadmin: bool
    avatar_image: Optional[str] = None
    avatar_icon: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: NewPasswordStr


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: TokenStr
    new_password: NewPasswordStr


class TempAccessRequest(BaseModel):
    email: EmailStr
    target_path: PathStr