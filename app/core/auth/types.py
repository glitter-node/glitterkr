"""
app.core.auth.types Docstring
"""
from typing import Literal, NewType

ALGORITHM = "HS256"

ACCESS_COOKIE_NAME = "access_token"
REFRESH_COOKIE_NAME = "refresh_token"
TEMP_COOKIE_NAME = "temp_access"
CSRF_COOKIE_NAME = "csrf_token"

TEMP_URL_TOKEN_TYPE = "temp_url"
TEMP_COOKIE_TOKEN_TYPE = "temp_cookie"

SameSite = Literal["lax", "strict", "none"]

PasswordStr = NewType("PasswordStr", str)
NewPasswordStr = NewType("NewPasswordStr", str)
NonEmptyStr = NewType("NonEmptyStr", str)
DisplayNameStr = NewType("DisplayNameStr", str)
TokenStr = NewType("TokenStr", str)
PathStr = NewType("PathStr", str)
