# pylint: disable=raise-missing-from
"""
app.core.auth.current_user Docstring
"""
from fastapi import Depends, HTTPException, Request
import jwt
from jwt.exceptions import PyJWTError
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.models import User

from .cookies import _get_access_cookie_name
from .env import SECRET_KEY
from .types import ALGORITHM


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    auth = request.headers.get("authorization")
    token = None
    if auth and auth.lower().startswith("bearer "):
        token = auth.split(" ", 1)[1].strip()
    else:
        token = request.cookies.get(_get_access_cookie_name())
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except PyJWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials")
    sub = payload.get("sub")
    if not sub:
        raise HTTPException(status_code=401, detail="Invalid token")
    if str(sub).isdigit():
        user = db.get(User, int(sub))
    else:
        user = db.query(User).filter(User.user_email == str(sub)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="User inactive")
    return user

def require_login(current_user: User = Depends(get_current_user)) -> User:
    return current_user

def require_verified(current_user: User = Depends(get_current_user)) -> User:
    if not current_user.is_verified:
        raise HTTPException(status_code=403, detail="Email is not verified")
    return current_user

def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if not (current_user.is_admin or current_user.is_superadmin):
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return current_user

def require_superadmin(current_user: User = Depends(get_current_user)) -> User:
    if not current_user.is_superadmin:
        raise HTTPException(status_code=403, detail="Superadmin privileges required")
    return current_user

def require_admin_dep(current_user: User = Depends(get_current_user)) -> User:
    require_admin(current_user)
    return current_user
