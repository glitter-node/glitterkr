"""
app.core.auth.token_hash Docstring
"""
import hashlib

from .env import SECRET_KEY


def token_hash(token: str) -> str:
    raw = (token + SECRET_KEY).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
