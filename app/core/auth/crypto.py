"""
app.core.auth.crypto Docstring
"""
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

DUMMY_BCRYPT_HASH = "$2b$12$atfHj8/6fesR6mX3rRPr7.a5l8onfQO6KHRKsRDmkKs0BjnCgntra"

def hash_password(raw: str) -> str:
    return pwd_context.hash(raw)

def verify_password(raw: str, hashed: str) -> bool:
    return pwd_context.verify(raw, hashed)
