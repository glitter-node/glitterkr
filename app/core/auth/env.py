"""
app.core.auth.env Docstring
"""
import os


def _get_env(name: str, default: str = "") -> str:
    v = os.getenv(name)
    if v is not None:
        return v
    return default

def _get_bool_env(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}

def _split_csv_env(name: str) -> list[str]:
    raw = (os.getenv(name, "") or "").strip()
    if not raw:
        return []
    return [x.strip() for x in raw.split(",") if x]

def _load_secret_key() -> str:
    v = os.getenv("SECRET_KEY", "").strip()
    if not v or v == "change-me" or len(v) < 32:
        raise RuntimeError("Invalid SECRET_KEY")
    return v

SECRET_KEY = _load_secret_key()
