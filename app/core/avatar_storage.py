"""
app.core.avatar_storage
"""
from __future__ import annotations

import secrets
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageFile

import data.config._conf_ as const

PROFILES_DIR = Path(const.USR_VDI) / "img" / "profiles"

Image.MAX_IMAGE_PIXELS = 25000000
ImageFile.LOAD_TRUNCATED_IMAGES = False

def ensure_profiles_dir() -> None:
    PROFILES_DIR.mkdir(parents=True, exist_ok=True)

def save_avatar_image(user_no: int, data: bytes) -> tuple[str, str]:
    ensure_profiles_dir()

    bio = BytesIO(data)
    img = Image.open(bio)
    fmt = (img.format or "").upper()
    if fmt not in {"JPEG", "PNG", "WEBP"}:
        raise ValueError("Unsupported image format")
    img.verify()

    bio2 = BytesIO(data)
    img2 = Image.open(bio2)
    img2 = img2.convert("RGBA")
    img2.thumbnail((512, 512))

    token = secrets.token_hex(8)
    filename = f"user_{int(user_no)}_{token}.webp"
    file_path = PROFILES_DIR / filename
    img2.save(file_path, format="WEBP", quality=85)

    public_url = f"/data/user/img/profiles/{filename}"
    return filename, public_url
