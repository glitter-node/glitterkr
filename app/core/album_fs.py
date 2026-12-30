"""
app.core.album_fs Docstring
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Optional, Tuple

from fastapi import HTTPException, UploadFile
from PIL import Image, ImageFile

Image.MAX_IMAGE_PIXELS = 25000000
ImageFile.LOAD_TRUNCATED_IMAGES = False
_ALBUM_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

def ensure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)

def sanitize_filename(name: str) -> str:
    name = name.strip().replace("\x00", "")
    name = re.sub(r"[^\w.\-() ]+", "_", name, flags=re.UNICODE)
    name = re.sub(r"\s+", " ", name).strip()
    if not name:
        return "file"
    if len(name) > 160:
        stem = Path(name).stem[:120]
        suffix = Path(name).suffix[:20]
        return f"{stem}{suffix}"
    return name

def _validate_segment(value: str, field_name: str) -> str:
    raw = (value or "").strip()
    if not _ALBUM_SEGMENT_RE.fullmatch(raw):
        raise HTTPException(status_code=400, detail=f"Invalid {field_name}")
    return raw

def resolve_album_paths(root: str, category: str, slug: str) -> Tuple[Path, Path]:
    root_base = Path(root).resolve()
    safe_category = _validate_segment(category, "category")
    safe_slug = _validate_segment(slug, "slug")
    base = (root_base / safe_category / safe_slug).resolve()
    try:
        base.relative_to(root_base)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid album path") from exc
    original_dir = (base / "original").resolve()
    thumb_dir = (base / "thumb").resolve()
    try:
        original_dir.relative_to(root_base)
        thumb_dir.relative_to(root_base)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid album path") from exc
    ensure_dir(original_dir)
    ensure_dir(thumb_dir)
    return original_dir, thumb_dir

def save_upload_to_path(upload: UploadFile, dst: Path, max_bytes: Optional[int] = None) -> int:
    ensure_dir(dst.parent)
    size = 0
    with dst.open("wb") as out:
        while True:
            chunk = upload.file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if max_bytes is not None and max_bytes > 0 and size > int(max_bytes):
                try:
                    out.close()
                except Exception:
                    pass
                try:
                    if dst.exists():
                        dst.unlink()
                except Exception:
                    pass
                raise HTTPException(status_code=413, detail="File too large")
            out.write(chunk)
    return size

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def try_make_image_thumb(src: Path, dst: Path, max_edge: int = 960) -> Tuple[Optional[int], Optional[int], Optional[str]]:
    try:
        with Image.open(src) as im:
            fmt = (im.format or "").upper()
            if fmt not in {"JPEG", "PNG", "WEBP"}:
                return None, None, None
            im.verify()
        with Image.open(src) as im2:
            im2 = im2.convert("RGBA")
            im2.thumbnail((int(max_edge), int(max_edge)))
            ensure_dir(dst.parent)
            im2.save(dst, format="WEBP", quality=85)
            w, h = im2.size
        return int(w), int(h), "image/webp"
    except Exception:
        try:
            if dst.exists():
                dst.unlink()
        except Exception:
            pass
        return None, None, None
