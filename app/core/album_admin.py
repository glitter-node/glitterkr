"""
app.core.album_admin Docstring
"""
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, ConfigDict
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from .album_fs import (
    resolve_album_paths,
    sanitize_filename,
    save_upload_to_path,
    sha256_file,
    try_make_image_thumb,
)
from .models import Album, AlbumItem
from .public import get_db, require_admin
from .settings import settings

router = APIRouter(prefix="/album", tags=["admin_album"])

class AlbumCreateIn(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    category: str
    slug: str
    title: str
    description: str = ""
    visibility: str = "public"

class AlbumUpdateIn(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    title: Optional[str] = None
    description: Optional[str] = None
    visibility: Optional[str] = None

class AlbumOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    category: str
    slug: str
    title: str
    description: str
    visibility: str
    cover_item_id: Optional[int]
    created_at: datetime
    updated_at: datetime

class AlbumItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    album_id: int
    kind: str
    title: str
    description: str
    taken_at: Optional[datetime]
    sort_order: int
    is_public: bool
    original_relpath: str
    thumb_relpath: Optional[str]
    mime_type: str
    file_ext: str
    file_size: int
    sha256: str
    width: Optional[int]
    height: Optional[int]
    duration_sec: Optional[float]
    created_at: datetime
    updated_at: datetime

@router.get("/albums", response_model=list[AlbumOut])
def list_albums(db: Session = Depends(get_db), _: str = Depends(require_admin)):
    q = select(Album).order_by(desc(Album.id))
    return list(db.scalars(q).all())

@router.post("/albums", response_model=AlbumOut, status_code=201)
def create_album(payload: AlbumCreateIn, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    album = Album(
        category=payload.category,
        slug=payload.slug,
        title=payload.title,
        description=payload.description,
        visibility=payload.visibility,
    )
    db.add(album)
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Album already exists") from exc
    db.refresh(album)
    return album

@router.put("/albums/{album_id}", response_model=AlbumOut)
def update_album(album_id: int, payload: AlbumUpdateIn, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    album = db.get(Album, album_id)
    if not album:
        raise HTTPException(status_code=404, detail="Album not found")
    if payload.title is not None:
        album.title = payload.title
    if payload.description is not None:
        album.description = payload.description
    if payload.visibility is not None:
        album.visibility = payload.visibility
    db.add(album)
    db.commit()
    db.refresh(album)
    return album

@router.delete("/albums/{album_id}", status_code=204)
def delete_album(album_id: int, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    album = db.get(Album, album_id)
    if not album:
        raise HTTPException(status_code=404, detail="Album not found")
    db.delete(album)
    db.commit()
    return

@router.get("/albums/{album_id}/items", response_model=list[AlbumItemOut])
def list_items(album_id: int, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    q = select(AlbumItem).where(AlbumItem.album_id == album_id).order_by(AlbumItem.sort_order.asc(), AlbumItem.id.asc())
    return list(db.scalars(q).all())


@router.post("/albums/{album_id}/items", response_model=AlbumItemOut, status_code=201)
def upload_item(
    album_id: int,
    file: UploadFile = File(...),
    kind: str = Form("photo"),
    title: str = Form(""),
    description: str = Form(""),
    sort_order: int = Form(0),
    is_public: int = Form(1),
    db: Session = Depends(get_db),
    _: str = Depends(require_admin),
):
    album = db.get(Album, album_id)
    if not album:
        raise HTTPException(status_code=404, detail="Album not found")

    if kind not in {"photo", "video"}:
        raise HTTPException(status_code=400, detail="Invalid kind")

    allowed_mimes = {m.strip() for m in str(getattr(settings, "ALBUM_ALLOWED_MIMES", "")).split(",") if m.strip()}
    content_type = (file.content_type or "").strip().lower()
    if allowed_mimes and content_type not in allowed_mimes:
        raise HTTPException(status_code=400, detail="Unsupported media type")

    max_bytes = int(getattr(settings, "ALBUM_UPLOAD_MAX_BYTES", 20971520))
    root = getattr(settings, "ALBUM_FS_ROOT", "/data/album")
    original_dir, thumb_dir = resolve_album_paths(root, album.category, album.slug)

    safe_name = sanitize_filename(file.filename or "file")
    ext = Path(safe_name).suffix.lower()
    allowed_exts = {e.strip().lower() for e in str(getattr(settings, "ALBUM_ALLOWED_EXTS", ".jpg,.jpeg,.png,.webp,.mp4")).split(",") if e.strip()}
    if allowed_exts and (not ext or ext not in allowed_exts):
        raise HTTPException(status_code=400, detail="Unsupported file extension")
    
    photo_mimes = {"image/jpeg", "image/png", "image/webp"}
    photo_exts = {".jpg", ".jpeg", ".png", ".webp"}
    video_mimes = {"video/mp4"}
    video_exts = {".mp4"}
    if kind == "photo" and (content_type not in photo_mimes or ext not in photo_exts):
        raise HTTPException(status_code=400, detail="Invalid photo file")
    if kind == "video" and (content_type not in video_mimes or ext not in video_exts):
        raise HTTPException(status_code=400, detail="Invalid video file")    

    item = AlbumItem(
        album_id=album.id,
        kind=kind,
        title=title,
        description=description,
        sort_order=sort_order,
        is_public=bool(is_public),
        original_relpath="",
        thumb_relpath=None,
        mime_type=content_type,
        file_ext=ext.lstrip("."),
        file_size=0,
        sha256="",
        width=None,
        height=None,
        duration_sec=None,
    )
    db.add(item)
    db.commit()
    db.refresh(item)

    original_name = f"{item.id}_{safe_name}"
    original_abs = (original_dir / original_name).resolve()
    thumb_abs = (thumb_dir / f"{item.id}.webp").resolve()
    try:
        original_abs.relative_to(original_dir)
        thumb_abs.relative_to(thumb_dir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid upload path") from exc    

    try:
        size = save_upload_to_path(file, original_abs, max_bytes=max_bytes)
        digest = sha256_file(original_abs)

        rel_original = str(Path("album") / album.category / album.slug / "original" / original_name)
        rel_thumb = str(Path("album") / album.category / album.slug / "thumb" / f"{item.id}.webp")

        thumb_relpath = None
        if kind == "photo":
            max_edge = int(getattr(settings, "ALBUM_THUMB_MAX_EDGE", 960))
            tw, th, thumb_mime = try_make_image_thumb(original_abs, thumb_abs, max_edge=max_edge)
            if thumb_mime:
                thumb_relpath = rel_thumb
                item.width = int(tw) if tw is not None else None
                item.height = int(th) if th is not None else None

        item.original_relpath = rel_original
        item.thumb_relpath = thumb_relpath
        item.file_size = int(size)
        item.sha256 = digest

        db.add(item)
        db.commit()
        db.refresh(item)
        return item
    except HTTPException:
        db.rollback()
        try:
            if original_abs.exists():
                original_abs.unlink()
        except Exception:
            pass
        try:
            if thumb_abs.exists():
                thumb_abs.unlink()
        except Exception:
            pass
        try:
            db.delete(item)
            db.commit()
        except Exception:
            db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        try:
            if original_abs.exists():
                original_abs.unlink()
        except Exception:
            pass
        try:
            if thumb_abs.exists():
                thumb_abs.unlink()
        except Exception:
            pass
        try:
            db.delete(item)
            db.commit()
        except Exception:
            db.rollback()
        raise HTTPException(status_code=500, detail="Upload failed") from exc


@router.delete("/items/{item_id}", status_code=204)
def delete_item(item_id: int, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    item = db.get(AlbumItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    db.delete(item)
    db.commit()
    return

@router.post("/items/{item_id}/set-cover", status_code=204)
def set_cover(item_id: int, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    item = db.get(AlbumItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    album = db.get(Album, item.album_id)
    if not album:
        raise HTTPException(status_code=404, detail="Album not found")
    album.cover_item_id = item.id
    db.add(album)
    db.commit()
    return
