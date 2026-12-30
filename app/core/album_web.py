"""
app.core.album_web Docstring
"""
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from .localization import LocalizedTemplates
from .models import Album, AlbumItem
from .public import get_db

BASE_DIR = Path(__file__).resolve().parents[1]
templates = LocalizedTemplates(directory=str(BASE_DIR / "web" / "templates"))

router = APIRouter(tags=["album-web"])

def _public_album_filter():
    return Album.visibility.in_(("public", "unlisted"))

@router.get("/album", response_class=HTMLResponse)
def album_index(request: Request, db: Session = Depends(get_db)):
    q = select(Album).where(_public_album_filter()).order_by(desc(Album.id)).limit(24)
    albums = list(db.scalars(q).all())
    return templates.TemplateResponse(
        request, "album/album_index.html",
        {"request": request, "albums": albums},
    )

@router.get("/album/{category}", response_class=HTMLResponse)
def album_category(category: str, request: Request, db: Session = Depends(get_db)):
    q = select(Album).where(Album.category == category).where(_public_album_filter()).order_by(desc(Album.id))
    albums = list(db.scalars(q).all())
    return templates.TemplateResponse(
        request, "album/album_category.html",
        {"request": request, "category": category, "albums": albums},
    )

@router.get("/album/{category}/{slug}", response_class=HTMLResponse)
def album_detail(category: str, slug: str, request: Request, db: Session = Depends(get_db)):
    q = select(Album).where(Album.category == category, Album.slug == slug).where(_public_album_filter())
    album = db.scalars(q).first()
    if not album:
        raise HTTPException(status_code=404, detail="Album not found")
    iq = (
        select(AlbumItem)
        .where(AlbumItem.album_id == album.id, AlbumItem.is_public == True)
        .order_by(AlbumItem.sort_order.asc(), AlbumItem.id.asc())
    )
    items = list(db.scalars(iq).all())
    return templates.TemplateResponse(
        request, "album/album_detail.html",
        {"request": request, "album": album, "items": items},
    )

@router.get("/album/{category}/{slug}/photobook", response_class=HTMLResponse)
def album_photobook(category: str, slug: str, request: Request, db: Session = Depends(get_db)):
    q = select(Album).where(Album.category == category, Album.slug == slug).where(_public_album_filter())
    album = db.scalars(q).first()
    if not album:
        raise HTTPException(status_code=404, detail="Album not found")
    iq = (
        select(AlbumItem)
        .where(AlbumItem.album_id == album.id, AlbumItem.is_public == True, AlbumItem.kind == "photo")
        .order_by(AlbumItem.sort_order.asc(), AlbumItem.id.asc())
    )
    items = list(db.scalars(iq).all())
    return templates.TemplateResponse(
        request, "album/album_photobook.html",
        {"request": request, "album": album, "items": items},
    )
