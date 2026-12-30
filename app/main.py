# pylint: disable=global-statement,broad-exception-caught,import-outside-toplevel,line-too-long,too-many-locals,too-many-statements,undefined-variable,trailing-whitespace,redefined-outer-name,wrong-import-position
"""
app.main Docstring
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import secrets
import threading
import time
from contextlib import asynccontextmanager
from ipaddress import ip_address, ip_network
from typing import Iterable, cast
from urllib.parse import quote, urlparse

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

import data.config._conf_ as const

if os.path.exists(const.GKR_ENV):
    load_dotenv(const.GKR_ENV, override=False)

from app.api.router import router as api_router
from app.core.config_loader import load_config_module
from app.core.eventing import start_eventing_worker, stop_eventing_worker
from app.core.g7_signing import load_g7_signing_public_key
from app.core.infra import session_registry
from app.core.ip_resolver import get_client_ip
from app.core.logger import logger
from app.core.router import router as core_router
from app.core.security.blocked import decide_block, decide_media_block
from app.core.settings import settings

_BLOCKS_MTIME = None
_BLOCKS_LOCK = threading.Lock()
BLOCKED_NETS: list = []
_BLOCKS_THREAD_STARTED = False
_BLOCKS_STOP_EVENT = threading.Event()
RATE_LIMITED_VALIDATION_PATHS = {
    "/auth/login",
    "/auth/register",
    "/auth/password_reset_request",
    "/auth/temp_request",
}


for _mime, _ext in [
    ("image/heic", ".heic"),
    ("image/heif", ".heif"),
    ("image/tiff", ".tif"),
    ("image/tiff", ".tiff"),
    ("image/x-canon-cr3", ".cr3"),
    ("image/x-canon-cr2", ".cr2"),
    ("image/x-nikon-nef", ".nef"),
    ("image/x-sony-arw", ".arw"),
    ("image/x-panasonic-rw2", ".rw2"),
    ("image/x-olympus-orf", ".orf"),
    ("image/x-fuji-raf", ".raf"),
    ("font/woff", ".woff"),
    ("font/woff2", ".woff2"),
]:
    mimetypes.add_type(_mime, _ext)
mimetypes.add_type("image/webp", ".webp")

class GuardedStatic:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        decision = decide_media_block(scope=scope)
        if decision.blocked:
            resp = PlainTextResponse(decision.detail or "Not Found", status_code=decision.status_code)
            await resp(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _fatal(msg: str) -> None:
    raise RuntimeError(msg)


def _require_nonempty_env(name: str) -> str:
    v = os.getenv(name, "").strip()
    if not v:
        _fatal(f"{name} is missing")
    return v


def _require_valid_base_url() -> str:
    raw = _require_nonempty_env("BASE_URL")
    parsed = urlparse(raw)
    debug = os.getenv("DEBUG", "0").strip().lower() in ("1", "true", "yes", "on")
    if not parsed.scheme or not parsed.netloc:
        _fatal("BASE_URL must be an absolute URL")
    schemes = ("https", "http") if debug else ("https",)
    if parsed.scheme not in schemes:
        _fatal("BASE_URL scheme is not allowed")
    if parsed.path not in ("", "/"):
        _fatal("BASE_URL must not include a path")
    if parsed.query or parsed.fragment:
        _fatal("BASE_URL must not include query or fragment")
    return raw.rstrip("/")


def _compute_trusted_hosts() -> list[str]:
    base_url = _require_valid_base_url()
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        _fatal("BASE_URL hostname is invalid")
    allowed: set[str] = {host}
    if not host.startswith("www."):
        allowed.add(f"www.{host}")
    extra = os.getenv("TRUSTED_HOSTS", "").strip()
    if extra:
        for item in re.split(r"[\s,]+", extra):
            h = item.strip().lower()
            if h:
                allowed.add(h)
    return sorted(allowed)


def _require_bridge_keyring_json() -> dict:
    raw = _require_nonempty_env("BRIDGE_KEYRING_JSON")
    loaded: object | None = None
    try:
        loaded = json.loads(raw)
    except Exception:
        _fatal("BRIDGE_KEYRING_JSON is not valid JSON")
    if not isinstance(loaded, dict) or not loaded:
        _fatal("BRIDGE_KEYRING_JSON must be a non-empty JSON object")
    return cast(dict, loaded)


def _validate_env() -> None:
    _require_nonempty_env("DATABASE_URL")
    secret_key = _require_nonempty_env("SECRET_KEY")
    if secret_key == "change-me" or len(secret_key) < 32:
        _fatal("SECRET_KEY is too weak")
    _require_valid_base_url()
    _require_bridge_keyring_json()


def _is_api_request(request: Request) -> bool:
    path = request.url.path or ""
    return path == "/api" or path.startswith("/api/")


def _wants_json(request: Request) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    if "application/json" in accept:
        return True
    xrw = (request.headers.get("x-requested-with") or "").lower()
    if xrw == "xmlhttprequest":
        return True
    mode = (request.headers.get("sec-fetch-mode") or "").lower()
    dest = (request.headers.get("sec-fetch-dest") or "").lower()
    if dest == "empty" and mode in ("cors", "same-origin"):
        return True
    return False


def _safe_next_path(request: Request) -> str:
    path = request.url.path or "/"
    q = request.url.query or ""
    full = f"{path}?{q}" if q else path
    if not full.startswith("/"):
        return "/"
    if full.startswith("//"):
        return "/"
    if "\r" in full or "\n" in full:
        return "/"
    return full


def _parse_nets(items: Iterable[str]):
    nets = []
    for raw in items:
        s = str(raw).replace("\ufeff", "").replace("\u200b", "").strip()
        if not s:
            continue
        try:
            nets.append(ip_network(s, strict=False))
            continue
        except ValueError:
            pass
        for suf in ("/32", "/128"):
            try:
                nets.append(ip_network(f"{s}{suf}", strict=False))
                break
            except ValueError:
                continue
    return nets


def _load_blocks():
    items = getattr(const, "BLOCK_IP", [])
    if isinstance(items, (list, tuple)):
        nets = _parse_nets(items)
        mtime = os.path.getmtime(const.__file__)
        return nets, mtime
    path = str(items)
    if not os.path.exists(path):
        raise FileNotFoundError(f"{path} not found")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    nets = _parse_nets(data)
    return nets, os.path.getmtime(path)


def _refresh_blocks():
    global BLOCKED_NETS, _BLOCKS_MTIME
    nets, mtime = _load_blocks()
    with _BLOCKS_LOCK:
        BLOCKED_NETS = nets
        _BLOCKS_MTIME = mtime
    logger.info("[block_ip] file=%s mtime=%s entries=%d", const.BLOCK_IP, _BLOCKS_MTIME, len(BLOCKED_NETS))


def _watch_blocks(interval: int = 5):
    items = getattr(const, "BLOCK_IP", [])
    if isinstance(items, (list, tuple)):
        return
    path = str(items)
    while not _BLOCKS_STOP_EVENT.is_set():
        try:
            mtime = os.path.getmtime(path)
            if _BLOCKS_MTIME is None or mtime != _BLOCKS_MTIME:
                _refresh_blocks()
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.warning("[block_ip] watch error: %s", e)
        _BLOCKS_STOP_EVENT.wait(interval)


def _start_blocks_watcher_once():
    global _BLOCKS_THREAD_STARTED
    if _BLOCKS_THREAD_STARTED:
        return
    _BLOCKS_THREAD_STARTED = True
    _BLOCKS_STOP_EVENT.clear()
    threading.Thread(target=_watch_blocks, daemon=True).start()


def is_internal_ip(ip_str: str) -> bool:
    try:
        ip_obj = ip_address(ip_str)
        return any(ip_obj in net for net in const.INTERNAL_IP_RANGES)
    except ValueError:
        return False


def is_trusted_bot(user_agent: str) -> bool:
    return bool(user_agent) and any(bot.lower() in user_agent.lower() for bot in const.TRUSTED_BOTS)


async def verify_request(request: Request) -> bool:
    client_ip = get_client_ip(request)
    if not client_ip:
        raise HTTPException(status_code=400, detail="Client IP unavailable")
    if is_internal_ip(client_ip):
        return True
    ua = request.headers.get("user-agent", "")
    return is_trusted_bot(ua)


def mount_static(fastapi_app: FastAPI, url_path: str, directory: str, name: str):
    if os.path.isdir(directory) and os.access(directory, os.R_OK | os.X_OK):
        fastapi_app.mount(url_path, StaticFiles(directory=directory), name=name)
    else:
        logger.warning("static dir unavailable/unreadable: %s -> %s", name, directory)


def _init_runtime() -> None:
    _validate_env()
    try:
        load_config_module(const.CFG_VRO)
    except FileNotFoundError:
        pass

    try:
        from app.core.settings import get_settings
        get_settings()
        from app.core.routers import init_runtime as init_web_runtime
        init_web_runtime()
    except Exception as e:
        logger.exception("settings_init_failed: %s", e)
        raise

    try:
        _refresh_blocks()
    except Exception as e:
        logger.warning("[block_ip] initial load failed: %s", e)
        global BLOCKED_NETS, _BLOCKS_MTIME
        BLOCKED_NETS = []
        _BLOCKS_MTIME = None
    _start_blocks_watcher_once()


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    _init_runtime()
    logger.info("lifespan_start")
    await start_eventing_worker()
    await session_registry.start()
    yield
    _BLOCKS_STOP_EVENT.set()
    await stop_eventing_worker()
    await session_registry.stop()
    logger.info("lifespan_stop")


def create_app() -> FastAPI:
    enable_openapi = os.getenv("GKR_ENABLE_OPENAPI", "0").strip().lower() in ("1", "true", "yes", "on")
    enable_docs = os.getenv("GKR_ENABLE_DOCS", "0").strip().lower() in ("1", "true", "yes", "on")
    enable_redoc = os.getenv("GKR_ENABLE_REDOC", "0").strip().lower() in ("1", "true", "yes", "on")
    openapi_url = "/openapi.json" if enable_openapi else None
    docs_url = "/docs" if enable_openapi and enable_docs else None
    redoc_url = "/redoc" if enable_openapi and enable_redoc else None
    glitter_app = FastAPI(
        title=os.getenv("APP_NAME", "glitter.kr"),
        lifespan=lifespan,
        openapi_url=openapi_url,
        docs_url=docs_url,
        redoc_url=redoc_url,
    )
    glitter_app.add_middleware(TrustedHostMiddleware, allowed_hosts=_compute_trusted_hosts(), www_redirect=False)
    glitter_app.add_middleware(GZipMiddleware, minimum_size=256, compresslevel=5)

    glitter_app.include_router(api_router)
    glitter_app.include_router(core_router)


    @glitter_app.middleware("http")
    async def deny_sensitive_paths(request: Request, call_next):
        decision = decide_block(request=request, route_name="deny_sensitive_paths")
        if decision.blocked:
            return PlainTextResponse(decision.detail or "Not Found", status_code=decision.status_code)
        return await call_next(request)


    @glitter_app.middleware("http")
    async def main_middleware(request: Request, call_next):
        ua_decision = decide_block(
            request=request,
            route_name="ua_block",
        )

        if ua_decision.blocked:
            logger.info("[block_ua] BLOCK %s", ua_decision.reason)
            return PlainTextResponse(
                ua_decision.detail or "Forbidden",
                status_code=ua_decision.status_code,
            )

        referer_decision = decide_block(
            request=request,
            route_name="referer_block",
        )

        if referer_decision.blocked:
            logger.info("[block_referer] BLOCK %s", referer_decision.reason)
            return PlainTextResponse(
                referer_decision.detail or "Forbidden",
                status_code=referer_decision.status_code,
            )

        decision = decide_block(
            request=request,
            user={"blocked_nets": tuple(BLOCKED_NETS)},
            route_name="ip_block",
        )

        if decision.blocked:
            payload = decision.reason.removeprefix("ip_block:")
            parts = payload.split("|", 1)
            current_ip = parts[0] if parts else ""
            matched_net = parts[1] if len(parts) > 1 else ""
            logger.info("[block_ip] BLOCK %s via %s", current_ip, matched_net)
            return PlainTextResponse(
                decision.detail or "Forbidden",
                status_code=decision.status_code,
            )

        return await call_next(request)

    serve_static = os.getenv("GKR_SERVE_STATIC", "1").strip().lower() in ("1", "true", "yes", "on")
    if serve_static:
        mount_static(glitter_app, "/data/album", settings.ALBUM_FS_ROOT, "data_album")
        media_dir = f"{const.DAT_VDI}/Media"
        if os.path.isdir(media_dir) and os.access(media_dir, os.R_OK | os.X_OK):
            glitter_app.mount("/data/Media", GuardedStatic(StaticFiles(directory=media_dir)), name="data_media")
        else:
            logger.warning("static dir unavailable/unreadable: %s -> %s", "data_media", media_dir)
        mount_static(glitter_app, "/data/thumb", f"{const.DAT_VDI}/thumb", "data_thumb")
        mount_static(glitter_app, "/data/user", f"{const.DAT_VDI}/user", "data_user")        
        mount_static(glitter_app, "/static", f"{const.STT_VDI}", "static")


    @glitter_app.get("/health")
    def health(request: Request):
        if os.getenv("GKR_PUBLIC_HEALTH", "0").strip().lower() not in ("1", "true", "yes", "on"):
            current_ip = get_client_ip(request)
            if not current_ip or not is_internal_ip(current_ip):
                raise HTTPException(status_code=404)
        return {"ok": True}

    @glitter_app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        file_path = const.FAV_VRO
        if file_path and os.path.exists(file_path):
            return FileResponse(file_path, media_type="image/x-icon")
        raise HTTPException(status_code=404)

    @glitter_app.get("/robots.txt", include_in_schema=False)
    async def gkr_robots_txt(request: Request):
        if not await verify_request(request):
            raise HTTPException(status_code=404)
        file_path = const.GKR_TXT
        if os.path.exists(file_path):
            return FileResponse(file_path, media_type="text/plain; charset=utf-8")
        raise HTTPException(status_code=404)

    @glitter_app.get("/sitemap.xml", include_in_schema=False)
    async def gkr_sitemap_xml(request: Request):
        if not await verify_request(request):
            raise HTTPException(status_code=404)
        file_path = const.GKR_XML
        if os.path.exists(file_path):
            return FileResponse(file_path, media_type="application/xml")
        raise HTTPException(status_code=404)

    @glitter_app.get("/.well-known/security.txt", include_in_schema=False)
    async def gkr_security_txt(request: Request):
        file_path = const.GKR_SEC_TXT
        if os.path.exists(file_path):
            return FileResponse(file_path, media_type="text/plain; charset=utf-8")
        raise HTTPException(status_code=404)

    @glitter_app.get(
        "/.well-known/g7-signing-key.json",
        include_in_schema=False,
    )
    async def gkr_g7_signing_public_key():
        return JSONResponse(
            content=load_g7_signing_public_key(),
            headers={"Cache-Control": "no-store"},
        )

    @glitter_app.exception_handler(RequestValidationError)
    async def custom_422_handler(request: Request, exc: RequestValidationError):
        path = request.url.path or ""
        method = (request.method or "").upper()
        if method == "POST" and path in RATE_LIMITED_VALIDATION_PATHS:
            try:
                from app.core.security.rate_limit import public_post_rate_limit
                await public_post_rate_limit(request)
            except HTTPException as e:
                return JSONResponse({"detail": "Too Many Requests"}, status_code=e.status_code)
            except Exception:
                pass
        errs = exc.errors() or []
        if any((e or {}).get("type") == "json_invalid" for e in errs):
            return JSONResponse({"detail": "Invalid JSON"}, status_code=422)
        if _is_api_request(request) or _wants_json(request):
            return JSONResponse({"detail": "Invalid request"}, status_code=422)
        return PlainTextResponse("Invalid request", status_code=422)

    @glitter_app.exception_handler(401)
    async def custom_401_handler(request: Request, exc):
        if _is_api_request(request) or _wants_json(request):
            payload = {"detail": getattr(exc, "detail", "Unauthorized")}
            return JSONResponse(payload, status_code=401)

        path = request.url.path or ""
        if path.startswith(("/login", "/mailer")):
            return PlainTextResponse("Not Found", status_code=404)

        nxt = quote(_safe_next_path(request), safe="/?=&%")
        return RedirectResponse(url=f"/login?next={nxt}", status_code=303)

    @glitter_app.exception_handler(403)
    async def custom_403_handler(request: Request, exc):
        if _is_api_request(request) or _wants_json(request):
            payload = {"detail": getattr(exc, "detail", "Forbidden")}
            return JSONResponse(payload, status_code=403)
        return PlainTextResponse("Forbidden", status_code=403)

    @glitter_app.exception_handler(404)
    async def custom_404_handler(request: Request, _exc):
        if _is_api_request(request) or _wants_json(request):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        return PlainTextResponse("Not Found", status_code=404)

    @glitter_app.middleware("http")
    async def security_headers(request: Request, call_next):
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce

        resp: Response = await call_next(request)
        path = request.url.path or ""
        is_static = path.startswith(("/data/", "/static/"))

        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "accelerometer=(),camera=(),geolocation=(),gyroscope=(),magnetometer=(),microphone=(),payment=(),usb=()"

        base = (
            "default-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data:; "
            "style-src 'self'; "
            "style-src-attr 'none'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            "script-src-attr 'none'; "
            "connect-src 'self' https://msg.glitter.kr wss://msg.glitter.kr https://passkey.glitter.kr; "
            "media-src 'self'; "
            "manifest-src 'self'; "
            "worker-src 'self' blob:; "
            "upgrade-insecure-requests"
        )

        maps = (
            "default-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'; "
            "img-src 'self' data: blob: https:; "
            "font-src 'self' data:; "
            "style-src 'self'; "
            "style-src-attr 'none'; "
            f"script-src 'self' 'nonce-{nonce}' "
            "https://dapi.kakao.com https://*.daumcdn.net https://*.kakaocdn.net "
            "https://maps.googleapis.com https://maps.gstatic.com; "
            "script-src-attr 'none'; "
            "connect-src 'self' "
            "https://dapi.kakao.com https://*.daumcdn.net https://*.kakaocdn.net "
            "https://maps.googleapis.com https://maps.gstatic.com "
            "https://passkey.glitter.kr "            
            "https://msg.glitter.kr wss://msg.glitter.kr; "
            "media-src 'self'; "
            "manifest-src 'self'; "
            "worker-src 'self' blob:; "
            "upgrade-insecure-requests"
        )

        vlog = (
            "default-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'; "
            "img-src 'self' data: blob: https:; "
            "font-src 'self' data:; "
            "style-src 'self'; "
            "style-src-attr 'none'; "
            f"script-src 'self' 'nonce-{nonce}' "
            "https://www.googletagmanager.com https://www.google-analytics.com "
            "https://dapi.kakao.com https://*.daumcdn.net https://*.kakaocdn.net "
            "https://maps.googleapis.com https://maps.gstatic.com; "
            "script-src-attr 'none'; "
            "connect-src 'self' "
            "https://www.google-analytics.com https://www.googletagmanager.com "
            "https://dapi.kakao.com https://*.daumcdn.net https://*.kakaocdn.net "
            "https://maps.googleapis.com https://maps.gstatic.com "
            "https://passkey.glitter.kr "            
            "https://msg.glitter.kr wss://msg.glitter.kr; "
            "media-src 'self'; "
            "manifest-src 'self'; "
            "worker-src 'self' blob:; "
            "upgrade-insecure-requests"
        )

        maps_prefixes = ("/ip", "/search_ip", "/infra", "/footer_kakao")
        is_vlog = path.startswith("/vlog")
        is_maps = path.startswith(maps_prefixes)

        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if not (is_vlog or is_maps):
            resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"

        resp.headers["Content-Security-Policy"] = vlog if is_vlog else maps if is_maps else base

        if resp.status_code >= 400:
            resp.headers["Cache-Control"] = "no-store"
            return resp

        if is_static:
            resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
            if "Cross-Origin-Embedder-Policy" in resp.headers:
                del resp.headers["Cross-Origin-Embedder-Policy"]         
            resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
            return resp

        resp.headers["Cache-Control"] = "no-store"
        return resp

    return glitter_app

__all__ = ["create_app"]
