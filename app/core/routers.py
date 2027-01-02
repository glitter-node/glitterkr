# pylint: disable=trailing-whitespace,missing-docstring,unused-argument,unused-import,no-member,global-statement,broad-exception-caught,invalid-name,line-too-long,import-outside-toplevel,not-callable,too-many-locals,undefined-variable,too-many-arguments,too-many-lines
"""
app.core.routers Docstring
"""
import asyncio
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
from collections import deque
from datetime import datetime, timezone
from ipaddress import ip_address as parse_ip
from typing import Any, Iterable, cast
from urllib.parse import quote_plus, unquote, urlparse

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

import data.config._conf_ as const
from app.core.audit import log_audit_event
from app.core.auth.public import (
    get_current_user,
    get_temp_access_email,
    require_admin,
    require_admin_dep,
)
from app.core.block_candidates import (
    approve_candidate,
    list_candidates,
    load_candidate_evidence,
    reject_candidate,
)
from app.core.config_loader import load_config_module
from app.core.db import get_db
from app.core.g7_signing import load_g7_signing_public_key
from app.core.ip_lookup import lookup_ip
from app.core.ip_resolver import get_client_ip
from app.core.localization import LOCALES, LocalizedTemplates, catalog, localized_context
from app.core.mail_content import OPERATOR_LANGUAGE, mail_language, mail_subject
from app.core.mailer import (
    guest_request_submitted_email_html,
    send_email,
    vlog_message_email_html,
)
from app.core.models import (
    AuditBlockCandidate,
    AuditLog,
    GuestServiceRequest,
    GuestServiceRequestEvent,
    GuestServiceRequestService,
    OutgoingEmail,
    WorkContract,
    WorkProject,
    WorkReviewResult,
)
from app.core.security.blocked import decide_media_block, enforce_block
from app.core.security.rate_limit import public_post_rate_limit
from app.core.settings import get_settings, settings

router = APIRouter()
logger = logging.getLogger(__name__)
admin_console_public_router = APIRouter(
    prefix="/admin/console",
    tags=["admin_console_public"],
    include_in_schema=False,
)

admin_console_router = APIRouter(
    prefix="/admin/console",
    tags=["admin_console"],
    dependencies=[Depends(require_admin_dep)],
)


templates = LocalizedTemplates(directory=str(const.TPL_VDI))

_RUNTIME_READY = False
_EMAIL_VERIFIER_SEMAPHORE: asyncio.Semaphore | None = None

TEMP_COOKIE_NAME = "gkr_temp_access"

_EMAIL_VERIFIER_RL_LOCK = asyncio.Lock()
_EMAIL_VERIFIER_RL: dict[str, deque[float]] = {}

def init_runtime() -> None:
    global _RUNTIME_READY, _EMAIL_VERIFIER_SEMAPHORE
    if _RUNTIME_READY:
        return
    s = get_settings()
    templates.env.globals["kakao_js_key"] = s.KAKAO_JS_KEY
    _EMAIL_VERIFIER_SEMAPHORE = asyncio.Semaphore(int(s.EMAIL_VERIFIER_MAX_CONCURRENCY))
    _RUNTIME_READY = True

def _email_verifier_semaphore() -> asyncio.Semaphore:
    if _EMAIL_VERIFIER_SEMAPHORE is None:
        init_runtime()
    if _EMAIL_VERIFIER_SEMAPHORE is None:
        raise RuntimeError("email verifier semaphore is not initialized")
    return _EMAIL_VERIFIER_SEMAPHORE

def _email_verifier_client_ip(request: Request) -> str:
    return get_client_ip(request)

async def _email_verifier_rate_limit(key: str) -> bool:
    if not key:
        return True
    limit = int(settings.EMAIL_VERIFIER_RATE_LIMIT_COUNT)
    window = float(settings.EMAIL_VERIFIER_RATE_LIMIT_WINDOW_SEC)
    now = asyncio.get_running_loop().time()
    async with _EMAIL_VERIFIER_RL_LOCK:
        q = _EMAIL_VERIFIER_RL.get(key)
        if q is None:
            q = deque()
            _EMAIL_VERIFIER_RL[key] = q
        while q and (now - q[0]) > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

def _resolve_public_ips(host: str, port: int) -> list[str]:
    host = (host or "").strip().rstrip(".")
    if not host or len(host) > 253:
        return []    
    ips: set[str] = set()
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            for r in socket.getaddrinfo(host, port, family=fam, type=socket.SOCK_STREAM):
                v = r[4][0]
                if isinstance(v, str):
                    ips.add(v)
        except Exception:
            pass

    max_ips = int(getattr(settings, "EMAIL_VERIFIER_MAX_IPS_PER_MX", 4))
    out: list[str] = []
    for ip in ips:
        try:
            obj = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if obj.is_private or obj.is_loopback or obj.is_multicast or obj.is_reserved or obj.is_link_local:
            continue
        out.append(ip)
        if len(out) >= max_ips:
            break        
    return out


config = None
cfg_vro = getattr(const, "CFG_VRO", "")
if isinstance(cfg_vro, str) and cfg_vro:
    try:
        config = load_config_module(cfg_vro)
    except FileNotFoundError:
        config = None

ctx = getattr(config, "TEMPLATES_CONTEXT", None) if config else None
if isinstance(ctx, dict):
    templates.env.globals.update(ctx)

def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _safe_text(s: str, limit: int = 240) -> str:
    return (s or "").replace("\r", "").replace("\n", " ").strip()[:limit]


def _sanitize_login_next(next_url: str, default_path: str = "") -> str:
    raw = (next_url or "").strip()
    if not raw:
        return default_path
    if not raw.startswith("/"):
        return default_path
    if raw.startswith("//"):
        return default_path
    if "\\" in raw:
        return default_path
    if "\r" in raw or "\n" in raw or "\x00" in raw:
        return default_path
    decoded = raw
    for _ in range(2):
        d = unquote(decoded)
        if d == decoded:
            break
        decoded = d
    if decoded.startswith("//"):
        return default_path
    if "\\" in decoded:
        return default_path
    if "\r" in decoded or "\n" in decoded or "\x00" in decoded:
        return default_path
    parsed = urlparse(raw)
    if parsed.scheme or parsed.netloc:
        return default_path
    norm_path = unquote(decoded if decoded.startswith("/") else parsed.path or "")
    segments = [s for s in norm_path.split("/") if s]
    if any(seg in (".", "..") for seg in segments):
        return default_path
    return raw


def _dns_a_aaaa(host: str) -> dict[str, Any]:
    a_ok = False
    aaaa_ok = False
    try:
        socket.getaddrinfo(host, 25, family=socket.AF_INET)
        a_ok = True
    except Exception:
        a_ok = False
    try:
        socket.getaddrinfo(host, 25, family=socket.AF_INET6)
        aaaa_ok = True
    except Exception:
        aaaa_ok = False
    return {"a": a_ok, "aaaa": aaaa_ok}


def _parse_smtp_code(line: str) -> str:
    t = (line or "").strip()
    if len(t) >= 3 and t[:3].isdigit():
        return t[:3]
    return ""


def _smtp_reply_has_user_unknown(reply: str) -> bool:
    s = (reply or "").lower()
    needles = (
        "user unknown",
        "unknown user",
        "no such user",
        "invalid recipient",
        "recipient address rejected",
        "mailbox unavailable",
        "mailbox not found",
        "account disabled",
        "address rejected",
        "rcpt to rejected",
    )
    return any(n in s for n in needles)


def _is_definitive_not_found(code: str, reply: str) -> bool:
    c = (code or "").strip()
    if c.startswith("55"):
        return True
    if c in ("550", "551", "552", "553"):
        return True
    return _smtp_reply_has_user_unknown(reply)

def _is_accept(code: str) -> bool:
    return (code or "").strip().startswith("25")

def _is_tempfail(code: str) -> bool:
    c = (code or "").strip()
    return c.startswith("45") or c.startswith("42") or c.startswith("40")

def _mailbox_verdict_from_rcpt(rcpt_target: dict[str, str], rcpt_random: dict[str, str]) -> tuple[str, dict[str, str]]:
    tc = (rcpt_target or {}).get("code", "")
    tr = (rcpt_target or {}).get("reply", "")
    rc = (rcpt_random or {}).get("code", "")

    if _is_definitive_not_found(tc, tr):
        return "DOES_NOT_EXIST", {"code": "does_not_exist", "label": "NOT FOUND", "reason": "Server explicitly rejected recipient (definitive)"}

    if not tc or not rc:
        return "UNKNOWN", {"code": "unknown", "label": "UNKNOWN", "reason": "No RCPT verdict returned"}

    if _is_accept(tc) and _is_accept(rc):
        return "CATCH_ALL", {"code": "catch_all", "label": "CATCH-ALL", "reason": "Server accepts random recipients (catch-all)"}

    if _is_accept(tc) and not _is_accept(rc) and not _is_tempfail(rc):
        return "LIKELY_EXISTS", {"code": "likely_exists", "label": "LIKELY EXISTS", "reason": "Target accepted but random not accepted"}

    if _is_tempfail(tc) or _is_tempfail(rc):
        return "UNKNOWN", {"code": "tempfail", "label": "UNKNOWN", "reason": "Temporary failure / throttling / greylisting"}

    return "UNKNOWN", {"code": "unknown", "label": "UNKNOWN", "reason": "Inconclusive RCPT behavior"}


async def _read_smtp_line(reader: asyncio.StreamReader, timeout: float) -> str:
    b = await asyncio.wait_for(reader.readline(), timeout=timeout)
    if not b:
        return ""
    return b.decode("utf-8", "replace").rstrip("\r\n")


async def _read_smtp_multiline(reader: asyncio.StreamReader, timeout: float, max_lines: int = 64) -> list[str]:
    lines: list[str] = []
    for _ in range(max_lines):
        line = await _read_smtp_line(reader, timeout)
        if not line:
            break
        lines.append(line)
        if len(line) >= 4 and line[3] == " ":
            break
    return lines


async def _smtp_rcpt_probe(
    connect_host: str,
    target_email: str,
    random_email: str,
    port: int = 25,
    timeout: float = 4.0,
    mx_host: str = "",
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "host": (mx_host or connect_host),
        "connect": connect_host,
        "port": port,
        "tcp": False,
        "banner": "",
        "ehlo": "",
        "capabilities": [],
        "starttls": False,
        "mail_from": {"code": "", "reply": ""},
        "rcpt_target": {"code": "", "reply": ""},
        "rcpt_random": {"code": "", "reply": ""},
        "error": "",
    }

    await _email_verifier_semaphore().acquire()
    try:

        reader, writer = await asyncio.wait_for(asyncio.open_connection(connect_host, port), timeout=timeout)

        result["tcp"] = True

        banner = await _read_smtp_line(reader, timeout)
        result["banner"] = _safe_text(banner, 400)

        writer.write(b"EHLO glitter.kr\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        ehlo_lines = await _read_smtp_multiline(reader, timeout, max_lines=64)
        result["ehlo"] = _safe_text("\n".join(ehlo_lines), 2000)

        caps: list[str] = []
        for t in ehlo_lines[1:]:
            part = t[4:].strip() if len(t) >= 5 else ""
            if part:
                caps.append(part)
        result["capabilities"] = caps
        result["starttls"] = any("STARTTLS" in str(c).upper() for c in caps)

        writer.write(b"MAIL FROM:<>\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        mf = await _read_smtp_line(reader, timeout)
        result["mail_from"] = {"code": _parse_smtp_code(mf), "reply": _safe_text(mf, 400)}

        writer.write(f"RCPT TO:<{target_email}>\r\n".encode("utf-8", "ignore"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        rt = await _read_smtp_line(reader, timeout)
        result["rcpt_target"] = {"code": _parse_smtp_code(rt), "reply": _safe_text(rt, 400)}

        writer.write(b"RSET\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        _ = await _read_smtp_line(reader, timeout)

        writer.write(b"MAIL FROM:<>\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        _ = await _read_smtp_line(reader, timeout)

        writer.write(f"RCPT TO:<{random_email}>\r\n".encode("utf-8", "ignore"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        _ = await _read_smtp_line(reader, timeout)
        result["rcpt_random"] = {"code": _parse_smtp_code(_), "reply": _safe_text(_, 400)}

        writer.write(b"QUIT\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        return result
    except Exception as e:
        result["error"] = _safe_text(str(e), 240)
        return result
    finally:
        _email_verifier_semaphore().release()


def _decide_mailbox_status(rcpt_target_code: str, rcpt_random_code: str) -> tuple[str, dict[str, str]]:
    t = (rcpt_target_code or "").strip()
    r = (rcpt_random_code or "").strip()

    def is_accept(code: str) -> bool:
        return code.startswith("25")

    def is_reject(code: str) -> bool:
        return code.startswith("55") or code.startswith("53")

    def is_temp(code: str) -> bool:
        return code.startswith("45") or code.startswith("42") or code.startswith("40")

    if not t or not r:
        return "UNKNOWN", {"code": "unknown", "label": "UNKNOWN", "reason": "No RCPT verdict returned"}

    if is_accept(t) and is_accept(r):
        return "CATCH_ALL", {"code": "catch_all", "label": "CATCH-ALL", "reason": "Server accepts random recipients (catch-all)"}

    if is_accept(t) and is_reject(r):
        return "LIKELY_EXISTS", {"code": "likely_exists", "label": "LIKELY EXISTS", "reason": "Target accepted but random rejected"}

    if is_reject(t) and is_reject(r):
        return "DOES_NOT_EXIST", {"code": "does_not_exist", "label": "NOT FOUND", "reason": "Target rejected (similar to random)"}

    if is_temp(t) or is_temp(r):
        return "UNKNOWN", {"code": "tempfail", "label": "UNKNOWN", "reason": "Temporary failure / throttling / greylisting"}

    return "UNKNOWN", {"code": "unknown", "label": "UNKNOWN", "reason": "Inconclusive RCPT behavior"}


def _make_result(
    ok: bool,
    input_value: str,
    status: str,
    verdict: dict[str, str],
    domain: str = "",
    dns: dict[str, Any] | None = None,
    checks: list[dict[str, Any]] | None = None,
    error: str = "",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": ok,
        "input": input_value,
        "status": status,
        "verdict": verdict,
    }
    if domain:
        payload["domain"] = domain
    if dns is not None:
        payload["dns"] = dns
    if checks is not None:
        payload["checks"] = checks
    if error:
        payload["error"] = error
    return payload


def _format_dt(dt: datetime | None) -> str:
    if not dt:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")


async def build_work_overview(db: Session, user) -> dict[str, Any]:
    user_no = int(user.no)

    total_projects = db.scalar(
        select(func.count()).select_from(WorkProject).where(WorkProject.requester_no == user_no)
    ) or 0

    client_contracts = db.execute(
        select(WorkContract).where(WorkContract.requester_no == user_no)
    ).scalars().all()

    dev_contracts = db.execute(
        select(WorkContract).where(WorkContract.developer_no == user_no)
    ).scalars().all()

    client_completed_contracts = [c for c in client_contracts if c.status == "completed"]
    client_contract_nos = [c.no for c in client_completed_contracts]
    if client_contract_nos:
        client_reviews_for_wait = db.execute(
            select(WorkReviewResult).where(WorkReviewResult.contract_no.in_(client_contract_nos))
        ).scalars().all()
        reviewed_contract_nos = {r.contract_no for r in client_reviews_for_wait}
        waiting_review = sum(1 for c in client_completed_contracts if c.no not in reviewed_contract_nos)
    else:
        waiting_review = 0

    client = {
        "total_projects": int(total_projects),
        "in_progress": sum(1 for c in client_contracts if c.status == "active"),
        "waiting_review": waiting_review,
        "completed": sum(1 for c in client_contracts if c.status == "completed"),
    }

    dev = {
        "total_contracts": len(dev_contracts),
        "in_progress": sum(1 for c in dev_contracts if c.status == "active"),
        "in_review": sum(1 for c in dev_contracts if c.status == "in_review"),
        "completed": sum(1 for c in dev_contracts if c.status == "completed"),
    }

    my_reviews = db.execute(
        select(WorkReviewResult).where(WorkReviewResult.reviewer_no == user_no)
    ).scalars().all()

    def _sev_code(v: str | None) -> str:
        if not v:
            return "unspecified"
        return v.strip().lower()

    reviews = {
        "total_reviews": len(my_reviews),
        "high_severity": sum(1 for r in my_reviews if _sev_code(r.severity) == "high"),
        "medium_severity": sum(1 for r in my_reviews if _sev_code(r.severity) == "medium"),
        "low_severity": sum(1 for r in my_reviews if _sev_code(r.severity) == "low"),
    }

    all_contracts_for_user = list(client_contracts) + [
        c for c in dev_contracts if c.requester_no != user_no
    ]
    active_contracts_raw = [
        c for c in all_contracts_for_user if c.status in ("active", "in_review")
    ]
    active_contracts_raw.sort(key=lambda c: c.updated_at or c.created_at, reverse=True)
    active_contracts_raw = active_contracts_raw[:10]

    project_ids = {c.project_no for c in active_contracts_raw}
    projects_map: dict[int, WorkProject] = {}
    if project_ids:
        projects = db.execute(
            select(WorkProject).where(WorkProject.no.in_(project_ids))
        ).scalars().all()
        projects_map = {p.no: p for p in projects}

    active_contracts: list[dict[str, Any]] = []
    for c in active_contracts_raw:
        if c.requester_no == user_no:
            role = "Client"
        elif c.developer_no == user_no:
            role = "Developer"
        else:
            role = "Other"
        project = projects_map.get(c.project_no)
        project_title = project.title if project else ""
        status_code = (c.status or "").strip().lower() or "unknown"
        status_label = status_code.replace("_", " ").capitalize()
        active_contracts.append(
            {
                "role": role,
                "project_no": c.project_no,
                "project_title": project_title,
                "status_code": status_code,
                "status_label": status_label,
                "updated_at_human": _format_dt(c.updated_at or c.created_at),
            }
        )

    recent_reviews_rows = db.execute(
        select(WorkReviewResult, WorkProject)
        .join(WorkProject, WorkProject.no == WorkReviewResult.project_no)
        .where(WorkReviewResult.reviewer_no == user_no)
        .order_by(WorkReviewResult.created_at.desc())
        .limit(10)
    ).all()

    severity_labels = {
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    }

    recent_reviews: list[dict[str, Any]] = []
    for review, project in recent_reviews_rows:
        sev_code = _sev_code(review.severity)
        severity_label = severity_labels.get(sev_code, "Unspecified")
        title = review.summary or review.filename
        recent_reviews.append(
            {
                "severity_code": sev_code,
                "severity_label": severity_label,
                "created_at_human": _format_dt(review.created_at),
                "title": title,
                "project_no": project.no,
                "project_title": project.title,
                "role_label": "Reviewer",
            }
        )

    return {
        "client": client,
        "dev": dev,
        "reviews": reviews,
        "active_contracts": active_contracts,
        "recent_reviews": recent_reviews,
    }


async def require_temp_or_login_works(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        get_current_user(request, db)
        return
    except HTTPException as exc:
        if exc.status_code not in (401, 403):
            raise
    enforce_block(request=request, route_name="require_temp_or_login_works")


async def require_temp_or_login_infra(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        get_current_user(request, db)
        return
    except HTTPException as exc:
        if exc.status_code not in (401, 403):
            raise
    enforce_block(request=request, route_name="require_temp_or_login_infra")


async def require_temp_or_login_lab(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        get_current_user(request, db)
        return
    except HTTPException as exc:
        if exc.status_code not in (401, 403):
            raise
    enforce_block(request=request, route_name="require_temp_or_login_lab")


def _client_ip_simple(request: Request) -> str:
    return get_client_ip(request)

async def _handle_vlog_contact(request: Request, message: str, website: str):
    if (website or "").strip():
        return RedirectResponse(url="/vlog?sent=1#contact", status_code=303)

    text = (message or "").strip()
    if len(text) < 2:
        return RedirectResponse(url="/vlog?sent=0#contact", status_code=303)
    if len(text) > 2000:
        text = text[:2000]

    meta = {
        "ip": _client_ip_simple(request),
        "user_agent": request.headers.get("user-agent", ""),
        "referer": request.headers.get("referer", ""),
        "path": str(request.url.path),
        "timestamp": _now_utc().isoformat(),
    }

    html = vlog_message_email_html(text, meta, language=OPERATOR_LANGUAGE)

    await send_email(
        to="gim@glitter.kr",
        subject=mail_subject("vlog_message", OPERATOR_LANGUAGE),
        html=html,
        use_sender_account=False,
    )

    return RedirectResponse(url="/vlog?sent=1#contact", status_code=303)


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        request, "index.html",
        {
            "request": request,
            "page": "home",
            "title": "glitter.kr",
        },
    )


@router.get("/g7-signing-key", response_class=HTMLResponse, include_in_schema=False)
async def g7_signing_key(request: Request):
    return templates.TemplateResponse(
        request, "g7_signing_key.html",
        {
            "request": request,
            "page": "g7_signing_key",
            "title": "G7 Package Signing",
            "signing": load_g7_signing_public_key(),
        },
        headers={"Cache-Control": "no-store"},
    )


@admin_console_router.get("", response_class=HTMLResponse)
async def admin_console_index(request: Request):
    return templates.TemplateResponse(
        request, "admin_index.html",
        {
            "request": request,
            "page": "admin_dashboard",
            "title": "Admin Dashboard",
        },
    )


@admin_console_router.get("/users", response_class=HTMLResponse)
async def admin_console_users(request: Request):
    return templates.TemplateResponse(
        request, "admin_users.html",
        {
            "request": request,
            "page": "admin_users",
            "title": "Admin Users",
        },
    )


@admin_console_router.get("/user/{user_id}", response_class=HTMLResponse)
async def admin_console_user_detail(request: Request, user_id: str):
    return templates.TemplateResponse(
        request, "admin_user_detail.html",
        {
            "request": request,
            "page": "admin_user_detail",
            "title": "User Detail",
            "user_id": user_id,
        },
    )


@admin_console_router.get("/presence", response_class=HTMLResponse)
async def admin_console_presence(
    request: Request,
    db: Session = Depends(get_db),
):
    user = get_current_user(request, db)
    require_admin(user)
    return templates.TemplateResponse(
        request, "admin_presence.html",
        {
            "request": request,
            "page": "admin_presence",
            "title": "Global Presence",
            "admin_user": user,
        },
    )


@admin_console_router.get("/audit", response_class=HTMLResponse)
async def page_admin_audit(request: Request):
    return RedirectResponse(url="/admin/audit", status_code=303)


@router.get("/admin/audit", response_class=HTMLResponse)
async def admin_audit_page(
    request: Request,
    event_type: str | None = Query(default=None),
    user_id: int | None = Query(default=None),
    ip: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _: Any = Depends(require_admin_dep),
):
    stmt = select(AuditLog)
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type.strip())
    if user_id is not None:
        stmt = stmt.where(AuditLog.user_id == int(user_id))
    if ip:
        stmt = stmt.where(AuditLog.ip == ip.strip())
    rows = db.execute(
        stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(500)
    ).scalars().all()
    event_types = db.execute(
        select(AuditLog.event_type).distinct().order_by(AuditLog.event_type.asc())
    ).scalars().all()
    audit_rows = [
        {
            "id": row.id,
            "event_type": row.event_type,
            "user_id": row.user_id,
            "ip": row.ip,
            "method": row.method,
            "path": row.path,
            "status_code": row.status_code,
            "created_at": row.created_at,
            "detail_json": json.dumps(row.detail, ensure_ascii=False, indent=2) if row.detail is not None else "{}",
        }
        for row in rows
    ]
    return templates.TemplateResponse(
        request, "admin_audit.html",
        {
            "request": request,
            "page": "admin_audit",
            "title": "Audit Trail",
            "rows": audit_rows,
            "event_types": event_types,
            "filters": {
                "event_type": event_type or "",
                "user_id": "" if user_id is None else str(user_id),
                "ip": ip or "",
            },
        },
    )


@router.get("/admin/audit/digest", response_class=HTMLResponse)
async def admin_audit_digest_page(
    request: Request,
    _: Any = Depends(require_admin_dep),
):
    return templates.TemplateResponse(
        request, "admin_audit_digest.html",
        {
            "request": request,
            "page": "admin_audit_digest",
            "title": "Audit Digest",
        },
    )


@router.get("/admin/audit/block-candidates", response_class=HTMLResponse)
async def admin_block_candidates_page(
    request: Request,
    status: str = Query(default="open"),
    ip_key: str = Query(default=""),
    db: Session = Depends(get_db),
    _: Any = Depends(require_admin_dep),
):
    status_value = (status or "open").strip().lower()
    if status_value not in {"open", "approved", "rejected", "expired"}:
        status_value = "open"
    rows = list_candidates(db, status=status_value, ip_key=ip_key, limit=200)
    return templates.TemplateResponse(
        request, "admin_block_candidates.html",
        {
            "request": request,
            "page": "admin_block_candidates",
            "title": "Block Candidates",
            "rows": rows,
            "status": status_value,
            "ip_key": ip_key or "",
            "msg": (request.query_params.get("msg") or "").strip(),
        },
    )


@router.get("/admin/audit/block-candidates/{candidate_id}", response_class=HTMLResponse)
async def admin_block_candidate_detail_page(
    request: Request,
    candidate_id: int,
    db: Session = Depends(get_db),
    _: Any = Depends(require_admin_dep),
):
    candidate = db.get(AuditBlockCandidate, int(candidate_id))
    if candidate is None:
        raise HTTPException(status_code=404, detail="Candidate not found")
    evidence = load_candidate_evidence(db, ip_key=candidate.ip_key, now=datetime.now())
    return templates.TemplateResponse(
        request, "admin_block_candidate_detail.html",
        {
            "request": request,
            "page": "admin_block_candidates",
            "title": "Block Candidate Detail",
            "candidate": candidate,
            "evidence_rows": evidence,
        },
    )


@router.post("/admin/audit/block-candidates/{candidate_id}/approve")
async def admin_block_candidate_approve(
    candidate_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin_user: Any = Depends(require_admin_dep),
):
    msg = "approved"
    try:
        candidate = approve_candidate(db, candidate_id=int(candidate_id), admin_user_id=int(admin_user.no))
        log_audit_event(
            event_type="admin_action",
            request=request,
            db=db,
            user_id=int(admin_user.no),
            status_code=303,
            detail={
                "action": "block_candidate_approve",
                "candidate_id": int(candidate_id),
                "ip_key": candidate.ip_key,
            },
        )
    except Exception as exc:
        logger.warning(
            "admin_block_candidate_approve_failed candidate_id=%s admin_user=%s error=%s",
            candidate_id,
            getattr(admin_user, "no", None),
            exc,
        )        
        msg = f"approve_failed:{type(exc).__name__}"
    return RedirectResponse(
        url=f"/admin/audit/block-candidates?status=open&msg={quote_plus(msg)}",
        status_code=303,
    )


@router.post("/admin/audit/block-candidates/{candidate_id}/reject")
async def admin_block_candidate_reject(
    candidate_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin_user: Any = Depends(require_admin_dep),
):
    msg = "rejected"
    try:
        candidate = reject_candidate(db, candidate_id=int(candidate_id), admin_user_id=int(admin_user.no))
        log_audit_event(
            event_type="admin_action",
            request=request,
            db=db,
            user_id=int(admin_user.no),
            status_code=303,
            detail={
                "action": "block_candidate_reject",
                "candidate_id": int(candidate_id),
                "ip_key": candidate.ip_key,
            },
        )
    except Exception as exc:
        logger.warning(
            "admin_block_candidate_reject_failed candidate_id=%s admin_user=%s error=%s",
            candidate_id,
            getattr(admin_user, "no", None),
            exc,
        )        
        msg = f"reject_failed:{type(exc).__name__}"
    return RedirectResponse(
        url=f"/admin/audit/block-candidates?status=open&msg={quote_plus(msg)}",
        status_code=303,
    )


@router.get("/profile", response_class=HTMLResponse)
async def profile(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        current_user = get_current_user(request, db)
    except HTTPException as exc:
        if exc.status_code == 401:
            return RedirectResponse(url="/login", status_code=303)
        raise

    return templates.TemplateResponse(
        request, "profile.html",
        {
            "request": request,
            "page": "profile",
            "title": "Profile",
            "user": current_user,
        },
    )


@router.get("/hwi/about/", response_class=HTMLResponse)
async def hwi_about(request: Request):
    canonical_url = "https://glitter.kr/hwi/about/"
    selection, _ = localized_context(request, "hwi_about.html")
    language = selection.language
    description = catalog(language)["Hello. I’m known online as Glitter Gim, a developer and creator specializing in video content, web design, front-end development, and mobile publishing via Google Play. I live by the spirit of YOLO and enjoy documenting my daily life, travels, and ideas through videos, code, and photography. I run a personal vlog called “Glitter Gim”. You can find my personal video notes on glitter.kr and glitter.my, connect with me through the Kakao Story community, explore my open-source projects on GitHub, including the featured Carousel repository, and find apps on my Google Play developer page. On Instagram @glitter_gim, I share street photography rich in stories and urban atmosphere. My work brings creativity and technology together, from intuitive interfaces to visual narratives, capturing moments through pixels and perspective."]
    alternate_urls = {
        language: f"{canonical_url}?lang={language}"
        for language in LOCALES
    }
    context = {
        "request": request,
        "page": "hwi_about",
        "title": "About Kim Gwanghwi",
        "canonical_url": canonical_url,
        "alternate_urls": alternate_urls,
        "person": {
            "@context": "https://schema.org",
            "@type": "Person",
            "name": "김광휘",
            "alternateName": ["Glitter Gim", "글리터김"],
            "gender": "Male",
            "birthDate": "1961-03-20",
            "nationality": {"@type": "Country", "name": "South Korea"},
            "url": canonical_url,
            "image": "https://glitter.kr/static/gimg/profile.png",
            "alumniOf": {"@type": "CollegeOrUniversity", "name": "Chonnam National University", "url": "https://www.jnu.ac.kr/"},
            "knowsLanguage": ["Korean", "English"],
            "worksFor": {"@type": "Organization", "name": "광휘", "alternateName": "Glitter", "url": "https://glitter.kr"},
            "sameAs": ["https://www.instagram.com/glitter_gim", "https://story.kakao.com/humanpc", "https://github.com/glitter-gim", "https://play.google.com/store/apps/dev?id=6029961215477919445"],
            "description": description,
            "jobTitle": "Frontend Developer / Vlogger / Google Developer",
        },
    }
    return templates.TemplateResponse(request, "hwi_about.html", context)


@router.get("/static/gimg/profile.png", include_in_schema=False)
async def hwi_about_profile_image():
    if os.getenv("GKR_SERVE_STATIC", "1").strip().lower() not in ("1", "true", "yes", "on"):
        raise HTTPException(status_code=404)
    image_path = f"{const.IMG_VDI}/profile.png"
    if not os.path.isfile(image_path):
        raise HTTPException(status_code=404)
    return FileResponse(image_path, media_type="image/png", headers={"Cache-Control": "public, max-age=3600"})


@router.api_route("/data/Media/Videos/Glitter/Glitter_Show.mp4", methods=["GET", "HEAD"], include_in_schema=False)
async def hwi_about_talent_video(request: Request):
    if os.getenv("GKR_SERVE_STATIC", "1").strip().lower() not in ("1", "true", "yes", "on"):
        raise HTTPException(status_code=404)
    decision = decide_media_block(scope=request.scope)
    if decision.blocked:
        return PlainTextResponse(decision.detail or "Not Found", status_code=decision.status_code)
    video_path = f"{const.MDA_VDI}/Videos/Glitter/Glitter_Show.mp4"
    if not os.path.isfile(video_path):
        raise HTTPException(status_code=404)
    return FileResponse(video_path, media_type="video/mp4")


@router.get("/works", response_class=HTMLResponse)
async def works(
    request: Request,
    _: None = Depends(require_temp_or_login_works),
):
    return templates.TemplateResponse(
        request, "works.html",
        {
            "request": request,
            "page": "works",
            "title": "Works",
        },
    )


@router.get("/infra", response_class=HTMLResponse)
async def infra_page(
    request: Request,
):
    return templates.TemplateResponse(
        request, "infra.html",
        {
            "request": request,
            "page": "infra",
            "title": "Infra",
        },
    )


@router.get("/infra_struct", response_class=HTMLResponse)
async def infra_struct_page(
    request: Request,
):
    return templates.TemplateResponse(
        request, "infra_struct.html",
        {
            "request": request,
            "page": "infra_struct",
            "title": "Infra Structure",
        },
    )


@router.get("/lab", response_class=HTMLResponse)
async def lab(
    request: Request,
    _: None = Depends(require_temp_or_login_lab),
):
    return templates.TemplateResponse(
        request, "lab.html",
        {
            "request": request,
            "page": "lab",
            "title": "Lab",
        },
    )


@router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    temp_email = get_temp_access_email(request, "/register")
    email_verified = bool(temp_email)
    return templates.TemplateResponse(
        request, "register.html",
        {
            "request": request,
            "email_verified": email_verified,
            "verified_email": temp_email or "",
        },
    )


@router.get("/register_success", response_class=HTMLResponse)
async def register_success(request: Request):
    return templates.TemplateResponse(
        request, "register_success.html",
        {
            "request": request,
            "title": "Verify your email",
        },
    )


@admin_console_public_router.get("/login")
async def admin_console_login_alias():
    return RedirectResponse(url="/login?next=/admin/console/users", status_code=303)


@router.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    db: Session = Depends(get_db),
):
    raw_next = (request.query_params.get("next") or "").strip()
    safe_next = _sanitize_login_next(raw_next, default_path="")
    if raw_next and safe_next != raw_next:
        target = "/login"
        if safe_next:
            target = f"/login?next={quote_plus(safe_next)}"
        return RedirectResponse(url=target, status_code=303)
    try:
        _ = get_current_user(request, db)
    except HTTPException as exc:
        if exc.status_code == 401:
            return templates.TemplateResponse(
                request, "login.html",
                {
                    "request": request,
                    "page": "login",
                    "title": "Sign in",
                    "next_path": safe_next,
                },
            )
        raise

    return RedirectResponse(url="/profile", status_code=303)


@router.get("/reset-password", response_class=HTMLResponse)
async def reset_password_page(request: Request, token: str):
    return templates.TemplateResponse(
        request, "reset_password.html",
        {
            "request": request,
            "page": "login",
            "title": "Reset password",
            "token": token,
        },
    )


@router.get("/change_password", response_class=HTMLResponse)
async def change_pw_page(request: Request):
    return templates.TemplateResponse(
        request, "change_password.html",
        {"request": request},
    )


@router.get("/ip", response_class=HTMLResponse)
async def get_ip_form(request: Request):
    server_ip = "115.23.70.228"
    client_ip = get_client_ip(request) or None

    bg_ip = None
    try:
        if client_ip:
            ip_obj = parse_ip(client_ip)
            is_public = not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            )
            if is_public and client_ip != server_ip:
                bg_ip = await lookup_ip(client_ip)
    except Exception:
        bg_ip = None

    return templates.TemplateResponse(
        request, "search_ip.html",
        {"request": request, "ip_info": None, "error": None, "bg_ip": bg_ip},
    )


@router.post("/ip", response_class=HTMLResponse, dependencies=[Depends(public_post_rate_limit)])
async def get_search_ip(request: Request, ip_address: str = Form(...)):
    server_ip = "115.23.70.228"
    ip_str = (ip_address or "").strip()

    try:
        ip_obj = parse_ip(ip_str)
    except ValueError:
        return templates.TemplateResponse(
            request, "search_ip.html",
            {
                "request": request,
                "error": "This is not a valid IP.",
                "ip_info": None,
            },
        )

    if ip_str == server_ip:
        return templates.TemplateResponse(
            request, "search_ip.html",
            {
                "request": request,
                "error": "Searching for that server location is not permitted.",
                "ip_info": None,
            },
        )

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return templates.TemplateResponse(
            request, "search_ip.html",
            {
                "request": request,
                "error": "Private/internal/special IP ranges are not eligible for query.",
                "ip_info": None,
            },
        )

    try:
        ip_info = await lookup_ip(ip_str)
    except ValueError:
        ip_info = None

    if not ip_info:
        return templates.TemplateResponse(
            request, "search_ip.html",
            {
                "request": request,
                "error": f"'{ip_str}' Failed to retrieve information.",
                "ip_info": None,
            },
        )

    return templates.TemplateResponse(
        request, "search_ip.html",
        {"request": request, "ip_info": ip_info, "error": None},
    )


@router.get("/vlog", response_class=HTMLResponse)
async def vlog_page(
    request: Request,
    db: Session = Depends(get_db),
):
    user = None
    try:
        user = get_current_user(request, db)
    except HTTPException:
        pass

    return templates.TemplateResponse(
        request, "vlog.html",
        {
            "request": request,
            "page": "vlog",
            "title": "Vlog",
            "user": user,
        },
    )


@router.get("/work", name="work_overview")
async def work_overview_page(
    request: Request,
    db=Depends(get_db),
    user=Depends(get_current_user),
):
    work_overview = await build_work_overview(db, user)
    return templates.TemplateResponse(
        request, "work_list.html",
        {
            "request": request,
            "title": "Work",
            "page": "work",
            "work_overview": work_overview,
        },
    )


@router.get("/work/new-request", response_class=HTMLResponse, name="work_new_request")
async def work_new_request_page(
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        current_user = get_current_user(request, db)
    except HTTPException as exc:
        if exc.status_code == 401:
            return RedirectResponse(url="/login", status_code=303)
        raise

    form_data = {
        "title": "",
        "description": "",
    }

    return templates.TemplateResponse(
        request, "work_new_request.html",
        {
            "request": request,
            "title": "New work request",
            "page": "work",
            "user": current_user,
            "form": form_data,
            "error_message": "",
        },
    )


@router.post("/work/new-request", response_class=HTMLResponse, dependencies=[Depends(public_post_rate_limit)])
async def work_new_request_submit(
    request: Request,
    db: Session = Depends(get_db),
    title: str = Form(...),
    description: str = Form(...),
):
    try:
        current_user = get_current_user(request, db)
    except HTTPException as exc:
        if exc.status_code == 401:
            return RedirectResponse(url="/login", status_code=303)
        raise

    title_value = (title or "").strip()
    description_value = (description or "").strip()

    form_data = {
        "title": title_value,
        "description": description_value,
    }

    if not title_value or not description_value:
        return templates.TemplateResponse(
            request, "work_new_request.html",
            {
                "request": request,
                "title": "New work request",
                "page": "work",
                "user": current_user,
                "form": form_data,
                "error_message": "Title and description are required.",
            },
        )

    project = WorkProject(
        requester_no=int(current_user.no),
        title=title_value,
        description_raw=description_value,
    )

    db.add(project)
    db.commit()
    db.refresh(project)

    return RedirectResponse(url="/work", status_code=303)

@router.get("/work/reviews", response_class=HTMLResponse, name="work_reviews")
async def work_reviews_page(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    severity_filter: str | None = Query(default=None, alias="filter"),
):
    user_no = int(user.no)

    q = (
        select(WorkReviewResult, WorkProject)
        .join(WorkProject, WorkProject.no == WorkReviewResult.project_no)
        .where(WorkReviewResult.reviewer_no == user_no)
        .order_by(WorkReviewResult.created_at.desc())
        .limit(200)
    )

    f = (severity_filter or "").strip().lower()
    if f in ("high", "medium", "low"):
        q = (
            select(WorkReviewResult, WorkProject)
            .join(WorkProject, WorkProject.no == WorkReviewResult.project_no)
            .where(WorkReviewResult.reviewer_no == user_no)
            .where(func.lower(WorkReviewResult.severity) == f)
            .order_by(WorkReviewResult.created_at.desc())
            .limit(200)
        )

    rows = db.execute(q).all()

    def sev_code(v: str | None) -> str:
        if not v:
            return "unspecified"
        return v.strip().lower()

    severity_labels = {
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "unspecified": "Unspecified",
    }

    items: list[dict[str, Any]] = []
    for review, project in rows:
        sc = sev_code(review.severity)
        items.append(
            {
                "created_at_human": _format_dt(review.created_at),
                "severity_code": sc,
                "severity_label": severity_labels.get(sc, "Unspecified"),
                "title": (review.summary or review.filename or "").strip(),
                "project_no": int(project.no),
                "project_title": (project.title or "").strip(),
            }
        )

    return templates.TemplateResponse(
        request, "work_reviews.html",
        {
            "request": request,
            "title": "Review history",
            "page": "work_reviews",
            "filter": f,
            "reviews": items,
        },
    )


@router.get("/guest/service-request", response_class=HTMLResponse)
async def guest_service_request_form(
    request: Request,
    db: Session = Depends(get_db)
):
    temp_email = get_temp_access_email(request, "/guest/service-request")
    if not temp_email:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(
        request, "guest_service_request.html",
        {"request": request, "email": temp_email},
    )


@router.post("/guest/service-request", response_class=HTMLResponse, dependencies=[Depends(public_post_rate_limit)])
async def guest_service_request_submit(
    request: Request,
    db: Session = Depends(get_db),
    ticket_no: str = Form(...),
    email: str = Form(...),
    requester_name: str = Form(""),
    overview: str = Form(...),
    budget_hint: str = Form(""),
    timeline_hint: str = Form(""),

    request_python_hosting: int = Form(0),
    python_hosting_domain: str = Form(""),
    python_hosting_requirements: str = Form(""),

    request_php_hosting: int = Form(0),
    php_hosting_domain: str = Form(""),
    php_hosting_requirements: str = Form(""),

    request_secondary_dns: int = Form(0),
    secondary_dns_zones: str = Form(""),
    secondary_dns_requirements: str = Form(""),

    request_mail: int = Form(0),
    mail_domain: str = Form(""),
    mail_requirements: str = Form(""),

    request_other: int = Form(0),
    other_requirements: str = Form(""),
):
    temp_email = get_temp_access_email(request, "/guest/service-request")
    if not temp_email:
        return RedirectResponse(url="/login", status_code=303)

    def clean_opt(v: str | None) -> str | None:
        if v is None:
            return None
        s = v.strip()
        return s if s else None

    def service_item(
        service_code: str,
        requested: bool,
        domain: str | None = None,
        zones: str | None = None,
        requirements: str | None = None,
    ) -> dict[str, Any]:
        return {
            "service_code": service_code,
            "requested": bool(requested),
            "domain": clean_opt(domain) or "",
            "zones": clean_opt(zones) or "",
            "requirements": clean_opt(requirements) or "",
        }

    services: list[dict[str, Any]] = []

    ph_req = bool(request_python_hosting)
    ph_dom = clean_opt(python_hosting_domain)
    ph_txt = clean_opt(python_hosting_requirements)
    if ph_req or ph_dom or ph_txt:
        services.append(service_item("python_hosting", ph_req, domain=python_hosting_domain, requirements=python_hosting_requirements))

    php_req = bool(request_php_hosting)
    php_dom = clean_opt(php_hosting_domain)
    php_txt = clean_opt(php_hosting_requirements)
    if php_req or php_dom or php_txt:
        services.append(service_item("php_hosting", php_req, domain=php_hosting_domain, requirements=php_hosting_requirements))

    dns_req = bool(request_secondary_dns)
    dns_z = clean_opt(secondary_dns_zones)
    dns_txt = clean_opt(secondary_dns_requirements)
    if dns_req or dns_z or dns_txt:
        services.append(service_item("secondary_dns", dns_req, zones=secondary_dns_zones, requirements=secondary_dns_requirements))

    mail_req = bool(request_mail)
    mail_dom = clean_opt(mail_domain)
    mail_txt = clean_opt(mail_requirements)
    if mail_req or mail_dom or mail_txt:
        services.append(service_item("mail", mail_req, domain=mail_domain, requirements=mail_requirements))

    oth_req = bool(request_other)
    oth_txt = clean_opt(other_requirements)
    if oth_req or oth_txt:
        services.append(service_item("other", oth_req, requirements=other_requirements))

    rec = GuestServiceRequest(
        ticket_no=ticket_no,
        email=temp_email,
        requester_name=clean_opt(requester_name),
        overview=overview.strip(),
        budget_hint=clean_opt(budget_hint),
        timeline_hint=clean_opt(timeline_hint),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        status="new",
    )

    db.add(rec)
    try:
        db.flush()
    except Exception:
        db.rollback()
        raise

    for s in services:
        row = GuestServiceRequestService(
            request_no=rec.no,
            service_code=s["service_code"],
            requested=bool(s["requested"]),
            domain=clean_opt(s["domain"]),
            zones=clean_opt(s["zones"]),
            requirements=clean_opt(s["requirements"]),
        )
        db.add(row)

    language = mail_language(request)
    payload = {
        "mail_language": language,
        "request": {
            "no": rec.no,
            "ticket_no": rec.ticket_no,
            "email": rec.email,
            "requester_name": rec.requester_name or "",
            "overview": rec.overview,
            "budget_hint": rec.budget_hint or "",
            "timeline_hint": rec.timeline_hint or "",
            "status": rec.status,
            "ip_address": rec.ip_address or "",
            "user_agent": rec.user_agent or "",
        },
        "services": services,
    }

    ev = GuestServiceRequestEvent(
        request_no=rec.no,
        event_type="submitted",
        payload_json=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        template_key="email_guest_request_submitted",
        template_version="v2",
    )
    db.add(ev)

    email_row = OutgoingEmail(
        request_no=rec.no,
        event=ev,
        kind="guest_request_submitted",
        to_email=rec.email,
        subject=mail_subject("guest_submitted", language),
        body_html="",
        status="queued",
    )
    db.add(email_row)

    db.commit()

    html = guest_request_submitted_email_html(ticket_no, temp_email, language=language)
    email_row.body_html = html
    email_row.status = "sending"
    db.add(email_row)
    db.commit()

    try:
        await send_email(
            to=temp_email,
            subject=email_row.subject,
            html=html,
        )
        email_row.status = "sent"
        db.add(email_row)
        db.commit()
    except Exception as e:
        email_row.status = "failed"
        email_row.error = f"{type(e).__name__}: {str(e)}"
        db.add(email_row)
        db.commit()

    return templates.TemplateResponse(
        request, "guest_service_request_submitted.html",
        {"request": request, "ticket_no": ticket_no},
    )


@admin_console_router.get("/album", response_class=HTMLResponse, include_in_schema=False)
async def admin_console_album(request: Request):
    return templates.TemplateResponse(
        request, "admin_album.html",
        {
            "request": request,
            "page": "admin_album",
            "title": "Admin Album",
        },
    )


@admin_console_router.get("/guest-requests", response_class=HTMLResponse)
async def admin_console_guest_requests(request: Request):
    return templates.TemplateResponse(
        request, "admin_guest_requests.html",
        {
            "request": request,
            "page": "admin_guest_requests",
            "title": "Guest Requests",
        },
    )


@admin_console_router.get("/guest-requests/{no}", response_class=HTMLResponse)
async def admin_console_guest_request_detail(request: Request, no: int):
    return templates.TemplateResponse(
        request, "admin_guest_request_detail.html",
        {
            "request": request,
            "page": "admin_guest_requests",
            "title": "Guest Request Detail",
            "no": no,
        },
    )


@router.get("/email_verifier/", response_class=HTMLResponse)
async def email_verifier_page(request: Request):
    return templates.TemplateResponse(
        request, "email_verifier.html",
        {
            "request": request,
            "page": "email_verifier",
            "title": "Email Verifier",
        },
    )

@router.post("/lookup/email", response_class=HTMLResponse, dependencies=[Depends(public_post_rate_limit)])
async def lookup_email(
    request: Request,
    email: str = Form(...),
):
    accept = (request.headers.get("accept") or "").lower()
    want_json = request.query_params.get("format") == "json" or "application/json" in accept

    email_value = (email or "").strip()
    if len(email_value) > 254:
        email_value = email_value[:254]

    def _respond(payload: dict[str, Any], status_code: int = 200):
        if want_json:
            return JSONResponse(payload, status_code=status_code)
        return templates.TemplateResponse(
            request, "partials/email_verifier_result.html",
            {"request": request, "result": payload},
            status_code=status_code,
        )

    key = _email_verifier_client_ip(request)
    if not await _email_verifier_rate_limit(key):
        return _respond(
            _make_result(
                ok=False,
                input_value=email_value,
                status="ERROR",
                verdict={"code": "rate_limited", "label": "ERROR", "reason": "Too many requests"},
                error="rate_limited",
            ),
            429,
        )

    try:
        if not email_value or len(email_value) > 254:
            return _respond(
                _make_result(
                    ok=False,
                    input_value=email_value,
                    status="INVALID",
                    verdict={"code": "invalid", "label": "INVALID", "reason": "Invalid email length"},
                    error="invalid_email_length",
                ),
                400,
            )        

        if "@" not in email_value or email_value.count("@") != 1:
            return _respond(
                _make_result(
                    ok=False,
                    input_value=email_value,
                    status="INVALID",
                    verdict={"code": "invalid", "label": "INVALID", "reason": "Invalid email format"},
                    error="invalid_email",
                ),
                400,
            )

        local, domain = email_value.split("@", 1)
        local = local.strip()
        domain = domain.strip().lower()

        if len(local) > 64 or len(domain) > 253:
            return _respond(
                _make_result(
                    ok=False,
                    input_value=email_value,
                    status="INVALID",
                    verdict={"code": "invalid_length", "label": "INVALID", "reason": "Invalid email length"},
                    domain=domain,
                    error="invalid_email_length",
                ),
                400,
            )

        if not re.fullmatch(r"[a-z0-9.-]+", domain):
            return _respond(
                _make_result(
                    ok=False,
                    input_value=email_value,
                    status="INVALID",
                    verdict={"code": "invalid_domain", "label": "INVALID", "reason": "Invalid domain"},
                    domain=domain,
                    error="invalid_domain",
                ),
                400,
            )

        if not local or not domain or "." not in domain:
            return _respond(
                _make_result(
                    ok=False,
                    input_value=email_value,
                    status="INVALID",
                    verdict={"code": "invalid_domain", "label": "INVALID", "reason": "Invalid domain"},
                    domain=domain,
                    error="invalid_domain",
                ),
                400,
            )

        mx_records: list[dict[str, Any]] = []
        try:
            import dns.resolver

            answers = dns.resolver.resolve(domain, "MX")
            rrset = getattr(answers, "rrset", answers) or []
            items = sorted(
                [(int(r.preference), str(r.exchange).rstrip(".")) for r in cast(Iterable[Any], rrset)],
                key=lambda x: x[0],
            )
            mx_records = [{"preference": p, "host": h} for p, h in items]
        except Exception:
            mx_records = []

        domain_dns = _dns_a_aaaa(domain)

        if not mx_records:
            return _respond(
                _make_result(
                    ok=False,
                    input_value=email_value,
                    status="INVALID",
                    verdict={"code": "no_mx", "label": "NO MX", "reason": "No MX record found"},
                    domain=domain,
                    dns={"mx": [], "a": bool(domain_dns.get("a")), "aaaa": bool(domain_dns.get("aaaa"))},
                    checks=[],
                    error="no_mx",
                ),
                400,
            )

        random_email = f"nope-{secrets.token_hex(6)}@{domain}"
        checks: list[dict[str, Any]] = []

        final_status = "UNKNOWN"
        final_verdict = {"code": "unknown", "label": "UNKNOWN", "reason": "Inconclusive"}

        for mx in mx_records[: int(settings.EMAIL_VERIFIER_MAX_MX_HOSTS)]:
            host = str(mx.get("host") or "").strip().rstrip(".")
            if not host:
                continue

            host_dns = _dns_a_aaaa(host)
            public_ips = _resolve_public_ips(host, 25)
            if not public_ips:
                smtp = {
                    "host": host,
                    "connect": "",
                    "port": 25,
                    "tcp": False,
                    "banner": "",
                    "ehlo": "",
                    "capabilities": [],
                    "starttls": False,
                    "mail_from": {"code": "", "reply": ""},
                    "rcpt_target": {"code": "", "reply": ""},
                    "rcpt_random": {"code": "", "reply": ""},
                    "error": "no_public_ip",
                }
            else:
                connect_ip = public_ips[0]
                smtp = await _smtp_rcpt_probe(
                    connect_ip,
                    email_value,
                    random_email,
                    port=25,
                    timeout=float(settings.EMAIL_VERIFIER_SMTP_TIMEOUT_SEC),
                    mx_host=host,
                )
                smtp["resolved_ips"] = public_ips[: int(settings.EMAIL_VERIFIER_MAX_IPS_PER_MX)]

            caps = smtp.get("capabilities") or []
            if not isinstance(caps, list):
                caps = []
            smtp["capabilities"] = caps
            smtp["starttls"] = any("STARTTLS" in str(c).upper() for c in caps)

            checks.append({"mx": mx, "dns": host_dns, "smtp": smtp})

            s = smtp or {}
            if not s.get("tcp"):
                continue

            st, vd = _decide_mailbox_status(
                (s.get("rcpt_target") or {}).get("code", ""),
                (s.get("rcpt_random") or {}).get("code", ""),
            )

            if st == "LIKELY_EXISTS":
                final_status, final_verdict = st, vd
                break

            if st == "DOES_NOT_EXIST":
                final_status, final_verdict = st, vd
                break

            if st == "CATCH_ALL" and final_status == "UNKNOWN":
                final_status, final_verdict = st, vd

        if final_status == "UNKNOWN":
            any_tcp = any(bool((c.get("smtp") or {}).get("tcp")) for c in checks)
            if not any_tcp:
                final_verdict = {"code": "smtp_unreachable", "label": "UNKNOWN", "reason": "MX resolved but TCP:25 not reachable"}

        result = _make_result(
            ok=True,
            input_value=email_value,
            status=final_status,
            verdict=final_verdict,
            domain=domain,
            dns={
                "mx": [m["host"] for m in mx_records],
                "a": bool(domain_dns.get("a")),
                "aaaa": bool(domain_dns.get("aaaa")),
            },
            checks=checks,
        )

        return _respond(result, 200)

    except Exception as e:
        return _respond(
            _make_result(
                ok=False,
                input_value=email_value,
                status="ERROR",
                verdict={"code": "error", "label": "ERROR", "reason": "Probe failed"},
                domain="",
                dns={"mx": [], "a": False, "aaaa": False},
                checks=[],
                error=_safe_text(str(e), 200),
            ),
            500,
        )


@router.post("/send_message", dependencies=[Depends(public_post_rate_limit)])
async def send_message(
    request: Request,
    message: str = Form(...),
    website: str = Form(""),
):
    return await _handle_vlog_contact(request, message, website)


router.include_router(admin_console_public_router)
router.include_router(admin_console_router)
