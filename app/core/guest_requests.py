"""
app.core.guest_requests Docstring
"""
from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.audit import log_audit_event
from app.core.mailer import guest_request_approved_email_html, send_email
from app.core.models import GuestServiceRequest, GuestServiceRequestEvent
from app.core.mail_content import mail_subject, submitted_mail_language, validate_action_url


def _clean_opt(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip()
    return v if v else None


def _clean_req(value: str | None) -> str:
    return (value or "").strip()


class PythonHostingIn(BaseModel):
    requested: bool = False
    domain: str | None = None
    requirements: str | None = None


class PhpHostingIn(BaseModel):
    requested: bool = False
    domain: str | None = None
    requirements: str | None = None


class SecondaryDnsIn(BaseModel):
    requested: bool = False
    zones: str | None = None
    requirements: str | None = None


class MailIn(BaseModel):
    requested: bool = False
    domain: str | None = None
    requirements: str | None = None


class OtherIn(BaseModel):
    requested: bool = False
    requirements: str | None = None


class GuestRequestServicesIn(BaseModel):
    python_hosting: PythonHostingIn | None = None
    php_hosting: PhpHostingIn | None = None
    secondary_dns: SecondaryDnsIn | None = None
    mail: MailIn | None = None
    other: OtherIn | None = None


class GuestRequestUpdateIn(BaseModel):
    requester_name: str | None = None
    overview: str | None = None
    budget_hint: str | None = None
    timeline_hint: str | None = None
    services: GuestRequestServicesIn | None = None


class GuestRequestApproveIn(BaseModel):
    approve_url: str | None = None


def _to_services(rec: GuestServiceRequest) -> dict[str, Any]:
    return {
        "python_hosting": {
            "requested": bool(rec.request_python_hosting),
            "domain": rec.python_hosting_domain or "",
            "requirements": rec.python_hosting_requirements or "",
        },
        "php_hosting": {
            "requested": bool(rec.request_php_hosting),
            "domain": rec.php_hosting_domain or "",
            "requirements": rec.php_hosting_requirements or "",
        },
        "secondary_dns": {
            "requested": bool(rec.request_secondary_dns),
            "zones": rec.secondary_dns_zones or "",
            "requirements": rec.secondary_dns_requirements or "",
        },
        "mail": {
            "requested": bool(rec.request_mail),
            "domain": rec.mail_domain or "",
            "requirements": rec.mail_requirements or "",
        },
        "other": {
            "requested": bool(rec.request_other),
            "requirements": rec.other_requirements or "",
        },
    }


def _to_detail(rec: GuestServiceRequest) -> dict[str, Any]:
    return {
        "no": rec.no,
        "ticket_no": rec.ticket_no,
        "email": rec.email,
        "requester_name": rec.requester_name,
        "overview": rec.overview,
        "budget_hint": rec.budget_hint,
        "timeline_hint": rec.timeline_hint,
        "ip_address": rec.ip_address,
        "user_agent": rec.user_agent,
        "status": rec.status,
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
        "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
        "services": _to_services(rec),
    }


def list_guest_requests(
    db: Session,
    email: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    q = db.query(GuestServiceRequest)

    if email:
        q = q.filter(GuestServiceRequest.email.contains(email))

    if status:
        q = q.filter(GuestServiceRequest.status == status)

    rows = q.order_by(GuestServiceRequest.no.desc()).all()

    items: list[dict[str, Any]] = []
    for r in rows:
        items.append(
            {
                "no": r.no,
                "ticket_no": r.ticket_no,
                "email": r.email,
                "status": r.status,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
        )

    return {"items": items, "count": len(items)}


def get_guest_request_detail(db: Session, no: int) -> dict[str, Any]:
    rec = db.query(GuestServiceRequest).filter(GuestServiceRequest.no == no).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Request not found")
    return _to_detail(rec)


def update_guest_request(
    db: Session,
    no: int,
    payload: GuestRequestUpdateIn,
    admin_user: Any | None = None,
) -> dict[str, Any]:
    rec = db.query(GuestServiceRequest).filter(GuestServiceRequest.no == no).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Request not found")

    if payload.requester_name is not None:
        rec.requester_name = _clean_opt(payload.requester_name)

    if payload.overview is not None:
        overview = _clean_req(payload.overview)
        if not overview:
            raise HTTPException(status_code=422, detail="Overview is required")
        rec.overview = overview

    if payload.budget_hint is not None:
        rec.budget_hint = _clean_opt(payload.budget_hint)

    if payload.timeline_hint is not None:
        rec.timeline_hint = _clean_opt(payload.timeline_hint)

    if payload.services is not None:
        s = payload.services

        if s.python_hosting is not None:
            p = s.python_hosting
            rec.request_python_hosting = bool(p.requested)
            rec.python_hosting_domain = _clean_opt(p.domain)
            rec.python_hosting_requirements = _clean_opt(p.requirements)

        if s.php_hosting is not None:
            p = s.php_hosting
            rec.request_php_hosting = bool(p.requested)
            rec.php_hosting_domain = _clean_opt(p.domain)
            rec.php_hosting_requirements = _clean_opt(p.requirements)

        if s.secondary_dns is not None:
            p = s.secondary_dns
            rec.request_secondary_dns = bool(p.requested)
            rec.secondary_dns_zones = _clean_opt(p.zones)
            rec.secondary_dns_requirements = _clean_opt(p.requirements)

        if s.mail is not None:
            p = s.mail
            rec.request_mail = bool(p.requested)
            rec.mail_domain = _clean_opt(p.domain)
            rec.mail_requirements = _clean_opt(p.requirements)

        if s.other is not None:
            p = s.other
            rec.request_other = bool(p.requested)
            rec.other_requirements = _clean_opt(p.requirements)

    db.add(rec)
    db.commit()
    db.refresh(rec)
    if admin_user is not None:
        log_audit_event(
            event_type="admin_action",
            db=db,
            user_id=getattr(admin_user, "no", None),
            status_code=200,
            detail={"action": "guest_request_update", "target_no": no},
        )

    return _to_detail(rec)


async def approve_guest_request(
    db: Session,
    no: int,
    approve_url: str | None,
    admin_user: Any,
) -> dict[str, Any]:
    rec = db.query(GuestServiceRequest).filter(GuestServiceRequest.no == no).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Request not found")

    if rec.status != "approved":
        if approve_url:
            try:
                validate_action_url(approve_url)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail="Invalid approval URL") from exc
        event = db.query(GuestServiceRequestEvent).filter(
            GuestServiceRequestEvent.request_no == rec.no,
            GuestServiceRequestEvent.event_type == "submitted",
        ).order_by(GuestServiceRequestEvent.no.asc()).first()
        language = submitted_mail_language(event.payload_json if event else None)
        rec.status = "approved"
        db.add(rec)
        db.commit()
        db.refresh(rec)
        log_audit_event(
            event_type="admin_action",
            db=db,
            user_id=getattr(admin_user, "no", None),
            status_code=200,
            detail={"action": "guest_request_approve", "target_no": no},
        )

        html = guest_request_approved_email_html(
            rec, approve_url=approve_url or "", display_name=rec.requester_name or "",
            admin_user_id=(getattr(admin_user, "user_id", "") or "") if approve_url else "",
            language=language,
        )
        subject = mail_subject("guest_approved", language, rec.ticket_no)
        await send_email(to=rec.email, subject=subject, html=html)

    return _to_detail(rec)


def reject_guest_request(db: Session, no: int, admin_user: Any | None = None) -> dict[str, Any]:
    rec = db.query(GuestServiceRequest).filter(GuestServiceRequest.no == no).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Request not found")

    rec.status = "rejected"
    db.add(rec)
    db.commit()
    db.refresh(rec)
    log_audit_event(
        event_type="admin_action",
        db=db,
        user_id=getattr(admin_user, "no", None) if admin_user is not None else None,
        status_code=200,
        detail={"action": "guest_request_reject", "target_no": no},
    )

    return _to_detail(rec)
