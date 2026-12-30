from __future__ import annotations

import json
import re
import html
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from .localization import DEFAULT_LANGUAGE, LOCALES, catalog, explicit_language, select_locale

_ROOT = Path(__file__).resolve().parent
_TEMPLATES = Environment(loader=FileSystemLoader(_ROOT / "mail_templates"),
                         autoescape=select_autoescape(("html",)), undefined=StrictUndefined,
                         trim_blocks=True, lstrip_blocks=True)
OPERATOR_LANGUAGE = "ko"


def mail_language(request):
    return select_locale(request).language


def normalize_language(language):
    return (explicit_language(language) or DEFAULT_LANGUAGE) if isinstance(language, str) else DEFAULT_LANGUAGE


@lru_cache(maxsize=1)
def mail_catalogs():
    with (_ROOT / "mail_messages.json").open(encoding="utf-8") as source:
        messages = json.load(source)
    if set(messages) != set(LOCALES):
        raise ValueError("Mail catalog locale mismatch")
    keys = set(messages[DEFAULT_LANGUAGE])
    if any(set(entries) != keys or any(not isinstance(value, str) or not value.strip() for value in entries.values())
           for entries in messages.values()):
        raise ValueError("Mail catalog key mismatch")
    return messages


def _translate(language, key):
    language = normalize_language(language)
    messages = mail_catalogs()[language]
    if key in messages:
        return messages[key]
    return catalog(language)[key]


def mail_subject(kind, language="en", ticket_no=""):
    keys = {"verification": "verify_title", "password_reset": "reset_title",
            "temporary_access": "temp_title", "guest_submitted": "Request submitted",
            "guest_approved": "approved_title", "vlog_message": "vlog_title"}
    title = _translate(language, keys[kind])
    if kind == "guest_approved" and ticket_no:
        title += " · " + str(ticket_no)
    return title


def submitted_mail_language(payload):
    try:
        data = json.loads(payload or "{}")
    except (TypeError, ValueError):
        return DEFAULT_LANGUAGE
    return normalize_language(data.get("mail_language")) if isinstance(data, dict) else DEFAULT_LANGUAGE


def validate_action_url(url):
    if not isinstance(url, str) or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise ValueError("Invalid mail action URL")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid mail action URL")
    return url


def _render(language, kind, *, intro="", rows=(), action=None, section_title="", sections=(),
            message="", notices=()):
    language = normalize_language(language)
    return _TEMPLATES.get_template("message.html").render(
        language=language, title=mail_subject(kind, language), intro=intro, rows=rows,
        action=action, fallback=_translate(language, "fallback"), section_title=section_title,
        sections=sections, message=message, message_label=_translate(language, "message"),
        notices=notices,
    )


def _access(kind, url, email, language, intro, action, notices):
    t = lambda key: _translate(language, key)
    return _render(language, kind, intro=t(intro), rows=[(t("Email"), email)],
                   action=(t(action), validate_action_url(url)), notices=[t(key) for key in notices])


def verification_email_html(verify_url, email, *, language="en"):
    return _access("verification", verify_url, email, language, "verify_body", "Continue", ["ignore"])


def password_reset_email_html(reset_url, email, *, language="en"):
    return _access("password_reset", reset_url, email, language, "reset_body", "Reset password",
                   ["reset_expiry", "reset_ignore"])


def temp_access_email_html(verify_url, email, *, language="en"):
    return _access("temporary_access", verify_url, email, language, "temp_body", "Continue",
                   ["temp_expiry", "ignore"])


def guest_request_submitted_email_html(ticket_no, email, *, language="en"):
    t = lambda key: _translate(language, key)
    return _render(language, "guest_submitted", intro=t("submitted_body"),
                   rows=[(t("Ticket number"), ticket_no), (t("Email"), email)])


def guest_request_approved_email_html(req=None, *, approve_url="", display_name="", admin_user_id="", language="en"):
    t = lambda key: _translate(language, key)
    def val(name):
        return getattr(req, name, "") or ""
    rows = [(t("Ticket number"), val("ticket_no")), (t("Email"), val("email")),
            (t("Display name"), display_name or val("requester_name")), (t("Overview"), val("overview")),
            (t("Budget note (optional)"), val("budget_hint")), (t("Timeline note (optional)"), val("timeline_hint"))]
    if admin_user_id:
        rows.append((t("approved_by"), admin_user_id))
    sections = []
    for label, prefix, field in (
        ("Python hosting", "python_hosting", "domain"), ("PHP hosting", "php_hosting", "domain"),
        ("Secondary DNS", "secondary_dns", "zones"), ("mail_service", "mail", "domain"),
        ("Other requests", "other", ""),
    ):
        entries = [(t("Requested"), t("Yes" if val("request_" + prefix) else "No"))]
        if field:
            entries.append((t("Zones" if field == "zones" else "Domain"), val(prefix + "_" + field)))
        entries.append((t("Notes"), val(prefix + "_requirements")))
        sections.append((t(label), entries))
    action = (t("approval_action"), validate_action_url(approve_url)) if approve_url else None
    return _render(language, "guest_approved", intro=t("approved_body"), rows=rows, action=action,
                   section_title=t("service_details"), sections=sections, notices=[t("correction")])


def vlog_message_email_html(message, meta, *, language="en"):
    t = lambda key: _translate(language, key)
    entries = [(t("Time"), meta.get("timestamp", "")), ("IP", meta.get("ip", "")),
               (t("Path"), meta.get("path", "")), (t("referer"), meta.get("referer", "")),
               ("User-Agent", meta.get("user_agent", ""))]
    return _render(language, "vlog_message", message=message, sections=[(t("meta"), entries)])


def html_to_text(value):
    value = re.sub(r"(?is)<(head|script|style)\b.*?>.*?</\1>", "", value)
    value = re.sub(r"(?is)<br\s*/?>", "\n", value)
    value = re.sub(r"(?is)</(?:p|h[1-6]|table|div)\s*>", "\n\n", value)
    value = re.sub(r"(?is)</(?:th|td)\s*>", "  ", value)
    value = re.sub(r"(?is)</tr\s*>", "\n", value)
    value = re.sub(r"(?is)<li\s*>", "- ", value)
    value = re.sub(r"(?is)</li\s*>", "\n", value)
    value = html.unescape(re.sub(r"(?is)<[^>]+>", "", value))
    value = re.sub(r"[ \t]+\n", "\n", value)
    return re.sub(r"\n{3,}", "\n\n", value).strip()
