# pylint: disable=protected-access,trailing-whitespace
"""
app.core.mailer Docstring
"""
import html as _html
import logging
import re
import ssl
from email.message import EmailMessage
from typing import Any

import aiosmtplib

from .settings import settings

logger = logging.getLogger("glitterkr.mailer")

def _get_setting(name: str, default: Any = None) -> Any:
    return getattr(settings, name, default)

def _to_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if v is None:
        return False
    if isinstance(v, (int, float)):
        return bool(v)
    s = str(v).strip().lower()
    return s in {"1", "true", "yes", "y", "on"}

def _esc(v: str | None) -> str:
    return _html.escape(v or "")

def _html_to_text(html: str) -> str:
    s = re.sub(r"(?is)<(script|style)\b.*?>.*?</\1>", "", html)
    s = re.sub(r"(?is)<br\s*/?>", "\n", s)
    s = re.sub(r"(?is)</p\s*>", "\n\n", s)
    s = re.sub(r"(?is)</h[1-6]\s*>", "\n\n", s)
    s = re.sub(r"(?is)<li\s*>", "- ", s)
    s = re.sub(r"(?is)</li\s*>", "\n", s)
    s = re.sub(r"(?is)<[^>]+>", "", s)
    s = _html.unescape(s)
    s = re.sub(r"[ \t]+\n", "\n", s)
    s = re.sub(r"\n{3,}", "\n\n", s)
    return s.strip()

async def send_email(
    to: str,
    subject: str,
    html: str,
    use_sender_account: bool = False,
) -> None:
    msg = EmailMessage()
    msg["From"] = f"{settings.MAIL_FROM_NAME} <{settings.MAIL_FROM}>"
    msg["To"] = to
    msg["Subject"] = subject

    reply_to = _get_setting("MAIL_REPLY_TO", "")
    if reply_to:
        msg["Reply-To"] = reply_to

    text = _html_to_text(html) or "HTML mail"
    msg.set_content(text, subtype="plain")
    msg.add_alternative(html, subtype="html")

    username = settings.MAIL_USERNAME
    password = settings.MAIL_PASSWORD
    if use_sender_account:
        username = settings.MAIL_SENDERNAME
        password = settings.MAIL_SENDERPASSWORD

    host = settings.MAIL_SERVER
    port = int(settings.MAIL_PORT)

    use_ssl = _to_bool(_get_setting("MAIL_USE_SSL", False)) or port == 465
    use_tls = _to_bool(_get_setting("MAIL_USE_TLS", True))
    require_tls = _to_bool(_get_setting("MAIL_REQUIRE_TLS", False))
    allow_invalid_cert = _to_bool(_get_setting("MAIL_ALLOW_INVALID_CERT", False))

    tls_active = False

    if allow_invalid_cert:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context()

    client = aiosmtplib.SMTP(
        hostname=host,
        port=port,
        use_tls=use_ssl,
        start_tls=False,
        tls_context=ctx,
        timeout=20,
    )

    phase = "init"
    try:
        phase = "connect"
        await client.connect()
        if use_ssl:
            tls_active = True

        phase = "ehlo"
        await client.ehlo()

        if require_tls and (not use_ssl) and (not use_tls):
            phase = "require_tls"
            raise RuntimeError("MAIL_REQUIRE_TLS is true but TLS is disabled")

        if (not use_ssl) and use_tls:
            phase = "starttls"
            await client.starttls(tls_context=ctx)

            tls_active = True

            phase = "ehlo_tls"
            await client.ehlo()
            
        if require_tls and (not tls_active):
            phase = "require_tls"
            raise RuntimeError("MAIL_REQUIRE_TLS is true but TLS is not active")

        phase = "login"
        await client.login(username, password)

        phase = "send_message"
        await client.send_message(msg)

        logger.info(
            "smtp_ok phase=%s to=%s subject=%s host=%s port=%s ssl=%s tls_active=%s starttls=%s allow_invalid_cert=%s",
            phase,
            to,
            subject,
            host,
            port,           
            use_ssl,
            tls_active,
            (not use_ssl) and use_tls,
            allow_invalid_cert,
        )

    except Exception as e:
        logger.exception(
            "smtp_fail phase=%s type=%s msg=%r to=%s subject=%s host=%s port=%s ssl=%s tls_active=%s starttls=%s allow_invalid_cert=%s",
            phase,
            type(e).__name__,
            e,
            to,
            subject,
            host,
            port,
            use_ssl,
            tls_active,
            (not use_ssl) and use_tls,
            allow_invalid_cert,
        )

        raise
    finally:
        try:
            await client.quit()
        except Exception:
            pass


def verification_email_html(verify_url: str, email: str) -> str:
    esc_email = _esc(email)
    esc_url = _esc(verify_url)
    return f"""<!doctype html>
<html lang="en">
  <body>
    <h2>Access 💫Glitter.kr - Email verification</h2>
    <p><b>{esc_email}</b> You have attempted to authenticate by address.</p>
    <p>Please click the button below to authenticate and use it. - 💫glitter</p>
    <p><a href="{esc_url}">Continue</a></p>
    <p>If you did not request this email, you can ignore it.</p>
    <hr>
    <p>© 2025 glitter.im | Exif Sorter</p>
  </body>
</html>
"""


def password_reset_email_html(reset_url: str, email: str) -> str:
    esc_email = _esc(email)
    esc_url = _esc(reset_url)
    return f"""<!doctype html>
<html lang="en">
  <body>
    <h2>Reset your glitter.kr password</h2>
    <p>A password reset was requested for <b>{esc_email}</b>.</p>
    <p><a href="{esc_url}">Reset password</a></p>
    <p>{esc_url}</p>
    <p>This link expires in one hour and can be used only once.</p>
    <p>If you did not request this email, you can ignore it. Your password has not changed.</p>
  </body>
</html>
"""


def temp_access_email_html(verify_url: str, email: str) -> str:
    esc_email = _esc(email)
    esc_url = _esc(verify_url)
    return f"""<!doctype html>
<html lang="en">
  <body>
    <h2>Access 💫Glitter.kr</h2>
    <p><b>{esc_email}</b></p>
    <p>Click the button below to access the page you requested. - 💫Glitter</p>
    <p><a href="{esc_url}">Continue</a></p>
    <p>Token expires in 30 minutes</p>
  </body>
</html>
"""


def guest_request_submitted_email_html(ticket_no: str, email: str) -> str:
    t = _esc(ticket_no)
    e = _esc(email)
    return f"""<!doctype html>
<html lang="en">
  <body>
    <h2>Request submitted</h2>
    <p>Your request has been received.</p>
    <p>Please keep the ticket number below.</p>
    <p><b>Ticket number</b>: {t}</p>
    <p>This request was submitted by: {e}</p>
  </body>
</html>
"""


def guest_request_approved_email_html(
    req=None,
    *,
    approve_url: str = "",
    display_name: str = "",
    admin_user_id: str = "",
) -> str:
    def yn(value) -> str:
        return "Yes" if bool(value) else "No"

    ticket = _esc(getattr(req, "ticket_no", ""))
    email = _esc(getattr(req, "email", ""))
    name_from_req = getattr(req, "requester_name", "") if req is not None else ""
    name = _esc(display_name or name_from_req)
    overview = _esc(getattr(req, "overview", ""))
    budget = _esc(getattr(req, "budget_hint", ""))
    timeline = _esc(getattr(req, "timeline_hint", ""))

    py_flag = getattr(req, "request_python_hosting", 0)
    py_domain = _esc(getattr(req, "python_hosting_domain", ""))
    py_req = _esc(getattr(req, "python_hosting_requirements", ""))

    php_flag = getattr(req, "request_php_hosting", 0)
    php_domain = _esc(getattr(req, "php_hosting_domain", ""))
    php_req = _esc(getattr(req, "php_hosting_requirements", ""))

    dns_flag = getattr(req, "request_secondary_dns", 0)
    dns_zones = _esc(getattr(req, "secondary_dns_zones", ""))
    dns_req = _esc(getattr(req, "secondary_dns_requirements", ""))

    mail_flag = getattr(req, "request_mail", 0)
    mail_domain = _esc(getattr(req, "mail_domain", ""))
    mail_req = _esc(getattr(req, "mail_requirements", ""))

    other_flag = getattr(req, "request_other", 0)
    other_req = _esc(getattr(req, "other_requirements", ""))

    url = _esc(approve_url)
    admin_id = _esc(admin_user_id)

    approve_block = ""
    if url:
        approve_block = f"""
    <h2>Next step</h2>
    <p><a href="{url}">Open approval page</a></p>
"""

    admin_block = ""
    if admin_id:
        admin_block = f"""
    <p>Approved by: {admin_id}</p>
"""

    return f"""<!doctype html>
<html lang="en">
  <body>
    <h1>Guest request approved · glitter</h1>
    <p>The following guest service request has been approved. Please review the confirmed details below.</p>

    {approve_block}

    <h2>Request summary</h2>
    <table>
      <tr><td>Ticket</td><td>{ticket}</td></tr>
      <tr><td>Email</td><td>{email}</td></tr>
      <tr><td>Name</td><td>{name}</td></tr>
      <tr><td>Overview</td><td>{overview}</td></tr>
      <tr><td>Budget</td><td>{budget}</td></tr>
      <tr><td>Timeline</td><td>{timeline}</td></tr>
    </table>

    <h2>Service details</h2>

    <h3>Python hosting</h3>
    <table>
      <tr><td>Requested</td><td>{yn(py_flag)}</td></tr>
      <tr><td>Domain</td><td>{py_domain}</td></tr>
      <tr><td>Notes</td><td>{py_req}</td></tr>
    </table>

    <h3>PHP hosting</h3>
    <table>
      <tr><td>Requested</td><td>{yn(php_flag)}</td></tr>
      <tr><td>Domain</td><td>{php_domain}</td></tr>
      <tr><td>Notes</td><td>{php_req}</td></tr>
    </table>

    <h3>Secondary DNS</h3>
    <table>
      <tr><td>Requested</td><td>{yn(dns_flag)}</td></tr>
      <tr><td>Zones</td><td>{dns_zones}</td></tr>
      <tr><td>Notes</td><td>{dns_req}</td></tr>
    </table>

    <h3>Mail service</h3>
    <table>
      <tr><td>Requested</td><td>{yn(mail_flag)}</td></tr>
      <tr><td>Domain</td><td>{mail_domain}</td></tr>
      <tr><td>Notes</td><td>{mail_req}</td></tr>
    </table>

    <h3>Other requests</h3>
    <table>
      <tr><td>Requested</td><td>{yn(other_flag)}</td></tr>
      <tr><td>Details</td><td>{other_req}</td></tr>
    </table>

    {admin_block}

    <p>If any information above needs correction, please reply to this email so that we can adjust the plan.</p>
  </body>
</html>
"""


def vlog_message_email_html(message: str, meta: dict) -> str:
    msg = _esc(message)
    ip = _esc(meta.get("ip", ""))
    ua = _esc(meta.get("user_agent", ""))
    referer = _esc(meta.get("referer", ""))
    path = _esc(meta.get("path", ""))
    ts = _esc(meta.get("timestamp", ""))

    return f"""<!doctype html>
<html lang="en">
  <body>
    <h2>New message from Vlog contact form</h2>
    <p><b>Message</b></p>
    <pre>{msg}</pre>
    <hr>
    <p><b>Meta</b></p>
    <ul>
      <li>Time: {ts}</li>
      <li>IP: {ip}</li>
      <li>Path: {path}</li>
      <li>Referer: {referer}</li>
      <li>User-Agent: {ua}</li>
    </ul>
  </body>
</html>
"""
