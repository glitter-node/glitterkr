import logging
import ssl
from email.message import EmailMessage
from typing import Any

import aiosmtplib

from .mail_content import (
    guest_request_approved_email_html, guest_request_submitted_email_html,
    html_to_text as _html_to_text, password_reset_email_html, temp_access_email_html,
    verification_email_html, vlog_message_email_html,
)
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
