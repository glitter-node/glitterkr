import json
import unittest
from email.message import EmailMessage
from html.parser import HTMLParser
from types import SimpleNamespace
from unittest.mock import patch

from starlette.requests import Request

from app.core import mail_content as mail


class Markup(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class MailContentTests(unittest.TestCase):
    url = "https://example.com/reset?token=dummy&lang=ko"

    def test_all_languages_and_mail_types(self):
        messages = mail.mail_catalogs()
        for language in mail.LOCALES:
            with self.subTest(language=language):
                req = SimpleNamespace(ticket_no="T-123", email="test@example.com",
                                      overview="Example", request_python_hosting=True)
                cases = [
                    ("verification", mail.verification_email_html(self.url, req.email, language=language)),
                    ("password_reset", mail.password_reset_email_html(self.url, req.email, language=language)),
                    ("temporary_access", mail.temp_access_email_html(self.url, req.email, language=language)),
                    ("guest_submitted", mail.guest_request_submitted_email_html(req.ticket_no, req.email, language=language)),
                    ("guest_approved", mail.guest_request_approved_email_html(req, language=language)),
                    ("guest_approved", mail.guest_request_approved_email_html(req, approve_url=self.url, language=language)),
                    ("vlog_message", mail.vlog_message_email_html("Hello", {"ip": "192.0.2.1"}, language=language)),
                ]
                for kind, body in cases:
                    with self.subTest(kind=kind):
                        subject = mail.mail_subject(kind, language)
                        self.assertIn(subject, body)
                        tags = Markup(body).tags
                        self.assertIn(("html", {"lang": language}), tags)
                        self.assertTrue(any(tag == "h1" for tag, _ in tags))
                        self.assertFalse(any(tag in ("script", "iframe", "img", "link") or "style" in a
                                             or any(k.startswith("on") for k in a) for tag, a in tags))
                        self.assertNotIn("Exif Sorter", body)
                        plain = mail.html_to_text(body)
                        self.assertIn(subject, plain)
                        self.assertNotIn("font-family", plain)
                        if kind in ("verification", "password_reset", "temporary_access") or (kind == "guest_approved" and self.url.replace("&", "&amp;") in body):
                            self.assertIn(self.url, plain)
                            self.assertIn(("a", {"href": self.url}), tags)
                        message = EmailMessage()
                        message["Subject"] = subject
                        message.set_content(plain)
                        message.add_alternative(body, subtype="html")
                        self.assertEqual(message.get_content_type(), "multipart/alternative")
                        self.assertIn(subject, message.get_body(preferencelist=("plain",)).get_content())
                if language != "en":
                    self.assertNotEqual(messages[language]["reset_title"], messages["en"]["reset_title"])
                    self.assertNotEqual(messages[language]["reset_body"], messages["en"]["reset_body"])

    def test_escape_and_approval_url(self):
        injected = '<img src=x onerror="alert(1)"> &'
        for body in (mail.vlog_message_email_html(injected, {"referer": injected}),
                     mail.guest_request_approved_email_html(SimpleNamespace(overview=injected)),
                     mail.password_reset_email_html(self.url, injected)):
            self.assertNotIn(injected, body)
            self.assertFalse(any(tag == "img" for tag, _ in Markup(body).tags))
            self.assertIn(injected, mail.html_to_text(body))
        for url in ("javascript:alert(1)", "data:text/html,x", "//example.com", "https://user:pass@example.com", "https://example.com\n"):
            with self.assertRaises(ValueError):
                mail.validate_action_url(url)

    def test_language_selection_and_saved_event(self):
        def request(headers):
            return Request({"type": "http", "method": "POST", "path": "/", "headers": headers, "query_string": b""})
        with patch("app.core.localization.enabled", return_value=True):
            self.assertEqual(mail.mail_language(request([(b"accept-language", b"ko-KR")])), "ko")
            self.assertEqual(mail.mail_language(request([(b"accept-language", b"ko"), (b"cookie", b"gkr_locale=ja")])), "ja")
            self.assertEqual(mail.mail_language(request([(b"accept-language", b"xx")])), "en")
        for language in mail.LOCALES:
            self.assertEqual(mail.submitted_mail_language(json.dumps({"mail_language": language})), language)
        for payload in (None, "bad json", "[]", "{}", '{"mail_language":"xx"}', '{"mail_language":[]}'):
            self.assertEqual(mail.submitted_mail_language(payload), "en")

    def test_english_compatibility(self):
        self.assertEqual(mail.mail_subject("password_reset"), "Reset your password")
        self.assertIn("one hour", mail.password_reset_email_html(self.url, "test@example.com"))
        self.assertIn("30 minutes", mail.temp_access_email_html(self.url, "test@example.com"))
        self.assertEqual(mail.mail_subject("guest_approved", ticket_no="T-1"), "Guest request approved · T-1")
        self.assertIn('lang="en"', mail.password_reset_email_html(self.url, "test@example.com", language="invalid"))
        self.assertEqual(mail.OPERATOR_LANGUAGE, "ko")


if __name__ == "__main__":
    unittest.main()
