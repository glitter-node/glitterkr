import os
import unittest
from unittest.mock import AsyncMock, Mock, patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

os.environ.setdefault("SECRET_KEY", "s" * 32)
os.environ.setdefault("AUTH_SECRET_KEY", "a" * 32)
os.environ["DATABASE_URL"] = "mysql+pymysql://user:pass@localhost/db"
os.environ.setdefault("BRIDGE_KEYRING_JSON", '{"k1":"bridge-secret"}')
os.environ.setdefault("BRIDGE_ACTIVE_KID", "k1")
os.environ.setdefault("BASE_URL", "https://example.com")
os.environ.setdefault("GKR_LOAD_DOTENV", "0")

from app.api import auth


class _ScalarResult:
    def __init__(self, value):
        self._value = value

    def scalar_one_or_none(self):
        return self._value


class _ResetDb:
    def __init__(self, user):
        self.execute = Mock(return_value=_ScalarResult(user))
        self.add = Mock()
        self.commit = Mock()


class _User:
    def __init__(self, is_active):
        self.no = 17
        self.user_email = "member@example.com"
        self.is_active = is_active


def _build_client(db_instance):
    app = FastAPI()
    app.include_router(auth.router)

    def _override_db():
        return db_instance

    async def _skip_rate_limit():
        return None

    app.dependency_overrides[auth.get_db] = _override_db
    app.dependency_overrides[auth.public_post_rate_limit] = _skip_rate_limit
    return TestClient(app)


class PasswordResetEnumerationTests(unittest.TestCase):
    def setUp(self):
        for name, replacement in (
            ("enforce", AsyncMock()),
            ("send_email", AsyncMock()),
            ("create_verification_token", Mock(return_value="test-reset-token")),
            ("_base_url", Mock(return_value="https://example.com")),
        ):
            patcher = patch.object(auth, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def request_reset(self, user, email):
        db = _ResetDb(user)
        with _build_client(db) as client:
            response = client.post("/auth/password_reset_request", json={"email": email})
        return db, response

    def assert_generic(self, response):
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"ok": True})

    def assert_no_issue(self, db):
        auth.create_verification_token.assert_not_called()
        auth.send_email.assert_not_awaited()
        db.add.assert_not_called()
        db.commit.assert_not_called()

    def test_password_reset_request_unknown_email_returns_generic_ok(self):
        db, response = self.request_reset(None, "missing@example.com")
        self.assert_generic(response)
        self.assert_no_issue(db)

    def test_password_reset_request_inactive_user_returns_generic_ok(self):
        db, response = self.request_reset(_User(False), "member@example.com")
        self.assert_generic(response)
        self.assert_no_issue(db)

    def test_normalized_registered_active_member_only(self):
        db, response = self.request_reset(_User(True), "MEMBER@EXAMPLE.COM")
        self.assert_generic(response)
        db.execute.assert_called_once()
        stmt = db.execute.call_args.args[0]
        self.assertIn("member@example.com", stmt.compile().params.values())
        db.add.assert_called_once()
        db.commit.assert_called_once()
        token = db.add.call_args.args[0]
        self.assertEqual(token.user_no, 17)
        self.assertEqual(token.purpose, "reset")
        self.assertFalse(token.used)
        self.assertEqual(token.token_hash, auth.token_hash("test-reset-token"))
        self.assertNotEqual(token.token_hash, "test-reset-token")
        auth.create_verification_token.assert_called_once()
        auth.send_email.assert_awaited_once()
        mail = auth.send_email.call_args.kwargs
        self.assertEqual(mail["to"], "member@example.com")
        self.assertEqual(mail["subject"], "Reset your password")
        self.assertIn("https://example.com/reset-password?token=test-reset-token", mail["html"])
        self.assertIn("one hour", mail["html"])

    def test_password_reset_localized_mail_preserves_generic_response(self):
        with patch("app.core.localization.enabled", return_value=True):
            for user in (None, _User(False), _User(True)):
                auth.send_email.reset_mock()
                with _build_client(_ResetDb(user)) as client:
                    response = client.post(
                        "/auth/password_reset_request",
                        json={"email": "member@example.com"},
                        headers={"Accept-Language": "en", "Cookie": "gkr_locale=ko"},
                    )
                self.assert_generic(response)
                if user is not None and user.is_active:
                    auth.send_email.assert_awaited_once()
                    mail = auth.send_email.call_args.kwargs
                    self.assertEqual(mail["subject"], "비밀번호 재설정")
                    self.assertIn('lang="ko"', mail["html"])
                    self.assertIn("https://example.com/reset-password?token=test-reset-token", mail["html"])
                else:
                    auth.send_email.assert_not_awaited()

    def test_smtp_failure_does_not_expose_membership(self):
        auth.send_email.side_effect = RuntimeError("SMTP unavailable")
        db, response = self.request_reset(_User(True), "member@example.com")
        self.assert_generic(response)
        auth.send_email.assert_awaited_once()
        db.commit.assert_called_once()

    def test_rate_limit_precedes_member_lookup(self):
        auth.enforce.side_effect = HTTPException(429, "Too many requests")
        db, response = self.request_reset(_User(True), "member@example.com")
        self.assertEqual(response.status_code, 429)
        db.execute.assert_not_called()
        self.assert_no_issue(db)


if __name__ == "__main__":
    unittest.main()
