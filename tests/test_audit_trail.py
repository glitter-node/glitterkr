import os
import time
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from fastapi import Response
from starlette.requests import Request

os.environ.setdefault("SECRET_KEY", "s" * 32)
os.environ.setdefault("AUTH_SECRET_KEY", "a" * 32)
os.environ.setdefault("DATABASE_URL", "mysql+pymysql://user:pass@localhost/db")
os.environ.setdefault("BRIDGE_KEYRING_JSON", '{"k1":"bridge-secret"}')
os.environ.setdefault("BRIDGE_ACTIVE_KID", "k1")
os.environ.setdefault("BASE_URL", "https://example.com")
os.environ.setdefault("GKR_LOAD_DOTENV", "0")

from app.api import auth
from app.core.security.blocked import decide_block, decide_media_block


def _make_request(path: str, method: str = "POST") -> Request:
    async def _receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": [(b"user-agent", b"test-agent")],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 443),
    }
    return Request(scope, _receive)


class _ScalarResult:
    def __init__(self, value):
        self._value = value

    def scalar_one_or_none(self):
        return self._value


class _LoginDb:
    def __init__(self, user):
        self._user = user

    def execute(self, _stmt):
        return _ScalarResult(self._user)

    def add(self, _obj):
        return None

    def commit(self):
        return None


class _User:
    def __init__(self):
        self.no = 1
        self.user_id = "admin"
        self.user_email = "admin@example.com"
        self.password_hash = auth.hash_password("valid-password")
        self.is_active = True
        self.is_verified = True
        self.is_admin = True
        self.is_superadmin = False
        self.display_name = "Admin"
        self.avatar_image = None
        self.avatar_icon = None
        self.last_login_at = None


class AuditTrailTests(unittest.IsolatedAsyncioTestCase):
    async def test_login_success_calls_login_success_audit(self):
        request = _make_request("/auth/login", method="POST")
        response = Response()
        payload = auth.LoginRequest(email="admin@example.com", password="valid-password")
        db = _LoginDb(_User())

        with patch.object(auth, "log_audit_event") as log_mock:
            await auth.login(payload, request, response, db)

        event_types = [call.kwargs.get("event_type") for call in log_mock.call_args_list]
        self.assertIn("login_success", event_types)

    async def test_login_fail_calls_login_fail_audit(self):
        request = _make_request("/auth/login", method="POST")
        response = Response()
        payload = auth.LoginRequest(email="missing@example.com", password="valid-password")
        db = _LoginDb(None)

        with patch.object(auth, "log_audit_event") as log_mock:
            with self.assertRaises(HTTPException):
                await auth.login(payload, request, response, db)

        event_types = [call.kwargs.get("event_type") for call in log_mock.call_args_list]
        self.assertIn("login_fail", event_types)

    def test_sensitive_path_block_calls_audit(self):
        request = _make_request("/data/config/_conf_.py", method="GET")
        with patch("app.core.security.blocked.log_audit_event") as log_mock:
            decision = decide_block(request=request, route_name="deny_sensitive_paths")
        self.assertTrue(decision.blocked)
        event_types = [call.kwargs.get("event_type") for call in log_mock.call_args_list]
        self.assertIn("sensitive_path_blocked", event_types)

    def test_invalid_media_signature_calls_audit(self):
        with patch.dict(os.environ, {"MEDIA_LINK_SECRET": "media-secret"}, clear=False):
            exp = int(time.time()) + 300
            query = f"exp={exp}&sig=invalidsig".encode("utf-8")
            scope = {
                "type": "http",
                "http_version": "1.1",
                "method": "GET",
                "scheme": "https",
                "path": "/data/Media/video/test.mp4",
                "raw_path": b"/data/Media/video/test.mp4",
                "query_string": query,
                "headers": [(b"user-agent", b"test-agent")],
                "client": ("127.0.0.1", 12345),
                "server": ("testserver", 443),
            }
            with patch("app.core.security.blocked.log_audit_event") as log_mock:
                _ = decide_media_block(scope=scope)
        event_types = [call.kwargs.get("event_type") for call in log_mock.call_args_list]
        self.assertIn("media_signature_invalid", event_types)


if __name__ == "__main__":
    unittest.main()
