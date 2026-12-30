import os
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

os.environ.setdefault("SECRET_KEY", "s" * 32)
os.environ.setdefault("AUTH_SECRET_KEY", "a" * 32)
os.environ.setdefault("DATABASE_URL", "mysql+pymysql://user:pass@localhost/db")
os.environ.setdefault("BRIDGE_KEYRING_JSON", '{"k1":"bridge-secret"}')
os.environ.setdefault("BRIDGE_ACTIVE_KID", "k1")
os.environ.setdefault("BASE_URL", "https://example.com")
os.environ.setdefault("GKR_LOAD_DOTENV", "0")

from fastapi import Response
from starlette.requests import Request

from app.api import auth


def _build_request(path: str, query: dict[str, str], state: str = "st") -> Request:
    query_string = urlencode(query, doseq=False).encode("utf-8")

    async def _receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query_string,
        "headers": [(b"cookie", f"gkr_login_passkey_state={state}".encode("utf-8"))],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 443),
    }
    return Request(scope, _receive)


class PasskeySecurityTests(unittest.IsolatedAsyncioTestCase):
    async def test_finish_get_keeps_cookies_on_returned_response(self):
        ts = int(time.time())
        sig = auth._sign_sub("user@example.com", ts)
        request = _build_request(
            "/auth/passkey/finish",
            {
                "sub": "user@example.com",
                "ts": str(ts),
                "sig": sig,
                "state": "st",
                "next": "/profile",
            },
        )

        async def _fake_issue(_request, response, _email, _db):
            response.set_cookie("session", "ok", httponly=True)
            return "tok"

        with patch.object(auth, "_issue_passkey_session", new=_fake_issue):
            response = await auth.passkey_finish_get(request, Response(), db=None)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers.get("location"), "/profile")
        self.assertIn("session=ok", response.headers.get("set-cookie", ""))

    async def test_finish_post_uses_injected_response_for_cookies(self):
        ts = int(time.time())
        sig = auth._sign_sub("user@example.com", ts)
        request = _build_request(
            "/auth/passkey/finish",
            {
                "sub": "user@example.com",
                "ts": str(ts),
                "sig": sig,
                "state": "st",
            },
        )
        response = Response()

        async def _fake_issue(_request, resp, _email, _db):
            resp.set_cookie("session", "ok", httponly=True)
            return "tok"

        with patch.object(auth, "_issue_passkey_session", new=_fake_issue):
            payload = await auth.passkey_finish_post(request, response, db=None)

        self.assertEqual(payload, {"access_token": "tok"})
        self.assertIn("session=ok", response.headers.get("set-cookie", ""))

    def test_sanitize_next_url_allows_relative_paths(self):
        self.assertEqual(auth._sanitize_next_url("/works?x=1"), "/works?x=1")

    def test_sanitize_next_url_rejects_unsafe_values(self):
        bad = [
            "https://evil.test/x",
            "http://evil.test/x",
            "//evil.test/x",
            "/%2f%2fevil.test/x",
            "/..",
            "/a/../b",
            "/a\\b",
            "/a%2f..%2fetc",
            "/a\r\nb",
        ]
        for value in bad:
            self.assertEqual(auth._sanitize_next_url(value), "/profile")

    async def test_finish_get_blocks_external_redirect_target(self):
        ts = int(time.time())
        sig = auth._sign_sub("user@example.com", ts)
        request = _build_request(
            "/auth/passkey/finish",
            {
                "sub": "user@example.com",
                "ts": str(ts),
                "sig": sig,
                "state": "st",
                "next": "/%2f%2fevil.test/x",
            },
        )

        async def _fake_issue(_request, response, _email, _db):
            response.set_cookie("session", "ok", httponly=True)
            return "tok"

        with patch.object(auth, "_issue_passkey_session", new=_fake_issue):
            response = await auth.passkey_finish_get(request, Response(), db=None)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers.get("location"), "/profile")
        self.assertIn("session=ok", response.headers.get("set-cookie", ""))


if __name__ == "__main__":
    unittest.main()
