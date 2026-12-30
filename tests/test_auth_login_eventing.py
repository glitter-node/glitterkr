# pylint: disable=too-many-instance-attributes
import os
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("SECRET_KEY", "s" * 32)
os.environ.setdefault("AUTH_SECRET_KEY", "a" * 32)
os.environ.setdefault("DATABASE_URL", "mysql+pymysql://user:pass@localhost/db")
os.environ.setdefault("BRIDGE_KEYRING_JSON", '{"k1":"bridge-secret"}')
os.environ.setdefault("BRIDGE_ACTIVE_KID", "k1")
os.environ.setdefault("BASE_URL", "https://example.com")
os.environ.setdefault("GKR_LOAD_DOTENV", "0")

from app.api import auth  # pylint: disable=wrong-import-position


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
        self.is_admin = False
        self.is_superadmin = False
        self.display_name = "Admin"
        self.avatar_image = None
        self.avatar_icon = None
        self.last_login_at = None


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


class AuthLoginEventingTests(unittest.TestCase):
    def test_login_success_emits_standard_event(self):
        db = _LoginDb(_User())
        captured = []
        client = _build_client(db)
        with (
            patch.object(auth, "enforce", new=AsyncMock(return_value=None)),
            patch.object(auth, "enqueue_event", side_effect=captured.append),
        ):
            response = client.post(
                "/auth/login",
                json={"email": "admin@example.com", "password": "valid-password"},
                headers={
                    "x-request-id": "rid-1",
                    "x-trace-id": "tid-1",
                    "user-agent": "ua-test",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(len(captured), 1)
        event = captured[0]
        self.assertEqual(event.action, "auth.login_succeeded")
        self.assertEqual(event.object_type, "user")
        self.assertEqual(event.object_id, "1")
        self.assertEqual(event.actor, "admin")
        self.assertEqual(event.request_id, "rid-1")
        self.assertEqual(event.trace_id, "tid-1")
        self.assertEqual(event.ua, "ua-test")
        self.assertEqual(event.ip, "testclient")

    def test_login_failure_emits_standard_event(self):
        db = _LoginDb(None)
        captured = []
        client = _build_client(db)
        with (
            patch.object(auth, "enforce", new=AsyncMock(return_value=None)),
            patch.object(auth, "enqueue_event", side_effect=captured.append),
        ):
            response = client.post(
                "/auth/login",
                json={"email": "missing@example.com", "password": "valid-password"},
                headers={
                    "x-correlation-id": "rid-2",
                    "traceparent": "tp-2",
                    "user-agent": "ua-test-2",
                },
            )

        self.assertEqual(response.status_code, 401)
        self.assertGreaterEqual(len(captured), 1)
        event = captured[0]
        self.assertEqual(event.action, "auth.login_failed")
        self.assertEqual(event.object_type, "auth")
        self.assertEqual(event.object_id, "login")
        self.assertEqual(event.actor, "anonymous")
        self.assertEqual(event.request_id, "rid-2")
        self.assertEqual(event.trace_id, "tp-2")
        self.assertEqual(event.ua, "ua-test-2")
        self.assertEqual(event.ip, "testclient")
        self.assertEqual(event.payload_json.get("result"), "fail")


if __name__ == "__main__":
    unittest.main()
