import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "s" * 32)
os.environ.setdefault("AUTH_SECRET_KEY", "a" * 32)
os.environ.setdefault("DATABASE_URL", "mysql+pymysql://user:pass@localhost/db")
os.environ.setdefault("BRIDGE_KEYRING_JSON", '{"k1":"bridge-secret"}')
os.environ.setdefault("BRIDGE_ACTIVE_KID", "k1")
os.environ.setdefault("BASE_URL", "https://example.com")
os.environ.setdefault("GKR_LOAD_DOTENV", "0")

import jwt

from app.core.auth import temp_access, tokens
from app.core.auth.env import SECRET_KEY
from app.core.auth.types import ALGORITHM, TEMP_COOKIE_TOKEN_TYPE


class JwtSecurityTests(unittest.TestCase):
    def test_access_token_round_trip(self):
        token = tokens.create_access_token("123")
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        self.assertEqual(payload["sub"], "123")
        self.assertGreater(payload["exp"], payload["iat"])

    def test_expired_token_rejected(self):
        now = datetime.now(timezone.utc)
        payload = {
            "sub": "123",
            "iat": int((now - timedelta(hours=2)).timestamp()),
            "exp": int((now - timedelta(hours=1)).timestamp()),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        with self.assertRaises(Exception):
            jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

    def test_modified_signature_rejected(self):
        token = tokens.create_access_token("123")
        parts = token.split(".")
        signature = parts[2]
        replacement = "A" if signature[0] != "A" else "B"
        parts[2] = replacement + signature[1:]
        modified = ".".join(parts)
        with self.assertRaises(Exception):
            jwt.decode(modified, SECRET_KEY, algorithms=[ALGORITHM])

    def test_wrong_algorithm_rejected(self):
        token = jwt.encode({"sub": "123"}, SECRET_KEY, algorithm="HS384")
        with self.assertRaises(Exception):
            jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

    def test_temp_cookie_scope(self):
        now = datetime.now(timezone.utc)
        payload = {
            "typ": TEMP_COOKIE_TOKEN_TYPE,
            "sub": "user@example.com",
            "path": "/private",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=30)).timestamp()),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        with patch.dict(os.environ, {"TEMP_ACCESS_SCOPE_MODE": "prefix", "TEMP_ACCESS_ALLOWED_PREFIXES": "/private"}):
            self.assertTrue(temp_access.has_temp_access(token, "/private/document"))
            self.assertFalse(temp_access.has_temp_access(token, "/admin"))
            self.assertFalse(temp_access.has_temp_access(token, "/private-other"))

    def test_temp_cookie_expired(self):
        now = datetime.now(timezone.utc)
        payload = {
            "typ": TEMP_COOKIE_TOKEN_TYPE,
            "sub": "user@example.com",
            "path": "/private",
            "iat": int((now - timedelta(hours=2)).timestamp()),
            "exp": int((now - timedelta(hours=1)).timestamp()),
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        self.assertFalse(temp_access.has_temp_access(token, "/private"))


if __name__ == "__main__":
    unittest.main()
