import unittest
from unittest.mock import patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from app.core import routers
from app.core.auth.public import require_admin_dep


class LoginRedirectAndAdminBoundaryTests(unittest.TestCase):
    def test_login_rejects_external_next(self):
        app = FastAPI()
        app.include_router(routers.router)
        client = TestClient(app)

        response = client.get("/login?next=https://evil.example/x", follow_redirects=False)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers.get("location"), "/login")

    def test_login_accepts_safe_relative_next(self):
        app = FastAPI()
        app.include_router(routers.router)
        with patch.object(routers, "get_current_user", side_effect=HTTPException(status_code=401, detail="Unauthorized")):
            client = TestClient(app)
            response = client.get("/login?next=/admin/console/users", follow_redirects=False)

        self.assertEqual(response.status_code, 200)
        self.assertIn('id="login-page"', response.text)
        self.assertIn('data-next="/admin/console/users"', response.text)

    def test_admin_console_users_requires_server_auth(self):
        app = FastAPI()
        app.include_router(routers.router)

        def _deny_admin():
            raise HTTPException(status_code=401, detail="Unauthorized")

        app.dependency_overrides[require_admin_dep] = _deny_admin
        client = TestClient(app)

        response = client.get("/admin/console/users", follow_redirects=False)

        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
