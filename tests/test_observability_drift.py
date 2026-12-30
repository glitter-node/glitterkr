import json
import os
import unittest
from unittest.mock import AsyncMock, patch

from starlette.requests import Request

os.environ.setdefault("BASE_URL", "https://example.com")

from app.api import observability
from fastapi.responses import JSONResponse


class ObservabilityDriftTests(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _loopback_request() -> Request:
        async def _receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/_ops/observability/exposure-model",
            "raw_path": b"/_ops/observability/exposure-model",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }
        return Request(scope, _receive)

    def test_open_port_baseline_ok_for_loopback_only_managed_ports(self):
        listeners = [
            {"proto": "tcp", "ip": "127.0.0.1", "port": 3306, "pid": "1", "process": "mariadbd"},
            {"proto": "tcp", "ip": "127.0.0.1", "port": 5432, "pid": "2", "process": "postgres"},
            {"proto": "tcp", "ip": "127.0.0.1", "port": 6379, "pid": "3", "process": "redis"},
            {"proto": "tcp", "ip": "::1", "port": 6379, "pid": "3", "process": "redis"},
            {"proto": "tcp", "ip": "127.0.0.1", "port": 8000, "pid": "4", "process": "python"},
        ]
        with patch.object(observability, "_collect_listeners", return_value=listeners):
            check = observability._check_open_ports()
        self.assertEqual(check["status"], "ok")
        self.assertIn("Managed ports are loopback-only", check["message"])

    def test_open_port_baseline_warning_for_non_loopback_binding(self):
        listeners = [
            {"proto": "tcp", "ip": "0.0.0.0", "port": 8000, "pid": "4", "process": "python"},
            {"proto": "tcp", "ip": "127.0.0.1", "port": 3306, "pid": "1", "process": "mariadbd"},
        ]
        with patch.object(observability, "_collect_listeners", return_value=listeners), patch.object(
            observability,
            "_detect_dsm_firewall_state",
            return_value=("enabled", "enabled"),
        ):
            check = observability._check_open_ports()
        self.assertEqual(check["status"], "warning")
        self.assertIn("8000", check["message"])
        self.assertIn("0.0.0.0", check["message"])

    def test_open_port_baseline_drift_only_with_escalation_evidence(self):
        listeners = [
            {"proto": "tcp", "ip": "0.0.0.0", "port": 6379, "pid": "3", "process": "redis"},
        ]
        with patch.object(observability, "_collect_listeners", return_value=listeners), patch.object(
            observability,
            "_detect_dsm_firewall_state",
            return_value=("disabled", "disabled"),
        ):
            check = observability._check_open_ports()
        self.assertEqual(check["status"], "drift")
        self.assertIn("firewall disabled", check["message"].lower())

    async def test_reverse_proxy_headers_ok_when_upstream_loopback_only(self):
        listeners = [
            {"proto": "tcp", "ip": "127.0.0.1", "port": 8000, "pid": "4", "process": "python"},
        ]
        with patch.object(observability, "_collect_listeners", return_value=listeners):
            check = await observability._check_proxy_headers("example.com")
        self.assertEqual(check["status"], "ok")
        self.assertIn("upstream is loopback-only", check["message"].lower())

    async def test_reverse_proxy_headers_warning_when_upstream_not_loopback_only(self):
        listeners = [
            {"proto": "tcp", "ip": "0.0.0.0", "port": 8000, "pid": "4", "process": "python"},
        ]
        with patch.object(observability, "_collect_listeners", return_value=listeners):
            check = await observability._check_proxy_headers("example.com")
        self.assertEqual(check["status"], "warning")
        self.assertIn("not loopback-only", check["message"].lower())

    async def test_internal_health_retry_drift_after_two_failures(self):
        with patch.object(
            observability,
            "_health_probe_once",
            new=AsyncMock(side_effect=[(False, "timeout"), (False, "timeout")]),
        ):
            check = await observability._check_internal_health()
        self.assertEqual(check["status"], "drift")

    async def test_internal_health_retry_warning_on_recovery(self):
        with patch.object(
            observability,
            "_health_probe_once",
            new=AsyncMock(side_effect=[(False, "timeout"), (True, "Health endpoint is healthy")]),
        ):
            check = await observability._check_internal_health()
        self.assertEqual(check["status"], "warning")
        self.assertIn("Recovered on retry", check["message"])

    async def test_exposure_model_ok_when_loopback_only(self):
        listeners = [
            {"proto": "tcp", "ip": "127.0.0.1", "port": 3306},
            {"proto": "tcp6", "ip": "::1", "port": 6379},
            {"proto": "tcp", "ip": "127.0.0.1", "port": 8000},
        ]
        with patch.object(observability, "_collect_listeners", return_value=listeners):
            payload = await observability.exposure_model(self._loopback_request())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["managed_ports"], [8000, 3306, 5432, 6379])
        self.assertTrue(payload["loopback_only"])
        self.assertEqual(len(payload["bindings"]), 3)

    async def test_exposure_model_warning_when_non_loopback_binding_detected(self):
        listeners = [
            {"proto": "tcp", "ip": "0.0.0.0", "port": 8000},
            {"proto": "tcp", "ip": "127.0.0.1", "port": 3306},
        ]
        with patch.object(observability, "_collect_listeners", return_value=listeners):
            payload = await observability.exposure_model(self._loopback_request())
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["loopback_only"])
        self.assertEqual(payload["bindings"][1]["ip"], "0.0.0.0")

    async def test_exposure_model_failure_contract(self):
        with patch.object(observability, "_collect_listeners", side_effect=RuntimeError("boom")):
            payload = await observability.exposure_model(self._loopback_request())
        self.assertIsInstance(payload, JSONResponse)
        self.assertEqual(payload.status_code, 500)
        body = json.loads(payload.body.decode("utf-8"))
        self.assertFalse(body["ok"])
        self.assertEqual(body["managed_ports"], [8000, 3306, 5432, 6379])
        self.assertEqual(body["bindings"], [])
        self.assertFalse(body["loopback_only"])
        self.assertIn("Exposure model failed", body["error"])


if __name__ == "__main__":
    unittest.main()
