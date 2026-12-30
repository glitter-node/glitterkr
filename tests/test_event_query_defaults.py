# pylint: disable=protected-access
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import event_ingest


class _FakeScalarResult:
    def all(self):
        return []


class _FakeExecuteResult:
    def scalars(self):
        return _FakeScalarResult()


class _FakeDb:
    def __init__(self):
        self.statements = []

    def execute(self, stmt):
        self.statements.append(stmt)
        return _FakeExecuteResult()


class _FakeSessionFactory:
    def __init__(self, db):
        self._db = db

    def __call__(self):
        return self

    def __enter__(self):
        return self._db

    def __exit__(self, exc_type, exc, tb):
        return False


class _FrozenDatetime:
    @classmethod
    def now(cls, tz=None):
        current = datetime(2026, 2, 21, 12, 0, 0, tzinfo=timezone.utc)
        if tz is None:
            return current.replace(tzinfo=None)
        return current.astimezone(tz)


def _extract_time_bounds(stmt):
    ge_value = None
    le_value = None
    for criterion in stmt._where_criteria:
        left = str(getattr(criterion, "left", ""))
        right = getattr(criterion, "right", None)
        value = getattr(right, "value", None)
        if "event_log.occurred_at" not in left:
            continue
        op_name = getattr(getattr(criterion, "operator", None), "__name__", "")
        if op_name == "ge":
            ge_value = value
        if op_name == "le":
            le_value = value
    return ge_value, le_value


class EventQueryDefaultWindowTests(unittest.TestCase):
    def setUp(self):
        app = FastAPI()
        app.include_router(event_ingest.router)
        self.client = TestClient(app)

    def test_query_uses_default_60m_when_start_and_end_missing(self):
        fake_db = _FakeDb()
        session_local = _FakeSessionFactory(fake_db)
        expected_end = datetime(2026, 2, 21, 12, 0, 0, tzinfo=timezone.utc)
        expected_start = expected_end - timedelta(minutes=60)
        with (
            patch.object(event_ingest, "_require_loopback", return_value="127.0.0.1"),
            patch.object(event_ingest, "SessionLocal", session_local),
            patch.object(event_ingest, "_utc_now", return_value=_FrozenDatetime.now(timezone.utc)),
        ):
            response = self.client.get("/_ops/event/query")
        self.assertEqual(response.status_code, 200)
        stmt = fake_db.statements[0]
        start_value, end_value = _extract_time_bounds(stmt)
        self.assertEqual(start_value, expected_start)
        self.assertEqual(end_value, expected_end)

    def test_query_does_not_apply_default_minutes_when_start_provided(self):
        fake_db = _FakeDb()
        session_local = _FakeSessionFactory(fake_db)
        provided_start = datetime(2026, 2, 21, 10, 30, 0, tzinfo=timezone.utc)
        with (
            patch.object(event_ingest, "_require_loopback", return_value="127.0.0.1"),
            patch.object(event_ingest, "SessionLocal", session_local),
            patch.object(event_ingest, "_utc_now", return_value=_FrozenDatetime.now(timezone.utc)),
        ):
            response = self.client.get(
                "/_ops/event/query",
                params={"start": provided_start.isoformat(), "minutes": 15},
            )
        self.assertEqual(response.status_code, 200)
        stmt = fake_db.statements[0]
        start_value, end_value = _extract_time_bounds(stmt)
        self.assertEqual(start_value, provided_start)
        self.assertIsNone(end_value)

    def test_query_computes_start_from_end_when_only_end_provided(self):
        fake_db = _FakeDb()
        session_local = _FakeSessionFactory(fake_db)
        provided_end = datetime(2026, 2, 21, 11, 0, 0, tzinfo=timezone.utc)
        expected_start = provided_end - timedelta(minutes=30)
        with (
            patch.object(event_ingest, "_require_loopback", return_value="127.0.0.1"),
            patch.object(event_ingest, "SessionLocal", session_local),
            patch.object(event_ingest, "_utc_now", return_value=_FrozenDatetime.now(timezone.utc)),
        ):
            response = self.client.get(
                "/_ops/event/query",
                params={"end": provided_end.isoformat(), "minutes": 30},
            )
        self.assertEqual(response.status_code, 200)
        stmt = fake_db.statements[0]
        start_value, end_value = _extract_time_bounds(stmt)
        self.assertEqual(start_value, expected_start)
        self.assertEqual(end_value, provided_end)


if __name__ == "__main__":
    unittest.main()
