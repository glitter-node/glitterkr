import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from app.core import routers
from app.core.block_candidates import (
    EVENT_TYPES_STABLE,
    compute_block_candidates,
    expire_old_candidates,
    update_open_candidate_priority,
)
from app.core.models import AuditBlockCandidate, AuditDigest5m


def _make_request(path: str = "/admin/audit/block-candidates/1/approve") -> Request:
    async def _receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 443),
    }
    return Request(scope, _receive)


class _AdminUser:
    no = 77


class BlockCandidatesTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
        AuditDigest5m.__table__.create(self.engine)
        AuditBlockCandidate.__table__.create(self.engine)
        self.session_factory = sessionmaker(bind=self.engine, autoflush=False, autocommit=False, future=True)

    def tearDown(self):
        self.engine.dispose()

    def test_compute_candidates_creates_open_candidate(self):
        now = datetime(2026, 2, 18, 12, 0, 0)
        with self.session_factory() as db:
            db.add_all(
                [
                    AuditDigest5m(
                        bucket_start=now - timedelta(minutes=10),
                        event_type="media_signature_invalid",
                        ip_key="203.0.113.9",
                        user_id_key=0,
                        path_key="",
                        ip="203.0.113.9",
                        user_id=None,
                        path=None,
                        count=8,
                        last_seen_at=now - timedelta(minutes=5),
                    ),
                    AuditDigest5m(
                        bucket_start=now - timedelta(minutes=5),
                        event_type="sensitive_path_blocked",
                        ip_key="203.0.113.9",
                        user_id_key=0,
                        path_key="",
                        ip="203.0.113.9",
                        user_id=None,
                        path=None,
                        count=3,
                        last_seen_at=now,
                    ),
                ]
            )
            db.commit()
            changed = compute_block_candidates(db, now=now, threshold=30, windows=(600,))
            self.assertEqual(changed, 1)
            row = db.execute(
                select(AuditBlockCandidate).where(AuditBlockCandidate.ip_key == "203.0.113.9")
            ).scalar_one()
            self.assertEqual(row.status, "open")
            self.assertEqual(row.score, 30)
            self.assertEqual(row.hit_count, 11)
            self.assertEqual(row.window_seconds, 600)
            self.assertEqual(row.event_types, EVENT_TYPES_STABLE)
            self.assertEqual(row.priority, 0)

    def test_compute_candidates_sets_high_priority_when_score_is_100_or_more(self):
        now = datetime(2026, 2, 18, 12, 0, 0)
        with self.session_factory() as db:
            db.add_all(
                [
                    AuditDigest5m(
                        bucket_start=now - timedelta(minutes=10),
                        event_type="media_signature_invalid",
                        ip_key="203.0.113.20",
                        user_id_key=0,
                        path_key="",
                        ip="203.0.113.20",
                        user_id=None,
                        path=None,
                        count=34,
                        last_seen_at=now - timedelta(minutes=5),
                    ),
                    AuditDigest5m(
                        bucket_start=now - timedelta(minutes=5),
                        event_type="login_fail",
                        ip_key="203.0.113.20",
                        user_id_key=0,
                        path_key="",
                        ip="203.0.113.20",
                        user_id=None,
                        path=None,
                        count=2,
                        last_seen_at=now,
                    ),
                ]
            )
            db.commit()
            changed = compute_block_candidates(db, now=now, threshold=30, windows=(600,))
            self.assertEqual(changed, 1)
            row = db.execute(
                select(AuditBlockCandidate).where(AuditBlockCandidate.ip_key == "203.0.113.20")
            ).scalar_one()
            self.assertEqual(row.score, 104)
            self.assertEqual(row.priority, 1)

    def test_priority_update_touches_only_open_rows(self):
        now = datetime(2026, 2, 18, 12, 0, 0)
        with self.session_factory() as db:
            db.add_all(
                [
                    AuditBlockCandidate(
                        ip_key="203.0.113.30",
                        window_seconds=600,
                        event_types=EVENT_TYPES_STABLE,
                        hit_count=10,
                        first_seen_at=now - timedelta(minutes=10),
                        last_seen_at=now,
                        score=120,
                        priority=0,
                        status="open",
                        rule_key="203.0.113.30|600|" + EVENT_TYPES_STABLE,
                    ),
                    AuditBlockCandidate(
                        ip_key="203.0.113.31",
                        window_seconds=600,
                        event_types=EVENT_TYPES_STABLE,
                        hit_count=10,
                        first_seen_at=now - timedelta(minutes=10),
                        last_seen_at=now,
                        score=120,
                        priority=0,
                        status="approved",
                        rule_key="203.0.113.31|600|" + EVENT_TYPES_STABLE,
                    ),
                    AuditBlockCandidate(
                        ip_key="203.0.113.32",
                        window_seconds=600,
                        event_types=EVENT_TYPES_STABLE,
                        hit_count=10,
                        first_seen_at=now - timedelta(minutes=10),
                        last_seen_at=now,
                        score=120,
                        priority=0,
                        status="rejected",
                        rule_key="203.0.113.32|600|" + EVENT_TYPES_STABLE,
                    ),
                    AuditBlockCandidate(
                        ip_key="203.0.113.33",
                        window_seconds=600,
                        event_types=EVENT_TYPES_STABLE,
                        hit_count=10,
                        first_seen_at=now - timedelta(minutes=10),
                        last_seen_at=now,
                        score=120,
                        priority=0,
                        status="expired",
                        rule_key="203.0.113.33|600|" + EVENT_TYPES_STABLE,
                    ),
                ]
            )
            db.commit()
            update_open_candidate_priority(db)
            rows = db.execute(select(AuditBlockCandidate)).scalars().all()
            by_ip = {row.ip_key: row for row in rows}
            self.assertEqual(by_ip["203.0.113.30"].priority, 1)
            self.assertEqual(by_ip["203.0.113.31"].priority, 0)
            self.assertEqual(by_ip["203.0.113.32"].priority, 0)
            self.assertEqual(by_ip["203.0.113.33"].priority, 0)

    def test_expire_candidates_marks_old_open_rows(self):
        now = datetime(2026, 2, 18, 12, 0, 0)
        with self.session_factory() as db:
            db.add(
                AuditBlockCandidate(
                    ip_key="203.0.113.10",
                    window_seconds=600,
                    event_types=EVENT_TYPES_STABLE,
                    hit_count=40,
                    first_seen_at=now - timedelta(hours=30),
                    last_seen_at=now - timedelta(hours=25),
                    score=99,
                    status="open",
                    rule_key="203.0.113.10|600|" + EVENT_TYPES_STABLE,
                )
            )
            db.commit()
            expired = expire_old_candidates(db, now=now, expire_hours=24)
            self.assertEqual(expired, 1)
            row = db.execute(select(AuditBlockCandidate)).scalar_one()
            self.assertEqual(row.status, "expired")
            self.assertEqual(row.note, "expired_by_policy")
            self.assertIsNotNone(row.decided_at)

    async def test_approve_endpoint_marks_candidate_and_writes_block_storage(self):
        now = datetime(2026, 2, 18, 12, 0, 0)
        with self.session_factory() as db:
            candidate = AuditBlockCandidate(
                ip_key="198.51.100.7",
                window_seconds=600,
                event_types=EVENT_TYPES_STABLE,
                hit_count=12,
                first_seen_at=now - timedelta(minutes=10),
                last_seen_at=now,
                score=35,
                status="open",
                rule_key="198.51.100.7|600|" + EVENT_TYPES_STABLE,
            )
            db.add(candidate)
            db.commit()
            db.refresh(candidate)
            req = _make_request(f"/admin/audit/block-candidates/{candidate.id}/approve")
            with patch("app.core.block_candidates.add_ip_to_blocked_storage", return_value=True) as add_mock:
                response = await routers.admin_block_candidate_approve(
                    candidate_id=int(candidate.id),
                    request=req,
                    db=db,
                    admin_user=_AdminUser(),
                )
            self.assertEqual(response.status_code, 303)
            self.assertIn("msg=approved", response.headers.get("location") or "")
            add_mock.assert_called_once_with("198.51.100.7")
            updated = db.get(AuditBlockCandidate, candidate.id)
            self.assertEqual(updated.status, "approved")
            self.assertEqual(updated.decided_by_user_id, 77)
            self.assertIsNotNone(updated.decided_at)


if __name__ == "__main__":
    unittest.main()
