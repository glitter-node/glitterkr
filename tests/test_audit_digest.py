import unittest
from datetime import datetime

from app.core.audit_digest import build_digest_rows, build_timeline_buckets


class AuditDigestTests(unittest.TestCase):
    def test_build_digest_rows_groups_by_5m_and_keys(self):
        rows = [
            {
                "created_at": datetime(2026, 2, 17, 10, 1, 10),
                "event_type": "login_fail",
                "ip": "1.2.3.4",
                "user_id": 7,
                "path": "/auth/login",
            },
            {
                "created_at": datetime(2026, 2, 17, 10, 3, 5),
                "event_type": "login_fail",
                "ip": "1.2.3.4",
                "user_id": 7,
                "path": "/auth/login",
            },
            {
                "created_at": datetime(2026, 2, 17, 10, 6, 0),
                "event_type": "login_fail",
                "ip": "1.2.3.4",
                "user_id": 7,
                "path": "/auth/login",
            },
        ]
        digest_rows = build_digest_rows(rows)
        self.assertEqual(len(digest_rows), 2)
        first = digest_rows[0]
        second = digest_rows[1]
        self.assertEqual(first["bucket_start"], datetime(2026, 2, 17, 10, 0, 0))
        self.assertEqual(first["count"], 2)
        self.assertEqual(first["ip_key"], "1.2.3.4")
        self.assertEqual(first["user_id_key"], 7)
        self.assertEqual(first["path_key"], "/auth/login")
        self.assertEqual(second["bucket_start"], datetime(2026, 2, 17, 10, 5, 0))
        self.assertEqual(second["count"], 1)

    def test_timeline_buckets_aggregates_totals(self):
        now = datetime(2026, 2, 17, 10, 10, 0)
        rows = [
            {"bucket_start": datetime(2026, 2, 17, 10, 0, 0), "event_type": "login_fail", "total": 3},
            {"bucket_start": datetime(2026, 2, 17, 10, 0, 0), "event_type": "refresh_fail", "total": 2},
            {"bucket_start": datetime(2026, 2, 17, 10, 5, 0), "event_type": "login_fail", "total": 1},
        ]
        buckets = build_timeline_buckets(rows, now=now, minutes=10)
        self.assertEqual(len(buckets), 3)
        self.assertEqual(buckets[0]["bucket_start"], "2026-02-17 10:00:00")
        self.assertEqual(buckets[0]["counts"]["login_fail"], 3)
        self.assertEqual(buckets[0]["counts"]["refresh_fail"], 2)
        self.assertEqual(buckets[1]["bucket_start"], "2026-02-17 10:05:00")
        self.assertEqual(buckets[1]["counts"]["login_fail"], 1)
        self.assertEqual(buckets[2]["bucket_start"], "2026-02-17 10:10:00")
        self.assertEqual(buckets[2]["counts"], {})


if __name__ == "__main__":
    unittest.main()
