import os
import unittest

from pydantic import ValidationError

os.environ.setdefault("DATABASE_URL", "mysql+pymysql://user:pass@localhost/db")

from app.core.eventing import (  # pylint: disable=wrong-import-position
    EventIngestRequest,
    enqueue_event,
    is_loopback_client_host,
    merge_truth_payload,
    reset_eventing_for_tests,
)


class EventingTests(unittest.TestCase):
    def setUp(self):
        reset_eventing_for_tests(queue_maxsize=1)

    def test_loopback_helper(self):
        self.assertTrue(is_loopback_client_host("127.0.0.1"))
        self.assertTrue(is_loopback_client_host("::1"))
        self.assertTrue(is_loopback_client_host("localhost"))
        self.assertFalse(is_loopback_client_host("192.168.0.2"))
        self.assertFalse(is_loopback_client_host("example.com"))

    def test_event_request_validation_required_fields(self):
        with self.assertRaises(ValidationError):
            EventIngestRequest(actor="svc", action="update", object_type="user")

    def test_enqueue_drops_when_queue_full(self):
        first = EventIngestRequest(
            actor="svc", action="upsert", object_type="user", object_id="1"
        )
        second = EventIngestRequest(
            actor="svc", action="upsert", object_type="user", object_id="2"
        )
        result_first = enqueue_event(first)
        result_second = enqueue_event(second)
        self.assertTrue(result_first.queued)
        self.assertFalse(result_second.queued)
        self.assertEqual(result_second.reason, "queue_full")

    def test_merge_truth_payload_preserves_existing_when_incoming_none(self):
        existing = {"name": "alice"}
        self.assertEqual(merge_truth_payload(existing, None), existing)
        self.assertEqual(
            merge_truth_payload(existing, {"name": "bob"}), {"name": "bob"}
        )


if __name__ == "__main__":
    unittest.main()
