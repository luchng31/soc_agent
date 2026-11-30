"""Queue retry, DLQ and stale-pending reclaim tests."""

from __future__ import annotations

import unittest

from app_w6.config import Settings
from app_w6.services.queue import InvestigationQueue


class FakeRedis:
    def __init__(self) -> None:
        self.added: list[tuple[str, dict[str, str]]] = []
        self.acked: list[str] = []
        self.claimed: list[tuple] = []
        self.read_group_called = False

    def xadd(self, stream: str, fields: dict[str, str]) -> str:
        self.added.append((stream, dict(fields)))
        return "2-0"

    def xack(self, stream: str, group: str, message_id: str) -> int:
        self.acked.append(message_id)
        return 1

    def xautoclaim(self, *args, **kwargs):
        return ("0-0", self.claimed, [])

    def xreadgroup(self, *args, **kwargs):
        self.read_group_called = True
        return []


class QueueReliabilityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(
            redis_enabled=True,
            queue_max_attempts=3,
            queue_dlq_stream="test:dead",
        )
        self.queue = InvestigationQueue(self.settings)
        self.fake = FakeRedis()
        self.queue._client = self.fake

    def test_failure_retries_until_attempt_limit(self) -> None:
        target = self.queue.fail("1-0", {"case_id": "c1"}, "boom")
        self.assertEqual(target, self.settings.queue_stream)
        stream, fields = self.fake.added[0]
        self.assertEqual(stream, self.settings.queue_stream)
        self.assertEqual(fields["attempt"], "1")
        self.assertEqual(fields["last_error"], "boom")
        self.assertEqual(self.fake.acked, ["1-0"])

        self.queue.fail("2-0", {"case_id": "c1", "attempt": "2"}, "boom")
        stream, fields = self.fake.added[1]
        self.assertEqual(stream, self.settings.queue_dlq_stream)
        self.assertEqual(fields["attempt"], "3")

    def test_malformed_message_goes_to_dlq_without_retry(self) -> None:
        self.queue.dead_letter("1-0", {"trace_id": "t"}, "missing case_id")
        stream, fields = self.fake.added[0]
        self.assertEqual(stream, self.settings.queue_dlq_stream)
        self.assertNotIn("attempt", fields)
        self.assertEqual(fields["last_error"], "missing case_id")
        self.assertEqual(self.fake.acked, ["1-0"])

    def test_read_reclaims_stale_pending_before_new_message(self) -> None:
        self.fake.claimed = [("9-0", {"case_id": "c1", "trace_id": "t"})]
        message = self.queue.read(block_ms=1)
        self.assertIsNotNone(message)
        self.assertEqual(message["id"], "9-0")
        self.assertTrue(message["reclaimed"])
        self.assertFalse(self.fake.read_group_called)


if __name__ == "__main__":
    unittest.main()
