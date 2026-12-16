import io
import unittest
from datetime import datetime, timedelta, timezone

from linux_monitor import FailedLogin, FailureMonitor, monitor_lines, parse_auth_line


class ParseAuthLineTests(unittest.TestCase):
    def test_extracts_ipv4_source_without_retaining_username(self):
        event = parse_auth_line(
            "Dec 16 08:00:00 host sshd[123]: Failed password for alice "
            "from 203.0.113.8 port 54321 ssh2"
        )
        self.assertEqual(event, FailedLogin(source="203.0.113.8"))
        self.assertNotIn("alice", repr(event))

    def test_extracts_invalid_user_and_ipv6_source(self):
        event = parse_auth_line(
            "Dec 16 08:00:00 host sshd[123]: Failed password for invalid user "
            "guest from 2001:db8::4 port 54321 ssh2"
        )
        self.assertEqual(event, FailedLogin(source="2001:db8::4"))

    def test_ignores_successful_and_unrelated_log_lines(self):
        self.assertIsNone(
            parse_auth_line(
                "Accepted publickey for alice from 203.0.113.8 port 54321 ssh2"
            )
        )
        self.assertIsNone(parse_auth_line("A different system log entry"))


class FailureMonitorTests(unittest.TestCase):
    def test_alerts_at_threshold_and_tracks_sources_separately(self):
        monitor = FailureMonitor(threshold=3, window=timedelta(minutes=5))
        start = datetime(2026, 12, 16, tzinfo=timezone.utc)
        self.assertIsNone(monitor.record(FailedLogin("203.0.113.1"), start))
        self.assertIsNone(monitor.record(FailedLogin("203.0.113.2"), start))
        self.assertIsNone(
            monitor.record(FailedLogin("203.0.113.1"), start + timedelta(seconds=1))
        )
        self.assertEqual(
            monitor.record(FailedLogin("203.0.113.1"), start + timedelta(seconds=2)),
            3,
        )

    def test_expires_attempts_outside_window(self):
        monitor = FailureMonitor(threshold=2, window=timedelta(seconds=30))
        start = datetime(2026, 12, 16, tzinfo=timezone.utc)
        self.assertIsNone(monitor.record(FailedLogin("203.0.113.1"), start))
        self.assertIsNone(
            monitor.record(
                FailedLogin("203.0.113.1"),
                start + timedelta(seconds=31),
            )
        )

    def test_reports_alert_without_logging_raw_line(self):
        output = io.StringIO()
        lines = [
            "Failed password for secret-user from 203.0.113.8 port 22 ssh2\n",
            "Failed password for secret-user from 203.0.113.8 port 22 ssh2\n",
        ]
        monitor_lines(
            lines,
            FailureMonitor(threshold=2, window=timedelta(minutes=1)),
            output,
        )
        report = output.getvalue()
        self.assertIn("203.0.113.8", report)
        self.assertIn("does not identify who is responsible", report)
        self.assertNotIn("secret-user", report)


if __name__ == "__main__":
    unittest.main()
