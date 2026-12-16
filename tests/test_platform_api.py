import http.client
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "platform"))
import server


class PlatformApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        server.DATABASE_PATH = Path(cls.temp_dir.name) / "events.sqlite3"
        geoip_path = Path(cls.temp_dir.name) / "geoip.csv"
        geoip_path.write_text(
            "cidr,country_code\n203.0.113.0/24,US\n198.51.100.0/24,GB\n",
            encoding="utf-8",
        )
        server.GEOIP_CSV_PATH = str(geoip_path)
        server.GEOIP_CACHE = None
        server.RATE_LIMITS.clear()
        server.initialize_db()
        server.create_organization("tenant-a", "Tenant A", "admin@example.test")
        server.create_organization("tenant-b", "Tenant B", "other@example.test")
        server.issue_sensor_token("tenant-a", "sensor-test")
        cls.other_tenant_token = server.issue_sensor_token("tenant-b", "sensor-test")
        # Install a known token hash for deterministic API tests.
        cls.sensor_token = "sensor-token-" + ("y" * 40)
        with server.connect_db() as connection:
            connection.execute(
                "UPDATE sensor_tokens SET token_hash = ? WHERE organization_id = ? AND sensor_id = ?",
                (hashlib.sha256(cls.sensor_token.encode()).hexdigest(), "tenant-a", "sensor-test"),
            )
        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.ApiHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)
        cls.temp_dir.cleanup()

    def post(self, payload, token=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps(payload)
        connection.request("POST", "/api/events", body=body, headers=headers)
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def get(self, path, email="admin@example.test"):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        connection.request("GET", path, headers={"X-Auth-Request-Email": email})
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def setUp(self):
        server.RATE_LIMITS.clear()
        with server.connect_db() as connection:
            connection.execute("DELETE FROM security_events")

    def event(self, **overrides):
        payload = {
            "id": str(uuid.uuid4()),
            "event_type": "ssh_failed_password_threshold",
            "occurred_at": "2026-12-16T09:00:00Z",
            "source_address": "203.0.113.11",
            "attempt_count": 5,
            "sensor_id": "sensor-test",
        }
        payload.update(overrides)
        return payload

    def test_requires_sensor_token_and_accepts_structured_event(self):
        status, _ = self.post(self.event())
        self.assertEqual(status, 401)

        payload = self.event()
        status, response = self.post(payload, self.sensor_token)
        self.assertEqual(status, 201)
        self.assertEqual(response["id"], payload["id"])

        result, body = self.get("/api/events?organization_id=tenant-a")
        self.assertEqual(result, 200)
        self.assertEqual(body["total"], 1)
        self.assertNotIn("username", body["events"][0])
        self.assertEqual(body["events"][0]["country_code"], "US")

    def test_rejects_untrusted_operator_and_extra_raw_log_fields(self):
        status, _ = self.get("/api/events?organization_id=tenant-a", email="")
        self.assertEqual(status, 401)

        status, body = self.post(
            self.event(raw_log="Failed password for private-user"),
            self.sensor_token,
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "event_fields_invalid")

        status, body = self.post(
            self.event(organization_id="tenant-b"),
            self.sensor_token,
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "event_fields_invalid")

    def test_sensor_token_is_bound_to_sensor_identity(self):
        status, body = self.post(
            self.event(sensor_id="another-sensor"),
            self.sensor_token,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "sensor_identity_mismatch")

    def test_event_id_is_idempotent(self):
        payload = self.event()
        created_status, _ = self.post(payload, self.sensor_token)
        duplicate_status, _ = self.post(payload, self.sensor_token)
        self.assertEqual(created_status, 201)
        self.assertEqual(duplicate_status, 200)

    def test_rejects_invalid_addresses_and_attempt_counts(self):
        for overrides in (
            {"source_address": "attacker-name"},
            {"attempt_count": True},
            {"attempt_count": 0},
            {"event_type": "unknown"},
        ):
            status, _ = self.post(self.event(**overrides), self.sensor_token)
            self.assertEqual(status, 400)

    def test_revocation_disables_sensor_token(self):
        token = server.issue_sensor_token("tenant-a", "sensor-to-revoke")
        self.assertTrue(server.revoke_sensor_token("tenant-a", "sensor-to-revoke"))
        status, body = self.post(self.event(sensor_id="sensor-to-revoke"), token)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_revoked_sensor_can_be_rotated(self):
        old_token = server.issue_sensor_token("tenant-a", "sensor-to-rotate")
        self.assertTrue(server.revoke_sensor_token("tenant-a", "sensor-to-rotate"))
        new_token = server.issue_sensor_token("tenant-a", "sensor-to-rotate")
        self.assertNotEqual(old_token, new_token)
        old_status, _ = self.post(
            self.event(sensor_id="sensor-to-rotate"),
            old_token,
        )
        new_status, _ = self.post(
            self.event(sensor_id="sensor-to-rotate"),
            new_token,
        )
        self.assertEqual(old_status, 401)
        self.assertEqual(new_status, 201)

    def test_operator_reads_are_limited_to_organization_memberships(self):
        status, response = self.get("/api/events?organization_id=tenant-b")
        self.assertEqual(status, 403)
        self.assertEqual(response["error"], "organization_access_denied")

        status, organizations = self.get("/api/organizations")
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in organizations["organizations"]], ["tenant-a"])

    def test_sensor_tenant_binding_and_country_aggregation(self):
        event = self.event(source_address="198.51.100.7")
        status, _ = self.post(event, self.other_tenant_token)
        self.assertEqual(status, 201)

        status, response = self.get(
            "/api/countries?organization_id=tenant-b",
            email="other@example.test",
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["countries"], [{"country_code": "GB", "count": 1}])
        self.assertNotIn("198.51.100.7", json.dumps(response))

        status, analytics = self.get(
            "/api/analytics?organization_id=tenant-b",
            email="other@example.test",
        )
        self.assertEqual(status, 200)
        self.assertEqual(analytics["total"], 1)
        self.assertEqual(analytics["risk_counts"]["HIGH"], 1)


if __name__ == "__main__":
    unittest.main()
