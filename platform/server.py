#!/usr/bin/env python3
"""Cloud-neutral, multi-tenant MSP event API foundation.

Bind only to loopback. Put an OIDC-authenticating reverse proxy in front of this
service for operator reads; host agents use tenant-bound bearer-token intake.
"""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from urllib.parse import parse_qs, urlsplit
import uuid


DATABASE_PATH = Path(os.environ.get("AI_SAFEGUARD_DB", "data/security-events.sqlite3"))
HOST = os.environ.get("AI_SAFEGUARD_HOST", "127.0.0.1")
PORT = int(os.environ.get("AI_SAFEGUARD_PORT", "8081"))
MAX_BODY_BYTES = 8 * 1024
MAX_PAGE_SIZE = 100
RETENTION_DAYS = int(os.environ.get("AI_SAFEGUARD_RETENTION_DAYS", "90"))
GEOIP_CSV_PATH = os.environ.get("AI_SAFEGUARD_GEOIP_CSV")
RATE_LIMIT_COUNT = 60
RATE_LIMIT_WINDOW_SECONDS = 60
EVENT_TYPES = {"ssh_failed_password_threshold"}
RISK_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$")
RATE_LIMITS: dict[str, deque[float]] = defaultdict(deque)
GEOIP_CACHE: tuple[int, dict[tuple[int, int, int], str]] | None = None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_configuration() -> None:
    try:
        bind_address = ipaddress.ip_address(HOST)
    except ValueError as error:
        raise RuntimeError("AI_SAFEGUARD_HOST must be a loopback IP address.") from error
    if not bind_address.is_loopback:
        raise RuntimeError(
            "The API must bind to loopback behind an OIDC-authenticating reverse proxy."
        )
    if not 1 <= RETENTION_DAYS <= 3650:
        raise RuntimeError("AI_SAFEGUARD_RETENTION_DAYS must be between 1 and 3650.")


def connect_db() -> sqlite3.Connection:
    DATABASE_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=10000")
    return connection


def initialize_db() -> None:
    with connect_db() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        existing_tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        for table, tenant_column in (
            ("security_events", "organization_id"),
            ("sensor_tokens", "organization_id"),
        ):
            if table in existing_tables:
                columns = {
                    row["name"] for row in connection.execute(f"PRAGMA table_info({table})")
                }
                if tenant_column not in columns:
                    raise RuntimeError(
                        "A pre-tenant database schema was found. Back it up and perform "
                        "an explicit single-tenant-to-tenant migration before startup."
                    )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS organizations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS memberships (
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                email TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('tenant_admin', 'analyst', 'viewer')),
                created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, email)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS security_events (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                event_type TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                source_address TEXT NOT NULL,
                country_code TEXT,
                risk TEXT NOT NULL,
                attempt_count INTEGER NOT NULL,
                sensor_id TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS sensor_tokens (
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sensor_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                PRIMARY KEY (organization_id, sensor_id)
            )
            """
        )
        event_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(security_events)")
        }
        if "country_code" not in event_columns:
            connection.execute("ALTER TABLE security_events ADD COLUMN country_code TEXT")
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_org_time "
            "ON security_events(organization_id, occurred_at DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_org_source_time "
            "ON security_events(organization_id, source_address, occurred_at DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_memberships_email ON memberships(email, organization_id)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_sensor_tokens_org_active "
            "ON sensor_tokens(organization_id, revoked_at)"
        )
    os.chmod(DATABASE_PATH, 0o600)


def apply_retention() -> None:
    cutoff = (utc_now() - timedelta(days=RETENTION_DAYS)).isoformat()
    with connect_db() as connection:
        connection.execute(
            "DELETE FROM security_events WHERE received_at < ?",
            (cutoff,),
        )


def load_geoip_ranges() -> dict[tuple[int, int, int], str]:
    """Load operator-supplied CIDR-to-country data; never query an external service."""
    global GEOIP_CACHE
    if not GEOIP_CSV_PATH:
        return {}
    path = Path(GEOIP_CSV_PATH)
    try:
        modified = path.stat().st_mtime_ns
    except OSError as error:
        raise RuntimeError(f"Unable to read GeoIP CSV database: {error}") from error
    if GEOIP_CACHE and GEOIP_CACHE[0] == modified:
        return GEOIP_CACHE[1]

    ranges: dict[tuple[int, int, int], str] = {}
    try:
        with path.open(newline="", encoding="utf-8") as source:
            for row in csv.DictReader(source):
                cidr = row.get("cidr")
                raw_country_code = row.get("country_code")
                if not isinstance(cidr, str) or not isinstance(raw_country_code, str):
                    raise ValueError("GeoIP CSV must contain cidr and country_code columns.")
                network = ipaddress.ip_network(cidr.strip(), strict=False)
                country_code = raw_country_code.strip().upper()
                if not re.fullmatch(r"[A-Z]{2}", country_code):
                    raise ValueError("GeoIP country_code values must be ISO-style two-letter codes.")
                ranges[(network.version, network.prefixlen, int(network.network_address))] = country_code
    except (OSError, KeyError, TypeError, ValueError, csv.Error) as error:
        raise RuntimeError(f"Invalid GeoIP CSV database: {error}") from error
    GEOIP_CACHE = (modified, ranges)
    return ranges


def country_for_address(address: str) -> str | None:
    if not GEOIP_CSV_PATH:
        return None
    ip = ipaddress.ip_address(address)
    ranges = load_geoip_ranges()
    bits = ip.max_prefixlen
    address_value = int(ip)
    for prefixlen in range(bits, -1, -1):
        network = (address_value >> (bits - prefixlen)) << (bits - prefixlen)
        country_code = ranges.get((ip.version, prefixlen, network))
        if country_code:
            return country_code
    return None


def create_organization(organization_id: str, name: str, admin_email: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", organization_id):
        raise ValueError("Organization ID must be 1-64 letters, digits, dot, underscore, or hyphen.")
    if not name.strip() or len(name.strip()) > 120:
        raise ValueError("Organization name must contain 1-120 characters.")
    email = admin_email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("A valid administrator email address is required.")
    with connect_db() as connection:
        if connection.execute(
            "SELECT 1 FROM organizations WHERE id = ?",
            (organization_id,),
        ).fetchone():
            raise ValueError("Organization ID already exists.")
        connection.execute(
            "INSERT INTO organizations (id, name, status, created_at) VALUES (?, ?, 'active', ?)",
            (organization_id, name.strip(), utc_now().isoformat()),
        )
        connection.execute(
            """
            INSERT INTO memberships (organization_id, email, role, created_at)
            VALUES (?, ?, 'tenant_admin', ?)
            """,
            (organization_id, email, utc_now().isoformat()),
        )


def add_member(organization_id: str, email: str, role: str) -> None:
    normalized_email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized_email):
        raise ValueError("A valid member email address is required.")
    if role not in {"tenant_admin", "analyst", "viewer"}:
        raise ValueError("Role must be tenant_admin, analyst, or viewer.")
    with connect_db() as connection:
        exists = connection.execute(
            "SELECT 1 FROM organizations WHERE id = ? AND status = 'active'",
            (organization_id,),
        ).fetchone()
        if not exists:
            raise ValueError("Active organization not found.")
        if connection.execute(
            "SELECT 1 FROM memberships WHERE organization_id = ? AND email = ?",
            (organization_id, normalized_email),
        ).fetchone():
            raise ValueError("Member already belongs to this organization.")
        connection.execute(
            """
            INSERT INTO memberships (organization_id, email, role, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (organization_id, normalized_email, role, utc_now().isoformat()),
        )


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "AISafeguardAPI"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, format: str, *args: object) -> None:
        # Avoid logging authorization headers, event bodies, or query parameters.
        sys.stderr.write(f"{self.address_string()} {self.command} {self.path.split('?')[0]}\n")

    def respond(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            self.respond(200, {"status": "ok"})
            return
        if parsed.path not in {
            "/api/organizations",
            "/api/events",
            "/api/analytics",
            "/api/countries",
        }:
            self.respond(404, {"error": "not_found"})
            return
        email = self.operator_email()
        if email is None:
            return

        query = parse_qs(parsed.query, strict_parsing=False)
        if parsed.path == "/api/organizations":
            with connect_db() as connection:
                rows = connection.execute(
                    """
                    SELECT o.id, o.name, m.role
                    FROM organizations o
                    JOIN memberships m ON m.organization_id = o.id
                    WHERE m.email = ? AND o.status = 'active'
                    ORDER BY o.name
                    """,
                    (email,),
                ).fetchall()
            self.respond(200, {"organizations": [dict(row) for row in rows]})
            return

        organization_id = query.get("organization_id", [""])[0]
        if not self.authorized_operator(email, organization_id):
            return

        if parsed.path == "/api/analytics":
            with connect_db() as connection:
                total = connection.execute(
                    "SELECT COUNT(*) AS count FROM security_events WHERE organization_id = ?",
                    (organization_id,),
                ).fetchone()["count"]
                risks = connection.execute(
                    """
                    SELECT risk, COUNT(*) AS count FROM security_events
                    WHERE organization_id = ? GROUP BY risk
                    """,
                    (organization_id,),
                ).fetchall()
                countries = connection.execute(
                    """
                    SELECT country_code, COUNT(*) AS count FROM security_events
                    WHERE organization_id = ? AND country_code IS NOT NULL
                    GROUP BY country_code ORDER BY count DESC, country_code
                    """,
                    (organization_id,),
                ).fetchall()
            risk_counts = {risk: 0 for risk in RISK_LEVELS}
            risk_counts.update({row["risk"]: row["count"] for row in risks})
            self.respond(
                200,
                {
                    "total": total,
                    "risk_counts": risk_counts,
                    "countries": [dict(row) for row in countries],
                    "geolocation_configured": bool(GEOIP_CSV_PATH),
                },
            )
            return

        if parsed.path == "/api/countries":
            with connect_db() as connection:
                rows = connection.execute(
                    """
                    SELECT country_code, COUNT(*) AS count
                    FROM security_events
                    WHERE organization_id = ? AND country_code IS NOT NULL
                    GROUP BY country_code
                    ORDER BY count DESC, country_code
                    """,
                    (organization_id,),
                ).fetchall()
                unlocated = connection.execute(
                    """
                    SELECT COUNT(*) AS count FROM security_events
                    WHERE organization_id = ? AND country_code IS NULL
                    """,
                    (organization_id,),
                ).fetchone()["count"]
            self.respond(
                200,
                {
                    "countries": [dict(row) for row in rows],
                    "unlocated_events": unlocated,
                    "geolocation_configured": bool(GEOIP_CSV_PATH),
                    "note": "Country estimates are approximate and do not identify a person.",
                },
            )
            return

        try:
            limit = int(query.get("limit", ["50"])[0])
            offset = int(query.get("offset", ["0"])[0])
        except ValueError:
            self.respond(400, {"error": "invalid_pagination"})
            return
        if not 1 <= limit <= MAX_PAGE_SIZE or offset < 0:
            self.respond(400, {"error": "invalid_pagination"})
            return
        with connect_db() as connection:
            rows = connection.execute(
                """
                SELECT id, event_type, occurred_at, received_at, source_address,
                       country_code, risk, attempt_count, sensor_id
                FROM security_events WHERE organization_id = ?
                ORDER BY occurred_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (organization_id, limit, offset),
            ).fetchall()
            total = connection.execute(
                "SELECT COUNT(*) AS count FROM security_events WHERE organization_id = ?",
                (organization_id,),
            ).fetchone()["count"]
        self.respond(
            200,
            {
                "events": [dict(row) for row in rows],
                "limit": limit,
                "offset": offset,
                "total": total,
            },
        )

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/events":
            self.respond(404, {"error": "not_found"})
            return
        if not self.authorized_sensor():
            return
        if not self.rate_limit_ok(self.sensor_id):
            self.respond(429, {"error": "rate_limited"})
            return
        if self.headers.get("Transfer-Encoding"):
            self.respond(400, {"error": "content_length_required"})
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self.respond(415, {"error": "application_json_required"})
            return
        try:
            body_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.respond(400, {"error": "invalid_content_length"})
            return
        if not 1 <= body_length <= MAX_BODY_BYTES:
            self.respond(413, {"error": "invalid_body_size"})
            return
        try:
            payload = json.loads(self.rfile.read(body_length))
            event = validate_event(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
            self.respond(400, {"error": str(error)})
            return
        if event["sensor_id"] != self.sensor_id:
            self.respond(403, {"error": "sensor_identity_mismatch"})
            return

        try:
            country_code = country_for_address(event["source_address"])
        except RuntimeError:
            self.respond(503, {"error": "geolocation_data_unavailable"})
            return
        with connect_db() as connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO security_events (
                    id, organization_id, event_type, occurred_at, received_at,
                    source_address, country_code, risk, attempt_count, sensor_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["id"],
                    self.organization_id,
                    event["event_type"],
                    event["occurred_at"],
                    utc_now().isoformat(),
                    event["source_address"],
                    country_code,
                    event["risk"],
                    event["attempt_count"],
                    event["sensor_id"],
                ),
            )
        self.respond(201 if cursor.rowcount else 200, {"accepted": True, "id": event["id"]})

    def authorized_sensor(self) -> bool:
        scheme, _, supplied = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or len(supplied) < 32 or len(supplied) > 256:
            self.respond(401, {"error": "unauthorized"})
            return False
        token_hash = hashlib.sha256(supplied.encode()).hexdigest()
        with connect_db() as connection:
            row = connection.execute(
                """
                SELECT t.organization_id, t.sensor_id
                FROM sensor_tokens t
                JOIN organizations o ON o.id = t.organization_id
                WHERE t.token_hash = ? AND t.revoked_at IS NULL AND o.status = 'active'
                """,
                (token_hash,),
            ).fetchone()
        if row is None:
            self.respond(401, {"error": "unauthorized"})
            return False
        self.sensor_id = row["sensor_id"]
        self.organization_id = row["organization_id"]
        return True

    def operator_email(self) -> str | None:
        # Trust these headers only from an OIDC proxy on the same host. The
        # service's loopback-only bind prevents direct remote access.
        email = self.headers.get("X-Auth-Request-Email", "").strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            self.respond(401, {"error": "operator_authentication_required"})
            return None
        return email

    def authorized_operator(self, email: str, organization_id: str) -> bool:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", organization_id):
            self.respond(400, {"error": "organization_id_required"})
            return False
        with connect_db() as connection:
            row = connection.execute(
                """
                SELECT 1 FROM memberships m
                JOIN organizations o ON o.id = m.organization_id
                WHERE m.organization_id = ? AND m.email = ? AND o.status = 'active'
                """,
                (organization_id, email),
            ).fetchone()
        if row is None:
            self.respond(403, {"error": "organization_access_denied"})
            return False
        self.organization_id = organization_id
        return True

    def rate_limit_ok(self, sensor_id: str) -> bool:
        now = time.monotonic()
        requests = RATE_LIMITS[sensor_id]
        while requests and requests[0] <= now - RATE_LIMIT_WINDOW_SECONDS:
            requests.popleft()
        if len(requests) >= RATE_LIMIT_COUNT:
            return False
        requests.append(now)
        return True


def validate_event(payload: object) -> dict[str, object]:
    if not isinstance(payload, dict):
        raise ValueError("event_must_be_an_object")
    required = {
        "id",
        "event_type",
        "occurred_at",
        "source_address",
        "attempt_count",
        "sensor_id",
    }
    if set(payload) != required:
        raise ValueError("event_fields_invalid")
    try:
        event_id = str(uuid.UUID(payload["id"]))
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError("invalid_event_id") from error
    if not isinstance(payload["event_type"], str) or payload["event_type"] not in EVENT_TYPES:
        raise ValueError("unsupported_event_type")
    occurred_at = payload["occurred_at"]
    if not isinstance(occurred_at, str) or not TIMESTAMP_PATTERN.fullmatch(occurred_at):
        raise ValueError("invalid_timestamp")
    try:
        parsed_time = datetime.fromisoformat(occurred_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("invalid_timestamp") from error
    if parsed_time > utc_now() + timedelta(minutes=5):
        raise ValueError("timestamp_in_future")
    try:
        source = str(ipaddress.ip_address(payload["source_address"]))
    except (ValueError, TypeError) as error:
        raise ValueError("invalid_source_address") from error
    attempts = payload["attempt_count"]
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= 10000:
        raise ValueError("invalid_attempt_count")
    sensor_id = payload["sensor_id"]
    if not isinstance(sensor_id, str) or not 1 <= len(sensor_id) <= 128:
        raise ValueError("invalid_sensor_id")
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", sensor_id):
        raise ValueError("invalid_sensor_id")
    return {
        "id": event_id,
        "event_type": payload["event_type"],
        "occurred_at": parsed_time.astimezone(timezone.utc).isoformat(),
        "source_address": source,
        "risk": "HIGH" if attempts < 10 else "CRITICAL",
        "attempt_count": attempts,
        "sensor_id": sensor_id,
    }


def issue_sensor_token(organization_id: str, sensor_id: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", sensor_id):
        raise ValueError("Sensor ID must be 1-128 letters, digits, dot, underscore, colon, or hyphen.")
    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with connect_db() as connection:
        organization = connection.execute(
            "SELECT 1 FROM organizations WHERE id = ? AND status = 'active'",
            (organization_id,),
        ).fetchone()
        if organization is None:
            raise ValueError("Active organization not found.")
        existing = connection.execute(
            "SELECT revoked_at FROM sensor_tokens WHERE organization_id = ? AND sensor_id = ?",
            (organization_id, sensor_id),
        ).fetchone()
        if existing and existing["revoked_at"] is None:
            raise ValueError("Sensor already has an active token; revoke it before rotation.")
        if existing:
            connection.execute(
                """
                UPDATE sensor_tokens SET token_hash = ?, created_at = ?, revoked_at = NULL
                WHERE organization_id = ? AND sensor_id = ?
                """,
                (token_hash, utc_now().isoformat(), organization_id, sensor_id),
            )
        else:
            connection.execute(
                """
                INSERT INTO sensor_tokens (organization_id, sensor_id, token_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (organization_id, sensor_id, token_hash, utc_now().isoformat()),
            )
    return token


def revoke_sensor_token(organization_id: str, sensor_id: str) -> bool:
    with connect_db() as connection:
        result = connection.execute(
            """
            UPDATE sensor_tokens SET revoked_at = ?
            WHERE organization_id = ? AND sensor_id = ? AND revoked_at IS NULL
            """,
            (utc_now().isoformat(), organization_id, sensor_id),
        )
        return result.rowcount > 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AI SAFEGUARD security event API.")
    commands = parser.add_mutually_exclusive_group()
    commands.add_argument("--create-organization", metavar="ORG_ID")
    commands.add_argument("--add-member", metavar="ORG_ID")
    commands.add_argument("--enroll-sensor", metavar="SENSOR_ID")
    commands.add_argument("--revoke-sensor", metavar="SENSOR_ID")
    parser.add_argument("--organization-name")
    parser.add_argument("--admin-email")
    parser.add_argument("--member-email")
    parser.add_argument("--role", choices=("tenant_admin", "analyst", "viewer"), default="viewer")
    args = parser.parse_args()
    try:
        os.umask(0o077)
        initialize_db()
        if GEOIP_CSV_PATH:
            load_geoip_ranges()
        if args.create_organization:
            if not args.organization_name or not args.admin_email:
                parser.error("--create-organization requires --organization-name and --admin-email")
            create_organization(args.create_organization, args.organization_name, args.admin_email)
            print(f"Created organization {args.create_organization}.")
            return 0
        if args.add_member:
            if not args.member_email:
                parser.error("--add-member requires --member-email")
            add_member(args.add_member, args.member_email, args.role)
            print(f"Added {args.member_email} to organization {args.add_member} as {args.role}.")
            return 0
        if args.enroll_sensor:
            try:
                organization_id, sensor_id = args.enroll_sensor.split(":", 1)
            except ValueError:
                parser.error("--enroll-sensor must be ORG_ID:SENSOR_ID")
            token = issue_sensor_token(organization_id, sensor_id)
            print(f"Organization: {organization_id}")
            print(f"Sensor ID: {sensor_id}")
            print("Store this token securely; it will not be shown again:")
            print(token)
            return 0
        if args.revoke_sensor:
            try:
                organization_id, sensor_id = args.revoke_sensor.split(":", 1)
            except ValueError:
                parser.error("--revoke-sensor must be ORG_ID:SENSOR_ID")
            if not revoke_sensor_token(organization_id, sensor_id):
                print("No active token found for that organization and sensor.", file=sys.stderr)
                return 1
            print(f"Revoked active token for {organization_id}:{sensor_id}.")
            return 0
        validate_configuration()
        os.umask(0o077)
        apply_retention()
        server = ThreadingHTTPServer((HOST, PORT), ApiHandler)
        server.daemon_threads = True
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Startup failed: {error}", file=sys.stderr)
        return 1
    print(f"AI SAFEGUARD API listening on {HOST}:{PORT} (loopback only).")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping API.", file=sys.stderr)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
