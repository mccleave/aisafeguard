#!/usr/bin/env python3
"""Read-only local monitor for repeated failed SSH authentication."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Callable, Iterable, TextIO
import re
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import uuid


FAILED_PASSWORD = re.compile(
    r"Failed password for (?:invalid user )?\S+ from ([0-9a-fA-F:.]+) port \d+"
)


@dataclass(frozen=True)
class FailedLogin:
    source: str


def parse_auth_line(line: str) -> FailedLogin | None:
    """Return a source-only event for a failed SSH password, if present."""
    match = FAILED_PASSWORD.search(line)
    if not match:
        return None
    return FailedLogin(source=match.group(1))


class FailureMonitor:
    def __init__(self, threshold: int, window: timedelta) -> None:
        self.threshold = threshold
        self.window = window
        self.failures: dict[str, deque[datetime]] = defaultdict(deque)

    def record(self, event: FailedLogin, timestamp: datetime) -> int | None:
        recent = self.failures[event.source]
        cutoff = timestamp - self.window
        while recent and recent[0] < cutoff:
            recent.popleft()
        recent.append(timestamp)
        if len(recent) == self.threshold:
            return len(recent)
        return None


def detect_source() -> tuple[str, Path | None]:
    for candidate in (Path("/var/log/auth.log"), Path("/var/log/secure")):
        if candidate.is_file():
            return "file", candidate
    if shutil.which("journalctl"):
        return "journal", None
    raise RuntimeError(
        "No supported authentication log found. Expected /var/log/auth.log, "
        "/var/log/secure, or journalctl."
    )


def follow_file(path: Path) -> Iterable[str]:
    """Yield newly appended lines only; existing log history is not replayed."""
    log = path.open("r", encoding="utf-8", errors="replace")
    log.seek(0, 2)
    try:
        while True:
            line = log.readline()
            if line:
                yield line
            else:
                try:
                    path_stat = path.stat()
                except FileNotFoundError:
                    time.sleep(0.25)
                    continue
                file_stat = os.fstat(log.fileno())
                if (path_stat.st_dev, path_stat.st_ino) != (file_stat.st_dev, file_stat.st_ino):
                    log.close()
                    log = path.open("r", encoding="utf-8", errors="replace")
                elif path_stat.st_size < log.tell():
                    log.seek(0)
                time.sleep(0.25)
    finally:
        log.close()


def follow_journal() -> subprocess.Popen[str]:
    command = ["journalctl", "--follow", "--output=short-iso", "_COMM=sshd"]
    return subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )


def monitor_lines(
    lines: Iterable[str],
    monitor: FailureMonitor,
    output: TextIO,
    on_alert: Callable[[FailedLogin, int], None] | None = None,
) -> None:
    for line in lines:
        event = parse_auth_line(line)
        if event is None:
            continue
        count = monitor.record(event, datetime.now(timezone.utc))
        if count is not None:
            minutes = max(1, round(monitor.window.total_seconds() / 60))
            print(
                f"ALERT: {count} failed SSH logins from source {event.source} "
                f"within {minutes} minutes. Review authentication logs and "
                "follow your incident response process; this does not identify "
                "who is responsible.",
                file=output,
                flush=True,
            )
            if on_alert is not None:
                on_alert(event, count)


class NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def build_event_poster(endpoint: str, token: str, sensor_id: str) -> Callable[[FailedLogin, int], None]:
    parsed = urlsplit(endpoint)
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("The event endpoint must use HTTPS except for localhost testing.")
    if not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("The event endpoint URL is invalid.")
    if parsed.scheme not in {"http", "https"} or not token:
        raise ValueError("A valid endpoint and non-empty ingestion token are required.")

    opener = build_opener(NoRedirectHandler())

    def post_event(event: FailedLogin, count: int) -> None:
        payload = {
            "id": str(uuid.uuid4()),
            "event_type": "ssh_failed_password_threshold",
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "source_address": event.source,
            "attempt_count": count,
            "sensor_id": sensor_id,
        }
        request = Request(
            endpoint,
            data=json.dumps(payload, separators=(",", ":")).encode(),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with opener.open(request, timeout=10) as response:
                if response.status not in {200, 201}:
                    raise RuntimeError(f"Event API returned HTTP {response.status}.")
        except HTTPError as error:
            raise RuntimeError(f"Event API rejected event with HTTP {error.code}.") from error
        except URLError as error:
            raise RuntimeError(f"Could not deliver event to API: {error.reason}.") from error

    return post_event


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only Linux monitor that alerts on repeated failed SSH "
            "password logins by source address."
        )
    )
    parser.add_argument(
        "--source",
        choices=("auto", "file", "journal"),
        default="auto",
        help="log source to follow (default: detect a local source)",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        help="authentication log path for --source file",
    )
    parser.add_argument(
        "--threshold",
        type=positive_int,
        default=5,
        help="failed attempts from one source that trigger an alert (default: 5)",
    )
    parser.add_argument(
        "--window-seconds",
        type=positive_int,
        default=300,
        help="rolling observation window (default: 300 seconds)",
    )
    parser.add_argument(
        "--endpoint",
        help="optional HTTPS AI SAFEGUARD event API URL, e.g. https://host/api/events",
    )
    parser.add_argument(
        "--token-env",
        default="AI_SAFEGUARD_INGEST_TOKEN",
        help="environment variable containing the ingestion token",
    )
    parser.add_argument(
        "--sensor-id",
        default=socket.gethostname(),
        help="short identifier for this sensor (default: machine hostname)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    monitor = FailureMonitor(
        threshold=args.threshold,
        window=timedelta(seconds=args.window_seconds),
    )
    process: subprocess.Popen[str] | None = None

    try:
        on_alert = None
        if args.endpoint:
            token = os.environ.get(args.token_env, "")
            if len(token) < 32:
                raise RuntimeError(
                    f"Set {args.token_env} to an ingestion token at least 32 characters long."
                )
            on_alert = build_event_poster(args.endpoint, token, args.sensor_id)
            print("Structured alerts will be sent to the configured event API.", flush=True)

        if args.source == "file":
            path = args.log_file
            if path is None:
                _, path = detect_source()
                if path is None:
                    raise RuntimeError(
                        "No authentication log file found; specify --log-file."
                    )
            print(f"Watching new authentication log entries in {path}.", flush=True)
            monitor_lines(follow_file(path), monitor, sys.stdout, on_alert)
        else:
            source, detected_path = detect_source() if args.source == "auto" else ("journal", None)
            if source == "file":
                assert detected_path is not None
                print(
                    f"Watching new authentication log entries in {detected_path}.",
                    flush=True,
                )
                monitor_lines(follow_file(detected_path), monitor, sys.stdout, on_alert)
            else:
                print(
                    "Watching new sshd journal entries. Existing history is not replayed.",
                    flush=True,
                )
                process = follow_journal()
                assert process.stdout is not None
                monitor_lines(process.stdout, monitor, sys.stdout, on_alert)
                return_code = process.wait()
                if return_code != 0:
                    raise RuntimeError(f"journalctl exited with status {return_code}.")
    except KeyboardInterrupt:
        print("\nMonitor stopped.", file=sys.stderr)
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"Monitor error: {error}", file=sys.stderr)
        return 1
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
