"""Authenticated HTTP ingestion endpoint for M3 SOAR response-status updates.

Run with:
    SOAR_STATUS_API_TOKEN='<long-random-secret>' python -m integrations.response_status_api

The service binds to loopback by default. Put it behind an authenticated TLS
reverse proxy before allowing access from another host or network.
"""
from __future__ import annotations

import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "response_status_schema.json"
MAX_BODY_BYTES = 1024 * 1024


class ResponseStatusStore:
    """Append-only JSONL store with response_id idempotency."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._records: dict[str, dict[str, Any]] = {}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            with self.path.open(encoding="utf-8") as handle:
                for line_number, line in enumerate(handle, start=1):
                    if not line.strip():
                        continue
                    try:
                        record = json.loads(line)
                        response_id = record["response_id"]
                        if not isinstance(response_id, str) or not response_id:
                            raise ValueError("missing response_id")
                    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                        raise RuntimeError(
                            f"Invalid response store record at line {line_number}"
                        ) from exc
                    self._records[response_id] = record

    def add(self, payload: dict[str, Any]) -> bool:
        """Persist payload. Return False for an identical duplicate.

        Raise ValueError if response_id already exists with different content.
        """
        response_id = payload["response_id"]
        with self._lock:
            existing = self._records.get(response_id)
            if existing is not None:
                if existing != payload:
                    raise ValueError(
                        "response_id already exists with a different payload"
                    )
                return False

            encoded = json.dumps(
                payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
            )
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(encoded + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            self._records[response_id] = payload
            return True


def make_handler(token: str, store: ResponseStatusStore):
    """Create a request handler bound to the configured token and store."""
    if not token:
        raise ValueError("SOAR_STATUS_API_TOKEN must not be empty")

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    class Handler(BaseHTTPRequestHandler):
        server_version = "SOCResponseStatusAPI/1.0"

        def _send(self, status: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            if urlparse(self.path).path == "/health":
                self._send(200, {"status": "ok"})
                return
            self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if urlparse(self.path).path != "/api/v1/soar/response-status":
                self._send(404, {"error": "not_found"})
                return

            supplied = self.headers.get("Authorization", "")
            expected = f"Bearer {token}"
            if not hmac.compare_digest(supplied, expected):
                self._send(401, {"error": "unauthorized"})
                return

            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip()
            if content_type.lower() != "application/json":
                self._send(415, {"error": "content_type_must_be_application_json"})
                return

            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._send(400, {"error": "invalid_content_length"})
                return
            if length < 1:
                self._send(400, {"error": "empty_request_body"})
                return
            if length > MAX_BODY_BYTES:
                self._send(413, {"error": "request_body_too_large"})
                return

            try:
                raw = self.rfile.read(length)
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send(400, {"error": "invalid_json"})
                return

            if not isinstance(payload, dict):
                self._send(400, {"error": "payload_must_be_a_json_object"})
                return

            errors = sorted(
                validator.iter_errors(payload),
                key=lambda error: list(error.absolute_path),
            )
            if errors:
                details = [
                    {
                        "path": ".".join(str(part) for part in error.absolute_path),
                        "message": error.message,
                    }
                    for error in errors[:20]
                ]
                self._send(422, {"error": "schema_validation_failed", "details": details})
                return

            try:
                created = store.add(payload)
            except ValueError as exc:
                self._send(409, {"error": "response_id_conflict", "message": str(exc)})
                return
            except OSError:
                self._send(500, {"error": "storage_error"})
                return

            if created:
                self._send(
                    202,
                    {
                        "status": "accepted",
                        "response_id": payload["response_id"],
                        "alert_id": payload["alert_id"],
                    },
                )
            else:
                self._send(
                    200,
                    {
                        "status": "duplicate",
                        "response_id": payload["response_id"],
                        "alert_id": payload["alert_id"],
                    },
                )

        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep payloads and bearer tokens out of access logs.
            super().log_message(fmt, *args)

    return Handler


def serve() -> None:
    token = os.environ.get("SOAR_STATUS_API_TOKEN", "")
    if not token:
        raise SystemExit("Set SOAR_STATUS_API_TOKEN before starting the API.")
    host = os.environ.get("SOAR_STATUS_API_HOST", "127.0.0.1")
    port = int(os.environ.get("SOAR_STATUS_API_PORT", "8081"))
    store_path = os.environ.get(
        "SOAR_STATUS_STORE", str(ROOT / "data" / "response_status.jsonl")
    )
    store = ResponseStatusStore(store_path)
    server = ThreadingHTTPServer((host, port), make_handler(token, store))
    print(f"SOAR response-status API listening on {host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
