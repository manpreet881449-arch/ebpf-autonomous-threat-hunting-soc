import json
import threading
import urllib.error
import urllib.request

import pytest
from http.server import ThreadingHTTPServer

from integrations.response_status_api import (
    ResponseStatusStore,
    make_handler,
)


TOKEN = "test-secret-token"
PATH = "/api/v1/soar/response-status"


def valid_payload():
    return {
        "response_id": "RSP-SOC-001-001",
        "alert_id": "SOC-001",
        "playbook": "network_containment",
        "action": "block_ip",
        "approval_state": "approved",
        "approved_by": "test-analyst",
        "execution_status": "dry_run",
        "result_message": "Dry run completed",
        "error_message": None,
        "affected_host": {
            "hostname": "lab-host",
            "host_id": "host-001",
        },
        "affected_process": {
            "pid": 1234,
            "ppid": 1000,
            "name": "bash",
            "executable": "/usr/bin/bash",
        },
        "timestamps": {
            "received_at": "2026-11-26T08:00:00Z",
            "approved_at": "2026-11-26T08:01:00Z",
            "executed_at": "2026-11-26T08:01:01Z",
            "completed_at": "2026-11-26T08:01:02Z",
            "rolled_back_at": None,
        },
        "rollback": {"status": "not_applicable", "expires_at": None},
        "evidence_ref": "evidence/SOC-001/MANIFEST.sha256",
        "timeline_ref": "evidence/SOC-001/timeline.csv",
    }


@pytest.fixture
def api(tmp_path):
    store = ResponseStatusStore(tmp_path / "responses.jsonl")
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_handler(TOKEN, store)
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", store
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def request_api(base, payload=None, *, token=TOKEN, path=PATH, method="POST"):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        base + path, data=data, headers=headers, method=method
    )
    try:
        response = urllib.request.urlopen(request, timeout=3)
    except urllib.error.HTTPError as error:
        response = error
    return response.code, json.loads(response.read().decode("utf-8"))


def test_accepts_and_persists_valid_response(api):
    base, store = api
    payload = valid_payload()

    status, body = request_api(base, payload)

    assert status == 202
    assert body["status"] == "accepted"
    assert store._records[payload["response_id"]] == payload


def test_identical_retry_is_idempotent(api):
    base, store = api
    payload = valid_payload()

    assert request_api(base, payload)[0] == 202
    status, body = request_api(base, payload)

    assert status == 200
    assert body["status"] == "duplicate"
    assert len(store._records) == 1


def test_rejects_same_response_id_with_different_payload(api):
    base, _ = api
    payload = valid_payload()
    assert request_api(base, payload)[0] == 202

    changed = dict(payload, result_message="different result")
    status, body = request_api(base, changed)

    assert status == 409
    assert body["error"] == "response_id_conflict"


def test_rejects_missing_or_wrong_bearer_token(api):
    base, _ = api
    payload = valid_payload()

    assert request_api(base, payload, token=None)[0] == 401
    assert request_api(base, payload, token="wrong")[0] == 401


def test_rejects_schema_invalid_payload(api):
    base, _ = api
    payload = valid_payload()
    payload["execution_status"] = "completed"

    status, body = request_api(base, payload)

    assert status == 422
    assert body["error"] == "schema_validation_failed"


def test_rejects_non_object_json(api):
    base, _ = api

    status, body = request_api(base, ["not", "an", "object"])

    assert status == 400
    assert body["error"] == "payload_must_be_a_json_object"


def test_rejects_wrong_content_type(api):
    base, _ = api
    request = urllib.request.Request(
        base + PATH,
        data=json.dumps(valid_payload()).encode(),
        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "text/plain"},
        method="POST",
    )
    try:
        urllib.request.urlopen(request, timeout=3)
    except urllib.error.HTTPError as error:
        assert error.code == 415
    else:
        pytest.fail("Expected HTTP 415")


def test_health_endpoint(api):
    base, _ = api
    status, body = request_api(
        base, path="/health", method="GET", token=None
    )
    assert status == 200
    assert body == {"status": "ok"}


def test_store_reloads_records_after_restart(tmp_path):
    path = tmp_path / "responses.jsonl"
    payload = valid_payload()
    first = ResponseStatusStore(path)

    assert first.add(payload) is True
    second = ResponseStatusStore(path)

    assert second.add(payload) is False
    assert second._records[payload["response_id"]] == payload


def test_empty_token_is_not_allowed(tmp_path):
    store = ResponseStatusStore(tmp_path / "responses.jsonl")
    with pytest.raises(ValueError, match="must not be empty"):
        make_handler("", store)
