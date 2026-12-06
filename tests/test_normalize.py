import hashlib

import ingestion.normalize as normalizer


def test_get_host_id_hashes_machine_id(tmp_path):
    machine_id_file = tmp_path / "machine-id"
    machine_id_file.write_bytes(b"test-machine-id\n")

    expected = hashlib.sha256(b"test-machine-id\n").hexdigest()

    assert normalizer.get_host_id(machine_id_file) == expected


def test_get_host_id_returns_none_when_file_is_missing(tmp_path):
    machine_id_file = tmp_path / "missing-machine-id"

    assert normalizer.get_host_id(machine_id_file) is None


def test_get_host_id_returns_none_when_file_is_empty(tmp_path):
    machine_id_file = tmp_path / "machine-id"
    machine_id_file.write_bytes(b"")

    assert normalizer.get_host_id(machine_id_file) is None


def test_normalize_event_uses_host_id(monkeypatch):
    expected_host_id = "a" * 64
    monkeypatch.setattr(normalizer, "get_host_id", lambda: expected_host_id)

    event = {
        "rule": "M1 Test Process Execution",
        "time": "2026-12-06T10:00:00.000000000Z",
        "hostname": "kali",
        "output_fields": {
            "proc.pid": "123",
            "proc.ppid": "1",
            "proc.name": "sleep",
            "proc.exepath": "/usr/bin/sleep",
            "user.name": "kali",
            "evt.num": 1,
        },
    }

    normalized = normalizer.normalize_event(event)

    assert normalized["host"]["hostname"] == "kali"
    assert normalized["host"]["host_id"] == expected_host_id
