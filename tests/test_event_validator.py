from detection_engine.event_validator import validate_event


def valid_event():
    return {
        "event_id": "EVT-001",
        "timestamp": "2026-11-18T09:00:00Z",
        "event_type": "process_execution",
        "source": "tetragon",
        "host": {
            "hostname": "test-linux",
            "host_id": "HOST-001"
        },
        "process": {
            "pid": 1200,
            "ppid": 1000,
            "name": "bash",
            "executable": "/bin/bash"
        }
    }


def test_valid_event():
    errors = validate_event(valid_event())
    assert errors == []


def test_missing_required_field():
    event = valid_event()
    del event["event_id"]

    errors = validate_event(event)

    assert len(errors) > 0
    assert any("event_id" in error for error in errors)


def test_invalid_process_pid():
    event = valid_event()
    event["process"]["pid"] = "not-a-number"

    errors = validate_event(event)

    assert len(errors) > 0


def test_invalid_timestamp():
    event = valid_event()
    event["timestamp"] = "not-a-valid-timestamp"

    errors = validate_event(event)

    assert len(errors) > 0


def test_non_object_event():
    errors = validate_event(["invalid"])

    assert errors == ["Event must be a JSON object."]
