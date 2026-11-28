
import pytest

from detection_engine.event_correlator import correlate_events


def create_event(
    event_id,
    pid,
    ppid,
    timestamp="2026-11-18T09:00:00Z",
    host_id="HOST-001"
):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": "process_execution",
        "source": "tetragon",
        "host": {
            "hostname": "test-linux",
            "host_id": host_id
        },
        "process": {
            "pid": pid,
            "ppid": ppid,
            "name": "bash",
            "executable": "/bin/bash"
        }
    }


def test_correlate_events_from_same_process():
    event1 = create_event("EVT-001", 1200, 1000)
    event2 = create_event("EVT-002", 1200, 1000)

    result = correlate_events([event1, event2])

    assert len(result) == 1
    assert len(result[0]) == 2


def test_correlate_parent_child_processes():
    parent = create_event("EVT-001", 1200, 1000)
    child = create_event("EVT-002", 4521, 1200)

    result = correlate_events([parent, child])

    assert len(result) == 1
    assert len(result[0]) == 2


def test_do_not_correlate_different_hosts():
    event1 = create_event("EVT-001", 1200, 1000, host_id="HOST-001")
    event2 = create_event("EVT-002", 1200, 1000, host_id="HOST-002")

    result = correlate_events([event1, event2])

    assert result == []


def test_do_not_correlate_events_outside_time_window():
    event1 = create_event(
        "EVT-001", 1200, 1000,
        timestamp="2026-11-18T09:00:00Z"
    )

    event2 = create_event(
        "EVT-002", 1200, 1000,
        timestamp="2026-11-18T09:02:00Z"
    )

    result = correlate_events(
        [event1, event2],
        window_seconds=60
    )

    assert result == []


def test_ignore_events_without_process_details():
    event1 = create_event("EVT-001", 1200, 1000)
    event2 = {
        "event_id": "EVT-002",
        "timestamp": "2026-11-18T09:00:10Z",
        "host": {
            "host_id": "HOST-001"
        }
    }

    result = correlate_events([event1, event2])

    assert result == []


def test_ignore_events_without_valid_timestamps():
    event1 = create_event("EVT-001", 1200, 1000)
    event2 = create_event("EVT-002", 1200, 1000)

    event2["timestamp"] = "invalid-timestamp"

    result = correlate_events([event1, event2])

    assert result == []


def test_unrelated_events_are_not_returned():
    event1 = create_event("EVT-001", 1200, 1000)
    event2 = create_event("EVT-002", 4500, 3000)

    result = correlate_events([event1, event2])

    assert result == []


def test_reject_invalid_window():
    event = create_event("EVT-001", 1200, 1000)

    with pytest.raises(ValueError):
        correlate_events([event], window_seconds=-1)


def test_reject_non_list_input():
    with pytest.raises(TypeError):
        correlate_events("invalid")


def test_correlate_transitive_process_events():
    event1 = create_event("EVT-001", 1000, 500)
    event2 = create_event("EVT-002", 1200, 1000)
    event3 = create_event("EVT-003", 1500, 1200)

    result = correlate_events([event1, event2, event3])

    assert len(result) == 1
    assert len(result[0]) == 3
