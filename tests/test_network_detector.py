
import pytest
from datetime import datetime, timedelta, timezone

from detection_engine.network_detector import detect_network_threats


def make_event(
    event_id,
    timestamp,
    source_ip="192.168.1.10",
    destination_ip="192.168.1.20",
    destination_port=80,
    protocol="tcp",
):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": "network_connection",
        "source": "test",
        "host": {
            "host_id": "host-001",
            "hostname": "test-host",
        },
        "network": {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": 50000,
            "destination_port": destination_port,
            "protocol": protocol,
        },
    }


def make_timed_events(count, interval_seconds=1, **kwargs):
    start = datetime(
        2026, 11, 28, 10, 0, 0,
        tzinfo=timezone.utc,
    )

    return [
        make_event(
            f"timed-event-{i}",
            (
                start + timedelta(
                    seconds=i * interval_seconds
                )
            ).isoformat(),
            **kwargs,
        )
        for i in range(count)
    ]


# =========================================================
# Original network detection tests
# =========================================================

def test_detects_tcp_port_scan():
    events = [
        make_event(
            f"event-{port}",
            f"2026-11-27T10:00:{port:02d}Z",
            destination_port=port,
        )
        for port in range(20, 30)
    ]

    findings = detect_network_threats(events)

    assert any(
        finding["rule_id"] == "M2-NET-001"
        for finding in findings
    )


def test_does_not_flag_below_port_scan_threshold():
    events = [
        make_event(
            f"event-{port}",
            f"2026-11-27T10:00:{port:02d}Z",
            destination_port=port,
        )
        for port in range(20, 25)
    ]

    findings = detect_network_threats(events)

    assert not any(
        finding["rule_id"] == "M2-NET-001"
        for finding in findings
    )


def test_ignores_non_tcp_port_scanning():
    events = [
        make_event(
            f"event-{port}",
            f"2026-11-27T10:00:{port:02d}Z",
            destination_port=port,
            protocol="udp",
        )
        for port in range(20, 35)
    ]

    findings = detect_network_threats(events)

    assert not any(
        finding["rule_id"] == "M2-NET-001"
        for finding in findings
    )


def test_detects_configured_suspicious_destination():
    event = make_event(
        "event-1",
        "2026-11-27T10:00:00Z",
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
    )

    findings = detect_network_threats(
        [event],
        suspicious_destinations=["8.8.8.0/24"],
    )

    assert any(
        finding["rule_id"] == "M2-NET-002"
        for finding in findings
    )


def test_does_not_flag_unconfigured_public_destination():
    event = make_event(
        "event-1",
        "2026-11-27T10:00:00Z",
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
    )

    findings = detect_network_threats([event])

    assert not any(
        finding["rule_id"] == "M2-NET-002"
        for finding in findings
    )


def test_detects_repeated_outbound_connections():
    events = [
        make_event(
            f"event-{i}",
            f"2026-11-27T10:00:{i:02d}Z",
            source_ip="192.168.1.10",
            destination_ip="1.1.1.1",
            destination_port=443,
        )
        for i in range(20)
    ]

    findings = detect_network_threats(events)

    assert any(
        finding["rule_id"] == "M2-NET-003"
        for finding in findings
    )


def test_ignores_repeated_internal_connections():
    events = [
        make_event(
            f"event-{i}",
            f"2026-11-27T10:00:{i:02d}Z",
            source_ip="192.168.1.10",
            destination_ip="192.168.1.20",
        )
        for i in range(25)
    ]

    findings = detect_network_threats(events)

    assert not any(
        finding["rule_id"] == "M2-NET-003"
        for finding in findings
    )


def test_ignores_events_outside_network_event_type():
    event = make_event(
        "event-1",
        "2026-11-27T10:00:00Z",
    )
    event["event_type"] = "process_execution"

    assert detect_network_threats([event]) == []


def test_rejects_invalid_event_list():
    with pytest.raises(TypeError):
        detect_network_threats("not a list")


def test_rejects_invalid_event_entry():
    with pytest.raises(TypeError):
        detect_network_threats([None])


def test_rejects_invalid_threshold():
    with pytest.raises(ValueError):
        detect_network_threats([], port_scan_threshold=1)


def test_ignores_invalid_network_data():
    event = make_event(
        "event-1",
        "invalid-timestamp",
    )

    findings = detect_network_threats([event])

    assert findings == []


# =========================================================
# November 28: Network detection refinement tests
# =========================================================

def test_port_scan_detected_at_exact_threshold():
    events = make_timed_events(10)

    for i, event in enumerate(events):
        event["network"]["destination_port"] = 1000 + i

    findings = detect_network_threats(
        events,
        port_scan_threshold=10,
        window_seconds=60,
    )

    assert any(
        f["rule_id"] == "M2-NET-001"
        for f in findings
    )


def test_port_scan_not_detected_outside_time_window():
    events = make_timed_events(
        10,
        interval_seconds=10,
    )

    for i, event in enumerate(events):
        event["network"]["destination_port"] = 1000 + i

    findings = detect_network_threats(
        events,
        port_scan_threshold=10,
        window_seconds=30,
    )

    assert not any(
        f["rule_id"] == "M2-NET-001"
        for f in findings
    )


def test_repeated_connections_detected_at_exact_threshold():
    events = make_timed_events(
        20,
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        destination_port=443,
    )

    findings = detect_network_threats(
        events,
        repeated_connection_threshold=20,
        window_seconds=60,
    )

    assert any(
        f["rule_id"] == "M2-NET-003"
        for f in findings
    )


def test_repeated_connections_not_detected_outside_time_window():
    events = make_timed_events(
        20,
        interval_seconds=4,
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        destination_port=443,
    )

    findings = detect_network_threats(
        events,
        repeated_connection_threshold=20,
        window_seconds=30,
    )

    assert not any(
        f["rule_id"] == "M2-NET-003"
        for f in findings
    )


def test_invalid_source_ip_is_ignored():
    event = make_event(
        "invalid-source",
        "2026-11-28T10:00:00Z",
    )

    event["network"]["source_ip"] = "not-an-ip"

    assert detect_network_threats([event]) == []


def test_invalid_destination_ip_is_ignored():
    event = make_event(
        "invalid-destination",
        "2026-11-28T10:00:00Z",
    )

    event["network"]["destination_ip"] = "not-an-ip"

    assert detect_network_threats([event]) == []


def test_numeric_ip_fields_are_ignored():
    event = make_event(
        "numeric-ip",
        "2026-11-28T10:00:00Z",
    )

    event["network"]["source_ip"] = 123

    assert detect_network_threats([event]) == []


def test_invalid_destination_port_is_ignored():
    event = make_event(
        "invalid-port",
        "2026-11-28T10:00:00Z",
    )

    event["network"]["destination_port"] = "eighty"

    findings = detect_network_threats([event])

    assert not any(
        f["rule_id"] == "M2-NET-001"
        for f in findings
    )


def test_invalid_suspicious_destination_raises_error():
    event = make_event(
        "event-1",
        "2026-11-28T10:00:00Z",
    )

    with pytest.raises(ValueError):
        detect_network_threats(
            [event],
            suspicious_destinations=["not-an-ip"],
        )


def test_suspicious_destinations_must_be_a_list():
    with pytest.raises(TypeError):
        detect_network_threats(
            [],
            suspicious_destinations="8.8.8.8",
        )


def test_boolean_threshold_is_rejected():
    with pytest.raises(ValueError):
        detect_network_threats(
            [],
            port_scan_threshold=True,
        )


def test_zero_time_window_is_rejected():
    with pytest.raises(ValueError):
        detect_network_threats(
            [],
            window_seconds=0,
        )
