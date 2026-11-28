"""Tests for canonical SOC alert generation."""

from datetime import datetime, timezone
import pytest
from detection_engine.alert_generator import create_alert


@pytest.fixture
def sample_finding():
    return {
        "rule_id": "M2-PROC-003",
        "rule_name": "Execution from temporary directory",
        "severity": "medium",
        "description": "Suspicious execution detected.",
        "event_id": "EVT-001",
        "evidence": ["/tmp/suspicious.sh"],
    }

@pytest.fixture
def sample_event():
    return {
        "event_id": "EVT-001",
        "timestamp": "2026-11-22T10:30:00Z",
        "event_type": "process_execution",
        "source": "tetragon",
        "host": {
            "host_id": "HOST-001",
            "hostname": "linux-server",
        },
        "process": {
            "pid": 200,
            "ppid": 100,
            "name": "bash",
            "executable": "/bin/bash",
        },
        "network": {
            "source_ip": "192.168.1.10",
            "destination_ip": "10.0.0.5",
            "destination_port": 443,
            "protocol": "tcp",
            "unrelated_field": "should not be copied",
        },
    }

@pytest.fixture
def sample_process_tree():
    return [
        {
            "pid": 1,
            "ppid": 0,
            "name": "init",
        },
        {
            "pid": 100,
            "ppid": 1,
            "name": "bash",
        },
        {
            "pid": 200,
            "ppid": 100,
            "name": "suspicious.sh",
        },
    ]


def test_create_canonical_alert(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert alert["alert_id"].startswith("SOC-")
    assert alert["title"] == sample_finding["rule_name"]
    assert alert["severity"] == "medium"
    assert alert["status"] == "new"
    assert alert["rule_id"] == "M2-PROC-003"
    assert alert["event_id"] == "EVT-001"
    assert alert["description"] == sample_finding["description"]


def test_alert_contains_host_identity(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert alert["host"]["host_id"] == "HOST-001"
    assert alert["host"]["hostname"] == "linux-server"


def test_missing_host_raises_error(sample_finding, sample_event):
    sample_event.pop("host")

    with pytest.raises(ValueError, match="host"):
        create_alert(sample_finding, sample_event)


def test_missing_host_id_raises_error(sample_finding, sample_event):
    sample_event["host"].pop("host_id")

    with pytest.raises(ValueError, match="host.host_id"):
        create_alert(sample_finding, sample_event)


def test_empty_host_id_raises_error(sample_finding, sample_event):
    sample_event["host"]["host_id"] = ""

    with pytest.raises(ValueError, match="host.host_id"):
        create_alert(sample_finding, sample_event)


def test_host_can_fallback_to_finding(
    sample_finding,
    sample_event,
):
    sample_finding["host"] = {
        "host_id": "HOST-002",
        "hostname": "backup-server",
    }
    sample_event.pop("host")

    alert = create_alert(sample_finding, sample_event)

    assert alert["host"]["host_id"] == "HOST-002"


def test_alert_timestamp_is_utc(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    parsed_timestamp = datetime.fromisoformat(
        alert["timestamp"]
    )

    assert parsed_timestamp.tzinfo is not None
    assert parsed_timestamp.utcoffset() == timezone.utc.utcoffset(
        parsed_timestamp
    )


def test_event_timestamp_is_preserved(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert alert["event_timestamp"] == sample_event["timestamp"]


def test_alert_timestamp_is_separate_from_event_timestamp(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert "timestamp" in alert
    assert "event_timestamp" in alert


def test_network_fields_are_preserved(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert alert["network"] == {
        "source_ip": "192.168.1.10",
        "destination_ip": "10.0.0.5",
        "destination_port": 443,
        "protocol": "tcp",
    }

    assert "unrelated_field" not in alert["network"]


def test_missing_network_is_allowed(
    sample_finding,
    sample_event,
):
    sample_event.pop("network")

    alert = create_alert(sample_finding, sample_event)

    assert "network" not in alert


def test_process_tree_is_preserved(
    sample_finding,
    sample_event,
    sample_process_tree,
):
    alert = create_alert(
        sample_finding,
        sample_event,
        sample_process_tree,
    )

    assert alert["process_tree"] == sample_process_tree
    assert alert["process_tree"][0]["pid"] == 1
    assert alert["process_tree"][-1]["pid"] == 200


def test_missing_process_tree_defaults_to_empty_list(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert alert["process_tree"] == []


def test_invalid_process_tree_item_raises_error(
    sample_finding,
    sample_event,
):
    with pytest.raises(ValueError, match="process_tree"):
        create_alert(
            sample_finding,
            sample_event,
            [{"pid": 100}, "invalid"],
        )


def test_evidence_is_preserved(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert alert["evidence"] == ["/tmp/suspicious.sh"]


def test_evidence_must_be_a_list(
    sample_finding,
    sample_event,
):
    sample_finding["evidence"] = "invalid evidence"

    with pytest.raises(TypeError, match="evidence"):
        create_alert(sample_finding, sample_event)


def test_evidence_items_must_be_strings(
    sample_finding,
    sample_event,
):
    sample_finding["evidence"] = [123]

    with pytest.raises(ValueError, match="evidence"):
        create_alert(sample_finding, sample_event)


def test_invalid_severity_raises_error(
    sample_finding,
    sample_event,
):
    sample_finding["severity"] = "unknown"

    with pytest.raises(ValueError, match="severity"):
        create_alert(sample_finding, sample_event)


@pytest.mark.parametrize(
    "severity",
    ["critical", "high", "medium", "low", "info"],
)
def test_all_valid_severities(
    sample_finding,
    sample_event,
    severity,
):
    sample_finding["severity"] = severity

    alert = create_alert(sample_finding, sample_event)

    assert alert["severity"] == severity


def test_severity_is_normalized_to_lowercase(
    sample_finding,
    sample_event,
):
    sample_finding["severity"] = "HIGH"

    alert = create_alert(sample_finding, sample_event)

    assert alert["severity"] == "high"


@pytest.mark.parametrize(
    "field",
    ["rule_id", "rule_name", "severity"],
)
def test_missing_required_finding_field_raises_error(
    sample_finding,
    sample_event,
    field,
):
    sample_finding.pop(field)

    with pytest.raises(ValueError):
        create_alert(sample_finding, sample_event)


def test_empty_rule_id_raises_error(
    sample_finding,
    sample_event,
):
    sample_finding["rule_id"] = ""

    with pytest.raises(ValueError, match="rule_id"):
        create_alert(sample_finding, sample_event)


def test_missing_timestamp_raises_error(
    sample_finding,
    sample_event,
):
    sample_event.pop("timestamp")

    with pytest.raises(ValueError, match="timestamp"):
        create_alert(sample_finding, sample_event)


def test_invalid_timestamp_raises_error(
    sample_finding,
    sample_event,
):
    sample_event["timestamp"] = "not-a-timestamp"

    with pytest.raises(ValueError, match="ISO 8601"):
        create_alert(sample_finding, sample_event)


def test_non_dictionary_finding_raises_error(sample_event):
    with pytest.raises(TypeError, match="finding"):
        create_alert("invalid", sample_event)


def test_non_dictionary_event_raises_error(sample_finding):
    with pytest.raises(TypeError, match="event"):
        create_alert(sample_finding, "invalid")


def test_invalid_process_tree_type_raises_error(
    sample_finding,
    sample_event,
):
    with pytest.raises(TypeError, match="process_tree"):
        create_alert(
            sample_finding,
            sample_event,
            "invalid",
        )


def test_alert_ids_are_unique(
    sample_finding,
    sample_event,
):
    alert_one = create_alert(sample_finding, sample_event)
    alert_two = create_alert(sample_finding, sample_event)

    assert alert_one["alert_id"] != alert_two["alert_id"]


def test_response_defaults_to_none(
    sample_finding,
    sample_event,
):
    alert = create_alert(sample_finding, sample_event)

    assert alert["response"] is None


def test_original_event_is_not_modified(
    sample_finding,
    sample_event,
):
    original_event = {
        **sample_event,
        "host": sample_event["host"].copy(),
    }

    create_alert(sample_finding, sample_event)

    assert sample_event == original_event