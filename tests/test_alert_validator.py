"""Tests for canonical SOC alert schema validation."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import ValidationError

from detection_engine.alert_validator import validate_alert


SAMPLE_ALERT_PATH = (
    Path(__file__).resolve().parent.parent
    / "samples"
    / "alerts"
    / "process_detection_alert.json"
)


@pytest.fixture
def sample_alert():
    with SAMPLE_ALERT_PATH.open("r", encoding="utf-8") as alert_file:
        return json.load(alert_file)


def test_valid_sample_alert_passes_schema(sample_alert):
    assert validate_alert(sample_alert) is True


def test_missing_required_field_fails(sample_alert):
    sample_alert.pop("alert_id")

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


@pytest.mark.parametrize(
    "severity",
    ["unknown", "urgent", "", 123],
)
def test_invalid_severity_fails(sample_alert, severity):
    sample_alert["severity"] = severity

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


@pytest.mark.parametrize(
    "status",
    ["pending", "blocked", "", 123],
)
def test_invalid_status_fails(sample_alert, status):
    sample_alert["status"] = status

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


@pytest.mark.parametrize(
    "field",
    ["timestamp", "event_timestamp"],
)
def test_invalid_timestamp_format_fails(sample_alert, field):
    sample_alert[field] = "not-a-valid-timestamp"

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


def test_invalid_host_structure_fails(sample_alert):
    sample_alert["host"] = "invalid-host"

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


def test_missing_host_id_fails(sample_alert):
    sample_alert["host"].pop("host_id")

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


def test_invalid_evidence_type_fails(sample_alert):
    sample_alert["evidence"] = "invalid-evidence"

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


def test_non_string_evidence_item_fails(sample_alert):
    sample_alert["evidence"] = [123]

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


def test_invalid_process_tree_item_fails(sample_alert):
    sample_alert["process_tree"] = ["invalid-process"]

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


def test_invalid_network_port_type_fails(sample_alert):
    sample_alert["network"]["destination_port"] = "443"

    with pytest.raises(ValidationError):
        validate_alert(sample_alert)


def test_original_sample_alert_is_not_modified(sample_alert):
    original = copy.deepcopy(sample_alert)

    validate_alert(sample_alert)

    assert sample_alert == original