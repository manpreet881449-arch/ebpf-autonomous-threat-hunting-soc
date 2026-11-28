import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from integrations.response_status_adapter import (
    attach_response_update,
    validate_response_status,
)


ROOT = Path(__file__).resolve().parents[1]


def load_sample():
    return json.loads(
        (ROOT / "soar" / "samples" / "response_status_sample.json").read_text(
            encoding="utf-8"
        )
    )



def valid_alert():
    return {
        "alert_id": "SOC-003",
        "timestamp": "2026-11-20T10:00:00Z",
        "event_timestamp": "2026-11-20T09:59:55Z",
        "title": "Suspicious Process Execution",
        "severity": "high",
        "status": "new",
        "host": {
            "host_id": "HOST-001",
            "hostname": "test-host"
        },
        "process_tree": [
            {
                "pid": 1200,
                "ppid": 800,
                "process_name": "suspicious.exe"
            }
        ],
        "evidence": [
            "Suspicious process execution detected"
        ],
        "rule_id": "PROC-001",
        "response": None
    }



def test_response_sample_matches_schema():
    schema = json.loads(
        (ROOT / "schemas" / "response_status_schema.json").read_text(
            encoding="utf-8"
        )
    )
    Draft202012Validator(
        schema, format_checker=FormatChecker()
    ).validate(load_sample())


def test_valid_response_has_no_validation_errors():
    assert validate_response_status(load_sample()) == []


def test_rejects_invalid_execution_status():
    response = load_sample()
    response["execution_status"] = "completed"
    assert any("execution_status" in error for error in validate_response_status(response))


def test_attaches_matching_response_without_mutating_input():
    alert = valid_alert()
    original = copy.deepcopy(alert)
    updated = attach_response_update(alert, load_sample())

    assert updated["response"]["response_id"] == "RSP-SOC-003-0001"
    assert alert == original


def test_rejects_response_for_different_alert():
    response = load_sample()
    response["alert_id"] = "SOC-OTHER"
    with pytest.raises(ValueError, match="does not match"):
        attach_response_update(valid_alert(), response)


def test_rejects_invalid_alert_envelope():
    alert = valid_alert()
    del alert["title"]
    with pytest.raises(ValueError, match="Invalid alert"):
        attach_response_update(alert, load_sample())


def test_rejects_non_object_response():
    assert validate_response_status([]) == [
        "<root>: response status must be a JSON object"
    ]
