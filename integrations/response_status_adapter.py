"""Read-only adapter for attaching M3 SOAR response updates to SOC alerts."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]
RESPONSE_SCHEMA_PATH = ROOT / "schemas" / "response_status_schema.json"
ALERT_SCHEMA_PATH = ROOT / "schemas" / "alert_schema.json"


def _load_validator(path):
    with path.open(encoding="utf-8") as file:
        schema = json.load(file)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _validation_errors(payload, schema_path):
    validator = _load_validator(schema_path)
    errors = sorted(
        validator.iter_errors(payload),
        key=lambda error: list(error.absolute_path),
    )
    return [
        f"{'.'.join(map(str, error.absolute_path)) or '<root>'}: {error.message}"
        for error in errors
    ]


def validate_response_status(response):
    """Return schema validation errors for one M3 response-status payload."""
    if not isinstance(response, dict):
        return ["<root>: response status must be a JSON object"]
    return _validation_errors(response, RESPONSE_SCHEMA_PATH)


def attach_response_update(alert, response):
    """Return a new alert with its matching, validated SOAR response attached.

    This function is deliberately stateless and read-only: it does not call
    SOAR actions, persist data, or mutate the supplied alert.
    """
    if not isinstance(alert, dict):
        raise TypeError("Alert must be a JSON object.")

    alert_errors = _validation_errors(alert, ALERT_SCHEMA_PATH)
    if alert_errors:
        raise ValueError("Invalid alert: " + "; ".join(alert_errors))

    response_errors = validate_response_status(response)
    if response_errors:
        raise ValueError("Invalid response status: " + "; ".join(response_errors))

    if alert["alert_id"] != response["alert_id"]:
        raise ValueError("Response alert_id does not match the target alert.")

    updated_alert = dict(alert)
    updated_alert["response"] = dict(response)
    return updated_alert
