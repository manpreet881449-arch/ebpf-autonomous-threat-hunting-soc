"""Validate canonical SOC alerts against the M2 JSON schema."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "schemas"
    / "alert_schema.json"
)


def load_alert_schema():
    """Load and verify the canonical alert JSON schema."""

    with SCHEMA_PATH.open("r", encoding="utf-8") as schema_file:
        schema = json.load(schema_file)

    Draft202012Validator.check_schema(schema)

    return schema


ALERT_SCHEMA = load_alert_schema()

ALERT_VALIDATOR = Draft202012Validator(
    ALERT_SCHEMA,
    format_checker=FormatChecker(),
)


def validate_alert(alert):
    """
    Validate an alert against the canonical M2 alert schema.

    Raises:
        jsonschema.ValidationError: If the alert violates the schema.
    """

    ALERT_VALIDATOR.validate(alert)

    return True