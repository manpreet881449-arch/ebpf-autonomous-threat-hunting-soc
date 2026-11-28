import json
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "schemas"
    / "event_schema.json"
)


@lru_cache(maxsize=1)
def _get_validator():
    """Load and prepare the shared SOC event schema."""

    with SCHEMA_PATH.open("r", encoding="utf-8") as file:
        schema = json.load(file)

    Draft202012Validator.check_schema(schema)

    return Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )


def validate_event(event: dict) -> list[str]:
    """
    Validate a normalized telemetry event.

    Returns an empty list when valid.
    Otherwise, returns a list of validation errors.
    """

    if not isinstance(event, dict):
        return ["Event must be a JSON object."]

    validator = _get_validator()

    errors = sorted(
        validator.iter_errors(event),
        key=lambda error: list(error.absolute_path)
    )

    return [
        f"{'.'.join(map(str, error.absolute_path)) or '<root>'}: "
        f"{error.message}"
        for error in errors
    ]