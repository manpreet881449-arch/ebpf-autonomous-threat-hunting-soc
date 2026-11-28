"""Load and validate process detection rule configuration."""

import json
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = (
    Path(__file__).resolve().parent.parent
    / "config"
    / "detection_rules.json"
)

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def load_rule_config(
    config_path: str | Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Load enabled states and severity overrides for detection rules."""

    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH

    try:
        with path.open("r", encoding="utf-8") as config_file:
            config = json.load(config_file)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Detection rule configuration not found: {path}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError("Detection rule configuration contains invalid JSON.") from exc

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object.")

    rules = config.get("rules")

    if not isinstance(rules, dict):
        raise ValueError("'rules' must be a JSON object.")

    validated_rules = {}

    for rule_id, settings in rules.items():
        if not isinstance(rule_id, str) or not isinstance(settings, dict):
            raise ValueError("Each rule must have an ID and an object of settings.")

        enabled = settings.get("enabled", True)
        severity = settings.get("severity")

        if not isinstance(enabled, bool):
            raise ValueError(f"'enabled' must be a boolean for {rule_id}.")

        if severity is not None:
            if not isinstance(severity, str) or severity not in VALID_SEVERITIES:
                raise ValueError(f"Invalid severity for {rule_id}.")

        validated_rules[rule_id] = {
            "enabled": enabled,
            "severity": severity,
        }

    return validated_rules
