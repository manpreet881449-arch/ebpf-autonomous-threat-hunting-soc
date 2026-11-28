
import json

import pytest

from detection_engine.rule_config import load_rule_config


def write_config(tmp_path, content):
    """Write a temporary configuration file for testing."""
    config_path = tmp_path / "detection_rules.json"
    config_path.write_text(
        json.dumps(content),
        encoding="utf-8",
    )
    return config_path


def test_loads_valid_rule_configuration(tmp_path):
    config = {
        "rules": {
            "M2-PROC-001": {
                "enabled": True,
                "severity": "high",
            },
            "M2-PROC-002": {
                "enabled": False,
                "severity": "medium",
            },
        }
    }

    config_path = write_config(tmp_path, config)

    result = load_rule_config(config_path)

    assert result["M2-PROC-001"]["enabled"] is True
    assert result["M2-PROC-001"]["severity"] == "high"

    assert result["M2-PROC-002"]["enabled"] is False
    assert result["M2-PROC-002"]["severity"] == "medium"


def test_missing_configuration_file_raises_error(tmp_path):
    config_path = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):
        load_rule_config(config_path)


def test_invalid_json_raises_error(tmp_path):
    config_path = tmp_path / "invalid.json"
    config_path.write_text(
        '{"rules": invalid}',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="invalid JSON"):
        load_rule_config(config_path)


def test_configuration_must_be_json_object(tmp_path):
    config_path = tmp_path / "invalid.json"
    config_path.write_text(
        '["invalid", "configuration"]',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="JSON object"):
        load_rule_config(config_path)


def test_missing_rules_object_raises_error(tmp_path):
    config_path = write_config(
        tmp_path,
        {"settings": {}},
    )

    with pytest.raises(ValueError, match="'rules'"):
        load_rule_config(config_path)


def test_rules_must_be_object(tmp_path):
    config_path = write_config(
        tmp_path,
        {"rules": []},
    )

    with pytest.raises(ValueError, match="'rules'"):
        load_rule_config(config_path)


def test_invalid_enabled_value_raises_error(tmp_path):
    config_path = write_config(
        tmp_path,
        {
            "rules": {
                "M2-PROC-001": {
                    "enabled": "yes",
                    "severity": "high",
                }
            }
        },
    )

    with pytest.raises(ValueError, match="enabled"):
        load_rule_config(config_path)


def test_invalid_severity_raises_error(tmp_path):
    config_path = write_config(
        tmp_path,
        {
            "rules": {
                "M2-PROC-001": {
                    "enabled": True,
                    "severity": "urgent",
                }
            }
        },
    )

    with pytest.raises(ValueError, match="severity"):
        load_rule_config(config_path)


def test_missing_optional_settings_use_defaults(tmp_path):
    config_path = write_config(
        tmp_path,
        {
            "rules": {
                "M2-PROC-001": {}
            }
        },
    )

    result = load_rule_config(config_path)

    assert result["M2-PROC-001"]["enabled"] is True
    assert result["M2-PROC-001"]["severity"] is None


def test_rule_settings_must_be_object(tmp_path):
    config_path = write_config(
        tmp_path,
        {
            "rules": {
                "M2-PROC-001": "enabled"
            }
        },
    )

    with pytest.raises(ValueError, match="object of settings"):
        load_rule_config(config_path)
