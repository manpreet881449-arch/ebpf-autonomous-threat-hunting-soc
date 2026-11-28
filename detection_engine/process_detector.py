
"""Heuristic process detection for normalized SOC telemetry events."""

import re
from typing import Any

from .rule_config import load_rule_config


# Default detection rule definitions
RULES = {
    "M2-PROC-001": {
        "name": "Remote content piped into shell",
        "severity": "high",
        "description": (
            "A command appears to download remote content and pipe it "
            "directly into a shell."
        ),
    },
    "M2-PROC-002": {
        "name": "Encoded shell command execution",
        "severity": "high",
        "description": (
            "A shell command appears to decode Base64 content for execution."
        ),
    },
    "M2-PROC-003": {
        "name": "Execution from temporary directory",
        "severity": "medium",
        "description": (
            "A process executable is located in a temporary directory."
        ),
    },
}


# Detection patterns
REMOTE_PIPE_PATTERN = re.compile(
    r"(?:curl|wget)\b.*\|\s*(?:sh|bash)\b",
    re.IGNORECASE,
)

ENCODED_SHELL_PATTERN = re.compile(
    r"(?:base64\s+-d|base64\s+--decode).*(?:sh|bash)|"
    r"(?:sh|bash).*(?:base64\s+-d|base64\s+--decode)",
    re.IGNORECASE,
)

TEMP_DIRECTORY_PATTERN = re.compile(
    r"^(?:/tmp/|/var/tmp/|/dev/shm/)",
    re.IGNORECASE,
)


def _get_process(event: dict[str, Any]) -> dict[str, Any] | None:
    """Return the process object if it is valid."""

    process = event.get("process")

    if not isinstance(process, dict):
        return None

    return process


def _create_finding(
    rule_id: str,
    event: dict[str, Any],
    process: dict[str, Any],
    matched_value: str,
    severity: str | None = None,
) -> dict[str, Any]:
    """Create a standardized detection finding."""

    rule = RULES[rule_id]

    return {
        "rule_id": rule_id,
        "rule_name": rule["name"],
        "severity": severity or rule["severity"],
        "description": rule["description"],
        "event_id": event.get("event_id"),
        "host": event.get("host"),
        "process": {
            "pid": process.get("pid"),
            "ppid": process.get("ppid"),
            "name": process.get("name"),
            "executable": process.get("executable"),
        },
        "evidence": [matched_value],
    }


def _is_rule_enabled(
    rule_config: dict[str, dict[str, Any]],
    rule_id: str,
) -> bool:
    """Check whether a detection rule is enabled."""

    settings = rule_config.get(rule_id, {})

    return settings.get("enabled", True)


def _get_rule_severity(
    rule_config: dict[str, dict[str, Any]],
    rule_id: str,
) -> str | None:
    """Return a configured severity override, if provided."""

    settings = rule_config.get(rule_id, {})

    return settings.get("severity")


def detect_suspicious_processes(
    event: dict[str, Any],
    rule_config: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Detect suspicious process activity using configurable rules.

    Args:
        event: Normalized telemetry event.
        rule_config: Optional rule configuration. If omitted, the
            default configuration file is loaded.

    Returns:
        A list of detection findings.
    """

    if not isinstance(event, dict):
        raise TypeError("Event must be a JSON object.")

    # Only process execution events are evaluated.
    if event.get("event_type") != "process_execution":
        return []

    process = _get_process(event)

    if process is None:
        return []

    # Load the default configuration when no custom configuration is given.
    if rule_config is None:
        rule_config = load_rule_config()

    findings = []

    cmdline = process.get("cmdline")
    executable = process.get("executable")

    # Rule 1: Remote content piped directly into a shell.
    rule_id = "M2-PROC-001"

    if (
        isinstance(cmdline, str)
        and _is_rule_enabled(rule_config, rule_id)
        and REMOTE_PIPE_PATTERN.search(cmdline)
    ):
        findings.append(
            _create_finding(
                rule_id,
                event,
                process,
                cmdline,
                _get_rule_severity(rule_config, rule_id),
            )
        )

    # Rule 2: Encoded shell command execution.
    rule_id = "M2-PROC-002"

    if (
        isinstance(cmdline, str)
        and _is_rule_enabled(rule_config, rule_id)
        and ENCODED_SHELL_PATTERN.search(cmdline)
    ):
        findings.append(
            _create_finding(
                rule_id,
                event,
                process,
                cmdline,
                _get_rule_severity(rule_config, rule_id),
            )
        )

    # Rule 3: Execution from a temporary directory.
    rule_id = "M2-PROC-003"

    if (
        isinstance(executable, str)
        and _is_rule_enabled(rule_config, rule_id)
        and TEMP_DIRECTORY_PATTERN.search(executable)
    ):
        findings.append(
            _create_finding(
                rule_id,
                event,
                process,
                executable,
                _get_rule_severity(rule_config, rule_id),
            )
        )

    return findings
