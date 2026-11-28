
"""Convert M2 detection findings into canonical SOC alerts."""
from detection_engine.alert_validator import validate_alert

from datetime import datetime, timezone
from uuid import uuid4


VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}

NETWORK_FIELDS = (
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
)


def create_alert(finding, event, process_tree=None):
    """
    Convert a detection finding into a canonical SOC alert.

    Args:
        finding (dict): Detection finding produced by the M2 detector.
        event (dict): Original normalized telemetry event.
        process_tree (list, optional): Root-to-leaf process ancestry.
                                      The suspicious process must be last.

    Returns:
        dict: Canonical SOC alert.

    Raises:
        TypeError: If inputs have incorrect types.
        ValueError: If required fields or values are invalid.
    """

    if not isinstance(finding, dict):
        raise TypeError("finding must be a dictionary")

    if not isinstance(event, dict):
        raise TypeError("event must be a dictionary")

    if process_tree is not None and not isinstance(process_tree, list):
        raise TypeError("process_tree must be a list or None")

    # Validate required finding fields.
    required_finding_fields = ("rule_id", "rule_name", "severity")

    for field in required_finding_fields:
        value = finding.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"finding.{field} must be a non-empty string")

    # Validate severity.
    severity = finding["severity"].lower()

    if severity not in VALID_SEVERITIES:
        raise ValueError(
            f"Invalid severity: {finding['severity']}. "
            f"Expected one of {sorted(VALID_SEVERITIES)}"
        )

    # Validate source event timestamp.
    event_timestamp = event.get("timestamp")

    if not isinstance(event_timestamp, str) or not event_timestamp.strip():
        raise ValueError("event.timestamp must be a non-empty string")

    try:
        datetime.fromisoformat(event_timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("event.timestamp must be a valid ISO 8601 timestamp") from exc

    # Validate host identity.
    host = event.get("host")

    if not isinstance(host, dict):
        host = finding.get("host")

    if not isinstance(host, dict):
        raise ValueError("A valid host object is required")

    host_id = host.get("host_id")

    if not isinstance(host_id, str) or not host_id.strip():
        raise ValueError("host.host_id must be a non-empty string")

    # Copy host details to avoid modifying the original event.
    alert_host = host.copy()

    # Validate evidence.
    evidence = finding.get("evidence", [])

    if not isinstance(evidence, list):
        raise TypeError("finding.evidence must be a list")

    if not all(isinstance(item, str) for item in evidence):
        raise ValueError("Every evidence item must be a string")

    # Validate process tree.
    if process_tree is None:
        process_tree = []

    if not all(isinstance(node, dict) for node in process_tree):
        raise ValueError("Every process_tree item must be a dictionary")

    # Generate alert creation timestamp in UTC.
    alert_timestamp = datetime.now(timezone.utc).isoformat()

    # Build canonical alert.
    alert = {
        "alert_id": f"SOC-{uuid4().hex}",
        "timestamp": alert_timestamp,
        "event_timestamp": event_timestamp,
        "title": finding["rule_name"],
        "severity": severity,
        "status": "new",
        "host": alert_host,
        "process_tree": process_tree,
        "evidence": evidence.copy(),
        "rule_id": finding["rule_id"],
        "event_id": event.get("event_id"),
        "description": finding.get("description", ""),
        "response": None,
    }

    # Preserve only agreed canonical network fields.
    network = event.get("network")

    if isinstance(network, dict):
        canonical_network = {
            field: network[field]
            for field in NETWORK_FIELDS
            if field in network
        }

        if canonical_network:
            alert["network"] = canonical_network
            
    validate_alert(alert)
    return alert
