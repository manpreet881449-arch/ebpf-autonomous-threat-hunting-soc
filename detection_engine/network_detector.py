
from collections import Counter, defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network


NETWORK_EVENT_TYPE = "network_connection"

DEFAULT_PORT_SCAN_THRESHOLD = 10
DEFAULT_REPEATED_CONNECTION_THRESHOLD = 20
DEFAULT_WINDOW_SECONDS = 60


def _parse_timestamp(value):
    """Parse an ISO-8601 timestamp into a timezone-aware datetime."""
    if not isinstance(value, str):
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed
    except ValueError:
        return None


def _is_outbound(source_ip, destination_ip):
    """Identify connections from private sources to public destinations."""
    try:
        source = ip_address(source_ip)
        destination = ip_address(destination_ip)

        return not source.is_global and destination.is_global
    except ValueError:
        return False


def _matches_suspicious_destination(destination_ip, indicators):
    """Check whether an IP matches a configured IP or CIDR indicator."""
    try:
        address = ip_address(destination_ip)

        for indicator in indicators:
            try:
                if address in ip_network(indicator, strict=False):
                    return True
            except ValueError:
                continue

    except ValueError:
        return False

    return False


def _build_finding(
    rule_id,
    rule_name,
    severity,
    description,
    events,
    evidence,
):
    """Build a standardized network detection finding."""
    first_event = events[0]
    first_network = first_event.get("network", {})

    event_ids = [
        event.get("event_id")
        for event in events
        if event.get("event_id") is not None
    ]

    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "description": description,
        "event_id": event_ids[0] if event_ids else None,
        "event_ids": event_ids,
        "host": first_event.get("host") or {},
        "network": {
            "source_ip": first_network.get("source_ip"),
            "destination_ip": first_network.get("destination_ip"),
            "source_port": first_network.get("source_port"),
            "destination_port": first_network.get("destination_port"),
            "protocol": first_network.get("protocol"),
        },
        "evidence": evidence,
    }


def detect_network_threats(
    events,
    *,
    port_scan_threshold=DEFAULT_PORT_SCAN_THRESHOLD,
    repeated_connection_threshold=DEFAULT_REPEATED_CONNECTION_THRESHOLD,
    window_seconds=DEFAULT_WINDOW_SECONDS,
    suspicious_destinations=None,
):
    """
    Detect suspicious activity from normalized network events.

    M2-NET-001: Possible TCP Port Scan
    M2-NET-002: Connection to Suspicious Destination
    M2-NET-003: Repeated Outbound Connections
    """

    # ---------------------------------------------------------
    # Configuration validation
    # ---------------------------------------------------------

    if not isinstance(events, list):
        raise TypeError("events must be a list")

    if (
        not isinstance(port_scan_threshold, int)
        or isinstance(port_scan_threshold, bool)
        or port_scan_threshold < 2
    ):
        raise ValueError(
            "port_scan_threshold must be an integer of at least 2"
        )

    if (
        not isinstance(repeated_connection_threshold, int)
        or isinstance(repeated_connection_threshold, bool)
        or repeated_connection_threshold < 2
    ):
        raise ValueError(
            "repeated_connection_threshold must be an integer of at least 2"
        )

    if (
        not isinstance(window_seconds, (int, float))
        or isinstance(window_seconds, bool)
        or window_seconds <= 0
    ):
        raise ValueError("window_seconds must be a positive number")

    if suspicious_destinations is None:
        suspicious_destinations = []

    if not isinstance(suspicious_destinations, list):
        raise TypeError("suspicious_destinations must be a list")

    for indicator in suspicious_destinations:
        if not isinstance(indicator, str):
            raise TypeError(
                "Each suspicious destination must be a string"
            )

        try:
            ip_network(indicator, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Invalid suspicious destination indicator: {indicator}"
            ) from exc

    # ---------------------------------------------------------
    # Normalize network events
    # ---------------------------------------------------------

    normalized_events = []

    for event in events:

        if not isinstance(event, dict):
            raise TypeError("Each event must be a dictionary")

        if event.get("event_type") != NETWORK_EVENT_TYPE:
            continue

        network = event.get("network")

        if not isinstance(network, dict):
            continue

        source_ip = network.get("source_ip")
        destination_ip = network.get("destination_ip")
        timestamp = _parse_timestamp(event.get("timestamp"))

        if (
            not isinstance(source_ip, str)
            or not isinstance(destination_ip, str)
            or timestamp is None
        ):
            continue

        try:
            ip_address(source_ip)
            ip_address(destination_ip)
        except ValueError:
            continue

        normalized_events.append({
            "event": event,
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "destination_port": network.get("destination_port"),
            "protocol": str(network.get("protocol", "")).lower(),
        })

    findings = []

    # ---------------------------------------------------------
    # M2-NET-001: Possible TCP Port Scanning
    # ---------------------------------------------------------

    scan_groups = defaultdict(list)

    for item in normalized_events:

        if item["protocol"] != "tcp":
            continue

        port = item["destination_port"]

        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            continue

        key = (
            item["source_ip"],
            item["destination_ip"],
        )

        scan_groups[key].append(item)

    for (source_ip, destination_ip), group in scan_groups.items():

        group.sort(key=lambda item: item["timestamp"])

        left = 0
        port_counts = Counter()
        matched_events = None

        for right, current in enumerate(group):

            port = current["destination_port"]
            port_counts[port] += 1

            while (
                current["timestamp"] - group[left]["timestamp"]
            ).total_seconds() > window_seconds:

                old_port = group[left]["destination_port"]
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

                left += 1

            if len(port_counts) >= port_scan_threshold:
                matched_events = group[left:right + 1]
                break

        if matched_events:

            ports = sorted({
                item["destination_port"]
                for item in matched_events
            })

            source_events = [
                item["event"]
                for item in matched_events
            ]

            findings.append(_build_finding(
                rule_id="M2-NET-001",
                rule_name="Possible TCP Port Scan",
                severity="medium",
                description=(
                    f"Source {source_ip} contacted "
                    f"{len(ports)} different TCP ports on "
                    f"{destination_ip} within "
                    f"{window_seconds} seconds."
                ),
                events=source_events,
                evidence=[
                    f"Source IP: {source_ip}",
                    f"Destination IP: {destination_ip}",
                    f"Distinct destination ports: {ports}",
                    f"Port scan threshold: {port_scan_threshold}",
                    f"Observation window: {window_seconds} seconds",
                ],
            ))

    # ---------------------------------------------------------
    # M2-NET-002: Suspicious Outbound Destinations
    # ---------------------------------------------------------

    for item in normalized_events:

        if not _is_outbound(
            item["source_ip"],
            item["destination_ip"],
        ):
            continue

        if not _matches_suspicious_destination(
            item["destination_ip"],
            suspicious_destinations,
        ):
            continue

        event = item["event"]
        network = event["network"]

        findings.append(_build_finding(
            rule_id="M2-NET-002",
            rule_name="Connection to Suspicious Destination",
            severity="high",
            description=(
                "An outbound connection matched a configured "
                "suspicious destination indicator."
            ),
            events=[event],
            evidence=[
                f"Source IP: {item['source_ip']}",
                f"Destination IP: {item['destination_ip']}",
                f"Protocol: {item['protocol']}",
                f"Destination port: {network.get('destination_port')}",
                "Destination matched a configured IP/CIDR indicator.",
            ],
        ))

    # ---------------------------------------------------------
    # M2-NET-003: Repeated Outbound Connections
    # ---------------------------------------------------------

    outbound_groups = defaultdict(list)

    for item in normalized_events:

        if _is_outbound(
            item["source_ip"],
            item["destination_ip"],
        ):

            key = (
                item["source_ip"],
                item["destination_ip"],
                item["protocol"],
            )

            outbound_groups[key].append(item)

    for (source_ip, destination_ip, protocol), group in (
        outbound_groups.items()
    ):

        group.sort(key=lambda item: item["timestamp"])

        left = 0
        matched_events = None

        for right, current in enumerate(group):

            while (
                current["timestamp"] - group[left]["timestamp"]
            ).total_seconds() > window_seconds:
                left += 1

            connection_count = right - left + 1

            if connection_count >= repeated_connection_threshold:
                matched_events = group[left:right + 1]
                break

        if matched_events:

            source_events = [
                item["event"]
                for item in matched_events
            ]

            findings.append(_build_finding(
                rule_id="M2-NET-003",
                rule_name="Repeated Outbound Connections",
                severity="high",
                description=(
                    f"Source {source_ip} made at least "
                    f"{repeated_connection_threshold} connections "
                    f"to {destination_ip} within "
                    f"{window_seconds} seconds."
                ),
                events=source_events,
                evidence=[
                    f"Source IP: {source_ip}",
                    f"Destination IP: {destination_ip}",
                    f"Protocol: {protocol}",
                    f"Connection count: {len(matched_events)}",
                    f"Observation window: {window_seconds} seconds",
                    "Repeated connections may indicate beaconing "
                    "or automated communication.",
                ],
            ))

    return findings
