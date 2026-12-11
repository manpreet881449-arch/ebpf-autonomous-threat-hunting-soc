
import argparse
import hashlib
import ipaddress
import json
import re
import uuid
from pathlib import Path

MACHINE_ID_FILE = Path("/etc/machine-id")

RULE_TYPES = {
    "M1 Test Process Execution": "process_execution",
    "M1 Controlled Process Execution Test": "process_execution",
    "M1 Test File Creation": "file_activity",
    "M1 Test Network Connection": "network_connection",
    "Read sensitive file untrusted": "file_activity",
    "Clear Log Activities": "log_activity",
    "Directory traversal monitored file read": "file_activity",
    "Falco internal: syscall event drop": "telemetry_health",
}

NETWORK_PATTERN = re.compile(r"(.+):(\d+)->(.+):(\d+)")


def get_host_id():
    try:
        machine_id = MACHINE_ID_FILE.read_text(
            encoding="utf-8"
        ).strip()

        if not machine_id:
            return None

        return hashlib.sha256(
            machine_id.encode("utf-8")
        ).hexdigest()

    except OSError:
        return None


def to_int(value):
    try:
        return int(value) if value is not None else None
    except (ValueError, TypeError):
        return None


def classify_event(rule, fields):
    if rule in RULE_TYPES:
        return RULE_TYPES[rule]

    rule_text = str(rule or "").lower()
    event_type = str(fields.get("evt.type", "")).lower()

    if "execve" in event_type or "process execution" in rule_text:
        return "process_execution"

    if "clear log" in rule_text:
        return "log_activity"

    if "network" in rule_text or fields.get("fd.l4proto") is not None:
        return "network_connection"

    if (
        "file" in rule_text
        or "directory" in rule_text
        or fields.get("fd.name") is not None
    ):
        return "file_activity"

    return "falco_alert"


def normalize_network(fields):
    connection = fields.get("fd.name") or ""
    match = NETWORK_PATTERN.search(connection)

    if not match:
        return {
            "connection": connection,
            "protocol": fields.get("fd.l4proto")
        }

    source_ip, source_port, dest_ip, dest_port = match.groups()

    try:
        source_ip = str(ipaddress.ip_address(source_ip))
        dest_ip = str(ipaddress.ip_address(dest_ip))
    except ValueError:
        source_ip = None
        dest_ip = None

    return {
        "source_ip": source_ip,
        "source_port": int(source_port),
        "destination_ip": dest_ip,
        "destination_port": int(dest_port),
        "protocol": fields.get("fd.l4proto"),
        "connection": connection
    }


def normalize_event(event, host_id):
    if not isinstance(event, dict):
        return None

    fields = event.get("output_fields") or {}

    if not isinstance(fields, dict):
        return None

    timestamp = event.get("time")

    if not isinstance(timestamp, str) or not timestamp:
        return None

    rule = event.get("rule", "UNKNOWN")
    hostname = event.get("hostname") or "unknown"

    if not isinstance(hostname, str):
        hostname = str(hostname)

    event_type = classify_event(rule, fields)

    process_data = {
        "pid": to_int(fields.get("proc.pid")),
        "ppid": to_int(fields.get("proc.ppid")),
        "name": fields.get("proc.name"),
        "parent_name": fields.get("proc.pname"),
        "executable": fields.get("proc.exepath"),
        "user": fields.get("user.name"),
        "command_line": fields.get("proc.cmdline")
    }

    process = {
        key: value
        for key, value in process_data.items()
        if value is not None
    }

    normalized = {
        "event_id": str(uuid.uuid4()),
        "correlation_id": None,
        "timestamp": timestamp,
        "event_type": event_type,
        "source": "falco",
        "host": {
            "hostname": hostname,
            "host_id": host_id
        },
        "process": process or None,
        "file": None,
        "network": None,
        "priority": event.get("priority"),
        "original_rule": rule,
        "raw_event": event
    }

    if event_type == "file_activity":
        normalized["file"] = {
            "path": fields.get("fd.name"),
            "event_type": fields.get("evt.type")
        }

    if event_type == "network_connection":
        normalized["network"] = normalize_network(fields)

    return normalized


def main():
    parser = argparse.ArgumentParser(
        description="Normalize Falco events for SOC integration."
    )

    parser.add_argument(
        "--input",
        default="falco-events-clean.jsonl"
    )

    parser.add_argument(
        "--output",
        default="normalized-events-m3.jsonl"
    )

    args = parser.parse_args()

    host_id = get_host_id()

    if host_id is None:
        raise RuntimeError(
            "Unable to obtain stable host ID from /etc/machine-id"
        )

    total = 0
    normalized_count = 0
    blank_lines = 0
    skipped = 0

    with open(args.input, "r", encoding="utf-8") as source, \
         open(args.output, "w", encoding="utf-8") as destination:

        for line_number, line in enumerate(source, start=1):
            total += 1

            if not line.strip():
                blank_lines += 1
                continue

            try:
                event = json.loads(line)

                normalized = normalize_event(event, host_id)

                if normalized is None:
                    skipped += 1
                    print(
                        f"Skipped unsupported record at line {line_number}"
                    )
                    continue

                destination.write(
                    json.dumps(
                        normalized,
                        separators=(",", ":"),
                        ensure_ascii=False
                    ) + "\n"
                )

                normalized_count += 1

            except (json.JSONDecodeError, TypeError, ValueError) as error:
                skipped += 1
                print(f"Line {line_number} skipped: {error}")

    print("\n========== M1 NORMALIZATION REPORT ==========")
    print("Input:", args.input)
    print("Output:", args.output)
    print("Total lines:", total)
    print("Normalized:", normalized_count)
    print("Blank lines:", blank_lines)
    print("Skipped:", skipped)
    print("Host ID:", host_id)
    print("=============================================")


if __name__ == "__main__":
    main()

