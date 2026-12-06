import json
import re
import hashlib
from pathlib import Path

MACHINE_ID_FILE = Path("/etc/machine-id")


def get_host_id(machine_id_file=MACHINE_ID_FILE):
    try:
        machine_id = machine_id_file.read_bytes()
        if not machine_id.strip():
            return None
        return hashlib.sha256(machine_id).hexdigest()
    except OSError:
        return None


INPUT_FILE = "/var/log/falco/events.json"
OUTPUT_FILE = "normalized-events.jsonl"

RULE_TYPES = {
    "M1 Test Process Execution": "process_execution",
    "M1 Test File Creation": "file_activity",
    "M1 Test Network Connection": "network_connection",
}


def to_int(value):
    try:
        return int(value) if value is not None else None
    except (ValueError, TypeError):
        return None


def normalize_event(event):
    fields = event.get("output_fields") or {}
    if not isinstance(fields, dict):
        return None

    rule = event.get("rule")

    if rule not in RULE_TYPES:
        return None

    timestamp = event.get("time")
    if not isinstance(timestamp, str) or not timestamp:
        return None

    hostname = event.get("hostname", "unknown")
    pid = to_int(fields.get("proc.pid"))
    ppid = to_int(fields.get("proc.ppid"))

    event_number = fields.get("evt.num")
    if event_number is not None:
        event_id = f"{hostname}-{event_number}"
    else:
        raw_event = json.dumps(event, sort_keys=True, default=str)
        digest = hashlib.sha256(raw_event.encode()).hexdigest()[:16]
        event_id = f"{hostname}-{digest}"

    normalized = {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": RULE_TYPES[rule],
        "source": "falco",

        "host": {
            "hostname": hostname,
            "host_id": get_host_id()
        },

        "process": {
            key: value
            for key, value in {
                "pid": pid,
                "ppid": ppid,
                "name": fields.get("proc.name"),
                "executable": fields.get("proc.exepath"),
                "user": fields.get("user.name")
            }.items()
            if value is not None
        },

        "file": None,
        "network": None,

        "priority": event.get("priority"),
        "original_rule": rule
    }

    if rule == "M1 Test File Creation":
        normalized["file"] = {
            "path": fields.get("fd.name")
        }

    if rule == "M1 Test Network Connection":
        connection = fields.get("fd.name") or ""

        match = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)->"
            r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)",
            connection
        )

        normalized["network"] = {
            "source_ip": match.group(1) if match else None,
            "source_port": int(match.group(2)) if match else None,
            "destination_ip": match.group(3) if match else None,
            "destination_port": int(match.group(4)) if match else None,
            "protocol": fields.get("fd.l4proto"),
            "connection": connection
        }

    return normalized


def main():
    count = 0
    skipped = 0

    with open(INPUT_FILE, "r") as source, open(OUTPUT_FILE, "w") as destination:
        for line in source:
            try:
                event = json.loads(line)
                normalized = normalize_event(event)

                if normalized:
                    destination.write(json.dumps(normalized) + "\n")
                    count += 1
                else:
                    skipped += 1

            except (json.JSONDecodeError, TypeError, AttributeError) as error:
                print(f"Skipped invalid event: {error}")
                skipped += 1

    print(f"Normalization completed: {OUTPUT_FILE}")
    print(f"Total normalized events: {count}")
    print(f"Skipped events: {skipped}")


if __name__ == "__main__":
    main()
