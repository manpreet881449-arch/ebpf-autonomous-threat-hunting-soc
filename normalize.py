import json
import re

INPUT_FILE = "/var/log/falco/events.json"
OUTPUT_FILE = "normalized-events.jsonl"

RULE_TYPES = {
    "M1 Test Process Execution": "process_execution",
    "M1 Test File Creation": "file_activity",
    "M1 Test Network Connection": "network_connection",
}

def normalize_event(event):
    fields = event.get("output_fields", {})
    rule = event.get("rule")

    if rule not in RULE_TYPES:
        return None

    timestamp = event.get("time")
    hostname = event.get("hostname", "unknown")
    pid = fields.get("proc.pid")

    normalized = {
        "event_id": f"{hostname}-{pid}-{fields.get('evt.time', timestamp)}",
        "timestamp": timestamp,
        "hostname": hostname,
        "host_id": hostname,
        "event_type": RULE_TYPES[rule],
        "source": "falco",
        "process_name": fields.get("proc.name"),
        "process_id": pid,
        "user": fields.get("user.name"),
        "priority": event.get("priority"),
        "original_rule": rule,
    }

    if rule == "M1 Test File Creation":
        normalized["file_path"] = fields.get("fd.name")

    if rule == "M1 Test Network Connection":
        connection = fields.get("fd.name", "")
        match = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)->"
            r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)",
            connection
        )

        normalized.update({
            "source_ip": match.group(1) if match else None,
            "source_port": int(match.group(2)) if match else None,
            "destination_ip": match.group(3) if match else None,
            "destination_port": int(match.group(4)) if match else None,
            "protocol": fields.get("fd.l4proto"),
        })

    return normalized


count = 0

with open(INPUT_FILE, "r") as source, open(OUTPUT_FILE, "w") as destination:
    for line in source:
        try:
            event = json.loads(line)
            normalized = normalize_event(event)

            if normalized:
                destination.write(json.dumps(normalized) + "\n")
                count += 1

        except (json.JSONDecodeError, TypeError) as error:
            print(f"Skipped invalid event: {error}")

print(f"Normalization completed: {OUTPUT_FILE}")
print(f"Total normalized events: {count}")
