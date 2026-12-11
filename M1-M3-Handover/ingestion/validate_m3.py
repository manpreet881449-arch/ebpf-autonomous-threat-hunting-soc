import json
import uuid
from collections import Counter
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

INPUT = Path("falco-events-clean.jsonl")
OUTPUT = Path("normalized-events-m3.jsonl")
SCHEMA = Path("schemas/event_schema.json")

with SCHEMA.open() as f:
    schema = json.load(f)

Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(
    schema, format_checker=FormatChecker()
)

errors = []
input_events = []
normalized_events = []

for path, destination in [
    (INPUT, input_events),
    (OUTPUT, normalized_events)
]:
    with path.open() as f:
        for line_number, line in enumerate(f, 1):
            try:
                destination.append(json.loads(line))
            except json.JSONDecodeError as e:
                errors.append(f"{path}, line {line_number}: {e}")

schema_invalid = 0
uuid_valid = 0
event_ids = []
host_ids = set()
event_types = Counter()
raw_preserved = 0
correlation_null = 0

for index, event in enumerate(normalized_events, 1):
    problems = list(validator.iter_errors(event))
    if problems:
        schema_invalid += 1
        for problem in problems:
            errors.append(f"Event {index}: {problem.message}")

    event_id = event.get("event_id")
    event_ids.append(event_id)

    try:
        uuid.UUID(event_id)
        uuid_valid += 1
    except (ValueError, TypeError, AttributeError):
        errors.append(f"Invalid UUID: event {index}")

    host = event.get("host") or {}
    if host.get("host_id"):
        host_ids.add(host["host_id"])

    event_types[event.get("event_type", "UNKNOWN")] += 1

    if isinstance(event.get("raw_event"), dict):
        raw_preserved += 1

    if event.get("correlation_id") is None:
        correlation_null += 1

total = len(normalized_events)
duplicates = total - len(set(event_ids))

raw_matches = (
    len(input_events) == total
    and all(
        normalized_events[i].get("raw_event") == input_events[i]
        for i in range(total)
    )
)

checks = {
    "Input count matches output count": len(input_events) == total,
    "All events pass schema validation": schema_invalid == 0,
    "All event IDs are valid UUIDs": uuid_valid == total,
    "All event IDs are unique": duplicates == 0,
    "One consistent host ID in batch": len(host_ids) == 1,
    "Original events preserved": raw_preserved == total and raw_matches,
    "Correlation ID field present and null": (
        correlation_null == total
        and all("correlation_id" in e for e in normalized_events)
    )
}

passed = all(checks.values()) and not errors

report = [
    "========== M1 / M3 VALIDATION REPORT ==========",
    f"Input events: {len(input_events)}",
    f"Normalized events: {total}",
    f"Schema-invalid events: {schema_invalid}",
    f"Unique event IDs: {len(set(event_ids))}",
    f"Duplicate event IDs: {duplicates}",
    f"Valid UUIDs: {uuid_valid}",
    f"Host IDs found: {len(host_ids)}",
    f"Original events preserved: {raw_preserved}",
    "",
    "EVENT TYPE DISTRIBUTION:"
]

for name, count in event_types.most_common():
    report.append(f"  {name}: {count}")

report.extend(["", "VALIDATION CHECKS:"])

for name, result in checks.items():
    report.append(f"  [{'PASS' if result else 'FAIL'}] {name}")

report.extend(["", "ERRORS:"])
report.extend(errors if errors else ["None"])
report.extend([
    "",
    "FINAL RESULT: " + ("PASS" if passed else "FAIL"),
    "Note: Correlation IDs are awaiting downstream assignment.",
    "==============================================="
])

Path("validation-report.txt").write_text(
    "\n".join(report) + "\n"
)

print("\n".join(report))

if not passed:
    raise SystemExit(1)
