# M1 – Falco Telemetry Normalization Handover

## Project
eBPF-Powered Autonomous Threat Hunting SOC

## M1 Responsibilities
- Collect Falco telemetry.
- Normalize raw Falco events into the shared SOC JSON schema.
- Generate unique UUID event IDs.
- Include a consistent host identifier.
- Preserve original Falco events in raw_event.
- Provide normalized JSONL output for downstream integration.

## Validation Results
- Input events: 12,291
- Normalized events: 12,291
- Schema-invalid events: 0
- Duplicate event IDs: 0
- Valid UUIDs: 12,291
- Original events preserved: 12,291
- Validation result: PASS

## Included Files
- ingestion/normalize.py – Normalization script.
- ingestion/validate_m3.py – Validation script.
- schemas/event_schema.json – Shared SOC event schema.
- falco-events-clean.jsonl – Original Falco input.
- normalized-events-m3.jsonl – Normalized output.
- sample-normalized-event.json – Sample normalized event.
- validation-report.txt – Validation evidence.

## Important Integration Note
The correlation_id field is present but currently null.
Downstream correlation logic is awaiting assignment by the
integration component.

## Execution
python3 ingestion/normalize.py \
  --input falco-events-clean.jsonl \
  --output normalized-events-m3.jsonl

## Validation
python3 ingestion/validate_m3.py

## Additional Controlled Process Execution Evidence

Three additional controlled Falco process-execution events were captured
and integrated into the M1-M3 normalized dataset.

### Process tree

zsh (PID 165683)
  └── bash (PID 193556)
        ├── sleep (PID 193558)
        └── sleep (PID 193557)

### Normalized process fields

The normalized process object preserves:
- pid
- ppid
- name
- parent_name
- executable
- user
- command_line

Original Falco records are preserved under raw_event.

### Updated Dataset Statistics

- Original events: 12,291
- Additional controlled process events: 3
- Combined raw events: 12,294
- Combined normalized events: 12,294
- Total process_execution events: 4
- Schema-invalid events: 0
- Duplicate event IDs: 0
- Valid UUIDs: 12,294
- Consistent host IDs: 1

### Correlation Handling

correlation_id remains null. Downstream correlation assignment
is handled by the integration component, as agreed with M3.

### Validation

The updated dataset passed all seven M1-M3 validation checks.
See validation-report.txt for the complete results.
