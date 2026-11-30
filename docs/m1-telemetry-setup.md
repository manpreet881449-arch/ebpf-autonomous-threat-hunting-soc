# M1 – eBPF and Linux Telemetry Monitoring

## 1. Overview

This document describes the M1 implementation for Linux telemetry
collection using Falco and normalization of selected security events.

The current implementation uses Falco with the modern eBPF engine
on Kali Linux.

## 2. Responsibilities

- Monitor selected Linux process activity.
- Detect selected file write activity.
- Monitor outbound IPv4 TCP and UDP connection events.
- Collect Falco JSON event records.
- Normalize selected events into the shared SOC event structure.
- Validate normalized events against the team's event schema.

## 3. Project Files

- `ingestion/falco/m1-test.yaml` – Custom Falco test rules.
- `ingestion/normalize.py` – Falco event normalization script.
- `schemas/event_schema.json` – Shared team event schema.

## 4. Falco Detection Rules

Three test rules are currently configured:

| Rule | Purpose |
|---|---|
| M1 Test Process Execution | Detect execution of the sleep process |
| M1 Test File Creation | Detect writes to the designated test file |
| M1 Test Network Connection | Detect outbound IPv4 TCP or UDP connection events |

These rules are intended for controlled laboratory validation.

## 5. Telemetry Collection

Falco JSON output is configured locally and written to:

`/var/log/falco/events.json`

The local Falco configuration enables JSON output and file-based
event collection.

Local configuration files and raw host-specific logs are not included
in this repository.

## 6. Event Normalization

The normalization script reads Falco JSON records and selects
the three M1 test rule types.

It produces JSON Lines output containing fields such as:

- event_id
- timestamp
- event_type
- source
- host
- process
- file
- network

The output structure follows the team's current
`schemas/event_schema.json` contract.

## 7. Validation

The normalized output was validated against the team's current
JSON Schema using Python `jsonschema`.

Recorded validation result:

- Total records: 11,075
- Valid records: 11,075
- Invalid records: 0

These figures represent the records processed from the local Falco
log at the time of validation, not a live event-rate measurement.

## 8. Current Integration Status

Completed:
- Falco installation and local monitoring configuration.
- Custom process, file and network test rules.
- JSON event collection.
- Python-based event normalization.
- Validation against the current shared event schema.

Pending:
- Agreement on Kafka topic names and transport configuration.
- Kafka producer implementation and connectivity testing.
- End-to-end integration testing with the other project components.
- Confirmation of a stable host identifier with the team.

## 9. Safety

All monitoring and test activity must remain within an isolated,
authorized laboratory environment.

Use non-production test processes, test files and controlled
network traffic. Do not publish raw local IP addresses, MAC addresses,
credentials or sensitive host information.

## 10. Ownership and Coordination

M1 owns Linux telemetry collection and probe configuration.
Event transport and integration details must be coordinated with
the team before implementation is treated as complete.
