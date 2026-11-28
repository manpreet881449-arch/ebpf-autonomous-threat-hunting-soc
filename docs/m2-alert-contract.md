# M2 – Canonical SOC Alert Contract

## 1. Purpose

M2 converts suspicious activity detected by the detection engine into a
canonical SOC alert. This alert is intended for downstream consumption
by M3 (SOAR) and M4 (Dashboard and Integration).

## 2. Alert Structure

Every generated alert contains the following fields:

| Field | Type | Description |
|---|---|---|
| alert_id | string | Unique SOC alert identifier |
| timestamp | string | UTC timestamp when the alert was generated |
| event_timestamp | string | Timestamp of the original telemetry event |
| title | string | Detection rule name |
| severity | string | critical, high, medium, low or info |
| status | string | Initial alert status: new |
| host | object | Host identity and metadata |
| process_tree | array | Root-to-leaf process ancestry |
| network | object | Available network connection details |
| evidence | array | Evidence supporting the detection |
| rule_id | string | M2 detection rule identifier |
| event_id | string or null | Original telemetry event identifier |
| description | string | Explanation of the detection |
| response | object or null | Response information; initially null |

## 3. Severity Values

Supported severity values:

- critical
- high
- medium
- low
- info

## 4. Alert Status

Newly generated alerts use the initial status:

`new`

The schema also currently allows:

- in_progress
- resolved
- false_positive

## 5. Host Information

The host object must contain:

- host_id – unique host identifier

It may also contain:

- hostname

M2 requires a non-empty host_id to generate an alert.

## 6. Process Tree

The process_tree contains process ancestry ordered from root to leaf.

The suspicious process should be the final entry in the array.

Each process entry is represented as an object. The exact process fields
depend on the normalized telemetry and process-tree data supplied to M2.

## 7. Network Information

When available, M2 preserves these canonical network fields:

- source_ip
- destination_ip
- source_port
- destination_port
- protocol

Network information is optional.

## 8. Evidence

Evidence is represented as an array of strings describing the observations
that triggered the detection.

## 9. Timestamp Handling

- timestamp represents alert creation time in UTC.
- event_timestamp preserves the original telemetry event timestamp.

Both timestamps use ISO 8601 date-time format.

## 10. Integration Responsibilities

### M2 – Detection Engine
- Receives normalized telemetry.
- Detects suspicious activity.
- Builds process ancestry where applicable.
- Generates canonical SOC alerts.

### M3 – SOAR
- Consumes canonical SOC alerts.
- Uses alert details to initiate response workflows.
- Updates response information as workflows execute.

### M4 – Dashboard and Integration
- Consumes canonical SOC alerts.
- Displays alert severity, status, host, evidence and process information.
- Integrates alert data into the dashboard and logging components.

## 11. Reference Files

- `schemas/alert_schema.json` – canonical alert JSON schema.
- `detection_engine/alert_generator.py` – alert generation implementation.
- `samples/alerts/process_detection_alert.json` – representative alert sample.