# M4 Integration Contract Review

**Owner:** M4 — SOC Dashboard & Integration Engineer  
**Status:** Working proposal; not a finalized team contract.  
**Purpose:** Keep telemetry, detection, alert, SOAR, and dashboard interfaces explicit while upstream components are still being integrated.

## 1. Current repository contracts

### Normalized telemetry event

The current `schemas/event_schema.json` requires:

- `event_id`
- `timestamp` (date-time)
- `event_type`
- `source`

It permits nullable `host`, `process`, `file`, and `network` objects. Host currently defines `hostname` and `host_id`; process defines `pid`, `ppid`, `name`, and `executable`. Additional properties are currently allowed.

### Detection alert

The current `schemas/alert_schema.json` requires:

- `alert_id`
- `timestamp` (date-time)
- `title`
- `severity` (`critical`, `high`, `medium`, `low`, `info`)
- `status`

Optional context includes `host`, `process_tree`, `evidence`, `mitre_attack`, and `response`.

**Integration gap to close:** M2's current detection functions return rule-oriented findings (for example, `rule_id`, `rule_name`, `severity`, `description`, `event_id`, `host`, `process`, and `evidence`). Those findings are not yet the complete alert envelope required by the shared alert schema. M2/M3 must agree which component creates `alert_id`, `title`, and initial `status`, and how the event timestamp and process tree are attached. M4 should not silently invent these fields in the dashboard.

## 2. Proposed telemetry ingestion handoff (M1 → M4/M2)

M1's earlier proposal referenced Tetragon/Falco collection, normalization, and Kafka topic `soc.normalized.events`. Treat the topic and transport as unconfirmed until M1 supplies a working producer and sample message.

Proposed nested field mapping, subject to M1/M2 confirmation:

| Area | Candidate fields |
|---|---|
| Host | `host.hostname`, `host.host_id` |
| Process | `process.pid`, `process.ppid`, `process.name`, `process.executable`, `process.cmdline`, `process.uid` |
| File | `file.path` |
| Network | `network.source_ip`, `network.destination_ip`, `network.source_port`, `network.destination_port`, `network.protocol` |

Only fields relevant to a given event need to be present. M2's process detector currently gates on `event_type == "process"`; M1 and M2 must confirm the canonical event-type values (for example, whether process execution is `process` or `process_exec`) so valid telemetry is not skipped.

## 3. Proposed SOAR response handoff (M3 → M4)

M3's SOAR design describes response state, approval, execution result, affected host/process, lifecycle timestamps, rollback information, and evidence/timeline references. M4 recommends a stable correlation key of `alert_id` and, if multiple response actions can exist for one alert, a distinct `response_id`.

Keep these concepts separate in the dashboard:

- Alert lifecycle status
- Approval state
- Execution status
- Rollback status
- Evidence/timeline availability

M3 and M4 should confirm exact field names, types, enum values, and sample response JSON before wiring live updates.

## 4. Dashboard views (M4)

| View | Required source data | Upstream owner |
|---|---|---|
| SOC overview | Counts derived from received events and alerts; severity distribution | M1/M2 |
| Host view | Host ID/name and recent event activity | M1 |
| Alert queue | Alert ID, title, timestamp, severity, status | M2 |
| Investigation detail | Evidence, process tree, MITRE context | M2 |
| Event timeline | Event timestamps, type, source, host/process context | M1/M2 |
| Response tracking | Approval/execution/rollback state, result, timestamps, evidence refs | M3 |

Do not show placeholder values as live operational metrics. Dashboard integration remains read-only by default; response actions remain under M3's approval, audit, and rollback safeguards.

## 5. Confirmations required

| Owner | Confirmation |
|---|---|
| M1 | Confirm transport/topic, producer readiness, sample normalized events, and canonical `event_type` values. |
| M2 | Confirm detection input requirements, process-tree ordering, and conversion from rule finding to required alert envelope. |
| M2 + M3 | Confirm alert ownership, initial status, and alert-to-SOAR payload mapping. |
| M3 | Supply a representative response-status payload with approval, execution, rollback, timestamps, and evidence references. |
| M4 | Build adapters/dashboard only against confirmed samples; document any temporary mapping explicitly. |

## 6. Integration test cases

- Valid and malformed event payloads.
- Missing optional host/process/file/network objects.
- Unknown event types and event types that should be ignored.
- Duplicate and out-of-order events.
- Same PID observed on different hosts.
- Detection finding converted into a schema-valid alert.
- Alert and SOAR response correlated by `alert_id`.
- Delayed, failed, rejected, and rolled-back response updates.

All simulations must run in an isolated, authorized lab using synthetic/test telemetry. Never commit credentials, tokens, or generated forensic evidence.
