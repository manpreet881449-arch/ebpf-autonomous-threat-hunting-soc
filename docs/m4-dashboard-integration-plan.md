# M4 Dashboard and Integration Plan

**Owner:** M4 — SOC Dashboard & Integration Engineer  
**Updated:** 2026-11-25  
**Status:** Preparation only; implementation is gated on team contract decisions.

## Goal

Provide one SOC view that connects normalized Linux telemetry, detection alerts, and SOAR response outcomes. The dashboard must consume the team's agreed payloads rather than introduce a competing event or alert format.

## Planned dashboard views

| View | Information to display | Contract dependency |
|---|---|---|
| Event overview | Event volume over time, event type, host | M1 normalized telemetry schema |
| Detection alerts | Alert ID, title, severity, status, timestamp | M2 canonical alert schema |
| Host and process context | Host identity, process tree, executable, PID/PPID | M1/M2 agreed field names and process-tree order |
| Threat mapping | MITRE ATT&CK technique and tactic, when present | M2 detection output |
| Response activity | Playbook, action, approval state, execution status | M3 response-status schema |
| Response timeline | Received, approved, executed, completed, rollback timestamps | M3 response-status schema |

## Integration decisions required

The following items are intentionally unresolved until confirmed by the owners:

- **Telemetry transport:** Kafka, HTTP, file-based handoff, or another team-approved option (M1 + M4).
- **Canonical process event type:** `process_execution` (confirmed by M2 on 2026-11-25). M2's detector and tests now use this value; M1 should confirm that its emitted telemetry uses the same value.
- **Normalized telemetry payload:** provide representative event samples and required/optional fields (M1).
- **Canonical alert envelope:** confirm the M2-owned alert schema and representative samples (M2).
- **Dashboard platform:** Grafana or Kibana (team decision).
- **SOAR response delivery:** confirm how M3 publishes response-status updates to M4 (M3 + M4).

## Integration sequence

1. Confirm the event, alert, and response contracts with M1, M2, and M3.
2. Obtain sanitized sample payloads for normal events, detections, and each response outcome.
3. Select the dashboard platform and agreed transport.
4. Implement ingestion and schema validation at the integration boundary.
5. Build panels using the confirmed fields; represent missing optional data explicitly.
6. Test the event-to-alert-to-response flow in the isolated lab.
7. Record test results, limitations, and performance measurements for the final report.

## Acceptance checks

- Incoming telemetry is validated against the agreed event contract.
- The canonical `process_execution` event type is emitted by M1 and handled consistently by M4 ingestion and M2 detection.
- Alerts retain their canonical alert IDs and host/process context.
- Response updates are correlated to the originating alert ID.
- Pending, successful, failed, rejected, skipped, and rollback states are represented without inventing missing values.
- Invalid payloads are rejected or quarantined with an observable error; they are not silently discarded.
- End-to-end tests use only authorized lab telemetry and controlled test actions.

## Current boundary

This document is a planning artifact, not a claim that dashboard panels or live ingestion are implemented. The repository architecture explicitly requires transport, payload fields, dashboard technology, and component interfaces to be confirmed before implementation. No platform or transport is selected here.
