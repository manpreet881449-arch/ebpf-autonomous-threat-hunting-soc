# Alert Schema (M2 to M3)

Alerts are produced by the detection engine (M2) and sent to the SOAR webhook as JSON (POST /alert).

Source of truth:
- Alert structure: `schemas/alert_schema.json`
- Response contract and approval rules: `soar/docs/design.md`, sections 6 to 8

Samples: `soar/samples/alert_sample.json`

## Fields defined by the schema

| Field | Type | Required by schema | How SOAR uses it |
|---|---|---|---|
| alert_id | string | Yes | Tracking, evidence folder name, logs |
| timestamp | string (date-time) | Yes | Timeline ordering |
| title | string | Yes | Dashboard display |
| severity | string: critical, high, medium, low, info | Yes | Risk score and playbook decision |
| status | string | Yes | Alert state (new at intake) |
| host | object or null | No | Lab allowlist check and response target |
| process_tree | array of objects or null | No | PID for evidence collection and process suspension |
| evidence | array of strings | No | Context attached to the case |
| mitre_attack | object or null | No | Playbook selection and reporting |
| response | object or null | No | null at intake, filled in by SOAR after action |

The schema allows additional properties, so M2 may add fields such as `network` and `rule`.

## Fields SOAR reads inside the objects

The schema does not define the inner structure, so SOAR relies on these names.

| Object | Field | Used for |
|---|---|---|
| host | hostname, host_id | Lab allowlist check, status payload to M4 |
| process_tree[] | pid, ppid, name, cmdline | PID for evidence collection and process suspension |
| mitre_attack | technique_id, technique_name, tactic | Playbook selection and reporting |
| network (extra property) | src_ip, dst_ip, dst_port | Network containment |

`process_tree` is the primary process structure. SOAR currently treats the **last** item as the suspicious process (parent to child order), and accepts a single `process` object as a fallback. The item order is to be confirmed by M1.

## Severity to risk score (SOAR enrichment)

| Severity | Risk score |
|---|---|
| critical | 95 |
| high | 80 |
| medium | 50 |
| low | 25 |
| info | 10 |

## Validation at intake

The intake workflow rejects an alert when:
- alert_id, timestamp, title, severity or status is missing or empty
- severity is not one of the five allowed values
- timestamp is not a valid date-time
- alert_id does not match `[A-Za-z0-9_-]` with a length of 1 to 64
- host, mitre_attack or response is not an object or null
- process_tree is not an array or null
- evidence is not an array of strings
- any `process_tree` item is not an object

Rejected alerts get status `rejected_invalid_alert` and an `errors` field that lists the reasons.

## Response status sent back to M4

SOAR sends a status payload to M4 after each playbook run and writes it into the alert's `response` object. The exact fields, allowed values and rollback states are defined in `soar/docs/design.md`, section 7. They are not repeated here, to avoid two versions drifting apart.

## Open items

- Order of `process_tree` items (M1 to confirm)
- Whether `network` will always be sent as an extra top-level property (M2 to confirm)
