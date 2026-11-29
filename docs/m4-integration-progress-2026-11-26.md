# M4 Integration Progress — 2026-11-28

**Owner:** M4 — SOC Dashboard & Integration Engineer  
**Status:** API and network-containment implementation are merged; process-containment CI/review and live end-to-end integration remain pending.

## Completed M4 work

- Merged PR #8: read-only response-status adapter and schema validation tests.
- Merged PR #9: representative SOAR response-status examples.
- Merged PR #15: authenticated HTTP response-status ingestion API.
- The API accepts one response-status object at `POST /api/v1/soar/response-status`, validates it against `schemas/response_status_schema.json`, and persists accepted records to an append-only JSONL store.
- Idempotency is keyed by `response_id`: a new record returns HTTP 202, an identical retry returns HTTP 200, and conflicting reuse returns HTTP 409. Authentication failures return 401 and schema failures return 422.
- PR #15's GitHub Actions run #51 passed before merge.
- Merged PR #12: M3 network-containment workflow with analyst approval and response-status construction.
- Merged PR #6: M2 detection engine and canonical alert generation. The process detector now uses the agreed `process_execution` event type.

## Current integration boundary

The intended flow is:

`M1 telemetry → M2 detection/alert → M3 SOAR workflow → M4 authenticated response-status API → response-status store → SOC dashboard`

The API is in `main`, but it has **not been deployed or made reachable from M3 n8n**. The documented loopback default (`127.0.0.1:8081`) is for local development only. No public URL or bearer token has been issued. Cross-host use must be deployed on a private network behind TLS, with inbound access restricted to the n8n host and the token stored in environment variables / n8n Credentials.

## Team dependencies and blockers

### M3 — SOAR workflow

- PR #12 is merged and is the canonical network-containment implementation.
- PR #11 is an older overlapping block/unblock implementation and should not be merged separately.
- PR #13 adds approved process-tree suspend/resume endpoints. Its latest head is `31f965776db64030c0db88115770e5ecbcba5365`; the earlier requested safeguards are now represented in the patch (validate every descendant, check process identity before suspension/resumption, and tests for out-of-lab descendants and PID reuse). **No CI run or status checks are currently reported for this exact head, so it remains unapproved and unmerged pending CI and final review.**
- Process suspension currently has no automatic expiry; a suspended tree must be explicitly resumed.

### M1 — telemetry and transport

Still required before building the event ingestion adapter:

- Confirm the actual normalized event payload and provide sanitized lab samples.
- Confirm emitted telemetry uses the M2-confirmed canonical event type `process_execution`.
- Confirm the event transport/topic and access details.

### M2 — detection contract

- PR #6 is merged. Its detector uses `process_execution`, and the alert generator validates the canonical alert envelope against the shared alert schema.
- Confirm representative live alert samples and coordinate any remaining field-level changes with M1/M4 before dashboard ingestion.

### Dashboard platform

Grafana versus Kibana remains a team decision. Dashboard implementation should wait until the platform and incoming telemetry/alert contracts are confirmed.

## Next M4 actions

1. Confirm where M3 n8n runs (same Docker Compose network, local host, cloud, or another server).
2. Choose a safe private-network deployment for the API based on that runtime; do not expose the development server publicly.
3. Issue a strong API token through a secure channel and configure it in M4's environment and M3's n8n Credentials.
4. Connect M3's HTTP Request node after the final response-status builders and test new, duplicate, invalid-schema, and invalid-token cases.
5. Once M1 confirms transport and samples arrive, implement the event ingestion adapter and dashboard against the agreed contracts.
6. Run controlled end-to-end tests in the isolated lab and record results and timings.

## Scope and validation notes

This is a progress record, not a claim that the API is deployed, n8n is connected, telemetry ingestion is live, or dashboard panels are implemented. No secrets, tokens, live endpoint URLs, or production credentials belong in this document.
