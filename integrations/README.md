# M4 integrations

## SOAR response status

The `response_status_api.py` module exposes the authenticated HTTP endpoint
for M3 n8n response-status updates. See
[`docs/response-status-api.md`](../docs/response-status-api.md) for the
request contract, status codes, local run instructions and n8n configuration.

The existing `response_status_adapter.py` remains a read-only helper for
validating and attaching response data to an alert object; the HTTP API is the
separate ingestion and persistence boundary.
