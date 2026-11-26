# M4 SOAR response-status ingestion API

## Purpose

M3 n8n sends one response-status JSON object to M4 after each SOAR playbook
execution. M4 validates it against `schemas/response_status_schema.json`,
then appends it to a local JSON Lines store for dashboard consumption.

## Endpoint contract

- Method: `POST`
- Path: `/api/v1/soar/response-status`
- Content-Type: `application/json`
- Authentication: `Authorization: Bearer <SOAR_STATUS_API_TOKEN>`
- Maximum request body: 1 MiB
- Payload: one response-status object (not an array)

The payload must include the required fields in
`schemas/response_status_schema.json`. `response_id` is the idempotency key;
`alert_id` links the response to the originating alert.

### Responses

| HTTP | Meaning |
|---|---|
| 202 | New response accepted and persisted |
| 200 | Identical duplicate; not written a second time |
| 400 | Malformed JSON or invalid request body |
| 401 | Missing or invalid bearer token |
| 409 | Existing response_id reused with different content |
| 413 | Request body exceeds 1 MiB |
| 415 | Content-Type is not application/json |
| 422 | JSON does not satisfy the response-status schema |
| 500 | Persistence failure |

Health check: unauthenticated `GET /health` returns `{"status":"ok"}`.

## Run locally

Install the repository dependencies, then set a long random token:

```bash
python -m pip install -r requirements.txt
export SOAR_STATUS_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m integrations.response_status_api
```

Defaults:
- Host: `127.0.0.1`
- Port: `8081`
- Store: `data/response_status.jsonl`

Optional environment variables: `SOAR_STATUS_API_HOST`,
`SOAR_STATUS_API_PORT`, and `SOAR_STATUS_STORE`.

The JSONL file is append-only. Do not commit the data directory or API token.

## n8n HTTP Request node

Configure an HTTP Request node after the response-status payload is built:

- Method: POST
- URL: `http://<M4-host>:8081/api/v1/soar/response-status`
- Authentication: Header Auth credential
- Header: `Authorization: Bearer <same token configured on M4>`
- Send Body: enabled
- Body Content Type: JSON
- Specify Body: JSON
- JSON body: the complete response-status object from the preceding node
- On Error: retry transient connection/5xx errors; do not retry 4xx schema/auth errors without correcting the request.

Store the token in n8n Credentials and in M4's environment; never hard-code
it in the exported workflow JSON or repository.

## Network and deployment notes

The service binds to loopback by default. For n8n running on another host,
deploy behind a TLS reverse proxy or an authenticated private network and set
`SOAR_STATUS_API_HOST` to the appropriate private interface. Do not expose
the development HTTP server directly to the public internet. Restrict inbound
access to the n8n host and rotate the bearer token if it is disclosed.

This first implementation uses a local JSONL store to keep the API dependency
light and make the contract testable. It is a single-instance development
store, not a shared multi-replica database. A later deployment can replace the
store with PostgreSQL or another agreed shared database without changing the
HTTP payload contract.
