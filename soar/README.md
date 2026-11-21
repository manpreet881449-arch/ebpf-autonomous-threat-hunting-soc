# SOAR Lab (M3)

n8n-based SOAR workflow with an isolated Docker lab for testing evidence collection and response.

## Lab containers

| Container | Address | Role |
|---|---|---|
| n8n | 172.28.0.10 (http://localhost:5678) | SOAR engine |
| victim | 172.28.0.20 (port 8088) | Fake infected host with a harmless test process tree and the response agent |
| attacker | 172.28.0.30 (port 4444) | Fake malicious server used for network containment tests |

All containers run on an isolated Docker network. Nothing runs on the host machine.

## Start the lab

1. Start Docker Desktop.
2. Copy `.env.example` to `.env` and set `AGENT_TOKEN` to your own value.
3. Run:

```
cd soar
docker compose up -d --build
docker compose ps
```

4. Open http://localhost:5678 and create a local owner account (first time only).
5. Import `workflows/soar-alert-intake.json` (paste its content onto an empty canvas).
6. In n8n create a Header Auth credential named "SOAR Agent Token" (Name: Authorization, Value: Bearer <your AGENT_TOKEN>) and select it in the Collect Evidence node.

## Workflow: SOAR-Alert-Intake

Webhook (POST /alert) -> If (valid alert?) -> Validated Alert (enrich) -> Collect Evidence (calls the response agent)

- Valid alerts need alert_id and severity. Invalid alerts go to Rejected Alert.
- The PID is read from the last item of `process_tree`, with `process.pid` as a fallback.
- Alert formats: see `docs/alert_schema.md` and `samples/`.

## Test the evidence step

1. In n8n click Execute workflow.
2. Send an alert (PowerShell):

```
$labpid = [int](docker compose exec -T victim pgrep -f lab_payload | Select-Object -First 1)
$alert = @{
  alert_id = "SOC-003"; timestamp = "2026-11-20T10:00:00Z"
  title = "Suspicious Process Execution"; severity = "high"; status = "new"
  host = @{ hostname = "victim"; host_id = "host-001" }
  mitre_attack = @{ technique_id = "T1059" }
  process_tree = @(
    @{ pid = 1; ppid = 0; name = "init" },
    @{ pid = $labpid; ppid = 1; name = "bash"; cmdline = "/tmp/labtest/lab_payload.sh" }
  )
} | ConvertTo-Json -Depth 5
Invoke-RestMethod -Uri http://localhost:5678/webhook-test/alert -Method Post -ContentType "application/json" -Body $alert
dir evidence\SOC-003
```

Expected: Collect Evidence shows a green tick and `evidence/SOC-003` contains the process tree, connections, /proc info, executable hash and a SHA-256 manifest.

## Response agent (victim:8088)

| Endpoint | Purpose |
|---|---|
| GET /health | Health check |
| POST /evidence | Collect read-only forensic evidence for an alert |

Safeguards: bearer token on every request, strict validation of alert_id and pid, read-only collection.

## Notes

- `.env` and `evidence/` are excluded from Git.
- Tetragon events are a placeholder until the real log path is provided by M1.
- Planned next: block/unblock IP, suspend/resume process tree, approval gate, rollback, forensic timeline.