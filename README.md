# eBPF-Powered Autonomous Threat Hunting SOC

A lab-focused Security Operations Center project using eBPF-based Linux telemetry to detect and investigate suspicious activity, correlate events, map detections to MITRE ATT&CK, and support controlled response workflows.

## Team ownership

| Member | Role | Main ownership |
|---|---|---|
| M1 | eBPF & Linux Monitoring Engineer | Tetragon/Falco probes, Linux telemetry, Kafka ingestion |
| M2 | Threat Detection & Intelligence Engineer | Python event correlation, process trees, detection rules, MITRE mapping |
| M3 | SOAR & Automated Response Engineer | n8n/Cortex workflows, safe containment, forensic evidence |
| M4 | SOC Dashboard & Integration Engineer | Dashboard, event integration, simulation coordination, testing, final report |

## M4 responsibilities
- Repository, README, branches and pull-request workflow.
- Event ingestion integration and shared-schema coordination.
- Grafana/Kibana dashboard integration.
- Detection and response adapters.
- Controlled simulation and end-to-end testing coordination.
- Final demonstration and consolidated technical report.

## Initial structure
`dashboard/`, `docs/`, `ingestion/`, `integrations/`, `schemas/`, `simulations/`, `tests/`.

## Getting started
1. Agree on the event schema with M1 and M2 before treating it as final.
2. Confirm event transport with the team (Kafka or another agreed path).
3. Configure the dashboard after sample telemetry and detection payloads arrive.
4. Run simulations only in an isolated, authorized lab using test processes and test traffic.

## Development workflow
- Work on feature branches; do not commit directly to `main`.
- Open pull requests for review.
- Use clear, focused commit messages.
- Add tests and sample payloads for schema or integration changes.
- Coordinate schema changes with affected members.

Suggested branches: `feat/event-ingestion`, `feat/dashboard-layout`, `feat/detection-integration`, `feat/response-integration`, `docs/architecture`.

## Safety
All adversarial simulations and containment tests must run only in an isolated, authorized lab. Use non-production test processes and network traffic. Disruptive actions require approval gates, audit logging, and rollback procedures.

**Status:** Initial scaffold. Event fields, transport, dashboard technology, and alert schema are proposals until confirmed by the team.
