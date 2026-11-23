# eBPF-Powered Autonomous Threat Hunting SOC

## M1 – eBPF & Linux Monitoring Engineer

### Project Overview
This module implements Linux security telemetry collection using Falco with its modern eBPF engine.

### Environment
- OS: Kali Linux
- Architecture: x86_64
- Falco: 0.45.2
- Engine: Modern eBPF
- Language: Python 3
- Output: JSON Lines (JSONL)

### Detection Coverage
| Event Category | Detection |
|---|---|
| Process execution | Detects execution of sleep |
| File activity | Detects writes to /tmp/m1-file-test.txt |
| Network connection | Detects outbound IPv4 TCP and UDP connections |

These are targeted validation rules, not complete system-wide detection coverage.

### Event Normalization
The normalize.py script converts matching Falco JSON alerts into normalized JSONL records.

Fields include:
- event_id
- timestamp
- hostname
- host_id
- event_type
- source
- process_name
- process_id
- user
- priority
- original_rule

Network events additionally include source and destination IPs, ports, and protocol.
File events include file_path.

### Validation Results
A previous local validation run produced:
- Process execution: 1 event
- File activity: 1 event
- Network connection: 184 events
- Total: 186 events

All 186 event IDs were unique in that validation run.
These counts describe a previous test snapshot, not a fixed expected result.

### Resource Observation
A single process snapshot recorded:
- CPU: approximately 5.9%
- Memory: approximately 7.3%
- RSS: approximately 143 MiB

This is not a controlled performance benchmark.

### Running the Normalizer
Ensure the user has read access to /var/log/falco/events.json.

Run:
    python3 -m py_compile normalize.py
    python3 normalize.py

Input:
    /var/log/falco/events.json

Output:
    normalized-events.jsonl

### Repository Files
- m1-test.yaml: Custom Falco validation rules
- normalize.py: Event normalization script
- sample-events.jsonl: Sanitized illustrative samples
- README.md: M1 documentation
- .gitignore: Excludes local logs and generated files

### Integration Status
The normalized events are intended for the shared SOC pipeline and Kafka topic:

    soc.normalized.events

Kafka publishing and end-to-end consumer integration have not yet been validated.

The current host_id uses the hostname as a provisional identifier. A final unique host identifier should be agreed with the integration team.

### Security
Do not commit raw Falco logs or real normalized event data to the public repository. Only sanitized sample events are included.
