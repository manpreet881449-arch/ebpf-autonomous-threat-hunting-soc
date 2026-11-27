"""Contract tests for the status-building nodes of the SOAR n8n workflow.

The Build Status and Build Skipped Status code nodes are run with Node.js
(preinstalled on GitHub-hosted runners) and every payload they produce is
checked against schemas/response_status_schema.json.
"""

import json
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / "soar" / "workflows" / "soar-alert-intake.json"
SCHEMA = ROOT / "schemas" / "response_status_schema.json"
INTAKE = "2025-01-01T00:00:00Z"  # the moment SOAR received the alert

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
needs_files = pytest.mark.skipif(
    not (WORKFLOW.exists() and SCHEMA.exists()), reason="workflow or schema not found"
)

HARNESS = """
const fs = require('fs');
const spec = JSON.parse(fs.readFileSync(0, 'utf8'));
const $ = (name) => ({ first: () => spec.nodes[name] });
const $input = { first: () => ({ json: spec.input }) };
const $execution = { id: spec.execution_id };
const run = new Function('$', '$input', '$execution', spec.code);
process.stdout.write(JSON.stringify(run($, $input, $execution)));
"""

FULL_HOST = {"hostname": "victim", "host_id": "host-001"}
FULL_PROC = {"pid": 18, "ppid": 1, "name": "bash", "executable": "/usr/bin/bash"}

# (label, host, last process item, expected affected_host, expected affected_process)
VARIANTS = [
    ("complete", FULL_HOST, FULL_PROC, FULL_HOST, FULL_PROC),
    ("no host", None, FULL_PROC, None, FULL_PROC),
    ("host without host_id", {"hostname": "victim"}, FULL_PROC, None, FULL_PROC),
    ("host with empty hostname", {"hostname": "", "host_id": "h1"}, FULL_PROC, None, FULL_PROC),
    ("no process tree", FULL_HOST, None, FULL_HOST, None),
    ("process without executable", FULL_HOST, {"pid": 18, "ppid": 1, "name": "bash"}, FULL_HOST, None),
    ("process with text pid", FULL_HOST, dict(FULL_PROC, pid="18"), FULL_HOST, None),
    ("process with null ppid", FULL_HOST, dict(FULL_PROC, ppid=None), FULL_HOST, None),
]
IDS = [variant[0] for variant in VARIANTS]

APPROVE = {"decision": "approve", "approved_by": "m3-tester", "approved_at": "2025-01-01T00:00:30Z"}
REJECT = {"decision": "reject", "approved_by": "m3-tester", "approved_at": "2025-01-01T00:00:30Z"}
AGENT_OK = {
    "execution_status": "success",
    "result_message": "172.28.0.30 blocked for 10 minutes",
    "timestamps": {"executed_at": "2025-01-01T00:00:31Z", "completed_at": "2025-01-01T00:00:32Z"},
    "rollback": {"status": "available", "expires_at": "2025-01-01T00:10:31Z"},
}
AGENT_REFUSED = {"status": "error", "code": "protected_ip", "message": "this address is protected"}

STATUS_CASES = [
    ("approved", APPROVE, AGENT_OK),
    ("rejected", REJECT, REJECT),
    ("approved but refused by the agent", APPROVE, AGENT_REFUSED),
]
SKIPPED_CASES = [
    ("no network target", {"status": "collected"}),
    ("evidence failed", {"status": "error", "code": "invalid_pid", "message": "pid must be a whole number"}),
]


def workflow():
    return json.loads(WORKFLOW.read_text(encoding="utf-8"))


def node_code(name):
    for node in workflow()["nodes"]:
        if node["name"] == name:
            return node["parameters"]["jsCode"]
    raise AssertionError("node not found in the workflow: " + name)


def make_alert(host, last_process):
    alert = {
        "alert_id": "SOC-900",
        "timestamp": "2025-01-01T00:00:00Z",
        "title": "Suspicious Process Execution",
        "severity": "high",
        "status": "new",
    }
    if host is not None:
        alert["host"] = host
    if last_process is not None:
        alert["process_tree"] = [
            {"pid": 1, "ppid": 0, "name": "init", "executable": "/sbin/init"},
            last_process,
        ]
    return alert


def run_node(name, alert, node_input, decision=None):
    spec = {
        "code": node_code(name),
        "nodes": {
            "Validate alert": {"json": {"body": alert, "valid": True, "errors": [], "received_at": INTAKE}},
            # a different time on purpose: the status nodes must not use it
            "Request Approval": {"json": {"received_at": "1999-01-01T00:00:00Z"}},
            "Record Decision": {"json": decision or {}},
        },
        "input": node_input,
        "execution_id": "77",
    }
    done = subprocess.run(
        ["node", "-e", HARNESS], input=json.dumps(spec), capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)[0]["json"]


def parse(stamp):
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def check(payload, host, process):
    validator = Draft202012Validator(
        json.loads(SCHEMA.read_text(encoding="utf-8-sig")), format_checker=FormatChecker()
    )
    errors = [error.message for error in validator.iter_errors(payload)]
    assert not errors, errors
    assert payload["affected_host"] == host
    assert payload["affected_process"] == process
    times = payload["timestamps"]
    assert times["received_at"] == INTAKE  # the intake time, not the approval time
    assert parse(times["received_at"]) <= parse(times["completed_at"])


@needs_node
@needs_files
@pytest.mark.parametrize("label,node_input,agent_result", STATUS_CASES, ids=[c[0] for c in STATUS_CASES])
@pytest.mark.parametrize("variant", VARIANTS, ids=IDS)
def test_build_status_payload(variant, label, node_input, agent_result):
    _, host, process, expected_host, expected_process = variant
    payload = run_node("Build Status", make_alert(host, process), agent_result, decision=node_input)
    check(payload, expected_host, expected_process)


@needs_node
@needs_files
@pytest.mark.parametrize("label,node_input", SKIPPED_CASES, ids=[c[0] for c in SKIPPED_CASES])
@pytest.mark.parametrize("variant", VARIANTS, ids=IDS)
def test_build_skipped_status_payload(variant, label, node_input):
    _, host, process, expected_host, expected_process = variant
    payload = run_node("Build Skipped Status", make_alert(host, process), node_input)
    check(payload, expected_host, expected_process)


@needs_files
def test_status_http_node_has_no_secret_and_is_off_until_the_url_is_known():
    node = next(n for n in workflow()["nodes"] if n["name"] == "Send Status to M4")
    url = node["parameters"]["url"]
    assert node.get("disabled") is True or "CHANGE_ME" not in url
    assert "httpHeaderAuth" in node.get("credentials", {})
    assert "Bearer" not in WORKFLOW.read_text(encoding="utf-8")


@needs_files
def test_both_status_paths_feed_the_http_node():
    connections = workflow()["connections"]
    for source in ("Build Status", "Build Skipped Status"):
        targets = [link["node"] for branch in connections[source]["main"] for link in branch]
        assert "Send Status to M4" in targets, source