"""SOAR response agent: runs inside the victim container.

Evidence collection is read-only. Containment actions (block/unblock an IP)
need a named approver, only touch the isolated lab network, and every block
expires on its own.
"""

import hmac
import json
import os
import subprocess
import time

from flask import Flask, abort, jsonify, request

import soar_guards as guards

app = Flask(__name__)
TOKEN = os.environ["AGENT_TOKEN"]
DRY_RUN = os.environ.get("DRY_RUN", "1") == "1"
LOG = "/var/log/soar/actions.jsonl"
EVIDENCE_SCRIPT = "/opt/soar/collect_evidence.sh"
EXIT_EVIDENCE_EXISTS = 3  # collect_evidence.sh refuses to overwrite old evidence
NFT_SET = ["inet", "soar", "blocked"]


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def log(**fields):
    fields["ts"] = now()
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a") as handle:
        handle.write(json.dumps(fields) + "\n")


def error(status, code, message, **extra):
    body = {"status": "error", "code": code, "message": message}
    body.update(extra)
    return jsonify(body), status


def read_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def run_nft(arguments):
    return subprocess.run(
        ["nft"] + arguments, capture_output=True, text=True, timeout=15
    )


@app.before_request
def authenticate():
    given = request.headers.get("Authorization", "").encode()
    expected = ("Bearer " + TOKEN).encode()
    if not hmac.compare_digest(given, expected):
        abort(401)


@app.get("/health")
def health():
    return jsonify(status="ok", dry_run=DRY_RUN)


@app.post("/evidence")
def evidence():
    data = read_body()
    if data is None:
        return error(400, "invalid_body", "a JSON object is required")
    try:
        alert_id = guards.validate_alert_id(data.get("alert_id"))
        pid = guards.validate_pid(data.get("pid"))
    except guards.GuardError as exc:
        return error(exc.status, exc.code, exc.message)

    result = subprocess.run(
        [EVIDENCE_SCRIPT, alert_id, pid], capture_output=True, text=True, timeout=120
    )
    if result.returncode == EXIT_EVIDENCE_EXISTS:
        log(action="evidence", alert_id=alert_id, result="refused_exists")
        return error(
            409,
            "evidence_exists",
            "evidence already exists for alert_id %s; refusing to overwrite" % alert_id,
        )
    if result.returncode != 0:
        log(action="evidence", alert_id=alert_id, result="failed", exit_code=result.returncode)
        return error(
            500,
            "evidence_failed",
            "evidence collection failed",
            exit_code=result.returncode,
            detail=(result.stderr or "").strip()[-300:],
        )
    log(action="evidence", alert_id=alert_id, pid=pid, approved_by="auto", result="ok")
    return app.response_class(result.stdout, mimetype="application/json")


@app.post("/block_ip")
def block_ip():
    data = read_body()
    if data is None:
        return error(400, "invalid_body", "a JSON object is required")
    try:
        alert_id = guards.validate_alert_id(data.get("alert_id"))
        approver = guards.require_approver(data.get("approved_by"))
        address = guards.check_block_target(data.get("ip"))
        ttl = guards.clamp_ttl(data.get("ttl_min"))
    except guards.GuardError as exc:
        log(
            action="block_ip",
            alert_id=str(data.get("alert_id"))[:64],
            ip=str(data.get("ip"))[:45],
            result="refused",
            code=exc.code,
        )
        return error(exc.status, exc.code, exc.message)

    executed_at = now()
    expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + ttl * 60))
    if DRY_RUN:
        status = "dry_run"
        message = "DRY RUN: would block %s for %d minutes" % (address, ttl)
    else:
        proc = run_nft(["add", "element"] + NFT_SET + ["{ %s timeout %dm }" % (address, ttl)])
        if proc.returncode != 0:
            log(action="block_ip", alert_id=alert_id, ip=str(address), approved_by=approver, result="failed")
            return error(
                500,
                "nft_failed",
                "firewall command failed",
                detail=(proc.stderr or "").strip()[-300:],
            )
        status = "success"
        message = "%s blocked for %d minutes" % (address, ttl)

    applied = status == "success"
    log(
        action="block_ip",
        alert_id=alert_id,
        ip=str(address),
        ttl_min=ttl,
        approved_by=approver,
        result=status,
    )
    return jsonify(
        alert_id=alert_id,
        action="block_ip",
        approval_state="approved",
        approved_by=approver,
        execution_status=status,
        result_message=message,
        error_message=None,
        target={"ip": str(address)},
        timestamps={"executed_at": executed_at, "completed_at": now()},
        rollback={
            "status": "available" if applied else "not_applicable",
            "expires_at": expires_at if applied else None,
        },
    )


@app.post("/unblock_ip")
def unblock_ip():
    data = read_body()
    if data is None:
        return error(400, "invalid_body", "a JSON object is required")
    try:
        alert_id = guards.validate_alert_id(data.get("alert_id"))
        approver = guards.require_approver(data.get("approved_by"))
        address = guards.parse_ipv4(data.get("ip"))
    except guards.GuardError as exc:
        return error(exc.status, exc.code, exc.message)

    executed_at = now()
    if DRY_RUN:
        status = "dry_run"
        message = "DRY RUN: would unblock %s" % address
    else:
        proc = run_nft(["delete", "element"] + NFT_SET + ["{ %s }" % address])
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            if "No such file" in stderr:
                log(action="unblock_ip", alert_id=alert_id, ip=str(address), result="not_blocked")
                return error(404, "not_blocked", "%s is not currently blocked" % address)
            log(action="unblock_ip", alert_id=alert_id, ip=str(address), result="failed")
            return error(500, "nft_failed", "firewall command failed", detail=stderr[-300:])
        status = "success"
        message = "%s unblocked" % address

    log(action="unblock_ip", alert_id=alert_id, ip=str(address), approved_by=approver, result=status)
    return jsonify(
        alert_id=alert_id,
        action="unblock_ip",
        approval_state="approved",
        approved_by=approver,
        execution_status=status,
        result_message=message,
        error_message=None,
        target={"ip": str(address)},
        timestamps={"executed_at": executed_at, "completed_at": now(), "rolled_back_at": now()},
        rollback={
            "status": "rolled_back" if status == "success" else "not_applicable",
            "expires_at": None,
        },
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8088)