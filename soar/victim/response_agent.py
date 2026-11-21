import os, re, time, json, hmac, subprocess
from flask import Flask, request, jsonify, abort

app = Flask(__name__)
TOKEN = os.environ["AGENT_TOKEN"]
LOG = "/var/log/soar/actions.jsonl"

def log(**kw):
    kw["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a") as f:
        f.write(json.dumps(kw) + "\n")

@app.before_request
def auth():
    given = request.headers.get("Authorization", "")
    if not hmac.compare_digest(given, f"Bearer {TOKEN}"):
        abort(401)

@app.get("/health")
def health():
    return jsonify(status="ok")

@app.post("/evidence")
def evidence():
    d = request.get_json(force=True)
    alert_id = str(d.get("alert_id", ""))
    pid = str(d.get("pid", ""))
    # strict input checks so nobody can inject commands or paths
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", alert_id):
        abort(400, "invalid alert_id")
    if pid and not re.fullmatch(r"\d{1,8}", pid):
        abort(400, "invalid pid")
    out = subprocess.check_output(
        ["/opt/soar/collect_evidence.sh", alert_id, pid], text=True)
    log(action="evidence", alert_id=alert_id, pid=pid, approved_by="auto")
    return app.response_class(out, mimetype="application/json")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8088)