#!/bin/bash
# usage: collect_evidence.sh <alert_id> [pid]
set -euo pipefail
ALERT="${1:-}"
PID="${2:-}"

# Defense in depth: never allow an alert ID to become a path component.
if [[ ! "$ALERT" =~ ^[A-Za-z0-9_-]{1,64}$ ]]; then
  echo "invalid alert_id" >&2
  exit 2
fi
if [[ -n "$PID" && ! "$PID" =~ ^[0-9]{1,8}$ ]]; then
  echo "invalid pid" >&2
  exit 2
fi

BASE="/var/lib/soar/evidence"
OUT="$BASE/$ALERT"
mkdir -p "$BASE"

# Preserve forensic integrity: never overwrite or delete evidence from a
# previous collection for the same alert ID. Use a new alert ID for a rerun.
if [[ -e "$OUT" ]]; then
  echo "evidence already exists for alert_id $ALERT; refusing to overwrite" >&2
  exit 3
fi
mkdir "$OUT"

date -u +%FT%TZ > "$OUT/collected_at.txt"
ps -eo pid,ppid,user,lstart,cmd --forest > "$OUT/ps_tree.txt"
ss -tupan > "$OUT/connections.txt" 2>&1

if [[ -n "$PID" && -d "/proc/$PID" ]]; then
  tr '\0' ' ' < "/proc/$PID/cmdline" > "$OUT/proc_cmdline.txt"
  cat "/proc/$PID/status" > "$OUT/proc_status.txt"
  ls -l "/proc/$PID/exe" "/proc/$PID/cwd" > "$OUT/proc_links.txt" 2>&1
  ls -l "/proc/$PID/fd" > "$OUT/proc_fds.txt" 2>&1
  sha256sum "$(readlink -f "/proc/$PID/exe")" > "$OUT/exe_sha256.txt" 2>&1
  lsof -p "$PID" > "$OUT/lsof.txt" 2>&1
else
  echo "PID '$PID' not found on this host" > "$OUT/proc_note.txt"
fi

# eBPF (Tetragon) events: placeholder until M1 gives the real log path
cp /var/log/tetragon/tetragon.log "$OUT/tetragon.jsonl" 2>/dev/null \
  || echo "no tetragon log available yet" > "$OUT/tetragon.jsonl"
cp /var/log/soar/actions.jsonl "$OUT/soar_actions.jsonl" 2>/dev/null || true

( cd "$OUT" && sha256sum * > MANIFEST.sha256 )
echo "{\"alert_id\":\"$ALERT\",\"evidence_dir\":\"evidence/$ALERT\",\"manifest\":\"evidence/$ALERT/MANIFEST.sha256\",\"status\":\"collected\"}"
