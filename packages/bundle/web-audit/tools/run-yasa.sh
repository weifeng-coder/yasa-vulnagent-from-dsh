#!/usr/bin/env bash
# run-yasa.sh [start|stop|status] [--port <port>]
#
# Bring the resident YASA MCP server up before an audit session, or take it down.
#
# The bundle's `yasa-mcp` row is a `streamable-http` CLIENT declared with
# `failOnStartupError: true`: it needs a server already listening on the
# configured port. Nothing else starts one, so a session launched against a
# stopped server simply loses the nine `mcp__yasa__*` tools -- the failure the
# `yasa-intake` skill's step 0 detects and routes around.
#
# The server is machine-local, not run-local: one process serves every
# repository. Its pid and pgid are recorded under `$DSH_HOME` (default
# `$HOME/.dsh`), NOT in a run's `logs/`, because `run-cleanup.sh` stops every
# pgid recorded in the run it is given and would otherwise tear down a server
# another run is using.
#
# stdout contract:
#   READY   <url>     0   this call started the server
#   ALREADY <url>     0   a listener was already there
#   STOPPED <url>     0   this call stopped it and the port is released
#   FAIL    <reason>  1
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$script_dir/lib/common.sh"

ACTION="start"
PORT="7801"
while [[ $# -gt 0 ]]; do
  case "$1" in
    start|stop|status) ACTION="$1"; shift ;;
    --port) PORT="${2:?--port needs a value}"; shift 2 ;;
    -*) printf 'unknown option: %s\n' "$1" >&2; exit 2 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done

# The bundle keeps its own state directory so the resident server's pid, pgid,
# and log do not land in the shared `$DSH_HOME` root.
STATE_DIR="${DSH_HOME:-$HOME/.dsh}/web-audit"
URL="http://127.0.0.1:${PORT}/mcp"

# The endpoint is streamable-http, so an accepted connection is the readiness
# signal the MCP client needs; there is no separate handshake to wait for.
if [[ "$ACTION" == "status" ]]; then
  if port_open "$PORT"; then printf 'ALREADY %s\n' "$URL"; exit 0; fi
  printf 'FAIL nothing is listening on %s; run: %s start\n' "$URL" "$0" >&2
  exit 1
fi

if [[ "$ACTION" == "stop" ]]; then
  # Reuse the same TERM/wait/KILL path a run's target gets, through the state
  # directory's own logs/ so the recorded pgid is where stop_target looks.
  stop_target "$STATE_DIR" yasa
  if port_open "$PORT"; then
    printf 'FAIL port %s still accepts connections after stop\n' "$PORT" >&2
    exit 1
  fi
  printf 'STOPPED %s\n' "$URL"
  exit 0
fi

if port_open "$PORT"; then printf 'ALREADY %s\n' "$URL"; exit 0; fi

require_yasa
BIN="$(yasa_bin)"
BIN_DIR="$(yasa_bin_dir)"

# `setsid` puts the server in its own group, so one `kill -- -PGID` reaches the
# native analyzer children it spawns.
START_PID="$(start_target "$STATE_DIR" yasa \
  "$BIN" server -t streamable-http --host 127.0.0.1 --port "$PORT" -b "$BIN_DIR")" || {
  printf 'FAIL could not start %s\n' "$BIN" >&2; exit 1; }

waited=0
until port_open "$PORT"; do
  if ! kill -0 "$START_PID" 2>/dev/null; then
    printf 'FAIL the server exited during startup; last lines of %s/logs/yasa.log:\n' "$STATE_DIR" >&2
    tail -n 10 "$STATE_DIR/logs/yasa.log" >&2 2>/dev/null || true
    exit 1
  fi
  if (( waited >= 30 )); then
    printf 'FAIL the server did not listen on %s within 15 s; see %s/logs/yasa.log\n' "$PORT" "$STATE_DIR" >&2
    exit 1
  fi
  sleep 0.5
  waited=$((waited + 1))
done

printf 'READY %s\n' "$URL"
printf 'web-audit: yasa server pid=%s pgid=%s log=%s/logs/yasa.log\n' \
  "$START_PID" "$(cat "$STATE_DIR/logs/yasa.pgid" 2>/dev/null || printf '?')" "$STATE_DIR" >&2
