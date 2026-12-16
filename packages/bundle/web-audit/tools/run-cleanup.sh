#!/usr/bin/env bash
# run-cleanup.sh <run_dir> [name]
#
# Stop a run's target -- its process group and any container stack -- and prove the
# port was released.
#
# Cleanup is idempotent and always writes its outcome, because "no leftover
# process, port released" is an acceptance criterion: without a recorded result
# the claim is unverifiable, and an orphaned target makes the next run's port
# probe report a false conflict.
#
# Retention: a successful run drops build output so the run stays replayable
# from a clean tree; a failed run keeps everything for the next attempt.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$script_dir/lib/common.sh"

RUN_DIR="${1:?usage: run-cleanup.sh <run_dir> [name]}"
NAME="${2:-target}"
[[ -d "$RUN_DIR" ]] || { printf 'FAIL no such run directory: %s\n' "$RUN_DIR" >&2; exit 1; }

# Capture the process groups BEFORE stopping them. Afterwards the records are
# gone, so a survivor is only detectable by the group still answering `kill -0`.
# Searching the process table instead is not an option: `pgrep -f` matches any
# command line quoting the run directory, which includes this script and every
# transient child it spawns while probing, so it reports survivors on a clean
# run. A process-group id is never reused while the group is alive, so `kill -0`
# on it answers the real question without matching anything else.
watched_pgids=""
collect_pgids() {
  local f value
  for f in "$RUN_DIR/logs"/*.pgid; do
    [[ -e "$f" ]] || continue
    value="$(cat "$f" 2>/dev/null || true)"
    [[ -n "$value" ]] && watched_pgids="$watched_pgids $value"
  done
}
collect_pgids

stop_target "$RUN_DIR" "$NAME"
[[ -f "$RUN_DIR/logs/all.pgid" ]] && stop_target "$RUN_DIR" all
[[ -f "$RUN_DIR/logs/server.pgid" ]] && stop_target "$RUN_DIR" server

# A container stack holds the port from outside the process table, so no pgid above
# reaches it. `stack.sh down` also proves no container of the project remains, which
# the port probe cannot see when a service publishes no host port at all.
compose_project=""
stack_stopped=true
if [[ -f "$RUN_DIR/logs/compose.project" ]]; then
  compose_project="$(cat "$RUN_DIR/logs/compose.project")"
  "$script_dir/stack.sh" down "$RUN_DIR" >>"$RUN_DIR/logs/compose.log" 2>&1 || stack_stopped=false
fi

run_json="$RUN_DIR/run.json"
port="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("ports",{}).get("target",""))' "$run_json" 2>/dev/null || true)"

released=true
if [[ -n "$port" ]] && port_open "$port"; then released=false; fi

# A surviving group is a real orphan: stop_target already sent TERM then KILL
# and waited. Report it rather than claiming a clean teardown.
leftover_pids=""
for pgid in $watched_pgids; do
  if kill -0 -- "-$pgid" 2>/dev/null; then
    leftover_pids="$leftover_pids $(ps -o pid= -g "$pgid" 2>/dev/null | tr -d ' ' | tr '\n' ' ')"
  fi
done
leftover="$(python3 -c 'import json,sys;print(json.dumps(sorted({int(x) for x in sys.argv[1].split()})))' "$leftover_pids")"

# A clean run keeps its evidence but drops rebuildable output.
status="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("verification",{}).get("status",""))' "$RUN_DIR/result.json" 2>/dev/null || true)"
pruned=false
if [[ "$status" == "verified" ]]; then
  rm -rf "$RUN_DIR/repo/target" "$RUN_DIR"/artifacts/*/poc/target 2>/dev/null || true
  pruned=true
fi

python3 - "$run_json" "$port" "$released" "$leftover" "$pruned" "$compose_project" <<'PY'
import json, sys, pathlib
run_json, port, released, leftover, pruned, compose_project = sys.argv[1:7]
path = pathlib.Path(run_json)
manifest = json.loads(path.read_text(encoding="utf-8"))
manifest["cleanup"] = {
    "at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    "port": int(port) if port else None,
    "port_released": released == "true",
    "leftover_pids": json.loads(leftover),
    "build_output_pruned": pruned == "true",
    "compose_project": compose_project or None,
}
path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps(manifest["cleanup"], ensure_ascii=False))
PY

# A surviving group is the same class of defect as a held port: the run cannot
# claim a clean teardown, and the next run's port probe pays for it.
if [[ "$leftover" != "[]" ]]; then
  printf 'FAIL process groups survived cleanup: %s\n' "$leftover" >&2
  exit 1
fi

if [[ "$released" != "true" ]]; then
  printf 'FAIL port %s is still accepting connections after cleanup\n' "$port" >&2
  exit 1
fi

# A surviving stack is the same defect as a surviving process group.
if [[ "$stack_stopped" != "true" ]]; then
  printf 'FAIL container stack %s survived cleanup\n' "$compose_project" >&2
  exit 1
fi
