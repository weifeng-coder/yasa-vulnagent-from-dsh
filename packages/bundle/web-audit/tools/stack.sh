#!/usr/bin/env bash
# stack.sh <up|down> <run_dir> [--file <compose>] [--override <compose>] [--port <n>]
#
# Bring the target's own container stack up for one run, or take it down.
#
# A repository that ships a compose file has to be verified through that file,
# not through a hand-rolled launcher: a launcher reproduces one service and drops
# the reverse proxy, the queue, and the auth service, so "the attack failed"
# against it says nothing about the real deployment.
#
# The project name is derived from the run id rather than from the repository, so
# a later `down` -- and run-cleanup.sh -- can recover it after the session that
# started the stack is gone.
#
# Readiness is a listening target port, not a zero exit from `docker compose up`:
# compose returns 0 once the containers are created, long before the application
# accepts a connection, and an attack sent into that window reports a false
# negative.
#
# stdout contract:
#   READY   <project>   0   the stack is up and the target port accepts
#   STOPPED <project>   0   no container of that project remains
#   STOPPED none        0   no stack was recorded; `down` is idempotent
#   FAIL    <reason>    1
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$script_dir/lib/common.sh"

ACTION="${1:?usage: stack.sh <up|down> <run_dir> [--file <compose>] [--override <compose>] [--port <n>]}"
RUN_DIR="${2:?usage: stack.sh <up|down> <run_dir> [--file <compose>] [--override <compose>] [--port <n>]}"
shift 2

COMPOSE_FILE=""; OVERRIDE=""; PORT=""; WAIT_SECONDS="${DSH_AUDIT_STACK_WAIT:-180}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --file) COMPOSE_FILE="${2:?--file needs a path}"; shift 2 ;;
    --override) OVERRIDE="${2:?--override needs a path}"; shift 2 ;;
    --port) PORT="${2:?--port needs a number}"; shift 2 ;;
    --wait) WAIT_SECONDS="${2:?--wait needs seconds}"; shift 2 ;;
    *) printf 'FAIL unknown option: %s\n' "$1"; exit 2 ;;
  esac
done

[[ -d "$RUN_DIR" ]] || { printf 'FAIL no such run directory: %s\n' "$RUN_DIR"; exit 1; }
run_json="$RUN_DIR/run.json"
[[ -f "$run_json" ]] || { printf 'FAIL run.json is missing: %s\n' "$run_json"; exit 1; }
mkdir -p "$RUN_DIR/logs"

project="dsh-audit-$(basename "$RUN_DIR")"
project_marker="$RUN_DIR/logs/compose.project"
file_marker="$RUN_DIR/logs/compose.file"
override_marker="$RUN_DIR/logs/compose.override"
compose_log="$RUN_DIR/logs/compose.log"

command -v docker >/dev/null 2>&1 || { printf 'FAIL docker is not on PATH\n'; exit 1; }
docker compose version >/dev/null 2>&1 || { printf 'FAIL the docker compose plugin is unavailable\n'; exit 1; }

target_port() {
  if [[ -n "$PORT" ]]; then printf '%s\n' "$PORT"; return 0; fi
  python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("ports",{}).get("target",""))' "$run_json" 2>/dev/null || true
}

# Containers of one project, by compose's own label. `docker compose ps` needs a
# project directory; the label does not, which is what makes teardown work from
# any cwd.
project_containers() {
  docker ps -aq --filter "label=com.docker.compose.project=$1" 2>/dev/null || true
}

compose_files() {
  local -a files=()
  [[ -f "$file_marker" ]] && files+=(-f "$(cat "$file_marker")")
  [[ -f "$override_marker" ]] && files+=(-f "$(cat "$override_marker")")
  printf '%s\n' "${files[@]+"${files[@]}"}"
}

do_down() {
  local proj="$1" remaining
  if [[ -z "$(project_containers "$proj")" ]]; then
    rm -f "$project_marker" "$file_marker" "$override_marker"
    printf 'STOPPED %s\n' "$proj"
    return 0
  fi
  local -a files=()
  while IFS= read -r line; do [[ -n "$line" ]] && files+=("$line"); done < <(compose_files)
  docker compose -p "$proj" ${files[@]+"${files[@]}"} down -v --remove-orphans >>"$compose_log" 2>&1 || true
  remaining="$(project_containers "$proj")"
  if [[ -n "$remaining" ]]; then
    printf 'FAIL compose project %s still has containers: %s\n' "$proj" "$(printf '%s' "$remaining" | tr '\n' ' ')"
    return 1
  fi
  rm -f "$project_marker" "$file_marker" "$override_marker"
  printf 'STOPPED %s\n' "$proj"
}

if [[ "$ACTION" == "down" ]]; then
  if [[ ! -f "$project_marker" ]]; then printf 'STOPPED none\n'; exit 0; fi
  do_down "$(cat "$project_marker")"
  exit $?
fi

[[ "$ACTION" == "up" ]] || { printf 'FAIL unknown action: %s\n' "$ACTION"; exit 2; }

repo_dir="$RUN_DIR/repo"
if [[ -z "$COMPOSE_FILE" ]]; then
  for candidate in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do
    if [[ -f "$repo_dir/$candidate" ]]; then COMPOSE_FILE="$repo_dir/$candidate"; break; fi
  done
fi
[[ -n "$COMPOSE_FILE" && -f "$COMPOSE_FILE" ]] || {
  printf 'FAIL no compose file: pass --file, or add one under %s\n' "$repo_dir"; exit 1; }

# A previous attempt may have left this project's containers behind; compose
# would refuse to recreate them with a different config, so the recorded project
# is torn down before it is reused.
[[ -f "$project_marker" ]] && do_down "$(cat "$project_marker")" >/dev/null

port="$(target_port)"
: >"$compose_log"
if ! docker compose -p "$project" -f "$COMPOSE_FILE" ${OVERRIDE:+-f "$OVERRIDE"} up -d --build >>"$compose_log" 2>&1; then
  printf 'FAIL docker compose up failed; see %s\n' "$compose_log"
  do_down "$project" >/dev/null 2>&1 || true
  exit 1
fi
printf '%s\n' "$project" >"$project_marker"
printf '%s\n' "$COMPOSE_FILE" >"$file_marker"
[[ -n "$OVERRIDE" ]] && printf '%s\n' "$OVERRIDE" >"$override_marker"

if [[ -z "$port" ]]; then
  printf 'FAIL the run records no target port; pass --port\n'; do_down "$project" >/dev/null 2>&1 || true; exit 1
fi

waited=0
while ! port_open "$port"; do
  if (( waited >= WAIT_SECONDS )); then
    printf 'FAIL port %s never accepted after %ss; map the service to it (run.json ports.target) with --override\n' "$port" "$WAIT_SECONDS"
    do_down "$project" >/dev/null 2>&1 || true
    exit 1
  fi
  sleep 2; waited=$((waited + 2))
done

printf 'READY %s\n' "$project"
