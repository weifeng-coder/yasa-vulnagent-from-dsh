#!/usr/bin/env bash
# run-init.sh <repo_path> [run_dir]
#
# Start `yasamcp init` in the background and exit immediately.
#
# init is a minutes-long job on a real repository. Running it in the foreground
# under a shell tool that promotes on timeout leaves the model waiting on a
# command it cannot observe; running it here and polling with the job tools
# keeps the session responsive and the log addressable.
#
# Prints the pid on stdout. The caller waits with the job tools, then re-runs
# precheck.sh to read the verdict — this script never decides success.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$script_dir/lib/common.sh"

REPO="${1:?usage: run-init.sh <repo_path> [run_dir]}"
RUN_DIR="${2:-$(runs_root)/$(date -u +%Y%m%dT%H%M%SZ)-init}"
mkdir -p "$RUN_DIR/logs"

require_yasa

REPO="$(cd "$REPO" && pwd)"
"$(yasa_bin)" init "$REPO" -b "$(yasa_bin_dir)" --no-progress >"$RUN_DIR/logs/init.log" 2>&1 &
pid=$!
printf '%s\n' "$pid" >"$RUN_DIR/logs/init.pid"
printf '%s\n' "$pid"
printf 'web-audit: init started pid=%s log=%s\n' "$pid" "$RUN_DIR/logs/init.log" >&2
