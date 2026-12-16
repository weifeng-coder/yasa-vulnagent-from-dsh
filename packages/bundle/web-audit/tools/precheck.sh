#!/usr/bin/env bash
# precheck.sh <repo_path>
#
# The repository admission gate. `yasamcp init` is a CLI-only subcommand that
# the MCP surface does not expose, so a new repository's first query always
# answers "please init first". Letting the model discover that costs a round
# trip per attempt and burns tokens on an error message; this script owns the
# decision instead, and the model only reads the verdict.
#
# Idempotent: an already-initialized repository returns READY without work.
# Concurrent calls are separated by a lock, and the lock holder re-checks after
# acquiring, so two callers never both run init.
#
# Exit status and stdout:
#   READY  <repo>                 0   cache valid
#   INITED <repo>                 0   init ran and produced a valid cache
#   BUSY   <repo>                 2   another init holds the lock
#   FAIL   <reason>               1   cannot proceed
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$script_dir/lib/common.sh"

REPO="${1:?usage: precheck.sh <repo_path>}"
[[ -d "$REPO" ]] || { printf 'FAIL repo is not a directory: %s\n' "$REPO"; exit 1; }
REPO="$(cd "$REPO" && pwd)"

require_yasa
BIN="$(yasa_bin)"
BIN_DIR="$(yasa_bin_dir)"

# `status` reports validity as JSON on stdout and is non-zero for an invalid
# cache, so the pipe must not propagate that status under `pipefail`.
valid() { "$BIN" status -p "$REPO" 2>/dev/null | grep -q '"valid"[[:space:]]*:[[:space:]]*true'; }

if valid; then printf 'READY %s\n' "$REPO"; exit 0; fi

# The lock lives beside the cache so two callers naming the same repository
# through different path spellings still serialize.
exec 9>"$REPO/.yasa.init.lock"
if ! flock -n 9; then printf 'BUSY %s\n' "$REPO"; exit 2; fi

# Another caller may have finished between the first probe and the lock.
if valid; then printf 'READY %s\n' "$REPO"; exit 0; fi

# `init` prints a progress banner on stdout. The verdict is this script's only
# stdout contract, so the banner is redirected: a caller parsing the first line
# for `READY|INITED|BUSY|FAIL` must not receive a box-drawing frame instead.
if ! "$BIN" init "$REPO" -b "$BIN_DIR" --no-progress 1>&2; then
  printf 'FAIL init failed for %s; see the init output on stderr\n' "$REPO"
  exit 1
fi

if ! valid; then
  printf 'FAIL init completed but status is still invalid for %s; remove %s/.yasa and retry\n' "$REPO" "$REPO"
  exit 1
fi

printf 'INITED %s\n' "$REPO"
