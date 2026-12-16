#!/usr/bin/env bash
# run-new.sh <repo_path> [--commit <sha>] [--id <run_id>]
#
# Create one run workspace and print its path on stdout.
#
# Every run owns a directory, a port, and a clone at a fixed commit. Nothing is
# shared between runs: a shared checkout lets one run's build output make the
# next run's failure unreproducible, and a shared port makes "the target did
# not start" indistinguishable from "the previous target never died".
#
# Layout:
#   runs/<run_id>/run.json        identity, toolchain, allowlist, allocated port
#   runs/<run_id>/candidates.json the candidate list, seeded empty here
#   runs/<run_id>/report.md       written by the evidence-report skill
#   runs/<run_id>/result.json     the run-level rollup written by run-verify.sh
#   runs/<run_id>/repo/           the repository at its recorded commit
#   runs/<run_id>/artifacts/      one directory per candidate
#   runs/<run_id>/logs/           init, build, target, cleanup, allowlist traces
#
# `candidates.json` exists from the first second on purpose. The four skills
# treat its content -- not its existence -- as the stage gate, and a file the
# run never creates is a file a run forgets: one sprint produced a 40 KB report
# with no candidates.json in it at all.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$script_dir/lib/common.sh"

REPO=""
COMMIT=""
RUN_ID=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --commit) COMMIT="${2:?--commit needs a value}"; shift 2 ;;
    --id) RUN_ID="${2:?--id needs a value}"; shift 2 ;;
    -*) printf 'unknown option: %s\n' "$1" >&2; exit 2 ;;
    *) REPO="$1"; shift ;;
  esac
done

[[ -n "$REPO" && -d "$REPO" ]] || { printf 'usage: run-new.sh <repo_path> [--commit <sha>] [--id <run_id>]\n' >&2; exit 2; }
REPO="$(cd "$REPO" && pwd)"
REPO_NAME="$(basename "$REPO")"

# `git rev-parse` walks parent directories, so a target that is merely a
# subdirectory of some larger repository reports that parent's HEAD. Recording
# it would stamp the run with a commit that has nothing to do with the audited
# code, and `git clone <subdirectory>` cannot work at all. Only a repository
# ROOT may supply its own commit; anything else needs an explicit --commit.
TOPLEVEL="$(git -C "$REPO" rev-parse --show-toplevel 2>/dev/null || true)"
REPO_ROOT=""
if [[ -n "$TOPLEVEL" && "$TOPLEVEL" == "$REPO" ]]; then REPO_ROOT=1; fi

if [[ -z "$COMMIT" ]]; then
  if [[ -z "$REPO_ROOT" ]]; then
    printf 'FAIL the target is not a git repository root: %s\n' "$REPO" >&2
    if [[ -n "$TOPLEVEL" ]]; then
      printf 'FAIL it is a subdirectory of %s, whose HEAD (%s) describes that repository, not this tree\n' \
        "$TOPLEVEL" "$(git -C "$TOPLEVEL" rev-parse --short=8 HEAD 2>/dev/null || printf '?')" >&2
    fi
    printf 'FAIL pass --commit <sha> to record provenance; the tree is copied as a plain export and no clone is attempted\n' >&2
    exit 1
  fi
  COMMIT="$(git -C "$REPO" rev-parse --short=8 HEAD 2>/dev/null || true)"
  # An unrecorded commit makes the run unreproducible, which is the one thing
  # the report cannot recover from later. Refuse rather than write "unknown".
  [[ -n "$COMMIT" ]] || { printf 'FAIL repository has no commits: %s\n' "$REPO" >&2; exit 1; }
fi

# A repository root is cloned at its commit; anything else (a plain export, or a
# subdirectory of a larger repository) is copied as it stands.
MODE="copy"
if [[ -n "$REPO_ROOT" ]]; then MODE="clone"; fi

[[ -n "$RUN_ID" ]] || RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-${REPO_NAME}-${COMMIT}"
ROOT="$(runs_root)"
RUN_DIR="$ROOT/$RUN_ID"
[[ -e "$RUN_DIR" ]] && { printf 'FAIL run already exists: %s\n' "$RUN_DIR" >&2; exit 1; }

mkdir -p "$RUN_DIR/repo" "$RUN_DIR/artifacts" "$RUN_DIR/logs"

if [[ "$MODE" == "clone" ]]; then
  # A local clone keeps the run isolated from the source checkout's working
  # tree; --no-hardlinks makes the copy independent of the source's object
  # lifetime.
  if ! git clone --quiet --no-hardlinks --shared "$REPO" "$RUN_DIR/repo" 2>"$RUN_DIR/logs/clone.log"; then
    printf 'FAIL clone failed; see %s\n' "$RUN_DIR/logs/clone.log" >&2; exit 1
  fi
  if ! git -C "$RUN_DIR/repo" checkout --quiet "$COMMIT" 2>>"$RUN_DIR/logs/clone.log"; then
    printf 'FAIL checkout %s failed; see %s\n' "$COMMIT" "$RUN_DIR/logs/clone.log" >&2; exit 1
  fi
else
  # A copy is not a recorded state, so the manifest names the mode and the
  # report must not present it as a reproducible commit.
  if ! cp -a "$REPO/." "$RUN_DIR/repo/" 2>"$RUN_DIR/logs/copy.log"; then
    printf 'FAIL copy failed; see %s\n' "$RUN_DIR/logs/copy.log" >&2; exit 1
  fi
fi

PORT="$(first_free_port)"

JDK="$(java -version 2>&1 | head -n1 | sed 's/.*version "\([^"]*\)".*/\1/')"
BUILD="unknown"
[[ -f "$RUN_DIR/repo/pom.xml" ]] && BUILD="maven"
[[ -f "$RUN_DIR/repo/build.gradle" || -f "$RUN_DIR/repo/build.gradle.kts" ]] && BUILD="gradle"
MODULES="single"
grep -q '<module>' "$RUN_DIR/repo/pom.xml" 2>/dev/null && MODULES="multi"

MIRROR="${DSH_AUDIT_MIRROR:-repo.maven.apache.org}"

# The bundle's own directory is the one path no later command can derive: the
# model's cwd is the run directory, and an installed bundle lives under the
# user's profile rather than the repository. Record it instead of guessing.
BUNDLE_DIR="$(cd "$script_dir/.." && pwd)"

python3 - "$RUN_DIR" "$RUN_ID" "$REPO" "$COMMIT" "$BUILD" "$JDK" "$MODULES" "$PORT" "$MIRROR" "$BUNDLE_DIR" "$MODE" <<'PY'
import json, sys, pathlib, datetime
(run_dir, run_id, repo, commit, build, jdk, modules, port, mirror, bundle_dir, mode) = sys.argv[1:12]
manifest = {
    "run_id": run_id,
    # Absolute bundle directory; every tools/*.sh call resolves against this.
    "bundle_dir": bundle_dir,
    "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "repo": {"source": repo, "path": f"{run_dir}/repo", "commit": commit, "mode": mode},
    "toolchain": {"jdk": jdk, "build": build, "modules": modules},
    "ports": {"target": int(port), "range": [18000, 18100]},
    # The allowlist is the single source of truth every skill and the
    # web-audit-allowlist guard read. `hosts` bounds attack traffic; `egress_hosts`
    # exists only so dependency warm-up can reach a package mirror.
    "allowlist": {
        "hosts": ["127.0.0.1", "::1", "localhost"],
        "ports": [18000, 18100],
        "egress_hosts": [mirror],
    },
    "denials": [],
    "timings": {},
    "counts": {},
}
path = pathlib.Path(run_dir, "run.json")
path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
# The candidate list is an empty JSON array, not an object: web-audit-triage
# appends one entry per candidate and its self-check reads it as a list.
pathlib.Path(run_dir, "candidates.json").write_text("[]\n", encoding="utf-8")
PY

printf '%s\n' "$RUN_DIR"
printf 'web-audit: run %s  target port %s  build=%s jdk=%s modules=%s mode=%s\n' \
  "$RUN_ID" "$PORT" "$BUILD" "$JDK" "$MODULES" "$MODE" >&2
if [[ "$MODE" == "copy" ]]; then
  printf 'web-audit: the tree was COPIED, not cloned at a commit; the report must not claim reproducibility\n' >&2
fi
if [[ "$MODULES" == "multi" ]]; then
  printf 'web-audit: WARNING multi-module repository; this sprint supports a single module (see the yasa-intake skill)\n' >&2
fi
