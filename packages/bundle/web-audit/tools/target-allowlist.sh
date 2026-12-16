#!/usr/bin/env bash
# target-allowlist.sh <run_dir> [--check-host <host> | --show]
#
# Read or query one run's target allowlist.
#
# The allowlist lives in run.json because the decision-layer readers (the four
# skills) and the execution-layer enforcer (the web-audit-allowlist guard) must
# agree on one value. A second copy in a shell variable would drift, and the
# drift would be invisible until something reached the network.
set -euo pipefail

RUN_DIR="${1:?usage: target-allowlist.sh <run_dir> [--check-host <host> | --show]}"
shift
[[ -f "$RUN_DIR/run.json" ]] || { printf 'FAIL no run.json in %s\n' "$RUN_DIR" >&2; exit 1; }

MODE="--show"
HOST=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --show) MODE="--show"; shift ;;
    --check-host) MODE="--check-host"; HOST="${2:?--check-host needs a value}"; shift 2 ;;
    *) printf 'unknown option: %s\n' "$1" >&2; exit 2 ;;
  esac
done

python3 - "$RUN_DIR/run.json" "$MODE" "$HOST" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1], encoding="utf-8"))
mode, host = sys.argv[2], sys.argv[3]
allow = manifest.get("allowlist", {})
hosts = [h.lower() for h in allow.get("hosts", [])]
egress = [h.lower() for h in allow.get("egress_hosts", [])]
if mode == "--show":
    print(json.dumps(allow, indent=2, ensure_ascii=False))
    sys.exit(0)
target = host.lower()
if target in hosts or target in ("127.0.0.1", "::1", "localhost"):
    print(f"ALLOW attack {host}")
    sys.exit(0)
if target in egress:
    # Dependency mirrors are reachable for package resolution only; attacking a
    # mirror is out of scope and the guard refuses it.
    print(f"ALLOW egress-only {host}")
    sys.exit(3)
print(f"DENY {host}")
sys.exit(1)
PY
