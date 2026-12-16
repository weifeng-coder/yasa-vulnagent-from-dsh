#!/usr/bin/env bash
# run-verify.sh <run_dir>
#
# The completeness gate a run passes before its report counts as delivered.
#
# `evidence-report` states the contract -- candidates.json, one verified
# artifacts/<id>/result.json per verified candidate, evidence that re-reads, a
# report carrying seven sections -- and nothing enforced it, so a run could end
# with a free-form report and no machine-readable record of what was claimed.
# This script is that enforcement.
#
# It is also the single writer of two derived values, so a run cannot report
# numbers that contradict its own artifacts:
#   <run_dir>/run.json      `counts`, recomputed from candidates.json
#   <run_dir>/result.json   the run-level rollup `run-cleanup.sh` reads for its
#                           retention decision (`verification.status`)
#
# Checks, in order:
#   1. run.json exists and candidates.json is a JSON array (run-new.sh seeds it
#      empty, so "missing" means the workspace was built by hand).
#   2. Candidate ids are unique; each carries id, verification.status, and a
#      path of at least two hops.
#   3. A candidate with an artifacts/<id>/result.json agrees with it: poc-writer
#      writes its verdict back into candidates.json, so a candidate still
#      `pending` beside a settled result.json is a contradiction, not a stage.
#   4. Every verified candidate has that result.json, with cleanup.port_released
#      true, no leftover pids, and non-empty evidence.
#   5. Every evidence entry re-reads: the path resolves inside the run workspace
#      and the excerpt is present in that file.
#   6. When any candidate exists, report.md exists with the seven sections.
#
# A failing check never edits a candidate. Fix the artifact, then re-run.
#
# stdout:   PASS <verified>/<total> | PASS empty | FAIL <reason>
# exit:     0 pass | 1 fail
set -euo pipefail

RUN_DIR="${1:?usage: run-verify.sh <run_dir>}"
[[ -d "$RUN_DIR" ]] || { printf 'FAIL no such run directory: %s\n' "$RUN_DIR" >&2; exit 1; }
RUN_DIR="$(cd "$RUN_DIR" && pwd)"

python3 - "$RUN_DIR" <<'PY'
import json, pathlib, re, sys, datetime

run_dir = pathlib.Path(sys.argv[1])
failures: list[str] = []
counts = {"candidates_total": 0, "verified": 0, "failed": 0, "blocked": 0, "unverified": 0, "pending": 0}
evidence_checked = 0
evidence_failed = 0
SECTIONS = ["## 概览", "## 四元组", "## 候选", "## 已验证证据", "## Blocked", "## 指标", "## 白名单拒绝记录"]
STATUSES = {"pending", "verified", "failed", "blocked", "unverified"}


def normalise(text: str) -> str:
    """Collapse whitespace so an excerpt survives a log's indentation drift."""
    return re.sub(r"\s+", " ", text).strip()


def per_candidate_status(result: dict) -> tuple[object, object]:
    """Read a candidate's result.json verdict.

    poc-writer's contract is `{status, rounds, evidence[], blocked_reason,
    cleanup}` with the status and evidence at the top level; an artifact that
    nests them under `verification` is read the same way, and one carrying
    neither yields None so the caller can fail loud.
    """
    inner = result.get("verification")
    if isinstance(inner, dict) and "status" in inner:
        return inner.get("status"), inner.get("evidence")
    return result.get("status"), result.get("evidence")


run_json = run_dir / "run.json"
manifest: dict = {}
if not run_json.is_file():
    failures.append(f"run.json is missing under {run_dir}; run-new.sh is the only supported way to create a run workspace")
else:
    try:
        manifest = json.loads(run_json.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        failures.append(f"run.json is not valid JSON: {error}")

candidates_path = run_dir / "candidates.json"
candidates = []
if not candidates_path.is_file():
    failures.append("candidates.json is missing; run-new.sh seeds it as [] and web-audit-triage fills it")
else:
    try:
        loaded = json.loads(candidates_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        failures.append(f"candidates.json is not valid JSON: {error}")
    else:
        if not isinstance(loaded, list):
            failures.append(f"candidates.json must be a JSON array, found {type(loaded).__name__}")
        else:
            candidates = loaded

seen_ids: set[str] = set()
for index, candidate in enumerate(candidates):
    where = f"candidates.json[{index}]"
    if not isinstance(candidate, dict):
        failures.append(f"{where} is not an object")
        continue
    cid = candidate.get("id")
    if not isinstance(cid, str) or not cid:
        failures.append(f"{where} has no string id")
        continue
    where = f"candidate {cid}"
    if cid in seen_ids:
        failures.append(f"{where} appears more than once; ids are the PoC stage's only handle")
    seen_ids.add(cid)

    verification = candidate.get("verification")
    status = verification.get("status") if isinstance(verification, dict) else None
    if status not in STATUSES:
        failures.append(f"{where} has verification.status {status!r}, which is not one of {sorted(STATUSES)}")
        continue

    hops = candidate.get("path")
    if not isinstance(hops, list) or len(hops) < 2:
        failures.append(f"{where} has a path of {0 if not isinstance(hops, list) else len(hops)} hop(s); a single hop is not a chain")

    counts["candidates_total"] += 1
    counts[status] += 1

    result_path = run_dir / "artifacts" / cid / "result.json"
    if not result_path.is_file():
        if status == "verified":
            failures.append(f"{where} is verified but {result_path.relative_to(run_dir)} is missing; poc-writer writes it, including on failure")
        continue
    try:
        result = json.loads(result_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        failures.append(f"{where} has an unreadable {result_path.relative_to(run_dir)}: {error}")
        continue

    result_status, evidence = per_candidate_status(result)
    if result_status not in STATUSES:
        failures.append(f"{where} has no status in {result_path.relative_to(run_dir)}; poc-writer writes {{status, rounds, evidence, blocked_reason, cleanup}} at the top level")
    elif result_status != status:
        failures.append(
            f"{where} says {status!r} in candidates.json and {result_status!r} in its own result.json; "
            "poc-writer writes its verdict back into candidates.json, so the two must agree")

    if status != "verified":
        continue

    cleanup = result.get("cleanup")
    if not isinstance(cleanup, dict):
        failures.append(f"{where} has no cleanup block in result.json; a target left running makes the next run's port probe lie")
    else:
        if cleanup.get("port_released") is not True:
            failures.append(f"{where} did not record port_released true")
        if cleanup.get("leftover_pids"):
            failures.append(f"{where} recorded leftover pids {cleanup['leftover_pids']}")

    if not isinstance(evidence, list) or not evidence:
        failures.append(f"{where} is verified with no evidence entries")
        continue

    for entry in evidence:
        evidence_checked += 1
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("excerpt"), str):
            failures.append(f"{where} has an evidence entry without a string path and excerpt")
            evidence_failed += 1
            continue
        target = pathlib.Path(entry["path"])
        if not target.is_absolute():
            target = run_dir / target
        try:
            resolved = target.resolve()
        except OSError as error:
            failures.append(f"{where} evidence path {entry['path']} cannot be resolved: {error}")
            evidence_failed += 1
            continue
        if not resolved.is_relative_to(run_dir):
            failures.append(f"{where} evidence path {entry['path']} escapes the run workspace; evidence must travel with the run")
            evidence_failed += 1
            continue
        if not resolved.is_file():
            failures.append(f"{where} evidence path {entry['path']} does not exist")
            evidence_failed += 1
            continue
        haystack = normalise(resolved.read_text(encoding="utf-8", errors="replace"))
        if normalise(entry["excerpt"]) not in haystack:
            failures.append(f"{where} excerpt is not present in {resolved.relative_to(run_dir)}; downgrade it to unverified rather than keeping it")
            evidence_failed += 1

if counts["candidates_total"] != sum(counts[key] for key in STATUSES):
    failures.append(f"the candidate counts do not add up: {json.dumps(counts)}")

report_path = run_dir / "report.md"
report_sections: list[str] = []
if report_path.is_file():
    text = report_path.read_text(encoding="utf-8")
    report_sections = [section for section in SECTIONS if section in text]
    missing = [section for section in SECTIONS if section not in text]
    if missing:
        failures.append(f"report.md is missing sections: {', '.join(missing)}")
elif counts["candidates_total"] > 0:
    failures.append("report.md is missing; findings must leave a report, not only a chat answer")

if not candidates:
    status = "empty"
elif counts["verified"] and not failures:
    status = "verified"
else:
    status = "unverified"

checked_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

# `counts` has one writer: this gate recomputes it from candidates.json, so a
# hand-written total cannot disagree with the candidates the run actually kept.
if manifest:
    manifest["counts"] = dict(counts)
    run_json.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

rollup = {
    "run_id": manifest.get("run_id"),
    "checked_at": checked_at,
    "counts": counts,
    "verification": {
        "status": status,
        "verified": counts["verified"],
        "evidence_checked": evidence_checked,
        "evidence_failed": evidence_failed,
        "failures": failures,
    },
    "report": {"path": "report.md" if report_path.is_file() else None, "sections": report_sections},
}
(run_dir / "result.json").write_text(json.dumps(rollup, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

for failure in failures:
    print(f"FAIL {failure}")
if failures:
    print(f"FAIL {len(failures)} check(s) failed; counts={json.dumps(counts)}")
elif status == "empty":
    print("PASS empty")
else:
    print(f"PASS {counts['verified']}/{counts['candidates_total']}")
sys.exit(1 if failures else 0)
PY
