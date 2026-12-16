# Large-Repository White-Box Security Audit Orchestration

Use this workflow when auditing large or multi-module repositories (such as `oceanbase`, `nacos`, `shardingsphere`, `n8n`, `playwright`, `triton`, `redis`, `Tongsuo`) to avoid timeouts, context-window exhaustion, and missed findings.

## 1. Phase 0: Reconnaissance & Module Slicing (Do Not Blindly Index Everything)

1. Inspect top-level build files (`CMakeLists.txt`, `Makefile`, `pom.xml`, `go.mod`, `package.json`, `pyproject.toml`) with `read` / `glob` to identify **externally exposed modules** (HTTP/RPC gateways, network parsers, deserializers, file handlers, auth layers) vs `test/`, `benchmarks/`, `examples/`, `third_party/`.
2. Choose the right static backend by language:
   - **Pure C / C++**: **MUST** initialize the ledger first (`audit_ledger_init`), then call **`codeql_audit_bootstrap(project_path, run_id, subproject_paths?)`** (or `codeql_init_db(subproject_path=..., build_mode="auto")` followed by `codeql_scan` + `codeql_taint_path`). Do **not** shell out to `codeql` CLI via `bash` and do **not** run un-sliced root indexing over `third_party/`: `codeql_audit_bootstrap` prioritizes security subsystems (`transport`, `rpc`, `bson`, `auth`, `crypto`), uses `--build-mode=none` automatically on Bazel/sliced modules, excludes `third_party/` and test dirs, and seeds findings into `audit_ledger`.
   - **Java / Go / Python / JS / TS**: **MUST** initialize the ledger first (`audit_ledger_init`), then call **`yasa_audit_bootstrap(project_path, run_id, language?, subproject_paths?)`** (which runs strictly through `yasamcp` — never `yasa-engine` — to incrementally index depth-3+ scoped runtime packages such as `packages/@n8n/task-runner`, `@n8n/code-runtime-js`, `packages/workflow`, `packages/core` alongside `packages/cli`, and execute the zero-token `yasamcp` sink/caller/callgraph/auth radar).
   - **Mixed repos** (e.g., Python + C++/CUDA or JNI): Run `yasa-mcp` on the high-level runtime and `codeql-mcp` (`language="cpp"`) on the native layer; bridge `ctypes`/`pybind11`/`JNI`/`cgo` boundaries explicitly.
3. For long indexing/bootstrapping calls, never block on short shell timeouts:
   - `mcp__codeql__codeql_init_db` and `mcp__codeql__codeql_scan` automatically switch to background jobs if they exceed `wait_seconds`, returning `job_id`. Poll with `mcp__codeql__codeql_job_status`.
   - `yasa_init_async` and `yasa_audit_bootstrap` run sequentially/asynchronously with `yasa_job_status`.

## 2. Phase 1: Persistent Run Ledger (`audit_ledger_*`)

Never track dozens of candidate vulnerabilities only in chat memory. Persist all triage state under `<project_path>/.audit-runs/<run_id>/ledger.json`:

1. **Initialize or resume**: Call `audit_ledger_init(project_path, run_id?)`. When starting an independent audit or ablation run, omit `run_id` or pick a fresh run ID instead of reusing an old completed ledger unless explicitly resuming.
2. **Mandatory seed from pure-`yasamcp` radar or CodeQL before spawning deep-dive workers**:
   - Ingest **`codeql_audit_bootstrap(run_id=...)`** / `mcp__codeql__codeql_scan` (`exclude_paths` filters test/`third_party` noise by default) or **`yasa_audit_bootstrap(run_id=...)`** (which automatically runs pure-`yasamcp` sink probes, `get_function` slicing, `get_reference_by_function`, `get_call_graph`, and auth decorator triage into `audit_ledger` — never invoke `yasa-engine`).
   - Supplement with targeted `get_file_by_keyword` / `codeql_taint_path` hits via `audit_ledger_add` (keep batches to 1–2 items per `audit_ledger_add` call so long JSON summaries never truncate). `audit_ledger_add` automatically deduplicates `(rule_id, sink_file, sink_line)` and filters noise paths.

## 3. Phase 2: Subagent Sharded Verification & Tool Discipline (Prevent Timeout & Context Explosion)

Do **not** investigate 20+ candidates sequentially in the main conversation, do **not** read the same modules in the main agent that you assign to subagents (after `audit_ledger_init` + `*_audit_bootstrap`, delegate module slices cleanly and let workers run), and **never** shell out to `bash grep/rg/sed/cat/find` for code navigation (an active audit guard enforces this):

1. **Mandatory Tool Discipline (Main + Every Subagent)**:
   - Include in every spawned `subagent` prompt:
     - **Pure C / C++**: start from seeded `codeql_audit_bootstrap` results (`suite="code-scanning"`), `mcp__codeql__*` (`codeql_search_symbol`, `codeql_callers`, `codeql_callees`, `codeql_taint_path`) + `read(offset, limit)`; **never** invoke `yasa_init_async`, `yasa_audit_bootstrap`, or `mcp__yasa__*`. When `mcp__codeql__*` returns `0` hits on a `build_mode="none"` DB (with an incomplete-TRAP warning), cross-check callers/definitions immediately using built-in `grep` + `read`.
     - **Java / Go / Python / JS / TS**: use `mcp__yasa__*` (`search_symbol`, `get_function`, `get_reference_by_function`, `get_call_graph`, `get_api_by_name`, `get_file_by_keyword(path=...)`) + targeted `read(offset, limit<=60)` on specific guard/validation lines rather than full-file reads. Use the pre-populated caller/function chain on claimed `VULN-XXXX` items, and trace callers with **`get_reference_by_function`** and callees with **`get_call_graph`**. Fall back to `grep` only when JS/TS decorator/DI/event-bus dispatch returns 0 static edges, and document both graph checks and fallback findings in `verification_notes`. Never invoke `yasa-engine` directly.
     - Keep `audit_ledger_add` payloads compact (1–2 candidates per call with concise summaries) to avoid malformed truncated JSON responses.
     - **Do NOT use `bash` (`grep`/`sed`/`cat`/`find`/`head`/`tail`) for code discovery or file reading**; reserve `bash` strictly for compilation, running tests, or PoC execution.
   - Pass `project_path`, `run_id`, and `worker_id` (e.g. `"worker-1"`) plus a strict step budget (**<= 18 steps per worker**; stop reading new files by step 12–14 and persist checked items before returning). **Subagents MUST NOT call `audit_ledger_init`** (the lead agent already created `run_id`).
2. **Mandatory Persistent Ledger Loop (Both Triage & Module-Discovery Subagents)**:
   - Every `audit_ledger_add`, `audit_ledger_claim`, `audit_ledger_update`, and `audit_ledger_export` call **MUST** pass `project_path` and `run_id`.
   - **Never invent custom `candidate_id` strings**: register new candidates with `audit_ledger_add` first to obtain `VULN-XXXX`, then pass those exact IDs to `audit_ledger_update`.
   - **Triage-verification workers**: call `audit_ledger_claim(project_path, run_id, worker_id, batch_size=3)` -> trace full parameter chain with `mcp__yasa__*`/`mcp__codeql__*` + `read` -> persist verdict via `audit_ledger_update`:
     - `status`: `"confirmed_static"` when source analysis proves the vulnerability end-to-end **without** running a PoC (`poc_status="static-only"`); reserve `"verified"` **strictly** for dynamically executed & reproduced PoCs (`poc_status="executed"`, otherwise `audit_ledger_update` downgrades it to `"confirmed_static"`); use `"suspected"` for plausible static chains, `"needs_review"` for unresolved boundaries, or `"false_positive"` with the blocking guard noted.
     - Always fill `confidence`, `parameter_chain`, `root_cause`, `poc_status`, `poc`, `impact`, `remediation`, and `verification_notes`.
   - **Module-discovery workers** (scanning a module directly before candidates are seeded): persist **every** `confirmed_static`/`verified`/`suspected` finding **and** ruled-out candidate (`status="false_positive"`, explaining the sanitizer/guard that prevents exploitation) via `audit_ledger_add` -> `audit_ledger_update` before returning — never report findings only in chat text without updating `ledger.json`.
3. **Fallback without subagents**: If `subagent` is unavailable, the main agent executes the exact same `audit_ledger_claim` -> verify -> `audit_ledger_update` loop in small 3–5 item batches.

## 4. Phase 3: Reconcile & Export Standardized Report

Before finishing, ensure all claimed or newly added candidates have moved out of `"pending"` / `"in_progress"` (claim and verify any remaining `pending` items if workers missed updating them), then call `audit_ledger_export(project_path, run_id)` to write `<project_path>/.audit-runs/<run_id>/report.md` in the standardized format (漏洞位置、漏洞参数链、漏洞原因、漏洞 PoC 与验证状态、漏洞影响、修复建议、核查依据与不确定性说明).
