# CodeQL-MCP Static Analysis, Call Tracing & Security Scanning

Use `mcp__codeql__*` tools for **C / C++** repositories (where `yasamcp` cannot build `yasa.db`) and for deep CodeQL security rule scanning (`codeql_scan`) or inter-procedural `TaintTracking` (`codeql_taint_path`).

If `mcp__codeql__*` tools are configured with `toolLoading: on-demand`, call `mcp__codeql__load_tools` first.

## Tool-Priority Guardrail (Prevent Slow `bash grep/sed` Loops)

- **Do NOT use `bash` (`grep`/`rg`/`cat`/`sed`/`head`/`tail`)** to search C/C++ declarations, callers, callees, or view source files when `mcp__codeql__*` and `read` are available:
  - Symbol / macro lookup -> `mcp__codeql__codeql_search_symbol`
  - Callers / callees across translation units -> `mcp__codeql__codeql_callers` / `mcp__codeql__codeql_callees`
  - Inter-procedural taint flow -> `mcp__codeql__codeql_taint_path` (with `barrier_function` for sanitizers)
  - Source line inspection -> built-in `read(file_path, offset, limit)`
- Reserve `bash` strictly for compilation/repro/test verification or tasks impossible via `mcp__codeql__*` + `read`.

## 1. Automatic Backend Routing (`yasa-mcp` vs `codeql-mcp`)

Before running static analysis on a repository, route by primary language:

| Repository Language | Preferred Backend | Rule |
|---|---|---|
| **C / C++** (`.c`, `.cc`, `.cpp`, `.h`, `.hpp`, `CMakeLists.txt`, `Makefile`) | **`mcp__codeql__*`** | **Never** run `yasamcp init` on pure C/C++ repos (`yasa` does not support C/C++ and fails with missing `yasa.db`). Use `codeql_init_db` + `codeql_scan` / `codeql_callers` / `codeql_callees` / `codeql_taint_path`. |
| **Java / Go / Python / JS / TS** | **`mcp__yasa__*`** (if enabled) | Prefer `yasa-mcp` for fast symbol search and call-graph navigation. Only call `codeql_init_db(..., force=true)` + `codeql_scan` if you specifically want CodeQL security-suite scanning or `yasa-mcp` is unavailable. |
| **Mixed-language** (e.g. Python/TS + C++/CUDA or JNI) | **Both** | Use `mcp__yasa__*` for Python/JS/TS/Java/Go layers and `mcp__codeql__*` (`language="cpp"`) for the C/C++ layer. |

When `codeql_init_db(project_path, language="auto")` sees a pure YASA-supported repo without `force=true`, it automatically returns `status: "recommend_yasa"` so you switch cleanly without wasting build time.

## 2. Available `mcp__codeql__*` Tools

| Tool | Purpose | Key Parameters | Notes |
|---|---|---|---|
| `mcp__codeql__codeql_audit_bootstrap` / `codeql_bootstrap_status` | One-step C/C++ sliced DB init + scan + taint pre-seeding | `project_path`, `run_id`, `subproject_paths`, `max_subprojects`, `suite`, `build_mode`, `barrier_preset` (`bounds_assert`), `run_taint_presets` | Recommended first call for large C/C++ repos (e.g. MongoDB, OceanBase); skips `third_party/`, auto-selects `--build-mode=none` for Bazel/sliced modules, and seeds `audit_ledger`. |
| `mcp__codeql__codeql_init_db` | Create or reuse `<project>/.codeql/db-<lang>` | `project_path`, `language` (`auto`/`cpp`/`java`/`go`/`python`/`javascript`), `subproject_path`, `build_command`, `build_mode` (`auto`/`none`/`autobuild`), `max_files`, `ram_mb`, `threads`, `wait_seconds`, `overwrite`, `force` | Reuses valid DB automatically; enforces safe slicing (`needs_slicing` above 3,000 C++ files) and falls back to `--build-mode=none` when no CMake/Makefile exists. Never manually run `codeql` CLI via `bash`. |
| `mcp__codeql__codeql_job_status` / `codeql_job_cancel` | Poll or cancel async `init_db` / `scan` jobs | `project_path`, `job_id`, `tail_lines` | Returns final JSON result once completed, or live log tail while running. |
| `mcp__codeql__codeql_scan` | Run CodeQL security/quality suite & parse SARIF | `project_path`, `suite` (`code-scanning` default / `security-extended` / `security-and-quality` or `.ql`/`.qls`), `subproject_path`, `exclude_paths`, `severity_filter`, `rule_filter`, `offset`, `max_results`, `rerun`, `wait_seconds` | Excludes `test/`, `unittest/`, `dbtests/`, `resmoke/`, `third_party/`, `deps/`, `examples/` by default (`exclude_paths=[]` disables). Caches SARIF per `(db_path, suite)`. |
| `mcp__codeql__codeql_search_symbol` | Search functions, classes/structs, or macros | `project_path`, `query`, `kind` (`all`/`function`/`class`/`macro`), `subproject_path`, `exclude_noise` (default `true`), `max_results` | Case-insensitive regex match over CodeQL DB declarations, automatically excluding `third_party` and tests. |
| `mcp__codeql__codeql_callers` | Find callers of a function | `project_path`, `function_name`, `file_path`, `subproject_path`, `use_regex`, `exclude_noise` (default `true`), `offset`, `max_results` | Semantic C/C++ call resolution across translation units. |
| `mcp__codeql__codeql_callees` | Find functions called by a function | `project_path`, `function_name`, `file_path`, `line`, `subproject_path`, `use_regex`, `exclude_noise` (default `true`), `offset`, `max_results` | Narrow overloaded C++ names with `file_path` or exact `line`. |
| `mcp__codeql__codeql_taint_path` | Trace inter-procedural taint paths (`cpp` / `java`) | `project_path`, `source_function`, `sink_function`, `source_preset` (`network`/`rpc_bson`/`cli`/`env`/`file`), `sink_preset` (`command`/`memory`/`overflow_alloc`/`format`/`path`), `barrier_function`, `barrier_preset` (`bounds_assert`), `source_file`, `sink_arg_index`, `subproject_path`, `max_results` | Uses `TaintTracking::Global`, supports sanitizer `isBarrier`, and extracts full `codeFlows` hops (`step`, `file`, `line`, `message`). |

> On large or multi-module repositories, also load the **`large-repo-audit`** skill to use `audit_ledger_*` + `subagent` sharding for resumable verification.

## 3. Recommended C/C++ Audit Workflow

1. **One-Step Sliced Bootstrap (`codeql_audit_bootstrap`)**:
   - After `audit_ledger_init(project_path, run_id?)`, call `codeql_audit_bootstrap(project_path, run_id, subproject_paths?, suite="code-scanning")` (or omit `suite`, which defaults to `"code-scanning"`; use `"security-extended"` only when deeper rules are needed and host RAM permits).
   - On large/Bazel C++ repositories (`mongo`, `oceanbase`, `triton`, etc.), **never** manually run `codeql database create` over the un-sliced root containing `third_party/` via `bash`. `codeql_audit_bootstrap` and `codeql_init_db` automatically slice target subsystems (such as `src/mongo/transport`, `src/mongo/rpc`, `src/mongo/bson`), fall back cleanly to `build_mode="none"` when no CMake/Makefile build exists, run `codeql_scan` + `codeql_taint_path` (`rpc_bson`/`network` -> `memory`/`overflow_alloc` with `barrier_preset="bounds_assert"`), and seed findings directly into `audit_ledger`.
2. **Manual DB / Scan Control (`codeql_init_db` / `codeql_scan`)**:
   - If driving initialization manually, pass `subproject_path` (or `build_mode="none"` for Bazel/header-heavy slices) to `codeql_init_db`, then `codeql_scan(project_path, suite="code-scanning", subproject_path=...)`. Never launch concurrent scans/queries against the same `subproject_path` without waiting for completion (the MCP server serializes same-DB queries cleanly).
3. **Trace Call Chains & Taint Paths**:
   - Note that `codeql_search_symbol`, `codeql_callers`, `codeql_callees`, and `codeql_taint_path` run **synchronously** against the sliced DB. Pass `subproject_path` + `file_path` filters and use `barrier_preset="bounds_assert"` (plus any project-specific guard functions in `barrier_function`) to eliminate false positives before claiming `confirmed_static`.
4. **Verify Every Hop in Source**:
   - Use targeted `read(file_path, offset, limit<=60)` on every returned `file:line` to inspect pointer bounds, length checks, integer overflow guards, lock/lifetime invariants, and sanitizers. Never report unverified hops or assume `codeql_scan` results are true positives without reading source.

## 4. Standardized Vulnerability Audit Output Format

Structure **each finding** with the exact fields below (explicitly distinguish verified PoCs from statically derived hypotheses):

```markdown
### [VULN-001] <漏洞标题>（<漏洞类型 / CWE>）

- **严重程度**：Critical / High / Medium / Low
- **状态与置信度**：已动态复现 (Verified PoC) / 静态已确证 (Confirmed Static，未动态执行 PoC) / 静态链路疑似 (Suspected) / 需人工复核 (Needs Review) | 置信度：<0.0–1.0>
- **目标范围**：仓库 / 模块 / Commit（或分支）

#### 1. 漏洞位置
- **入口点 (Source / Entry)**：`<relative_file_path>:<line>` — `<interface / route / function_signature>`
- **触发点 (Sink)**：`<relative_file_path>:<line>` — `<dangerous_api / operation>`

#### 2. 漏洞参数链（Call & Taint Flow Chain）
1. `[Source] <file>:<line>` — `<函数/参数名>`（可控输入说明）
2. `[Propagate] <file>:<line>` — `<函数名(参数)>`（数据流传递与变换）
3. `[Check / Filter] <file>:<line>` — 是否存在校验、边界检查或编码（无过滤 / 过滤可绕过原因）
4. `[Sink] <file>:<line>` — `<危险调用>`（可控参数进入危险参数位置）

#### 3. 漏洞原因
- 1–3 句话说明根本原因及前置触发条件。

#### 4. 漏洞 PoC（仅限本地授权 / 沙箱复现）
- **验证状态**：已本地执行通过 / 仅静态推导构造（未动态执行）
- **最小复现 Payload / 请求 / 单测**：...
- **判定特征**：触发成功与失败的对照特征。

#### 5. 漏洞影响
- 可达成的实际安全后果与影响范围。

#### 6. 修复建议
- 针对具体 `<file>:<line>` 的最小安全改动方案。

#### 7. 核查依据与不确定性说明
- 已验证的 CodeQL 查询/源码行范围，以及宏、函数指针、跨翻译单元等未覆盖边界。
```
