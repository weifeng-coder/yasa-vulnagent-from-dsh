# YASA-MCP Static Code Analysis & Navigation

Use the `mcp__yasa__*` tools (`yasamcp`) to query pre-indexed static structure and call graphs instead of guessing cross-file symbol definitions or call relationships. **Strictly use `yasamcp` only — never invoke `yasa-engine` directly.**

If `mcp__yasa__*` tools are configured with `toolLoading: on-demand`, call `mcp__yasa__load_tools` first to load the tools you need.

## Hard Tool-Priority Guardrail (Prevent Slow `bash grep/sed` Loops)

- **Do NOT use `bash` with `grep`, `rg`, `find`, `cat`, `sed`, `head`, or `tail`** for symbol discovery, caller/callee tracing, or reading source files when `mcp__yasa__*` and `read` are available:
  - Symbol / struct / class / API handler lookup -> `mcp__yasa__search_symbol`, `mcp__yasa__get_class_by_name`, `mcp__yasa__get_api_by_name`, `mcp__yasa__get_function`
  - Keyword / regex search -> `mcp__yasa__get_file_by_keyword` (NOT `bash grep -rn`)
  - Who calls function X (callers) -> `mcp__yasa__get_reference_by_function` (NOT `bash grep`)
  - What X calls / multi-hop call flow -> `mcp__yasa__get_function_by_call` / `mcp__yasa__get_call_graph`
  - Inspect exact source lines -> built-in `read(file_path, offset, limit)` (NOT `bash sed`/`cat`)
- Reserve `bash` strictly for builds, running existing tests/PoCs, or tasks that cannot be answered via `mcp__yasa__*` + `read`.
- Keep per-subagent exploration focused: after claiming radar-seeded candidates from `audit_ledger`, use the pre-packed enclosing function/caller chain and inspect only targeted line ranges via `read(offset, limit <= 60)` rather than reading whole files sequentially.

## Language Routing (`yasa-mcp` vs `codeql-mcp`)

- **Java / Go / Python / JS / TS**: Use `yasamcp` (`yasa_audit_bootstrap`, `yasa_init_async`, and `mcp__yasa__*`) as the primary static navigation and call-graph engine. Never shell out to standalone `yasa-engine`.
- **Pure C / C++**: **NEVER** call `yasa_init_async`, `yasa_audit_bootstrap`, `yasamcp init`, or `mcp__yasa__*` on pure C/C++ repositories (`yasamcp` does not support C/C++ and fails with missing `yasa.db`). If `mcp__codeql__*` tools are available, switch to the **`codeql-mcp`** skill and use `codeql_init_db` / `codeql_scan` / `codeql_callers` / `codeql_callees` / `codeql_taint_path` instead.
- **Mixed repositories** (e.g., Python/TS + C++/CUDA or JNI): Use `mcp__yasa__*` for the Python/JS/TS/Java/Go parts and `mcp__codeql__*` (`language="cpp"`) for the C/C++ parts.

## 1. Prerequisites: Project Index, Incremental Monorepo Slicing & Pure-`yasamcp` Radar

Every `mcp__yasa__*` tool requires `project_path` (the **absolute path** of the indexed repository or subproject root containing `.yasa/yasamcp/project_config.json`).

1. **Recommended one-step pure-`yasamcp` bootstrap (`yasa_audit_bootstrap`)**:
   - Call `yasa_audit_bootstrap(project_path, run_id?, language?, subproject_paths?)` on large or multi-package repositories right after `audit_ledger_init`.
   - It inspects workspace manifests (`pnpm-workspace.yaml`, `package.json`, `pom.xml`, `go.work`) including depth-3+ scoped runtime packages (such as `packages/@n8n/task-runner`, `packages/@n8n/code-runtime-js`) alongside entry packages (`packages/cli`), reuses ready `.yasa/yasamcp/` caches automatically, incrementally initializes missing subprojects via `yasamcp init`, and runs a pure-`yasamcp` pre-triage radar (`get_file_by_keyword` + `get_function` + `get_reference_by_function` + `get_call_graph` + auth decorator checks) to auto-seed `audit_ledger` with caller chains and function slices (no `yasa-engine` used).
2. **Incremental graph & symbol initialization (`yasa_init_async`)**:
   - Call `yasa_init_async(project_path="<project_path>", subproject_path? | subproject_paths?, wait_seconds=20)` and poll `yasa_job_status(job_id)` until `status === "completed"`.
   - If the repository exceeds the safe full-index threshold (`3,000` files), `yasa_init_async` returns `status: "needs_slicing"` with `recommended_subprojects` (prioritizing gateways, runtimes, sandboxes, and workers). Pass `subproject_paths` (e.g. `["packages/cli", "packages/@n8n/task-runner"]`) to reuse ready caches and incrementally build only missing indexes sequentially.
   - Existing `.yasa/yasamcp/project_config.json` caches are reused automatically (`reused: true`). If an index fails or was interrupted, remove `<target>/.yasa/` or pass `overwrite: true`.
3. **Cross-file call-graph workflow & dynamic JS/TS dispatch**:
   - Never stop at `get_file_by_keyword`: once a candidate sink or controller method is located, resolve its exact `function_fqn` via `get_function(file_path=..., detail_level="summary")` and trace callers with `mcp__yasa__get_reference_by_function` + downstream callees with `mcp__yasa__get_call_graph(depth=2)`.
   - In Express/NestJS/decorator frameworks or event buses, if static `get_call_graph` / `get_reference_by_function` edges return `0` hits after supplying exact `function_fqn`, combine `mcp__yasa__get_api_by_name`, `mcp__yasa__get_import_by_file`, `mcp__yasa__get_file_by_keyword(path=...)`, and `grep` to bridge the DI/decorator binding, while still using `get_call_graph` on business service chains.

## 2. Available `mcp__yasa__*` Tools

All 9 tools accept `project_path` (required) and `max_output_tokens` (optional truncation budget; `0` means unlimited). The DSH `yasa-mcp` proxy automatically normalizes `use_regex: true` arrays into regex alternations, normalizes `::` vs `.` FQN delimiters in `get_call_graph`/`get_reference_by_function`, strips unsupported `detail_level` on `get_class_by_name`, supports `path` prefix filtering on `get_file_by_keyword` and `search_symbol`, and lists ready subprojects when a root index is missing.

| Task | Tool | Key Parameters | Notes |
|---|---|---|---|
| Unified symbol search | `mcp__yasa__search_symbol` | `search` (str or `string[]`), `kind` (`function`/`class`/`interface`/`file` or omit), `path` (optional relative prefix), `detail_level` (`summary`/`full`), `offset`, `max_results` | Pass multiple terms as a JSON array `["Foo", "Bar"]` (not a comma-separated string). Invalid `kind` values silently return 0 results; omit `kind` when unsure. |
| Class definition & methods | `mcp__yasa__get_class_by_name` | `name` or `class_fqn` (str or `string[]`), `use_regex`, `include_methods`, `offset`, `max_results` | Use `include_methods: true` to inspect all methods of a class in one call. |
| Function definition | `mcp__yasa__get_function` | Mutually exclusive: `name`/`function_fqn`, OR `file_path` (relative, `.` for all), OR `code` snippet; `use_regex`, `detail_level`, `offset`, `max_results` | Choose exactly one routing mode (`name`/`function_fqn` vs `file_path` vs `code`). |
| Content / regex search | `mcp__yasa__get_file_by_keyword` | `keyword` (str or `string[]`), `path` (optional relative prefix), `use_regex`, `detail_level` (`summary`/`full`), `offset`, `max_results` | Powered by ripgrep across repo files. Supports `path` prefix filtering via proxy. |
| File imports | `mcp__yasa__get_import_by_file` | `file_path` (relative), `fuzzy_match`, `exclude_external_import`, `max_results` | Returns raw `import`/`include`/`use`/`require` module names and line numbers; `resolved_file_path` is not resolved. |
| API / interface implementation | `mcp__yasa__get_api_by_name` | `api_name` (str or `string[]`), `use_regex`, `max_results` | Supports Java / Python (`pkg.Class.method`, `Class.method`, or `Class`). For literal HTTP paths like `/api/login`, first locate the route via `search_symbol` or keyword search, then query `Class.method`. |
| Callers (who calls X) | `mcp__yasa__get_reference_by_function` | `name` (required), optional `function_fqn`, `function_signature`, `file_path`, `line`, `use_regex`, `offset`, `max_results` | Returns call sites (`file_path`, `line`, `content`) and caller function definitions. |
| Callees (what call site calls) | `mcp__yasa__get_function_by_call` | `function_call` (required), optional `file_path`, `line`, `fuzzy_match`, `max_results` | Resolves the target function definition from a call expression. |
| Multi-hop call graph | `mcp__yasa__get_call_graph` | `name` (required), optional `function_fqn`, `function_signature`, `file_path`, `line`, `depth` (default `3`), `max_callees_per_node`, `exclude_undefined_function_call` (default `true`), `detail_level` | Reduce `depth` or `max_callees_per_node` if large graphs time out. |

## 3. Recommended Workflows

### Coding, Refactoring, and Impact Analysis
1. **Locate symbols**: Start with `mcp__yasa__search_symbol` (`detail_level: "summary"`) or `mcp__yasa__get_class_by_name` / `mcp__yasa__get_function` to get exact file paths and line ranges.
2. **Check callers before modifying**: Run `mcp__yasa__get_reference_by_function` on any function or method whose signature, return type, or side effects you plan to change.
3. **Trace downstream flow**: Use `mcp__yasa__get_call_graph` (starting at `depth: 2` or `3`) or `mcp__yasa__get_function_by_call` at dynamic/polymorphic call sites to see what concrete implementations execute.
4. **Verify in source**: Read the actual lines around each returned `file_path:start_line..end_line` with `read` before editing.

### Security & White-Box Code Auditing
1. **Enumerate entries & sinks**:
   - Entries: use `mcp__yasa__search_symbol`, `mcp__yasa__get_api_by_name`, or `mcp__yasa__get_file_by_keyword` (e.g., route/controller decorators or handler names).
   - Sinks: use `mcp__yasa__get_file_by_keyword` with dangerous API names or regexes (pass an array of terms).
2. **Prove reachability with call graphs, never keywords alone**:
   - Trace upward from each sink with `mcp__yasa__get_reference_by_function`.
   - Confirm forward paths from entry points with `mcp__yasa__get_call_graph`.
   - Keyword hits only prove a symbol exists in text, never that an entry reaches it.
3. **Inspect every hop**: Read the source around every hop's `file_path:line` with `read` to check argument propagation, validation, encoding, and sanitizers.

## 4. Token & Precision Guardrails

- Start with `detail_level: "summary"` and small `max_results` (e.g., `10`–`20`), then paginate with `offset` or request `detail_level: "full"` / `read` only for relevant matches.
- Use `function_fqn`, `file_path`, and `line` to disambiguate overloaded or common method names (such as `run`, `handle`, `query`) in `callers` and `callgraph` queries.
- Never report unverified line numbers or call chains without checking the returned source lines via `read`.

## 5. Standardized Output Format (When Performing Vulnerability Audits)

When the user asks for vulnerability scanning, white-box auditing, or security findings, structure **each finding** using the schema below. Never report unverified file paths, line numbers, or call hops; explicitly mark whether the PoC was dynamically executed or statically derived.

```markdown
### [VULN-001] <漏洞标题>（<漏洞类型 / CWE>）

- **严重程度**：Critical / High / Medium / Low
- **状态与置信度**：已动态复现 (Verified PoC) / 静态已确证 (Confirmed Static，未动态执行 PoC) / 静态链路疑似 (Suspected) / 需人工复核 (Needs Review) | 置信度：<0.0–1.0>
- **目标范围**：仓库 / 模块 / Commit（或分支）

#### 1. 漏洞位置
- **入口点 (Source / Entry)**：`<relative_file_path>:<line>` — `<interface / route / function_signature>`
- **触发点 (Sink)**：`<relative_file_path>:<line>` — `<dangerous_api / operation>`

#### 2. 漏洞参数链（Call & Taint Flow Chain）
> 每跳必须来自 `mcp__yasa__*` 调用链查询并经 `read` 源码核实，逐跳说明可控参数如何传递：
1. `[Source] <file>:<line>` — `<函数/参数名>`（可控输入说明）
2. `[Propagate] <file>:<line>` — `<函数名(参数)>`（数据流传递与变换）
3. `[Check / Filter] <file>:<line>` — 是否存在校验、白名单、类型限制或编码（无过滤 / 过滤可绕过原因）
4. `[Sink] <file>:<line>` — `<危险调用>`（可控参数进入危险参数位置）

#### 3. 漏洞原因
- 用 1–3 句话说明根本原因及前置触发条件（如是否需要认证、特定配置、依赖版本或运行时条件）。

#### 4. 漏洞 PoC（仅限本地授权 / 沙箱复现）
- **验证状态**：已本地执行通过 / 仅静态推导构造（未动态执行）
- **最小复现 Payload / 请求 / 单测**：
  ```text
  <HTTP 请求 / 命令行 / 最小测试用例>
  ```
- **判定特征**：触发成功时的预期现象或输出，以及失败时的对照特征。

#### 5. 漏洞影响
- 可达成的实际安全后果（如 RCE、任意文件读写、SQL 注入、SSRF、越权等）及影响范围。

#### 6. 修复建议
- 针对具体 `<file>:<line>` 给出最小安全改动方案（如参数化查询、白名单校验、路径规范化后鉴权、禁用不安全解析器特性等）。

#### 7. 核查依据与不确定性说明
- 列出已验证的静态调用链工具调用/源码行范围，以及动态派发、反射、跨语言/外部依赖等未能覆盖的边界。
```

If no credible vulnerabilities are found after checking candidate entries/sinks, explicitly report the **audited scope (files/modules/entries checked)**, **tooling limitations (e.g., unsupported language or unclosed dynamic dispatch)**, and **ruled-out candidates with reasons** instead of fabricating findings.

