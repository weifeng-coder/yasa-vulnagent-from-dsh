---
description: "Integrate the `yasamcp` static symbol and call-graph MCP server (`yasa-mcp` proxy, incremental monorepo indexing, pure-`yasamcp` pre-triage radar, and synchronized `audit_ledger` workflows)."
kind: "package-reference"
---

# @deepseek-ai/dsh-yasa-mcp

## Summary

`@deepseek-ai/dsh-yasa-mcp` integrates the `yasamcp` CLI and `yasamcp server -t stdio` server into DeepSeek Harness for Java, Go, Python, JavaScript, and TypeScript repositories.

> [!IMPORTANT]
> **Do NOT use `yasa-engine` directly.** All indexing, symbol lookup, call-graph traversal, and pre-triage radar execution MUST run strictly through `yasamcp` (`yasamcp init` and `yasamcp server -t stdio` / `mcp__yasa__*`). Calling the standalone `yasa` / `yasa-engine` binary directly is prohibited so audits depend exclusively on `yasamcp`.

## Table of Contents

- [Policy: Strictly yasamcp (Never yasa-engine)](#policy-strictly-yasamcp)
- [Provided Tools and Proxy](#provided-tools-and-proxy)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="policy-strictly-yasamcp"></a>
## Policy: Strictly yasamcp (Never yasa-engine)

1. Subproject indexing runs strictly through `yasamcp init -b <YASA_HOME> --no-progress <target>` via `yasa_init_async` and `yasa_audit_bootstrap` (including depth-3+ `@scope/*` workspaces).
2. Zero-token pre-triage (`yasa_audit_bootstrap`) spawns `yasamcp server -t stdio` and runs `get_file_by_keyword`, `get_function`, `get_reference_by_function`, and `get_call_graph` directly through `yasamcp` — never calling `yasa-engine`.
3. Agent tool calls flow through the stdio proxy (`lib/proxy.js`), which adds `path` prefix filtering, coerces stringified arrays, normalizes `::` vs `.` FQN delimiters, strips unsupported `detail_level` on `get_class_by_name`, and appends subproject hints on missing-cache errors.

-----

<a id="provided-tools-and-proxy"></a>
## Provided Tools and Proxy

| Export / Tool | Purpose |
|---|---|
| `yasa_audit_bootstrap` | Discovers depth-3+ workspaces (prioritizing gateways, runtimes, and sandboxes), runs incremental `yasamcp init`, executes pure-`yasamcp` sink/caller/callgraph/auth pre-triage, and seeds `audit_ledger` |
| `yasa_init_async` | Asynchronous `yasamcp init` with size gating (`DEFAULT_MAX_YASA_FILES = 3000`), cache reuse, C/C++ routing to `codeql-mcp`, and sequential `subproject_paths` batching |
| `yasa_job_status` | Polls progress, radar statistics, seeded candidate counts, auth surfaces, and log tails for `init` and `bootstrap` jobs |
| `lib/proxy.js` (`proxy-cli`) | Stdio JSON-RPC proxy wrapping `yasamcp server -t stdio` for `mcp-client` |

-----

<a id="model-experience"></a>
## Model Experience

### Pure `yasamcp` skill and pre-seeded ledger tools

#### What the model sees

When `mcp__yasa__*` tools mount, `yasa-mcp` registers the `yasa-mcp` skill, `yasa_init_async`, `yasa_audit_bootstrap`, and `yasa_job_status`, and `yasa_audit_bootstrap` populates `audit_ledger` with enclosing functions, cross-file callers, callees, and auth markers obtained strictly through `yasamcp`.

#### Token effect

Registering `yasa-mcp` as a compact on-demand skill and seeding pre-sliced caller/callee chains into `audit_ledger` reduces prefix tokens and replaces repeated whole-file `read` and `glob` loops with targeted verification.

#### KV Cache effect

Dynamic skill text and tool schemas remain constant across turns once `mcp__yasa__*` mounts, preserving KV prefix cache reuse across audit sessions.

## Known Limitations and Deferred Work

<a id="known-limitations-and-deferred-work"></a>

- Pure C and C++ repositories are unsupported by `yasamcp`; `yasa_init_async` and `yasa_audit_bootstrap` route them to `codeql-mcp`.
- In JavaScript/TypeScript dependency-injection or decorator frameworks (such as NestJS or Express), static `get_call_graph` and `get_reference_by_function` edges may return zero hits across DI bindings; agents fall back to `get_api_by_name`, `get_import_by_file`, `get_file_by_keyword`, or targeted `grep` for decorator wiring while using `get_call_graph` on downstream service calls.
