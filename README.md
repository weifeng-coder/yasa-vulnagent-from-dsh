# YASA VulnAgent (from DeepSeek Harness)

English | [中文](README.zh.md)

A white-box Web security audit agent built on [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (`@deepseek-ai/dsh-root` `v0.2.2-rc.4`) and [Cordis](https://github.com/cordiverse/cordis). It combines static symbol and call-graph analysis ([YASA-MCP](packages/mcp/yasa-mcp/README.md) and [CodeQL-MCP](packages/mcp/codeql-mcp/package.json)) with a five-stage audit workflow to produce candidate findings with per-hop `file:line` references, execute PoCs against an isolated local target, and verify replayable evidence through an automated completeness gate.

Review the [safety notice](SAFETY.md) before running the project.

## Architecture and Added Packages

This repository extends DeepSeek Harness's **everything-is-a-plugin** architecture with four workspace packages:

| Package | Path | Responsibility |
|---|---|---|
| `@deepseek-ai/dsh-web-audit` | [packages/bundle/web-audit](packages/bundle/web-audit/README.md) | Core audit bundle: `web-audit` preset, 5-stage audit skills, PoC templates (`Java`, `PHP`, `Node`, `Python`), run-lifecycle scripts, `web-audit-allowlist` tool guard, and `web-fetch-public` provider |
| `@deepseek-ai/dsh-yasa-mcp` | [packages/mcp/yasa-mcp](packages/mcp/yasa-mcp/README.md) | YASA-MCP integration for Java, Go, Python, JavaScript, and TypeScript: `yasa_audit_bootstrap`, `yasa_init_async`, `yasa_job_status`, and the `yasamcp server -t stdio` proxy |
| `@deepseek-ai/dsh-codeql-mcp` | [packages/mcp/codeql-mcp](packages/mcp/codeql-mcp/package.json) | CodeQL-MCP integration for C/C++ (and multi-language) security scanning, symbol lookup, callers/callees, and taint-path analysis |
| `@deepseek-ai/dsh-audit-ledger` | [packages/mcp/audit-ledger](packages/mcp/audit-ledger/package.json) | Concurrency-safe persistent audit run ledger, subagent sharding tools, and `large-repo-audit` skill shared by YASA-MCP and CodeQL-MCP |

## Audit Workflow

The `web-audit` preset drives five skills in sequence, where each stage writes its structured artifact and reads the previous stage's output:

1. `yasa-intake` — Records target language, mounted static analyzers (`yasamcp` / `codeql` / fallback source inspection), and environment metadata in `repo.yaml`.
2. `web-audit-triage` — Produces candidate findings with verified per-hop `file:line` paths in `candidates.json`, covering both sink-based vulnerabilities and non-sink dimensions (authorization/ownership, resource amplification, information disclosure, guard bypass).
3. `poc-writer` — Builds and executes PoCs against a loopback target using language-specific templates (`packages/bundle/web-audit/templates/`) and records results in `artifacts/<id>/result.json`.
4. `deep-exploit` — Escalates confirmed candidates along the exploit chain (including optional `docker compose` target verification) or records why RCE is unreachable.
5. `evidence-report` — Generates `report.md` and runs `tools/run-verify.sh` to re-verify cited excerpts, check candidate/result consistency, and emit the run-level `result.json`.

## Execution Boundary

Because the PoC loop runs with `DSH_PERMISSION_MODE=danger-full-access`, outbound traffic is separated into two channels:

- **Execution egress (`bash` / `pwsh`)**: Guarded by `web-audit-allowlist` (`packages/bundle/web-audit/src/allowlist.ts`), which confines shell-level attack traffic to the allocated loopback target (`127.0.0.1` / `::1`) and logs every decision to `runs/<run_id>/logs/allowlist.jsonl`.
- **Research egress (`web_search` / `web_fetch`)**: Routed through `web-fetch-public` (`packages/bundle/web-audit/src/fetch-public.ts`), which restricts `web_fetch` to globally routable public HTTP(S) destinations and blocks loopback, private, link-local, and cloud metadata addresses.

See [packages/bundle/web-audit/README.md](packages/bundle/web-audit/README.md) for the full boundary contract and known limitations.

## Prerequisites

- **Node.js** ≥ 24.9 and **pnpm** `11.28.5` (`corepack enable`)
- **Target toolchains**: JDK (e.g., JDK 8 / 21) + Maven/Gradle for Java targets; PHP/Composer, Node.js, or Python 3 for respective targets
- **YASA-MCP** (for `mcp__yasa__*` static analysis): `yasamcp` binary and `YASA_HOME` environment variable
- **Optional**: `codeql` CLI (for C/C++ targets via `mcp__codeql__*`) and `docker compose` (for containerized target verification via `tools/stack.sh`)

## Quick Start

### 1. Clone and build from source

```sh
git clone https://github.com/weifeng-coder/yasa-vulnagent-from-dsh.git
cd yasa-vulnagent-from-dsh
pnpm install
pnpm run build
```

### 2. Configure the `web-audit` profile

Register the bundle in a dedicated DSH profile (`$DSH_HOME/profiles/web-audit/`):

```sh
pnpm dsh plugin --profile web-audit add @deepseek-ai/dsh-web-audit
```

Ensure `$DSH_HOME/profiles/web-audit/package.json` includes the bundle stack in order (`@deepseek-ai/dsh-base`, `@deepseek-ai/dsh-web-app`, `@deepseek-ai/dsh-web-audit`, and optionally `@deepseek-ai/dsh-codeql-mcp`), and set `web-audit-allowlist.runsRoot` in `$DSH_HOME/profiles/web-audit/cordis.patch.yml`. See [packages/bundle/web-audit/README.md](packages/bundle/web-audit/README.md#install) for the exact manifest and patch snippets.

### 3. Start YASA-MCP (optional but recommended)

Start the resident `yasamcp` server on `127.0.0.1:7801` using `streamable-http` transport:

```sh
export YASA_HOME="/path/to/yasamcp-linux-x86-64"
packages/bundle/web-audit/tools/run-yasa.sh start
```

### 4. Launch the Web UI

```sh
export DSH_AUDIT_RUNS_ROOT="/path/to/audit-lab/runs"
export DSH_PERMISSION_MODE=danger-full-access
pnpm dsh --profile web-audit
```

By default this starts the Web UI at `http://127.0.0.1:3080`. Pass `--no-open` when running over SSH or headless environments.

## Run Lifecycle Scripts

All scripts under `packages/bundle/web-audit/tools/` operate on absolute paths recorded in `run.json`:

```sh
tools/run-new.sh <repo> [--commit <sha>]   # Create run workspace, allocate port, copy/clone repo
tools/precheck.sh <repo>                    # Check YASA index readiness (READY | INITED | BUSY | FAIL)
tools/run-init.sh <repo> <run_dir>          # Background YASA indexing
tools/run-yasa.sh [start|stop|status]       # Manage resident yasamcp server
tools/stack.sh <up|down> <run_dir>          # Manage target docker compose stack
tools/run-verify.sh <run_dir>               # Verify evidence excerpts, counts, and report sections
tools/run-cleanup.sh <run_dir> [name]       # Stop process groups and verify port release
tools/target-allowlist.sh <run_dir> --show  # Inspect active run allowlist
```

## Development

- Start with [docs/development.md](docs/development.md) and [docs/architecture.md](docs/architecture.md).
- `pnpm run dev:web` builds, serves, and rebuilds client bundles on source edits; `make help` lists matching Make targets.
- `pnpm run test` runs unit tests; `pnpm run build:check` verifies workspace TypeScript against built artifacts.
- For coding agents working in this repository, follow [AGENTS.md](AGENTS.md).

## Upstream Attribution

This project is derived from [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) by [DeepSeek AI](https://deepseek.com), powered by [Cordis](https://github.com/cordiverse/cordis) ([_A Programming Paradigm for Spatiotemporal Composability_](https://arxiv.org/abs/2608.25512)).

```bibtex
@misc{deepseek-harness2026,
  title={DeepSeek Harness: Everything is a Plugin},
  author={DeepSeek-AI},
  year={2026},
  publisher={GitHub},
  howpublished={\url{https://github.com/deepseek-ai/deepseek-harness}},
}
```

## License

[MIT](LICENSE)

Third-party dependencies and their licenses are disclosed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
