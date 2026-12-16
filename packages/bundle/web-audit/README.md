---
description: "A white-box audit layer for local code repositories: it turns the static analyzers the session actually mounts into per-hop candidates, runs PoCs against a loopback target, and leaves replayable evidence a completeness gate re-reads."
kind: "package-bundle"
---

# @deepseek-ai/dsh-web-audit

English | [中文](README.zh.md)

A white-box audit agent for local code repositories. It begins by recording the target's language and the static analyzers the session actually mounts, produces candidate findings with per-hop `file:line` from those analyzers or from reading the source directly, then writes and runs PoCs against a local target to obtain evidence a reviewer can replay. Every run carries a machine-readable candidate list that `tools/run-verify.sh` re-reads before the report counts as delivered.

This package is a DSH bundle: its substance is `cordis.patch.yml` and `presets/web-audit.patch.yml`, declared by the `dsh.bundle.patch` manifest field. `src/` holds the one runtime plugin the bundle owns, the target allowlist.

## Summary

Add `@deepseek-ai/dsh-web-audit` to a profile to audit a local code repository. The layer pins its own preset as the profile default, mounts a resident YASA MCP server, five skills driven in order (`yasa-intake`, `web-audit-triage`, `poc-writer`, `deep-exploit`, `evidence-report`), run-workspace scripts including the YASA server starter and the completeness gate, and one tool guard that confines shell commands to the allocated loopback port. YASA is an accelerator rather than a precondition: the first skill records the mounted analyzers in `repo.yaml`, and a run with none reads the source directly. No in-box profile includes it; a run needs its own profile, an exported `DSH_AUDIT_RUNS_ROOT`, and — for the YASA route — a `yasamcp` installation the layer does not ship. The guard is textual, so it bounds a model following instructions rather than one evading them.

## Table of Contents

- [What it composes](#what-it-composes)
- [Prerequisites](#prerequisites)
- [Install](#install)
- [Use](#use)
- [The boundary](#the-boundary)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)
- [Dev Note](#dev-note)

-----

<a id="what-it-composes"></a>
## What it composes
| Layer | File | Contributes |
|---|---|---|
| Host plane | [cordis.patch.yml](cordis.patch.yml) | the default-preset pin, the sandbox/approval posture, output retention, the public-only fetch provider |
| Agent plane | [presets/web-audit.patch.yml](presets/web-audit.patch.yml) | the `web-audit` preset: identity, tools, skills, the target allowlist, goal and compaction rows |
| Runtime | [src/allowlist.ts](src/allowlist.ts) | the `web-audit-allowlist` tool guard |
| Prompt | [skills/](skills) | `yasa-intake`, `web-audit-triage`, `poc-writer`, `deep-exploit`, `evidence-report` |
| Operations | [tools/](tools) | admission gate, run lifecycle, YASA server start, container stack lifecycle, completeness gate, allowlist query |
| PoC | [templates/](templates) | library- and service-route scaffolds for Java, PHP, Node, and Python |

-----

<a id="prerequisites"></a>
## Prerequisites
The agent host is WSL (Linux). Bring these up before the first run:

| Requirement | Why | Check |
|---|---|---|
| Node ≥ 24.9 | DSH `engines.node` | `node -v` |
| `pnpm@11.28.5` | the version the source declares; a newer pnpm changes `node_modules` layout | `corepack enable && pnpm -v` |
| JDK (Java targets) | matched to the target repository; JDK 8 and 21 both ship on the reference host | `java -version`, `ls /usr/lib/jvm` |
| Maven or `mvnw` (Java targets) | the PoC loop compiles and runs | `mvn -v`; on the reference host Maven 3.9.16 is installed under `~/.local` because there is no passwordless `sudo` |
| PHP, Node, or Python toolchain | needed only when the target is in that language; each PoC route warms its own dependencies | `php -v`, `composer -V`, `node -v`, `python3 -V` |
| A resident `yasamcp` on `127.0.0.1:7801` | the MCP row points there | `curl -sS -X POST http://127.0.0.1:7801/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'` |
| `YASA_HOME` | `yasamcp` is not on `PATH` and its directory contains spaces and non-ASCII characters | `echo "$YASA_HOME"`; unset, the workspace scripts read `$HOME/.dsh/web-audit.env` |
| (optional) `codeql` | `mcp__codeql__*` queries need the CLI; the profile mounts the bundle, the CLI is a separate install | `codeql version` |

Start the server with the transport the MCP client accepts — `streamable-http`, never `sse`:

```bash
export YASA_HOME="/home/feng/YASA/agent设计/yasamcp-linux-x86-64"
nohup "$YASA_HOME/yasamcp" server -t streamable-http --host 127.0.0.1 --port 7801 \
  > "$YASA_HOME/logs/yasamcp-7801.log" 2>&1 &
echo $! > "$YASA_HOME/logs/yasamcp-7801.pid"
```

Once the bundle is installed, `tools/run-yasa.sh start` does this idempotently and records the pid and pgid under `$DSH_HOME` instead of in a run, so `run-cleanup.sh` — which stops every process group recorded in the run it is given — cannot stop a server another run is using. `tools/run-yasa.sh status` and `stop` report and reverse it. Nothing starts this server for you: the MCP row is a client, and a session that loads while the port is closed simply has no `mcp__yasa__*` tools, which is why the first skill records the analyzers it actually finds.

-----

<a id="install"></a>
## Install
The bundle resolves through the profile, so the profile decides both its own layer list and the machine-local values. The profile must exist before it can be booted: `loadProfile` only auto-creates the shipped names (`web`, `headless`, `acp`, `sdk`, `sdk-minimal`), and a custom name otherwise fails with `profile "web-audit" does not exist`.

```bash
# Creates $DSH_HOME/profiles/web-audit/ with its package.json, cordis.patch.yml,
# and pnpm-workspace.yaml.
dsh plugin --profile web-audit add @deepseek-ai/dsh-web-audit
```

Then set the profile's own layer list and dependencies — `$DSH_HOME/profiles/web-audit/package.json`. The bundle list order *is* the patch order, so `dsh-web-app` must precede this one: it inserts the `agent-preset-registry` row and disables the host-plane `skill-filesystem` and `tool-skill` rows that a preset owns, and the audit preset depends on both.

```json
{
  "name": "dsh-profile-web-audit",
  "private": true,
  "dependencies": {
    "@deepseek-ai/dsh-web-audit": "workspace:*"
  },
  "dsh": {
    "profile": {
      "bundles": [
        "@deepseek-ai/dsh-base",
        "@deepseek-ai/dsh-web-app",
        "@deepseek-ai/dsh-web-audit"
      ]
    }
  }
}
```

The profile is also the resolution root for this bundle's own path expressions. `customSkillDirs` and `bootstrapScript` are computed with `createRequire(baseUrl)`, and `baseUrl` is profile-relative, so the profile's `node_modules` must resolve this bundle or the preset fails to activate with `agent-preset/invalid: Cannot find module '@deepseek-ai/dsh-web-audit/package.json'`. Declaring it in `dependencies` and installing the profile creates that link. Check it before the first run:

```bash
node -e "const{createRequire}=require('node:module');console.log(createRequire(process.env.DSH_HOME+'/profiles/web/node_modules/.dsh/x').resolve('@deepseek-ai/dsh-web-audit/package.json'))"
```

Then put machine-local values in that profile's `cordis.patch.yml`. These are the only values that differ between hosts, which is why they are not in the bundle.

Note the layer order: bundle patches, then the **profile** patch, then `$DSH_HOME/cordis.patch.yml`, then any `--patch` overlay. The home layer outranks this one, so a value another project writes there can override what follows. A setting that must win belongs in a `--patch` file.

```yaml
# Point the allowlist at this host's run root. An empty runsRoot fails this
# guard row on purpose: an unresolved root would leave the boundary unenforced.
- id: web-audit-allowlist
  config:
    runsRoot: /home/feng/audit-lab/runs
```

Run it:

```bash
export DSH_AUDIT_RUNS_ROOT=/home/feng/audit-lab/runs
export DSH_PERMISSION_MODE=danger-full-access
pnpm dsh --profile web-audit
```

The bundle selects its own preset: `cordis.patch.yml` restates the `agent-preset-registry` row with `default: web-audit`, because `order` only sorts the picker while the web app ships `default: standard`. A profile patch setting the same key overrides it, and a `selectedDefault` saved in Settings outranks both — that choice belongs to the user.

```yaml
# Only needed to select a different preset than the bundle's own.
- id: agent-preset-registry
  config:
    default: web-audit
```

-----

<a id="use"></a>
## Use
```
tools/run-new.sh    <repo> [--commit <sha>]   # one run workspace + port + tree
tools/precheck.sh   <repo>                    # READY | INITED | BUSY | FAIL
tools/run-init.sh   <repo> <run_dir>          # background init for long indexes
tools/run-cleanup.sh <run_dir> [name]         # stop the process group, prove the port released
tools/target-allowlist.sh <run_dir> --show    # the allowlist the guard reads
tools/run-yasa.sh   [start|stop|status]       # resident YASA server, outside any run
tools/stack.sh      <up|down> <run_dir>        # the target's own compose stack
tools/run-verify.sh <run_dir>                 # PASS | FAIL, writes the run-level result.json
```

**Every path is absolute.** The model's working directory is `runs/<run_id>/`, so `tools/precheck.sh` resolves to `runs/<run_id>/tools/precheck.sh` and fails. `run-new.sh` is the one bootstrap exception: it records the bundle's own absolute directory in `run.json` as `bundle_dir`, and every later command prefixes it.

**`run-new.sh` copies a tree it cannot clone.** It requires the target to be a repository *root*. A target that is a subdirectory of some larger repository gets that parent's `HEAD` from `git rev-parse`, which describes the parent, not the audited code — and `git clone <subdirectory>` cannot work at all. Such a target must pass `--commit <sha>`; the tree is then copied as a plain export and `run.json` records `repo.mode: "copy"`, so the report must not claim reproducibility.

**`stack.sh` needs a host with `docker compose`.** The test suite never starts a container — a spec that requires a daemon would fail where none exists — so a run proves its stack came up by keeping `logs/compose.log`, and `run-cleanup.sh` tears down every stack the run recorded.

Then drive the five skills in order: `yasa-intake` → `web-audit-triage` → `poc-writer` → `deep-exploit` → `evidence-report`. `deep-exploit` runs only once a candidate is confirmed, and it is where container verification, the escalation ladder, and the stop conditions for an unreachable RCE live — a candidate that stops at data control passes through it too, because that is what records why. Each skill writes exactly one artifact and reads only the previous skill's artifact, so any stage can be re-run alone. The last stage calls `tools/run-verify.sh`, which re-reads every verified excerpt, checks the counters identity and the report's seven sections, and writes the run-level `result.json` that `run-cleanup.sh` reads for its retention decision.

-----

<a id="the-boundary"></a>
## The boundary
The audit agent runs with the sandbox fence off (`danger-full-access` + approval `never`), because a PoC loop that stops for approval is not automatic. The compensation is the allowlist, enforced twice:

- **Decision layer** — `allowlist` in `runs/<run_id>/run.json`, which every skill reads. `hosts` bounds attack traffic; `egress_hosts` exists only for dependency warm-up.
- **Execution layer** — `web-audit-allowlist`, a `tools.guard()` over `bash` and `pwsh`. It splits a command on `;`/`&&`/`||`/`|` and judges every segment, so a chained `safe && curl evil` is refused as a whole.

`tools.guard` rather than `tools/pre-execute` is deliberate. A `pre-execute` listener is a waterfall step that may return `{ kind: 'allow' }`, which makes the outcome depend on listener order — an earlier allow can settle a call before a later denial sees it. `ToolGuard` returns only a denial or `undefined`, so it has no way to turn a refusal into permission.

No run manifest means deny: `allowOutsideRun` defaults to `false`, so a shell call that cannot be attributed to a run under `runsRoot` is refused rather than treated as unconstrained. The run creator is the one exception: `bootstrapScript` names `tools/run-new.sh` by absolute path, and a call that is exactly that script — no separators, substitutions, redirections, or quoting that could chain a second action — is admitted, because it is the call that makes every later call attributable. Every call after it is judged against that run's allowlist.

An empty `runsRoot` throws from `apply`. That throw does **not** reject the boot: a Cordis plugin failure settles as a failed fiber, `loader.await()` still resolves, and `--dump-config` is boot-free and reports nothing. The row fails visibly only through the fiber state, which is what `auditStartupEntries` inspects — an optional row becomes a stderr diagnostic while the process keeps running, and only a row in `requiredStartupEntryIds` aborts the boot. `web-audit-allowlist` is not required, so an unset `DSH_AUDIT_RUNS_ROOT` yields a running process with no guard and one diagnostic line. Treat setting that variable as part of deployment, and confirm the guard is live before trusting a run.

Every decision is appended to `runs/<run_id>/logs/allowlist.jsonl`; the `evidence-report` skill renders the denials into the report.

### The network path a command guard cannot see

`web_fetch` reaches the network from the Host process, so it never appears as a shell command and no command-level allowlist can judge it. The bundle therefore removes that path instead of discouraging it: the host layer disables `web-fetch-http` and restates `tool-web` with `fetch: false`. Both rows are needed — `tool-web`'s enablement only decides whether the tool is registered, and the provider would remain mounted regardless.

The cost is real: `web-audit-triage` cannot open CVE advisories or upstream documentation, so it works from YASA data and the repository alone. That is the trade — a boundary that holds for shell commands but not for one tool does not hold. If a run genuinely needs remote documentation, the fix is a destination allowlist at the `ctx.web` provider layer, not re-enabling `fetch` behind prose instructions.

`permissionPresets.defaultPreset` is a volatile user setting rather than a composition value, so it is not pinnable from a patch. Use `DSH_PERMISSION_MODE=danger-full-access`, or restate the two knobs directly.

-----

<a id="model-experience"></a>
## Model Experience

### Audit agent system prompt

#### What the model sees

The preset replaces the default identity with a short preamble. It does not set `complete: true`, so the standard first-party tool guidance still follows. The identity routes by language but still defers to the mounted tool list, and the stage order is stated in the identity rather than left to the catalog.

##### Audit agent identity prefix

```markdown
你是本地代码仓库的白盒审计 Agent。先定目标语言与可用分析器，以工具列表为准： Java/Go/Python/JS/TS 先调原生 yasa_audit_bootstrap（无 mcp__ 前缀）再用 mcp__yasa__* 图查询，纯 C/C++ 先 codeql_audit_bootstrap 再走 mcp__codeql__*， 都没挂载才退回 read/grep/glob 读源码；结论如实写进 repo.yaml 的 analyzers。 用分析器定位，不要用 bash 的 grep/sed/cat 做代码导航；bash 只用于构建、跑 PoC、起容器。 流程见 skills：必须用 skill 工具逐个加载并按此顺序执行 yasa-intake → web-audit-triage → poc-writer →（影响未到命令执行则 deep-exploit）→ evidence-report，不要凭本段描述临场发挥。 非 sink 维度必做：授权与归属、资源与放大、信息泄露/oracle、防护绕过四类与 sink 类同等重要，结论都要有差分或实测证据，不许只凭读代码。 候选与证据写进 runs/<run_id>/candidates.json 与 artifacts/<id>/；candidates.json 是唯一交付物，账本 audit_ledger 只是草稿；确认一条立刻追加写回再开动态验证，验完立刻回填状态——两头都不攒到最后，收敛检查点触发时两边同一步都写。 收尾必须跑 tools/run-verify.sh 到绿；报告缺四元组、或闸门没跑，都不算交付。 已确认的候选沿利用链继续深挖，直到 RCE 被证明或证明确实不可达；能起容器就用容器做动态验证。 委派 subagent 时，prompt 里必须带 project_path、run_id、目标语言、要用的分析器与具体查询、以及步数上限。
```

#### Token effect

A fixed eight-line prefix on every request in this preset. No skill body or reference file enters context until the model loads it.

#### KV Cache effect

The prefix is constant for the session, so it caches on the first request. Switching away from the `web-audit` preset builds a different prefix.

### Audit skills

#### What the model sees

Five skills appear in the catalog by name and description: `yasa-intake`, `web-audit-triage`, `poc-writer`, `deep-exploit`, `evidence-report`. Each is loaded on demand and carries the operational contract for one stage — the tool names with their measured parameter conventions, the readiness line to wait for, and the degradation table. The catalog text names the stage, not its contents.

#### Token effect

Five catalog entries in the initial prefix. A loaded skill body is the dominant cost of this layer; the measure-verified parameter tables in `yasa-intake` and `poc-writer` exist so a wrong call is not paid for in retries.

#### KV Cache effect

The catalog is logged at the first step and stays stable until the skill set changes. Loading a skill appends tool output without changing any tool schema.

### YASA query tools

#### What the model sees

Nine `mcp__yasa__*` tools served by the resident `yasamcp` on the configured loopback port: `get_class_by_name`, `get_file_by_keyword`, `get_function`, `search_symbol`, `get_call_graph`, `get_function_by_call`, `get_reference_by_function`, `get_import_by_file`, `get_api_by_name`. Each requires an absolute `project_path`.

#### Token effect

The row sets `toolLoading: on-demand`, so the nine schemas stay out of the request prefix until a skill loads them. Call-graph answers dominate once loaded; retrieval is bounded by `max_results` and per-node fan-out rather than by tool description length.

#### KV Cache effect

On-demand loading changes the catalog mid-session exactly once, when the tools are first loaded. That is a deliberate trade of one cache invalidation for a smaller steady-state prefix. The schemas are then stable for the session.

## Known Limitations and Deferred Work

<a id="known-limitations-and-deferred-work"></a>

- **The default preset is pinned, not enforced.** The bundle restates `agent-preset-registry` with `default: web-audit`, which decides what a fresh session starts on; a `selectedDefault` saved in Settings, or a home-layer patch, still outranks it.
- **Nothing starts the resident YASA server for the session that needs it.** The MCP row is a client, so the server must already be listening when the profile loads. `tools/run-yasa.sh` starts it outside any run; a session that found no `mcp__yasa__*` tools records `analyzers: []` and audits from source. Starting it from a plugin is deferred.
- **`codeql` is mounted, not installed.** The audit profile lists `@deepseek-ai/dsh-codeql-mcp`, so `mcp__codeql__*` exists wherever the CLI does; on the reference host the CLI is absent, the tools register nothing, and the first skill records `analyzers: []`.
- **The completeness gate is a script, not a hook.** `tools/run-verify.sh` re-reads every verified excerpt, checks the candidates' counters identity and the report's seven sections, and refuses a run with no `candidates.json` — but it only enforces when the report skill calls it. Refusing to end a turn until the gate passes needs a guard plugin, which this bundle does not install.
- **`candidates.json` is seeded, so its existence is not a stage gate.** `run-new.sh` writes `[]` and the skills branch on its content; a run that bypassed `run-new.sh` fails the gate at that check rather than silently reporting without candidates.

- **The allowlist is textual, not a proof.** It classifies a command string, so it stops a model that follows the instructions imperfectly, not one that actively evades them. The complete fix is a per-run network namespace (`unshare -n` with explicit loopback forwarding); that is deferred, and `tools/` is where the replacement lands.
- **A shell pipeline can move a host out of the command that uses it.** `echo http://evil.example/ | xargs curl` is admitted: the host sits in the `echo` segment, whose command is not a network client, and the process that opens the connection is started by `xargs curl`, which names no host. Closing this needs pipeline data-flow tracking, not a wider pattern.
- **A variable hides the command name from the classifier.** A toolchain whose binary is not on `PATH` has to be reached through one, as in `"${MVN:-mvn}" -o package`; the classifier reads the literal `"$MVN"` and can neither resolve it nor tell it apart from a name chosen to avoid a `curl` or `wget` in the command string. This is the same evasion class as the pipeline case, and the network namespace is the same fix.
- **A redirect target is decided by the response, not by the command.** `curl -L http://127.0.0.1/...` is admitted, and for the PoC target that is correct. The general case is not answered by the classifier: the final destination comes from the response, so it is not in the command string at all. This is the same gap the per-run network namespace covers.
- **The repository tree is not write-protected.** `tool-fs` keeps `write` and `edit` enabled, and `fs-observation-policy` ships disabled. A `fs` write hook scoped to `runs/<run_id>/repo/` is the missing piece.
- **Single module only.** A multi-module repository is reported as `unsupported(multi-module)` and the run stops.
- **`sse` is not a supported MCP transport.** `dsh-mcp-client` accepts `stdio` and `streamable-http` only, even though `yasamcp server` can serve `sse`.
- **A Spring target must use the `java/web` route, not the JUnit one.** A JUnit PoC is a separate module, so the audited classes are not on its classpath, and a Boot application cannot start from `-cp target/classes` because `repackage` keeps dependencies under `BOOT-INF/`. Spawn the fat jar instead.
- **`mvn -o` fails on missing plugins, not only missing dependencies.** A first offline `test` phase fails on `maven-resources-plugin`, and once that is present it fails on `surefire-junit-platform`, whose provider `dependency:go-offline` does not fetch. Warm the cache with one real `mvn test`, or the offline gate fails for a reason unrelated to the audited code.
- **Requires `python3`** for the scripts that edit `run.json`. No skill or tool requires `jq`; the self-checks use `python3 -c` because that is the only JSON reader the bundle guarantees.
- **`leftover_pids` is checked through recorded process groups, not a search.** `pgrep -f <run_dir>` cannot answer "did anything survive": it matches any command line quoting that directory, which includes `run-cleanup.sh` itself and every transient child it spawns while probing, so it reports survivors on a clean run. The script captures the recorded pgids before stopping them and re-checks each with `kill -0`.
- **The allowlist row is declared by the preset, and a spec asserts its reach.** `tools.guard` registers into the scope its caller occupies, and a preset can only be mounted into a scoped context: `ctx.agentPresets.mount` refuses an unscoped one, which `agent-preset-registry` asserts with `rejects.toThrow('scoped context')`. A preset's rows therefore land in that scope's layer and never in a parent. The registry mounts them in a per-generation scope and binds each Agent's own scope beneath it; `agent-loop` mints that scope with the Agent itself as the key, which is what lets `checkGuards` reach it from `exec.agent`. The guard is therefore evaluated for the generation scope and the Agents joined under it, and for nothing else. `tests/allowlist-composition.spec.ts` drives that through `createScope`/`bindScopeParent`, asserting a denied call for a bound agent and an admitted call for an unbound one. Declaring the row on the host plane would instead put it in the global layer, which `checkGuards` consults for every agent, and deny every shell call on the profile.
- **The runs root resolves to `~/.dsh/web-audit/runs` when `DSH_AUDIT_RUNS_ROOT` is unset.** `tools/lib/common.sh` falls back to the same directory, so the guard and the shell tooling agree on one runs root instead of the preset failing to mount, and a bundle shipped inside an archive never writes into its own package. An explicit empty `runsRoot` is still a load-time error rather than a permissive default.
- **The YASA client row is declared by the profile, not by this bundle.** Two clients for `serverName: yasa` would both register `mcp__yasa__*` and collide, so the transport is a profile-local choice: `dsh-yasa-mcp` runs a stdio proxy, while the dedicated audit profile talks streamable HTTP to `tools/run-yasa.sh`. Mounting this bundle into a profile that already has an analyzer client needs no change; a profile with none must declare one, or `yasa-intake` reports the analyzer unavailable.
- **The language templates are verified against toy targets, not real CVEs.** Each of the PHP, Node, and Python scaffolds is driven through both routes against a target that writes a marker: the positive run prints `VULNERABLE` and exits 0, the negative control prints `NOT_REPRODUCED` and exits 3. That proves the harness contract and that the control discriminates; it says nothing about detection quality on a real repository.
- **No regression suite.** The 3–5 known-CVE set from the sprint plan is not built here. A local corpus of nine Java Spring vulnerability families exists under `~/YASA/samples/`, but its `sample.yaml` ground truth was removed by an external process on 2026-11-19, so it is not currently usable as a pass/fail oracle.

<a id="dev-note"></a>
### Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

None.

</details>
