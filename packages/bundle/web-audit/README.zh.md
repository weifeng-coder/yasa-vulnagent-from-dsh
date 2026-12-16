---
description: "面向本地代码仓库的白盒审计层：把会话实际挂载的静态分析器转成带逐跳位置的候选，对 loopback 目标执行 PoC，留下经完整性闸门回读的证据。"
kind: "package-bundle"
---

# @deepseek-ai/dsh-web-audit

[English](README.md) | 中文

面向本地代码仓库的白盒审计 Agent。它先记录目标语言与本次会话实际挂载的静态分析器，据此产出带逐跳 `file:line` 的候选漏洞——分析器没有挂载就直接读源码——再对本地目标编写并执行 PoC，得到审计人员可复现的证据。每次运行都留下一份机器可读的候选清单，报告在交付前由 `tools/run-verify.sh` 回读校验。

本包是一个 DSH bundle：其实质是 `cordis.patch.yml` 与 `presets/web-audit.patch.yml`，由清单字段 `dsh.bundle.patch` 声明。`src/` 承载该 bundle 唯一自有的运行时插件，即目标白名单。

## 概述

把 `@deepseek-ai/dsh-web-audit` 加入某个 profile，即可审计本地代码仓库。该层把自身的 preset 固定为 profile 默认值，挂载常驻的 YASA MCP 服务、五个按序驱动的 skill（`yasa-intake`、`web-audit-triage`、`poc-writer`、`deep-exploit`、`evidence-report`）、运行目录脚本（含 YASA 起服与完整性闸门），以及一个把 shell 命令限制在所分配 loopback 端口上的工具守卫。YASA 是加速手段而不是前提：第一个 skill 把已挂载的分析器记进 `repo.yaml`，一个都没有的运行直接读源码。内置 profile 都不含该层；一次运行需要自己的 profile、导出的 `DSH_AUDIT_RUNS_ROOT`，以及（走 YASA 路径时）本层不随附的 `yasamcp` 安装。守卫是文本级的，因此它约束的是按指令行事的模型，而不是刻意规避指令的模型。

## 目录

- [本层组合了什么](#what-it-composes)
- [前置条件](#prerequisites)
- [安装](#install)
- [使用](#use)
- [边界](#the-boundary)
- [模型体验](#model-experience)
- [已知限制与延期工作](#known-limitations-and-deferred-work)
- [开发备注](#dev-note)

-----

<a id="what-it-composes"></a>
## 本层组合了什么
| 层 | 文件 | 贡献 |
|---|---|---|
| Host 面 | [cordis.patch.yml](cordis.patch.yml) | 默认 preset 固定、sandbox/审批姿态、输出保留、仅公网可路由的抓取提供者 |
| Agent 面 | [presets/web-audit.patch.yml](presets/web-audit.patch.yml) | `web-audit` preset：身份、工具、skills、目标白名单、goal 与压缩相关行 |
| 运行时 | [src/allowlist.ts](src/allowlist.ts) | `web-audit-allowlist` 工具守卫 |
| Prompt | [skills/](skills) | `yasa-intake`、`web-audit-triage`、`poc-writer`、`deep-exploit`、`evidence-report` |
| 运维 | [tools/](tools) | 准入检查、运行生命周期、YASA 起服、容器栈生命周期、完整性闸门、白名单查询 |
| PoC | [templates/](templates) | Java、PHP、Node、Python 的库路线与服务路线脚手架 |

-----

<a id="prerequisites"></a>
## 前置条件
Agent 主机是 WSL（Linux）。首次运行前先备好这些：

| 要求 | 原因 | 检查 |
|---|---|---|
| Node ≥ 24.9 | DSH `engines.node` | `node -v` |
| `pnpm@11.28.5` | 源码声明的版本；更新的 pnpm 会改变 `node_modules` 布局 | `corepack enable && pnpm -v` |
| JDK（Java 目标） | 需与被审计仓库匹配；参考主机上 JDK 8 与 21 都可用 | `java -version`、`ls /usr/lib/jvm` |
| Maven 或 `mvnw`（Java 目标） | PoC 环节要编译并执行 | `mvn -v`；参考主机上没有免密 `sudo`，因此 Maven 3.9.16 装在 `~/.local` 下 |
| PHP / Node / Python 工具链 | 仅当目标是该语言时需要；每条 PoC 路线各自预热自己的依赖 | `php -v`、`composer -V`、`node -v`、`python3 -V` |
| `127.0.0.1:7801` 上有常驻 `yasamcp` | MCP 行指向该地址 | `curl -sS -X POST http://127.0.0.1:7801/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'` |
| `YASA_HOME` | `yasamcp` 不在 `PATH` 上，且其目录含空格与非 ASCII 字符 | `echo "$YASA_HOME"`；未导出时工作区脚本会读 `$HOME/.dsh/web-audit.env` |
| （可选）`codeql` | `mcp__codeql__*` 查询需要该 CLI；profile 只负责挂载 bundle，CLI 另行安装 | `codeql version` |

用 MCP 客户端接受的传输方式启动该服务——只能是 `streamable-http`，绝不用 `sse`：

```bash
export YASA_HOME="/home/feng/YASA/agent设计/yasamcp-linux-x86-64"
nohup "$YASA_HOME/yasamcp" server -t streamable-http --host 127.0.0.1 --port 7801 \
  > "$YASA_HOME/logs/yasamcp-7801.log" 2>&1 &
echo $! > "$YASA_HOME/logs/yasamcp-7801.pid"
```

Once the bundle is installed, `tools/run-yasa.sh start` does this idempotently and records the pid and pgid under `$DSH_HOME` instead of in a run, so `run-cleanup.sh` — which stops every process group recorded in the run it is given — cannot stop a server another run is using. `tools/run-yasa.sh status` and `stop` report and reverse it. Nothing starts this server for you: the MCP row is a client, and a session that loads while the port is closed simply has no `mcp__yasa__*` tools, which is why the first skill records the analyzers it actually finds.

-----

<a id="install"></a>
## 安装
该 bundle 经由 profile 解析，因此 profile 既决定自身的层列表，也决定机器本地取值。profile 必须先存在才能启动：`loadProfile` 只会自动创建内置名称（`web`、`headless`、`acp`、`sdk`、`sdk-minimal`），自定义名称否则会以 `profile "web-audit" does not exist` 失败。

```bash
# Creates $DSH_HOME/profiles/web-audit/ with its package.json, cordis.patch.yml,
# and pnpm-workspace.yaml.
dsh plugin --profile web-audit add @deepseek-ai/dsh-web-audit
```

然后设置 profile 自己的层列表与依赖——`$DSH_HOME/profiles/web-audit/package.json`。bundle 列表的顺序**就是**补丁顺序，因此 `dsh-web-app` 必须排在本包之前：它会插入 `agent-preset-registry` 行，并停用由 preset 自有的 host 面 `skill-filesystem` 与 `tool-skill` 行，而审计 preset 依赖这两者。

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

profile 同时是该 bundle 自身路径表达式的解析根。`customSkillDirs` 与 `bootstrapScript` 用 `createRequire(baseUrl)` 计算，而 `baseUrl` 相对 profile，因此 profile 的 `node_modules` 必须能解析到本 bundle，否则 preset 会以 `agent-preset/invalid: Cannot find module '@deepseek-ai/dsh-web-audit/package.json'` 激活失败。把它写进 `dependencies` 并安装该 profile 就会建立这个链接。首次运行前先检查：

```bash
node -e "const{createRequire}=require('node:module');console.log(createRequire(process.env.DSH_HOME+'/profiles/web/node_modules/.dsh/x').resolve('@deepseek-ai/dsh-web-audit/package.json'))"
```

随后把机器本地取值写进该 profile 的 `cordis.patch.yml`。这些是各主机之间唯一不同的取值，因此不放進 bundle。

注意层序：先是 bundle 补丁，然后是 **profile** 补丁，再是 `$DSH_HOME/cordis.patch.yml`，最后是任何 `--patch` 覆盖。home 层优先级高于本层，因此别的项目写在那里的取值可能覆盖后续内容。必须胜出的设置应放进 `--patch` 文件。

```yaml
# Point the allowlist at this host's run root. An empty runsRoot fails this
# guard row on purpose: an unresolved root would leave the boundary unenforced.
- id: web-audit-allowlist
  config:
    runsRoot: /home/feng/audit-lab/runs
```

运行它：

```bash
export DSH_AUDIT_RUNS_ROOT=/home/feng/audit-lab/runs
export DSH_PERMISSION_MODE=danger-full-access
pnpm dsh --profile web-audit
```

本 bundle 会自己选中自己：`cordis.patch.yml` 重述了 `agent-preset-registry` 行并设 `default: web-audit`，因为 `order` 只负责给选择器排序，而 web app 内置的是 `default: standard`。profile 补丁设同一个键即可覆盖它，而设置里保存的 `selectedDefault` 优先级更高——那个选择权属于使用者。

```yaml
# 只有要选一个与本 bundle 不同的 preset 时才需要。
- id: agent-preset-registry
  config:
    default: web-audit
```

-----

<a id="use"></a>
## 使用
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

**所有路径都是绝对路径。** 模型的工作目录是 `runs/<run_id>/`，所以 `tools/precheck.sh` 会被解析成 `runs/<run_id>/tools/precheck.sh` 并失败。`run-new.sh` 是唯一的引导例外：它把 bundle 自身的绝对目录记进 `run.json` 的 `bundle_dir`，之后每个命令都以此为前缀。

**`run-new.sh` 对无法 clone 的树改用复制。** 它要求目标是仓库*根*。若目标是某个更大仓库的子目录，`git rev-parse` 会取到该父仓库的 `HEAD`，描述的是父仓库而非被审计代码——而 `git clone <子目录>` 根本不可行。这类目标必须传 `--commit <sha>`；此时树会作为纯导出被复制，`run.json` 记录 `repo.mode: "copy"`，因此报告不得声称可复现。

**`stack.sh` 需要宿主机有 `docker compose`。** 测试套件从不启动容器——一个需要守护进程的 spec 会在没有它的平台上失败——所以一次运行靠保留 `logs/compose.log` 来证明栈起来了，而 `run-cleanup.sh` 会拆掉该运行记录过的每一个栈。

然后按顺序驱动五个 skill：`yasa-intake` → `web-audit-triage` → `poc-writer` → `deep-exploit` → `evidence-report`。`deep-exploit` 只在候选被确认之后运行，容器验证、升级阶梯与 RCE 不可达的停止判据都在它那里——停在数据控制的候选也会经过它，因为「为什么不可达」正是由它记录的。每个 skill 只写一份产物，且只读上一个 skill 的产物，所以任一阶段都可单独重跑。最后一个阶段会调用 `tools/run-verify.sh`：它回读每条 verified 的 excerpt、校验候选计数恒等式与报告七节，并写出 `run-cleanup.sh` 据以决定保留策略的 run 级 `result.json`。

-----

<a id="the-boundary"></a>
## 边界
审计 Agent 在 sandbox 围栏关闭的状态下运行（`danger-full-access` + 审批 `never`），因为一个会停下来等审批的 PoC 循环并不自动化。补偿手段是白名单，它在两处生效：

- **决策层** — `runs/<run_id>/run.json` 里的 `allowlist`，每个 skill 都会读。`hosts` 约束攻击流量；`egress_hosts` 只用于依赖预热。
- **执行层** — `web-audit-allowlist`，一个覆盖 `bash` 与 `pwsh` 的 `tools.guard()`。它按 `;`/`&&`/`||`/`|` 切分命令并逐段判定，因此串联的 `safe && curl evil` 会整条被拒。

选用 `tools.guard` 而非 `tools/pre-execute` 是刻意的。`pre-execute` 监听器是一个瀑布步骤，可以返回 `{ kind: 'allow' }`，这让结果取决于监听器顺序——较早的允许可能在较晚的拒绝看到之前就敲定了调用。`ToolGuard` 只会返回拒绝或 `undefined`，因此无法把拒绝变成许可。

没有运行清单即拒绝：`allowOutsideRun` 默认为 `false`，所以无法归属到 `runsRoot` 下某次运行的 shell 调用会被拒绝，而不是被视为不受约束。运行创建脚本是唯一的例外：`bootstrapScript` 以绝对路径指名 `tools/run-new.sh`，一条**恰好**只调用该脚本、不含分隔符、替换、重定向或任何可能接上第二条命令的引号写法的调用会被放行，因为它正是让后续每条调用都可归属的那一条。此后每条调用都按其所属运行的允许清单判定。

空的 `runsRoot` 会从 `apply` 抛错。该异常**不会**让启动失败：Cordis 插件失败会落为一个 failed fiber，`loader.await()` 仍然 resolve，而 `--dump-config` 不启动进程、什么也不报。该行只通过 fiber 状态可见地失败，而这正是 `auditStartupEntries` 检查的东西——可选行只变成一条 stderr 诊断，进程继续运行；只有列入 `requiredStartupEntryIds` 的行才会中止启动。`web-audit-allowlist` 不是必需行，因此未设置 `DSH_AUDIT_RUNS_ROOT` 会得到一个没有守卫、只有一行诊断的运行进程。请把设置该变量当作部署的一部分，并在信任一次运行前先确认守卫是活的。

每一条判定都会追加到 `runs/<run_id>/logs/allowlist.jsonl`；`evidence-report` skill 会把其中的拒绝渲染进报告。

### 命令守卫看不见的网络路径

`web_fetch` 从 Host 进程访问网络，因此它从不表现为 shell 命令，任何命令级白名单都无法判定它。所以本 bundle 移除该路径而不是劝阻使用它：host 层停用 `web-fetch-http`，并以 `fetch: false` 重述 `tool-web`。两行都需要——`tool-web` 的启停只决定工具是否注册，而 provider 无论如何都会保持挂载。

代价是真实的：`web-audit-triage` 无法打开 CVE 公告或上游文档，只能依据 YASA 数据与仓库本身工作。这就是取舍——一个对 shell 命令成立、却对一个工具不成立的边界并不成立。若某次运行确实需要远程文档，正确的修法是在 `ctx.web` provider 层加目的地白名单，而不是用散文式指令把 `fetch` 重新打开。

`permissionPresets.defaultPreset` 是易变的用户设置而非组合取值，因此无法从补丁固定。请使用 `DSH_PERMISSION_MODE=danger-full-access`，或直接重述这两个开关。

-----

<a id="model-experience"></a>
## 模型体验

### 审计 Agent 的 system prompt

#### 模型看到什么

该 preset 用一段简短前言替换默认身份。它不设置 `complete: true`，因此标准的一方工具指引仍然跟在后面。身份按语言给出路由，但仍以已挂载的工具列表为准；阶段顺序写在身份里，而不是交给目录去发现。

##### 审计 Agent 身份前缀

```markdown
你是本地代码仓库的白盒审计 Agent。先定目标语言与可用分析器，以工具列表为准： Java/Go/Python/JS/TS 先调原生 yasa_audit_bootstrap（无 mcp__ 前缀）再用 mcp__yasa__* 图查询，纯 C/C++ 先 codeql_audit_bootstrap 再走 mcp__codeql__*， 都没挂载才退回 read/grep/glob 读源码；结论如实写进 repo.yaml 的 analyzers。 用分析器定位，不要用 bash 的 grep/sed/cat 做代码导航；bash 只用于构建、跑 PoC、起容器。 流程见 skills：必须用 skill 工具逐个加载并按此顺序执行 yasa-intake → web-audit-triage → poc-writer →（影响未到命令执行则 deep-exploit）→ evidence-report，不要凭本段描述临场发挥。 非 sink 维度必做：授权与归属、资源与放大、信息泄露/oracle、防护绕过四类与 sink 类同等重要，结论都要有差分或实测证据，不许只凭读代码。 候选与证据写进 runs/<run_id>/candidates.json 与 artifacts/<id>/；candidates.json 是唯一交付物，账本 audit_ledger 只是草稿；确认一条立刻追加写回再开动态验证，验完立刻回填状态——两头都不攒到最后，收敛检查点触发时两边同一步都写。 收尾必须跑 tools/run-verify.sh 到绿；报告缺四元组、或闸门没跑，都不算交付。 已确认的候选沿利用链继续深挖，直到 RCE 被证明或证明确实不可达；能起容器就用容器做动态验证。 委派 subagent 时，prompt 里必须带 project_path、run_id、目标语言、要用的分析器与具体查询、以及步数上限。
```

#### Token 影响

每个请求固定增加八行前缀。在模型加载之前，任何 skill 正文或引用文件都不进入上下文。

#### KV Cache 影响

该前缀在整个会话中恒定，因此在首个请求上即可缓存。切离 `web-audit` preset 会构建另一个前缀。

### 审计 skills

#### 模型看到什么

五个 skill 按名称与描述出现在目录中：`yasa-intake`、`web-audit-triage`、`poc-writer`、`deep-exploit`、`evidence-report`。各自按需加载，并承载一个阶段的操作约定——工具名及其实测参数惯例、需要等待的就绪行，以及降级表。目录文本只命名阶段，不含其内容。

#### Token 影响

初始前缀中有五条目录条目。加载的 skill 正文是本层的主要开销；`yasa-intake` 与 `poc-writer` 中经实测核对的参数表，就是为了不把一次错调用付在重试上。

#### KV Cache 影响

目录在第一步被记录，并在 skill 集合变化前保持稳定。加载某个 skill 只是追加工具输出，不改变任何工具 schema。

### YASA 查询工具

#### 模型看到什么

九个 `mcp__yasa__*` 工具，由常驻 `yasamcp` 在所配置的 loopback 端口上提供：`get_class_by_name`、`get_file_by_keyword`、`get_function`、`search_symbol`、`get_call_graph`、`get_function_by_call`、`get_reference_by_function`、`get_import_by_file`、`get_api_by_name`。每个都要求绝对路径的 `project_path`。

#### Token 影响

该行设置 `toolLoading: on-demand`，因此这九个 schema 在某个 skill 加载它们之前不进入请求前缀。加载后调用图回答占主导；检索受 `max_results` 与每节点扇出约束，而不受工具描述长度约束。

#### KV Cache 影响

按需加载会在会话中恰好改变一次目录，即工具首次被加载时。这是刻意用一个缓存失效换取更小的稳态前缀。此后 schema 在会话内保持稳定。

## 已知限制与延期工作

<a id="known-limitations-and-deferred-work"></a>

- **默认 preset 是固定的，不是强制的。** 本 bundle 重述了 `agent-preset-registry` 并设 `default: web-audit`，它决定新会话从哪个 preset 开始；设置里保存的 `selectedDefault` 或 home 层补丁仍然优先。
- **没有任何东西为需要它的会话启动常驻 YASA 服务。** MCP 行是客户端，所以服务必须在 profile 加载时就已在监听。`tools/run-yasa.sh` 在任何 run 之外启动它；若会话里没有 `mcp__yasa__*` 工具，第一个 skill 会记录 `analyzers: []` 并改走源码路径。由插件自动启动该项已延期。
- **`codeql` 只是挂载了，没有安装。** 审计 profile 列了 `@deepseek-ai/dsh-codeql-mcp`，因此 CLI 存在的地方就有 `mcp__codeql__*`；参考主机上没有该 CLI，工具注册不出东西，第一个 skill 会记录 `analyzers: []`。
- **完整性闸门是脚本，不是钩子。** `tools/run-verify.sh` 会回读每条 verified 的 excerpt、校验候选计数恒等式与报告七节，并拒绝没有 `candidates.json` 的运行——但它只在报告 skill 调用它时才生效。要做到「闸门不过就不许结束这一轮」，需要一个守卫插件，本 bundle 没有装。
- **`candidates.json` 是预先种下的，所以它的存在不是阶段门。** `run-new.sh` 写入 `[]`，各 skill 按内容分支；绕过 `run-new.sh` 的运行会在这一条检查上失败，而不是静默地交出没有候选的报告。

- **白名单是文本级的，不是证明。** 它判定的是命令字符串，因此能挡住把指令执行得不完美的模型，挡不住主动规避的模型。完整修法是每次运行一个网络命名空间（`unshare -n` 并显式转发 loopback）；该项已延期，替代实现落在 `tools/`。
- **shell 管道可以把 host 从真正用它的命令里挪走。** `echo http://evil.example/ | xargs curl` 会被放行：host 落在 `echo` 段的参数里，而 `echo` 不是网络客户端命令；真正发起连接的是 `xargs curl` 起的进程，它的命令行里没有 host。堵这条要跟踪管道数据流，不是把正则放宽。
- **变量会把命令名从分类器眼前藏起来。** 工具链不在 `PATH` 上时只能这样调用，例如 `"${MVN:-mvn}" -o package`；分类器读到的是字面量 `"$MVN"`，既解析不了它，也分不清它和一个**刻意用来避开 `curl`/`wget` 字面量**的变量名。这与管道那一条属于同一类规避，修法也是同一个网络命名空间。
- **重定向目的地由响应决定，不由命令决定。** `curl -L http://127.0.0.1/...` 会被放行，对 PoC 靶场来说这是对的。一般情形分类器答不了：最终目的地来自响应，命令串里根本没有它。这是与 §6.2 那个待做的按 run 网络命名空间同一个缺口。
- **仓库树没有写保护。** `tool-fs` 仍启用 `write` 与 `edit`，且 `fs-observation-policy` 出厂即停用。缺的一块是作用域限定在 `runs/<run_id>/repo/` 的 `fs` 写入钩子。
- **仅支持单模块。** 多模块仓库会被报为 `unsupported(multi-module)` 并终止该次运行。
- **`sse` 不是受支持的 MCP 传输。** `dsh-mcp-client` 只接受 `stdio` 与 `streamable-http`，尽管 `yasamcp server` 能提供 `sse`。
- **Spring 目标必须走 `java/web` 路线，不能走 JUnit 路线。** JUnit PoC 是独立模块，被审计的类不在其 classpath 上；而 Boot 应用无法用 `-cp target/classes` 启动，因为 `repackage` 把依赖留在 `BOOT-INF/` 下。应改为拉起 fat jar。
- **`mvn -o` 不只因缺依赖失败，也会因缺插件失败。** 首次离线 `test` 阶段会先在 `maven-resources-plugin` 上失败；补齐它之后又会在 `surefire-junit-platform` 上失败，其 provider 是 `dependency:go-offline` 拿不到的。请用一次真实的 `mvn test` 预热缓存，否则离线门禁会以与被审计代码无关的理由失败。
- **需要 `python3`** 来运行那些编辑 `run.json` 的脚本。没有任何 skill 或工具需要 `jq`；自检使用 `python3 -c`，因为那是本 bundle 能保证的唯一 JSON 读取器。
- **`leftover_pids` 通过记录下来的进程组核查，而不是靠搜索。** `pgrep -f <run_dir>` 无法回答"是否有东西存活下来"：它会匹配任何引用了该目录的命令行，包括 `run-cleanup.sh` 自身以及它探测时派生的每个瞬时子进程，于是在一次干净的运行上也会报出存活者。脚本会先捕获记录下来的 pgid，再用 `kill -0` 逐个复查。
- **白名单行由 preset 声明，其覆盖范围有测试断言。** `tools.guard` 注册进的是调用它的那个作用域，而 preset 只能挂载到带作用域的上下文：`ctx.agentPresets.mount` 会拒绝未作用域的上下文，`agent-preset-registry` 用 `rejects.toThrow('scoped context')` 断言了这一点。因此 preset 的每一行只落进该作用域的层，不会向上进入父层。注册表把行挂在 preset 的世代作用域里，再把每个 agent 自身的作用域绑在它之下；而 `agent-loop` 铸造该作用域时用的键正是 Agent 对象本身，`checkGuards` 就是靠这一点从 `exec.agent` 抵达该层。于是守卫只对这个世代作用域、以及并入其下的 agent 求值。`tests/allowlist-composition.spec.ts` 通过 `createScope`/`bindScopeParent` 驱动这条路径，断言已绑定 agent 的调用被拒、未绑定 agent 的调用放行。若把该行声明在 host 面，它会落进 global 层，被 `checkGuards` 对每个 agent 求值，从而拒绝该 profile 上所有 shell 调用。
- **未设置 `DSH_AUDIT_RUNS_ROOT` 时，运行根目录解析到 `~/.dsh/web-audit/runs`。** `tools/lib/common.sh` 回退到同一个目录，因此守卫与 shell 工具落在同一个运行根，而不是让 preset 装载失败；以归档形式分发的 bundle 也永远不会往自己的包目录里写。显式传空 `runsRoot` 依然是装载期错误，而不是宽松默认。
- **YASA 客户端行由 profile 声明，不由本 bundle 声明。** 两个 `serverName: yasa` 的客户端都会注册 `mcp__yasa__*` 并冲突，因此传输方式是 profile 本地选择：`dsh-yasa-mcp` 跑 stdio 代理，专用审计 profile 则用 streamable HTTP 连 `tools/run-yasa.sh`。把本 bundle 挂到已有分析器客户端的 profile 上无需改动；没有任何客户端的 profile 必须自己声明一个，否则 `yasa-intake` 会报分析器不可用。
- **各语言模板是对玩具靶场验证的，不是对真实 CVE 验证的。** PHP、Node、Python 三个脚手架都各自走通了两条路线，靶场是写标记文件的目标：正样本打印 `VULNERABLE` 且退出 0，负样本对照打印 `NOT_REPRODUCED` 且退出 3。这证明的是脚手架契约与对照的区分能力，不代表在真实仓库上的检出质量。
- **没有回归套件。** 冲刺方案里那 3–5 个已知 CVE 集并未在此建立。`~/YASA/samples/` 下有一个含九个 Java Spring 漏洞族的本地语料，但其 `sample.yaml` 真值已于 2026-11-19 被外部进程删除，因此目前不能用作通过/失败的判据。

<a id="dev-note"></a>
### 开发备注

<details>
<summary>给维护者的工作上下文——点击展开</summary>

无。

</details>
