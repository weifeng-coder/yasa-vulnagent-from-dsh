# YASA VulnAgent (from DeepSeek Harness)

[English](README.md) | 中文

基于 [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)（`@deepseek-ai/dsh-root` `v0.2.2-rc.4`）与 [Cordis](https://github.com/cordiverse/cordis) 构建的 Web 白盒安全审计 Agent。本项目将静态符号与调用图分析（[YASA-MCP](packages/mcp/yasa-mcp/README.md) 与 [CodeQL-MCP](packages/mcp/codeql-mcp/package.json)）与五阶段审计流程结合，产出带逐跳 `file:line` 路径的候选漏洞，在隔离的本地回环靶场中编写并执行 PoC，并通过自动化完整性闸门校验可复现证据。

运行本项目前，请先阅读[安全说明](SAFETY.zh.md)。

## 架构与新增包

本项目在 DeepSeek Harness「一切皆插件」架构之上新增了以下四个工作区包：

| 包名 | 路径 | 职责 |
|---|---|---|
| `@deepseek-ai/dsh-web-audit` | [packages/bundle/web-audit](packages/bundle/web-audit/README.zh.md) | 核心审计组合包：包含 `web-audit` preset、五阶段审计 skills、PoC 模板（`Java` / `PHP` / `Node` / `Python`）、运行生命周期脚本、`web-audit-allowlist` 工具守卫与 `web-fetch-public` 出口提供者 |
| `@deepseek-ai/dsh-yasa-mcp` | [packages/mcp/yasa-mcp](packages/mcp/yasa-mcp/README.md) | 面向 Java / Go / Python / JS / TS 仓库的 YASA-MCP 集成：提供 `yasa_audit_bootstrap`、`yasa_init_async`、`yasa_job_status` 及 `yasamcp server -t stdio` 代理 |
| `@deepseek-ai/dsh-codeql-mcp` | [packages/mcp/codeql-mcp](packages/mcp/codeql-mcp/package.json) | 面向 C/C++（及多语言）的 CodeQL-MCP 安全扫描、符号检索、调用链与污点路径分析集成 |
| `@deepseek-ai/dsh-audit-ledger` | [packages/mcp/audit-ledger](packages/mcp/audit-ledger/package.json) | YASA-MCP 与 CodeQL-MCP 共用的并发安全持久化审计账本、子 Agent 分片工具与 `large-repo-audit` skill |

## 审计流程

`web-audit` preset 按顺序驱动五个 skill，每个阶段产出唯一结构化产物并消费上一阶段的输出：

1. `yasa-intake` — 探测目标语言、已挂载的静态分析器（`yasamcp` / `codeql` / 回退源码读取）与环境信息，写入 `repo.yaml`。
2. `web-audit-triage` — 结合 sink 类与非 sink 维度（授权与归属、资源与放大、信息泄露、防护绕过）生成带逐跳 `file:line` 的候选列表，写入 `candidates.json`。
3. `poc-writer` — 基于 `packages/bundle/web-audit/templates/` 模板在本地回环靶场编写并运行 PoC，将验证结果写入 `artifacts/<id>/result.json` 并回填 `candidates.json`。
4. `deep-exploit` — 对已确认候选沿利用链深挖（支持 `docker compose` 容器化验证），或记录 RCE 不可达的结构性原因。
5. `evidence-report` — 生成 `report.md` 并执行 `tools/run-verify.sh` 闸门，回读校验引用片段、计数恒等式与状态一致性，生成运行级 `result.json`。

## 执行边界

由于 PoC 验证闭环在 `DSH_PERMISSION_MODE=danger-full-access` 下运行，出网能力被拆分为两条通道：

- **执行出口（`bash` / `pwsh`）**：由 `web-audit-allowlist`（`packages/bundle/web-audit/src/allowlist.ts`）守卫，将命令级攻击流量限制在分配的回环目标（`127.0.0.1` / `::1`），并将每次放行/拒绝决策记录到 `runs/<run_id>/logs/allowlist.jsonl`。
- **研究出口（`web_search` / `web_fetch`）**：通过 `web-fetch-public`（`packages/bundle/web-audit/src/fetch-public.ts`）提供，仅放行全球可路由的公网 HTTP(S) 地址，拒绝回环、私网、链路本地及云元数据地址。

完整边界契约与已知限制参见 [packages/bundle/web-audit/README.zh.md](packages/bundle/web-audit/README.zh.md)。

## 前置依赖

- **Node.js** ≥ 24.9 与 **pnpm** `11.28.5`（`corepack enable`）
- **目标语言工具链**：Java 目标需 JDK（如 JDK 8 / 21）与 Maven/Gradle；PHP/Node/Python 目标需对应运行时与包管理器
- **YASA-MCP**（用于 `mcp__yasa__*` 静态分析）：`yasamcp` 二进制与 `YASA_HOME` 环境变量
- **可选依赖**：`codeql` CLI（C/C++ 目标 `mcp__codeql__*`）与 `docker compose`（`tools/stack.sh` 容器化靶场）

## 快速开始

### 1. 克隆并从源码构建

```sh
git clone https://github.com/weifeng-coder/yasa-vulnagent-from-dsh.git
cd yasa-vulnagent-from-dsh
pnpm install
pnpm run build
```

### 2. 配置 `web-audit` profile

在独立 profile（`$DSH_HOME/profiles/web-audit/`）中注册组合包：

```sh
pnpm dsh plugin --profile web-audit add @deepseek-ai/dsh-web-audit
```

确保 `$DSH_HOME/profiles/web-audit/package.json` 按序声明 `@deepseek-ai/dsh-base`、`@deepseek-ai/dsh-web-app`、`@deepseek-ai/dsh-web-audit`（以及可选的 `@deepseek-ai/dsh-codeql-mcp`），并在 `$DSH_HOME/profiles/web-audit/cordis.patch.yml` 中配置 `web-audit-allowlist.runsRoot`。完整配置片段见 [packages/bundle/web-audit/README.zh.md](packages/bundle/web-audit/README.zh.md#install)。

### 3. 启动常驻 YASA-MCP（可选但推荐）

使用 `streamable-http` 传输在 `127.0.0.1:7801` 启动常驻 `yasamcp` 服务：

```sh
export YASA_HOME="/path/to/yasamcp-linux-x86-64"
packages/bundle/web-audit/tools/run-yasa.sh start
```

### 4. 启动 Web UI

```sh
export DSH_AUDIT_RUNS_ROOT="/path/to/audit-lab/runs"
export DSH_PERMISSION_MODE=danger-full-access
pnpm dsh --profile web-audit
```

默认在 `http://127.0.0.1:3080` 启动 Web UI；SSH 或无桌面环境可传入 `--no-open`。

## 运行生命周期脚本

`packages/bundle/web-audit/tools/` 下的脚本均基于 `run.json` 中记录的绝对路径运行：

```sh
tools/run-new.sh <repo> [--commit <sha>]   # 创建运行工作区、分配端口并拷贝/克隆仓库
tools/precheck.sh <repo>                    # 检查 YASA 索引状态（READY | INITED | BUSY | FAIL）
tools/run-init.sh <repo> <run_dir>          # 后台执行 YASA 索引初始化
tools/run-yasa.sh [start|stop|status]       # 管理常驻 yasamcp 服务
tools/stack.sh <up|down> <run_dir>          # 管理目标 docker compose 编排栈
tools/run-verify.sh <run_dir>               # 校验证据摘录、计数恒等式与报告七节结构
tools/run-cleanup.sh <run_dir> [name]       # 清理进程组并验证端口释放
tools/target-allowlist.sh <run_dir> --show  # 查看当前运行的白名单配置
```

## 开发

- 请先阅读[开发指南](docs/development.zh.md)与[架构文档](docs/architecture.zh.md)。
- `pnpm run dev:web` 会在单终端内完成构建、启动并在源码变更时自动重建 client bundle；`make help` 可查看对应的 Make 目标。
- `pnpm run test` 运行单元测试；`pnpm run build:check` 基于构建产物校验全仓库 TypeScript 类型。
- 面向在本仓库工作的 Agent，请遵循 [AGENTS.md](AGENTS.md)。

## 上游致谢

本项目基于 [DeepSeek AI](https://deepseek.com) 开源的 [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) 构建，由 [Cordis](https://github.com/cordiverse/cordis) 驱动（设计参见论文 [_A Programming Paradigm for Spatiotemporal Composability_](https://arxiv.org/abs/2608.25512)）。

```bibtex
@misc{deepseek-harness2026,
  title={DeepSeek Harness: Everything is a Plugin},
  author={DeepSeek-AI},
  year={2026},
  publisher={GitHub},
  howpublished={\url{https://github.com/deepseek-ai/deepseek-harness}},
}
```

## 许可证

[MIT](LICENSE)

第三方依赖及其许可证见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
