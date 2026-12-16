/** Default YASA-VulnAgent audit brief shared by the Host schema and browser half. */
export const DEFAULT_PROMPT = [
  '请对本地仓库 {path} 执行白盒安全审计。被审计仓库的源码只读（不修改它），但审计过程本身不是只读的：必须在运行目录编写 PoC，并尽可能构建、起容器、发请求去真正跑通它。',
  '严格按语言路由选择分析引擎：纯 C/C++ 仓库仅使用 `codeql-mcp`（优先调用 `codeql_audit_bootstrap` 或切片 `codeql_init_db(subproject_path=..., build_mode="auto")` + `mcp__codeql__*`，禁止调用 `yasa_init_async`/`yasa_audit_bootstrap`/`mcp__yasa__*`，也禁止绕过工具对含 `third_party/` 的根仓盲跑 `codeql` 命令）；Java/Go/Python/JS/TS 优先通过 `yasamcp` 执行 `yasa_audit_bootstrap` 与 `mcp__yasa__*`（仅使用 `yasamcp`，禁止直接调用 `yasa-engine`）；大仓或混合语言启用 `large-repo-audit`。',
  '主控与每个子 Agent 都必须优先调用 `mcp__codeql__*` / `mcp__yasa__*` 与 `read` 查符号和调用链，严禁子 Agent 用 `bash grep/find/sed/cat` 替代静态图谱检索。派发子 Agent 时必须显式传入 `project_path`、`run_id`、`worker_id` 与禁 `bash` 约束；调用 `audit_ledger_*` 时每次都必传 `project_path` 与 `run_id`，且必须先 `audit_ledger_add` 再按返回的 `VULN-XXXX` 调 `audit_ledger_update`（禁止自编 ID）。',
  '每条发现都要沿利用链继续深挖到命令执行：能起容器就用容器复现，并把「是否真的跑通」与证据路径写进报告。只有动态跑通的才填 verified 并配 poc_status="executed"；只证明「能触发」的填 confirmed_static 并配 poc_status="static-only"；挖不动时必须写出具体阻断原因（数据不可控、被过滤、依赖缺失或沙箱限制），不能只写「疑似」。',
  '请按标准化漏洞报告格式输出每条发现：漏洞位置（入口点/触发点）、完整漏洞参数链（附逐跳源码核实）、漏洞原因与前置条件、PoC 思路/用例（标明仅静态推导或已本地验证）、漏洞影响、最小修复建议，以及可信度分级（其余填 suspected / needs_review / false_positive）。',
].join('\n')
