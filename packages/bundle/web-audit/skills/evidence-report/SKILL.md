---
name: evidence-report
description: 回读校验所有证据并汇总候选、PoC、耗时与调用统计，产出 report.md 与 run.json。
---

# evidence-report

## 何时使用

一轮运行结束：`candidates.json` 已存在（可为空数组），且每个候选都有 `artifacts/<id>/result.json`（或明确没有）。

## 前置检查

1. `run.json` 的 `started_at` 存在（用于算耗时）。
2. `candidates.json` 与 `artifacts/` 都在 `runs/<run_id>/` 下（前者由 `run-new.sh` 种成 `[]`，为空也必须存在）。
3. 已知四元组：`repo@commit`、`model`、`yasa-mcp` 版本与 sha256、`dsh` 分支与上游 commit。缺任何一项就先补齐——**缺一项这份报告就不算可复跑**。目标语言没有对应分析器时（`analyzers` 为空），该分析器那项写 `not-used`——它没跑就不存在版本事实，不要编。

## 步骤

0. **先过机器闸门**：`"$BUNDLE/tools/run-verify.sh" "runs/<run_id>"`。它回读每一条 `verified` 的 `evidence[]`（路径必须落在 run 目录内且 `excerpt` 能在文件里找到）、比对 `candidates.json` 与各候选 `result.json` 的判定是否一致、检查七个报告小节，并写两个派生值：`run.json.counts`（由 `candidates.json` 重算）与 run 根的 `result.json` 汇总。**这两个文件只由它写**，报告里的数字从它们取。
   - 退出码 1 → 按它逐条列出的原因修**产物**（补证据、降级为 `unverified`、补小节），然后重跑。**不许改 `excerpt` 或删候选来让闸门通过**：闸门失败说明产物不合格，不是说明闸门太严。
   - 退出码 0 → 才开始写报告；报告里的数字一律从它写的 `result.json` 取，不要自己再数一遍。

1. **证据回读校验**（这一步决定报告可信度）：
   - 对每条 `status == "verified"` 的候选，逐个 `evidence[].path`：文件存在，且 `excerpt` 能在文件里找到。
   - 找不到 → 该条降级为 `unverified`，并在报告里写降级原因。**不要保留任何回读不过的证据。**
2. 汇总计数：`candidates_total`、`verified`、`failed`、`blocked`（按 `blocked_reason` 分组）、`unverified`。
3. 算耗时：`started_at` → `finished_at`，含 `init`；分 `intake`/`index`/`surface`/`triage`/`poc`/`report` 六段写进 `run.json.timings`。
4. 算调用统计：`mcp__yasa__*` 各类调用次数、`bash` 调用次数、PoC 迭代总轮数。从会话记录读取，不估。
5. 写 `report.md`，**小节顺序固定**：`## 概览` / `## 四元组` / `## 候选` / `## 已验证证据` / `## Blocked` / `## 指标` / `## 白名单拒绝记录`。
   - `## 已验证证据` 每条写明**验证等级**（`L1` 数据控制 / `L2` 命令或代码执行，定义见 `deep-exploit`）与容器或进程内证据的路径。用户最需要的就是这一行：哪条真的被动态验证过、验证到了哪一级。
   - 只到 `L1` 的候选一律不得在报告里写成可 RCE；`## 指标` 里给出 `L1` 与 `L2` 的条数。
6. `## Blocked` 一节是硬要求：每条列出候选 id、`blocked_reason`、缺什么、下一轮该怎么补。**空着也算交付**，但要写"本轮无阻塞"。
7. `## 白名单拒绝记录`：读 `runs/<run_id>/logs/allowlist.jsonl`，列出 `decision == "deny"` 的条目。这一节是 docx 验收项"越界动作被白名单挡下并记录"的唯一出处。
8. 写 `run.json`（合并，不覆盖已有字段）。

## 判定

| 现象 | 结论 | 下一步 |
|---|---|---|
| 有 ≥1 条 `verified` 且证据全部回读通过 | 本期链路跑通 | 交付 |
| 全部没有 `verified` | 静态阶段或 PoC 阶段阻塞 | 报告如实写阻塞；不要为了 demo 放宽判据 |
| 有 `deny` 记录 | 说明白名单起作用了 | 写进报告；逐条判断是模型越界还是规则过严 |
| 证据回读失败 | 存在伪造或漂移 | 降级并**显式记录条数**；这个数字比成功率更重要 |

## 输出契约

- `runs/<run_id>/report.md`（七个小节齐全）
- `runs/<run_id>/run.json`：追加 `finished_at`、`timings`、`call_stats`、`triage_dropped`；`counts` 由 `run-verify.sh` 重算写入，不要手写
- `runs/<run_id>/result.json`：`run-verify.sh` 写的 run 级汇总（`counts` 与 `verification.status`）

`run-cleanup.sh` 按 `result.json` 的 `verification.status == "verified"` 决定是否清理构建产物，所以闸门必须跑在**最终收尾**之前：`run-verify.sh` 通过后再跑一次 `"$BUNDLE/tools/run-cleanup.sh" "runs/<run_id>"`，`run.json.cleanup.build_output_pruned` 才是真的。

## 禁止

- 不回读就引用证据。
- 不把 `blocked` 写成 `verified`，不把 `unverified` 从计数里剔除。
- 不把只到 `L1` 的候选写成 RCE。
- 不估算耗时与调用次数——估算出来的指标没有意义，宁可写"未采集"。
- 不在报告里省略 `## Blocked` 一节。
- 不改 evidence 去让闸门通过；闸门失败只修产物。

## 自检

- [ ] `"$BUNDLE/tools/run-verify.sh" "runs/<run_id>"` 退出码为 0（先跑它，再信报告）
- [ ] `report.md` 有全部七个小节
- [ ] 每条 `verified` 的 `evidence[].path` 都真实存在，`excerpt` 都能在文件里找到
- [ ] `test -f run.json && python3 -c 'import json,sys; c=json.load(open(sys.argv[1]))["counts"]; sys.exit(0 if c["candidates_total"]==c["verified"]+c["failed"]+c["blocked"]+c["unverified"]+c["pending"] else 1)' run.json` 成立（`pending` 是还没被 PoC 收尾的候选；这个恒等式与 `run-verify.sh` 里的检查同一个口径）
- [ ] `run.json` 里四元组四项都非空（未使用的分析器写 `not-used`：留空会让可复跑性失真，编版本号会让报告说谎）
- [ ] 没有前台等待超过 90 秒的命令
