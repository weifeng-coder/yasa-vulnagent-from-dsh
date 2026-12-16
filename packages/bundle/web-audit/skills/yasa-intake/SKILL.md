---
name: yasa-intake
description: 登记本地代码仓库：先判定目标语言与已挂载的分析器，再走对应的入口枚举路径，产出 repo.yaml、entries.json（主框架的完整路由清单）与 defaults.json（非空默认值的密钥）。拿到新仓库时使用。
---

# yasa-intake

## 何时使用

任务给出一个本地代码仓库路径，且 `runs/<run_id>/repo.yaml` 还不存在。

## 第 0 步：判定语言与可用分析器

先看**本次会话的工具列表里实际挂着什么**，再决定后面的步骤。不要按目标语言的刻板印象编排——静态分析器只是加速手段，不是审计的前提。

| 工具列表里有 | `analyzers` | 走法 |
|---|---|---|
| `mcp__yasa__*` | `["yasa"]` | 本文档的 YASA 路径（前置检查第 2 条起 + 第 5 步上半） |
| `codeql_audit_bootstrap` + `mcp__codeql__*`，没有 yasa | `["codeql"]` | 先调**原生** `codeql_audit_bootstrap`（无 `mcp__` 前缀）建库，再用 `mcp__codeql__*`（`codeql_scan` / `codeql_taint_path` / `codeql_callers` / `codeql_callees`）查符号与调用链；入口照旧写进 `entries.json` |
| 都没有 | `[]` | 源码路径：`read`/`grep`/`glob` 逐入口读代码，入口照旧写进 `entries.json` |

目标是 **PHP** 时两个分析器都不支持该语言（yasa 只认 java/golang/python/javascript/typescript，codeql 只认 cpp/java/go/python/javascript）：`analyzers` 直接记 `[]` 走源码路径，不要为了"试一下"去调 `yasa_audit_bootstrap`——它只会索引出 0 条 sink，白烧一轮。两个枚举写在工具描述里，不用猜。

三条路径的**交付物完全相同**（`repo.yaml` + `entries.json`），差别只在怎么找到入口。`analyzers: []` 不是降级状态：只能靠读源码的审计照样要按 triage → poc → report 走完。

`precheck.sh` / `run-init.sh` / `mcp__yasa__*` 全部只在 `analyzers` 含 `yasa` 时才需要。`repo.yaml` 里的 `language` 与 `analyzers` 是后面三个 skill 的分支依据。

## 前置检查

按顺序执行，任一条不满足就停在这一步并写 `repo.yaml: blocked(reason)`，不要继续。

第 2 与第 4 条只在 `analyzers` 含 `yasa` 时检查，第 3 条只在 `language` 是 `java` 时检查；第 1 条（run workspace）与 commit 一条永远要满足。

1. `runs/<run_id>/` 由 `run-new.sh <repo_path>` 建出，`run.json` 里有 `allowlist` 与 `bundle_dir`。运行根是 `$DSH_AUDIT_RUNS_ROOT`，未设时为 `~/.dsh/web-audit/runs`。**`run-new.sh` 是唯一在 `run.json` 存在之前就要调用的脚本**：它的绝对路径取自已有 run 的 `bundle_dir`；一个 run 都还没有时，守卫会拒绝首次调用并在拒绝信息里给出该绝对路径，照它原样重调即可——不要用 `find`/`ls` 去找，那些同样是 shell 调用，同样会被拒。
2. `YASA_HOME` 已导出（`echo "$YASA_HOME"` 非空）。工作区含中文或空格，**所有路径必须加引号**，不要把路径写进任何不带引号的字符串。
3. **仅 Java 仓库**：`mvn -v` 或仓库内有 `mvnw`；JDK 版本已确定（`/usr/lib/jvm` 下有 8 与 21，按仓库的 `pom.xml` 选）。PHP、Node、Python 仓库跳过本条。
4. `git -C <repo> rev-parse HEAD` 能取到 commit。取不到就不登记（不允许猜 commit）。

## 步骤

1. 写 `runs/<run_id>/repo.yaml`：`path`、`commit`、`language`（`java`/`php`/`node`/`python`，写别的语言前先确认它有 PoC 模板）、`analyzers`（第 0 步的结论，没有就如实写 `[]`）、`build`（`maven`/`gradle`/`composer`/`npm`/`pip`/`make`…，取不到写 `unknown`）、`jdk`（**只对 Java 仓库填，其他语言写 `null`**）、`modules`（`single`/`multi`）。
2. **多模块直接停**：`modules: multi` 时写 `status: unsupported(multi-module)` 并结束。这是本期明确的非目标（只在 maven/gradle 类仓库判定；PHP、Node、Python 仓库一律写 `modules: single`）。
3. **只在 `analyzers` 含 `yasa` 时跑门禁**（不含就跳过本条与第 4 条，直接进第 5 步的源码路径）。**必须用绝对路径**——Agent 的 cwd 是 `runs/<run_id>/`，写 `tools/precheck.sh` 会解析成 `runs/<run_id>/tools/precheck.sh` 而失败。bundle 的绝对目录已由 `run-new.sh` 记进 `run.json` 的 `bundle_dir`：

   ```bash
   BUNDLE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bundle_dir"])' runs/<run_id>/run.json)"
   "$BUNDLE/tools/precheck.sh" "<repo>"
   ```

   本 skill 里出现的其他 `tools/*.sh` 同样加上 `"$BUNDLE/"` 前缀。**只有 `run-new.sh` 本身是例外**：那是第一步，`run.json` 还不存在，要由调用方给绝对路径。

   按退出码分支：

   | 输出 | 退出码 | 动作 |
   |---|---|---|
   | `READY <repo>` | 0 | 直接进第 5 步 |
   | `INITED <repo>` | 0 | 进第 5 步（首次完成了索引） |
   | `BUSY <repo>` | 2 | 等待 60 秒后重跑；连续 5 次仍 BUSY 就写 `status: blocked(busy)` 并结束 |
   | `FAIL <reason>` | 1 | 把 reason 写进 `repo.yaml` 的 `status`，结束。**不要换仓库路径反复试**，先看 reason |

4. **同样只在含 `yasa` 时**：优先调**原生**工具 `yasa_audit_bootstrap`（`project_path` = 仓库绝对路径，**没有 `mcp__` 前缀**）——它一次调用就完成增量索引与**零 token** 的 sink/caller/callgraph 雷达，比让模型自己找入口省得多。**不要手工传 `subproject_paths`**——其中任何一个目录不存在，整次调用就以 `Subproject directory does not exist` 失败、白烧一轮（实测），交给它自己发现；确实要手传就先 `glob` 确认目录名存在。返回 `recommend_codeql` 就按第 5 步转 C/C++ 路径。它不可用、或前台等待超时，才回退到后台作业 `"$BUNDLE/tools/run-init.sh" "<repo>" "runs/<run_id>"` 并用 `job_output` 等它，最后重跑 `precheck.sh` 复判。不要在前台死等。

   **等的时候先读 `runs/<run_id>/logs/init.log`，不要闭眼等 job 结束**：实测在含大型 TS 子项目的仓库上，codegraph 会被它自己的看门狗 `SIGKILL`（`Main thread unresponsive`），`init.log` 在启动后 4.7 分钟就写了 `Aborted!`，而那个 job 又空挂了约 58 分钟——全程 94 分钟的 run 里有 63 分钟耗在这上面，**真正有用的 yasa 索引只用了 107 秒**。所以：看到 `✓ yasa` 已完成、`✗ codegraph` 失败或 `Aborted!`，**索引就已经可用**，直接进第 5 步，把 codegraph 失败写进 `repo.yaml` 的 `status`（报告里注明该子项目未参与结论），不要再等。
5. 入口点枚举，产出 `runs/<run_id>/entries.json`。按第 0 步选好的路径走：含 `yasa` 用下面的 YASA 路径，含 `codeql` 用 CodeQL 的符号/引用/调用链查询，`[]` 用源码路径。**用 `read`/`grep`/`glob` 读源码找入口是一条合格路径，不是妥协**：能证明"外部输入到这个函数"的证据来自代码本身，工具只决定找得多快。**枚举的是主框架注册点上的完整路由清单，不是精选的几个入口**：Flask 用 `@*.route(`、Spring 用 `@*Mapping`、Django 用 `path(`/`url(`、PHP 用路由文件与 `index.php` 分发；只挑「看起来危险」的入口会让授权类候选整体失踪——入口面一窄，越权类一条都出不来。

   **YASA 路径（`analyzers` 含 `yasa`）**：

   **服务端一共只暴露 9 个工具，没有 `callers`/`callees`/`keywords`/`api` 这些名字。**
   下表是实测确认过的工具名与参数形态（对 `CMD-001-direct` 逐个调用验证），照抄，不要凭名字猜：

   | 入口形态 | 工具 | 参数默认值 |
   |---|---|---|
   | HTTP 路由 | `mcp__yasa__get_api_by_name` | `api_name` = **`类名.方法名`**，如 `CommandInjectionDirectController.run` |
   | Servlet / Filter | `mcp__yasa__search_symbol` | `search` = **`["doGet","doPost","service"]`（数组，不是逗号串）**，`kind` = `function`，`max_results` = 50 |
   | MRPC / RPC | `mcp__yasa__get_api_by_name` | 同上一行（短类名 + 方法） |
   | MQ 消费者 / 注解入口 | `mcp__yasa__get_file_by_keyword` | `keyword` = **`["@RabbitListener","@KafkaListener","@JmsListener"]`（数组；**不开** `use_regex` —— 实测「数组 + `use_regex: true`」报 `sequence item 0: expected str instance, tuple found`）**，`max_results` = 50 |
   | CLI 入口 | `mcp__yasa__get_class_by_name` | `name` = `Main`，`include_methods` = true |

   **多值一律传数组。** `search` 与 `keyword` 的 schema 都是 `anyOf[string, array]`，实测**逗号串返回 0 条**（`"doGet,doPost,service"` → `n=0`），数组形态才命中（`["CommandInjection","cmd-001"]` → 4 条）。这也是省 token 的手段：一次调用查多个词。

   **`kind` 的过滤词表与结果里的 `kind` 不是一个词表。** 参数只认 `function/class/interface/file`（空串=全部）；返回结果的 `kind` 是 `class`/`file`/`method`/`route`。实测 `kind="function"` 能过滤出 `method` 结果，`kind="route"` 也照常过滤，但**不在参数词表里的值（如 `bogus_kind`）静默返回 0 条**、不报错——拿不准就别传 `kind`。

   两个实测得出的要点：

   - **`get_api_by_name` 不接受 HTTP 路由字面量。** 传 `/cmd-001/run` 返回 `total_count: 0`；传 `CommandInjectionDirectController.run` 才返回方法体，且 `content` 里**带 `@GetMapping("/cmd-001/run")` 注解和 `start_line`**。
     所以路由要反过来拿：先用 `search_symbol` 搜到 `kind: "route"` 的条目（`name` 形如 `GET /cmd-001/run`）确认入口存在，再用 `get_api_by_name` 取类名.方法名的实现。
   - **`get_file_by_keyword` 搜的是仓库全文，不是源码。** 它**可能**命中 `README*`/`*.md`/`*.yaml` 这类非源码路径，也**可能一条都不命中**（实测在只含 `pom.xml` + `src/` 的仓库里，`@GetMapping` 只命中那个 `.java`）。命中后一律按 `file_path` 过滤掉 `README*`/`*.md`/`*.yaml`/`test/`。

   所有 `mcp__yasa__*` 调用都要带 `project_path` = `repo.yaml` 里的 `path`（绝对路径）。
   返回是 SSE 帧（`data: {...}`），`structuredContent` 与 `content[0].text` 内容一致，取任一即可。

   **源码路径（`analyzers` 为空时）**：按入口形态逐类扫源码——HTTP 路由看框架的路由注册（`grep -rn` 注解或路由表）、Servlet/Filter 看基类实现、CLI 看 `main`、MQ 看监听器注册、导出/插件接口看注册宏。判据是语言无关的**"外部输入能进到这个函数"**，不是某个工具能不能查到；条目字段与 YASA 路径完全相同，回读校验也照第 7 条做。
6. 每条入口写进 `entries.json`，字段固定：`type`、`file`、`line`、`symbol`、`route`（无则 null）。
7. **回读校验**：对 `entries.json` 里每一条，`read` 它的 `file` 的第 `line` 行附近 5 行，确认确实是该入口的声明。对不上就删掉这一条，不要改行号去凑。
8. **配置默认值与密钥清点**，产出 `runs/<run_id>/defaults.json`：路由清单里没有配置，而**带非空默认值的公开密钥只在部署模板和变量默认值里**，不扫这一步，这类漏洞一条都出不来。三个来源：

   - 部署模板：`docker/envs/**/*.defaults`、`*.env.example`、`docker/.env.example`、`compose*.yaml`
   - 变量展开的默认值：`grep -rn '\${[A-Z_]*[:-]'`，加上各语言的默认分支——**全仓搜，不要只看 `configs/`**（实测只在 `configs/` 里搜会 0 命中）：Python `grep -rnE 'os\.(getenv|environ\.get)\('` 再 `| grep -E ',\s*"'` 只留有默认值的；JS/TS `process\.env\.[A-Za-z_]*\s*(\?\?|\|\|)`；Java `getProperty(`/`getOrDefault(`。**过滤掉 `tests/`、`*_test.*`，并丢掉默认值就是变量名本身的自指**（`os.environ.get("X", "X")` 没有默认值）
   - 代码里的硬编码密钥：`*_KEY` / `*_TOKEN` / `*_SECRET` / `*_PASSWORD` / `*_SALT` 后跟非空字面量

   每条写 `{name, default, source_file, source_line, is_nonempty}`。`is_nonempty` 为真的每一条，都必须在 triage 里**和它保护的路由对账**（守卫函数、`inner_api`/内部端口、签名校验）；「模板里有默认值」不是结论，出现在 `.defaults` 里也不是跳过它的理由。

## 判定

| 现象 | 结论 | 下一步 |
|---|---|---|
| `precheck.sh` 返回 `READY`，`entries.json` ≥ 1 条且全部回读通过 | intake 完成 | 交给 `web-audit-triage` |
| `entries.json` 为空 | 这个仓库没有可枚举入口 | 写 `status: blocked(no-entry)`；换仓库，不要靠关键词搜索硬凑入口 |
| `status` 返回"分析数据不完整" | 上次 init 中断 | 删掉 `<repo>/.yasa/` 后重跑 `precheck.sh` |
| `status` 返回"分析已过期" | 仓库被改过 | 重新 `precheck.sh`（它会对已 init 的仓库做增量） |

## 输出契约

- `runs/<run_id>/repo.yaml`：`path`、`commit`、`language`、`analyzers`、`build`、`jdk`、`modules`、`status`
- `runs/<run_id>/entries.json`：`[{type, file, line, symbol, route}]`
- `runs/<run_id>/defaults.json`：`[{name, default, source_file, source_line, is_nonempty}]`
- `runs/<run_id>/logs/init.log`（后台 init 时）

## 禁止

- 不猜 commit，不猜行号。
- 不改被测仓库的任何文件。
- 不在 `precheck.sh` 返回 `READY`/`INITED` 之前调用任何 `mcp__yasa__*` 查询工具——新仓库的第一次查询只会返回"请先 init"，白烧 token。
- 不为多模块仓库做变通。
- 不在 `analyzers` 不含 `yasa` 时调用任何 `mcp__yasa__*` 工具，也不为了凑分析器去猜调用链。

## 自检

- [ ] `repo.yaml` 的 `commit` 与 `git -C <repo> rev-parse HEAD` 逐字符相同
- [ ] `repo.yaml` 的 `status` 是 `ok` 或以 `blocked` 开头（没有 `jq` 就用 `python3 -c`，本 bundle 只保证有 `python3`）
- [ ] `python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bundle_dir"])' runs/<run_id>/run.json` 有输出
- [ ] `entries.json` 长度 ≥ 1，或 `repo.yaml` 明确写了 `blocked(no-entry)`
- [ ] `entries.json` 每条的 `file:line` 都已回读，且不存在"改行号凑上"的条目
- [ ] `entries.json` 覆盖主框架注册点的全集，而不是只挑了「看起来危险」的几条
- [ ] `defaults.json` 覆盖 `envs/*.defaults`、`*.env.example` 与代码里的变量默认值；非空默认值的密钥都写了保护它的路由，或写明未找到
- [ ] 没有前台等待超过 90 秒的命令
