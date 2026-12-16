---
name: web-audit-triage
description: 从 entries.json 出发多条路径查候选——sink 回溯，以及授权归属、放大、oracle、防护绕过——产出带逐跳 file:line 的 candidates.json。已有入口点时使用。
---

# web-audit-triage

## 何时使用

`runs/<run_id>/entries.json` 存在，且 `candidates.json` 仍是空数组（`run-new.sh` 已把它种成 `[]`）或需要重跑。**阶段由内容判定，不由文件是否存在判定。**

## 前置检查

1. `repo.yaml` 的 `status` 是 `ok`。不是就退回 `yasa-intake`。
2. `entries.json` 非空。
3. 已确定本次的 `depth`（默认 3）与每个节点的 `max_callees_per_node`（默认 8）。
4. `repo.yaml` 的 `language` 与 `analyzers` 已确定：`analyzers` 不含 `yasa` 时，第 1 步的发现方式换成源码搜索，其余规则一字不变。

## 非 sink 维度（必做，与 sink 表并列的第二条发现路径）

sink 表找的是「危险函数」；下面三类**光看危险函数找不到**——危险的是**归属取自哪里**、**没有上限**、以及**响应之间的差异**。每条 entry 都要过这三遍，结论要么成为候选，要么明确排除并写下依据。

### 1 授权与归属

1. **谁认证它**：匿名 / 会话 / PAT / 内部 key？`security=[]`、`inner_api`、`trigger`、`public` 命名空间下的路由逐个核对。
2. **它怎么决定资源归属**：用 tenant / app / dataset / user 哪个键？
3. **归属取自路径或会话，还是取自请求体或 URL**？取自请求体/URL 即为候选；handler 显式丢弃上下文（形参写成 `_ctx` 之类）同为候选。

### 2 资源与放大

找「**攻击者能声明一个规模，服务端就照着分配、循环、解压**」的地方，判据是**放大比**：

- 解压与解析：xlsx/zip/docx 的尺寸或条目数声明、XML 实体扩展、嵌套深度、递归展开
- 批量与循环：批量接口、逐条写库或写审计、无上限数组、无界读入（响应体、文件、流）
- 正则：回溯型 ReDoS；单次请求触发多次全量扫描
- 判据不是「读代码觉得大」，而是**一个小请求把某个度量（内存、耗时、写入行数、文件数）推高一个量级**，并给出实测数字。

### 3 信息泄露与 oracle

**改一个变量，看响应差异**：存在/不存在、有权限/无权限、启用/禁用、已注册/未注册之间，状态码、错误码、消息、响应时间、返回字段数是否不同？

- 错误回显：绝对路径、容器内路径、SQL、栈、版本、配置值
- 存在性 oracle：读他人资源与读不存在资源返回是否一致；鉴权检查与存在性检查的**先后顺序**本身就泄露存在性或启用状态
- 枚举与唯一性：注册、邀请、邮箱或用户名查重、验证码校验的响应差异
- 时序：token 或密钥比较是否提前返回、是否非常量时间
- 判据同样是**差分的两次请求**，不是「消息里带了路径」的印象。

### 4 防护绕过与失效

代码里**有**一道防护，不等于它生效。对每道防护（代理、白名单、沙箱、序列化器、限流）追问三句：

- **它挡在哪一层**？换 socket、换协议、换编码、换解析器还挡得住吗——静态列出的防护常被另一条路径整个绕过。
- **它依赖什么才生效**？环境变量未设、开关未开、配置缺失时是否**默认放行**？专找「没配就跳过」的分支。
- **它检查的是全部还是抽样**？只查前缀、只查第一个值、只按大小写敏感的一种写法，都算绕过。

同根因的多个入口**只记一条候选**（见「禁止」第一条）。

## 步骤

1. 按 sink 类别逐类处理，**一类一轮**，不要同时开。**只走 `repo.yaml` 的 `language` 对应的行**：在 PHP 仓库上跑 Java 关键词只会 0 命中，白烧一轮。`analyzers` 含 `yasa` 时用下表的 `keyword` 调 `mcp__yasa__*`；不含时**同一张表当源码搜索词表**用 `grep -rn` 扫（表里的词就是各类漏洞在源码里的典型符号），后面的逐跳回读、`confidence` 表与 `candidates.json` 契约一字不变：

   | 语言 | sink 类别 | 发现方式（`keyword` 一律传**数组**；每次调用都带 `project_path`） | 本类规则前缀 |
   |---|---|---|---|
   | java | 反序列化 | `keyword` = `["readObject","ObjectInputStream","XStream","readValue","yaml.load"]` | `JAVA-DESER-` |
   | java | 表达式注入 | `keyword` = `["SpelExpressionParser","Ognl","ScriptEngine","MVEL"]` | `JAVA-EXPR-` |
   | java | 命令注入 | `keyword` = `["Runtime.getRuntime","ProcessBuilder","exec("]` | `JAVA-CMD-` |
   | java | 路径穿越 | `keyword` = `["new File(","../","getCanonicalPath","Paths.get"]` | `JAVA-PATH-` |
   | java | SSRF | `keyword` = `["openConnection","HttpURLConnection","RestTemplate","WebClient","HttpClient"]` | `JAVA-SSRF-` |
   | java | XXE | `keyword` = `["DocumentBuilderFactory","SAXParserFactory","XMLInputFactory"]` | `JAVA-XXE-` |
   | java | 文件上传 | `keyword` = `["MultipartFile","CommonsMultipartResolver","transferTo"]` | `JAVA-UPLOAD-` |
   | java | 头注入 | `keyword` = `["setHeader","addHeader","HttpServletResponse","HttpHeaders"]` | `JAVA-CRLF-` |
   | java | 资源耗尽 | `keyword` = `["ZipInputStream","ZipFile","readAllBytes","Pattern.compile","DocumentBuilder"]` | `JAVA-DOS-` |
   | php | 命令执行 | `keyword` = `["shell_exec","passthru","proc_open","popen","pcntl_exec","system("]` | `PHP-CMD-` |
   | php | 代码执行 | `keyword` = `["eval(","assert(","create_function","preg_replace"]` | `PHP-EVAL-` |
   | php | 反序列化 | `keyword` = `["unserialize","__wakeup","__destruct","phar://"]` | `PHP-DESER-` |
   | php | 文件包含与写入 | `keyword` = `["include(","require(","file_put_contents","move_uploaded_file","fopen("]` | `PHP-FILE-` |
   | php | SQL 拼接 | `keyword` = `["->query(","->exec(","mysqli_query","PDO::query"]` | `PHP-SQL-` |
   | php | 头注入 | `keyword` = `["header(","setcookie(","Location:"]` | `PHP-CRLF-` |
   | php | 资源耗尽 | `keyword` = `["ZipArchive","file_get_contents","preg_match","simplexml_load","str_repeat"]` | `PHP-DOS-` |
   | node | 命令执行 | `keyword` = `["child_process","execSync","spawnSync","execFile"]` | `NODE-CMD-` |
   | node | 代码执行 | `keyword` = `["eval(","new Function","vm.runIn","setTimeout("]` | `NODE-EVAL-` |
   | node | 原型污染 | `keyword` = `["__proto__","constructor.prototype","lodash.merge","deepExtend"]` | `NODE-PROTO-` |
   | node | 路径穿越 | `keyword` = `["path.join","path.resolve","sendFile","readFile("]` | `NODE-PATH-` |
   | node | 反序列化 | `keyword` = `["node-serialize","unserialize(","deserialize(","JSON.parse("]` | `NODE-DESER-` |
   | node | 头注入 | `keyword` = `["setHeader","writeHead","res.set(","res.header("]` | `NODE-CRLF-` |
   | node | 资源耗尽 | `keyword` = `["zlib","createGunzip","new RegExp","Buffer.concat","JSON.parse("]` | `NODE-DOS-` |
   | python | 命令执行 | `keyword` = `["os.system","os.popen","subprocess.Popen","subprocess.run"]` | `PY-CMD-` |
   | python | 代码执行与反序列化 | `keyword` = `["eval(","exec(","pickle.loads","yaml.load","marshal.loads"]` | `PY-EVAL-` |
   | python | 模板注入 | `keyword` = `["render_template_string","Template(","jinja2"]` | `PY-SSTI-` |
   | python | 路径穿越 | `keyword` = `["os.path.join","send_file","send_from_directory","open("]` | `PY-PATH-` |
   | python | 头注入 | `keyword` = `["headers[","add_header","Header(","make_response","send_file("]` | `PY-CRLF-` |
   | python | 资源耗尽 | `keyword` = `["zipfile","tarfile","openpyxl","load_workbook","re.compile","etree","xml.sax","Image.open"]` | `PY-DOS-` |
   | go | 命令执行 | `keyword` = `["exec.Command","exec.CommandContext","os/exec"]` | `GO-CMD-` |
   | go | SQL 拼接 | `keyword` = `["db.Query(","db.Exec(","fmt.Sprintf(","Raw("]` | `GO-SQL-` |
   | go | 路径穿越 | `keyword` = `["filepath.Join","os.Open","http.ServeFile","ioutil.ReadFile"]` | `GO-PATH-` |
   | go | 模板注入 | `keyword` = `["text/template","template.HTML","template.JS","template.URL"]` | `GO-TMPL-` |
   | go | SSRF | `keyword` = `["http.Get","http.Post","http.NewRequest","http.Client"]` | `GO-SSRF-` |
   | go | 反序列化 | `keyword` = `["gob.NewDecoder","yaml.Unmarshal","json.Unmarshal"]` | `GO-DESER-` |
   | go | 资源耗尽 | `keyword` = `["gzip.NewReader","io.ReadAll","regexp.Compile","zip.NewReader"]` | `GO-DOS-` |

   Go 仓库没有随包 PoC 模板：PoC 手写 `main.go` + `go.mod` 并 `go run` 执行。Go 不列「头注入」：`net/http` 会拒收含 CR/LF 的头值，扫出来只会是噪声。

   **参数编码规则（对 server `Yasa MCP 1.13.1` 实测；照抄，不要凭直觉改写）**：

   - 每个 `mcp__yasa__*` 调用都必须带 `project_path` = `repo.yaml` 的 `path`（绝对路径）。缺了报 `Input validation error: 'project_path' is a required property`，这一轮就白转。
   - `keyword` / `search` 的 schema 是 `anyOf[string, array]`：**多值一律传数组**。逗号串会被当成一个整体词、**静默返回 `total_count: 0`** —— 实测 `"Runtime,getRuntime,exec"` → 0 条，`["Runtime","getRuntime","exec"]` → 命中。
   - **`use_regex: true` 只能传单值字符串**，传数组报 `sequence item 0: expected str instance, tuple found` 并整条失败。所以：要正则就单值 + `use_regex: true`；要多值就数组、**不开** `use_regex`。上表全是字面子串，不需要正则。
   - **FQN 分隔符有两套**：`get_function` / `get_api_by_name` 返回 `::` 分隔（`demo::CommandInjectionDirectController::run`），而 `get_call_graph` / `get_reference_by_function` 收的是 `.` 分隔（`demo.CommandInjectionDirectController.run`）。把前者直接喂给后者会 0 命中。
   - `max_results` 默认 **10**（`get_file_by_keyword`）/ 0 = 不限（`search_symbol`）。仓库一大，默认值就是**静默截断**，发现阶段显式抬高（本层用 50）。
   - `detail_level` 默认 `summary`；发现阶段保持 `summary`，只有确定要看全文才 `full`，一并给 `max_output_tokens` 卡住返回量。

2. 对每个 sink 命中点，用 `mcp__yasa__get_reference_by_function` 向上回溯到 `entries.json` 里的入口点：

   - `get_reference_by_function` 用命中点所在函数的方法名（**短名**，实测 `run` 可用）加 `function_fqn` 收敛，两个调用都带 `project_path`；返回 `call_site`（`file_path` + `line` + `content`）与 `function_fqn`。
   - 每一跳必须来自 `get_reference_by_function` 的返回，**不允许用 `get_file_by_keyword` 代替调用链**。关键词搜索只证明"这个符号存在"，不证明"入口能到它"。
3. 命中入口后，用 `mcp__yasa__get_call_graph` 展开确认：`project_path`、`name` = **入口函数短名**（实测 `run` 命中）或 `function_fqn` = 点分隔全限定名（`demo.CommandInjectionDirectController.run`），`depth` = 3，`max_callees_per_node` = 8。**不要把 `类名.方法名` 传给 `name`** —— 实测 `name: "CommandInjectionDirectController.run"` 返回 `total_count: 0`（静默），会让每一条候选都判成「链路不闭合」。调用链不闭合就降低 `depth` 重试一次；仍不闭合 → 标 `confidence <= 0.4` 并写 `pending-review`。
4. 看过滤：在链路每一跳的 `file:line` 附近 `read` 10 行，判断有没有白名单、类型校验、参数化、`equals` 精确匹配。
5. 写 `candidates.json`。字段严格照抄下面的形状，**不要加字段**；`filter_analysis` 是自然语言一句，其余都是结构化值。 `candidates.json` 是下游唯一的输入：`audit_ledger_*` 可以并行记，但只写账本等于没写。 `poc.kind` 写路线 `web`/`lib`，全程不改——启动方式记在 `evidence[]` 里。

```jsonc
{
  "id": "web-2026-0001",
  "repo": "/abs/path/to/repo", "commit": "9f3c1ab", "language": "java",
  "entry": {"type": "http_route", "file": "src/.../ImportApi.java", "line": 88, "route": "/api/import"},
  "sink":  {"type": "deserialization", "file": "src/.../Parser.java", "line": 42, "rule": "JAVA-DESER-001"},
  "path": [
    {"file": "src/.../ImportApi.java", "line": 91, "symbol": "com.demo.ImportApi.handle"},
    {"file": "src/.../Parser.java", "line": 42, "symbol": "com.demo.Parser.parse"}
  ],
  "filter_analysis": "无白名单，仅 base64 解码",
  "poc": {"kind": "web", "artifact": "artifacts/web-2026-0001/"},
  "verification": {"status": "pending", "by": "agent", "evidence": [], "blocked_reason": null, "rounds": 0},
  "confidence": 0.82
}
```

6. **逐跳回读校验**（这一步不能省，它是防幻觉的唯一手段）：对 `path[]` 里每一跳，`read` 该文件 `line-5` 到 `line+5`，确认该行确实是 `symbol` 的声明或调用点。
7. 回读失败的跳：整条候选**丢弃**，不要修 `line`。把丢弃原因计数写进 `run.json` 的 `triage_dropped`。
   通过回读的候选**立即追加写回 `candidates.json`**（读出来、追加、整份写回），不要攒到最后一次性写：会话中断时，已回读通过的链路是最贵的产物。
8. `confidence` 的取法固定，不要凭感觉：

   | 条件 | confidence |
   |---|---|
   | 入口到 sink 链路闭合 + 无任何过滤 | 0.9 |
   | 链路闭合 + 只有编码/解码类过滤 | 0.8 |
   | 链路闭合 + 有类型校验或长度限制 | 0.5 |
   | 链路不闭合或依赖反射/动态派发 | 0.3 |

## 判定

| 现象 | 结论 | 下一步 |
|---|---|---|
| 产出 ≥1 条 `confidence >= 0.7` | 可进 PoC | 交给 `poc-writer` |
| 全部候选 `confidence < 0.7` | 静态阶段无可利用线索 | 写进 `report.md` 的 Blocked 一节；不要硬凑候选进 PoC |
| `get_reference_by_function` 返回空 | 这个 sink 是死代码或入口在枚举之外 | 丢弃，并检查 `entries.json` 是否漏了入口类型 |
| 大图查询超时（`toolCallTimeoutMs` 180 秒） | 图太大 | 降 `depth`、减 `max_callees_per_node`，分页取 `max_results` |

## 输出契约

- `runs/<run_id>/candidates.json`：`[...]`，每条字段同上，**每条 `path[]` 都已回读校验**（`[]` 由 `run-new.sh` 种下，本层只追加，不改形状）
- `run.json` 追加：`triage_dropped`（被回读校验丢弃的条数）

## 禁止

- 不用 `get_file_by_keyword` 代替 `get_reference_by_function`/`get_call_graph` 做调用链回溯。
- 不写没有回读校验的 `file:line`。
- 不给候选加字段（`candidates.json` 是 PoC 环节的唯一输入，字段膨胀会让 skill 之间的契约失效）。
- 不在这一环节碰 `runs/<run_id>/repo/` 里的文件。
- 不把「同根因的另一个入口」另开一条候选，也不因此把它标 `failed`：同根因只记一条，把其余入口写进同一条候选的 `path[]`。

## 自检

- [ ] 每条候选的 `path[]` 每一跳都回读过，`line` 未被人工调整
- [ ] `entry.line` 在 `entries.json` 里能找到同值的一条（不是新编的）
- [ ] `test -f candidates.json && python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); ok={"pending","verified","failed","blocked","unverified"}; sys.exit(0 if c and all(x["verification"]["status"] in ok for x in c) else 1)' candidates.json` 成立（本 bundle 不保证有 `jq`，只用 `python3`；**断言的是状态取值合法，不是「还没被 PoC 改过」**——后者会让 `poc-writer` 回填后自检失败）
- [ ] `test -f candidates.json && python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); sys.exit(0 if c and all(len(x["path"])>=2 for x in c) else 1)' candidates.json` 成立（单跳链路不算链路）
- [ ] `confidence` 取值只来自上表四档
- [ ] 每条 `mcp__yasa__*` 调用都带了 `project_path`；多值参数传的是数组，`use_regex: true` 时只传单值（`analyzers` 不含 `yasa` 时不适用）
- [ ] `analyzers` 不含 `yasa` 时，本层的发现方式换成了 `grep -rn` 源码搜索，`path[]` 仍然逐跳回读过
