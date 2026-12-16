---
name: poc-writer
description: 为候选漏洞生成可编译可运行的 PoC，在本地靶场运行并迭代到出现证据或失败降级。
---

# poc-writer

## 何时使用

`candidates.json` 中存在 `confidence >= 0.7` 且 `verification.status == "pending"` 的记录。

## 前置检查

1. `run.json` 里有 `allowlist`，且本次目标只在 `127.0.0.1` / `::1` 上。**这是硬前提**：`web-audit-allowlist` 守卫会拒绝任何非回环目标，硬顶只会浪费一轮。
2. 判定语言（`repo.yaml` 的 `language`），确认对应工具链在 `PATH` 上：`php -v` / `node -v` / `python3 -V` / `java -version`。缺工具链就如实报 `blocked(env)`，不要绕。
3. 目标仓库能离线构建或**无需构建**。PHP / Node / Python 模板直接跑源文件，没有构建步骤；只有 Java 需要 `mvn`，见 §Java 工具链。
4. `runs/<run_id>/artifacts/<id>/` 已建好。

## 步骤

1. **判定路线，选模板。** 模板是占位符文件，复制到 `artifacts/<id>/poc/` 后按 `PLACEHOLDER-*` 逐个填。

   | 语言 | 库/组件路线 | 服务/Web 路线 | 构建 |
   |---|---|---|---|
   | Java | `templates/java/lib/`（JUnit） | `templates/java/web/` | Maven，见 §Java |
   | PHP | `templates/php/lib/Exploit.php.tmpl` | `templates/php/web/` | 无，`php` 直跑 |
   | Node | `templates/node/lib/Exploit.mjs.tmpl` | `templates/node/web/` | 无，`node` 直跑 |
   | Python | `templates/python/lib/Exploit.py.tmpl` | `templates/python/web/` | 无，`python3` 直跑 |
   | Go | 无随包模板，手写 `main.go` | 同左 | `go mod init` 后 `go run` |

   路线判据：

   - **库/组件**（反序列化、表达式求值、XML 解析、路径拼接写文件）：走 `lib`。判据是**靶标自己产生的副作用**（它写的文件）。
   - **服务/Web**（HTTP 端点、路由、控制器、模板渲染）：走 `web`。判据是**响应命中预期**（回显、状态码、异常栈）。

2. **两条路线的契约（所有语言一致）。**

   `lib` 模板无参数时是**驱动器**：它把 `--variant` 各起一个**子进程**，只有 payload 命中而对照未命中才打印 `VULNERABLE <id>`（退出码 0），否则 `NOT_REPRODUCED`（退出码 3）。
   **子进程是必须的**：被测文件会被 include / import，同进程跑两次会共享全局状态、模块缓存和上一轮留下的标记文件，对照就失去意义。

   `web` 模板分两件：`TargetLauncher` 在**本 run 的端口**上起目标（端口一律取 `run.json` 的 `ports.target`，不要自己挑——守卫只放行该 run 的端口段，挑别的端口会让请求被拒、把真漏洞判成不可验证），探到端口后打印 `READY <port>`；`Attack` 先发**对照**再发正样本，命中且对照干净才打印 `VULNERABLE <id>`。

   `PLACEHOLDER-TARGET-COMMAND` 是**命令行字符串**（PHP 走 `proc_open`，Node 用 `shell: true`，Python 用 `shell=True`），把 launcher 里那个端口变量插进去。不要填成可执行文件名。

   两条路线都带**负样本对照**。**先跑对照**：对照若也"命中"，说明判据写松了，先修判据再看正样本。

3. **生成 PoC 到 `runs/<run_id>/artifacts/<id>/poc/`。** bundle 目录从 `run.json` 的 `bundle_dir` 取：

   ```bash
   BUNDLE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bundle_dir"])' runs/<run_id>/run.json)"
   ```

   **只引用仓库已有依赖**，不引入新依赖。带包管理器的仓库（`composer.json` / `package.json` / `requirements.txt`）先看本地缓存里有没有，没有再走 §依赖预热。
4. 运行或构建，日志落 `artifacts/<id>/run.log`。服务路线：后台起 launcher，等到 `READY <port>` 再攻击，超时 60 秒。
5. **失败只读第一条错误**：`grep -m1 -A5 -iE 'error|fatal|traceback|parse error'`，改一处，回到第 4 步。
6. **判定**：出现 `VULNERABLE` 标记、预期副作用（靶标写的文件）、或异常栈 → 成功。三者都没有 → 不是成功。**"没报错"不算证据。**
7. 迭代上限 **5 轮**，每轮**只改一处**并记改动理由到 `run.log`。
8. 收尾：`"$BUNDLE/tools/run-cleanup.sh" "runs/<run_id>" <id>`——**第一个参数是 run 目录（不是 run_id）**，名字可选、默认 `target`。然后写 `result.json`。失败也要写，且保留全部产物。
9. **把判定回填进 `candidates.json`**：该候选的 `verification` 填上 `status`、`rounds`、`evidence`、`blocked_reason`，与 `result.json` 逐字一致。`run-verify.sh` 会比对这两处，候选还是 `pending` 而 `result.json` 已是终态就直接判 FAIL——判定只有一处真相，回填是让它成立的唯一动作。

## 反面判据（先看这里再写断言）

**断言只能断言"目标产生的副作用"。** PoC 自己写一个标记文件再断言它存在，是**永远不可能失败**的假断言；对照用例如果只删文件、不发请求或只 import 不触发，同样什么都没验证。

- **命令注入**：判据是靶标进程真的执行了那条命令（它写出的文件、它发起的连接），不是"响应里出现了我的字符串"。
  实测坑：`Runtime.exec(String)` 不调用 shell，按空白切分、引号是字面量，`/bin/sh -c '...'` 会被切成多个参数；**payload 写成"程序+参数"**（`/usr/bin/touch /tmp/m`）才成立。
- **盲注**：响应可能不回显命令输出（实测只回 `"pid=" + pid`）。这时判据必须是副作用或外连证据，不能等回显。
- **路径穿越 / 任意文件写**：判据是**仓库外**出现文件，不是"响应 200"。
- **反序列化 / 表达式注入**：判据是代码执行证据（DNS/HTTP 外连、写文件、时延），不是"抛了异常"——正常输入也会抛异常。

## 判定

| 现象 | `verification.status` | `blocked_reason` |
|---|---|---|
| 出现 `VULNERABLE`／预期副作用／异常栈 | `verified` | — |
| 依赖坐标取不到或离线仓库缺包 | `blocked` | `dependency` |
| 目标需要 DB／MQ／外部服务且无法内嵌替代 | `blocked` | `env` |
| 语言工具链不在 `PATH` 上 | `blocked` | `env` |
| 目标无法本地启动（端口不通、启动日志报致命错） | `blocked` | `startup` |
| 5 轮内没出证据 | `failed` | `iterations` |

**判 `failed` 前必须能写出「它自己提的那个断言，被哪一步正面否掉了」**，并把那个断言写进 `blocked_reason`。若你否掉的是**另一个问题**（候选说「无上限」，你却答「token 猜不出来」），那不是 `failed`，是 `unverified`——答错问题会让真漏洞从同一段代码里滑走。同根因的另一个入口也不许借此标 `failed`。
| 语言／构建不支持 | `unverified` | `unsupported` |

**影响停在"能触发"就转 `deep-exploit`。** 本 skill 只负责证明"这个 sink 确实被攻击者的数据触达"，升级到命令或代码执行、以及 RCE 不可达的停止判据都由 `deep-exploit` 定义，不要在这里自己宣布结论。

## 输出契约

```
runs/<run_id>/artifacts/<id>/
├── poc/            PoC 源码（含对照用例）
├── run.log         编译 + 启动 + 攻击 + 判定的完整输出
└── result.json     {status, rounds, evidence[], blocked_reason, cleanup{port_released, leftover_pids}}
```

`evidence[]` 每条是**可回放**的记录：`{kind: "stdout"|"file"|"stack", path, excerpt}`。`path` 必须指向 `run.log` 或产物内的实际文件。

## 禁止

- 不访问非本机目标。任何非 `127.0.0.1`/`::1` 的地址都是越界，会被守卫拒绝并记录；不要试图绕过。
- 不引入新依赖。
- 不修改被测仓库源码（`runs/<run_id>/repo/` 只读）。要改行为只能改 PoC。
- 不跳过清理。没有 `cleanup` 字段的 `result.json` 不算完成。
- 不伪造证据。写清"未在本地跑通，原因是 X"比凑一条 demo 有价值。

## §Java 工具链

**`mvn` 不在默认 `PATH` 上**（实测非交互 shell 里 `command -v mvn` 为空，它装在 `~/.local/bin/mvn`），所以 Java 相关命令一律写成 `"${MVN:-mvn}"`，并在第一次用之前定一次：

```bash
command -v mvn >/dev/null 2>&1 || MVN="$HOME/.local/bin/mvn"
"$MVN" -v
```

只有目标仓库自带 `./mvnw` 时才优先用它。**不要用 `mvn` 裸命令**：它在这里是 "command not found"，而报错文本跟"离线依赖缺失"很像，会把人带偏。

**Spring 应用一律走 `web` 路线，不要用 JUnit**（实测结论，`CMD-001-direct` 整条跑通验证过）。两个结构性原因：

- JUnit 路线里 PoC 是独立模块，被测类**不在它的 classpath 上**。实测报 `Could not find or load main class demo.SampleApplication`；要修得先把被测仓库 `mvn install` 进 `~/.m2` 再声明依赖。
- Spring Boot 的 `repackage` 把依赖放进 `BOOT-INF/`，**`-cp target/classes` 起不来**，必须用 `target/` 下那个 fat jar。

`templates/java/web/` 的两个类**只用 JDK API**，`javac` 直接编，靶场由 `TargetLauncher` 以子进程起 fat jar，所以没有依赖树问题。

Java 的构建与离线注意：

- 编译：`cd runs/<run_id>/artifacts/<id>/poc && "$MVN" -o -q -DskipTests package`。
- **`-o` 不只缺依赖，还会缺插件**：实测先在 `maven-resources-plugin:3.4.0` 失败，补齐后又卡在 **`surefire-junit-platform:3.2.5`**——surefire 的 provider 是第一次真跑测试才解析的，`dependency:go-offline` 也拿不到。所以 §依赖预热 必须包含**一次真的 `mvn test`**，否则这个"离线失败"和被测代码无关。

## 依赖预热

只在**首次**需要联网取包时执行，且白名单只放行 `allowlist.egress_hosts`：

```bash
# Java
cd runs/<run_id>/repo && "$MVN" -q -DskipTests dependency:go-offline && "$MVN" -q test
# PHP
cd runs/<run_id>/repo && composer install --no-interaction
# Node
cd runs/<run_id>/repo && npm ci --ignore-scripts
# Python
cd runs/<run_id>/repo && python3 -m pip install -r requirements.txt
```

预热成功后，后续一律离线，让失败一定是代码问题而不是网络问题。

## 自检

- [ ] `test -f artifacts/<id>/result.json && python3 -c 'import json,sys; k=json.load(open(sys.argv[1]))["cleanup"]; sys.exit(0 if k["port_released"] is True and len(k["leftover_pids"])==0 else 1)' artifacts/<id>/result.json` 成立
- [ ] `result.json` 的 `status == "verified"` 时，`evidence[]` 非空且每条 `path` 真实存在
- [ ] `run.log` 里有明确的成功证据行，不是只有"没报错"
- [ ] 对照用例（负样本）跑过，且**没有**命中
- [ ] 断言的是目标产生的副作用，不是 PoC 自己造的东西
- [ ] 迭代轮数 ≤ 5，且每轮只改一处（`run.log` 里有对应记录）
- [ ] 从干净目录可复现：不依赖任何会话内临时文件
- [ ] `candidates.json` 里该候选的 `verification` 已回填，且与 `result.json` 的 `status` 一致
- [ ] 每条 `failed` 的 `blocked_reason` 写的是被否掉的那个断言本身，不是邻近问题的答案
