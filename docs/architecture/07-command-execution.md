# 07 · 受控命令执行

[设计索引](./README.md) · [权限与脱敏](./02-security-and-dlp.md) · [配置与预算](./05-viva-gui-and-roadmap.md) · [验收清单](./06-design-review.md)

`run_command` 让 Agent 在指定工作区运行本地程序。日常开发推荐 `development`。例如修复 Go 项目时，Agent 可以运行 `go test ./...`、修改代码、复测单个包，再跑全量测试。只要请求符合预设，这个循环无需逐次确认。遇到依赖安装或向远端推送时再询问用户。

## 1. 先决定工作区能做什么

命令执行默认关闭。管理员启用后，按工作区选择模式。以下行为都以通过身份、工作区和只读检查为前提。

| 模式 | 适用环境 | 未配置自定义规则时 |
| --- | --- | --- |
| `restricted` 严格 | 未指定模式时的默认值，适合需要逐条授权的仓库 | 没有工作区精确规则就拒绝 |
| `development` 开发 | 日常开发，适合需要反复测试、构建的项目 | 只读/测试/构建自动执行；高危操作与依赖安装每次确认；本地写操作（如 `git add`/`git commit`）及未识别调用首次询问且可记住 |
| `trusted` 信任 | 用户明确选择的独立开发机、容器或虚拟机 | 除禁止项、高危强确认（外发发布、破坏性重置/清理、工作区外全局安装）及用户显式 `ask` 外，其余合法调用直接执行（含本地 `git add`/`git commit` 与依赖安装） |

**选择模式只改变审批频率。** [Go 测试](https://pkg.go.dev/cmd/go#hdr-Test_packages)、[Cargo 构建](https://doc.rust-lang.org/cargo/reference/build-scripts.html)和 [npm 测试](https://docs.npmjs.com/cli/v11/commands/npm-test/)都可能运行项目代码，包括 Agent 刚写入的代码。即使命令文本相同，下一次运行的代码也可能不同。

启用开发或信任模式时，Viva 明示该程序可使用运行账户的文件和网络权限。管理员应先隔离执行环境，或在可信开发机上明确接受该风险。运行不可信代码时，使用独立环境，仅提供必要的项目副本、临时目录和受控网络，排除宿主凭据与服务配置。`os.Root`、工作目录检查和输出脱敏都无法约束子进程自己的系统调用。服务不管理容器，也不会因隔离不可用而自动提升权限。

## 2. 调用契约

以下请求与[开发模式示例](./05-viva-gui-and-roadmap.md)配套。切换模式无需改变 Agent 的调用格式。

```json
{
  "workspace": "app",
  "command": "go",
  "args": ["test", "./..."],
  "cwd": ".",
  "timeout_sec": 30
}
```

| 字段 | 约束 |
| --- | --- |
| `workspace` | 多工作区必填，单工作区省略时选唯一根 |
| `command` | 必填，仅提供程序名。拒绝路径、空白、控制字符和命令行字符串 |
| `args` | 字符串数组，默认空。保留参数顺序和边界，禁止 NUL。数量和大小受[资源预算](./05-viva-gui-and-roadmap.md)限制 |
| `cwd` | 工作区相对目录，默认为 `.`。必须已存在，通过路径和黑名单检查，拒绝链接或联接点 |
| `timeout_sec` | 可选正整数，超过管理员上限则拒绝。审批和运行分别计时 |
| `background` | 可选布尔值，默认 `false`。为 `true` 时启动后台任务并立即返回 `job_id` 与 `status: "running"` |
| `wait_sec` | 可选非负整数（上限 30 秒），默认 `0`。先等待指定秒数，若尚未结束则转入后台并返回 `job_id`；等待期间调用方取消会联动终止进程 |

异步任务配套提供 `command_status`（按 `job_id` 与可选 `wait_sec` 轮询状态，仅创建该任务的调用主体可查询）和 `cancel_command`（按 `job_id` 终止后台进程树）。同步执行与 `command_status` 等待期间，若请求携带 `_meta.progressToken`，服务端按周期发送 `notifications/progress` 心跳。

客户端不能传可执行路径、环境变量、标准输入、Shell 文本或额外启动选项。服务仅从受控目录解析程序并固定为绝对路径：`exec.use_default_tool_dirs` 默认为 `true`，在 `development` / `trusted` 模式下自动吸收宿主 `PATH` 中已存在的绝对目录（同时剔除相对路径、当前目录、系统临时目录与工作区目录），显式配置的 `exec.tool_dirs` 作为高优先级追加目录排在默认目录之前；当 `exec.use_default_tool_dirs: false` 时，仅使用管理员显式配置的 `exec.tool_dirs`（并拒绝客户端提供的 `PATH`）。`exec.allow_workspace_bins` 默认为 `true`，仅在 `development` / `trusted` 模式下生效（`restricted` 模式始终禁用）。程序无法解析时返回 `ERR_EXEC_NOT_FOUND`，不得弹窗安装。

直接传递参数数组，关闭标准输入。仍严格禁止客户端直接请求 Shell（`cmd`、`powershell`、`pwsh`、`sh`、`bash` 等）、通用脚本解释器（`python`、`node` 等）或提权程序。解析合法开发工具时按 4 层策略执行：

1. **Tier 1（外部受信原生二进制）**：优先从外部受信目录解析原生可执行文件（如 `.exe`）。
2. **Tier 2（Windows Node CLI 直桥）**：在 Windows 上，对 `npm`、`npx`、`corepack`、`pnpm`、`yarn`、`tsc` 等 Node CLI 工具自动定位其 JS 入口脚本，直接通过受控 `node.exe <entry.js>` 启动，无需经过 `cmd.exe`。
3. **Tier 3（工作区本地依赖工具）**：`development` / `trusted` 模式且 `exec.allow_workspace_bins: true` 时，解析 `node_modules/.bin`、`.venv/Scripts`、`.venv/bin`、`venv/Scripts`、`venv/bin`、`vendor/bin`。外部受信目录始终优先于工作区目录；工作区目录中的符号链接若指向外部受信目录，要求目标可执行文件归一化基名与请求命令名一致，防止同名别名劫持。
4. **Tier 4（Windows 安全 `.cmd`/`.bat` 回退）**：仅在 `development` / `trusted` 模式下，对于无原生 `.exe` 且未命中 Node 直桥的受信 `.cmd`/`.bat` 包装脚本（如部分 `mvn`/`gradle` 或自定义工具），经受控 `cmd.exe /d /s /c` 回退执行，并前置严格元字符防火墙（拦截参数中的 `&|<>^%!()`、换行、NUL、`\x1a` 等 Shell 元字符；路径仅在受信目录内允许 `(` `)` 以兼容 `C:\Program Files (x86)\...`）。`restricted` 模式下不启用 `.cmd`/`.bat` 回退。

参见 [Go 进程启动说明](https://pkg.go.dev/os/exec#Command)。

## 3. 权限与规则

### 每次调用都要检查

1. 验证身份和独立执行权。实际调用时重新授权，不能依赖客户端缓存的工具目录。
2. 全局 `exec.enabled` 与工作区 `exec_enabled` 必须同时开启。全局、工作区、临时只读任一生效时，所有命令一律拒绝。检查目录、参数、敏感内容和程序来源。校验失败不进入审批。
3. 按下文规则得出 `deny`、`ask` 或 `allow`。命令模式、已保存授权和弹窗都不能放宽前两步。
4. 取得执行槽位后复核请求、凭据、只读状态、规则、工作目录和可执行文件身份。最终授权、进程启动与在途登记要和只读切换协调。等待审批和运行期间不持有全局锁。

| 调用来源 | 如何获得执行权 |
| --- | --- |
| OAuth 接入 | 令牌显式取得 `mcp:exec`。同意页默认不选，`mcp:read` 和 `mcp:write` 均不包含执行权 |
| 预共享令牌的 HTTP 或 SSE | 默认无执行权。仅当管理员启用 `exec.allow_static_token` 时授予该实例的有效预共享令牌。所有持有者共享此权限，不适用于需要区分用户的场景 |
| 本地 stdio | 必须由启动者显式开启 `exec.allow_stdio`。无界面时仍无法批准 `ask` |
| 本机免鉴权调试或身份不明 | 永远拒绝，禁止降级到其他授权方式 |

### 规则优先级

程序来源和只读等硬性限制始终优先。通过检查后按以下顺序判断，配置中的排列顺序不影响结果。

1. **拒绝（L0）。** 全局或工作区命中 `deny` 直接拒绝。严格模式还要求精确匹配该工作区的 `exec_allow` 或 `exec_ask`，否则拒绝。全局允许规则不能替严格工作区增加权限。
2. **显式确认与高危强确认（L1）。** 全局或工作区的 `ask`、下表的 **L1 强确认**（外发发布、破坏性重置/清理、工作区外全局安装），以及无法可靠判定子命令的前置选项，均优先于允许规则与信任模式。只能批准本次或拒绝（不可记住）。无界面时返回 `ERR_APPROVAL_REQUIRED`。
3. **已有授权。** 命中有效的 `allow`、本会话授权或工作区长期授权时自动执行（可覆盖下表的 L2 开发模式确认项）。开发与信任模式合并全局和工作区规则。
4. **模式预设。** 其余请求按下表处理：L3 自动执行预设在 `development` / `trusted` 下直接放行；`trusted` 模式对其余全部合法命令默认自动放行；`development` 模式下，L2 联网依赖与拉取合并默认每次确认，可逆本地操作（如 `git add` / `git commit` / `git switch` / `go mod tidy`）与其他未识别调用首次询问且可记住。

| 类别 | L3 自动执行（`development` / `trusted`） | L2 开发模式确认（`development` 询问、可被 `allow` 覆盖；`trusted` 自动） | L1 高危强确认（`development` / `trusted` 均每次确认） |
| --- | --- | --- | --- |
| Git | `git status *`、`git diff *`、`git log *`、`git show *`、`git rev-parse *`；`git branch`、`git branch --show-current`（精确匹配） | `git pull`、`git fetch`、`git checkout`、`git merge` 及其附加参数 | `git push`、`git reset`、`git clean`、`git rebase` 及其附加参数 |
| Go | `go version`、`go env *`、`go list *`、`go test *`、`go build *`、`go vet *`、`go fmt *`、`golangci-lint *`、`gofmt -l`（限工作区路径） | `go get`、`go generate`、`go run` 及其附加参数 | `go install` 及其附加参数 |
| Node / TS | `npm`/`pnpm`/`yarn`/`bun` 的 `--version`（含 `npm -v`）、`test *`、`run *`（及 `yarn build/lint/typecheck *`）、`deno --version`、`deno test/check/lint/fmt *`、`tsc *`、`vite *`、`vitest *`、`jest *`、`eslint *`、`prettier *`、`biome *` | `npm install`、`npm ci`、`pnpm install`、`pnpm add`、`yarn install`、`yarn add`、`bun install`、`bun add` 及其附加参数 | `npm publish` 及其附加参数 |
| Python | `pytest *`、`ruff *`、`mypy *`、`uv --version`、`uv run pytest/ruff/mypy *`、`poetry --version`、`poetry run pytest/ruff/mypy *` | `pip install`、`uv sync`、`uv add`、`poetry install`、`poetry add` 及其附加参数 | — |
| Rust | `rustc --version`、`cargo --version`、`cargo check/test/build/clippy/fmt/doc *` | `cargo add`、`cargo update` 及其附加参数 | `cargo install`、`cargo publish` 及其附加参数 |
| Java / Kotlin | `java -version`、`javac -version`、`mvn --version/test/compile/verify *`、`gradle --version/test/check/build *` | `mvn install` 及其附加参数 | `mvn deploy`、`gradle publish` 及其附加参数 |
| C / C++ / Make | `cmake --version`、`cmake --build *`、`ctest *`、`ninja *`、`make --version` | — | `cmake --install` 及其附加参数 |
| .NET / C# | `dotnet --version`、`dotnet test/build/format *` | `dotnet add`、`dotnet restore` 及其附加参数 | `dotnet nuget push` 及其附加参数 |
| Swift / Dart / Flutter / PHP / Ruby | `swift --version/test/build *`、`dart --version/test/analyze/format *`、`flutter --version/test/build/analyze *`、`phpunit *`、`bundle exec rspec *` | `swift package update`、`dart pub get`、`flutter pub get`、`composer install`、`bundle install` 及其附加参数 | — |
| 容器 / 云只读 | `docker --version`、`docker ps *`、`docker images *`、`kubectl version --client` | — | — |
| 可逆本地操作与其他合法调用（如 `git add`、`git commit`、`git switch`、`go mod tidy`） | `development`：首次询问，可记住；`trusted`：自动 | — | — |

- **数据驱动预设。** 上表以声明式默认规则表（`builtinAutoAllowPresets`）内置在 `policy.go` 中，与用户自定义规则共用同一套匹配引擎，不按语言散落手写分支。
- **预设范围。** `development` / `trusted` 模式下，L3 预设放宽为常用开发命令通配模式（例如 `go test -v ./...` 现已命中 `go test *` 自动放行）；仍保持必要的边界收窄：`git branch` 与 `git branch --show-current` 精确匹配（避免放行 `git branch -D`），`uv run` / `poetry run` 仅放行 `pytest`/`ruff`/`mypy` 子命令（避免绕过 L1 或调用禁止解释器），`gofmt -l` 限于工作区路径。所有显式路径参数仍需通过沙箱路径与黑名单校验。Windows 下 `npm`/`pnpm`/`yarn`/`tsc` 等通过 Node CLI 直桥启动，其余受信 `.cmd`/`.bat` 包装脚本在 `development` / `trusted` 模式下经安全回退执行。
- **规则语法。** 本地规则按空白分项，与实际程序名和参数数组逐项比较。仅末尾独立的 `*` 表示零个或多个完整参数。`go test *` 可匹配 `go test ./...`，不会匹配 `go testdata`。配置规则适用于目标工作区内通过校验的目录。严格模式下通配规则只能收紧权限。带空格的单个参数可通过弹窗按原始数组保存。
- **额外选项。** 对无法判定实际子命令的前置选项（如 `git -c`、`-C`），以及识别出的切换配置、工作目录或执行程序的选项，按每次确认处理。通配符会扩大授权范围，优先使用预设和精确规则。匹配只检查直接调用，无法识别项目代码内部发生的网络访问或写入。

## 4. 审批与撤销

Viva 展示调用来源、工作区、相对目录、真实程序路径、逐项转义的完整参数和倒计时。服务器保存不可变请求，界面只回传一次性审批 ID 和选择。等待时不占执行槽位，审批超时、取消或重复答复均不能启动进程。 只有请求仍有效且启动复核通过，才能保存可复用授权。

| 本地用户选择 | 后续行为 |
| --- | --- |
| 拒绝 | 当前请求结束，不新增规则 |
| 仅允许本次 | 使用一次，默认选择，不保留授权 |
| 本会话允许相同命令 | 仅在当前已认证有状态会话（含有效 `Mcp-Session-Id` / SSE / `stdio`）内复用，断开或重启即失效。无状态 HTTP 或无法可靠识别会话时隐藏此项 |
| 此工作区始终允许相同命令 | 本地用户明确保存后，在该工作区跨会话生效。可在工作区页查看和撤销 |

可复用授权只用于原本允许记住的请求。按调用者、工作区 ID 与真实根、规范目录、程序身份和完整参数数组精确绑定，不能从一次确认推导出前缀授权。共享静态令牌的持有者属于同一身份，保存时提示影响范围。程序或根目录被替换、模式变更、凭据轮换时使关联授权失效。

会话授权只放内存。长期授权只存于工作区之外的本地用户配置，不保存令牌或命令输出。无法确认参数适合持久保存时，隐藏长期授权选项。保存失败时提示用户，禁止显示为已记住。撤销立即阻止后续复用，下一次按当前规则重新决策。已在运行的命令可在 GUI 中停止。切换只读或停止实例同时撤销待审批和会话授权。

无界面 CLI 直接执行获准调用，需询问时立即返回 `ERR_APPROVAL_REQUIRED`。审批队列或运行槽位已满时返回 `ERR_EXEC_BUSY`。不排队重试。

## 5. 运行和回收

**启动环境。** 从空环境构造子进程所需变量。使用受控工具目录（`exec.use_default_tool_dirs: true` 时在 `development` / `trusted` 模式下自动吸收宿主 `PATH` 中已存在的绝对目录并剔除相对路径、当前目录、临时目录和工作区目录，显式 `exec.tool_dirs` 高优先级排在默认目录之前；`exec.use_default_tool_dirs: false` 时仅使用显式 `exec.tool_dirs`；`exec.allow_workspace_bins: true` 且非 `restricted` 模式时允许解析工作区标准依赖工具目录）、独立的用户目录（`HOME` / `USERPROFILE`）和临时目录，按平台补齐必要系统变量。Go 预设使用 [本机工具链](https://go.dev/doc/toolchain)（`GOTOOLCHAIN=local`），避免自动切换版本；同时允许按只读缓存策略复用宿主机已存在的本地 `GOCACHE`、`GOMODCACHE` 与 `GOROOT` 目录（并将其绝对路径纳入输出脱敏列表），避免每次执行都冷编译标准库或重复下载依赖。仍严格禁止直接继承宿主原始 `PATH`、用户配置、代理、凭据、工具链注入选项和服务句柄。对参数中的显式路径检查越界和黑名单，对参数值执行敏感内容检查。除 Tier 4 的 Windows 受控安全 `.cmd`/`.bat` 回退（前置元字符防火墙）外，无法确认安全时拒绝，禁止把参数交给 Shell 重新解释。

**进程生命周期。** 正常退出、超时、客户端取消、切换只读和停止服务都进入同一个清理流程。收紧权限时阻止新启动并取消在途命令，界面在清理完成前显示“正在停止”。已产生的文件修改或网络请求无法回滚。

- Unix 为每次执行建立独立进程组。取消时终止组内进程，宽限期后强制结束仍在组内的进程。主动脱离该组的进程需要系统隔离来限制。
- Windows 在程序开始运行前将其加入独立的 [Job Object](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)，关闭时终止关联进程。建立或绑定失败时不得继续运行。
- 两个平台都要等待主进程退出，清理仍受管控的后代，并限制等待输出管道关闭的时间。进程清理完成后释放槽位。[仅终止主进程](https://pkg.go.dev/os#Process.Kill)无法保证后代退出。回收无法确认时报告清理失败，暂停本实例的新命令并提示操作者检查，不能宣称全部进程已结束。

## 6. 输出、错误与审计

同时读取 stdout 和 stderr，合用一份字节预算，运行时不向 Agent 推送片段。只有在两路输出完整、有效且通过脱敏检查后才返回正文。按不可逆模式处理凭据，并隐藏宿主绝对路径。输出中的文字只作为工具数据展示。

- 任一路超出合计预算，丢弃两路已缓存正文，继续排空管道但不再积累数据。仅返回执行状态和 `output_omitted: true`。禁止在截短的凭据或私钥片段上做脱敏后回传。
- 对非文本、读取不完整、超时、取消、清理失败、脱敏失败或脱敏后再次超限采用相同的正文省略策略。不得回显原始参数、系统错误或未处理的 stderr。
- 两路输出可能含有拆分、编码或未知格式的敏感值。DLP 只能降低泄露风险，执行环境本身必须限制敏感数据的可见范围。

正常结束时返回 `workspace`、`command`、`cwd`、`exit_code`、`duration_ms`、`output_omitted`，以及允许返回的 `stdout` 和 `stderr`。非零退出在 MCP 层以 `CallToolResult{IsError: true}` 返回上述结构化 JSON（保留实际退出码与脱敏输出，不升级为 JSON-RPC 协议错误）。清理失败优先返回 `ERR_EXEC_CLEANUP`，原始终止原因保留在审计中。未取得退出码时省略该字段。输出被省略不意味着命令未执行，禁止自动重试。

| 情况 | 错误码 |
| --- | --- |
| 执行功能关闭、执行权限不足、只读限制 | `ERR_FEATURE_DISABLED`、`ERR_INSUFFICIENT_SCOPE`、`ERR_READONLY_MODE` |
| 参数非法、程序不可用、规则或用户拒绝 | `ERR_INVALID_PARAMS`、`ERR_EXEC_NOT_FOUND`、`ERR_EXEC_DENIED` |
| 无审批界面、审批过期、容量已满 | `ERR_APPROVAL_REQUIRED`、`ERR_APPROVAL_TIMEOUT`、`ERR_EXEC_BUSY` |
| 启动失败、执行超时、回收无法确认、任务不存在或已过期 | `ERR_EXEC_START`、`ERR_TIMEOUT`、`ERR_EXEC_CLEANUP`、`ERR_JOB_NOT_FOUND` |

异步后台任务在 `status: "running"` 期间同样遵循上述不推送片段约束，仅返回状态、已耗时与已读字节统计（`output_bytes_read`、`output_omitted`），待进程进入终态后一次性返回完整脱敏的 `stdout` 和 `stderr`。

沿用[统一审计](./02-security-and-dlp.md)，每次调用只记录一次终态。补充已解析的程序名、生效模式、决定来源、审批范围、退出码、输出省略与清理状态。授权的保存和撤销另记管理事件。原始参数和输出不入日志。请求已取消时仍记录结果，不再发送响应。

## 7. 模块边界

命令执行集中在 `internal/command`，内部按职责分文件。工具入口只交付已验证身份和请求，接收可返回的安全结果。命令模块不依赖 MCP SDK 或 Viva。

| 职责 | 放置位置 |
| --- | --- |
| 权限与规则匹配 | `policy.go`，加载时按工作区整理规则，统一判断预设和可复用授权 |
| 调度、审批与取消 | `executor.go`，复用同一审批接口。GUI 提供交互，CLI 无审批端 |
| 异步任务状态与回收 | `jobs.go`，管理后台任务归属校验、状态轮询、取消与有界保留淘汰 |
| 进程创建与回收 | `process_windows.go` 和带 Unix 构建约束的 `process_unix.go`，封装平台差异 |
| 输出收集 | `output.go`，限制内存并调用已有 DLP |

复用现有配置加载、路径检查、权限状态和审计。实现顺序为规则与拒绝路径、平台运行与输出、MCP 与 Viva 接入。各阶段按[命令验收场景](./06-design-review.md)检查。
