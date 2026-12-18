# 05 · Viva 桌面、配置与交付

[设计索引](./README.md) · [架构](./01-architecture.md) · [工具权限](./04-mcp-gateway-and-tools.md) · [验收清单](./06-design-review.md)

本篇集中定义目标默认值。示例只说明设计。仓库现有配置样例尚未同步这些变更，实施时需特别对照脱敏模式、图片授权和黑名单。

## 1. 默认值与来源

优先级从高到低为显式 CLI 参数、`RCM_` 环境变量、指定的 YAML 或 JSON 文件、内置默认值。只覆盖显式设置的字段。重复的 `--root` 组成完整的根列表，替代较低优先级的工作区列表，禁止隐式合并扩大授权范围。布尔项区分未设置和显式关闭。

| 设置 | 默认值 | 行为 |
| --- | --- | --- |
| `workspaces` | 空 | 未添加至少一个已启用（`enabled != false`）的根目录时禁止启动服务。GUI 可以打开设置页 |
| `server.transport` | `streamable_http` | `/mcp` 提供 Streamable HTTP，`legacy_sse` 使用 `/sse`，`http_dual` 同时提供两者，`stdio` 仅供 CLI |
| `server.json_response` | `true` | Streamable HTTP 的 `POST /mcp` 默认直接返回 `application/json`，避免公网反代/隧道高并发下 SSE 断流；设为 `false` 可切回 SSE 流式响应 |
| `server.listen` | `127.0.0.1:18080` | 无有效凭据时禁止监听，唯一例外见[入口鉴权](./02-security-and-dlp.md) |
| `server.auth.allow_local_no_auth` | `false` | 仅供本机调试。显式指定的凭据引用解析失败时不能退回免鉴权 |
| `server.readonly`、工作区 `read_only` | `false` | 任一只读限制均生效，临时开关只能进一步收紧 |
| `server.http_security.allowed_origins` | 空 | 拒绝携带 Origin 的请求。Host 默认只接受明确的本机监听地址，远程部署需要配置允许的主机名 |
| `security.blacklist.extra_patterns`、工作区 `extra_blacklist` | 空 | 只追加，不提供默认规则例外 |
| `dlp.mode` | `reversible` | 默认支持在局部文件编辑中原位保留已保护行，避免打断正常编码；可选 `strict` 统一输出规则标记 |
| `editing.hashline_enabled` | `false` | 默认精确替换。开启后使用行锚点，两者都要求版本 |
| 工作区 `image_read_enabled`、`allow_delete` | `image_read_enabled` 默认 `true`，`allow_delete` 默认 `false` | 可按工作区单独关闭读图或开启删文件。首版不支持递归删除 |
| `exec.enabled`、工作区 `exec_enabled` | 均为 `false` | 两处都启用才检查命令规则。任何只读状态都禁止命令执行 |
| `exec.allow_static_token`、`exec.allow_stdio` | 均为 `false` | 分别控制预共享令牌和本地 stdio 的执行权。OAuth 只认独立的 `mcp:exec`，免鉴权请求永远无权执行 |
| `exec.mode`、工作区 `exec_mode` | 全局 `restricted`，工作区默认继承 | 严格、开发、信任三种模式。只有启用执行权限后才生效 |
| `exec.use_default_tool_dirs` | `true` | 开启后在 `development` / `trusted` 模式下自动吸收宿主 `PATH` 中已存在的绝对目录（剔除相对路径、当前目录、临时目录与工作区目录），显式 `exec.tool_dirs` 优先；设为 `false` 时仅使用 `exec.tool_dirs` |
| `exec.allow_workspace_bins` | `true` | 仅在 `development` / `trusted` 模式下允许解析工作区标准依赖工具目录（`node_modules/.bin`、`.venv/Scripts`、`.venv/bin`、`venv/Scripts`、`venv/bin`、`vendor/bin`）；外部受信目录优先且防符号链接别名劫持，`restricted` 模式始终禁用 |
| `exec.allow`、`exec.ask`、`exec.deny` | 空 | 显式规则用于补充或收紧模式预设，工作区可单独配置 |
| `upstreams` | 空 | 新增上游默认停用，工具授权列表默认空；`allow_binary_output` 默认 `true`（允许图片/音频等二进制回传，可按上游设为 `false` 关闭） |
| `audit.stderr`、`audit.file` | `true`、空（CLI 未指定时默认写入 `<logsDir>/audit.jsonl`） | 至少保留一个主输出，审计文件按日滚动；在类 Unix 系统 `/usr/bin` 等只读安装目录下默认数据目录自动回退至 `<UserConfigDir>/remote-coding-mcp` |
| `audit.default_query_limit` | `5000` | 单次查询未指定条数时的默认上限，必须为正整数 |

常用入口包括 `--config`、`--transport`、`--listen`、`--root`、`--readonly`、`--json-response`、`--stateless-http`、`--hashline`、`--allow-local-no-auth`。环境变量可用 `RCM_LISTEN`、`RCM_READONLY`、`RCM_JSON_RESPONSE`、`RCM_STATELESS_HTTP`、`RCM_HASHLINE` 等。未知字段、重复 ID、无效规则或不安全的监听组合均拒绝生效并指出配置项，错误中不得包含凭据值。

### 最小配置示例

下面的实例启动本机 HTTP 服务，启用 Hashline 和只读保护。目录需存在，令牌从环境变量读取。GUI 可以将同一项保存为系统凭据引用。

```yaml
version: 1
server:
  readonly: true
  auth:
    bearer_token_ref: "env://RCM_BEARER_TOKEN"
workspaces:
  - id: app
    path: "D:/project/my-app"
editing:
  hashline_enabled: true
```

### 可选扩展

需要组织内凭据规则或另一个 MCP 时，在同一配置顶层增加相应部分。下面的正则只遮盖括号内的示例编号。上游示例假定已安装的工具名为 `status`，实际名称以用户审核的目录为准。

```yaml
dlp:
  custom_value_rules:
    - name: internal_id
      regex: 'CORP-([A-Z0-9]{16})'
upstreams:
  - id: git
    enabled: false
    workspaces: [app]
    transport: stdio
    command: "D:/tools/git-mcp.exe"
    allow_tools: [status]
    tool_access:
      status: read
```

工作区、上游和一般规则变更先验证再保存，重启当前实例后应用。弹窗授予的命令权限和主动撤销立即生效。界面将未生效的变更标为“待重启”。如需立即停止访问，可先停止实例。GUI 标出被 CLI 或环境变量覆盖的字段，保存时保留引用，不把已解析凭据写回配置。网络上游改用固定 `url` 和独立凭据引用，无需本地命令。

### 开发工作区示例

下例适合在已确认可信或已隔离的本地开发环境中用 stdio 运行。命令执行需要同时开启实例、调用入口和工作区权限。示例显式选择 `development`，因此常见的测试、构建和检查无需逐条登记。实际配置请使用自己的项目目录和受信工具安装目录。

```yaml
version: 1
server:
  transport: stdio
exec:
  enabled: true
  allow_stdio: true
  mode: development
  use_default_tool_dirs: true
  allow_workspace_bins: true
  tool_dirs:
    - "C:/Program Files/Go/bin"
    - "C:/Program Files/Git/cmd"
  allow: ["go run ./cmd/tool"]
  ask: ["git switch *"]
  deny: ["git push *"]
  default_timeout_sec: 60
workspaces:
  - id: app
    path: "D:/project/my-app"
    exec_enabled: true
  - id: review
    path: "D:/project/review"
    exec_enabled: true
    exec_mode: restricted
    exec_allow: ["git status"]
```

在 `app` 中，`go test ./...` 与 `go test -v ./...` 均命中内置 L3 预设 `go test *` 自动放行；`go run ./cmd/tool` 命中补充允许规则（覆盖 L2 确认）。`git switch main` 需要人工确认，无界面 CLI 立即返回 `ERR_APPROVAL_REQUIRED`。`git push` 被拒绝。在 `review` 中，只有 `git status` 获准，其他请求一律拒绝（且 `restricted` 模式下不启用工作区本地依赖目录与 `.cmd`/`.bat` 回退）。

- **选择执行范围。** `exec.mode` 是已启用工作区的默认模式，可取 `restricted`、`development`、`trusted`。工作区可以用 `exec_mode` 单独指定。显式选择开发或信任模式前，先确认[项目代码的运行权限](./07-command-execution.md)。
- **追加规则。** 全局规则使用 `exec.allow`、`exec.ask`、`exec.deny`。工作区使用 `exec_allow`、`exec_ask`、`exec_deny`。全局和工作区的禁止、询问规则都生效。严格模式必须先有工作区的精确允许或询问规则，全局规则只能收紧授权。冲突按[第 07 篇](./07-command-execution.md)的优先级处理。
- **切换入口。** 使用 GUI 或远程 HTTP 时仍需单独授予执行权。OAuth 需要 `mcp:exec`。使用预共享令牌时，应确认所有持有者均可执行后再设置 `exec.allow_static_token`。本机免鉴权连接始终不可执行。
- **发现工具。** `exec.use_default_tool_dirs`（默认 `true`）在 `development` / `trusted` 模式下自动吸收宿主 `PATH` 中已存在的绝对目录（剔除相对路径、当前目录、临时目录与工作区目录），显式配置的 `exec.tool_dirs` 作为高优先级追加目录排在其前；设为 `false` 时仅信任 `exec.tool_dirs`。`exec.allow_workspace_bins`（默认 `true`）仅在 `development` / `trusted` 模式下允许解析工作区标准依赖工具目录（`node_modules/.bin`、`.venv/Scripts`、`.venv/bin`、`venv/Scripts`、`venv/bin`、`vendor/bin`），外部受信目录优先且带符号链接归一化基名防劫持校验（`restricted` 模式始终禁用）。GUI 的工作区/命令执行设置页已暴露这两个开关。未知模式、非法规则和无效超时在启动前报错。配置和长期授权都保存在工作区以外。

## 2. 资源预算

下表为首版建议起点，后续根据[性能验证](./06-design-review.md)调整。文件上限同时用于读取、搜索单个文件、局部编辑及生成的候选文件。所有体积限制均在分配大块内存之前预检，并在实际读取过程中执行。

| 对象 | 初始值 | 到达上限时 |
| --- | --- | --- |
| 文本文件 `security.max_file_bytes` | 2 MiB | 直接操作返回超限，搜索跳过并汇总 |
| 读取分页 | 默认 200 行，最多 1,000 行，正文最多 256 KiB | 返回完整可见行和下一页位置，单行过长则明确报错 |
| 搜索 | 每实例最多 4 个文件并行扫描，每次 100 条或 256 KiB | 命中任一上限停止调度，返回截断标志。客户端取消时释放任务 |
| 图片 | 输入 15 MiB、3,600 万像素；`read_image` 默认最长边 1,600 像素、编码后最多 1.5 MiB；`write_image` 校验 Base64 解码后不超过 15 MiB 与 3,600 万像素 | 每实例同时解码一张（读写共用解码互斥锁），先限体积与像素再解码，无法满足限制时拒绝 |
| 每个上游 | 最多 4 个在途调用，单次 120 秒，响应最多 8 MiB | 拒绝超出容量的请求，超时取消，超限响应整份拒绝 |
| 命令参数 | 最多 64 项，每项最多 4 KiB，按 UTF-8 字节计 | 校验失败直接拒绝，不截断参数 |
| `exec.max_pending_approvals`、`exec.approval_timeout_sec` | 每实例 3 个待审批，等待 60 秒 | 队列满即拒绝，超时撤销，不占执行槽位 |
| `exec.max_concurrent` | 每实例 4 个执行槽位 | 与搜索、上游分别计数，容量满即拒绝 |
| `exec.default_timeout_sec`、`exec.max_timeout_sec` | 默认 120 秒，硬上限 180 秒 | 从启动计时。超时取消并清理，终止宽限期 2 秒 |
| `exec.max_output_bytes` | 每次 262,144 字节（256 KiB） | stdout 与 stderr 合计，超限后省略两路正文并继续排空 |

## 3. 桌面操作

首次启动打开工作区页，引导用户选择目录、查看暴露范围和确认连接方式。服务在用户点击启动前保持停止。所有安全判断由共享核心完成。

| 页面 | 用户可以做什么 |
| --- | --- |
| 总览 | 查看本实例的地址、传输方式、有效只读状态、在途操作和上游状态。启动、停止、切换临时只读、轮换令牌、复制使用凭据引用的连接说明 |
| 工作区 | 增删根、按需启用/停用工作区、设置只读和图片或删除权限、追加黑名单、测试相对路径。选择执行模式，查看规则来源、会话授权与长期授权，按条撤销或清空会话授权 |
| 隐私 | 选择模式、维护自定义规则，用内存样本预览脱敏效果和命中规则。样本和原文不进入日志 |
| 外部 MCP | 明确显示上游绑定的工作区作用域（所有项目或指定项目多选）、实际系统权限提示、已批准的工具及其读写属性。支持服务未启动时手动预连接并弹窗审核工具，先审核再启用，失败可单独重连 |
| 审计 | 按工具、来源、结果和规则筛选已净化事件，导出与主审计一致的字段 |

**命令审批。** 弹窗默认只批准本次。对允许记住的请求，可选本会话或当前工作区长期允许相同调用。显示调用方、工作区、程序、逐项参数和授权范围。明确要求每次确认的请求只展示本次允许和拒绝。撤销授权后界面显示下一次调用适用的规则。

**托盘与只读。** 只有成功创建托盘图标后，关闭窗口才可隐藏并继续服务。没有托盘时提供明确的退出路径。切换只读只影响 GUI 启动的实例。撤销待审批请求和会话授权，取消正在运行的命令，清理结束前显示在途数量。已提交的更改无法回滚，已转发的外部操作仍可能完成。关闭临时只读不会解除配置中的只读限制。

**凭据与界面响应。** GUI 初次配置可生成随机令牌并存入系统凭据库，配置仅保存 `secret://` 引用。CLI 可使用 `env://`。明确缺失时才引导创建，存储不可用、锁定或读取失败时提示重试，禁止静默轮换或降级为明文。凭据访问、网络与文件操作离开绘制回调执行，后台只向界面投递状态变化。参见 Viva 的 [系统凭据](https://pkg.go.dev/github.com/vivaui/viva@v0.7.0/app#StoreSecret)、[事件投递](https://pkg.go.dev/github.com/vivaui/viva@v0.7.0/app#Application.Delivery) 和[托盘支持](https://pkg.go.dev/github.com/vivaui/viva@v0.7.0/app#ErrNoStatusArea)。

## 4. 交付顺序

1. **只读工作区**。先跑通配置、沙箱、脱敏、审计和 stdio 读取搜索，验证敏感路径与分页行为。
2. **本地编辑**。接入创建、精确替换、Hashline、移动和受控删除，验证并发冲突、原位保留和格式保真。
3. **远程入口与转发**。补齐 HTTP、Legacy SSE、凭据管理和上游授权，验证异常隔离与只读切换。
4. **Viva 与图片**。复用已有核心接入窗口、托盘和图片授权。完成无窗口交互测试，并在目标桌面实际验证凭据、托盘与文件替换行为。
5. **可选命令执行**。按[执行设计](./07-command-execution.md)接入工具。验证三种模式、重复测试、审批记忆与撤销。

每一步的完成条件见[第 06 篇](./06-design-review.md)。未通过对应检查的能力不对外启用。
