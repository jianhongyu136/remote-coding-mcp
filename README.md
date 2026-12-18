# Remote Coding MCP

**简体中文** | [English](./README.en.md)

**本地优先、零信任边界、安全可控的开源 MCP（Model Context Protocol）编码服务与工具网关。**

Remote Coding MCP 让本地或云端 AI Agent（如 Gemini、Claude、Cursor、VS Code、Cline 等）能够通过统一且受控的 MCP 入口，安全地浏览、搜索、编辑指定本地代码仓库，在人工审批下执行开发命令，并按需转发外部 MCP 工具与可复用 Skills。

项目同时提供基于 [Viva](https://github.com/vivaui/viva) 构建的**原生 GPU 桌面客户端（GUI）**与零图形依赖的**无界面命令行（CLI）**两种运行形态，底层共享同一套运行时、路径沙箱、DLP 脱敏引擎与审计链路。

- **语言与运行环境**：Go 1.26+ · Windows / macOS / Linux（单二进制交付，无 WebView / Electron 运行时负担）
- **协议兼容**：MCP `>= 2025-11-25`（自动兼容 `2025-11-25` 有状态与 `2026-07-28` 无状态 HTTP）
- **安全机制**：OAuth 2.1 本地审批 · 路径沙箱 · 整文件 DLP 脱敏 · ETag/Hashline 防误改 · 命令人工审批 · JSONL 审计日志
- **公网接入**：开箱支持反向代理与 Cloudflare Tunnel（👉 [Cloudflare 临时隧道公网接入图文教程](./docs/usage-cloudflare-quick-tunnel.md)）

---

## 界面预览

桌面端支持亮/暗双主题、简体中文 / English 切换、系统托盘驻留、未保存配置操作坞与一键临时只读保护：

| 总览（运行状态与公网端点） | 鉴权与 OAuth2（隧道公网配置与一键复制） |
| --- | --- |
| ![总览界面](./docs/images/gui-overview.png) | ![鉴权与 OAuth2 界面](./docs/images/gui-auth-oauth.png) |

| 工作区管理（目录沙箱与细粒度权限） | 审计日志（调用追踪与 DLP 拦截详情） |
| --- | --- |
| ![工作区管理界面](./docs/images/gui-workspaces.png) | ![审计日志界面](./docs/images/gui-audit.png) |

---

## 为什么选择 Remote Coding MCP

直接给远端 AI 开放本机文件系统或任意 Shell 存在凭据泄露、越权读写和并发覆写风险。Remote Coding MCP 在 AI 与本地代码库之间建立了一层透明、可审计、可随时一键熔断的安全闸门：

| 痛点 | Remote Coding MCP 的做法 |
| --- | --- |
| 担心 `.env`、私钥、Token 被模型读走 | 内置不可绕过的敏感文件黑名单 + **整文件 DLP 脱敏引擎**（`strict` / `reversible`），所有文本读取、搜索和外部工具入出参先脱敏再返回 |
| 担心远端客户端越界访问整块硬盘 | 仅暴露显式注册的工作区别名与相对路径，禁止卷根、父子目录重叠、路径穿越与越界符号链接 |
| 担心公网暴露 MCP 缺乏可靠鉴权 | **内置 OAuth 2.1 授权服务器**（PKCE S256 + RFC 9728/8414/7591 + 本机一次性审批码同意页），并支持外部 IdP 与系统凭据库静态 Bearer 令牌 |
| 担心 AI 盲目覆盖未同步的本地改动 | 正文改写操作（`edit_file`、`write_file` 覆盖）强制校验当前文件 SHA-256 `expected_etag`，采用同目录临时文件原子替换，并可选 **Hashline** 行锚点批量编辑 |
| 担心 AI 偷偷执行危险命令 | `run_command` 仅允许裸程序名、封禁 Shell/解释器，按策略引擎分级判定，敏感命令在桌面端弹出人工审批窗口 |
| 突发异常想立刻止血 | GUI 左侧栏一键「**开启临时只读**」，立即拒绝所有新写入并终止运行中命令进程树，不破坏原有配置文件 |

---

## 核心特性

- **标准 MCP `>= 2025-11-25` 传输与协议路由**
  - 支持 `streamable_http`（`/mcp`）、`legacy_sse`（`/sse`）、`http_dual`（双端点）及 `stdio`（仅 CLI）。
  - 自动识别 `Mcp-Protocol-Version` 请求头或 `?mcpVer=` 查询参数，默认拒绝低于 `2025-11-25` 的旧协议，并自动将 `2025-11-25`（有状态会话）与 `2026-07-28`（无状态 HTTP）分流至对应处理链。
- **OAuth 2.0 / 2.1 与静态 Bearer 双模鉴权**
  - **内置 OAuth 2.1 授权服务器**：完整实现 RFC 9728 受保护资源元数据、RFC 8414 发现、ES256 JWKS、RFC 7591 动态客户端注册（DCR）、Client ID Metadata Document、强制 PKCE S256、RFC 8707 `resource` 绑定、RFC 9207 `iss`、Refresh Token 轮换、Client Credentials 机器授权与 RFC 7009 撤销。
  - **本地审批与最小权限**：浏览器授权同意页需输入本机一次性审批码（或当前 Bearer 令牌）方可放行，并支持当场勾选/取消 `mcp:write` 写权限；内置签名密钥与 Refresh Token 哈希持久化保存（重启免重新授权），点击「撤销全部 OAuth 会话」可立即使所有已签发令牌失效。
  - **外部 IdP 与静态 Bearer 令牌**：支持第三方 OAuth2/OIDC（离线 JWKS + RFC 7662 自省）；静态 Bearer 明文仅存于操作系统凭据库（`secret://...`）或环境变量（`env://...`），`config.yaml` 永不写入明文密钥。
- **开箱即用的反代与 Cloudflare Tunnel 支持**
  - 配置 `server.http_security.public_url` 即可自动放行对应公网域名 `Host`，将 OAuth 发现元数据、挑战头与客户端配置 JSON 统一输出为公网 HTTPS 地址，同时保持严格的 Host/Origin 白名单防护。
- **工作区路径沙箱、整文件 DLP 脱敏与图片安全缩放**
  - 仅暴露显式配置的工作区别名与相对路径，内置不可绕过的敏感文件黑名单（如 `.env`、私钥、凭据目录等）；支持 `strict` 与 `reversible` 脱敏模式及自定义字段/Go RE2 正则规则。
  - 图片读取默认开启，自动限像素、降采样并剥离 EXIF 等元数据。可按工作区设置 `image_read_enabled: false` 关闭。
- **防并发误改的安全编辑（ETag + Hashline）**
  - 正文改写操作（`edit_file` 与 `write_file` 覆盖模式）强制校验文件当前 `expected_etag`（SHA-256），采用同目录临时文件原子替换写入，支持标准精确替换与可选 **Hashline** 行锚点批量编辑。
- **受控命令执行（`run_command`）与桌面人工审批**
  - 仅允许裸程序名，强制封禁 Shell 与通用脚本解释器，支持 `restricted` / `development` / `trusted` 分级策略；默认开启 `use_default_tool_dirs` 与 `allow_workspace_bins`（在 `development` / `trusted` 模式下解析工作区标准依赖工具目录，且外部受信目录优先并防符号链接别名劫持），GUI 设置页已提供对应开关。Windows 支持 Node CLI 直桥（`npm`/`npx`/`corepack`/`pnpm`/`yarn`/`tsc` 等直接经受控 `node.exe` 启动）与带元字符防火墙的安全 `.cmd`/`.bat` 回退。需确认的命令弹出桌面审批窗，支持「允许本次」「本会话记住」或「工作区记住（持久化至 `auths/exec-grants.json`）」。
- **外部 MCP 聚合网关与 Skills 技能管理**
  - 可将本地 `stdio` 或远端 HTTP/SSE MCP 服务器聚合到统一入口，绑定所有已启用项目（`["*"]`）或指定多个工作区，统一经过 DLP 过滤。桌面端新增上游默认停用。启动主服务前可直接点击「管理工具」预连接并审核工具，再启用上游。
  - 支持全局与工作区 `SKILL.md` 渐进式披露（`list_skills` / `get_skill` 与 MCP Prompts）；工作区技能需经 SHA-256 内容哈希人工审批，变更自动暂停。

---

## 典型使用场景

1. **云端 AI 客户端安全访问本机代码库**：在本地运行桌面端或 CLI，配合 Cloudflare Tunnel（临时或正式隧道）与内置 OAuth 2.1，让 Gemini 网页端等云端模型直接审查、修改本地项目。
2. **多 IDE / Agent 统一安全网关**：将本地多个代码仓库、只读文档库及外部 MCP 工具收口到单一 MCP 端点，统一实施 DLP 脱敏与审计留痕。
3. **本机零网络 `stdio` 接入**：使用无界面 CLI 的 `--transport stdio` 模式，为本地 AI 客户端提供带沙箱和脱敏保护的文件与编辑工具集。

---

## 快速开始

### 1. 环境要求

- Go **1.26+**（当前模块声明 `go 1.26.0`）
- Windows / macOS / Linux（桌面 GUI 基于 [Viva](https://github.com/vivaui/viva)）

### 2. 编译

#### Windows（PowerShell）

```powershell
# 编译无界面 CLI（纯标准与服务端依赖，不含 GUI）
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp.exe ./cmd/remote-coding-mcp

# 编译桌面 GUI（必须加 -H=windowsgui，否则运行时会弹出空白命令行黑框）
go build -trimpath -ldflags="-s -w -H=windowsgui" -o bin/remote-coding-mcp-gui.exe ./cmd/remote-coding-mcp-gui
```

> **提示**：
> - Windows 上如果省略 `-H=windowsgui`，Go 默认以控制台子系统（`CONSOLE`）构建可执行文件，双击或启动 GUI 时会附带弹出一个空白命令行窗口。
> - 仅在本地排查崩溃或查看 `stderr` 原始日志时，可临时去掉 `-H=windowsgui` 构建调试版。
> - 构建时可通过 `-ldflags` 注入版本元数据（Release 工作流已自动注入）：`-X github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo.Version=v0.1.0 -X github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo.Commit=<sha> -X github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo.BuildTime=<rfc3339>`；未注入时默认显示 `dev` 并自动回退 Go VCS 提交信息。可通过 `--version` / `-v`（CLI 另支持 `version` 子命令）或在 GUI 侧边栏底部与「高级设置与资源预算」页查看。

#### Linux / macOS

```bash
# 编译无界面 CLI
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp ./cmd/remote-coding-mcp

# 编译桌面 GUI
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp-gui ./cmd/remote-coding-mcp-gui
```

### 3. 方式一：使用桌面 GUI（推荐）

直接运行 `bin/remote-coding-mcp-gui.exe`（默认读写可执行文件同目录的 `config.yaml`）：

1. 在「**工作区**」页添加至少一个本地项目目录，按需开启只读、删除、图片读取或命令执行权限。
2. 在「**鉴权与 OAuth2**」页：
   - 点击「创建随机令牌」或输入自定义密钥写入系统凭据库；
   - 如需接入支持 OAuth 2.1 的客户端（如 Gemini 网页端），开启「**启用 OAuth2**」；
   - 点击「保存配置」（`Ctrl+S`）。
3. 点击左侧底部「**启动服务**」。
4. 在「**总览**」或「**鉴权与 OAuth2**」页点击「**复制 MCP 配置**」，直接粘贴到 Cursor / Claude / VS Code / Cline 等第三方客户端即可。

### 4. 方式二：使用无界面 CLI

#### HTTP（Streamable HTTP / OAuth2 / Bearer）模式

```powershell
$env:RCM_BEARER_TOKEN = "replace-with-your-strong-secret-token"
.\bin\remote-coding-mcp.exe `
  --transport http_dual `
  --listen 127.0.0.1:18080 `
  --root app=D:\project\my-app `
  --bearer-token-ref env://RCM_BEARER_TOKEN `
  --oauth-mode builtin
```

仅使用内置 OAuth 时可省略 Bearer 令牌配置。CLI 会在本机交互终端显示授权同意页所需的审批码。无终端运行且需要交互授权时，请设置 `--bearer-token-ref` 或使用桌面端。

或使用配置文件（参考 [configs/config.example.yaml](./configs/config.example.yaml)）：

```powershell
.\bin\remote-coding-mcp.exe --config .\configs\config.example.yaml
```

#### 本地 `stdio` 模式（仅 CLI 支持）

```bash
./bin/remote-coding-mcp --transport stdio --root app=/path/to/my-app
```

> `stdio` 模式下标准输出仅用于 MCP JSON-RPC 协议帧，审计日志默认输出至 `stderr` 或 `--audit-file` 指定文件。

---

## 通过 Cloudflare Tunnel 接入远端客户端（如 Gemini）

如果你希望让云端 AI 客户端（如 Gemini 网页端）通过公网 HTTPS 访问本机代码库，完整图文步骤（含 **Cloudflare 临时隧道 Quick Tunnel** 示例、OAuth 2.1 授权页与常见问题排查）请参阅：**[Cloudflare 临时隧道公网接入使用文档](./docs/usage-cloudflare-quick-tunnel.md)**。

核心配置要点：

1. 将本地服务监听在环回地址（如 `127.0.0.1:18080`），通过 `cloudflared tunnel --url http://127.0.0.1:18080`（临时隧道）或正式 Cloudflare Tunnel 转发到 `http://127.0.0.1:18080`。
2. 在 GUI「**鉴权与 OAuth2**」页（或 `config.yaml`）中配置：
   - **传输协议**：临时隧道请使用 `streamable_http`（Quick Tunnel 不支持 SSE）
   - **公网访问地址 (`server.http_security.public_url`)**：填入实际公网 HTTPS 地址（如 `https://<random>.trycloudflare.com` 或 `https://mcp.example.com`）
   - **启用 OAuth2**：开启，模式选择 `builtin`（内置 OAuth 2.1 服务）
   - **允许 OAuth 客户端写入工作区 (`mcp:write`)**：按需开启或关闭
   - 若客户端为浏览器前端直接发请求，可在 **允许的浏览器 Origin** 中填入对应站点（例如 `https://gemini.google.com`）
3. 保存并重启服务，在远端客户端填入 MCP 地址：`<公网地址>/mcp`。
4. 触发 OAuth 授权跳转后，浏览器打开本机授权同意页：核对客户端信息与权限复选框（`mcp:read` / `mcp:write`），输入 GUI「鉴权与 OAuth2」页展示的 **本机 OAuth 授权审批码**（或当前 Bearer 令牌）并批准，即可完成连接。

---

## 内置 MCP 工具清单

| 工具名 | 类型 | OAuth Scope | 说明 |
| --- | --- | --- | --- |
| `list_workspaces` | 只读 | `mcp:read` | 列出已配置工作区别名、名称及只读/图片/删除权限状态 |
| `list_dir` | 只读 | `mcp:read` | 列出单层目录项，自动过滤黑名单与敏感文件名 |
| `find_files` | 只读 | `mcp:read` | 递归查找文件（支持 `glob` 或 Go RE2 `regex` 路径过滤），自动剪枝黑名单路径与符号链接 |
| `file_stat` | 只读 | `mcp:read` | 查看路径类型、大小、修改时间等元数据（不读正文） |
| `read_file` | 只读 | `mcp:read` | 整文件 DLP 脱敏后分页读取 UTF-8 文本，返回 `file_etag` 及可选 Hashline 锚点 |
| `search_content` | 只读 | `mcp:read` | 在脱敏后的可见文本中执行字面量或正则搜索（支持可选 `path_regex` 预过滤路径） |
| `read_image` | 只读 | `mcp:read` | 读取并缩放工作区图片（剥离元数据；工作区默认开启 `image_read_enabled`，可按工作区关闭） |
| `list_skills` / `get_skill` | 只读 | `mcp:read` | 发现并按需加载已启用的全局技能或经审批的工作区 `SKILL.md` 技能 |
| `edit_file` | 写入 | `mcp:write` | 基于强制 `expected_etag` 的精确替换或 Hashline 批量编辑 |
| `write_file` | 写入 | `mcp:write` | 创建新 UTF-8 文本文件（默认 `create_only=true`）或校验 `expected_etag` 后覆盖 |
| `write_image` | 写入 | `mcp:write` | 写入 Base64 编码的 PNG/JPEG/WebP/GIF 图片（校验魔数签名、扩展名一致性、完整解码与像素上限，默认禁止覆盖） |
| `create_dir` | 写入 | `mcp:write` | 在工作区沙箱内安全创建目录（不跟随符号链接） |
| `move_files` | 写入 | `mcp:write` | 在同一工作区内批量移动文件（支持显式列表或正则匹配 + `dry_run`，免 ETag、不覆盖已有目标） |
| `delete_file` | 写入 | `mcp:write` | 删除单个无受保护内容的纯文本文件（可选 `expected_etag`，需该工作区显式开启 `allow_delete`） |
| `run_command` | 执行 | `mcp:exec` | 在允许执行的工作区运行开发命令（支持同步与 `background=true` 异步模式），仍需通过命令策略和审批 |
| `command_status` | 执行 | `mcp:exec` | 轮询后台命令状态；运行中仅返回状态与已读字节数，终态一次性返回完整脱敏输出 |
| `cancel_command` | 执行 | `mcp:exec` | 终止运行中的后台命令并清理其进程树 |

> 当开启全局 `server.readonly: true` 或工作区 `read_only: true` 时，所有写入工具均被拒绝。

`edit_file` 按当前编辑模式公布参数。普通替换必须传入 `old_string` 和 `new_string`。删除匹配文本时显式传 `new_string: ""`。Hashline 模式的替换和插入必须传入 `content`，删除操作省略该字段。两种模式都需要最新的 `expected_etag`。

---

## HTTP 与 OAuth 2.1 端点

| 路径 | 用途 |
| --- | --- |
| `/mcp` | Streamable HTTP MCP 端点（`2025-11-25` 有状态 / `2026-07-28` 无状态自动路由） |
| `/sse` | Legacy SSE MCP 端点（`legacy_sse` 或 `http_dual` 模式启用） |
| `/.well-known/oauth-protected-resource` 及 `/mcp`、`/sse` | RFC 9728 受保护资源元数据 |
| `/.well-known/oauth-authorization-server` | RFC 8414 内置 OAuth 2.1 授权服务器元数据 |
| `/.well-known/openid-configuration` | 兼容发现端点 |
| `/.well-known/jwks.json` | 内置 OAuth 2.1 ES256 公钥集 |
| `/oauth/register` | RFC 7591 动态客户端注册（DCR） |
| `/oauth/authorize` | OAuth 2.1 授权端点与本地操作员同意页 |
| `/oauth/token` | 令牌签发端点（`authorization_code`、`refresh_token`、`client_credentials`） |
| `/oauth/revoke` | RFC 7009 令牌撤销端点 |

### 授权后调用失败时如何排查

按审计记录的 `client_ref` 和 `session_id` 关联同一进程内的请求。这两个字段使用短摘要，重启后会变化。

| 审计原因 | 处理方式 |
| --- | --- |
| `client_id_missing`、`client_auth_failed` | 核对客户端身份与注册时选择的认证方式。公开客户端可省略刷新请求的 ID，机密客户端仍需认证 |
| `client_unknown` | 查看 `oauth_start` 的注册数量，核对客户端 ID 和当前配置目录。动态客户端未注册时，重新注册并授权 |
| `audience_mismatch` | 对照发现元数据核对实际资源地址、反向代理公网 URL 和令牌受众。使用外部自省时，响应需包含匹配的 `aud` |
| `session_not_found` | 收到 404 后，客户端清除旧 `Mcp-Session-Id`，用有效令牌重新初始化并查询工具。不要自动重放写入或命令 |
| `ERR_INSUFFICIENT_SCOPE` | 核对当前访问令牌的权限。权限变化后重新查询工具清单，旧版 SSE 需要重新建连 |

命令审计的 `command` 显示经过筛选的命令，如 `go test -v ./...`。未知参数和自由文本会被隐藏。`execution_result` 记录是否启动、非零退出、超时或取消，`approval_wait_ms` 和 `run_ms` 分别记录审批与运行耗时。

---

## 配置、CLI 参数与环境变量

### 配置文件查找顺序

1. 显式命令行参数 `--config <path>`
2. 环境变量 `RCM_CONFIG`
3. 默认自动读写**可执行文件同目录**的 `config.yaml`（如 `bin/config.yaml`）

CLI 和 GUI 只在配置文件同级的 `auths/` 目录读写 OAuth 注册表、签名密钥、会话和命令授权。重启时继续使用当前格式的有效授权。项目发布前只支持当前数据格式，遇到不支持的授权文件版本会报错并保留原文件。

`audit.default_query_limit` 设置单次查询默认返回的记录数，默认值为 5000。日志按日滚动，查询上限不影响文件保存的记录数。

字段生效优先级为：**CLI 参数 > `RCM_*` 环境变量 > 配置文件 > 安全默认值**。完整配置样例见 [configs/config.example.yaml](./configs/config.example.yaml)。

### 常用参数与环境变量对照

| CLI 参数 | 环境变量 | 说明 |
| --- | --- | --- |
| `--version` / `-v` | — | 输出构建版本号、Git 提交与运行平台信息并退出（CLI 亦支持 `version` 子命令） |
| `--config` | `RCM_CONFIG` | YAML 或 JSON 配置文件路径 |
| `--transport` | `RCM_TRANSPORT` | `stdio` \| `streamable_http` \| `legacy_sse` \| `http_dual` |
| `--listen` | `RCM_LISTEN` | HTTP 监听地址（默认 `127.0.0.1:18080`；非环回必须配凭据或 OAuth，TLS 证书可选） |
| `--root` | `RCM_ROOTS` | 工作区根目录，支持 `id=path`（CLI 可重复指定；环境变量按系统路径分隔符分隔） |
| `--readonly` | `RCM_READONLY` | 全局只读模式 |
| `--min-protocol-version` | `RCM_MIN_PROTOCOL_VERSION` | 最低 MCP 协议版本（默认 `2025-11-25`） |
| `--stateless-http` | `RCM_STATELESS_HTTP` | 强制所有 Streamable HTTP 请求走无状态模式 |
| `--oauth-mode` | `RCM_OAUTH_MODE` | `builtin` \| `external` \| `off` |
| `--public-url` | `RCM_PUBLIC_URL` | 反代 / Cloudflare 隧道公网 HTTPS 地址 |
| `--bearer-token-ref` | `RCM_BEARER_TOKEN_REF` | Bearer 凭据引用（`env://VAR` 或 `secret://key`） |
| `--allow-local-no-auth` | `RCM_ALLOW_LOCAL_NO_AUTH` | 允许本机免鉴权调试（仅限绑定 `127.0.0.1` 且未设凭据引用） |
| `--hashline` | `RCM_HASHLINE` | 开启 Hashline 行锚点编辑模式 |
| `--dlp-mode` | `RCM_DLP_MODE` | 脱敏模式：`strict` \| `reversible` |
| `--audit-file` | `RCM_AUDIT_FILE` | 可选 JSONL 审计日志文件路径 |
| `--audit-stderr` | `RCM_AUDIT_STDERR` | 是否向 `stderr` 输出 JSONL 审计日志（默认 `true`） |

---

## 目录结构

```text
.
├── cmd/
│   ├── remote-coding-mcp/      # 无界面 CLI 入口（零 GUI 依赖）
│   └── remote-coding-mcp-gui/  # Viva 桌面应用入口
├── configs/
│   └── config.example.yaml     # 完整注释配置样例
├── docs/
│   ├── architecture/           # 开发架构、安全、编辑与验收设计文档（01–07）
│   ├── images/                 # 桌面端真实截图与流程示意图
│   └── usage-cloudflare-quick-tunnel.md  # Cloudflare 临时隧道公网接入使用文档
└── internal/
    ├── audit/                  # 按日滚动的 JSONL 审计日志、查询与导出
    ├── command/                # 受控命令执行、策略分级、审批与持久化授权
    ├── config/                 # 配置加载、校验、覆盖追踪与原子保存
    ├── dlp/                    # 整文件敏感内容识别与 strict/reversible 脱敏
    ├── editing/                # ETag 乐观锁、精确替换与 Hashline 锚点编辑
    ├── gateway/                # 外部 MCP 上游管理、白名单、隔离与出站 OAuth2
    ├── gui/                    # Viva 声明式桌面界面、双主题与控制器
    ├── i18n/                   # 中英文国际化文案
    ├── runtime/                # 统一运行期状态、配置热更新与连接/会话生命周期
    ├── sandbox/                # 路径规范化、防穿越/防软链与敏感文件黑名单
    ├── secretstore/            # OS 凭据库与 env:// / secret:// 统一解析
    ├── skills/                 # 全局与工作区 SKILL.md 发现、哈希审批与渐进式披露
    ├── transport/              # MCP 工具注册、HTTP 安全中间件与 OAuth 2.0/2.1 实现
    └── workspace/              # 工作区读写、搜索与图片安全处理编排
```

---

## 开发、测试与截图更新

```bash
# 静态检查
go vet ./...

# 运行全量单元测试与集成测试
go test -count=1 ./...

# 验证 CLI 二进制未引入 GUI 依赖
go list -f '{{.Deps}}' ./cmd/remote-coding-mcp | grep -E 'viva|internal/gui'

# 使用 Viva 无头渲染重新生成文档桌面端截图（输出至 docs/images/gui-*.png）
go test -tags docshots -run TestGenerateDocScreenshots -v ./internal/gui
```

---

## 安全边界说明

- **路径沙箱仅约束内置工具**：外部转发的 MCP 服务器以其自身进程权限运行，工作目录与工具白名单不能替代操作系统级隔离。
- **DLP 脱敏基于规则与结构识别**：对于经编码、拆分或嵌入图片像素中的机密信息，可能超出文本规则检测范围，请谨慎授予图片读取权限。
- **配置与日志脱敏**：请始终通过 `secret://` 或 `env://` 引用凭据，切勿在配置文件中写入明文密钥；审计日志默认不记录令牌、审批码或文件内容正文。

---

## 使用与设计文档

- **[使用文档 · 通过 Cloudflare 临时隧道暴露公网 MCP](./docs/usage-cloudflare-quick-tunnel.md)**

更多架构细节与验收标准请参阅 [`docs/architecture/`](./docs/architecture/README.md)：

- [01 · 架构与模块](./docs/architecture/01-architecture.md)
- [02 · 安全与脱敏](./docs/architecture/02-security-and-dlp.md)
- [03 · 编辑与 Hashline](./docs/architecture/03-hashline-editing.md)
- [04 · 工具与 MCP 转发](./docs/architecture/04-mcp-gateway-and-tools.md)
- [05 · Viva、配置与交付](./docs/architecture/05-viva-gui-and-roadmap.md)
- [06 · 验收与性能验证](./docs/architecture/06-design-review.md)
- [07 · 受控命令执行](./docs/architecture/07-command-execution.md)

---

## 预编译发布与自动化构建

项目通过 GitHub Actions（[`.github/workflows/release.yml`](./.github/workflows/release.yml)）在推送形如 `v0.0.1` 的语义化版本标签时自动触发验证、跨平台构建与 GitHub Release 发布，生成以下全套 `CGO_ENABLED=0` 产物与 `SHA256SUMS.txt`：

- **Windows（`amd64` / `arm64`）**：无界面 CLI（`remote-coding-mcp.exe`）与桌面 GUI（`remote-coding-mcp-gui.exe`，已启用 `-H=windowsgui` 与内嵌图标）的 `.zip` 压缩包。
- **Linux 通用便携包（`amd64` / `arm64`）**：无界面 CLI（全静态链接，兼容 glibc 与 Alpine/musl）与桌面 GUI（`CGO_ENABLED=0`，不绑定构建机 glibc 版本，含 `.desktop` 与图标）的 `.tar.gz` 压缩包。
- **Linux 发行版安装包（`amd64` / `arm64`）**：`.deb`（Debian / Ubuntu / Mint / Deepin / UOS）、`.rpm`（Fedora / RHEL / Rocky / Alma / CentOS / openSUSE）、`.pkg.tar.zst`（Arch / Manjaro）以及 `.apk`（Alpine CLI）。

> Linux 桌面 GUI 运行时需系统提供 `libxcb`、`libpango`、`libcairo`（推荐安装 `libvulkan` 与 `libxcb-cursor`，缺失 Vulkan 时自动回退 CPU 渲染）。

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
