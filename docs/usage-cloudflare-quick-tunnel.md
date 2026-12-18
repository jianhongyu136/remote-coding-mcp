# Remote Coding MCP 使用文档（Cloudflare 临时隧道暴露公网 MCP）

本文面向需要让云端 AI 客户端（如 Gemini、Claude、Cursor、VS Code、Cline 等）安全访问本机代码库的开发者，完整演示如何通过 **Remote Coding MCP**（桌面 GUI 或无界面 CLI）配合 **Cloudflare Quick Tunnel（临时隧道）** 在无需公网 IP、无需域名和路由器端口映射的情况下，将本地 MCP 服务暴露为公网 HTTPS 端点。

> **安全提示**：Cloudflare Quick Tunnel 适合开发调试与快速体验。它**不支持 SSE（Server-Sent Events）**，且每次重启都会分配新的随机 `*.trycloudflare.com` 域名、无 SLA 保障。如需长期稳定使用或固定域名，请在验证跑通后迁移至 Cloudflare Named Tunnel。

---

## 1. 整体架构与安全边界

```text
远端 AI 客户端 (Gemini / Claude / Cursor)
        │  HTTPS (Streamable HTTP: /mcp)
        ▼
Cloudflare 边缘节点 (*.trycloudflare.com)
        │  仅本机出站隧道（无需开放入站端口）
        ▼
本机 Remote Coding MCP (127.0.0.1:18080)
  ├── OAuth 2.1 本地审批 / 静态 Bearer 鉴权
  ├── 工作区路径沙箱与敏感文件黑名单
  ├── 整文件 DLP 脱敏引擎 (strict / reversible)
  └── 按日滚动 JSONL 审计日志
        │
        ▼
显式授权的本地工作区目录
```

- **仅环回监听**：Remote Coding MCP 始终监听在 `127.0.0.1:18080`，不直接暴露在局域网或公网网卡上。
- **自动 Host 与元数据重写**：配置 `server.http_security.public_url` 后，服务端会自动放行对应公网域名 `Host`，并将 RFC 9728 / RFC 8414 OAuth 发现元数据与客户端配置 JSON 统一输出为公网 HTTPS 地址。
- **协议选择**：因为 Cloudflare Quick Tunnel 不支持 SSE，传输模式请优先使用 **`streamable_http`**（端点 `/mcp`），避免使用 `/sse`。

---

## 2. 环境准备与编译

### 2.1 前置依赖

- **Go 1.26+**（当前模块要求 `go 1.26.0`）
- **cloudflared**（Cloudflare 隧道客户端，无需注册 Cloudflare 账号即可使用 Quick Tunnel）

安装 `cloudflared`：

```powershell
# Windows (winget)
winget install Cloudflare.cloudflared
```

```bash
# macOS (Homebrew)
brew install cloudflared

# Debian / Ubuntu
curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb -o cloudflared.deb
sudo dpkg -i cloudflared.deb
```

### 2.2 编译 Remote Coding MCP

**Windows（PowerShell）：**

```powershell
# 编译无界面 CLI（不含 GUI 依赖）
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp.exe ./cmd/remote-coding-mcp

# 编译 Viva 桌面 GUI（必须加 -H=windowsgui，否则会弹出空白控制台黑框）
go build -trimpath -ldflags="-s -w -H=windowsgui" -o bin/remote-coding-mcp-gui.exe ./cmd/remote-coding-mcp-gui
```

**macOS / Linux：**

```bash
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp ./cmd/remote-coding-mcp
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp-gui ./cmd/remote-coding-mcp-gui
```

---

## 3. 启动 Cloudflare 临时隧道获取公网 HTTPS 地址

建议先启动一次临时隧道拿到本次随机域名，再将该域名填入 Remote Coding MCP 的 `public_url`：

```bash
cloudflared tunnel --url http://127.0.0.1:18080
```

终端日志中会出现类似如下输出，复制其中的 `https://<随机词>.trycloudflare.com`：

```text
INF Requesting new quick Tunnel on trycloudflare.com...
INF +--------------------------------------------------------------------------------------------+
INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |
INF |  https://quiet-marble-otter.trycloudflare.com                                              |
INF +--------------------------------------------------------------------------------------------+
```

![Cloudflare Quick Tunnel 终端输出示例](images/cloudflared-quick-tunnel.svg)

> **注意**：
> - 保持该终端进程持续运行；按 `Ctrl+C` 退出后，该临时域名会立即失效。
> - 每次重新执行该命令都会生成全新域名，需要同步更新 Remote Coding MCP 中的 `public_url` 以及客户端 MCP 地址。

---

## 4. 配置并启动 Remote Coding MCP

### 方式一：使用 Viva 桌面 GUI（推荐）

运行 `bin/remote-coding-mcp-gui.exe`（默认自动读写可执行文件同目录的 `config.yaml`）：

#### 第一步：添加本地工作区

1. 在左侧导航栏进入「**工作区**」。
2. 添加至少一个本地项目目录（指定唯一 `ID`、显示名称与本地路径）。
3. 按需开启或关闭「只读模式」「允许删除」「图片读取」与「命令执行」。初次公网联调建议先开启只读或关闭命令执行。

![工作区配置界面](images/gui-workspaces.png)

#### 第二步：配置公网地址与鉴权（OAuth 2.1 / Bearer）

在左侧导航栏进入「**鉴权与 OAuth2**」：

1. **传输协议**：选择 `streamable_http`（推荐，兼容 Cloudflare Quick Tunnel）。
2. **监听地址**：保持 `127.0.0.1:18080`（与 `cloudflared --url` 端口一致）。
3. **公网访问地址（`public_url`）**：填入第 3 步获取的临时域名，例如：
   `https://quiet-marble-otter.trycloudflare.com`
4. **允许的浏览器 Origin**（可选）：若通过浏览器端直接发起跨域请求，可填入对应站点，如 `https://gemini.google.com`。
5. **鉴权方式**（二选一或同时启用）：
   - **内置 OAuth 2.1（推荐用于云端网页/支持 OAuth 的客户端）**：开启「**启用 OAuth2**」，模式选 `builtin`；按需勾选「允许写入工作区（`mcp:write`）」或「允许命令执行（`mcp:exec`）」。
   - **静态 Bearer 令牌（适用于仅支持静态 Header 的 IDE 客户端）**：点击「创建随机令牌」或填入自定义密钥写入操作系统凭据库（`secret://...`）。
6. 点击「**保存配置**」（或按 `Ctrl+S`），再点击左侧底部「**启动服务**」。

![鉴权与 OAuth2 配置界面](images/gui-auth-oauth.png)

启动完成后，可在「**总览**」页一键确认运行状态与公网端点，并在「**审计日志**」页实时查看调用与脱敏拦截记录：

![总览界面](images/gui-overview.png)

![审计日志界面](images/gui-audit.png)

### 方式二：使用无界面 CLI 与配置文件

在 `config.yaml` 中写入如下精简配置（完整字段见 `configs/config.example.yaml`）：

```yaml
version: 1

server:
  transport: streamable_http
  listen: "127.0.0.1:18080"
  readonly: false
  min_protocol_version: "2025-11-25"
  auth:
    bearer_token_ref: "env://RCM_BEARER_TOKEN"
    allow_local_no_auth: false
    oauth:
      enabled: true
      mode: "builtin"
      scopes_supported: ["mcp:read", "mcp:write"]
      required_scopes: ["mcp:read"]
      access_token_ttl: "1h"
      refresh_token_ttl: "24h"
  http_security:
    public_url: "https://quiet-marble-otter.trycloudflare.com"
    allowed_origins: ["https://gemini.google.com"]

workspaces:
  - id: "app"
    name: "My App"
    path: "D:/project/my-app"
    read_only: false
    image_read_enabled: false
    allow_delete: false

dlp:
  mode: "strict"

audit:
  stderr: true
  default_query_limit: 5000
```

通过命令行启动：

```powershell
# PowerShell 设置静态令牌环境变量（可选；纯 OAuth2 场景可清空 bearer_token_ref）
$env:RCM_BEARER_TOKEN = "<YOUR_STRONG_RANDOM_TOKEN>"
.\bin\remote-coding-mcp.exe --config .\config.yaml
```

也可以直接用 CLI 参数覆盖公网地址（适合每次重启临时隧道时快速更新，无需改文件）：

```powershell
.\bin\remote-coding-mcp.exe --config .\config.yaml --public-url https://quiet-marble-otter.trycloudflare.com
```

---

## 5. 接入远端 AI 客户端并完成授权

### 5.1 OAuth 2.1 客户端（如 Gemini / 支持 RFC 9728 发现的客户端）

1. 在客户端的自定义 MCP 服务器配置中填写端点 URL：
   ```text
   https://quiet-marble-otter.trycloudflare.com/mcp
   ```
2. 客户端会自动访问 `/.well-known/oauth-protected-resource/mcp` 与 `/.well-known/oauth-authorization-server` 完成动态发现与注册，并跳转打开本机内置的 **OAuth 2.1 授权同意页**。
3. 在浏览器同意页中：
   - 核对客户端名称与请求的权限范围（可当场取消勾选 `mcp:write` 降级为只读）；
   - 输入 GUI「**鉴权与 OAuth2**」页展示的 **本机 OAuth 授权审批码**（或当前静态 Bearer 令牌）；
   - 点击批准，浏览器回调后即完成连接。

![浏览器 OAuth 2.1 本地授权同意页](images/oauth-consent-page.svg)

### 5.2 标准 `mcpServers` JSON 客户端（Cursor / Claude / VS Code / Cline）

在 GUI「**总览**」或「**鉴权与 OAuth2**」页点击「**复制 MCP 配置**」，即可生成标准配置：

**OAuth 2.1 模式（无需静态 Header）：**

```json
{
  "mcpServers": {
    "remote-coding-mcp": {
      "type": "streamable-http",
      "url": "https://quiet-marble-otter.trycloudflare.com/mcp"
    }
  }
}
```

**静态 Bearer 令牌模式：**

```json
{
  "mcpServers": {
    "remote-coding-mcp": {
      "type": "streamable-http",
      "url": "https://quiet-marble-otter.trycloudflare.com/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_BEARER_TOKEN>"
      }
    }
  }
}
```

---

## 6. 日常运维与安全操作

- **一键紧急止血**：发现异常写入或命令执行时，点击 GUI 左侧栏「**开启临时只读**」，会立即拒绝新写入并取消运行中的命令，而不影响配置文件中的静态设定。
- **撤销全部会话**：在「**鉴权与 OAuth2**」页撤销 OAuth 会话或轮换 Bearer 令牌，所有旧令牌会立即失效。
- **审计追踪**：在「**审计日志**」页可按 `client_ref`、`session_id`、工作区与拒绝原因排查调用链路；日志默认自动净化令牌与文件正文。

---

## 7. 常见问题排查

| 现象 / 审计原因 | 常见原因 | 处理方式 |
| --- | --- | --- |
| 连接超时或 502 / 530 | `cloudflared` 进程已退出，或本地 `127.0.0.1:18080` 未启动 | 确认服务处于「运行中」且端口与 `cloudflared --url` 一致；重启隧道后更新 `public_url` |
| SSE 端点 `/sse` 断连或无响应 | Cloudflare Quick Tunnel 不支持 SSE | 将 `server.transport` 设为 `streamable_http`，客户端改连 `/mcp` |
| `audience_mismatch` | `public_url` 未更新为最新 `trycloudflare.com` 域名 | 更新 `server.http_security.public_url` 并重启服务，让客户端重新走 OAuth 发现 |
| `client_unknown` | 更换了配置目录，或重启隧道后客户端使用了旧注册信息 | 核对配置目录同级 `auths/`，在客户端重新触发连接与 DCR 注册 |
| `session_not_found`（HTTP 404） | 服务端重启导致旧 `Mcp-Session-Id` 失效 | 让客户端重新初始化 MCP 会话（切勿自动重放写入或命令） |
| `ERR_INSUFFICIENT_SCOPE` | OAuth 令牌缺少 `mcp:write` 或 `mcp:exec` 权限 | 在授权同意页重新勾选所需权限并重新授权 |

---

## 附：文档配图说明与截图更新

`docs/images/` 目录采用统一语义命名，包含 4 张由 Viva 无头渲染生成的真实桌面端 PNG 截图与 2 张终端/浏览器流程 SVG 示意图：

| 文件名 | 内容说明 |
| --- | --- |
| `docs/images/gui-overview.png` | Viva 桌面端「总览」页（真实渲染截图） |
| `docs/images/gui-workspaces.png` | Viva 桌面端「工作区」页（真实渲染截图） |
| `docs/images/gui-auth-oauth.png` | Viva 桌面端「鉴权与 OAuth2」页（真实渲染截图） |
| `docs/images/gui-audit.png` | Viva 桌面端「审计日志」页（真实渲染截图） |
| `docs/images/cloudflared-quick-tunnel.svg` | `cloudflared` 临时隧道终端输出示意 |
| `docs/images/oauth-consent-page.svg` | 浏览器 `/oauth/authorize` 本地授权同意页示意 |

如需在界面变更后重新生成上述 4 张桌面端 PNG 截图，可在仓库根目录执行：

```bash
go test -tags docshots -run TestGenerateDocScreenshots -v ./internal/gui
```
