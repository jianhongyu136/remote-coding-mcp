# Remote Coding MCP

[简体中文](./README.md) | **English**

**A local-first, zero-trust, open-source MCP (Model Context Protocol) coding server and tool gateway.**

Remote Coding MCP lets local or cloud AI agents (such as Gemini, Claude, Cursor, VS Code, and Cline) safely browse, search, and edit explicitly authorized local codebases through a single controlled MCP endpoint, run development commands with human-in-the-loop approval, and proxy external MCP servers and reusable Skills.

The project ships both a **native GPU desktop app (GUI)** built with [Viva](https://github.com/vivaui/viva) and a **headless CLI binary** with zero GUI dependencies. Both share the same runtime, path sandbox, whole-file DLP redaction engine, and audit pipeline.

- **Runtime & Platforms**: Go 1.26+ · Windows / macOS / Linux (single binary, no WebView or Electron runtime)
- **Protocol Support**: MCP `>= 2025-11-25` (automatic routing for stateful `2025-11-25` and stateless `2026-07-28` HTTP)
- **Security Controls**: Built-in OAuth 2.1 local consent · Path sandbox · Whole-file DLP redaction · ETag/Hashline optimistic locking · Interactive command approval · JSONL audit logs
- **Public Access**: Built-in reverse-proxy & Cloudflare Tunnel support (see the [Cloudflare Quick Tunnel Usage Guide (ZH)](./docs/usage-cloudflare-quick-tunnel.md))

---

## Screenshots

The desktop app supports light/dark themes, English / Simplified Chinese switching, system tray residency, an unsaved-changes dock, and one-click temporary read-only lockdown:

| Overview (Runtime Status & Public Endpoint) | Auth & OAuth2 (Tunnel URL & One-Click Copy) |
| --- | --- |
| ![Overview](./docs/images/gui-overview.png) | ![Auth & OAuth2](./docs/images/gui-auth-oauth.png) |

| Workspaces (Path Sandbox & Per-Workspace Permissions) | Audit Logs (Call Tracing & DLP Redaction) |
| --- | --- |
| ![Workspaces](./docs/images/gui-workspaces.png) | ![Audit Logs](./docs/images/gui-audit.png) |

---

## Why Remote Coding MCP

Exposing a raw local filesystem or unconstrained shell to remote AI agents risks credential leaks, out-of-bounds access, and accidental overwrites. Remote Coding MCP places a transparent, auditable, instantly lockable security boundary between the model and your repositories:

| Risk | How Remote Coding MCP Handles It |
| --- | --- |
| `.env`, private keys, or tokens leaking to models | Non-bypassable sensitive file blacklist + **whole-file DLP redaction engine** (`strict` / `reversible`) applied to all text reads, searches, and proxied MCP tool payloads |
| Remote agents traversing outside project folders | Exposes only explicitly registered workspace aliases and relative paths; blocks volume roots, overlapping parent/child roots, path traversal, and escaping symlinks |
| Weak authentication on public MCP endpoints | **Built-in OAuth 2.1 authorization server** (PKCE S256, RFC 9728/8414/7591, local one-time approval code consent page), plus external IdP and OS-keychain static Bearer tokens |
| Concurrent or blind overwrites of local edits | Body-rewriting operations (`edit_file`, `write_file` overwrite) require the file's current SHA-256 `expected_etag`, write atomically via a same-directory temp file, and optionally support **Hashline** anchor-based edits |
| Unsupervised shell command execution | `run_command` accepts only bare executable names, forbids shells and script interpreters, enforces tiered policies, and prompts for desktop human approval on sensitive commands |
| Need an immediate kill switch during live sessions | One-click **Temporary Read-Only** in the GUI sidebar immediately blocks all new writes and terminates running command process trees without altering your saved config |

---

## Key Features

- **Standard MCP `>= 2025-11-25` Transport & Routing**
  - Supports `streamable_http` (`/mcp`), `legacy_sse` (`/sse`), `http_dual`, and `stdio` (CLI only).
  - Inspects `Mcp-Protocol-Version` headers or `?mcpVer=`, rejects legacy versions below `2025-11-25` by default, and routes `2025-11-25` (stateful) and `2026-07-28` (stateless) requests automatically.
- **OAuth 2.0 / 2.1 & Static Bearer Authentication**
  - **Built-in OAuth 2.1 Server**: Implements RFC 9728 protected resource metadata, RFC 8414 discovery, ES256 JWKS, RFC 7591 Dynamic Client Registration (DCR), Client ID Metadata Documents, mandatory PKCE S256, RFC 8707 `resource` binding, RFC 9207 `iss`, Refresh Token rotation, `client_credentials`, and RFC 7009 revocation.
  - **Local Operator Consent & Least Privilege**: Browser consent requires a local one-time approval code (or current Bearer token) and lets you uncheck `mcp:write` on the spot. Signing keys and refresh-token hashes persist under the sibling `auths/` directory; revoking OAuth sessions invalidates all issued tokens immediately.
  - **External IdP & OS-Keychain Bearer Tokens**: Supports external OAuth2/OIDC providers (offline RS256/ES256/EdDSA JWKS + RFC 7662 introspection). Static Bearer secrets live only in OS credential stores (`secret://...`) or environment variables (`env://...`)—never in plaintext inside `config.yaml`.
- **Reverse Proxy & Cloudflare Tunnel Ready**
  - Setting `server.http_security.public_url` automatically allows that public `Host` and rewrites OAuth discovery metadata, challenges, and generated client JSON to the public HTTPS URL while preserving strict Host/Origin allowlists.
- **Workspace Sandbox, Whole-File DLP & Safe Image Reading**
  - Per-workspace `read_only`, `allow_delete`, `image_read_enabled`, `exec_enabled`, and extra blacklist rules.
  - Supports `strict` and `reversible` DLP modes plus custom field and Go RE2 regex rules.
  - Image reading is enabled by default. Images are downscaled and stripped of EXIF metadata. Set `image_read_enabled: false` to disable it per workspace.
- **Optimistic-Lock Editing (ETag + Hashline)**
  - Enforces SHA-256 `expected_etag` checks and atomic temp-file replacement for body-rewriting edits (`edit_file` and `write_file` overwrite), with optional Hashline line-anchor batch edits.
- **Controlled Command Execution (`run_command`)**
  - Bare executable names only; blocks shells (`sh`, `bash`, `cmd`, `powershell`, etc.) and general script interpreters. Supports `restricted`, `development`, and `trusted` modes with desktop approval modals (allow once, remember for session, or remember per workspace in `auths/exec-grants.json`). `use_default_tool_dirs` and `allow_workspace_bins` default to `true` (exposed in the GUI settings page) to resolve standard workspace local bins in `development`/`trusted` modes with external trusted directories taking precedence and symlink basename hijacking checks. On Windows, Node CLIs (`npm`, `npx`, `corepack`, `pnpm`, `yarn`, `tsc`, etc.) bridge directly via controlled `node.exe`, with a firewall-guarded `.cmd`/`.bat` fallback in `development`/`trusted` modes.
- **External MCP Gateway & Skills Progressive Disclosure**
  - Aggregates local `stdio` or remote HTTP/SSE MCP servers behind one endpoint with unified DLP filtering. Bind an upstream to all enabled workspaces (`["*"]`) or selected workspaces. The desktop app adds upstreams in a disabled state. Before starting the service, open the tool manager to connect and review the tools, then enable the upstream.
  - Exposes global and workspace `SKILL.md` workflows via `list_skills` / `get_skill` and MCP Prompts; workspace skills require explicit SHA-256 hash approval and auto-pause on modification.

---

## Typical Use Cases

1. **Cloud AI Clients Accessing Local Repositories**: Run the desktop GUI or CLI locally behind a Cloudflare Tunnel (Quick or Named) with built-in OAuth 2.1 so cloud agents like Gemini can review and edit local code safely.
2. **Unified Security Gateway for Multiple IDEs/Agents**: Consolidate multiple local repos, read-only docs, and external MCP servers behind one endpoint with centralized DLP and audit logging.
3. **Zero-Network Local `stdio` Mode**: Run the headless CLI with `--transport stdio` to give local AI clients sandboxed, DLP-protected file and editing tools.

---

## Quick Start

### 1. Prerequisites

- Go **1.26+** (`go 1.26.0` in `go.mod`)
- Windows / macOS / Linux (GUI powered by [Viva](https://github.com/vivaui/viva))

### 2. Build

#### Windows (PowerShell)

```powershell
# Headless CLI (zero GUI dependencies)
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp.exe ./cmd/remote-coding-mcp

# Desktop GUI (-H=windowsgui prevents an empty console window on launch)
go build -trimpath -ldflags="-s -w -H=windowsgui" -o bin/remote-coding-mcp-gui.exe ./cmd/remote-coding-mcp-gui
```

#### Linux / macOS

```bash
# Headless CLI
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp ./cmd/remote-coding-mcp

# Desktop GUI
go build -trimpath -ldflags="-s -w" -o bin/remote-coding-mcp-gui ./cmd/remote-coding-mcp-gui
```

> **Build-time version injection**: Pass `-X github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo.Version=v0.1.0` (along with optional `Commit` and `BuildTime`) in `-ldflags` (automatically configured in the GitHub Release workflow). Check the version via `--version` / `-v` (or `remote-coding-mcp version`), or in the GUI sidebar footer and **Advanced & Budgets** page.

### 3. Option A: Desktop GUI (Recommended)

Launch `bin/remote-coding-mcp-gui.exe` (reads/writes `config.yaml` next to the executable by default):

1. Open **Workspaces** and add at least one local project directory, adjusting read-only, delete, image-read, and command-execution toggles as needed.
2. Open **Auth & OAuth2**:
   - Generate a random Bearer token or save a custom secret into the OS credential store;
   - Enable **OAuth2** (`builtin` mode) for OAuth 2.1 clients such as Gemini web;
   - Save (`Ctrl+S`).
3. Click **Start Server** at the bottom of the sidebar.
4. Click **Copy MCP Config** in **Overview** or **Auth & OAuth2** and paste into Cursor, Claude, VS Code, or Cline.

### 4. Option B: Headless CLI

#### HTTP (`streamable_http` / OAuth2 / Bearer)

```powershell
$env:RCM_BEARER_TOKEN = "<YOUR_STRONG_RANDOM_TOKEN>"
.\bin\remote-coding-mcp.exe `
  --transport streamable_http `
  --listen 127.0.0.1:18080 `
  --root app=D:\project\my-app `
  --bearer-token-ref env://RCM_BEARER_TOKEN `
  --oauth-mode builtin
```

For built-in OAuth, you can omit `--bearer-token-ref`. The CLI then shows the approval code in the local interactive terminal. For interactive approval without a terminal, configure `--bearer-token-ref` or use the desktop app.

Or run with a configuration file (see [configs/config.example.yaml](./configs/config.example.yaml)):

```powershell
.\bin\remote-coding-mcp.exe --config .\configs\config.example.yaml
```

#### Local `stdio` Mode (CLI Only)

```bash
./bin/remote-coding-mcp --transport stdio --root app=/path/to/my-app
```

> In `stdio` mode, `stdout` carries MCP JSON-RPC frames exclusively; audit logs write to `stderr` or `--audit-file`.

---

## Exposing MCP Publicly via Cloudflare Tunnel

For a full step-by-step walkthrough using **Cloudflare Quick Tunnel (`trycloudflare.com`)**, OAuth 2.1 consent, and troubleshooting, see:

👉 **[Cloudflare Quick Tunnel Public MCP Guide (ZH)](./docs/usage-cloudflare-quick-tunnel.md)**

Quick summary:

1. Keep Remote Coding MCP bound to loopback (`127.0.0.1:18080`) and start a tunnel via `cloudflared tunnel --url http://127.0.0.1:18080` (or a Named Cloudflare Tunnel for a permanent domain).
2. In **Auth & OAuth2** (or `config.yaml`), set:
   - **Transport**: `streamable_http` (Cloudflare Quick Tunnels do not support SSE)
   - **Public URL (`server.http_security.public_url`)**: your tunnel HTTPS URL (e.g., `https://<random>.trycloudflare.com` or `https://mcp.example.com`)
   - **OAuth2**: enabled, `builtin` mode; optionally add browser origins (e.g., `https://gemini.google.com`)
3. Save & restart the server, then configure `<public-url>/mcp` in your remote client.
4. Complete the browser OAuth 2.1 consent page using the local approval code shown in the GUI.

---

## Built-in MCP Tools

| Tool | Kind | OAuth Scope | Description |
| --- | --- | --- | --- |
| `list_workspaces` | Read | `mcp:read` | Lists configured workspace aliases, names, and permission flags |
| `list_dir` | Read | `mcp:read` | Lists single-level directory entries with blacklist filtering |
| `find_files` | Read | `mcp:read` | Recursively finds files (supports `glob` or Go RE2 `regex` path filtering) while pruning blacklisted paths and symlinks |
| `file_stat` | Read | `mcp:read` | Returns path metadata (type, size, mtime) without reading content |
| `read_file` | Read | `mcp:read` | Paginates DLP-redacted UTF-8 text and returns `file_etag` (plus optional Hashline anchors) |
| `search_content` | Read | `mcp:read` | Runs literal or regex search over DLP-redacted visible text (with optional `path_regex` pre-filtering) |
| `read_image` | Read | `mcp:read` | Downscales and strips metadata from workspace images (enabled by default per workspace; can be disabled via `image_read_enabled: false`) |
| `list_skills` / `get_skill` | Read | `mcp:read` | Discovers and loads active global or approved workspace skills |
| `edit_file` | Write | `mcp:write` | Exact replacement or Hashline batch edits with mandatory `expected_etag` |
| `write_file` | Write | `mcp:write` | Creates new UTF-8 text files (`create_only=true` by default) or overwrites with `expected_etag` |
| `write_image` | Write | `mcp:write` | Writes base64-encoded PNG/JPEG/WebP/GIF images with signature, extension, and pixel-limit checks (no overwrite by default) |
| `create_dir` | Write | `mcp:write` | Creates directories inside the workspace sandbox without following symlinks |
| `move_files` | Write | `mcp:write` | Batch-moves regular files within the same workspace via explicit `items` or Go RE2 `match_regex` (`dry_run` supported, no ETag required, never overwrites) |
| `delete_file` | Write | `mcp:write` | Deletes a single unprotected plain-text file (optional `expected_etag`; opt-in `allow_delete` per workspace) |
| `run_command` | Exec | `mcp:exec` | Runs allowed development commands (sync or `background=true` async) subject to policy and human approval |
| `command_status` | Exec | `mcp:exec` | Polls status of an async background command; withholds partial output until completion and returns full DLP-redacted output at terminal state |
| `cancel_command` | Exec | `mcp:exec` | Terminates a running async background command and cleans up its process tree |

---

## HTTP & OAuth 2.1 Endpoints

| Path | Purpose |
| --- | --- |
| `/mcp` | Streamable HTTP MCP endpoint (`2025-11-25` stateful / `2026-07-28` stateless) |
| `/sse` | Legacy SSE MCP endpoint (`legacy_sse` or `http_dual`) |
| `/.well-known/oauth-protected-resource` (+ `/mcp`, `/sse`) | RFC 9728 Protected Resource Metadata |
| `/.well-known/oauth-authorization-server` | RFC 8414 Authorization Server Metadata |
| `/.well-known/openid-configuration` | OpenID discovery compatibility endpoint |
| `/.well-known/jwks.json` | Built-in OAuth 2.1 ES256 JWKS |
| `/oauth/register` | RFC 7591 Dynamic Client Registration (DCR) |
| `/oauth/authorize` | OAuth 2.1 authorization & local operator consent page |
| `/oauth/token` | Token issuance (`authorization_code`, `refresh_token`, `client_credentials`) |
| `/oauth/revoke` | RFC 7009 token revocation |

---

## Configuration, CLI Flags & Environment Variables

Configuration lookup order: `--config <path>` → `RCM_CONFIG` → `config.yaml` next to the executable. Precedence: **CLI flags > `RCM_*` env vars > config file > secure defaults**. See [configs/config.example.yaml](./configs/config.example.yaml).

| CLI Flag | Env Var | Description |
| --- | --- | --- |
| `--version` / `-v` | — | Print build version, Git commit, and runtime platform info and exit (CLI also accepts `version` subcommand) |
| `--config` | `RCM_CONFIG` | Path to YAML or JSON config file |
| `--transport` | `RCM_TRANSPORT` | `stdio` \| `streamable_http` \| `legacy_sse` \| `http_dual` |
| `--listen` | `RCM_LISTEN` | HTTP listen address (default `127.0.0.1:18080`; non-loopback requires auth, TLS optional) |
| `--root` | `RCM_ROOTS` | Workspace root `id=path` (repeatable on CLI) |
| `--readonly` | `RCM_READONLY` | Global read-only mode |
| `--min-protocol-version` | `RCM_MIN_PROTOCOL_VERSION` | Minimum MCP protocol version (default `2025-11-25`) |
| `--stateless-http` | `RCM_STATELESS_HTTP` | Force stateless Streamable HTTP mode |
| `--oauth-mode` | `RCM_OAUTH_MODE` | `builtin` \| `external` \| `off` |
| `--public-url` | `RCM_PUBLIC_URL` | Reverse-proxy / Cloudflare Tunnel public HTTPS URL |
| `--bearer-token-ref` | `RCM_BEARER_TOKEN_REF` | Bearer secret reference (`env://VAR` or `secret://key`) |
| `--allow-local-no-auth` | `RCM_ALLOW_LOCAL_NO_AUTH` | Allow unauthenticated loopback debugging (`127.0.0.1` only) |
| `--hashline` | `RCM_HASHLINE` | Enable Hashline anchor editing |
| `--dlp-mode` | `RCM_DLP_MODE` | DLP mode: `strict` \| `reversible` |
| `--audit-file` | `RCM_AUDIT_FILE` | Optional JSONL audit log file path |
| `--audit-stderr` | `RCM_AUDIT_STDERR` | Emit JSONL audit events to `stderr` (default `true`) |

---

## Project Layout

```text
.
├── cmd/
│   ├── remote-coding-mcp/      # Headless CLI entrypoint (zero GUI dependencies)
│   └── remote-coding-mcp-gui/  # Viva native desktop entrypoint
├── configs/
│   └── config.example.yaml     # Annotated configuration template
├── docs/
│   ├── architecture/           # Architecture, security, editing & design docs (01–07)
│   ├── images/                 # Desktop screenshots & flow diagrams
│   └── usage-cloudflare-quick-tunnel.md  # Cloudflare Quick Tunnel usage guide
└── internal/
    ├── audit/                  # Daily-rolling JSONL audit logging, query & export
    ├── command/                # Controlled command execution, policy, approval & grants
    ├── config/                 # Config loading, validation, override tracking & atomic save
    ├── dlp/                    # Whole-file sensitive data detection & redaction
    ├── editing/                # ETag optimistic locking, exact edit & Hashline editing
    ├── gateway/                # External MCP upstream proxy, allowlists & outbound OAuth2
    ├── gui/                    # Viva declarative desktop UI, themes & controller
    ├── i18n/                   # English & Simplified Chinese localization
    ├── runtime/                # Shared runtime state, hot reload & session lifecycle
    ├── sandbox/                # Path canonicalization, traversal/symlink guards & blacklist
    ├── secretstore/            # OS keychain & env:// / secret:// resolution
    ├── skills/                 # Global/workspace SKILL.md discovery & SHA-256 approval
    ├── transport/              # MCP tool registration, HTTP security & OAuth 2.0/2.1
    └── workspace/              # Workspace read/write, search & safe image handling
```

---

## Development, Testing & Regenerating Screenshots

```bash
# Static analysis
go vet ./...

# Full unit & integration test suite
go test -count=1 ./...

# Verify CLI has zero GUI dependencies
go list -f '{{.Deps}}' ./cmd/remote-coding-mcp | grep -E 'viva|internal/gui'

# Regenerate real GUI PNG screenshots via Viva headless renderer (docs/images/gui-*.png)
go test -tags docshots -run TestGenerateDocScreenshots -v ./internal/gui
```

---

## Security Boundaries

- **Path sandbox covers built-in tools only**: Proxied external MCP servers and command subprocesses run with their own OS privileges; working-directory and allowlist rules do not replace OS-level isolation.
- **Rule-based DLP redaction**: Encoded, split, or image-embedded secrets may evade text rules—enable `image_read_enabled` with care.
- **No plaintext secrets in config or logs**: Always reference tokens via `secret://` or `env://`; audit logs strip tokens, approval codes, and file contents by default.

---

## Documentation

- **[Usage Guide · Exposing Public MCP via Cloudflare Quick Tunnel (ZH)](./docs/usage-cloudflare-quick-tunnel.md)**
- **Architecture & Design Docs ([`docs/architecture/`](./docs/architecture/README.md))**:
  - [01 · Architecture & Modules](./docs/architecture/01-architecture.md)
  - [02 · Security & DLP](./docs/architecture/02-security-and-dlp.md)
  - [03 · Editing & Hashline](./docs/architecture/03-hashline-editing.md)
  - [04 · MCP Tools & Gateway](./docs/architecture/04-mcp-gateway-and-tools.md)
  - [05 · Viva GUI, Config & Roadmap](./docs/architecture/05-viva-gui-and-roadmap.md)
  - [06 · Acceptance & Performance Review](./docs/architecture/06-design-review.md)
  - [07 · Controlled Command Execution](./docs/architecture/07-command-execution.md)

---

## Prebuilt Releases & Automated Builds

GitHub Actions ([`.github/workflows/release.yml`](./.github/workflows/release.yml)) runs verification, builds `CGO_ENABLED=0` binaries plus `SHA256SUMS.txt`, and publishes a GitHub Release automatically when a semantic version tag such as `v0.0.1` is pushed:

- **Windows (`amd64` / `arm64`)**: `.zip` archives for both headless CLI (`remote-coding-mcp.exe`) and desktop GUI (`remote-coding-mcp-gui.exe` built with `-H=windowsgui` and embedded icon resources).
- **Linux Universal Portable Archives (`amd64` / `arm64`)**: `.tar.gz` archives for both fully static CLI (compatible with glibc and Alpine/musl) and desktop GUI (`CGO_ENABLED=0`, no build-host glibc pinning, bundled with `.desktop` entry and icon).
- **Linux Distribution Packages (`amd64` / `arm64`)**: `.deb` (Debian / Ubuntu / Mint / Deepin / UOS), `.rpm` (Fedora / RHEL / Rocky / Alma / CentOS / openSUSE), `.pkg.tar.zst` (Arch / Manjaro), and `.apk` (Alpine CLI).

> Linux desktop GUI dynamically loads system `libxcb`, `libpango`, and `libcairo` at runtime (`libvulkan` and `libxcb-cursor` recommended; falls back to CPU rendering if Vulkan is unavailable).

---

## License

This project is licensed under the [MIT License](./LICENSE).
