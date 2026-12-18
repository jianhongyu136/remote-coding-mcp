package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
)

type ctxKey string

const (
	ctxKeyPrincipal         ctxKey = "rcm_principal"
	ctxKeyTransport         ctxKey = "rcm_transport"
	ctxKeyClientAddr        ctxKey = "rcm_client_addr"
	ctxKeyToolAuditStarted  ctxKey = "rcm_tool_audit_started"
	defaultProgressInterval        = 10 * time.Second
)

// WithCallMeta 将当前请求的授权主体、传输类型与客户端地址注入上下文。
func WithCallMeta(ctx context.Context, principal, transportName, clientAddr string) context.Context {
	ctx = context.WithValue(ctx, ctxKeyPrincipal, principal)
	ctx = context.WithValue(ctx, ctxKeyTransport, transportName)
	ctx = context.WithValue(ctx, ctxKeyClientAddr, clientAddr)
	return ctx
}

func callMetaFromContext(ctx context.Context, defaultTransport string) (principal, transportName, clientAddr string) {
	if v, ok := ctx.Value(ctxKeyPrincipal).(string); ok && v != "" {
		principal = v
	} else {
		principal = "local"
	}
	if v, ok := ctx.Value(ctxKeyTransport).(string); ok && v != "" {
		transportName = v
	} else {
		transportName = defaultTransport
	}
	if v, ok := ctx.Value(ctxKeyClientAddr).(string); ok {
		clientAddr = v
	}
	return principal, transportName, clientAddr
}

// ExternalToolSpec 描述由网关注册到统一工具目录的外部 MCP 工具定义。
type ExternalToolSpec struct {
	CompositeName string
	UpstreamID    string
	Workspaces    []string
	Access        string // "read" | "write"
	Tool          *mcp.Tool
	Handler       func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, dlp.Summary, error)
}

// ExternalCatalogProvider 为 MCPServer 提供当前已批准的外部工具清单。
type ExternalCatalogProvider interface {
	PublishedTools() []ExternalToolSpec
}

// SessionInfo 描述当前活跃的 MCP 客户端连接会话（供会话管理实时展示）。
type SessionInfo struct {
	SessionID    string    `json:"session_id"`
	Principal    string    `json:"principal,omitempty"`
	Transport    string    `json:"transport,omitempty"`
	ClientAddr   string    `json:"client_addr,omitempty"`
	LastTool     string    `json:"last_tool,omitempty"`
	ConnectedAt  time.Time `json:"connected_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	RequestCount int64     `json:"request_count"`
}

// MCPServer 封装官方 MCP Go SDK 服务端，统一管理工具目录筛选、二次授权与调用审计。
type MCPServer struct {
	rt                *runtime.Runtime
	defaultTransport  string
	supportedVersions []string
	server            *mcp.Server
	unsubCatalog      func()
	unsubTokenRot     func()

	mu                sync.Mutex
	registeredTools   map[string]string // 工具名 -> read / write / exec
	registeredPrompts map[string]string // 已发布的 MCP Prompts（来自活跃 Skills）：name -> digest
	externalProvider  ExternalCatalogProvider
	sessionMeta       map[string]*SessionInfo // sessionID -> metadata
	progressInterval  time.Duration
}

// NewMCPServer 创建并注册所有当前允许发布的内置工具，同时订阅运行期目录变化事件。
func NewMCPServer(rt *runtime.Runtime, transportName string) *MCPServer {
	minVer := strings.TrimSpace(rt.Config().Server.MinProtocolVersion)
	if minVer == "" {
		minVer = config.DefaultMinProtocolVersion
	}
	supported := filterSupportedProtocolVersions(minVer)
	var initialInstructions string
	if sk := rt.Skills(); sk != nil {
		initialInstructions = sk.BuildServerInstructions()
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "remote-coding-mcp",
		Title:   i18n.T("app.name"),
		Version: buildinfo.ProtocolVersion(),
	}, &mcp.ServerOptions{
		SupportedProtocolVersions: supported,
		Instructions:              initialInstructions,
	})

	s := &MCPServer{
		rt:                rt,
		defaultTransport:  transportName,
		supportedVersions: supported,
		server:            srv,
		registeredTools:   make(map[string]string),
		registeredPrompts: make(map[string]string),
		sessionMeta:       make(map[string]*SessionInfo),
		progressInterval:  defaultProgressInterval,
	}
	// 安装接收中间件：对任何因目录隐藏/停用/未知而被调用的 tools/call 执行拒绝审计与确定性错误码返回（docs/01 & docs/02）
	srv.AddReceivingMiddleware(s.toolAccessMiddleware)
	s.SyncCatalog()
	s.unsubCatalog = rt.OnCatalogChanged(s.SyncCatalog)
	s.unsubTokenRot = rt.OnTokenRotated(func() {
		go s.DisconnectAllSessions()
	})
	return s
}

// Streamable HTTP 的会话上下文来自首次建连，后续 POST 的令牌可能已经刷新或降权。
func requestTokenInfo(ctx context.Context, req mcp.Request) *auth.TokenInfo {
	if extra := req.GetExtra(); extra != nil && extra.TokenInfo != nil {
		return extra.TokenInfo
	}
	return auth.TokenInfoFromContext(ctx)
}

func (s *MCPServer) requestAudit(ctx context.Context, req mcp.Request, tool, source string) (string, audit.Event) {
	if started, ok := ctx.Value(ctxKeyToolAuditStarted).(*bool); ok {
		*started = true
	}
	principal, transport, addr := callMetaFromContext(ctx, s.defaultTransport)
	ev := audit.Event{
		RequestID: newRequestID(), Transport: transport, ClientAddr: addr,
		Tool: tool, Source: source, Outcome: audit.OutcomeAllowed,
	}
	if sess, ok := req.GetSession().(*mcp.ServerSession); ok && sess != nil {
		ev.SessionID = sess.ID()
		// 无状态 HTTP 每个请求都是临时会话，不应长期保留其指针键。
		if req.GetExtra() == nil || transport != config.TransportStreamableHTTP || ev.SessionID != "" {
			s.touchSession(sessionKey(sess), principal, transport, addr, tool)
		}
	}
	if ti := requestTokenInfo(ctx, req); ti != nil {
		id, _ := ti.Extra["client_id"].(string)
		ev.ClientRef = audit.Reference("client", id)
	}
	return principal, ev
}

func (s *MCPServer) toolAccessMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		case "initialize", "tools/list", "prompts/list":
			start := time.Now()
			result, err := next(ctx, method, req)
			principal, ev := s.requestAudit(ctx, req, method, "mcp")
			if err != nil {
				ev.Outcome = audit.OutcomeError
			} else if initRes, ok := result.(*mcp.InitializeResult); ok {
				if sk := s.rt.Skills(); sk != nil {
					initRes.Instructions = sk.BuildServerInstructions()
				} else {
					initRes.Instructions = ""
				}
			} else if list, ok := result.(*mcp.ListToolsResult); ok {
				ti := requestTokenInfo(ctx, req)
				canWrite := s.hasOAuthWriteScope(ti)
				caller := s.commandCaller(ti, principal, ev.Transport, ev.SessionID)
				canExec := s.rt.Command().Policy().CheckCallerAuthorization(caller) == nil
				// SDK 为每次查询创建独立切片，不修改全局工具或其他会话的目录。
				s.mu.Lock()
				list.Tools = slices.DeleteFunc(list.Tools, func(tool *mcp.Tool) bool {
					switch s.registeredTools[tool.Name] {
					case "read":
						return false
					case "write":
						return !canWrite
					case "exec":
						return !canExec
					}
					return true
				})
				s.mu.Unlock()
			}
			ev.DurationMS = time.Since(start).Milliseconds()
			s.rt.Audit().Record(ev)
			return result, err
		case "prompts/get":
			gp, ok := req.(*mcp.GetPromptRequest)
			if !ok || gp.Params == nil {
				break
			}
			name := gp.Params.Name
			s.mu.Lock()
			_, registered := s.registeredPrompts[name]
			s.mu.Unlock()
			if !registered {
				code := workspace.CodeNotFound
				msg := "skill prompt not found"
				if sk := s.rt.Skills(); sk == nil || !sk.HasActiveSkills() {
					code = workspace.CodeFeatureDisabled
					msg = "skills are disabled or no active skills are available"
				}
				_, ev := s.requestAudit(ctx, req, "prompts/get:"+name, "builtin")
				ev.TargetPath = name
				ev.Outcome, ev.DenyReason = audit.OutcomeDenied, code
				s.rt.Audit().Record(ev)
				return nil, fmt.Errorf("%s: %s", code, msg)
			}
		case "tools/call":
			call, ok := req.(*mcp.CallToolRequest)
			if !ok || call.Params == nil {
				break
			}
			name := call.Params.Name
			s.mu.Lock()
			access, registered := s.registeredTools[name]
			s.mu.Unlock()
			// exec 在命令执行器内按调用者身份和工作区策略独立核权。
			if access == "read" || access == "exec" || (access == "write" && s.hasOAuthWriteScope(requestTokenInfo(ctx, req))) {
				// SDK 在进入工具处理器前校验参数。只为尚未交给处理器的请求补记审计。
				var started bool
				start := time.Now()
				result, err := next(context.WithValue(ctx, ctxKeyToolAuditStarted, &started), method, req)
				if !started {
					_, ev := s.requestAudit(ctx, req, name, "builtin")
					ev.DurationMS = time.Since(start).Milliseconds()
					ev.Outcome, ev.DenyReason = audit.OutcomeError, workspace.CodeInvalidParams
					if name == "edit_file" {
						var args struct {
							ETag *string `json:"expected_etag"`
						}
						if len(call.Params.Arguments) == 0 || (json.Unmarshal(call.Params.Arguments, &args) == nil && args.ETag == nil) {
							ev.DenyReason = editing.CodeETagRequired
							result, err = toolErrorResult(ev.DenyReason, "expected_etag is required"), nil
						}
					}
					s.rt.Audit().Record(ev)
				}
				return result, err
			}
			code, msg, source := s.classifyHiddenTool(name)
			if registered {
				code, msg = "ERR_INSUFFICIENT_SCOPE", "OAuth token lacks required scope mcp:write for write tools"
			}
			_, ev := s.requestAudit(ctx, req, name, source)
			ev.Outcome, ev.DenyReason = audit.OutcomeDenied, code
			s.rt.Audit().Record(ev)
			return toolErrorResult(code, msg), nil
		}
		return next(ctx, method, req)
	}
}

func (s *MCPServer) classifyHiddenTool(name string) (code, msg, source string) {
	switch name {
	case "edit_file", "write_file", "write_image", "create_dir", "move_files":
		return workspace.CodeReadOnly, "write operations are disabled in read-only mode", "builtin"
	case "delete_file":
		if s.rt.Snapshot().EffectiveReadOnly {
			return workspace.CodeReadOnly, "delete_file is disabled in read-only mode", "builtin"
		}
		return workspace.CodeFeatureDisabled, "delete_file is disabled across all workspaces", "builtin"
	case "read_image":
		return workspace.CodeFeatureDisabled, "read_image is disabled across all workspaces", "builtin"
	case "list_skills", "get_skill":
		return workspace.CodeFeatureDisabled, "skills are disabled or no active skills are available", "builtin"
	case "run_command", "command_status", "cancel_command":
		if s.rt.Snapshot().EffectiveReadOnly || !s.rt.Workspace().HasAnyWritableWorkspace() {
			return command.CodeReadOnlyMode, name + " is disabled in read-only mode", "builtin"
		}
		return command.CodeFeatureDisabled, name + " is disabled across all workspaces", "builtin"
	default:
		if idx := strings.Index(name, "__"); idx > 0 {
			upID := name[:idx]
			return "ERR_TOOL_NOT_ALLOWED", "external tool is not approved, paused, or disabled", "upstream:" + upID
		}
		return "ERR_TOOL_NOT_ALLOWED", "tool is not available", "builtin"
	}
}

// sessionKey 返回会话的唯一标识；对于 stdio / 内存等未分配 Mcp-Session-Id 的连接，
// 回退为基于会话实例指针的稳定标识，确保实时会话管理可覆盖全部传输协议。
func sessionKey(sess *mcp.ServerSession) string {
	if sess == nil {
		return ""
	}
	if id := strings.TrimSpace(sess.ID()); id != "" {
		return id
	}
	return fmt.Sprintf("local-%p", sess)
}

// touchSession 记录或更新活跃会话的调用方元信息与最近活动时间。
func (s *MCPServer) touchSession(sessionID, principal, trName, clientAddr, toolName string) {
	if sessionID == "" {
		return
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	info, ok := s.sessionMeta[sessionID]
	if !ok {
		info = &SessionInfo{
			SessionID:   sessionID,
			ConnectedAt: now,
		}
		s.sessionMeta[sessionID] = info
	}
	if principal != "" {
		info.Principal = principal
	}
	if trName != "" {
		info.Transport = trName
	}
	if clientAddr != "" {
		info.ClientAddr = clientAddr
	}
	if toolName != "" {
		info.LastTool = toolName
	}
	info.LastActiveAt = now
	info.RequestCount++
}

// ListSessions 返回当前所有实时活跃的 MCP 客户端会话快照（同步清理已断开会话元数据）。
func (s *MCPServer) ListSessions() []SessionInfo {
	now := time.Now().UTC()
	liveIDs := make(map[string]struct{})
	for sess := range s.server.Sessions() {
		id := sessionKey(sess)
		if id == "" {
			continue
		}
		liveIDs[id] = struct{}{}
	}

	s.mu.Lock()
	// 清理已断开连接的元数据
	for id := range s.sessionMeta {
		if _, alive := liveIDs[id]; !alive {
			delete(s.sessionMeta, id)
		}
	}
	out := make([]SessionInfo, 0, len(liveIDs))
	for id := range liveIDs {
		info, ok := s.sessionMeta[id]
		if !ok {
			info = &SessionInfo{
				SessionID:    id,
				Transport:    s.defaultTransport,
				ConnectedAt:  now,
				LastActiveAt: now,
			}
			s.sessionMeta[id] = info
		}
		out = append(out, *info)
	}
	s.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].ConnectedAt.Equal(out[j].ConnectedAt) {
			return out[i].ConnectedAt.After(out[j].ConnectedAt)
		}
		return out[i].SessionID < out[j].SessionID
	})
	return out
}

// DisconnectSession 主动断开指定 ID 的活跃 MCP 会话。
func (s *MCPServer) DisconnectSession(sessionID string) bool {
	target := strings.TrimSpace(sessionID)
	if target == "" {
		return false
	}
	found := false
	for sess := range s.server.Sessions() {
		if sessionKey(sess) == target {
			_ = sess.Close()
			found = true
			break
		}
	}
	if found {
		s.mu.Lock()
		delete(s.sessionMeta, target)
		s.mu.Unlock()
		if s.rt != nil && s.rt.Audit() != nil {
			s.rt.Audit().Record(audit.Event{
				SessionID: target,
				Tool:      "disconnect_session",
				Source:    "runtime",
				Outcome:   audit.OutcomeAllowed,
			})
		}
	}
	return found
}

// DisconnectAllSessions 关闭所有已连接的 MCP 服务端会话（用于令牌轮换时撤销旧有状态会话）。
func (s *MCPServer) DisconnectAllSessions() {
	for sess := range s.server.Sessions() {
		if sess != nil {
			_ = sess.Close()
		}
	}
	s.mu.Lock()
	clear(s.sessionMeta)
	s.mu.Unlock()
}

// SetExternalProvider 挂载外部 MCP 工具目录提供者并立即同步目录。
func (s *MCPServer) SetExternalProvider(p ExternalCatalogProvider) {
	s.mu.Lock()
	s.externalProvider = p
	s.mu.Unlock()
	s.SyncCatalog()
}

// Server 返回底层官方 MCP SDK Server（可用于 Stdio、InMemory、StreamableHTTP 或 LegacySSE）。
func (s *MCPServer) Server() *mcp.Server {
	return s.server
}

// SupportedVersions 返回本服务端协商通告的 MCP 协议版本列表（最新优先，默认 >= 2025-11-25）。
func (s *MCPServer) SupportedVersions() []string {
	return append([]string(nil), s.supportedVersions...)
}

func filterSupportedProtocolVersions(minVer string) []string {
	all := mcp.SupportedProtocolVersions()
	out := make([]string, 0, len(all))
	for _, v := range all {
		if v >= minVer {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

// Close 取消目录与令牌轮换订阅。
func (s *MCPServer) Close() {
	if s.unsubCatalog != nil {
		s.unsubCatalog()
	}
	if s.unsubTokenRot != nil {
		s.unsubTokenRot()
	}
}

// SyncCatalog 根据当前实例的只读状态、工作区权限与外部审批路由表，动态增删对外可见工具。
// SDK 的 AddTool / RemoveTools 会自动向已连接客户端发送 notifications/tools/list_changed。
func (s *MCPServer) SyncCatalog() {
	s.mu.Lock()
	defer s.mu.Unlock()

	ws := s.rt.Workspace()
	writable := ws.HasAnyWritableWorkspace()
	deletable := ws.HasAnyDeletableWorkspace()
	imageEnabled := ws.HasAnyImageWorkspace()
	execEnabled := ws.HasAnyExecWorkspace()

	desired := make(map[string]struct{})
	register := func(name, access string, add func()) {
		if access != "read" && access != "write" && access != "exec" {
			return
		}
		desired[name] = struct{}{}
		// 始终以最新定义覆盖（如外部工具签名变化或内置模式切换），SDK 支持幂等替换
		add()
		s.registeredTools[name] = access
	}

	// 内置只读工具（始终可见）
	register("list_workspaces", "read", s.addListWorkspaces)
	register("list_dir", "read", s.addListDir)
	register("find_files", "read", s.addFindFiles)
	register("file_stat", "read", s.addFileStat)
	register("read_file", "read", s.addReadFile)
	register("search_content", "read", s.addSearchContent)

	if imageEnabled {
		register("read_image", "read", s.addReadImage)
	}
	sk := s.rt.Skills()
	if sk != nil && sk.HasActiveSkills() {
		register("list_skills", "read", s.addListSkills)
		register("get_skill", "read", s.addGetSkill)
	}

	// 内置写工具：仅当存在可写工作区且未处于全局/临时只读时在目录中可见
	if writable {
		register("edit_file", "write", s.addEditFile)
		register("write_file", "write", s.addWriteFile)
		register("write_image", "write", s.addWriteImage)
		register("create_dir", "write", s.addCreateDir)
		register("move_files", "write", s.addMoveFiles)
	}
	if deletable {
		register("delete_file", "write", s.addDeleteFile)
	}
	if execEnabled {
		register("run_command", "exec", s.addRunCommand)
		register("command_status", "exec", s.addCommandStatus)
		register("cancel_command", "exec", s.addCancelCommand)
	}

	// 外部已批准工具（只读时仅保留明确标记为 read 的外部工具）
	if s.externalProvider != nil {
		for _, ext := range s.externalProvider.PublishedTools() {
			if ext.Access != "read" && ext.Access != "write" {
				continue // 未声明权限的工具禁止发布
			}
			if ext.Access == "write" && ws.IsWorkspacesReadOnly(ext.Workspaces) {
				continue
			}
			spec := ext
			register(spec.CompositeName, spec.Access, func() {
				s.addExternalTool(spec)
			})
		}
	}

	// 移除不再允许可见的工具
	var toRemove []string
	for name := range s.registeredTools {
		if _, keep := desired[name]; !keep {
			toRemove = append(toRemove, name)
		}
	}
	if len(toRemove) > 0 {
		s.server.RemoveTools(toRemove...)
		for _, name := range toRemove {
			delete(s.registeredTools, name)
		}
	}

	// 同步活跃 Skills 到 MCP Prompts（支持 Claude Code / Cursor 等客户端的 prompts/list 与 prompts/get）
	// 仅在 Prompt 新增或摘要变更时重新注册，避免无关 SyncCatalog 触发冗余 notifications/prompts/list_changed
	desiredPrompts := make(map[string]string)
	if sk != nil {
		for _, sum := range sk.ListActive() {
			digest := sum.Description + "|" + sum.ContentHash + "|" + sum.WorkspaceID
			desiredPrompts[sum.Name] = digest
			if prev, exists := s.registeredPrompts[sum.Name]; !exists || prev != digest {
				s.addSkillPrompt(sum)
				s.registeredPrompts[sum.Name] = digest
			}
		}
	}
	var promptsToRemove []string
	for name := range s.registeredPrompts {
		if _, keep := desiredPrompts[name]; !keep {
			promptsToRemove = append(promptsToRemove, name)
		}
	}
	if len(promptsToRemove) > 0 {
		s.server.RemovePrompts(promptsToRemove...)
		for _, name := range promptsToRemove {
			delete(s.registeredPrompts, name)
		}
	}
}

// --- 统一调用包装与审计 ---

type auditInfo struct {
	workspaceID    string
	targetPath     string
	dlpSummary     dlp.Summary
	mediaUnscanned bool
	sensitiveEdit  bool
}

func (s *MCPServer) executeTool(
	ctx context.Context,
	toolName, source string,
	req *mcp.CallToolRequest,
	fn func(callCtx context.Context, principal string) (*mcp.CallToolResult, auditInfo, error),
) (*mcp.CallToolResult, error) {
	start := time.Now()
	principal, ev := s.requestAudit(ctx, req, toolName, source)
	callCtx, done, err := s.rt.BeginCall(ctx)
	if err != nil {
		ev.Outcome, ev.DenyReason = audit.OutcomeDenied, "ERR_SERVER_STOPPING"
		s.rt.Audit().Record(ev)
		return toolErrorResult(ev.DenyReason, "server is stopping"), nil
	}
	defer done()

	res, info, err := fn(callCtx, principal)
	ev.DurationMS = time.Since(start).Milliseconds()
	ev.WorkspaceID, ev.TargetPath = info.workspaceID, info.targetPath
	ev.DLPTriggered = info.dlpSummary.Triggered
	ev.DLPRules = info.dlpSummary.Rules
	ev.DLPMatchCount = info.dlpSummary.MatchCount
	ev.MediaUnscanned, ev.SensitiveEdit = info.mediaUnscanned, info.sensitiveEdit
	if err != nil {
		ev.Outcome, ev.DenyReason = audit.OutcomeError, workspace.ErrorCode(err)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			ev.Outcome, ev.DenyReason = audit.OutcomeCancelled, "ERR_TIMEOUT"
		case errors.Is(err, context.Canceled):
			ev.Outcome, ev.DenyReason = audit.OutcomeCancelled, "ERR_CANCELLED"
		case isDenyCode(ev.DenyReason):
			ev.Outcome = audit.OutcomeDenied
		}
		res = toolErrorResult(ev.DenyReason, safeErrorMessage(ev.DenyReason, err))
	}
	s.rt.Audit().Record(ev)
	return res, nil
}

func isDenyCode(code string) bool {
	switch code {
	case workspace.CodePermissionDenied,
		workspace.CodeReadOnly,
		workspace.CodeFeatureDisabled,
		editing.CodeProtectedContent,
		"ERR_DLP_BLOCKED",
		"ERR_TOOL_PAUSED",
		"ERR_TOOL_NOT_ALLOWED",
		"ERR_INSUFFICIENT_SCOPE":
		return true
	default:
		return false
	}
}

func safeErrorMessage(code string, err error) string {
	var te *workspace.ToolError
	if errors.As(err, &te) {
		return te.Error()
	}
	var ee *editing.Error
	if errors.As(err, &ee) {
		return ee.Error()
	}
	if errors.Is(err, context.Canceled) {
		return "ERR_CANCELLED: request cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "ERR_TIMEOUT: request timed out"
	}
	return fmt.Sprintf("%s: operation failed", code)
}

func toolErrorResult(code, msg string) *mcp.CallToolResult {
	payload, _ := json.Marshal(map[string]string{
		"error_code": code,
		"message":    msg,
	})
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(payload)},
		},
	}
}

func jsonTextResult(v any) (*mcp.CallToolResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: string(b)},
		},
	}, nil
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// --- 内置工具注册 ---

func (s *MCPServer) addListWorkspaces() {
	type in struct{}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "list_workspaces",
		Description: "List configured workspace IDs, display names, effective read-only state, and image/delete permissions.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "list_workspaces", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out := map[string]any{"workspaces": s.rt.Workspace().ListWorkspaces()}
			r, err := jsonTextResult(out)
			return r, auditInfo{}, err
		})
		return res, nil, err
	})
}

func (s *MCPServer) addListSkills() {
	type in struct{}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "list_skills",
		Description: "List active operator-managed and approved workspace skills (name, description, source, bundled resources). Call get_skill to load a skill's full instructions before following it.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "list_skills", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			sk := s.rt.Skills()
			var list []skills.SkillSummary
			if sk != nil {
				if s.rt.Config().Skills.AllowWorkspace {
					sk.Reload()
				}
				list = sk.ListActive()
			}
			if list == nil {
				list = []skills.SkillSummary{}
			}
			r, err := jsonTextResult(map[string]any{"skills": list})
			return r, auditInfo{}, err
		})
		return res, nil, err
	})
}

func (s *MCPServer) addGetSkill() {
	type in struct {
		Name     string `json:"name" jsonschema:"Skill name returned by list_skills or listed in this tool's description"`
		Resource string `json:"resource,omitempty" jsonschema:"Optional relative path of a bundled resource file (e.g. 'references/checklist.md') listed in the skill's resources"`
	}
	desc := "Load the full instructions (SKILL.md) or a bundled text resource file for an active skill."
	if sk := s.rt.Skills(); sk != nil {
		desc = sk.BuildGetSkillDescription()
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "get_skill",
		Description: desc,
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "get_skill", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			sk := s.rt.Skills()
			if sk == nil {
				return nil, auditInfo{}, &workspace.ToolError{Code: workspace.CodeFeatureDisabled, Message: "skills are disabled"}
			}
			name := strings.TrimSpace(args.Name)
			if name == "" {
				return nil, auditInfo{}, &workspace.ToolError{Code: workspace.CodeInvalidParams, Message: "skill name is required"}
			}
			if resPath := strings.TrimSpace(args.Resource); resPath != "" {
				out, err := sk.GetResource(name, resPath)
				if err != nil {
					return nil, auditInfo{targetPath: name + "/" + resPath}, mapSkillError(err)
				}
				r, err := jsonTextResult(out)
				return r, auditInfo{workspaceID: out.WorkspaceID, targetPath: name + "/" + out.Resource, dlpSummary: out.DLPSummary}, err
			}
			out, err := sk.GetSkill(name)
			if err != nil {
				return nil, auditInfo{targetPath: name}, mapSkillError(err)
			}
			r, err := jsonTextResult(out)
			return r, auditInfo{workspaceID: out.WorkspaceID, targetPath: out.Name, dlpSummary: out.DLPSummary}, err
		})
		return res, nil, err
	})
}

func (s *MCPServer) addSkillPrompt(sum skills.SkillSummary) {
	skillName := sum.Name
	s.server.AddPrompt(&mcp.Prompt{
		Name:        skillName,
		Description: sum.Description,
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		start := time.Now()
		_, ev := s.requestAudit(ctx, req, "prompts/get:"+skillName, "builtin")
		_, done, err := s.rt.BeginCall(ctx)
		if err != nil {
			ev.Outcome, ev.DenyReason = audit.OutcomeDenied, "ERR_SERVER_STOPPING"
			s.rt.Audit().Record(ev)
			return nil, fmt.Errorf("ERR_SERVER_STOPPING: server is stopping")
		}
		defer done()

		sk := s.rt.Skills()
		if sk == nil {
			ev.Outcome, ev.DenyReason = audit.OutcomeDenied, workspace.CodeFeatureDisabled
			ev.DurationMS = time.Since(start).Milliseconds()
			s.rt.Audit().Record(ev)
			return nil, fmt.Errorf("%s: skills are disabled", workspace.CodeFeatureDisabled)
		}
		out, err := sk.GetSkill(skillName)
		ev.DurationMS = time.Since(start).Milliseconds()
		ev.WorkspaceID = sum.WorkspaceID
		ev.TargetPath = skillName
		if err != nil {
			mapped := mapSkillError(err)
			ev.Outcome, ev.DenyReason = audit.OutcomeError, workspace.ErrorCode(mapped)
			if isDenyCode(ev.DenyReason) {
				ev.Outcome = audit.OutcomeDenied
			}
			s.rt.Audit().Record(ev)
			return nil, mapped
		}
		ev.WorkspaceID = out.WorkspaceID
		ev.DLPTriggered = out.DLPSummary.Triggered
		ev.DLPRules = out.DLPSummary.Rules
		ev.DLPMatchCount = out.DLPSummary.MatchCount
		s.rt.Audit().Record(ev)

		text := out.Body
		if len(out.Resources) > 0 {
			text += "\n\nAvailable bundled resources (load via get_skill with resource parameter): " + strings.Join(out.Resources, ", ")
		}
		return &mcp.GetPromptResult{
			Description: out.Description,
			Messages: []*mcp.PromptMessage{
				{
					Role:    "user",
					Content: &mcp.TextContent{Text: text},
				},
			},
		}, nil
	})
}

func mapSkillError(err error) error {
	switch {
	case errors.Is(err, skills.ErrSkillNotFound):
		return &workspace.ToolError{Code: workspace.CodeNotFound, Message: "skill not found"}
	case errors.Is(err, skills.ErrResourceNotFound):
		return &workspace.ToolError{Code: workspace.CodeNotFound, Message: "skill resource not found"}
	case errors.Is(err, skills.ErrSkillNotActive):
		return &workspace.ToolError{Code: workspace.CodeFeatureDisabled, Message: "skill is not active or pending approval"}
	case errors.Is(err, skills.ErrInvalidResource):
		return &workspace.ToolError{Code: workspace.CodeInvalidParams, Message: "invalid skill resource path"}
	case errors.Is(err, skills.ErrSkillTooLarge):
		return &workspace.ToolError{Code: workspace.CodeFileTooLarge, Message: "skill file exceeds max_skill_bytes limit"}
	case errors.Is(err, skills.ErrSkillBinary):
		return &workspace.ToolError{Code: workspace.CodeBinaryFile, Message: "skill file must be valid UTF-8 text"}
	default:
		return err
	}
}

func (s *MCPServer) addListDir() {
	type in struct {
		Workspace string `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces exist)"`
		Path      string `json:"path,omitempty" jsonschema:"Relative directory path ('.' for root)"`
		Limit     int    `json:"limit,omitempty" jsonschema:"Maximum entries to return (default 200)"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "list_dir",
		Description: "List single-level entries in a workspace directory, omitting blacklisted and sensitive-name paths.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "list_dir", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().ListDir(args.Workspace, args.Path, args.Limit)
			ai := auditInfo{workspaceID: resolveAuditWS(out, args.Workspace), targetPath: rel}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addFindFiles() {
	type in struct {
		Workspace string `json:"workspace,omitempty" jsonschema:"Workspace ID"`
		Path      string `json:"path,omitempty" jsonschema:"Relative starting path ('.' for root)"`
		Glob      string `json:"glob,omitempty" jsonschema:"Optional glob pattern (e.g. '*.go'). Mutually exclusive with regex."`
		Regex     string `json:"regex,omitempty" jsonschema:"Optional Go RE2 regular expression matched against workspace-relative slash paths. Mutually exclusive with glob."`
		Limit     int    `json:"limit,omitempty" jsonschema:"Maximum files to return (default 200)"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "find_files",
		Description: "Recursively find files under a workspace directory (with optional glob or Go RE2 regex path filter), pruning blacklisted paths and symlinks.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "find_files", "builtin", req, func(callCtx context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().FindFiles(callCtx, args.Workspace, args.Path, args.Glob, args.Regex, args.Limit)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addFileStat() {
	type in struct {
		Workspace string `json:"workspace,omitempty" jsonschema:"Workspace ID"`
		Path      string `json:"path" jsonschema:"Relative file or directory path"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "file_stat",
		Description: "Inspect metadata (type, size, mod_time) of a workspace path without reading file content.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "file_stat", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().FileStat(args.Workspace, args.Path)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addReadFile() {
	type in struct {
		Workspace string `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
		Path      string `json:"path" jsonschema:"Relative file path inside the workspace"`
		StartLine int    `json:"start_line,omitempty" jsonschema:"1-based inclusive starting line number (default 1)"`
		Limit     int    `json:"limit,omitempty" jsonschema:"Maximum lines to return (default 200, max 1000)"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "read_file",
		Description: "Read DLP-redacted text lines (prefixed with LINE| or LINE:HASH|) and file_etag for editing. Pass file_etag as expected_etag to edit_file/write_file/delete_file, and omit display prefixes when supplying edit text.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "read_file", "builtin", req, func(_ context.Context, principal string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().ReadFile(args.Workspace, args.Path, principal, args.StartLine, args.Limit)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
				ai.dlpSummary = out.DLPSummary
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addSearchContent() {
	type in struct {
		Workspace string `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
		Path      string `json:"path,omitempty" jsonschema:"Relative starting directory or single file path ('.' for workspace root)"`
		PathRegex string `json:"path_regex,omitempty" jsonschema:"Optional Go RE2 regular expression to pre-filter workspace-relative slash file paths before reading and DLP scanning"`
		Query     string `json:"query" jsonschema:"Case-sensitive literal text (or Go RE2 pattern when regex=true; use '(?i)' for case-insensitive) matched against redacted visible lines"`
		Regex     bool   `json:"regex,omitempty" jsonschema:"Interpret query as a Go RE2 regular expression instead of literal text (default false)"`
		Limit     int    `json:"limit,omitempty" jsonschema:"Maximum matching lines to return (default 100)"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "search_content",
		Description: "Search visible DLP-redacted text across workspace files (with optional path_regex pre-filtering) using literal or Go RE2 regex matching.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "search_content", "builtin", req, func(callCtx context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().SearchContent(callCtx, args.Workspace, args.Path, args.PathRegex, args.Query, args.Regex, args.Limit)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
				ai.dlpSummary = out.DLPSummary
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addReadImage() {
	type in struct {
		Workspace    string `json:"workspace,omitempty" jsonschema:"Workspace ID"`
		Path         string `json:"path" jsonschema:"Relative image file path (PNG, JPEG, WebP, GIF)"`
		MaxDimension int    `json:"max_dimension,omitempty" jsonschema:"Optional max width/height in pixels (default 1600)"`
		Format       string `json:"format,omitempty" jsonschema:"Optional output encoding: png or jpeg"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "read_image",
		Description: "Read and downscale a workspace image (metadata stripped) when image_read_enabled is granted for that workspace.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "read_image", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().ReadImage(args.Workspace, args.Path, args.MaxDimension, args.Format)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel, mediaUnscanned: true}
			if out != nil {
				ai.workspaceID = out.Workspace
			}
			if err != nil {
				ai.mediaUnscanned = false
				return nil, ai, err
			}
			metaJSON, _ := json.Marshal(out)
			return &mcp.CallToolResult{
				Content: []mcp.Content{
					&mcp.TextContent{Text: string(metaJSON)},
					&mcp.ImageContent{
						Data:     out.Data,
						MIMEType: out.MIMEType,
					},
				},
			}, ai, nil
		})
		return res, nil, err
	})
}

func (s *MCPServer) addEditFile() {
	// 由 SDK 在解码为 Go 零值前校验，显式空串和省略字段的语义不同。
	input, err := jsonschema.For[workspace.EditFileRequest](nil)
	if err != nil {
		panic(err)
	}
	if len(s.rt.Config().EnabledWorkspaces()) > 1 {
		input.Required = append(input.Required, "workspace")
	}
	description := "Replace a unique exact match (or all matches with replace_all=true). Pass the latest file_etag from read_file, edit_file, or write_file as expected_etag; omit LINE| display prefixes, set new_string='' to delete, and run multiple edits to the same file sequentially using each newly returned file_etag."
	if s.rt.Workspace().HashlineEnabled() {
		description = "Atomically apply non-overlapping edits using LINE:HASH anchors from read_file/search_content with the latest file_etag (from read_file, edit_file, or write_file) as expected_etag. Omit LINE:HASH| display prefixes in content; omit content for delete."
		for _, key := range []string{"old_string", "new_string", "start_line", "end_line", "replace_all"} {
			delete(input.Properties, key)
		}
		input.Required = append(input.Required, "edits")
		edits := input.Properties["edits"]
		edits.Type, edits.Types, edits.MinItems = "array", nil, new(1)
		item := edits.Items
		item.Properties["op"].Enum = []any{"replace", "delete", "insert_before", "insert_after"}
		item.If = &jsonschema.Schema{Properties: map[string]*jsonschema.Schema{"op": {Enum: []any{"delete"}}}}
		item.Else = &jsonschema.Schema{Required: []string{"content"}}
		item.Then = &jsonschema.Schema{Not: &jsonschema.Schema{Required: []string{"content"}}}
	} else {
		delete(input.Properties, "edits")
		input.Required = append(input.Required, "old_string", "new_string")
		input.Properties["old_string"].MinLength = new(1)
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "edit_file",
		InputSchema: input,
		Description: description,
	}, func(ctx context.Context, req *mcp.CallToolRequest, args workspace.EditFileRequest) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "edit_file", "builtin", req, func(_ context.Context, principal string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().EditFile(args, principal)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
				ai.dlpSummary = out.DLPSummary
				ai.sensitiveEdit = out.SensitiveKept
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addWriteFile() {
	type in struct {
		Workspace    string `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
		Path         string `json:"path" jsonschema:"Relative file path inside the workspace (parent directory must exist; use create_dir first if needed)"`
		Content      string `json:"content" jsonschema:"Full UTF-8 text file content to write"`
		CreateOnly   *bool  `json:"create_only,omitempty" jsonschema:"Default true (fail if file exists). Set false with expected_etag to overwrite an existing non-protected file"`
		ExpectedETag string `json:"expected_etag,omitempty" jsonschema:"Latest file_etag from read_file/edit_file/write_file (required when create_only=false)"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "write_file",
		Description: "Create a new UTF-8 text file (default create_only=true) or overwrite an existing non-protected file (create_only=false with expected_etag). Returns the new file_etag for follow-up edits.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "write_file", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			createOnly := true
			if args.CreateOnly != nil {
				createOnly = *args.CreateOnly
			}
			out, rel, err := s.rt.Workspace().WriteFile(args.Workspace, args.Path, args.Content, createOnly, args.ExpectedETag)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
				ai.dlpSummary = out.DLPSummary
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addWriteImage() {
	type in struct {
		Workspace     string `json:"workspace,omitempty" jsonschema:"Workspace ID"`
		Path          string `json:"path" jsonschema:"Relative destination image path (.png, .jpg, .jpeg, .webp, .gif)"`
		ContentBase64 string `json:"content_base64" jsonschema:"Base64-encoded PNG/JPEG/WebP/GIF image bytes (optional data:image/...;base64, prefix allowed)"`
		Overwrite     bool   `json:"overwrite,omitempty" jsonschema:"Default false (refuse overwriting existing files). Set true to replace an existing file."`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "write_image",
		Description: "Write a base64-encoded PNG, JPEG, WebP, or GIF image into a workspace with signature, full decode, extension, and pixel-limit validation.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "write_image", "builtin", req, func(execCtx context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().WriteImage(execCtx, workspace.WriteImageRequest{
				Workspace:     args.Workspace,
				Path:          args.Path,
				ContentBase64: args.ContentBase64,
				Overwrite:     args.Overwrite,
			})
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel, mediaUnscanned: true}
			if out != nil {
				ai.workspaceID = out.Workspace
			}
			if err != nil {
				ai.mediaUnscanned = false
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addCreateDir() {
	type in struct {
		Workspace string `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
		Path      string `json:"path" jsonschema:"Relative directory path to create (creates missing parent directories automatically)"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "create_dir",
		Description: "Safely create a directory path (including missing parent directories, like mkdir -p) within a workspace without following symlinks.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "create_dir", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().CreateDir(args.Workspace, args.Path)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addMoveFiles() {
	type in struct {
		Workspace  string                   `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
		Items      []workspace.MoveFileItem `json:"items,omitempty" jsonschema:"Explicit list of {from, to} moves (1..100). Mutually exclusive with match_regex."`
		FromDir    string                   `json:"from_dir,omitempty" jsonschema:"Base directory to walk when using match_regex (default '.')."`
		MatchRegex string                   `json:"match_regex,omitempty" jsonschema:"Go RE2 regular expression matched against workspace-relative slash paths. Use with to_dir or replace."`
		ToDir      string                   `json:"to_dir,omitempty" jsonschema:"Existing destination directory for regex-matched files (preserves basename). Mutually exclusive with replace."`
		Replace    string                   `json:"replace,omitempty" jsonschema:"Replacement template applied via Go regexp.ReplaceAllString on matched paths (e.g. 'docs/arch/$1'). Mutually exclusive with to_dir."`
		DryRun     bool                     `json:"dry_run,omitempty" jsonschema:"If true, pre-validate and return planned moves without modifying files."`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "move_files",
		Description: "Move one or more regular files within the same workspace without overwriting existing targets. Supports explicit items or Go RE2 match_regex with to_dir/replace, plus dry_run.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "move_files", "builtin", req, func(execCtx context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().MoveFiles(execCtx, workspace.MoveFilesRequest{
				Workspace:  args.Workspace,
				Items:      args.Items,
				FromDir:    args.FromDir,
				MatchRegex: args.MatchRegex,
				ToDir:      args.ToDir,
				Replace:    args.Replace,
				DryRun:     args.DryRun,
			})
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

func (s *MCPServer) addDeleteFile() {
	type in struct {
		Workspace    string `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
		Path         string `json:"path" jsonschema:"Relative file path to delete"`
		ExpectedETag string `json:"expected_etag,omitempty" jsonschema:"Optional file_etag from read_file/edit_file/write_file; verified before deletion if provided"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "delete_file",
		Description: "Delete a single plain text file without protected content when allow_delete is enabled for the workspace. Optionally verify expected_etag.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		res, err := s.executeTool(ctx, "delete_file", "builtin", req, func(_ context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			out, rel, err := s.rt.Workspace().DeleteFile(args.Workspace, args.Path, args.ExpectedETag)
			ai := auditInfo{workspaceID: args.Workspace, targetPath: rel}
			if out != nil {
				ai.workspaceID = out.Workspace
			}
			if err != nil {
				return nil, ai, err
			}
			r, jerr := jsonTextResult(out)
			return r, ai, jerr
		})
		return res, nil, err
	})
}

// SetProgressInterval 设置同步执行命令时发送 MCP notifications/progress 心跳的周期（非正值恢复默认 10s）。
func (s *MCPServer) SetProgressInterval(d time.Duration) {
	s.mu.Lock()
	if d <= 0 {
		s.progressInterval = defaultProgressInterval
	} else {
		s.progressInterval = d
	}
	s.mu.Unlock()
}

func (s *MCPServer) getProgressInterval() time.Duration {
	s.mu.Lock()
	d := s.progressInterval
	s.mu.Unlock()
	if d <= 0 {
		return defaultProgressInterval
	}
	return d
}

// startProgressHeartbeat 在请求携带 _meta.progressToken 时启动周期性 notifications/progress 心跳，
// 返回的停止函数会等待心跳 goroutine 完全退出，保证零泄漏且不在响应后继续发送通知。
func (s *MCPServer) startProgressHeartbeat(ctx context.Context, req *mcp.CallToolRequest, label string) func() {
	if req == nil || req.Params == nil {
		return func() {}
	}
	token := req.Params.GetProgressToken()
	if token == nil {
		return func() {}
	}
	sess, ok := req.GetSession().(*mcp.ServerSession)
	if !ok || sess == nil {
		return func() {}
	}
	interval := s.getProgressInterval()
	if interval <= 0 {
		return func() {}
	}

	hbCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	start := time.Now()
	name := strings.TrimSpace(label)
	if name == "" {
		name = "command"
	}

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		var step float64
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				step++
				elapsedSec := int(time.Since(start).Round(time.Second).Seconds())
				msg := fmt.Sprintf("running %s (%ds elapsed)", name, elapsedSec)
				if err := sess.NotifyProgress(hbCtx, &mcp.ProgressNotificationParams{
					ProgressToken: token,
					Progress:      step,
					Message:       msg,
				}); err != nil {
					// 会话已关闭或客户端不支持进度通知时静默退出，不影响命令执行结果
					return
				}
			}
		}
	}()

	return func() {
		cancel()
		<-done
	}
}

func mapCommandToolError(err error, cancelMsg, fallbackMsg string) *mcp.CallToolResult {
	var ce *command.Error
	if errors.As(err, &ce) {
		return toolErrorResult(ce.Code, ce.Message)
	}
	if errors.Is(err, context.Canceled) {
		return toolErrorResult("ERR_CANCELLED", cancelMsg)
	}
	return toolErrorResult("ERR_INTERNAL", fallbackMsg)
}

func (s *MCPServer) addRunCommand() {
	type in struct {
		Workspace  string   `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
		Command    string   `json:"command" jsonschema:"Bare executable program name only (e.g. 'go' or 'git'; never include paths, shell syntax, or arguments here)"`
		Args       []string `json:"args,omitempty" jsonschema:"Exact argument array passed directly to the executable (e.g. ['test', './...'])"`
		CWD        string   `json:"cwd,omitempty" jsonschema:"Relative working directory inside the workspace (default '.' for workspace root)"`
		TimeoutSec int      `json:"timeout_sec,omitempty" jsonschema:"Optional positive timeout in seconds"`
		Background bool     `json:"background,omitempty" jsonschema:"If true, start the command asynchronously and return immediately with job_id and status='running' (poll via command_status or stop via cancel_command). Default false (synchronous)."`
		WaitSec    int      `json:"wait_sec,omitempty" jsonschema:"Optional non-negative seconds (max 30) to wait for completion before detaching into background mode and returning job_id with status='running'. Default 0 (wait until completion unless background=true)."`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "run_command",
		Description: "Run an allowed local development command directly inside a workspace (no shell) with policy checks, approval, process cleanup, and DLP output redaction. Supports synchronous execution (default) or asynchronous background execution via background=true / wait_sec>0 (inspect with command_status, stop with cancel_command).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		principal, ev := s.requestAudit(ctx, req, "run_command", "builtin")
		callCtx, done, err := s.rt.BeginCall(ctx)
		if err != nil {
			ev.WorkspaceID = args.Workspace
			ev.Outcome, ev.DenyReason = audit.OutcomeDenied, "ERR_SERVER_STOPPING"
			s.rt.Audit().Record(ev)
			return toolErrorResult(ev.DenyReason, "server is stopping"), nil, nil
		}
		defer done()

		if !args.Background {
			stopProgress := s.startProgressHeartbeat(callCtx, req, args.Command)
			defer stopProgress()
		}

		caller := s.commandCaller(requestTokenInfo(ctx, req), principal, ev.Transport, ev.SessionID)
		caller.ClientAddr, caller.ClientRef, caller.RequestID = ev.ClientAddr, ev.ClientRef, ev.RequestID
		res, execErr := s.rt.Command().Execute(callCtx, caller, command.Request{
			Workspace:  args.Workspace,
			Command:    args.Command,
			Args:       args.Args,
			CWD:        args.CWD,
			TimeoutSec: args.TimeoutSec,
			Background: args.Background,
			WaitSec:    args.WaitSec,
		})
		if execErr != nil {
			return mapCommandToolError(execErr, "command execution cancelled", "command execution failed"), nil, nil
		}

		data, jerr := json.Marshal(res)
		if jerr != nil {
			return toolErrorResult("ERR_INTERNAL", "failed to marshal command result"), nil, nil
		}
		// docs/07 第 6 节：非零退出在 MCP 层以 CallToolResult{IsError: true} 返回结构化 JSON，不升级为 JSON-RPC 协议错误
		isErr := res.ExitCode != nil && *res.ExitCode != 0
		return &mcp.CallToolResult{
			IsError: isErr,
			Content: []mcp.Content{
				&mcp.TextContent{Text: string(data)},
			},
		}, nil, nil
	})
}

func (s *MCPServer) addCommandStatus() {
	type in struct {
		JobID   string `json:"job_id" jsonschema:"Background command job ID returned by run_command"`
		WaitSec int    `json:"wait_sec,omitempty" jsonschema:"Optional non-negative seconds (max 30) to wait for the job to finish before returning current status (default 0 for immediate poll)"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "command_status",
		Description: "Poll the status of an asynchronous background command started by run_command. While running, returns status and output byte stats without partial output fragments; once finished, returns exit code and full DLP-redacted stdout/stderr.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		principal, ev := s.requestAudit(ctx, req, "command_status", "builtin")
		callCtx, done, err := s.rt.BeginCall(ctx)
		if err != nil {
			ev.Outcome, ev.DenyReason = audit.OutcomeDenied, "ERR_SERVER_STOPPING"
			s.rt.Audit().Record(ev)
			return toolErrorResult(ev.DenyReason, "server is stopping"), nil, nil
		}
		defer done()

		if args.WaitSec > 0 {
			stopProgress := s.startProgressHeartbeat(callCtx, req, "command_status")
			defer stopProgress()
		}

		caller := s.commandCaller(requestTokenInfo(ctx, req), principal, ev.Transport, ev.SessionID)
		caller.ClientAddr, caller.ClientRef, caller.RequestID = ev.ClientAddr, ev.ClientRef, ev.RequestID
		res, execErr := s.rt.Command().GetJobStatus(callCtx, caller, command.JobStatusRequest{
			JobID:   args.JobID,
			WaitSec: args.WaitSec,
		})
		if execErr != nil {
			return mapCommandToolError(execErr, "command status request cancelled", "failed to inspect command status"), nil, nil
		}

		data, jerr := json.Marshal(res)
		if jerr != nil {
			return toolErrorResult("ERR_INTERNAL", "failed to marshal command status"), nil, nil
		}
		// 与 run_command 保持一致：终态非零退出、启动/执行失败或超时时以 IsError: true 返回结构化 JSON
		isErr := (res.ExitCode != nil && *res.ExitCode != 0) ||
			res.Status == command.JobStatusFailed ||
			res.Status == command.JobStatusTimedOut
		return &mcp.CallToolResult{
			IsError: isErr,
			Content: []mcp.Content{
				&mcp.TextContent{Text: string(data)},
			},
		}, nil, nil
	})
}

func (s *MCPServer) addCancelCommand() {
	type in struct {
		JobID string `json:"job_id" jsonschema:"Background command job ID returned by run_command to terminate"`
	}
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "cancel_command",
		Description: "Terminate a running asynchronous background command started by run_command and clean up its process tree.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, args in) (*mcp.CallToolResult, any, error) {
		principal, ev := s.requestAudit(ctx, req, "cancel_command", "builtin")
		callCtx, done, err := s.rt.BeginCall(ctx)
		if err != nil {
			ev.Outcome, ev.DenyReason = audit.OutcomeDenied, "ERR_SERVER_STOPPING"
			s.rt.Audit().Record(ev)
			return toolErrorResult(ev.DenyReason, "server is stopping"), nil, nil
		}
		defer done()

		caller := s.commandCaller(requestTokenInfo(ctx, req), principal, ev.Transport, ev.SessionID)
		caller.ClientAddr, caller.ClientRef, caller.RequestID = ev.ClientAddr, ev.ClientRef, ev.RequestID
		res, execErr := s.rt.Command().CancelJob(callCtx, caller, args.JobID)
		if execErr != nil {
			return mapCommandToolError(execErr, "cancel request cancelled", "failed to cancel command"), nil, nil
		}

		r, jerr := jsonTextResult(res)
		if jerr != nil {
			return toolErrorResult("ERR_INTERNAL", "failed to marshal cancel result"), nil, nil
		}
		return r, nil, nil
	})
}

func (s *MCPServer) addExternalTool(spec ExternalToolSpec) {
	toolCopy := *spec.Tool
	toolCopy.Name = spec.CompositeName
	source := "upstream:" + spec.UpstreamID
	s.server.AddTool(&toolCopy, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return s.executeTool(ctx, spec.CompositeName, source, req, func(callCtx context.Context, _ string) (*mcp.CallToolResult, auditInfo, error) {
			ai := auditInfo{workspaceID: strings.Join(spec.Workspaces, ",")}
			// 实际调用时再次授权（防止客户端沿用旧目录）
			if spec.Access == "write" && s.rt.Workspace().IsWorkspacesReadOnly(spec.Workspaces) {
				return nil, ai, &workspace.ToolError{Code: workspace.CodeReadOnly, Message: "external write tool blocked in read-only mode"}
			}
			if spec.Access == "write" && !s.hasOAuthWriteScope(requestTokenInfo(ctx, req)) {
				return nil, ai, &workspace.ToolError{Code: "ERR_INSUFFICIENT_SCOPE", Message: "OAuth token lacks required scope mcp:write for external write tool"}
			}
			var rawArgs map[string]any
			if req != nil && req.Params != nil && len(req.Params.Arguments) > 0 {
				decoder := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
				decoder.UseNumber()
				if err := decoder.Decode(&rawArgs); err != nil {
					return nil, ai, &workspace.ToolError{Code: workspace.CodeInvalidParams, Message: "invalid tool arguments JSON"}
				}
			}
			if rawArgs == nil {
				rawArgs = map[string]any{}
			}
			res, dlpSum, err := spec.Handler(callCtx, rawArgs)
			ai.dlpSummary = dlpSum
			if err != nil {
				return nil, ai, err
			}
			return res, ai, nil
		})
	})
}

func resolveAuditWS(res *workspace.ListDirResult, fallback string) string {
	if res != nil && res.Workspace != "" {
		return res.Workspace
	}
	return strings.TrimSpace(fallback)
}

func (s *MCPServer) commandCaller(ti *auth.TokenInfo, principal, transport, sid string) command.Caller {
	caller := command.Caller{Principal: principal, Transport: transport, SessionID: sid}
	switch {
	case transport == config.TransportStdio:
		caller.AuthKind = command.AuthStdio
		caller.StatefulSession = true
	case ti != nil:
		if ti.Extra["auth_type"] == "static_bearer" {
			caller.AuthKind = command.AuthStaticToken
		} else {
			caller.AuthKind = command.AuthOAuth
			caller.HasExecScope = slices.Contains(ti.Scopes, "mcp:exec")
		}
		caller.StatefulSession = !s.rt.Config().Server.StatelessHTTP && sid != ""
	case principal == "local-no-auth":
		caller.AuthKind = command.AuthLocalNoAuth
	default:
		caller.AuthKind = command.AuthUnknown
	}
	return caller
}

func (s *MCPServer) hasOAuthWriteScope(ti *auth.TokenInfo) bool {
	if ti == nil {
		return true
	}
	if authType, _ := ti.Extra["auth_type"].(string); authType == "static_bearer" {
		return true
	}
	oauthCfg := s.rt.Config().Server.Auth.OAuth
	if !oauthCfg.Enabled {
		return true
	}
	// 内置 OAuth 模式或配置了 mcp:* 体系时，写工具强制要求令牌携带 mcp:write；
	// 仅当外部 IdP 使用完全自定义（非 mcp:read / mcp:write）scope 体系时才跳过内置 mcp:write 名称检查。
	if oauthCfg.Mode == config.OAuthModeExternal && len(oauthCfg.ScopesSupported) > 0 &&
		!slices.Contains(oauthCfg.ScopesSupported, "mcp:write") &&
		!slices.Contains(oauthCfg.ScopesSupported, "mcp:read") {
		return true
	}
	return slices.Contains(ti.Scopes, "mcp:write")
}
