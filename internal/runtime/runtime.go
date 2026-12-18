package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
)

// UpstreamStatus 描述单个外部 MCP 上游的摘要状态（由后续 gateway 注入）。
type UpstreamStatus struct {
	ID            string   `json:"id"`
	Workspaces    []string `json:"workspaces"`
	Transport     string   `json:"transport"`
	Enabled       bool     `json:"enabled"`
	Connected     bool     `json:"connected"`
	InFlight      int64    `json:"in_flight"`
	ApprovedTools int      `json:"approved_tools"`
	PausedTools   int      `json:"paused_tools"`
	LastError     string   `json:"last_error,omitempty"`
}

// GatewayController 是 runtime 与可选外部 MCP 网关之间的最小解耦接缝。
type GatewayController interface {
	Statuses() []UpstreamStatus
	Close() error
}

// DiscoveredToolInfo 描述外部 MCP 发现的工具供 CLI/GUI 审核展示。
type DiscoveredToolInfo struct {
	Name         string
	Description  string
	ReadOnlyHint bool
	Approved     bool
	Access       string // "read" | "write" | ""
	Paused       bool
	PauseReason  string
}

// StateSnapshot 提供给 CLI 诊断或 Viva GUI 总览页的当前实例状态快照。
type StateSnapshot struct {
	Running            bool             `json:"running"`
	Stopping           bool             `json:"stopping,omitempty"`
	StartedAt          time.Time        `json:"started_at,omitempty"`
	Transport          string           `json:"transport"`
	ListenAddr         string           `json:"listen_addr"`
	MinProtocolVersion string           `json:"min_protocol_version"`
	OAuthEnabled       bool             `json:"oauth_enabled"`
	OAuthMode          string           `json:"oauth_mode,omitempty"`
	ConfigReadOnly     bool             `json:"config_read_only"`
	TempReadOnly       bool             `json:"temp_read_only"`
	EffectiveReadOnly  bool             `json:"effective_read_only"`
	InFlight           int64            `json:"in_flight"`
	CommittingWrites   int64            `json:"committing_writes"`
	InFlightCommands   int64            `json:"in_flight_commands"`
	ExecCleanupLocked  bool             `json:"exec_cleanup_locked,omitempty"`
	DLPMode            string           `json:"dlp_mode"`
	HashlineEnabled    bool             `json:"hashline_enabled"`
	Upstreams          []UpstreamStatus `json:"upstreams"`
}

// Runtime 持有单个运行实例的工作区句柄、DLP 引擎、编辑引擎、审计日志、凭据、只读状态与生命周期控制。
// CLI 与 Viva GUI 进程内共享同一套 Runtime。
type Runtime struct {
	cfg      config.Config
	audit    *audit.Logger
	dlp      *dlp.Engine
	edit     *editing.Engine
	ws       *workspace.Service
	cmdExec  *command.Executor
	skills   *skills.Manager
	resolver *secretstore.Resolver
	authsDir string

	mu                  sync.RWMutex
	tempReadOnlyMu      sync.Mutex
	running             bool
	stopping            bool
	startedAt           time.Time
	tempReadOnly        bool
	activeListenAddr    string
	bearerToken         string
	oauthConsentCode    string
	tokenGeneration     uint64
	tokenCancelHooks    map[uint64]map[uint64]context.CancelFunc // generation -> hookID -> cancel
	tokenRotatedHooks   map[uint64]func()                        // 每次轮换触发一次（如断开所有旧有状态 MCP 会话）
	nextHookID          uint64
	catalogChangedHooks map[uint64]func()
	gateway             GatewayController

	inFlightCount   atomic.Int64
	committingCount atomic.Int64
	commitWG        sync.WaitGroup
	inFlightWG      sync.WaitGroup
	baseCtx         context.Context
	baseCancel      context.CancelFunc
}

// Options 控制 Runtime 初始化（测试可注入自定义 audit.Options 或 secretstore.Resolver）。
type Options struct {
	Resolver        *secretstore.Resolver
	AuditOptions    *audit.Options
	AuthsDir        string // OAuth 状态与命令授权的统一目录，留空时仅驻留内存。
	SkillsDir       string // 全局 Skills 默认目录（可由 cfg.Skills.GlobalDir 覆盖）。
	AllowEmptyRoots bool   // 仅用于 GUI 停止态预览网关（允许在尚未配置启用工作区时预连接 ["*"] 外部 MCP 上游）。
}

// New 按 docs/01 生命周期要求初始化全部子模块：
// 校验配置 -> 解析凭据 -> 编译 DLP 规则 -> 准备审计 -> 打开根目录。
// 任一步失败立即释放已准备的资源，保持未监听状态。
func New(cfg config.Config, opts Options) (*Runtime, error) {
	resolver := opts.Resolver
	if resolver == nil {
		resolver = secretstore.NewResolver(nil)
	}

	// 验证配置并解析凭据（非 stdio 时需要）
	if err := config.Validate(&cfg, config.ValidateOptions{
		Resolver:        resolver,
		AllowEmptyRoots: opts.AllowEmptyRoots,
		SkipAuthResolve: cfg.Server.Transport == config.TransportStdio,
	}); err != nil {
		return nil, err
	}

	var resolvedToken string
	if cfg.Server.Transport != config.TransportStdio && cfg.Server.Auth.BearerTokenRef != "" {
		res, err := resolver.Resolve(cfg.Server.Auth.BearerTokenRef)
		if err != nil {
			return nil, fmt.Errorf("resolve server bearer token: %w", err)
		}
		resolvedToken = res.Value
	}

	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		return nil, err
	}
	editEng, err := editing.NewEngine()
	if err != nil {
		return nil, err
	}

	auditOpts := audit.Options{
		Stderr:            cfg.Audit.Stderr,
		FilePath:          cfg.Audit.File,
		DefaultQueryLimit: cfg.Audit.DefaultQueryLimit,
	}
	if opts.AuditOptions != nil {
		auditOpts = *opts.AuditOptions
	}
	auditLogger, err := audit.New(auditOpts)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	rt := &Runtime{
		cfg:                 cfg,
		audit:               auditLogger,
		dlp:                 dlpEng,
		edit:                editEng,
		resolver:            resolver,
		authsDir:            strings.TrimSpace(opts.AuthsDir),
		running:             true,
		startedAt:           time.Now(),
		activeListenAddr:    cfg.Server.Listen,
		bearerToken:         resolvedToken,
		tokenGeneration:     1,
		tokenCancelHooks:    make(map[uint64]map[uint64]context.CancelFunc),
		tokenRotatedHooks:   make(map[uint64]func()),
		catalogChangedHooks: make(map[uint64]func()),
		baseCtx:             ctx,
		baseCancel:          cancel,
	}

	wsCfg := withRuntimeProtectedBlacklist(cfg, rt.authsDir, auditOpts.FilePath)
	wsSvc, err := workspace.NewService(wsCfg, dlpEng, editEng, rt)
	if err != nil {
		cancel()
		_ = auditLogger.Close()
		return nil, err
	}
	rt.ws = wsSvc

	wsRoots, wsOrder := wsSvc.WorkspaceRoots()
	rt.skills = skills.NewManager(cfg.Skills, strings.TrimSpace(opts.SkillsDir), wsRoots, wsOrder, dlpEng, rt.NotifyCatalogChanged)

	grantsPath := command.GrantsFilePath(rt.authsDir)
	cmdExec, err := command.NewExecutor(cfg, wsSvc, dlpEng, auditLogger, rt, grantsPath)
	if err != nil {
		cancel()
		_ = wsSvc.Close()
		_ = auditLogger.Close()
		return nil, err
	}
	rt.cmdExec = cmdExec

	return rt, nil
}

// Config 返回本实例生效的配置副本。
func (r *Runtime) Config() config.Config { return r.cfg }

// Workspace 返回内置工作区编排服务。
func (r *Runtime) Workspace() *workspace.Service { return r.ws }

// Command 返回受控命令执行器。
func (r *Runtime) Command() *command.Executor { return r.cmdExec }

// Skills 返回 Skills 管理器。
func (r *Runtime) Skills() *skills.Manager { return r.skills }

// IsStopping 实现 command.StateChecker，返回实例是否正在停止。
func (r *Runtime) IsStopping() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.stopping || !r.running
}

// TokenGeneration 实现 command.StateChecker，返回当前令牌代次。
func (r *Runtime) TokenGeneration() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.tokenGeneration
}

// DLP 返回脱敏引擎。
func (r *Runtime) DLP() *dlp.Engine { return r.dlp }

// Editing 返回编辑引擎。
func (r *Runtime) Editing() *editing.Engine { return r.edit }

// Audit 返回审计记录器。
func (r *Runtime) Audit() *audit.Logger { return r.audit }

// Resolver 返回凭据解析器。
func (r *Runtime) Resolver() *secretstore.Resolver { return r.resolver }

// AuthsDir 返回实例的授权状态目录。
func (r *Runtime) AuthsDir() string { return r.authsDir }

// BaseContext 返回实例级根上下文，停止时会取消所有在途调用。
func (r *Runtime) BaseContext() context.Context { return r.baseCtx }

// SetGateway 挂载可选外部 MCP 网关控制器。
func (r *Runtime) SetGateway(g GatewayController) {
	r.mu.Lock()
	r.gateway = g
	r.mu.Unlock()
}

// SetActiveListenAddr 记录实际绑定的监听地址（例如监听 :0 测试端口时更新真实端口）。
func (r *Runtime) SetActiveListenAddr(addr string) {
	r.mu.Lock()
	r.activeListenAddr = addr
	r.mu.Unlock()
}

// IsGlobalOrTempReadOnly 实现 workspace.ReadOnlyChecker。
func (r *Runtime) IsGlobalOrTempReadOnly() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg.Server.ReadOnly || r.tempReadOnly
}

// SetTempReadOnly 立即切换当前实例的临时只读开关。
// 开启只读时：立即停止接受新写入，等待已进入提交阶段的写操作完成，并通知已连接客户端刷新工具目录。
// 关闭临时只读不会解除配置中的只读限制。
func (r *Runtime) SetTempReadOnly(enabled bool) {
	r.tempReadOnlyMu.Lock()
	defer r.tempReadOnlyMu.Unlock()

	r.mu.Lock()
	changed := r.tempReadOnly != enabled
	r.tempReadOnly = enabled
	hooks := make([]func(), 0, len(r.catalogChangedHooks))
	for _, fn := range r.catalogChangedHooks {
		hooks = append(hooks, fn)
	}
	r.mu.Unlock()

	if enabled {
		if r.cmdExec != nil {
			r.cmdExec.OnReadOnlyOrStop()
			r.cmdExec.WaitInFlight()
		}
		// 等待已进入提交阶段的写入结束
		r.commitWG.Wait()
	}
	if changed {
		for _, fn := range hooks {
			fn()
		}
	}
}

// BeginCommit 实现 workspace.ReadOnlyChecker：提交前原子复核只读与停止状态，并登记提交阶段计数。
func (r *Runtime) BeginCommit(workspaceID string) (func(), error) {
	r.mu.RLock()
	if r.stopping {
		r.mu.RUnlock()
		return nil, errors.New("server is stopping")
	}
	if r.cfg.Server.ReadOnly || r.tempReadOnly {
		r.mu.RUnlock()
		return nil, errors.New("write operations are disabled in read-only mode")
	}
	r.commitWG.Add(1)
	r.committingCount.Add(1)
	r.mu.RUnlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.committingCount.Add(-1)
			r.commitWG.Done()
		})
	}, nil
}

// BeginCall 追踪在途 MCP 调用并检查实例是否已停止接收新调用。
func (r *Runtime) BeginCall(ctx context.Context) (context.Context, func(), error) {
	r.mu.RLock()
	if r.stopping || !r.running {
		r.mu.RUnlock()
		return nil, nil, errors.New("server is stopping")
	}
	r.inFlightWG.Add(1)
	r.inFlightCount.Add(1)
	r.mu.RUnlock()

	callCtx, cancel := context.WithCancel(ctx)
	stopWatch := context.AfterFunc(r.baseCtx, cancel)

	var once sync.Once
	done := func() {
		once.Do(func() {
			stopWatch()
			cancel()
			r.inFlightCount.Add(-1)
			r.inFlightWG.Done()
		})
	}
	return callCtx, done, nil
}

// OnCatalogChanged 注册工具目录变化回调（用于向 MCP 客户端推送 tools/list_changed）。
func (r *Runtime) OnCatalogChanged(fn func()) func() {
	r.mu.Lock()
	id := r.nextHookID
	r.nextHookID++
	r.catalogChangedHooks[id] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.catalogChangedHooks, id)
		r.mu.Unlock()
	}
}

// NotifyCatalogChanged 主动触发工具目录刷新通知（如外部 MCP 工具目录变化或重新批准时）。
func (r *Runtime) NotifyCatalogChanged() {
	r.mu.RLock()
	hooks := make([]func(), 0, len(r.catalogChangedHooks))
	for _, fn := range r.catalogChangedHooks {
		hooks = append(hooks, fn)
	}
	r.mu.RUnlock()
	for _, fn := range hooks {
		fn()
	}
}

// CurrentBearerToken 返回当前生效的 Bearer 令牌与代次。
func (r *Runtime) CurrentBearerToken() (token string, generation uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.bearerToken, r.tokenGeneration
}

// EnsureOAuthConsentCode 返回或延迟生成本实例用于内置 OAuth 2.1 授权同意页的一次性本地审批码（不写入审计日志）。
func (r *Runtime) EnsureOAuthConsentCode() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.oauthConsentCode == "" {
		var b [12]byte
		_, _ = rand.Read(b[:])
		raw := strings.ToUpper(hex.EncodeToString(b[:]))
		// 分组便于人工核对与复制（如 A1B2-C3D4-E5F6-7890）
		r.oauthConsentCode = raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:16]
	}
	return r.oauthConsentCode
}

// OAuthConsentCode 返回当前内置 OAuth 审批码（未启用 builtin 模式时可能为空）。
func (r *Runtime) OAuthConsentCode() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.oauthConsentCode
}

// advanceTokenGenerationLocked 递增令牌代次并提取所有旧代次待取消连接与轮换钩子。
// 调用方必须在持有 r.mu 写锁时调用，并在释放锁后交由 finishTokenInvalidation 执行。
func (r *Runtime) advanceTokenGenerationLocked() ([]context.CancelFunc, []func()) {
	oldGen := r.tokenGeneration
	r.tokenGeneration++
	toCancel := make([]context.CancelFunc, 0)
	for gen, m := range r.tokenCancelHooks {
		if gen <= oldGen {
			for _, c := range m {
				toCancel = append(toCancel, c)
			}
			delete(r.tokenCancelHooks, gen)
		}
	}
	rotHooks := make([]func(), 0, len(r.tokenRotatedHooks))
	for _, fn := range r.tokenRotatedHooks {
		rotHooks = append(rotHooks, fn)
	}
	return toCancel, rotHooks
}

// finishTokenInvalidation 在释放锁后执行连接取消、会话断开、命令授权撤销与审计记录。
func (r *Runtime) finishTokenInvalidation(toCancel []context.CancelFunc, rotHooks []func(), authKind command.AuthKind, auditTool string) {
	for _, c := range toCancel {
		c()
	}
	for _, fn := range rotHooks {
		fn()
	}
	if r.cmdExec != nil {
		r.cmdExec.OnCredentialsRotated()
		_, _ = r.cmdExec.Policy().RevokeGrantsByAuthKind(authKind)
	}
	r.audit.Record(audit.Event{
		Tool:    auditTool,
		Source:  "runtime",
		Outcome: audit.OutcomeAllowed,
	})
}

// RevokeOAuthSessions 递增令牌代次并触发所有 OAuth/MCP 会话断开钩子。
func (r *Runtime) RevokeOAuthSessions() {
	r.mu.Lock()
	toCancel, rotHooks := r.advanceTokenGenerationLocked()
	r.mu.Unlock()
	r.finishTokenInvalidation(toCancel, rotHooks, command.AuthOAuth, "revoke_oauth_sessions")
}

// RegisterTokenConnection 绑定使用特定令牌代次的活跃连接/会话取消钩子；轮换后旧代次连接会被立刻取消。
func (r *Runtime) RegisterTokenConnection(generation uint64, cancel context.CancelFunc) func() {
	r.mu.Lock()
	if generation != r.tokenGeneration {
		r.mu.Unlock()
		cancel()
		return func() {}
	}
	id := r.nextHookID
	r.nextHookID++
	if r.tokenCancelHooks[generation] == nil {
		r.tokenCancelHooks[generation] = make(map[uint64]context.CancelFunc)
	}
	r.tokenCancelHooks[generation][id] = cancel
	r.mu.Unlock()

	return func() {
		r.mu.Lock()
		if m, ok := r.tokenCancelHooks[generation]; ok {
			delete(m, id)
			if len(m) == 0 {
				delete(r.tokenCancelHooks, generation)
			}
		}
		r.mu.Unlock()
	}
}

// OnTokenRotated 注册令牌轮换后的回调（用于主动关闭所有旧有状态 MCP 会话）。
func (r *Runtime) OnTokenRotated(fn func()) func() {
	r.mu.Lock()
	id := r.nextHookID
	r.nextHookID++
	r.tokenRotatedHooks[id] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.tokenRotatedHooks, id)
		r.mu.Unlock()
	}
}

// RotateBearerToken 更新内存中的生效令牌并立即取消所有旧令牌关联的连接与有状态会话。
func (r *Runtime) RotateBearerToken(newToken string) error {
	if newToken == "" {
		return errors.New("new bearer token must not be empty")
	}
	r.mu.Lock()
	r.bearerToken = newToken
	toCancel, rotHooks := r.advanceTokenGenerationLocked()
	r.mu.Unlock()
	r.finishTokenInvalidation(toCancel, rotHooks, command.AuthStaticToken, "rotate_bearer_token")
	return nil
}

// Snapshot 返回当前实例运行状态快照。
func (r *Runtime) Snapshot() StateSnapshot {
	r.mu.RLock()
	stopping := r.stopping
	running := r.running && !r.stopping
	var startedAt time.Time
	if running {
		startedAt = r.startedAt
	}
	listen := r.activeListenAddr
	tempRO := r.tempReadOnly
	gw := r.gateway
	r.mu.RUnlock()

	var upstreams []UpstreamStatus
	if gw != nil {
		upstreams = gw.Statuses()
	}
	var inFlightCmds int64
	var execCleanupLocked bool
	if r.cmdExec != nil {
		inFlightCmds = r.cmdExec.InFlightCount()
		execCleanupLocked = r.cmdExec.CleanupLocked()
	}
	minVer := strings.TrimSpace(r.cfg.Server.MinProtocolVersion)
	if minVer == "" {
		minVer = config.DefaultMinProtocolVersion
	}
	return StateSnapshot{
		Running:            running,
		Stopping:           stopping,
		StartedAt:          startedAt,
		Transport:          r.cfg.Server.Transport,
		ListenAddr:         listen,
		MinProtocolVersion: minVer,
		OAuthEnabled:       r.cfg.Server.Auth.OAuth.Enabled,
		OAuthMode:          r.cfg.Server.Auth.OAuth.Mode,
		ConfigReadOnly:     r.cfg.Server.ReadOnly,
		TempReadOnly:       tempRO,
		EffectiveReadOnly:  r.cfg.Server.ReadOnly || tempRO,
		InFlight:           r.inFlightCount.Load(),
		CommittingWrites:   r.committingCount.Load(),
		InFlightCommands:   inFlightCmds,
		ExecCleanupLocked:  execCleanupLocked,
		DLPMode:            r.dlp.Mode(),
		HashlineEnabled:    r.cfg.Editing.HashlineEnabled,
		Upstreams:          upstreams,
	}
}

// Shutdown 按 docs/01 生命周期顺序安全停止：
// 1. 拒绝新调用
// 2. 取消在途任务并取消活跃令牌连接
// 3. 等待已进入提交阶段的写入与在途任务结束
// 4. 关闭上游连接、工作区根句柄与审计输出
func (r *Runtime) Shutdown() error {
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return nil
	}
	r.stopping = true
	r.running = false
	toCancel := make([]context.CancelFunc, 0)
	for gen, m := range r.tokenCancelHooks {
		for _, c := range m {
			toCancel = append(toCancel, c)
		}
		delete(r.tokenCancelHooks, gen)
	}
	gw := r.gateway
	r.mu.Unlock()

	for _, c := range toCancel {
		c()
	}
	if r.cmdExec != nil {
		r.cmdExec.OnReadOnlyOrStop()
	}
	r.baseCancel()
	r.commitWG.Wait()
	r.inFlightWG.Wait()
	if r.cmdExec != nil {
		r.cmdExec.WaitInFlight()
	}

	var firstErr error
	if gw != nil {
		if err := gw.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.ws != nil {
		if err := r.ws.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if r.audit != nil {
		if err := r.audit.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// withRuntimeProtectedBlacklist 若运行时鉴权目录（AuthsDir）或审计日志目录落在任一工作区内，
// 自动将其相对子树追加到该工作区黑名单，防止通过工作区文件工具读取 OAuth 私钥或会话状态。
func withRuntimeProtectedBlacklist(cfg config.Config, authsDir, auditFile string) config.Config {
	var protectedDirs []string
	var protectedFiles []string
	if d := strings.TrimSpace(authsDir); d != "" {
		protectedDirs = append(protectedDirs, canonicalDirPath(d))
	}
	if f := strings.TrimSpace(auditFile); f != "" {
		absFile := f
		if abs, err := filepath.Abs(f); err == nil {
			absFile = abs
		}
		dir := canonicalDirPath(filepath.Dir(absFile))
		base := filepath.Base(absFile)
		if dir != "" {
			protectedDirs = append(protectedDirs, dir)
			if base != "" && base != "." && base != string(filepath.Separator) {
				protectedFiles = append(protectedFiles, filepath.Join(dir, base))
				// 审计日志按日滚动为 <stem>-YYYY-MM-DD<ext>，即使位于工作区根目录也需一并屏蔽
				ext := filepath.Ext(base)
				stem := strings.TrimSuffix(base, ext)
				if stem != "" {
					protectedFiles = append(protectedFiles, filepath.Join(dir, stem+"-*"+ext))
				}
			}
		}
	}
	if (len(protectedDirs) == 0 && len(protectedFiles) == 0) || len(cfg.Workspaces) == 0 {
		return cfg
	}

	appendUnique := func(list []string, pat string) []string {
		for _, existing := range list {
			if strings.EqualFold(existing, pat) {
				return list
			}
		}
		return append(list, pat)
	}

	out := cfg
	out.Workspaces = make([]config.WorkspaceConfig, len(cfg.Workspaces))
	for i, ws := range cfg.Workspaces {
		wsCopy := ws
		wsCopy.ExtraBlacklist = append([]string(nil), ws.ExtraBlacklist...)
		wsRoot := canonicalDirPath(ws.Path)
		if wsRoot != "" {
			for _, dir := range protectedDirs {
				if dir == "" {
					continue
				}
				rel, ok := config.RelSubpath(wsRoot, dir)
				if !ok || rel == "." {
					continue
				}
				wsCopy.ExtraBlacklist = appendUnique(wsCopy.ExtraBlacklist, filepath.ToSlash(rel)+"/**")
			}
			for _, filePath := range protectedFiles {
				rel, ok := config.RelSubpath(wsRoot, filePath)
				if !ok || rel == "." {
					continue
				}
				wsCopy.ExtraBlacklist = appendUnique(wsCopy.ExtraBlacklist, filepath.ToSlash(rel))
			}
		}
		out.Workspaces[i] = wsCopy
	}
	return out
}

func canonicalDirPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if canon, err := config.CanonicalizeRootPath(p); err == nil {
		return canon
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	abs = filepath.Clean(abs)
	// 目标目录尚未创建时，向上查找最近的已存在祖先目录解析符号链接，确保与工作区真实根处于同一规范坐标系
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if canon, err := config.CanonicalizeRootPath(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, canon)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return abs
}
