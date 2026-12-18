package gui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

// Tab 标识桌面界面的核心页面（语言无关稳定键值，展示名由 tabLabel 映射）。
type Tab string

const (
	TabOverview   Tab = "overview"
	TabSessions   Tab = "sessions"
	TabWorkspaces Tab = "workspaces"
	TabAuth       Tab = "auth"
	TabPrivacy    Tab = "privacy"
	TabExternal   Tab = "external"
	TabSkills     Tab = "skills"
	TabAudit      Tab = "audit"
	TabAdvanced   Tab = "advanced"
)

// SecretStatus 描述系统凭据库检查结果，确保仅在明确缺失时才提供创建入口。
type SecretStatus struct {
	State          string // "ok" | "missing" | "locked" | "unavailable" | "error" | "not_required"
	CanCreate      bool   // 仅当明确 ErrNotFound 时为 true
	CanRetry       bool
	Message        string
	CredentialHint string // 仅展示凭据引用（如 secret store 引用或 env://...），绝不展示明文
}

// DiscoveredToolInfo 复用 runtime 中的外部工具发现信息结构，避免网关依赖 GUI 包。
type DiscoveredToolInfo = runtime.DiscoveredToolInfo

// GatewayManagerHook 允许在引入外部 MCP 网关后由桌面触发发现、批准、撤销与重连。
type GatewayManagerHook interface {
	runtime.GatewayController
	transport.ExternalCatalogProvider
	ReconnectUpstream(ctx context.Context, upstreamID string) error
	DiscoverTools(ctx context.Context, upstreamID string) ([]DiscoveredToolInfo, error)
	ReapproveTool(upstreamID, rawToolName, access string) error
	RevokeTool(upstreamID, rawToolName string, addToDeny bool) error
}

// Controller 管理桌面状态、配置编辑、系统凭据、托盘策略与进程内 runtime。
// 全部安全判断复用共享核心；支持通过 Viva app.NewDriver 无窗口交互测试。
type Controller struct {
	mu          sync.Mutex
	lifecycleMu sync.Mutex

	ActiveTab      Tab
	ConfigPath     string
	DraftCfg       config.Config
	SavedCfg       config.Config // 上次从磁盘加载或保存的基线配置，用于精确计算未保存变更
	RunningCfg     *config.Config
	Overrides      map[string]string // 被 CLI 或环境变量覆盖的字段 -> "cli" | "env"
	PendingRestart bool
	StatusNotice   string
	ErrorNotice    string
	NoticeKind     toastKind
	NoticeTitleKey string
	NoticeSeq      uint64

	// 托盘状态：只有成功创建托盘图标后，关闭窗口才可隐藏并继续服务
	TrayAvailable bool

	// 工作区页交互字段
	NewWSID              string
	NewWSPath            string
	TestWSID             string
	TestPathInput        string
	TestPathResult       string
	CommandPreviewResult string
	BuiltinBLSample      []string
	BuiltinDLPValRules   []string
	BuiltinDLPFieldRules []string

	// 隐私页交互字段（内存预览，绝不写入审计）
	NewRuleName     string
	NewRuleRegex    string
	PreviewInput    string
	PreviewOutput   string
	PreviewHitRules []string

	// 审计页筛选字段
	AuditFilterTool    string
	AuditFilterSource  string
	AuditFilterOutcome audit.Outcome
	AuditFilterRule    string
	AuditFilterDLPOnly bool
	AuditFilterQuery   string
	AuditExportPath    string

	// 依赖注入接缝
	store                   secretstore.Store
	resolver                *secretstore.Resolver
	auditOpts               *audit.Options
	gatewayHook             func(*runtime.Runtime, *transport.MCPServer) GatewayManagerHook
	previewGatewayHook      func(*runtime.Runtime) GatewayManagerHook
	registerActivateHandler func(func())

	// 停止态/启动前的 Skills 离线扫描缓存
	cachedSkills []skills.SkillRecord

	// 停止态手动预连接外部 MCP 的独立轻量预览实例（启动主服务前自动关闭释放子进程）
	previewRt *runtime.Runtime
	previewGw GatewayManagerHook

	// 运行中实例句柄
	rt             *runtime.Runtime
	mcpSrv         *transport.MCPServer
	httpTr         *transport.HTTPTransport
	gw             GatewayManagerHook
	startHTTP      bool // 测试环境可设为 false（只启动 runtime + in-memory MCPServer）
	approvalBroker *guiApprovalBroker
}

// ViewSnapshot 为 Viva 绘制回调提供的不可变 UI 渲染快照，避免绘制线程读取共享控制器字段或持有互斥锁。
type ViewSnapshot struct {
	Runtime                runtime.StateSnapshot
	PendingRestart         bool
	HasUnsavedChanges      bool
	ChangedSections        []string
	StatusNotice           string
	ErrorNotice            string
	NoticeKind             toastKind
	NoticeTitleKey         string
	NoticeSeq              uint64
	UILanguage             string
	TrayAvailable          bool
	ConnectionGuide        string
	ClientConfigJSON       string
	ClientConfigBearerJSON string
	ClientConfigOAuthJSON  string
	Overrides              map[string]string
	Workspaces             []config.WorkspaceConfig
	UpstreamsCfg           []config.UpstreamConfig
	DLPMode                string
	CustomFieldRules       []config.CustomFieldRule
	CustomValRules         []config.CustomValueRule
	GlobalExtraBlacklist   []string
	GlobalReadOnly         bool
	HashlineEnabled        bool
	TLSCertFile            string
	TLSKeyFile             string
	SecurityMaxFileBytes   int64
	Media                  config.MediaConfig
	AuditCfg               config.AuditConfig
	TestPathResult         string
	CommandPreviewResult   string
	PreviewOutput          string
	PreviewHitRules        []string
	BuiltinBLSample        []string
	BuiltinDLPValRules     []string
	BuiltinDLPFieldRules   []string
	ConfigPath             string
	AuditFilePath          string
	AuditEvents            []audit.Event
	AuditStats             audit.Stats
	Sessions               []transport.SessionInfo
	DynamicOAuthClients    []transport.DynamicClientInfo
	ListenAddr             string
	Transport              string
	MinProtocolVersion     string
	StatelessHTTP          bool
	JSONResponse           bool
	PublicURL              string
	AllowedHosts           []string
	AllowedOrigins         []string
	BearerTokenRef         string
	AllowLocalNoAuth       bool
	OAuth                  config.OAuthConfig
	OAuthConsentCode       string
	Exec                   config.ExecConfig
	SessionGrants          []command.Grant
	PersistentGrants       []command.Grant
	EffectiveToolDirs      []string
	PendingApprovals       []command.ApprovalPrompt
	RunningCommands        []command.RunningInfo
	SkillsCfg              config.SkillsConfig
	EffectiveSkillsDir     string
	SkillRecords           []skills.SkillRecord
}

// ControllerOptions 控制桌面控制器初始化。
type ControllerOptions struct {
	ConfigPath              string
	InitialCfg              config.Config
	Overrides               map[string]string
	SecretStore             secretstore.Store
	AuditOptions            *audit.Options
	StartHTTP               bool // 桌面生产环境为 true；无网络/无窗口测试可按需开关
	GatewayHook             func(*runtime.Runtime, *transport.MCPServer) GatewayManagerHook
	PreviewGatewayHook      func(*runtime.Runtime) GatewayManagerHook
	RegisterActivateHandler func(func()) // 可选：注册单实例唤起窗口回调
}

// NewController 创建桌面控制器。按 docs/05：首次启动打开工作区页，服务在用户点击启动前保持停止。
func NewController(opts ControllerOptions) *Controller {
	cfg := opts.InitialCfg
	if cfg.Server.Transport == config.TransportStdio {
		// stdio 仅供 CLI，GUI 默认切回 streamable_http
		cfg.Server.Transport = config.TransportStreamableHTTP
	}
	if cfg.Server.Auth.BearerTokenRef == "" && !cfg.Server.Auth.AllowLocalNoAuth && !cfg.Server.Auth.OAuth.Enabled {
		cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	}
	if strings.TrimSpace(cfg.UI.Language) == "" {
		cfg.UI.Language = i18n.LangAuto
	}
	i18n.SetLanguage(cfg.UI.Language)
	overrides := make(map[string]string, len(opts.Overrides))
	for k, v := range opts.Overrides {
		overrides[k] = v
	}
	res := secretstore.NewResolver(opts.SecretStore)
	c := &Controller{
		ActiveTab:               TabWorkspaces, // 首次启动打开工作区页
		ConfigPath:              opts.ConfigPath,
		DraftCfg:                cloneConfig(cfg),
		SavedCfg:                cloneConfig(cfg),
		Overrides:               overrides,
		BuiltinBLSample:         append([]string(nil), sandbox.BuiltinBlacklistPatterns...),
		BuiltinDLPValRules:      dlp.BuiltinValueRuleNames(),
		BuiltinDLPFieldRules:    dlp.BuiltinFieldRuleNames(),
		store:                   opts.SecretStore,
		resolver:                res,
		auditOpts:               opts.AuditOptions,
		gatewayHook:             opts.GatewayHook,
		previewGatewayHook:      opts.PreviewGatewayHook,
		registerActivateHandler: opts.RegisterActivateHandler,
		startHTTP:               opts.StartHTTP,
		approvalBroker:          newGUIApprovalBroker(),
	}
	if len(cfg.Workspaces) > 0 {
		c.TestWSID = cfg.Workspaces[0].ID
	}
	c.refreshCachedSkills()
	return c
}

func (c *Controller) bindWindowActivate(fn func()) {
	c.mu.Lock()
	reg := c.registerActivateHandler
	c.mu.Unlock()
	if reg != nil {
		reg(fn)
	}
}

// SetGatewayHook 注册外部 MCP 网关工厂（用于组装阶段挂载）。
func (c *Controller) SetGatewayHook(fn func(*runtime.Runtime, *transport.MCPServer) GatewayManagerHook) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gatewayHook = fn
}

// ShouldHideOnWindowClose 按 docs/05：仅在成功创建托盘图标且服务运行中时隐藏窗口，无托盘时必须允许退出。
func (c *Controller) ShouldHideOnWindowClose() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.TrayAvailable && c.rt != nil
}

// CheckBearerSecretStatus 检查当前配置的 Bearer 令牌引用状态。
// 明确区分缺失（仅此时 CanCreate=true）、锁定、不可用，绝不静默轮换或降级明文。
func (c *Controller) CheckBearerSecretStatus() SecretStatus {
	c.mu.Lock()
	ref := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	noAuth := c.DraftCfg.Server.Auth.AllowLocalNoAuth
	resolver := c.resolver
	c.mu.Unlock()

	if ref == "" {
		if noAuth {
			return SecretStatus{
				State:          "not_required",
				Message:        tr("ctrl.secret.no_auth"),
				CredentialHint: "(allow_local_no_auth)",
			}
		}
		return SecretStatus{
			State:          "missing",
			CanCreate:      true,
			Message:        tr("ctrl.secret.not_configured"),
			CredentialHint: secretstore.PrefixSecret + "auth/bearer_token",
		}
	}

	_, err := resolver.Resolve(ref)
	if err == nil {
		return SecretStatus{
			State:          "ok",
			Message:        tr("ctrl.secret.ok"),
			CredentialHint: ref,
		}
	}
	switch {
	case errors.Is(err, secretstore.ErrNotFound):
		return SecretStatus{
			State:          "missing",
			CanCreate:      strings.HasPrefix(ref, secretstore.PrefixSecret),
			CanRetry:       true,
			Message:        tr("ctrl.secret.missing"),
			CredentialHint: ref,
		}
	case errors.Is(err, secretstore.ErrLocked):
		return SecretStatus{
			State:          "locked",
			CanCreate:      false, // 锁定时严禁新建或静默轮换
			CanRetry:       true,
			Message:        tr("ctrl.secret.locked"),
			CredentialHint: ref,
		}
	case errors.Is(err, secretstore.ErrUnavailable):
		return SecretStatus{
			State:          "unavailable",
			CanCreate:      false, // 不可用时严禁降级为明文或静默创建
			CanRetry:       true,
			Message:        tr("ctrl.secret.unavailable"),
			CredentialHint: ref,
		}
	default:
		return SecretStatus{
			State:          "error",
			CanCreate:      false,
			CanRetry:       true,
			Message:        tr("ctrl.secret.read_failed"),
			CredentialHint: ref,
		}
	}
}

// CreateMissingBearerSecret 仅在凭据明确缺失（ErrNotFound）时生成随机令牌并存入系统凭据库。
// 配置仅保存系统凭据库引用，绝不写入明文。
func (c *Controller) CreateMissingBearerSecret() (bool, error) {
	c.mu.Lock()
	ref := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	if ref == "" {
		ref = secretstore.PrefixSecret + "auth/bearer_token"
		c.DraftCfg.Server.Auth.BearerTokenRef = ref
	}
	resolver := c.resolver
	c.mu.Unlock()

	if !strings.HasPrefix(ref, secretstore.PrefixSecret) {
		return false, errors.New("only secret:// references can be created in the OS secret store")
	}
	key := strings.TrimPrefix(ref, secretstore.PrefixSecret)
	_, created, err := resolver.CreateIfMissing(key)
	if err != nil {
		return false, err
	}
	c.setStatusTitled(toastSuccess, "toast.saved", tr("ctrl.secret.created"))
	return created, nil
}

// SetBearerSecret 将用户输入的自定义 Bearer 密钥安全写入系统凭据库（配置文件仅保留 secret:// 引用，绝不写明文）。
// 若实例正在运行，同时立即热切换内存令牌并断开旧连接。
func (c *Controller) SetBearerSecret(customToken string) error {
	tok := strings.TrimSpace(customToken)
	if tok == "" {
		err := errors.New(tr("ctrl.secret.empty"))
		c.setError(err.Error())
		return err
	}
	if strings.ContainsAny(tok, "\r\n\x00") {
		err := errors.New(tr("ctrl.secret.invalid_chars"))
		c.setError(err.Error())
		return err
	}

	c.mu.Lock()
	ref := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	if ref == "" {
		ref = secretstore.PrefixSecret + "auth/bearer_token"
		c.DraftCfg.Server.Auth.BearerTokenRef = ref
	}
	store := c.store
	rt := c.rt
	c.mu.Unlock()

	if !strings.HasPrefix(ref, secretstore.PrefixSecret) {
		err := errors.New(trf("ctrl.secret.non_secret_ref", ref))
		c.setError(err.Error())
		return err
	}
	if store == nil {
		err := secretstore.ErrUnavailable
		c.setError(tr("ctrl.secret.store_unavailable"))
		return err
	}
	key := strings.TrimPrefix(ref, secretstore.PrefixSecret)
	if err := store.Set(key, tok); err != nil {
		c.setError(trf("ctrl.secret.write_failed", err))
		return err
	}
	if rt != nil {
		if err := rt.RotateBearerToken(tok); err != nil {
			c.setError(err.Error())
			return err
		}
	}
	if rt != nil {
		c.setStatusTitled(toastSuccess, "toast.saved", tr("ctrl.secret.custom_saved_live"))
	} else {
		c.setStatusTitled(toastSuccess, "toast.saved", tr("ctrl.secret.custom_saved"))
	}
	return nil
}

// ResolveBearerSecretForCopy 仅在用户显式点击“复制密钥”或“复制含密钥 MCP JSON”时按需解析当前 Bearer 令牌，
// 绝不缓存在 ViewSnapshot 中，也绝不写入配置文件或审计日志。
func (c *Controller) ResolveBearerSecretForCopy() (string, error) {
	c.mu.Lock()
	rt := c.rt
	ref := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	resolver := c.resolver
	c.mu.Unlock()

	if rt != nil {
		if tok, _ := rt.CurrentBearerToken(); tok != "" {
			return tok, nil
		}
	}
	if ref == "" {
		return "", errors.New(tr("ctrl.secret.copy_not_configured"))
	}
	res, err := resolver.Resolve(ref)
	if err != nil {
		return "", fmt.Errorf("%s: %w", tr("ctrl.secret.copy_read_failed"), err)
	}
	if strings.TrimSpace(res.Value) == "" {
		return "", errors.New(tr("ctrl.secret.copy_empty"))
	}
	return res.Value, nil
}

// RotateBearerToken 显式轮换令牌：写入系统凭据库并立即通知运行中实例断开旧令牌连接。
func (c *Controller) RotateBearerToken() error {
	c.mu.Lock()
	ref := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	resolver := c.resolver
	rt := c.rt
	c.mu.Unlock()

	if !strings.HasPrefix(ref, secretstore.PrefixSecret) {
		return errors.New("token rotation requires a secret:// reference")
	}
	key := strings.TrimPrefix(ref, secretstore.PrefixSecret)
	newTok, err := resolver.Rotate(key)
	if err != nil {
		return err
	}
	if rt != nil {
		if err := rt.RotateBearerToken(newTok); err != nil {
			return err
		}
	}
	c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.secret.rotated"))
	return nil
}

// StartInstance 启动进程内共享 runtime（与可选 HTTP/SSE 服务）。
func (c *Controller) StartInstance() error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.mu.Lock()
	if c.rt != nil {
		c.mu.Unlock()
		return nil
	}
	cfg := cloneConfig(c.DraftCfg)
	cfgPath := strings.TrimSpace(c.ConfigPath)
	resolver := c.resolver
	auditOpts := c.auditOpts
	startHTTP := c.startHTTP
	gwHook := c.gatewayHook
	c.mu.Unlock()

	// 若主服务启动前曾手动预连接外部 MCP 上游，先释放预览连接避免重复子进程
	c.closePreviewGatewayLocked()

	if err := config.Validate(&cfg, config.ValidateOptions{
		Resolver: resolver,
		IsGUI:    true,
	}); err != nil {
		c.setError(err.Error())
		return err
	}

	logsDir := config.LogsDirForConfig(cfgPath)
	configuredAuditFile := cfg.Audit.File
	if strings.TrimSpace(cfg.Audit.File) == "" && auditOpts == nil {
		cfg.Audit.File = filepath.Join(logsDir, "audit.jsonl")
	}

	rt, err := runtime.New(cfg, runtime.Options{
		Resolver:     resolver,
		AuditOptions: auditOpts,
		AuthsDir:     config.AuthsDirForConfig(cfgPath),
		SkillsDir:    config.SkillsDirForConfig(cfgPath),
	})
	if err != nil {
		c.setError(err.Error())
		return err
	}
	if rt.Command() != nil && c.approvalBroker != nil {
		rt.Command().SetApprovalBroker(c.approvalBroker)
		rt.Command().SetGrantPersistNotify(func(scope command.ApprovalScope, persistErr error) {
			if persistErr != nil {
				c.setError(trf("ctrl.approval.persist_failed", persistErr))
				return
			}
			switch scope {
			case command.ApprovalSession:
				c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.approval.session"))
			case command.ApprovalWorkspace:
				c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.approval.workspace"))
			}
		})
	}

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	var gw GatewayManagerHook
	if gwHook != nil {
		gw = gwHook(rt, mcpSrv)
		if gw != nil {
			rt.SetGateway(gw)
			mcpSrv.SetExternalProvider(gw)
		}
	}

	var httpTr *transport.HTTPTransport
	if startHTTP {
		httpTr, err = transport.StartHTTPServer(rt, mcpSrv)
		if err != nil {
			mcpSrv.Close()
			_ = rt.Shutdown()
			c.setError(err.Error())
			return err
		}
	}

	c.mu.Lock()
	c.rt = rt
	c.mcpSrv = mcpSrv
	c.httpTr = httpTr
	c.gw = gw
	runningCopy := cloneConfig(cfg)
	// 草稿比较保留用户配置的表示，运行时解析出的路径由 Audit().FilePath() 提供。
	runningCopy.Audit.File = configuredAuditFile
	c.RunningCfg = &runningCopy
	c.PendingRestart = false
	c.NoticeKind = toastSuccess
	c.NoticeTitleKey = "toast.started"
	c.NoticeSeq++
	c.StatusNotice = trf("ctrl.service.started", cfg.Server.Transport, rt.Snapshot().ListenAddr)
	c.ErrorNotice = ""
	c.mu.Unlock()
	return nil
}

// StopInstance 优雅停止当前进程内实例。
// 清理完成前保持 rt 可见以便界面展示“正在停止”与实时在途数量（docs/05 & docs/07），清理完毕后再置空引用。
func (c *Controller) StopInstance() error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.mu.Lock()
	rt := c.rt
	mcpSrv := c.mcpSrv
	httpTr := c.httpTr
	c.mu.Unlock()

	// 与 CLI 保持一致：并发关闭 HTTP 并立即触发 rt.Shutdown() 取消 BaseContext，
	// 避免活跃 SSE/HTTP 长连接阻塞至 5s 超时。
	var httpCloseErrCh chan error
	if httpTr != nil {
		httpCloseErrCh = make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			httpCloseErrCh <- httpTr.Close(ctx)
		}()
	}
	var shutdownErr error
	if rt != nil {
		shutdownErr = rt.Shutdown()
	}
	if httpCloseErrCh != nil {
		<-httpCloseErrCh
	}
	if mcpSrv != nil {
		mcpSrv.Close()
	}
	c.mu.Lock()
	c.rt = nil
	c.mcpSrv = nil
	c.httpTr = nil
	c.gw = nil
	c.RunningCfg = nil
	c.mu.Unlock()

	c.closePreviewGatewayLocked()
	if shutdownErr != nil {
		c.setError(shutdownErr.Error())
		return shutdownErr
	}
	c.setStatusTitled(toastInfo, "toast.stopped", tr("ctrl.service.stopped"))
	return nil
}

func (c *Controller) activeGatewayLocked() GatewayManagerHook {
	if c.gw != nil {
		return c.gw
	}
	return c.previewGw
}

// ClosePreviewGateway 断开并释放停止态下手动预连接的外部 MCP 预览网关及子进程。
func (c *Controller) ClosePreviewGateway() {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	c.closePreviewGatewayLocked()
}

// closePreviewGatewayLocked 调用方须持有 c.lifecycleMu（且不可持有 c.mu）。
func (c *Controller) closePreviewGatewayLocked() {
	c.mu.Lock()
	pRt := c.previewRt
	pGw := c.previewGw
	c.previewRt = nil
	c.previewGw = nil
	c.mu.Unlock()

	if pRt != nil {
		// previewRt.Shutdown() 会级联关闭已挂载的 previewGw
		_ = pRt.Shutdown()
	} else if pGw != nil {
		_ = pGw.Close()
	}
}

// ensurePreviewGateway 在主服务未启动时按需构造轻量预览网关（绝不自动连接上游，仅响应用户手动连接/发现）。
func (c *Controller) ensurePreviewGateway() (GatewayManagerHook, error) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.mu.Lock()
	if c.gw != nil {
		gw := c.gw
		c.mu.Unlock()
		return gw, nil
	}
	if c.previewGw != nil {
		gw := c.previewGw
		c.mu.Unlock()
		return gw, nil
	}
	cfg := cloneConfig(c.DraftCfg)
	cfgPath := strings.TrimSpace(c.ConfigPath)
	resolver := c.resolver
	previewHook := c.previewGatewayHook
	c.mu.Unlock()

	// 使用 stdio 传输 + 丢弃式 stderr 审计，跳过入站服务端鉴权解析与日志文件占用
	cfg.Server.Transport = config.TransportStdio
	cfg.Audit.File = ""
	cfg.Audit.Stderr = true

	pRt, err := runtime.New(cfg, runtime.Options{
		Resolver: resolver,
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: io.Discard,
		},
		AuthsDir:        config.AuthsDirForConfig(cfgPath),
		SkillsDir:       config.SkillsDirForConfig(cfgPath),
		AllowEmptyRoots: true,
	})
	if err != nil {
		return nil, err
	}
	var pGw GatewayManagerHook
	if previewHook != nil {
		pGw = previewHook(pRt)
	} else {
		pGw = gateway.NewManager(pRt, nil)
	}
	if pGw == nil {
		_ = pRt.Shutdown()
		return nil, errors.New("external MCP preview gateway unavailable")
	}
	if setter, ok := pGw.(interface{ SetPreviewMode(bool) }); ok {
		setter.SetPreviewMode(true)
	}
	pRt.SetGateway(pGw)

	c.mu.Lock()
	c.previewRt = pRt
	c.previewGw = pGw
	c.mu.Unlock()
	return pGw, nil
}

// SetTempReadOnly 仅切换本 GUI 实例的临时只读状态（不影响其他 CLI 进程，且不解除配置只读）。
func (c *Controller) SetTempReadOnly(enabled bool) {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt != nil {
		rt.SetTempReadOnly(enabled)
		if enabled {
			c.setStatusTitled(toastWarning, "toast.updated", tr("ctrl.service.temp_ro_on"))
		} else {
			c.setStatusTitled(toastInfo, "toast.updated", tr("ctrl.service.temp_ro_off"))
		}
	}
}

// RuntimeSnapshot 返回运行态快照（停止时返回非运行态摘要，并附带已手动预连接的外部 MCP 上游状态）。
func (c *Controller) RuntimeSnapshot() runtime.StateSnapshot {
	c.mu.Lock()
	rt := c.rt
	previewGw := c.previewGw
	cfg := c.DraftCfg
	c.mu.Unlock()

	if rt != nil {
		return rt.Snapshot()
	}
	minVer := strings.TrimSpace(cfg.Server.MinProtocolVersion)
	if minVer == "" {
		minVer = config.DefaultMinProtocolVersion
	}
	var upstreams []runtime.UpstreamStatus
	if previewGw != nil {
		upstreams = previewGw.Statuses()
	}
	return runtime.StateSnapshot{
		Running:            false,
		Transport:          cfg.Server.Transport,
		ListenAddr:         cfg.Server.Listen,
		MinProtocolVersion: minVer,
		OAuthEnabled:       cfg.Server.Auth.OAuth.Enabled,
		OAuthMode:          cfg.Server.Auth.OAuth.Mode,
		ConfigReadOnly:     cfg.Server.ReadOnly,
		EffectiveReadOnly:  cfg.Server.ReadOnly,
		DLPMode:            cfg.DLP.Mode,
		HashlineEnabled:    cfg.Editing.HashlineEnabled,
		Upstreams:          upstreams,
	}
}

// Runtime 返回底层运行中实例（仅限同进程测试或集成验证）。
func (c *Controller) Runtime() *runtime.Runtime {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rt
}

// MCPServer 返回底层进程内 MCPServer（用于无窗口协议一致性测试）。
func (c *Controller) MCPServer() *transport.MCPServer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mcpSrv
}

// BuildViewSnapshot 在后台或投递回调中构建完整只读 UI 快照，保证绘制回调完全无锁、无数据竞争。
func (c *Controller) BuildViewSnapshot(auditLimit int) ViewSnapshot {
	rtSnap := c.RuntimeSnapshot()
	guide := c.ConnectionGuide()
	clientJSON, _ := c.ClientMCPConfigJSON(false, "auto")
	clientBearerJSON, _ := c.ClientMCPConfigJSON(false, "bearer")
	clientOAuthJSON, _ := c.ClientMCPConfigJSON(false, "oauth2")
	events := c.RecentAuditEvents(auditLimit)
	sessions := c.ActiveSessions()
	dynClients := c.ListDynamicOAuthClients()
	pendingApprovals := c.PendingApprovals()
	runningCmds := c.RunningCommands()
	sessionGrants, persistentGrants := c.ListExecGrants("")

	c.mu.Lock()
	cfgCopy := cloneConfig(c.DraftCfg)
	changedSections := diffConfigSections(c.SavedCfg, c.DraftCfg)
	hasUnsaved := len(changedSections) > 0
	var effectiveToolDirs []string
	overrides := make(map[string]string, len(c.Overrides))
	for k, v := range c.Overrides {
		overrides[k] = v
	}
	var consentCode string
	var auditFilePath string
	var auditStats audit.Stats
	var skillRecords []skills.SkillRecord
	if c.rt != nil {
		consentCode = c.rt.OAuthConsentCode()
		if c.rt.Audit() != nil {
			auditFilePath = c.rt.Audit().FilePath()
			auditStats = c.rt.Audit().Stats()
		}
		if c.rt.Command() != nil && c.rt.Command().Policy() != nil {
			effectiveToolDirs = c.rt.Command().Policy().EffectiveToolDirs()
		}
		if c.rt.Skills() != nil {
			skillRecords = c.rt.Skills().ListAll()
		}
	} else {
		skillRecords = cloneSkillRecords(c.cachedSkills)
	}
	effectiveSkillsDir := strings.TrimSpace(cfgCopy.Skills.GlobalDir)
	if effectiveSkillsDir == "" {
		effectiveSkillsDir = config.SkillsDirForConfig(c.ConfigPath)
	}
	if auditFilePath == "" {
		if fp := strings.TrimSpace(cfgCopy.Audit.File); fp != "" {
			auditFilePath = filepath.Clean(fp)
		} else {
			auditFilePath = filepath.Join(config.LogsDirForConfig(c.ConfigPath), fmt.Sprintf("audit-%s.jsonl", time.Now().Format("2006-01-02")))
		}
	}
	minVer := strings.TrimSpace(cfgCopy.Server.MinProtocolVersion)
	if minVer == "" {
		minVer = config.DefaultMinProtocolVersion
	}
	vs := ViewSnapshot{
		Runtime:                rtSnap,
		PendingRestart:         c.PendingRestart,
		HasUnsavedChanges:      hasUnsaved,
		ChangedSections:        changedSections,
		StatusNotice:           c.StatusNotice,
		ErrorNotice:            c.ErrorNotice,
		NoticeKind:             c.NoticeKind,
		NoticeTitleKey:         c.NoticeTitleKey,
		NoticeSeq:              c.NoticeSeq,
		UILanguage:             cfgCopy.UI.Language,
		TrayAvailable:          c.TrayAvailable,
		ConnectionGuide:        guide,
		ClientConfigJSON:       clientJSON,
		ClientConfigBearerJSON: clientBearerJSON,
		ClientConfigOAuthJSON:  clientOAuthJSON,
		Overrides:              overrides,
		Workspaces:             cfgCopy.Workspaces,
		UpstreamsCfg:           cfgCopy.Upstreams,
		DLPMode:                cfgCopy.DLP.Mode,
		CustomFieldRules:       cfgCopy.DLP.CustomFieldRules,
		CustomValRules:         cfgCopy.DLP.CustomValueRules,
		GlobalExtraBlacklist:   cfgCopy.Security.Blacklist.ExtraPatterns,
		GlobalReadOnly:         cfgCopy.Server.ReadOnly,
		HashlineEnabled:        cfgCopy.Editing.HashlineEnabled,
		TLSCertFile:            cfgCopy.Server.HTTPSecurity.TLSCertFile,
		TLSKeyFile:             cfgCopy.Server.HTTPSecurity.TLSKeyFile,
		SecurityMaxFileBytes:   cfgCopy.Security.MaxFileBytes,
		Media:                  cfgCopy.Media,
		AuditCfg:               cfgCopy.Audit,
		TestPathResult:         c.TestPathResult,
		CommandPreviewResult:   c.CommandPreviewResult,
		PreviewOutput:          c.PreviewOutput,
		PreviewHitRules:        append([]string(nil), c.PreviewHitRules...),
		BuiltinBLSample:        append([]string(nil), c.BuiltinBLSample...),
		BuiltinDLPValRules:     append([]string(nil), c.BuiltinDLPValRules...),
		BuiltinDLPFieldRules:   append([]string(nil), c.BuiltinDLPFieldRules...),
		ConfigPath:             c.ConfigPath,
		AuditFilePath:          auditFilePath,
		AuditEvents:            events,
		AuditStats:             auditStats,
		Sessions:               sessions,
		DynamicOAuthClients:    dynClients,
		ListenAddr:             cfgCopy.Server.Listen,
		Transport:              cfgCopy.Server.Transport,
		MinProtocolVersion:     minVer,
		StatelessHTTP:          cfgCopy.Server.StatelessHTTP,
		JSONResponse:           cfgCopy.Server.JSONResponse,
		PublicURL:              cfgCopy.Server.HTTPSecurity.PublicURL,
		AllowedHosts:           cfgCopy.Server.HTTPSecurity.AllowedHosts,
		AllowedOrigins:         cfgCopy.Server.HTTPSecurity.AllowedOrigins,
		BearerTokenRef:         cfgCopy.Server.Auth.BearerTokenRef,
		AllowLocalNoAuth:       cfgCopy.Server.Auth.AllowLocalNoAuth,
		OAuth:                  cfgCopy.Server.Auth.OAuth,
		OAuthConsentCode:       consentCode,
		Exec:                   cfgCopy.Exec,
		SessionGrants:          sessionGrants,
		PersistentGrants:       persistentGrants,
		EffectiveToolDirs:      effectiveToolDirs,
		PendingApprovals:       pendingApprovals,
		RunningCommands:        runningCmds,
		SkillsCfg:              cfgCopy.Skills,
		EffectiveSkillsDir:     effectiveSkillsDir,
		SkillRecords:           skillRecords,
	}
	c.mu.Unlock()
	return vs
}

// SetAuditFilter 更新全部审计筛选条件。
func (c *Controller) SetAuditFilter(tool, source, rule string, outcome audit.Outcome, dlpOnly bool, query string) {
	c.mu.Lock()
	c.AuditFilterTool = tool
	c.AuditFilterSource = source
	c.AuditFilterRule = rule
	c.AuditFilterOutcome = outcome
	c.AuditFilterDLPOnly = dlpOnly
	c.AuditFilterQuery = query
	c.mu.Unlock()
}

// RemoveCustomValueRule 移除指定名称的自定义 DLP 值规则。
func (c *Controller) RemoveCustomValueRule(name string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		filtered := make([]config.CustomValueRule, 0, len(cand.DLP.CustomValueRules))
		for _, r := range cand.DLP.CustomValueRules {
			if r.Name != name {
				filtered = append(filtered, r)
			}
		}
		cand.DLP.CustomValueRules = filtered
		return nil
	})
}

// AddWorkspace 添加工作区并在保存前校验；运行中变更标为“待重启”。
func (c *Controller) AddWorkspace(ws config.WorkspaceConfig) error {
	err := c.mutateDraftWithOptions(false, func(cand *config.Config) error {
		cand.Workspaces = append(cand.Workspaces, ws)
		return nil
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// RemoveWorkspace 移除指定工作区，并同步清理外部 MCP 上游与工作区技能审批中对该工作区的引用。
// 若某外部 MCP 上游仅绑定了该工作区，则解除绑定后自动将其停用（绝不静默放宽为 "*"）。
func (c *Controller) RemoveWorkspace(id string) error {
	targetID := strings.TrimSpace(id)
	var disabledUpstreams []string
	err := c.mutateDraft(func(cand *config.Config) error {
		filtered := make([]config.WorkspaceConfig, 0, len(cand.Workspaces))
		for _, w := range cand.Workspaces {
			if w.ID != targetID {
				filtered = append(filtered, w)
			}
		}
		cand.Workspaces = filtered

		for i := range cand.Upstreams {
			u := &cand.Upstreams[i]
			if u.IsAllWorkspaces() {
				continue
			}
			eff := u.EffectiveWorkspaces()
			remaining := make([]string, 0, len(eff))
			removed := false
			for _, wsID := range eff {
				if wsID == targetID {
					removed = true
					continue
				}
				remaining = append(remaining, wsID)
			}
			if !removed {
				continue
			}
			u.Workspaces = remaining
			if len(remaining) == 0 && u.Enabled {
				u.Enabled = false
				disabledUpstreams = append(disabledUpstreams, u.ID)
			}
		}

		if len(cand.Skills.ApprovedWorkspace) > 0 {
			prefix := targetID + "/"
			for k := range cand.Skills.ApprovedWorkspace {
				if strings.HasPrefix(strings.TrimSpace(k), prefix) {
					delete(cand.Skills.ApprovedWorkspace, k)
				}
			}
		}
		return nil
	})
	if err == nil {
		c.mu.Lock()
		if c.TestWSID == targetID {
			if len(c.DraftCfg.Workspaces) > 0 {
				c.TestWSID = c.DraftCfg.Workspaces[0].ID
			} else {
				c.TestWSID = ""
			}
		}
		c.mu.Unlock()
		if len(disabledUpstreams) > 0 {
			c.setStatusTitled(toastWarning, "toast.updated", trf("ctrl.ws.removed_disabled_upstreams", targetID, strings.Join(disabledUpstreams, ", ")))
		}
		c.ClosePreviewGateway()
	}
	return err
}

// UpdateWorkspacePermissions 更新指定工作区的只读/图片/删除权限或追加黑名单。
func (c *Controller) UpdateWorkspacePermissions(id string, readOnly, imageRead, allowDelete bool, extraBlacklist []string) error {
	err := c.mutateDraft(func(cand *config.Config) error {
		for i := range cand.Workspaces {
			if cand.Workspaces[i].ID == id {
				cand.Workspaces[i].ReadOnly = readOnly
				imgRead := imageRead
				cand.Workspaces[i].ImageReadEnabled = &imgRead
				cand.Workspaces[i].AllowDelete = allowDelete
				cand.Workspaces[i].ExtraBlacklist = append([]string(nil), extraBlacklist...)
				return nil
			}
		}
		return fmt.Errorf("workspace %q not found", id)
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// UpdateExecConfig 更新全局受控命令执行（run_command）配置。
func (c *Controller) UpdateExecConfig(enabled bool, mode string, allowStaticToken, allowStdio bool) error {
	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	c.mu.Unlock()

	mode = strings.TrimSpace(mode)
	if mode == "" {
		mode = config.ExecModeRestricted
	}
	cand.Exec.Enabled = enabled
	cand.Exec.Mode = mode
	cand.Exec.AllowStaticToken = allowStaticToken
	cand.Exec.AllowStdio = allowStdio
	if err := config.Validate(&cand, config.ValidateOptions{AllowEmptyRoots: true, SkipAuthResolve: true, IsGUI: true}); err != nil {
		c.setError(err.Error())
		return err
	}
	c.applyDraftUpdate(cand)
	return nil
}

// SetWorkspaceEnabled 开启或关闭指定授权工作区目录（关闭后不再对外暴露且不打开沙箱句柄）。
func (c *Controller) SetWorkspaceEnabled(id string, enabled bool) error {
	err := c.mutateDraft(func(cand *config.Config) error {
		for i := range cand.Workspaces {
			if cand.Workspaces[i].ID == id {
				if enabled {
					cand.Workspaces[i].Enabled = nil
				} else {
					b := false
					cand.Workspaces[i].Enabled = &b
				}
				return nil
			}
		}
		return fmt.Errorf("workspace %q not found", id)
	})
	if err == nil {
		c.ClosePreviewGateway()
		c.mu.Lock()
		running := c.rt != nil
		c.mu.Unlock()
		if !running {
			c.refreshCachedSkills()
		}
	}
	return err
}

// SetWorkspaceExecEnabled 切换单个工作区的受控命令执行（exec_enabled）开关。
func (c *Controller) SetWorkspaceExecEnabled(id string, enabled bool) error {
	return c.mutateDraft(func(cand *config.Config) error {
		for i := range cand.Workspaces {
			if cand.Workspaces[i].ID == id {
				cand.Workspaces[i].ExecEnabled = enabled
				return nil
			}
		}
		return fmt.Errorf("workspace %q not found", id)
	})
}

// TestWorkspacePath 使用与核心一致的沙箱与 DLP 规则测试相对路径（不产生审计事件）。
func (c *Controller) TestWorkspacePath(wsID, rawPath string) (bool, string) {
	c.mu.Lock()
	rt := c.rt
	cfg := cloneConfig(c.DraftCfg)
	c.mu.Unlock()

	if rt != nil {
		allowed, reason := rt.Workspace().TestPath(wsID, rawPath)
		c.mu.Lock()
		c.TestPathResult = reason
		c.mu.Unlock()
		return allowed, reason
	}

	// 实例尚未启动时，使用草稿配置临时构建沙箱与 DLP 进行同等校验
	var target *config.WorkspaceConfig
	for i := range cfg.Workspaces {
		if cfg.Workspaces[i].ID == wsID || (wsID == "" && len(cfg.Workspaces) == 1) {
			target = &cfg.Workspaces[i]
			break
		}
	}
	if target == nil {
		return false, "workspace not found"
	}
	if !target.IsEnabled() {
		reason := "workspace is disabled"
		c.mu.Lock()
		c.TestPathResult = reason
		c.mu.Unlock()
		return false, reason
	}
	root, err := sandbox.OpenWorkspace(*target, cfg.Security.Blacklist.ExtraPatterns)
	if err != nil {
		return false, "workspace root unavailable"
	}
	defer root.Close()
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		return false, "invalid DLP configuration"
	}
	rp, err := root.ResolvePath(rawPath, sandbox.ResolveOptions{AllowRootDot: true})
	var allowed bool
	var reason string
	if err != nil {
		if hit, rule := root.IsBlacklisted(rawPath); hit {
			allowed, reason = false, fmt.Sprintf("blocked by blacklist rule: %s", rule)
		} else {
			allowed, reason = false, safeSandboxTestReason(err)
		}
	} else if rp.RelSlash != "." && dlpEng.HasSensitiveFragment(rp.RelSlash) {
		allowed, reason = false, "hidden: path contains sensitive DLP fragment"
	} else {
		allowed, reason = true, fmt.Sprintf("allowed (%s)", rp.RelSlash)
	}
	c.mu.Lock()
	c.TestPathResult = reason
	c.mu.Unlock()
	return allowed, reason
}

// SetDLPMode 切换草稿配置的脱敏模式（需重启实例生效）。
func (c *Controller) SetDLPMode(mode string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.DLP.Mode = mode
		return nil
	})
}

// AddCustomValueRule 添加自定义 DLP 值规则并实时校验正则。
func (c *Controller) AddCustomValueRule(name, regexPattern string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.DLP.CustomValueRules = append(cand.DLP.CustomValueRules, config.CustomValueRule{
			Name:  strings.TrimSpace(name),
			Regex: regexPattern,
		})
		return nil
	})
}

// PreviewDLPRedaction 使用内存样本实时预览脱敏效果与命中规则。
// 若样本为合法 JSON 对象/数组，同时执行字段名（custom_field_rules）与内容值脱敏；
// 按 docs/05 & docs/06：样本与原文绝不进入审计日志或磁盘。
func (c *Controller) PreviewDLPRedaction(sample string) (redacted string, rules []string, err error) {
	c.mu.Lock()
	dlpCfg := c.DraftCfg.DLP
	c.mu.Unlock()

	eng, err := dlp.New(dlpCfg)
	if err != nil {
		c.setError(err.Error())
		return "", nil, err
	}
	trimmed := strings.TrimSpace(sample)
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		var parsed any
		if jerr := json.Unmarshal([]byte(trimmed), &parsed); jerr == nil {
			redactedVal, sum, _ := eng.RedactStructuredValue(parsed)
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if encErr := enc.Encode(redactedVal); encErr == nil {
				outStr := strings.TrimRight(buf.String(), "\n")
				c.mu.Lock()
				c.PreviewInput = sample
				c.PreviewOutput = outStr
				c.PreviewHitRules = append([]string(nil), sum.Rules...)
				c.mu.Unlock()
				return outStr, sum.Rules, nil
			}
		}
	}
	res := eng.ScanBytes([]byte(sample))
	c.mu.Lock()
	c.PreviewInput = sample
	c.PreviewOutput = res.Redacted
	c.PreviewHitRules = append([]string(nil), res.Summary.Rules...)
	c.mu.Unlock()
	return res.Redacted, res.Summary.Rules, nil
}

// RecentAuditEvents 按当前筛选条件返回净化后的审计事件。
func (c *Controller) RecentAuditEvents(limit int) []audit.Event {
	c.mu.Lock()
	rt := c.rt
	f := audit.Filter{
		Tool:         c.AuditFilterTool,
		SourcePrefix: c.AuditFilterSource,
		Outcome:      c.AuditFilterOutcome,
		DLPOnly:      c.AuditFilterDLPOnly,
		DLPRule:      c.AuditFilterRule,
		Query:        c.AuditFilterQuery,
		Limit:        limit,
	}
	c.mu.Unlock()
	if rt == nil {
		return nil
	}
	return rt.Audit().Recent(f)
}

// ExportAuditJSONL 按当前筛选条件导出与主审计一致字段的净化 JSONL。
func (c *Controller) ExportAuditJSONL(outPath string) error {
	c.mu.Lock()
	rt := c.rt
	f := audit.Filter{
		Tool:         c.AuditFilterTool,
		SourcePrefix: c.AuditFilterSource,
		Outcome:      c.AuditFilterOutcome,
		DLPOnly:      c.AuditFilterDLPOnly,
		DLPRule:      c.AuditFilterRule,
		Query:        c.AuditFilterQuery,
	}
	c.mu.Unlock()
	if rt == nil {
		err := errors.New(tr("ctrl.audit.not_running"))
		c.setError(err.Error())
		return err
	}
	if strings.TrimSpace(outPath) == "" {
		err := errors.New(tr("ctrl.audit.empty_path"))
		c.setError(err.Error())
		return err
	}
	clean := filepath.Clean(outPath)
	if active := rt.Audit().FilePath(); active != "" {
		src, srcErr := os.Stat(active)
		dst, dstErr := os.Stat(clean)
		if filepath.Clean(active) == clean || (srcErr == nil && dstErr == nil && os.SameFile(src, dst)) {
			err := errors.New(tr("ctrl.audit.active_path"))
			c.setError(err.Error())
			return err
		}
	}
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			c.setError(trf("ctrl.audit.mkdir_failed", err))
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".audit-export-*.tmp")
	if err != nil {
		c.setError(trf("ctrl.audit.write_failed", err))
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanupTmp()
		c.setError(trf("ctrl.audit.write_failed", err))
		return err
	}
	bw := bufio.NewWriterSize(tmp, 32*1024)
	if err := rt.Audit().ExportFilteredJSONL(bw, f); err != nil {
		cleanupTmp()
		c.setError(trf("ctrl.audit.export_failed", err))
		return err
	}
	if err := bw.Flush(); err != nil {
		cleanupTmp()
		c.setError(trf("ctrl.audit.write_failed", err))
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanupTmp()
		c.setError(trf("ctrl.audit.write_failed", err))
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		c.setError(trf("ctrl.audit.write_failed", err))
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil {
		_ = os.Remove(tmpName)
		c.setError(trf("ctrl.audit.write_failed", err))
		return err
	}
	c.setStatusTitled(toastSuccess, "toast.saved", trf("ctrl.audit.exported", filepath.ToSlash(clean)))
	return nil
}

func safeSandboxTestReason(err error) string {
	switch {
	case errors.Is(err, sandbox.ErrPermissionDenied):
		return "permission denied"
	case errors.Is(err, sandbox.ErrInvalidPath):
		return "invalid path"
	case errors.Is(err, sandbox.ErrNotFound):
		return "not found"
	default:
		return "access denied"
	}
}

// ActiveSessions 返回当前运行实例中实时在线的 MCP 客户端连接列表。
func (c *Controller) ActiveSessions() []transport.SessionInfo {
	c.mu.Lock()
	srv := c.mcpSrv
	c.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.ListSessions()
}

// DisconnectSession 主动断开指定的实时 MCP 会话。
func (c *Controller) DisconnectSession(sessionID string) bool {
	c.mu.Lock()
	srv := c.mcpSrv
	c.mu.Unlock()
	if srv == nil {
		return false
	}
	ok := srv.DisconnectSession(sessionID)
	if ok {
		c.setStatusTitled(toastSuccess, "toast.executed", trf("ctrl.session.disconnected", sessionID))
	}
	return ok
}

// DisconnectAllSessions 主动断开当前所有在线的 MCP 客户端会话。
func (c *Controller) DisconnectAllSessions() {
	c.mu.Lock()
	srv := c.mcpSrv
	c.mu.Unlock()
	if srv == nil {
		return
	}
	srv.DisconnectAllSessions()
	c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.session.disconnected_all"))
}

// AddUpstream 添加一个新的外部 MCP 上游配置草稿并校验。
func (c *Controller) AddUpstream(up config.UpstreamConfig) error {
	up.ID = strings.TrimSpace(up.ID)
	config.NormalizeUpstreamWorkspaces(&up)
	up.Transport = strings.TrimSpace(up.Transport)
	up.Command = strings.TrimSpace(up.Command)
	up.URL = strings.TrimSpace(up.URL)
	up.BearerTokenRef = strings.TrimSpace(up.BearerTokenRef)
	up.DefaultToolAccess = strings.TrimSpace(up.DefaultToolAccess)
	if up.Transport == "" {
		up.Transport = config.TransportStdio
	}

	err := c.mutateDraft(func(cand *config.Config) error {
		for _, existing := range cand.Upstreams {
			if existing.ID == up.ID {
				return errors.New(trf("ctrl.upstream.exists", up.ID))
			}
		}
		cand.Upstreams = append(cand.Upstreams, up)
		return nil
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// SetUpstreamEnabled 在草稿配置中开启或关闭指定外部 MCP 上游。
func (c *Controller) SetUpstreamEnabled(id string, enabled bool) error {
	target := strings.TrimSpace(id)
	err := c.mutateDraft(func(cand *config.Config) error {
		for i := range cand.Upstreams {
			if cand.Upstreams[i].ID == target {
				cand.Upstreams[i].Enabled = enabled
				return nil
			}
		}
		return errors.New(trf("ctrl.upstream.not_found", target))
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// RemoveUpstream 从草稿配置中移除指定外部 MCP 上游。
func (c *Controller) RemoveUpstream(id string) error {
	target := strings.TrimSpace(id)
	err := c.mutateDraft(func(cand *config.Config) error {
		filtered := make([]config.UpstreamConfig, 0, len(cand.Upstreams))
		found := false
		for _, u := range cand.Upstreams {
			if u.ID == target {
				found = true
				continue
			}
			filtered = append(filtered, u)
		}
		if !found {
			return errors.New(trf("ctrl.upstream.not_found", target))
		}
		cand.Upstreams = filtered
		return nil
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// ApproveUpstreamTool 批准（或变更访问级别）外部 MCP 上游发现的单个工具：
// 同步写入草稿配置，若运行中网关或停止态预览网关活跃则立即同步并记录契约摘要。
func (c *Controller) ApproveUpstreamTool(upstreamID, rawToolName, access string) error {
	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	gw := c.activeGatewayLocked()
	c.mu.Unlock()

	for i := range cand.Upstreams {
		if cand.Upstreams[i].ID == upstreamID {
			if cand.Upstreams[i].ToolAccess == nil {
				cand.Upstreams[i].ToolAccess = make(map[string]string)
			}
			cand.Upstreams[i].ToolAccess[rawToolName] = access
			exists := false
			for _, a := range cand.Upstreams[i].AllowTools {
				if a == rawToolName {
					exists = true
					break
				}
			}
			if !exists {
				cand.Upstreams[i].AllowTools = append(cand.Upstreams[i].AllowTools, rawToolName)
			}
			if len(cand.Upstreams[i].DenyTools) > 0 {
				keptDeny := make([]string, 0, len(cand.Upstreams[i].DenyTools))
				for _, d := range cand.Upstreams[i].DenyTools {
					if d != rawToolName {
						keptDeny = append(keptDeny, d)
					}
				}
				cand.Upstreams[i].DenyTools = keptDeny
			}
			break
		}
	}
	if err := config.Validate(&cand, config.ValidateOptions{
		AllowEmptyRoots: true,
		SkipAuthResolve: true,
		IsGUI:           true,
	}); err != nil {
		c.setError(err.Error())
		return err
	}
	if gw != nil {
		if err := gw.ReapproveTool(upstreamID, rawToolName, access); err != nil {
			c.setError(err.Error())
			return err
		}
		if hasher, ok := gw.(interface {
			ApprovedToolSchemaHash(upstreamID, rawToolName string) string
		}); ok {
			if h := strings.TrimSpace(hasher.ApprovedToolSchemaHash(upstreamID, rawToolName)); h != "" {
				for i := range cand.Upstreams {
					if cand.Upstreams[i].ID == upstreamID {
						if cand.Upstreams[i].ApprovedToolSchemas == nil {
							cand.Upstreams[i].ApprovedToolSchemas = make(map[string]string)
						}
						cand.Upstreams[i].ApprovedToolSchemas[rawToolName] = h
						break
					}
				}
			}
		}
	}
	c.mu.Lock()
	c.DraftCfg = cand
	if gw != nil && c.RunningCfg != nil {
		syncRunningUpstreamPolicy(c.RunningCfg, cand, upstreamID)
		c.PendingRestart = len(diffConfigSections(*c.RunningCfg, c.DraftCfg)) > 0
	}
	c.NoticeKind = toastSuccess
	c.NoticeTitleKey = "toast.executed"
	c.NoticeSeq++
	if c.gw != nil {
		c.StatusNotice = trf("ctrl.upstream.approved_live", upstreamID, rawToolName, access)
	} else {
		c.StatusNotice = trf("ctrl.upstream.approved", upstreamID, rawToolName, access)
	}
	c.ErrorNotice = ""
	c.mu.Unlock()
	return nil
}

// ApproveAllUpstreamTools 批量批准指定外部 MCP 上游的已发现工具（跳过已在 deny_tools 中的工具）：
// mode 支持 config.ToolAccessAuto（依据上游 ReadOnlyHint 自动区分 read/write）、read 或 write。
func (c *Controller) ApproveAllUpstreamTools(upstreamID string, tools []DiscoveredToolInfo, mode string) (int, error) {
	if mode != config.ToolAccessAuto && mode != config.ToolAccessRead && mode != config.ToolAccessWrite {
		return 0, fmt.Errorf("invalid batch approve mode %q", mode)
	}
	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	gw := c.activeGatewayLocked()
	c.mu.Unlock()

	upIdx := -1
	for i := range cand.Upstreams {
		if cand.Upstreams[i].ID == upstreamID {
			upIdx = i
			break
		}
	}
	if upIdx < 0 {
		err := fmt.Errorf(tr("ctrl.upstream.not_found"), upstreamID)
		c.setError(err.Error())
		return 0, err
	}

	denySet := make(map[string]struct{}, len(cand.Upstreams[upIdx].DenyTools))
	for _, d := range cand.Upstreams[upIdx].DenyTools {
		denySet[d] = struct{}{}
	}
	allowSet := make(map[string]struct{}, len(cand.Upstreams[upIdx].AllowTools))
	for _, a := range cand.Upstreams[upIdx].AllowTools {
		allowSet[a] = struct{}{}
	}
	if cand.Upstreams[upIdx].ToolAccess == nil {
		cand.Upstreams[upIdx].ToolAccess = make(map[string]string)
	}

	type batchItem struct {
		name   string
		access string
	}
	targets := make([]batchItem, 0, len(tools))
	for _, tl := range tools {
		name := strings.TrimSpace(tl.Name)
		if name == "" {
			continue
		}
		if _, denied := denySet[name]; denied {
			continue
		}
		access := mode
		if mode == config.ToolAccessAuto {
			if tl.ReadOnlyHint {
				access = config.ToolAccessRead
			} else {
				access = config.ToolAccessWrite
			}
		}
		targets = append(targets, batchItem{name: name, access: access})
	}

	approvedCount := 0
	var firstErr error
	hasher, _ := gw.(interface {
		ApprovedToolSchemaHash(upstreamID, rawToolName string) string
	})
	for _, item := range targets {
		if gw != nil {
			if err := gw.ReapproveTool(upstreamID, item.name, item.access); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if hasher != nil {
				if h := strings.TrimSpace(hasher.ApprovedToolSchemaHash(upstreamID, item.name)); h != "" {
					if cand.Upstreams[upIdx].ApprovedToolSchemas == nil {
						cand.Upstreams[upIdx].ApprovedToolSchemas = make(map[string]string)
					}
					cand.Upstreams[upIdx].ApprovedToolSchemas[item.name] = h
				}
			}
		}
		cand.Upstreams[upIdx].ToolAccess[item.name] = item.access
		if _, exists := allowSet[item.name]; !exists {
			cand.Upstreams[upIdx].AllowTools = append(cand.Upstreams[upIdx].AllowTools, item.name)
			allowSet[item.name] = struct{}{}
		}
		approvedCount++
	}
	if approvedCount == 0 && firstErr != nil {
		c.setError(firstErr.Error())
		return 0, firstErr
	}
	if err := config.Validate(&cand, config.ValidateOptions{
		AllowEmptyRoots: true,
		SkipAuthResolve: true,
		IsGUI:           true,
	}); err != nil {
		c.setError(err.Error())
		return 0, err
	}

	c.mu.Lock()
	c.DraftCfg = cand
	if gw != nil && c.RunningCfg != nil {
		syncRunningUpstreamPolicy(c.RunningCfg, cand, upstreamID)
		c.PendingRestart = len(diffConfigSections(*c.RunningCfg, c.DraftCfg)) > 0
	}
	c.NoticeKind = toastSuccess
	c.NoticeTitleKey = "toast.executed"
	c.NoticeSeq++
	if c.gw != nil {
		c.StatusNotice = trf("ctrl.upstream.approved_all_live", upstreamID, approvedCount)
	} else {
		c.StatusNotice = trf("ctrl.upstream.approved_all", upstreamID, approvedCount)
	}
	c.ErrorNotice = ""
	c.mu.Unlock()
	return approvedCount, nil
}

// RevokeAllUpstreamTools 批量撤销指定外部 MCP 上游的全部已批准工具并立即从运行中网关注销。
func (c *Controller) RevokeAllUpstreamTools(upstreamID string, tools []DiscoveredToolInfo) (int, error) {
	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	gw := c.activeGatewayLocked()
	c.mu.Unlock()

	upIdx := -1
	for i := range cand.Upstreams {
		if cand.Upstreams[i].ID == upstreamID {
			upIdx = i
			break
		}
	}
	if upIdx < 0 {
		err := fmt.Errorf(tr("ctrl.upstream.not_found"), upstreamID)
		c.setError(err.Error())
		return 0, err
	}

	revokedCount := 0
	for _, tl := range tools {
		if tl.Approved || tl.Paused {
			revokedCount++
		}
	}
	if revokedCount == 0 {
		revokedCount = len(cand.Upstreams[upIdx].AllowTools)
	}

	cand.Upstreams[upIdx].AllowTools = nil
	cand.Upstreams[upIdx].ToolAccess = nil
	cand.Upstreams[upIdx].DefaultToolAccess = ""
	cand.Upstreams[upIdx].ApprovedToolSchemas = nil

	if gw != nil {
		if bulk, ok := gw.(interface {
			RevokeAllTools(upstreamID string) error
		}); ok {
			if err := bulk.RevokeAllTools(upstreamID); err != nil {
				c.setError(err.Error())
				return 0, err
			}
		} else {
			for _, tl := range tools {
				if tl.Approved || tl.Paused {
					_ = gw.RevokeTool(upstreamID, tl.Name, false)
				}
			}
		}
	}

	c.mu.Lock()
	c.DraftCfg = cand
	if gw != nil && c.RunningCfg != nil {
		syncRunningUpstreamPolicy(c.RunningCfg, cand, upstreamID)
		c.PendingRestart = len(diffConfigSections(*c.RunningCfg, c.DraftCfg)) > 0
	}
	c.NoticeKind = toastSuccess
	c.NoticeTitleKey = "toast.executed"
	c.NoticeSeq++
	c.StatusNotice = trf("ctrl.upstream.revoked_all", upstreamID, revokedCount)
	c.ErrorNotice = ""
	c.mu.Unlock()
	return revokedCount, nil
}

// syncRunningUpstreamPolicy 将已热生效的单个上游工具权限（allow_tools/deny_tools/tool_access/default_tool_access）同步到 RunningCfg。
func syncRunningUpstreamPolicy(running *config.Config, cand config.Config, upstreamID string) {
	if running == nil {
		return
	}
	var src *config.UpstreamConfig
	for i := range cand.Upstreams {
		if cand.Upstreams[i].ID == upstreamID {
			src = &cand.Upstreams[i]
			break
		}
	}
	if src == nil {
		return
	}
	for i := range running.Upstreams {
		if running.Upstreams[i].ID == upstreamID {
			running.Upstreams[i].AllowTools = append([]string(nil), src.AllowTools...)
			running.Upstreams[i].DenyTools = append([]string(nil), src.DenyTools...)
			running.Upstreams[i].DefaultToolAccess = src.DefaultToolAccess
			if src.ToolAccess != nil {
				copied := make(map[string]string, len(src.ToolAccess))
				for k, v := range src.ToolAccess {
					copied[k] = v
				}
				running.Upstreams[i].ToolAccess = copied
			} else {
				running.Upstreams[i].ToolAccess = nil
			}
			if src.ApprovedToolSchemas != nil {
				copied := make(map[string]string, len(src.ApprovedToolSchemas))
				for k, v := range src.ApprovedToolSchemas {
					copied[k] = v
				}
				running.Upstreams[i].ApprovedToolSchemas = copied
			} else {
				running.Upstreams[i].ApprovedToolSchemas = nil
			}
			break
		}
	}
}

// DiscoverUpstreamTools 发现指定外部上游的工具清单及当前审批状态。
// 主服务未启动时自动按需初始化轻量预览网关并手动连接该上游，支持启动前预配置工具权限。
func (c *Controller) DiscoverUpstreamTools(ctx context.Context, upstreamID string) ([]DiscoveredToolInfo, error) {
	c.mu.Lock()
	gw := c.gw
	c.mu.Unlock()
	if gw == nil {
		var err error
		gw, err = c.ensurePreviewGateway()
		if err != nil {
			return nil, err
		}
	}
	connected := false
	for _, st := range gw.Statuses() {
		if st.ID == upstreamID && st.Connected {
			connected = true
			break
		}
	}
	if !connected {
		if err := gw.ReconnectUpstream(ctx, upstreamID); err != nil {
			return nil, err
		}
	}
	return gw.DiscoverTools(ctx, upstreamID)
}

// SaveConfig 保存草稿配置至 ConfigPath（保留凭据引用，绝不写明文凭据）。
func (c *Controller) SaveConfig() error {
	c.mu.Lock()
	path := strings.TrimSpace(c.ConfigPath)
	cfg := cloneConfig(c.DraftCfg)
	c.mu.Unlock()
	if path == "" {
		return errors.New("config path is not set")
	}
	if err := c.writeConfig(path, cfg); err != nil {
		c.setError(err.Error())
		return err
	}
	c.mu.Lock()
	c.SavedCfg = cloneConfig(cfg)
	c.NoticeKind = toastSuccess
	c.NoticeTitleKey = "toast.saved"
	c.NoticeSeq++
	if c.PendingRestart {
		c.StatusNotice = tr("ctrl.config.saved_pending")
	} else {
		c.StatusNotice = tr("ctrl.config.saved")
	}
	c.ErrorNotice = ""
	c.mu.Unlock()
	return nil
}

// ReconnectUpstream 单独连接或重连指定外部 MCP 上游（主服务未启动时通过轻量预览网关手动预连接）。
func (c *Controller) ReconnectUpstream(ctx context.Context, upstreamID string) error {
	c.mu.Lock()
	gw := c.gw
	c.mu.Unlock()
	if gw == nil {
		var err error
		gw, err = c.ensurePreviewGateway()
		if err != nil {
			return err
		}
	}
	return gw.ReconnectUpstream(ctx, upstreamID)
}

// UpdateProtocolAndAuth 更新监听地址、传输模式、最低 MCP 协议版本、反代域名白名单与 OAuth 2.1 / Bearer 鉴权草稿配置。
func (c *Controller) UpdateProtocolAndAuth(
	listen, transportName, minProtoVer string,
	statelessHTTP, jsonResponse bool,
	publicURL string,
	allowedHosts, allowedOrigins []string,
	bearerRef string,
	allowLocalNoAuth bool,
	oauthCfg config.OAuthConfig,
) error {
	return c.mutateDraft(func(cand *config.Config) error {
		if strings.TrimSpace(listen) != "" {
			cand.Server.Listen = strings.TrimSpace(listen)
		}
		if strings.TrimSpace(transportName) != "" {
			cand.Server.Transport = strings.TrimSpace(transportName)
		}
		if strings.TrimSpace(minProtoVer) != "" {
			cand.Server.MinProtocolVersion = strings.TrimSpace(minProtoVer)
		}
		cand.Server.StatelessHTTP = statelessHTTP
		cand.Server.JSONResponse = jsonResponse
		cand.Server.HTTPSecurity.PublicURL = strings.TrimSpace(publicURL)
		cand.Server.HTTPSecurity.AllowedHosts = append([]string(nil), allowedHosts...)
		cand.Server.HTTPSecurity.AllowedOrigins = append([]string(nil), allowedOrigins...)
		cand.Server.Auth.BearerTokenRef = strings.TrimSpace(bearerRef)
		cand.Server.Auth.AllowLocalNoAuth = allowLocalNoAuth
		cand.Server.Auth.OAuth = oauthCfg
		return nil
	})
}

// RevokeOAuthSessions 立即撤销当前运行实例已签发的所有 OAuth 2.1 访问令牌并断开会话。
func (c *Controller) RevokeOAuthSessions() {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt != nil {
		rt.RevokeOAuthSessions()
		c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.oauth.sessions_revoked"))
	}
}

// mutateDraft 在单一事务内克隆草稿配置、应用变更、执行 GUI 校验并提交更新（允许空工作区）。
func (c *Controller) mutateDraft(fn func(*config.Config) error) error {
	return c.mutateDraftWithOptions(true, fn)
}

// mutateDraftWithOptions 执行草稿配置修改事务：任一步失败自动记录错误通知并保持原草稿不变。
func (c *Controller) mutateDraftWithOptions(allowEmptyRoots bool, fn func(*config.Config) error) error {
	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	c.mu.Unlock()

	if err := fn(&cand); err != nil {
		c.setError(err.Error())
		return err
	}
	if err := config.Validate(&cand, config.ValidateOptions{
		AllowEmptyRoots: allowEmptyRoots,
		SkipAuthResolve: true,
		IsGUI:           true,
	}); err != nil {
		c.setError(err.Error())
		return err
	}
	c.applyDraftUpdate(cand)
	return nil
}

func (c *Controller) applyDraftUpdate(cand config.Config) {
	c.mu.Lock()
	c.DraftCfg = cand
	c.NoticeKind = toastSuccess
	c.NoticeTitleKey = "toast.updated"
	c.NoticeSeq++
	if c.rt != nil && c.RunningCfg != nil {
		c.PendingRestart = len(diffConfigSections(*c.RunningCfg, cand)) > 0
		if c.PendingRestart {
			c.StatusNotice = tr("ctrl.config.draft_pending")
		} else {
			c.StatusNotice = tr("ctrl.config.draft_matches")
		}
	} else {
		c.PendingRestart = false
		c.StatusNotice = tr("ctrl.config.draft_unsaved")
	}
	c.ErrorNotice = ""
	if c.TestWSID == "" && len(cand.Workspaces) > 0 {
		c.TestWSID = cand.Workspaces[0].ID
	}
	c.mu.Unlock()
}

// CheckUpdatesEnabled 返回桌面端启动时是否允许静默检查 GitHub Release 更新。
func (c *Controller) CheckUpdatesEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.DraftCfg.UI.CheckUpdatesEnabled()
}

// SetUILanguage 更新界面语言配置并原子切换全局语言包；不触发 PendingRestart，也不覆盖未保存的业务草稿。
func (c *Controller) SetUILanguage(lang string) error {
	trimmed := strings.TrimSpace(lang)
	if !i18n.IsValidConfigLanguage(trimmed) {
		return fmt.Errorf("invalid ui language %q", lang)
	}
	if trimmed == "" {
		trimmed = i18n.LangAuto
	}
	c.mu.Lock()
	cfgPath := strings.TrimSpace(c.ConfigPath)
	c.mu.Unlock()

	// 只更新磁盘现有配置的语言，不带入临时覆盖项，也不回退外部编辑器的修改。
	if cfgPath != "" {
		disk, err := loadDiskConfig(cfgPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			c.setError(err.Error())
			return err
		}
		if err == nil {
			disk.UI.Language = trimmed
			if err := config.SaveGUI(cfgPath, disk); err != nil {
				c.setError(err.Error())
				return err
			}
		}
	}

	i18n.SetLanguage(trimmed)
	c.mu.Lock()
	c.DraftCfg.UI.Language = trimmed
	c.SavedCfg.UI.Language = trimmed
	if c.RunningCfg != nil {
		c.RunningCfg.UI.Language = trimmed
	}
	c.mu.Unlock()
	return nil
}

func (c *Controller) setError(msg string) {
	c.mu.Lock()
	c.ErrorNotice = msg
	c.NoticeKind = toastError
	c.NoticeTitleKey = "toast.error"
	c.NoticeSeq++
	c.mu.Unlock()
}

func (c *Controller) setStatus(msg string) {
	c.setStatusTitled(toastSuccess, "toast.updated", msg)
}

func (c *Controller) setStatusTitled(kind toastKind, titleKey, msg string) {
	c.mu.Lock()
	c.StatusNotice = msg
	c.ErrorNotice = ""
	c.NoticeKind = kind
	c.NoticeTitleKey = titleKey
	c.NoticeSeq++
	c.mu.Unlock()
}

// ClearNotices 清空当前状态或错误提示（用于浮层 Toast 手动关闭）。
func (c *Controller) ClearNotices() {
	c.mu.Lock()
	c.StatusNotice = ""
	c.ErrorNotice = ""
	c.mu.Unlock()
}

func cloneConfig(cfg config.Config) config.Config {
	out := cfg
	if cfg.UI.CheckUpdates != nil {
		b := *cfg.UI.CheckUpdates
		out.UI.CheckUpdates = &b
	}
	out.Server.HTTPSecurity.AllowedOrigins = append([]string(nil), cfg.Server.HTTPSecurity.AllowedOrigins...)
	out.Server.HTTPSecurity.AllowedHosts = append([]string(nil), cfg.Server.HTTPSecurity.AllowedHosts...)
	out.Server.Auth.OAuth.AuthorizationServers = append([]string(nil), cfg.Server.Auth.OAuth.AuthorizationServers...)
	out.Server.Auth.OAuth.ScopesSupported = append([]string(nil), cfg.Server.Auth.OAuth.ScopesSupported...)
	out.Server.Auth.OAuth.RequiredScopes = append([]string(nil), cfg.Server.Auth.OAuth.RequiredScopes...)
	if cfg.Server.Auth.OAuth.AllowDynamicRegistration != nil {
		b := *cfg.Server.Auth.OAuth.AllowDynamicRegistration
		out.Server.Auth.OAuth.AllowDynamicRegistration = &b
	}
	if cfg.Server.Auth.OAuth.AllowClientMetadataDoc != nil {
		b := *cfg.Server.Auth.OAuth.AllowClientMetadataDoc
		out.Server.Auth.OAuth.AllowClientMetadataDoc = &b
	}
	if len(cfg.Server.Auth.OAuth.Clients) > 0 {
		out.Server.Auth.OAuth.Clients = make([]config.OAuthClientConfig, len(cfg.Server.Auth.OAuth.Clients))
		for i, cl := range cfg.Server.Auth.OAuth.Clients {
			cl.RedirectURIs = append([]string(nil), cl.RedirectURIs...)
			cl.GrantTypes = append([]string(nil), cl.GrantTypes...)
			cl.Scopes = append([]string(nil), cl.Scopes...)
			out.Server.Auth.OAuth.Clients[i] = cl
		}
	}
	out.Security.Blacklist.ExtraPatterns = append([]string(nil), cfg.Security.Blacklist.ExtraPatterns...)
	out.DLP.CustomFieldRules = append([]config.CustomFieldRule(nil), cfg.DLP.CustomFieldRules...)
	out.DLP.CustomValueRules = append([]config.CustomValueRule(nil), cfg.DLP.CustomValueRules...)
	if cfg.Exec.UseDefaultToolDirs != nil {
		b := *cfg.Exec.UseDefaultToolDirs
		out.Exec.UseDefaultToolDirs = &b
	}
	if cfg.Exec.AllowWorkspaceBins != nil {
		b := *cfg.Exec.AllowWorkspaceBins
		out.Exec.AllowWorkspaceBins = &b
	}
	out.Exec.ToolDirs = append([]string(nil), cfg.Exec.ToolDirs...)
	out.Exec.Allow = append([]string(nil), cfg.Exec.Allow...)
	out.Exec.Ask = append([]string(nil), cfg.Exec.Ask...)
	out.Exec.Deny = append([]string(nil), cfg.Exec.Deny...)
	out.Workspaces = make([]config.WorkspaceConfig, len(cfg.Workspaces))
	for i, w := range cfg.Workspaces {
		if w.Enabled != nil {
			b := *w.Enabled
			w.Enabled = &b
		}
		if w.ImageReadEnabled != nil {
			w.ImageReadEnabled = new(*w.ImageReadEnabled)
		}
		w.ExtraBlacklist = append([]string(nil), w.ExtraBlacklist...)
		w.ExecAllow = append([]string(nil), w.ExecAllow...)
		w.ExecAsk = append([]string(nil), w.ExecAsk...)
		w.ExecDeny = append([]string(nil), w.ExecDeny...)
		out.Workspaces[i] = w
	}
	out.Upstreams = make([]config.UpstreamConfig, len(cfg.Upstreams))
	for i, u := range cfg.Upstreams {
		out.Upstreams[i] = u.Clone()
	}
	if cfg.Skills.Enabled != nil {
		b := *cfg.Skills.Enabled
		out.Skills.Enabled = &b
	}
	out.Skills.DisabledSkills = append([]string(nil), cfg.Skills.DisabledSkills...)
	if cfg.Skills.ApprovedWorkspace != nil {
		out.Skills.ApprovedWorkspace = make(map[string]string, len(cfg.Skills.ApprovedWorkspace))
		for k, v := range cfg.Skills.ApprovedWorkspace {
			out.Skills.ApprovedWorkspace[k] = v
		}
	}
	return out
}

// --- 受控命令执行交互式审批队列（ApprovalBroker 实现）---

type pendingApprovalItem struct {
	prompt command.ApprovalPrompt
	ch     chan command.ApprovalResponse
}

type guiApprovalBroker struct {
	mu       sync.Mutex
	order    []string
	items    map[string]*pendingApprovalItem
	onChange func(hasNew bool)
	onPrompt func(ctx context.Context, prompt command.ApprovalPrompt)
}

func newGUIApprovalBroker() *guiApprovalBroker {
	return &guiApprovalBroker{
		items: make(map[string]*pendingApprovalItem),
	}
}

func (b *guiApprovalBroker) setOnChange(fn func(hasNew bool)) {
	b.mu.Lock()
	b.onChange = fn
	b.mu.Unlock()
}

func (b *guiApprovalBroker) setOnPrompt(fn func(ctx context.Context, prompt command.ApprovalPrompt)) {
	b.mu.Lock()
	b.onPrompt = fn
	b.mu.Unlock()
}

func (b *guiApprovalBroker) notify(hasNew bool) {
	b.mu.Lock()
	fn := b.onChange
	b.mu.Unlock()
	if fn != nil {
		fn(hasNew)
	}
}

func (b *guiApprovalBroker) RequestApproval(ctx context.Context, prompt command.ApprovalPrompt) (command.ApprovalResponse, error) {
	pCopy := prompt
	pCopy.Args = append([]string(nil), prompt.Args...)
	item := &pendingApprovalItem{
		prompt: pCopy,
		ch:     make(chan command.ApprovalResponse, 1),
	}
	b.mu.Lock()
	b.items[prompt.ID] = item
	b.order = append(b.order, prompt.ID)
	promptFn := b.onPrompt
	b.mu.Unlock()

	promptCtx, cancelPrompt := context.WithCancel(ctx)
	defer cancelPrompt()

	b.notify(true)
	if promptFn != nil {
		promptFn(promptCtx, pCopy)
	}

	defer func() {
		b.mu.Lock()
		delete(b.items, prompt.ID)
		for i, id := range b.order {
			if id == prompt.ID {
				b.order = append(b.order[:i], b.order[i+1:]...)
				break
			}
		}
		b.mu.Unlock()
		b.notify(false)
	}()

	select {
	case resp := <-item.ch:
		return resp, nil
	case <-ctx.Done():
		return command.ApprovalResponse{
			ApprovalID: prompt.ID,
			Scope:      command.ApprovalDeny,
		}, ctx.Err()
	}
}

func (b *guiApprovalBroker) listPending() []command.ApprovalPrompt {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.order) == 0 {
		return nil
	}
	out := make([]command.ApprovalPrompt, 0, len(b.order))
	for _, id := range b.order {
		if it, ok := b.items[id]; ok {
			p := it.prompt
			p.Args = append([]string(nil), p.Args...)
			out = append(out, p)
		}
	}
	return out
}

func (b *guiApprovalBroker) resolve(approvalID string, scope command.ApprovalScope) bool {
	b.mu.Lock()
	it, ok := b.items[approvalID]
	b.mu.Unlock()
	if !ok || it == nil {
		return false
	}
	select {
	case it.ch <- command.ApprovalResponse{ApprovalID: approvalID, Scope: scope}:
		return true
	default:
		return false
	}
}

// SetApprovalNotify 注册命令审批队列变动回调（用于立即刷新 GUI 并在新审批到达时唤起窗口）。
func (c *Controller) SetApprovalNotify(fn func(hasNew bool)) {
	if c.approvalBroker != nil {
		c.approvalBroker.setOnChange(fn)
	}
}

// SetApprovalPromptHandler 注册新审批请求到达回调（用于在窗口未激活时弹出带按钮的系统通知）。
func (c *Controller) SetApprovalPromptHandler(fn func(ctx context.Context, prompt command.ApprovalPrompt)) {
	if c.approvalBroker != nil {
		c.approvalBroker.setOnPrompt(fn)
	}
}

// PendingApprovals 返回当前等待人工确认的受控命令审批请求列表（按到达先后排序）。
func (c *Controller) PendingApprovals() []command.ApprovalPrompt {
	if c.approvalBroker == nil {
		return nil
	}
	return c.approvalBroker.listPending()
}

// ResolveApproval 提交操作员对指定审批请求的批准或拒绝决定。
// 对可记住授权（session/workspace），若存在运行中执行器则等待 SaveGrant 回调再提示“已记住”或保存失败（docs/07）。
func (c *Controller) ResolveApproval(approvalID string, scope command.ApprovalScope) bool {
	if c.approvalBroker == nil {
		return false
	}
	c.mu.Lock()
	hasLiveExec := c.rt != nil && c.rt.Command() != nil
	c.mu.Unlock()

	ok := c.approvalBroker.resolve(strings.TrimSpace(approvalID), scope)
	if ok {
		switch scope {
		case command.ApprovalDeny:
			c.setStatusTitled(toastInfo, "toast.executed", tr("ctrl.approval.denied"))
		case command.ApprovalSession:
			if hasLiveExec {
				c.setStatusTitled(toastInfo, "toast.executed", tr("ctrl.approval.submitted"))
			} else {
				c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.approval.session"))
			}
		case command.ApprovalWorkspace:
			if hasLiveExec {
				c.setStatusTitled(toastInfo, "toast.executed", tr("ctrl.approval.submitted"))
			} else {
				c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.approval.workspace"))
			}
		default:
			c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.approval.once"))
		}
	}
	return ok
}

// RunningCommands 返回当前正在运行的受控命令列表。
func (c *Controller) RunningCommands() []command.RunningInfo {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt == nil || rt.Command() == nil {
		return nil
	}
	return rt.Command().ListRunning()
}

// StopRunningCommand 主动终止指定运行中的受控命令。
func (c *Controller) StopRunningCommand(runID string) bool {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt == nil || rt.Command() == nil {
		return false
	}
	ok := rt.Command().StopRun(strings.TrimSpace(runID))
	if ok {
		c.setStatusTitled(toastInfo, "toast.stopped", tr("ctrl.exec.stop_sent"))
	}
	return ok
}
