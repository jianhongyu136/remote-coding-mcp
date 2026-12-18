package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
)

const (
	// 最大单次外部入参体积，防止大体积负载
	maxOutboundArgsBytes = 256 * 1024
	// 协议建议工具名长度上限
	maxCompositeToolNameLen = 128
)

var validCompositeToolNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// TransportFactory 允许测试注入内存上游传输（InMemoryTransport）或使用真实 stdio/HTTP/SSE 连接器。
type TransportFactory func(ctx context.Context, u config.UpstreamConfig, resolvedToken string) (mcp.Transport, error)

// approvedToolRecord 保存单条经人工审核批准的外部工具路由与契约快照。
type approvedToolRecord struct {
	upstreamID     string
	workspaces     []string
	rawName        string
	compositeName  string
	access         string // "read" | "write"
	schemaHash     string
	tool           *mcp.Tool
	inputResolved  *jsonschema.Resolved
	outputResolved *jsonschema.Resolved
	paused         bool
	pauseReason    string
}

type upstreamState struct {
	cfg          config.UpstreamConfig
	sem          chan struct{}
	timeout      time.Duration
	maxRespBytes int64
	inFlight     atomic.Int64
	refreshing   atomic.Bool

	mu              sync.RWMutex
	connected       bool
	lastError       string
	client          *mcp.Client
	session         *mcp.ClientSession
	discovered      map[string]*mcp.Tool
	approvedRecords map[string]*approvedToolRecord // rawToolName -> record
}

// Manager 负责管理全部外部 MCP 上游连接、目录发现、白名单与读写审批、契约变更暂停、安全转发与故障隔离。
type Manager struct {
	rt               *runtime.Runtime
	resolver         *secretstore.Resolver
	dlp              *dlp.Engine
	transportFactory TransportFactory
	previewMode      bool

	mu        sync.RWMutex
	upstreams map[string]*upstreamState
	order     []string

	catalogNotifyCh   chan struct{}
	catalogStopCh     chan struct{}
	catalogWorkerDone chan struct{}
	closeOnce         sync.Once
}

// NewManager 依据配置创建外部 MCP 网关管理器（可选上游不可用只影响该上游自身，不阻塞主服务启动）。
func NewManager(rt *runtime.Runtime, factory TransportFactory) *Manager {
	cfg := rt.Config()
	if factory == nil {
		factory = defaultTransportFactory
	}
	m := &Manager{
		rt:                rt,
		resolver:          rt.Resolver(),
		dlp:               rt.DLP(),
		transportFactory:  factory,
		upstreams:         make(map[string]*upstreamState, len(cfg.Upstreams)),
		order:             make([]string, 0, len(cfg.Upstreams)),
		catalogNotifyCh:   make(chan struct{}, 1),
		catalogStopCh:     make(chan struct{}),
		catalogWorkerDone: make(chan struct{}),
	}
	go m.runCatalogNotifier()
	// 为 stdio 上游解析工作区根目录路径：单一已启用工作区默认绑定项目目录，多工作区/"*"回退至系统临时目录，绝不继承服务端 CWD（避免暴露 config.yaml 与 auths/）。
	wsPath := make(map[string]string, len(cfg.Workspaces))
	for _, w := range cfg.EnabledWorkspaces() {
		if canon, err := config.CanonicalizeRootPath(w.Path); err == nil {
			wsPath[w.ID] = canon
		} else {
			wsPath[w.ID] = w.Path
		}
	}
	for _, u := range cfg.Upstreams {
		uCopy := u.Clone()
		config.NormalizeUpstreamWorkspaces(&uCopy)
		if uCopy.Transport == config.TransportStdio && strings.TrimSpace(uCopy.WorkingDir) == "" {
			eff := uCopy.EffectiveWorkspaces()
			if len(eff) == 1 && !uCopy.IsAllWorkspaces() {
				if p, ok := wsPath[eff[0]]; ok {
					uCopy.WorkingDir = p
				} else {
					uCopy.WorkingDir = os.TempDir()
				}
			} else {
				uCopy.WorkingDir = os.TempDir()
			}
		}
		maxConc := uCopy.MaxConcurrency
		if maxConc <= 0 {
			maxConc = config.DefaultUpstreamMaxConcurrency
		}
		maxResp := uCopy.MaxResponseBytes
		if maxResp <= 0 {
			maxResp = config.DefaultUpstreamMaxRespBytes
		}
		m.upstreams[uCopy.ID] = &upstreamState{
			cfg:             uCopy,
			sem:             make(chan struct{}, maxConc),
			timeout:         uCopy.EffectiveTimeout(),
			maxRespBytes:    maxResp,
			discovered:      make(map[string]*mcp.Tool),
			approvedRecords: make(map[string]*approvedToolRecord),
		}
		m.order = append(m.order, uCopy.ID)
	}
	return m
}

// SetPreviewMode 标记该管理器是否为 GUI 停止态预览网关（允许在尚未配置工作区时预连接 ["*"] 上游以审核工具，但不对外暴露路由）。
func (m *Manager) SetPreviewMode(preview bool) {
	m.mu.Lock()
	m.previewMode = preview
	m.mu.Unlock()
}

func (m *Manager) isPreviewMode() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.previewMode
}

func (m *Manager) hasEnabledWorkspace(workspaces []string) bool {
	if m.rt == nil || m.rt.Workspace() == nil {
		return false
	}
	return m.rt.Workspace().HasAnyEnabledWorkspace(workspaces)
}

// StartEnabled 连接所有 enabled=true 且绑定工作区至少有一个已启用的上游并执行首次目录拉取与白名单筛选。
// 单个上游失败只记录到该上游状态，不影响其他上游或内置工具。
func (m *Manager) StartEnabled(ctx context.Context) {
	m.mu.RLock()
	ids := append([]string(nil), m.order...)
	m.mu.RUnlock()

	for _, id := range ids {
		st := m.getState(id)
		if st == nil {
			continue
		}
		st.mu.RLock()
		enabled := st.cfg.Enabled
		workspaces := append([]string(nil), st.cfg.Workspaces...)
		st.mu.RUnlock()
		if !enabled || !m.hasEnabledWorkspace(workspaces) {
			continue
		}
		_ = m.ReconnectUpstream(ctx, id)
	}
}

// ReconnectUpstream 单独连接或重连指定上游并重新筛选已批准工具目录。
func (m *Manager) ReconnectUpstream(ctx context.Context, upstreamID string) error {
	st := m.getState(upstreamID)
	if st == nil {
		return fmt.Errorf("unknown upstream %q", upstreamID)
	}

	// 解析该上游自己的独立凭据（绝不使用入站授权头或其他上游凭据）
	st.mu.RLock()
	cfg := st.cfg.Clone()
	timeout := st.timeout
	st.mu.RUnlock()
	if !cfg.Enabled && !m.isPreviewMode() {
		return fmt.Errorf("upstream %q is disabled", upstreamID)
	}
	if !m.hasEnabledWorkspace(cfg.Workspaces) && !(m.isPreviewMode() && cfg.IsAllWorkspaces()) {
		err := fmt.Errorf("upstream %q has no enabled bound workspaces", upstreamID)
		m.setUpstreamErr(st, err.Error())
		return err
	}
	var token string
	if strings.TrimSpace(cfg.BearerTokenRef) != "" {
		res, err := m.resolver.Resolve(cfg.BearerTokenRef)
		if err != nil {
			m.setUpstreamErr(st, fmt.Sprintf("resolve upstream credential: %v", err))
			return err
		}
		token = res.Value
	}
	var oauthTS oauth2.TokenSource
	if cfg.OAuth != nil {
		res, err := m.resolver.Resolve(cfg.OAuth.ClientSecretRef)
		if err != nil {
			m.setUpstreamErr(st, fmt.Sprintf("resolve upstream oauth credential: %v", err))
			return err
		}
		cc := &clientcredentials.Config{
			ClientID:     strings.TrimSpace(cfg.OAuth.ClientID),
			ClientSecret: res.Value,
			TokenURL:     strings.TrimSpace(cfg.OAuth.TokenURL),
			Scopes:       append([]string(nil), cfg.OAuth.Scopes...),
		}
		if resURI := strings.TrimSpace(cfg.OAuth.Resource); resURI != "" {
			cc.EndpointParams = url.Values{"resource": {resURI}}
		}
		tokenHTTPClient := &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		oauthCtx := context.WithValue(m.rt.BaseContext(), oauth2.HTTPClient, tokenHTTPClient)
		oauthTS = cc.TokenSource(oauthCtx)
	}

	connCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var tr mcp.Transport
	var err error
	if oauthTS != nil && cfg.Transport != config.TransportStdio {
		tr, err = buildOAuthUpstreamTransport(cfg, oauthTS)
	} else {
		tr, err = m.transportFactory(connCtx, cfg, token)
	}
	if err != nil {
		m.setUpstreamErr(st, "transport creation failed")
		return err
	}

	client := mcp.NewClient(&mcp.Implementation{
		Name:    "remote-coding-mcp-gateway",
		Version: buildinfo.ProtocolVersion(),
	}, &mcp.ClientOptions{
		// 上游工具目录变化通知时自动触发去重后的重新筛选：新增工具默认关闭，签名/权限变更自动暂停等待复核
		ToolListChangedHandler: func(_ context.Context, _ *mcp.ToolListChangedRequest) {
			if !st.refreshing.CompareAndSwap(false, true) {
				return
			}
			go func() {
				defer st.refreshing.Store(false)
				rCtx, rCancel := context.WithTimeout(m.rt.BaseContext(), st.timeout)
				defer rCancel()
				_ = m.RefreshCatalog(rCtx, upstreamID)
			}()
		},
	})

	var stderrBuf *cappedTailBuffer
	if cmdTr, ok := tr.(*mcp.CommandTransport); ok && cmdTr.Command != nil && cmdTr.Command.Stderr == nil {
		stderrBuf = newCappedTailBuffer(4096)
		cmdTr.Command.Stderr = stderrBuf
	}

	sess, err := client.Connect(connCtx, tr, nil)
	if err != nil {
		if stderrBuf != nil {
			if msg := strings.TrimSpace(stderrBuf.String()); msg != "" {
				if m.dlp != nil {
					msg = m.dlp.ScanBytes([]byte(msg)).Redacted
				}
				err = fmt.Errorf("%w (stderr: %s)", err, msg)
			}
		}
		m.setUpstreamErr(st, "upstream connect failed")
		return err
	}

	st.mu.Lock()
	oldSess := st.session
	st.client = client
	st.session = sess
	st.connected = true
	st.lastError = ""
	st.mu.Unlock()

	if oldSess != nil {
		_ = oldSess.Close()
	}

	if err := m.RefreshCatalog(connCtx, upstreamID); err != nil {
		return err
	}
	return nil
}

// RefreshCatalog 拉取上游最新工具目录并严格执行 docs/04 第 2 节审核与变更暂停逻辑：
// - allow_tools 精确名称匹配，deny_tools 优先
// - 必须明确在 tool_access 中声明 read 或 write（未选/未分类/仅靠上游只读提示均不发布）
// - 合成名 {upstream}__{tool} 冲突或超协议限制拒绝发布
// - 已有工具参数结构或权限声明变更时自动暂停，等待人工 ReapproveTool 复核
// - 新增未审批工具默认关闭
func (m *Manager) RefreshCatalog(ctx context.Context, upstreamID string) error {
	st := m.getState(upstreamID)
	if st == nil {
		return fmt.Errorf("unknown upstream %q", upstreamID)
	}
	st.mu.RLock()
	sess := st.session
	st.mu.RUnlock()
	if sess == nil {
		return errors.New("upstream is not connected")
	}

	listCtx, cancel := context.WithTimeout(ctx, st.timeout)
	defer cancel()

	// 所有分页均成功后再替换目录，避免失败时发布不完整的工具列表。
	newDiscovered := make(map[string]*mcp.Tool)
	for tl, err := range sess.Tools(listCtx, nil) {
		if err != nil {
			m.setUpstreamErr(st, "list tools failed")
			return err
		}
		if tl == nil || strings.TrimSpace(tl.Name) == "" {
			continue
		}
		newDiscovered[tl.Name] = tl
	}

	// 检查全局合成名冲突（排除当前上游旧记录）
	otherCompositeNames := m.collectCompositeNamesExcept(upstreamID)

	st.mu.Lock()
	allowSet := toStringSet(st.cfg.AllowTools)
	_, allowAll := allowSet["*"]
	denySet := toStringSet(st.cfg.DenyTools)
	defaultAccess := strings.TrimSpace(st.cfg.DefaultToolAccess)
	prevRecords := st.approvedRecords
	nextRecords := make(map[string]*approvedToolRecord)

	for rawName, tl := range newDiscovered {
		if _, denied := denySet[rawName]; denied {
			continue
		}
		if !allowAll {
			if _, allowed := allowSet[rawName]; !allowed {
				// 新增或未选工具默认关闭
				continue
			}
		}
		access := st.cfg.ToolAccess[rawName]
		if access != config.ToolAccessRead && access != config.ToolAccessWrite {
			switch defaultAccess {
			case config.ToolAccessRead:
				access = config.ToolAccessRead
			case config.ToolAccessWrite:
				access = config.ToolAccessWrite
			case config.ToolAccessAuto:
				if tl.Annotations != nil && tl.Annotations.ReadOnlyHint {
					access = config.ToolAccessRead
				} else {
					access = config.ToolAccessWrite
				}
			}
		}
		if access != config.ToolAccessRead && access != config.ToolAccessWrite {
			// 未显式声明 read/write 且未配置默认策略的工具禁止发布
			continue
		}

		composite := upstreamID + "__" + rawName
		if len(composite) > maxCompositeToolNameLen || !validCompositeToolNameRe.MatchString(composite) {
			continue
		}
		if _, collides := otherCompositeNames[composite]; collides {
			continue
		}
		if _, dupLocal := nextRecords[rawName]; dupLocal {
			continue
		}

		// 校验并预解析输入/输出 JSON Schema（保证发布时保留已审核契约）
		inResolved, err := resolveToolSchema(tl.InputSchema)
		if err != nil {
			continue
		}
		outResolved, err := resolveToolSchema(tl.OutputSchema)
		if err != nil {
			continue
		}

		hash := computeToolContractHash(tl, access)
		rec := &approvedToolRecord{
			upstreamID:     upstreamID,
			workspaces:     append([]string(nil), st.cfg.EffectiveWorkspaces()...),
			rawName:        rawName,
			compositeName:  composite,
			access:         access,
			schemaHash:     hash,
			tool:           sanitizePublishedTool(tl, composite, m.dlp),
			inputResolved:  inResolved,
			outputResolved: outResolved,
		}

		// 若该工具先前已审核通过但本次目录中参数结构、输出契约或权限声明发生变更（含跨重启持久化摘要对比），立即暂停该工具等待人工复核
		if prev, existed := prevRecords[rawName]; existed {
			if prev.paused {
				rec.paused = true
				rec.pauseReason = prev.pauseReason
			} else if prev.schemaHash != hash {
				rec.paused = true
				rec.pauseReason = "tool schema or access declaration changed; awaiting local re-approval"
			}
		} else if savedHash := strings.TrimSpace(st.cfg.ApprovedToolSchemas[rawName]); savedHash != "" && savedHash != hash {
			rec.paused = true
			rec.pauseReason = "tool schema or access declaration changed; awaiting local re-approval"
		}
		nextRecords[rawName] = rec
	}

	st.discovered = newDiscovered
	st.approvedRecords = nextRecords
	st.connected = true
	st.lastError = ""
	st.mu.Unlock()

	// 按协商能力通知所有已连接 MCP 客户端刷新工具列表
	m.rt.NotifyCatalogChanged()
	return nil
}

// ReapproveTool 由本地用户显式复核并解除被暂停工具的冻结状态，或更新其 read/write 分类。
func (m *Manager) ReapproveTool(upstreamID, rawToolName, access string) error {
	if access != config.ToolAccessRead && access != config.ToolAccessWrite {
		return fmt.Errorf("invalid tool access %q", access)
	}
	st := m.getState(upstreamID)
	if st == nil {
		return fmt.Errorf("unknown upstream %q", upstreamID)
	}
	composite := upstreamID + "__" + rawToolName
	if len(composite) > maxCompositeToolNameLen || !validCompositeToolNameRe.MatchString(composite) {
		return fmt.Errorf("invalid composite tool name %q", composite)
	}
	otherCompositeNames := m.collectCompositeNamesExcept(upstreamID)
	if _, collides := otherCompositeNames[composite]; collides {
		return fmt.Errorf("composite tool name %q collides with another upstream", composite)
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	tl, ok := st.discovered[rawToolName]
	if !ok {
		return fmt.Errorf("tool %q not discovered on upstream %q", rawToolName, upstreamID)
	}
	inResolved, err := resolveToolSchema(tl.InputSchema)
	if err != nil {
		return err
	}
	outResolved, err := resolveToolSchema(tl.OutputSchema)
	if err != nil {
		return err
	}
	if st.cfg.ToolAccess == nil {
		st.cfg.ToolAccess = make(map[string]string)
	}
	st.cfg.ToolAccess[rawToolName] = access
	if !slices.Contains(st.cfg.AllowTools, rawToolName) {
		st.cfg.AllowTools = append(st.cfg.AllowTools, rawToolName)
	}
	if len(st.cfg.DenyTools) > 0 {
		keptDeny := make([]string, 0, len(st.cfg.DenyTools))
		for _, d := range st.cfg.DenyTools {
			if d != rawToolName {
				keptDeny = append(keptDeny, d)
			}
		}
		st.cfg.DenyTools = keptDeny
	}
	schemaHash := computeToolContractHash(tl, access)
	if st.cfg.ApprovedToolSchemas == nil {
		st.cfg.ApprovedToolSchemas = make(map[string]string)
	}
	st.cfg.ApprovedToolSchemas[rawToolName] = schemaHash
	st.approvedRecords[rawToolName] = &approvedToolRecord{
		upstreamID:     upstreamID,
		workspaces:     append([]string(nil), st.cfg.EffectiveWorkspaces()...),
		rawName:        rawToolName,
		compositeName:  composite,
		access:         access,
		schemaHash:     schemaHash,
		tool:           sanitizePublishedTool(tl, composite, m.dlp),
		inputResolved:  inResolved,
		outputResolved: outResolved,
		paused:         false,
	}

	m.triggerCatalogChanged()
	return nil
}

// ApprovedToolSchemaHash 返回指定上游工具最近一次批准记录的契约摘要（用于持久化跨重启变更检测）。
func (m *Manager) ApprovedToolSchemaHash(upstreamID, rawToolName string) string {
	st := m.getState(upstreamID)
	if st == nil {
		return ""
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if rec, ok := st.approvedRecords[rawToolName]; ok && !rec.paused {
		return rec.schemaHash
	}
	return st.cfg.ApprovedToolSchemas[rawToolName]
}

// RevokeTool 撤销指定外部工具的批准状态并立即从已发布目录中下线；addToDeny=true 时同时加入拒绝列表。
func (m *Manager) RevokeTool(upstreamID, rawToolName string, addToDeny bool) error {
	st := m.getState(upstreamID)
	if st == nil {
		return fmt.Errorf("unknown upstream %q", upstreamID)
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	delete(st.approvedRecords, rawToolName)
	delete(st.cfg.ToolAccess, rawToolName)
	delete(st.cfg.ApprovedToolSchemas, rawToolName)
	hasWildcard := false
	filtered := make([]string, 0, len(st.cfg.AllowTools))
	for _, a := range st.cfg.AllowTools {
		if strings.TrimSpace(a) == "*" {
			hasWildcard = true
		}
		if a != rawToolName {
			filtered = append(filtered, a)
		}
	}
	st.cfg.AllowTools = filtered
	// 开启通配符 allow_tools: ["*"] 时，单工具撤销必须写入 deny_tools，防止下次 RefreshCatalog 自动重新批准
	if (addToDeny || hasWildcard) && !slices.Contains(st.cfg.DenyTools, rawToolName) {
		st.cfg.DenyTools = append(st.cfg.DenyTools, rawToolName)
	}

	m.triggerCatalogChanged()
	return nil
}

// RevokeAllTools 批量撤销指定上游的全部已批准工具并清除通配策略，立即从已发布目录中下线。
func (m *Manager) RevokeAllTools(upstreamID string) error {
	st := m.getState(upstreamID)
	if st == nil {
		return fmt.Errorf("unknown upstream %q", upstreamID)
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	st.approvedRecords = make(map[string]*approvedToolRecord)
	st.cfg.AllowTools = nil
	st.cfg.ToolAccess = nil
	st.cfg.DefaultToolAccess = ""
	st.cfg.ApprovedToolSchemas = nil

	m.triggerCatalogChanged()
	return nil
}

// DiscoverTools 返回指定上游已发现工具及审批/暂停状态（供 Viva 外部 MCP 审核页使用）。
func (m *Manager) DiscoverTools(ctx context.Context, upstreamID string) ([]runtime.DiscoveredToolInfo, error) {
	if err := m.RefreshCatalog(ctx, upstreamID); err != nil {
		return nil, err
	}
	st := m.getState(upstreamID)
	st.mu.RLock()
	defer st.mu.RUnlock()

	names := make([]string, 0, len(st.discovered))
	for n := range st.discovered {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]runtime.DiscoveredToolInfo, 0, len(names))
	for _, n := range names {
		tl := st.discovered[n]
		desc := tl.Description
		if desc != "" {
			desc = m.dlp.ScanBytes([]byte(desc)).Redacted
		}
		roHint := tl.Annotations != nil && tl.Annotations.ReadOnlyHint
		info := runtime.DiscoveredToolInfo{
			Name:         n,
			Description:  desc,
			ReadOnlyHint: roHint,
		}
		if rec, ok := st.approvedRecords[n]; ok {
			info.Approved = !rec.paused
			info.Access = rec.access
			info.Paused = rec.paused
			info.PauseReason = rec.pauseReason
		}
		out = append(out, info)
	}
	return out, nil
}

// PublishedTools 实现 transport.ExternalCatalogProvider，仅暴露已批准且未暂停的工具路由。
func (m *Manager) PublishedTools() []transport.ExternalToolSpec {
	m.mu.RLock()
	ids := append([]string(nil), m.order...)
	m.mu.RUnlock()

	var specs []transport.ExternalToolSpec
	for _, id := range ids {
		st := m.getState(id)
		if st == nil {
			continue
		}
		st.mu.RLock()
		if !st.cfg.Enabled || !st.connected || !m.hasEnabledWorkspace(st.cfg.Workspaces) {
			st.mu.RUnlock()
			continue
		}
		for _, rec := range st.approvedRecords {
			if rec.paused {
				continue
			}
			r := rec
			specs = append(specs, transport.ExternalToolSpec{
				CompositeName: r.compositeName,
				UpstreamID:    r.upstreamID,
				Workspaces:    append([]string(nil), r.workspaces...),
				Access:        r.access,
				Tool:          r.tool,
				Handler: func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, dlp.Summary, error) {
					return m.ForwardCall(ctx, r.upstreamID, r.rawName, args)
				},
			})
		}
		st.mu.RUnlock()
	}
	sort.Slice(specs, func(i, j int) bool {
		return specs[i].CompositeName < specs[j].CompositeName
	})
	return specs
}

// ForwardCall 执行 docs/04 第 2 节定义的五阶段安全转发：
// 1. 授权复核（路由存在、未暂停、工作区只读门控）
// 2. 入参体积 + 已审核 InputSchema 校验 + 出站 DLP 检测（命中即拒绝并指出规则名，不静默改写）
// 3. 独立上游并发信号量（最多 4）、超时控制（30s）、绝不自动重试
// 4. 输出体积上限（2 MiB）+ 文本/结构化/嵌入文本/错误双副本脱敏 + 二进制默认拦截 + 丢弃未审核附加字段
// 5. 若脱敏后结构化结果破坏已声明 OutputSchema，返回安全错误，绝不回退原文
func (m *Manager) ForwardCall(ctx context.Context, upstreamID, rawToolName string, args map[string]any) (*mcp.CallToolResult, dlp.Summary, error) {
	st := m.getState(upstreamID)
	if st == nil {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_TOOL_NOT_ALLOWED", Message: "unknown upstream"}
	}

	// 阶段 1: 路由、暂停状态与只读二次授权
	st.mu.RLock()
	rec, ok := st.approvedRecords[rawToolName]
	enabled := st.cfg.Enabled
	sess := st.session
	connected := st.connected
	allowBinary := st.cfg.AllowsBinaryOutput()
	st.mu.RUnlock()

	if !enabled || !ok {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_TOOL_NOT_ALLOWED", Message: "external tool is not approved"}
	}
	if rec.paused {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_TOOL_PAUSED", Message: "external tool is paused pending re-approval after schema change"}
	}
	if !connected || sess == nil {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_UPSTREAM_UNAVAILABLE", Message: "upstream is disconnected"}
	}
	if !m.hasEnabledWorkspace(rec.workspaces) {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_TOOL_NOT_ALLOWED", Message: "bound workspaces are disabled"}
	}
	if rec.access == config.ToolAccessWrite && m.rt.Workspace().IsWorkspacesReadOnly(rec.workspaces) {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: workspace.CodeReadOnly, Message: "external write tool is blocked in read-only mode"}
	}

	// 阶段 2: 入参体积限制 + InputSchema 校验 + 出站敏感内容检测（命中即拒绝并指出规则名）
	if args == nil {
		args = map[string]any{}
	}
	argBytes, err := json.Marshal(args)
	if err != nil {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: workspace.CodeInvalidParams, Message: "failed to encode arguments"}
	}
	if len(argBytes) > maxOutboundArgsBytes {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: workspace.CodeInvalidParams, Message: "arguments exceed outbound size limit"}
	}
	if rec.inputResolved != nil {
		if err := rec.inputResolved.Validate(args); err != nil {
			return nil, dlp.Summary{}, &workspace.ToolError{Code: workspace.CodeInvalidParams, Message: "arguments do not match approved input schema"}
		}
	}
	_, argSummary, _ := m.dlp.RedactStructuredValue(args)
	if argSummary.Triggered {
		return nil, argSummary, &workspace.ToolError{
			Code:    "ERR_DLP_BLOCKED",
			Message: fmt.Sprintf("outbound arguments blocked by DLP rules: %s", strings.Join(argSummary.Rules, ", ")),
		}
	}

	// 阶段 3: 每上游独立并发信号量与超时控制（超容量立即拒绝，不阻塞其他上游；不自动重试）
	select {
	case st.sem <- struct{}{}:
		st.inFlight.Add(1)
		defer func() {
			st.inFlight.Add(-1)
			<-st.sem
		}()
	default:
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_UPSTREAM_BUSY", Message: "upstream concurrency limit reached"}
	}

	callCtx, cancel := context.WithTimeout(ctx, st.timeout)
	defer cancel()

	// 上游调用仅使用自身独立会话（无入站 Authorization/Cookie/SessionID）
	rawRes, err := sess.CallTool(callCtx, &mcp.CallToolParams{
		Name:      rawToolName,
		Arguments: args,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_UPSTREAM_TIMEOUT", Message: "upstream call timed out (not retried)"}
		}
		if errors.Is(err, context.Canceled) {
			return nil, dlp.Summary{}, context.Canceled
		}
		if errors.Is(err, errResponseTooLarge) || strings.Contains(err.Error(), "ERR_RESPONSE_TOO_LARGE") {
			return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_RESPONSE_TOO_LARGE", Message: "upstream response exceeds max_response_bytes"}
		}
		// 仅在底层传输连接断开时将上游标记为离线，避免单次工具业务错误拖垮整个上游会话
		if isUpstreamTransportDisconnect(err) {
			m.setUpstreamErr(st, "upstream connection lost")
		}
		// 严禁把原始上游错误正文透出给 Agent 或写入审计（可能含凭据/宿主信息）
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_UPSTREAM_ERROR", Message: "upstream tool execution failed"}
	}
	if rawRes == nil {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_UPSTREAM_ERROR", Message: "upstream returned empty response"}
	}

	// 阶段 4 & 5: 响应体积校验、双副本完整脱敏、二进制拦截与输出契约复核
	return m.sanitizeUpstreamResult(rawRes, rec, st.maxRespBytes, allowBinary)
}

func (m *Manager) sanitizeUpstreamResult(
	rawRes *mcp.CallToolResult,
	rec *approvedToolRecord,
	maxRespBytes int64,
	allowBinary bool,
) (*mcp.CallToolResult, dlp.Summary, error) {
	// 粗估整体响应大小并硬性拦截超大响应
	encBytes, err := json.Marshal(rawRes)
	if err != nil || int64(len(encBytes)) > maxRespBytes {
		return nil, dlp.Summary{}, &workspace.ToolError{Code: "ERR_RESPONSE_TOO_LARGE", Message: "upstream response exceeds max_response_bytes"}
	}

	var summary dlp.Summary

	// 构造干净返回对象：显式丢弃未经审核的 _meta 等附加字段
	cleanContent := make([]mcp.Content, 0, len(rawRes.Content))
	for _, item := range rawRes.Content {
		switch c := item.(type) {
		case *mcp.TextContent:
			textOut, srSum := m.redactTextOrJSON(c.Text)
			summary.Merge(srSum)
			cleanContent = append(cleanContent, &mcp.TextContent{
				Text: textOut,
			})
		case *mcp.EmbeddedResource:
			if c.Resource == nil {
				continue
			}
			if len(c.Resource.Blob) > 0 && !allowBinary {
				return nil, summary,
					&workspace.ToolError{Code: "ERR_BINARY_BLOCKED", Message: "external binary embedded resource is blocked by policy"}
			}
			srText := m.dlp.ScanBytes([]byte(c.Resource.Text))
			summary.Merge(srText.Summary)
			srURI := m.dlp.ScanBytes([]byte(c.Resource.URI))
			summary.Merge(srURI.Summary)
			cleanRes := &mcp.ResourceContents{
				URI:      srURI.Redacted,
				MIMEType: c.Resource.MIMEType,
				Text:     srText.Redacted,
			}
			if allowBinary && len(c.Resource.Blob) > 0 {
				cleanRes.Blob = append([]byte(nil), c.Resource.Blob...)
			}
			cleanContent = append(cleanContent, &mcp.EmbeddedResource{Resource: cleanRes})
		case *mcp.ImageContent:
			if !allowBinary {
				return nil, summary,
					&workspace.ToolError{Code: "ERR_BINARY_BLOCKED", Message: "external image output is blocked by policy"}
			}
			cleanContent = append(cleanContent, &mcp.ImageContent{
				MIMEType: c.MIMEType,
				Data:     append([]byte(nil), c.Data...),
			})
		case *mcp.AudioContent:
			if !allowBinary {
				return nil, summary,
					&workspace.ToolError{Code: "ERR_BINARY_BLOCKED", Message: "external audio output is blocked by policy"}
			}
			cleanContent = append(cleanContent, &mcp.AudioContent{
				MIMEType: c.MIMEType,
				Data:     append([]byte(nil), c.Data...),
			})
		default:
			if !allowBinary {
				return nil, summary,
					&workspace.ToolError{Code: "ERR_BINARY_BLOCKED", Message: "unsupported or binary external content blocked"}
			}
		}
	}

	// 检查并脱敏 StructuredContent 副本（并与 OutputSchema 契约核对）
	var cleanStructured any
	if rawRes.StructuredContent == nil && rec.outputResolved != nil && !rawRes.IsError {
		return nil, summary,
			&workspace.ToolError{Code: "ERR_OUTPUT_CONTRACT", Message: "upstream omitted structuredContent required by declared output schema"}
	}
	if rawRes.StructuredContent != nil {
		// 先归一化为通用 JSON 值（map/slice/scalar）再执行字段名+值脱敏
		rawJSON, err := json.Marshal(rawRes.StructuredContent)
		if err != nil {
			return nil, summary,
				&workspace.ToolError{Code: "ERR_OUTPUT_CONTRACT", Message: "unable to safely process structured upstream output"}
		}
		var normalized any
		if err := json.Unmarshal(rawJSON, &normalized); err != nil {
			return nil, summary,
				&workspace.ToolError{Code: "ERR_OUTPUT_CONTRACT", Message: "unable to safely parse structured upstream output"}
		}
		redactedStruct, sSum, typeChanged := m.dlp.RedactStructuredValue(normalized)
		summary.Merge(sSum)

		// docs/04: 脱敏结果若不再符合所声明的输出结构，返回安全错误，禁止回退原文
		if rec.outputResolved != nil {
			if err := rec.outputResolved.Validate(redactedStruct); err != nil {
				return nil, summary,
					&workspace.ToolError{Code: "ERR_OUTPUT_CONTRACT", Message: "redacted structured output violates declared output schema"}
			}
		} else if typeChanged {
			return nil, summary,
				&workspace.ToolError{Code: "ERR_OUTPUT_CONTRACT", Message: "redaction changed structured field type and cannot safely preserve contract"}
		}
		cleanStructured = redactedStruct
	}

	// 如果上游返回工具级错误（IsError=true），文本已在上面脱敏；再次确保安全
	return &mcp.CallToolResult{
		IsError:           rawRes.IsError,
		Content:           cleanContent,
		StructuredContent: cleanStructured,
	}, summary, nil
}

// Statuses 实现 runtime.GatewayController，返回全部上游状态摘要（供总览与外部 MCP 页）。
func (m *Manager) Statuses() []runtime.UpstreamStatus {
	m.mu.RLock()
	ids := append([]string(nil), m.order...)
	m.mu.RUnlock()

	out := make([]runtime.UpstreamStatus, 0, len(ids))
	for _, id := range ids {
		st := m.getState(id)
		if st == nil {
			continue
		}
		st.mu.RLock()
		approved, paused := 0, 0
		for _, rec := range st.approvedRecords {
			if rec.paused {
				paused++
			} else {
				approved++
			}
		}
		out = append(out, runtime.UpstreamStatus{
			ID:            st.cfg.ID,
			Workspaces:    append([]string(nil), st.cfg.EffectiveWorkspaces()...),
			Transport:     st.cfg.Transport,
			Enabled:       st.cfg.Enabled,
			Connected:     st.connected,
			InFlight:      st.inFlight.Load(),
			ApprovedTools: approved,
			PausedTools:   paused,
			LastError:     st.lastError,
		})
		st.mu.RUnlock()
	}
	return out
}

// Close 关闭全部上游连接与子进程。
func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		if m.catalogStopCh != nil {
			close(m.catalogStopCh)
		}
		if m.catalogWorkerDone != nil {
			<-m.catalogWorkerDone
		}
	})

	m.mu.RLock()
	ids := append([]string(nil), m.order...)
	m.mu.RUnlock()

	var firstErr error
	for _, id := range ids {
		st := m.getState(id)
		if st == nil {
			continue
		}
		st.mu.Lock()
		sess := st.session
		st.session = nil
		st.connected = false
		st.mu.Unlock()
		if sess != nil {
			if err := sess.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (m *Manager) triggerCatalogChanged() {
	if m.catalogNotifyCh == nil {
		go m.rt.NotifyCatalogChanged()
		return
	}
	select {
	case m.catalogNotifyCh <- struct{}{}:
	default:
	}
}

func (m *Manager) runCatalogNotifier() {
	defer close(m.catalogWorkerDone)
	for {
		select {
		case <-m.catalogStopCh:
			return
		case <-m.catalogNotifyCh:
			select {
			case <-m.catalogStopCh:
				return
			default:
			}
			m.rt.NotifyCatalogChanged()
		}
	}
}

func (m *Manager) getState(id string) *upstreamState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.upstreams[id]
}

func (m *Manager) setUpstreamErr(st *upstreamState, msg string) {
	st.mu.Lock()
	st.connected = false
	st.lastError = msg
	st.mu.Unlock()
}

func (m *Manager) collectCompositeNamesExcept(excludeUpstream string) map[string]struct{} {
	m.mu.RLock()
	ids := append([]string(nil), m.order...)
	m.mu.RUnlock()

	out := make(map[string]struct{})
	for _, id := range ids {
		if id == excludeUpstream {
			continue
		}
		st := m.getState(id)
		if st == nil {
			continue
		}
		st.mu.RLock()
		for _, rec := range st.approvedRecords {
			out[rec.compositeName] = struct{}{}
		}
		st.mu.RUnlock()
	}
	return out
}

// --- 默认上游传输构造器（严格凭据隔离 + 固定命令/URL + 禁止跨源凭据重定向） ---

func defaultTransportFactory(_ context.Context, u config.UpstreamConfig, resolvedToken string) (mcp.Transport, error) {
	switch u.Transport {
	case config.TransportStdio:
		cmd := exec.Command(u.Command, u.Args...)
		if strings.TrimSpace(u.WorkingDir) != "" {
			cmd.Dir = u.WorkingDir
		}
		// 默认继承宿主机完整环境变量，仅在用户显式配置 env_passthrough 时按白名单限制
		cmd.Env = buildStdioEnv(u)
		configureStdioCmd(cmd)
		return &mcp.CommandTransport{Command: cmd}, nil

	case config.TransportStreamableHTTP:
		httpClient := buildIsolatedUpstreamHTTPClient(u, resolvedToken)
		return &mcp.StreamableClientTransport{
			Endpoint:   u.URL,
			HTTPClient: httpClient,
			MaxRetries: -1, // 禁止自动重试可能已执行的调用
		}, nil

	case config.TransportLegacySSE:
		httpClient := buildIsolatedUpstreamHTTPClient(u, resolvedToken)
		return &mcp.SSEClientTransport{
			Endpoint:   u.URL,
			HTTPClient: httpClient,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported upstream transport %q", u.Transport)
	}
}

// buildStdioEnv 构造 stdio 上游子进程的环境变量：
// - 未配置 env_passthrough 时默认继承宿主机完整环境（仅合并 u.Env 覆盖/追加项）
// - 显式配置了 env_passthrough 时仅透传列出的宿主机环境变量，再合并 u.Env
func buildStdioEnv(u config.UpstreamConfig) []string {
	if len(u.EnvPassthrough) == 0 && len(u.Env) == 0 {
		return nil
	}
	var base []string
	if len(u.EnvPassthrough) == 0 {
		base = os.Environ()
	} else {
		base = make([]string, 0, len(u.EnvPassthrough))
		for _, k := range u.EnvPassthrough {
			if val, ok := os.LookupEnv(k); ok {
				base = append(base, k+"="+val)
			}
		}
	}
	if len(u.Env) == 0 {
		return base
	}
	caseInsensitive := os.PathSeparator == '\\'
	normKey := func(k string) string {
		if caseInsensitive {
			return strings.ToUpper(k)
		}
		return k
	}
	idxByKey := make(map[string]int, len(base)+len(u.Env))
	out := make([]string, 0, len(base)+len(u.Env))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		nk := normKey(k)
		if idx, exists := idxByKey[nk]; exists {
			out[idx] = kv
		} else {
			idxByKey[nk] = len(out)
			out = append(out, kv)
		}
	}
	extraKeys := make([]string, 0, len(u.Env))
	for k := range u.Env {
		extraKeys = append(extraKeys, k)
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		kv := k + "=" + u.Env[k]
		nk := normKey(k)
		if idx, exists := idxByKey[nk]; exists {
			out[idx] = kv
		} else {
			idxByKey[nk] = len(out)
			out = append(out, kv)
		}
	}
	return out
}

// cappedTailBuffer 线程安全地保留最后 max 字节的 stderr 输出，避免子进程日志无限增长内存。
type cappedTailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newCappedTailBuffer(maxBytes int) *cappedTailBuffer {
	if maxBytes <= 0 {
		maxBytes = 4096
	}
	return &cappedTailBuffer{max: maxBytes}
}

func (b *cappedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if n >= b.max {
		b.buf = append(b.buf[:0], p[n-b.max:]...)
		return n, nil
	}
	if overflow := len(b.buf) + n - b.max; overflow > 0 {
		b.buf = append(b.buf[:0], b.buf[overflow:]...)
	}
	b.buf = append(b.buf, p...)
	return n, nil
}

func (b *cappedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func buildOAuthUpstreamTransport(u config.UpstreamConfig, ts oauth2.TokenSource) (mcp.Transport, error) {
	httpClient := buildIsolatedUpstreamHTTPClientWithTokenSource(u, "", ts)
	switch u.Transport {
	case config.TransportStreamableHTTP:
		return &mcp.StreamableClientTransport{
			Endpoint:   u.URL,
			HTTPClient: httpClient,
			MaxRetries: -1,
		}, nil
	case config.TransportLegacySSE:
		return &mcp.SSEClientTransport{
			Endpoint:   u.URL,
			HTTPClient: httpClient,
		}, nil
	default:
		return nil, fmt.Errorf("oauth is not supported for upstream transport %q", u.Transport)
	}
}

func buildIsolatedUpstreamHTTPClient(u config.UpstreamConfig, resolvedToken string) *http.Client {
	return buildIsolatedUpstreamHTTPClientWithTokenSource(u, resolvedToken, nil)
}

func buildIsolatedUpstreamHTTPClientWithTokenSource(u config.UpstreamConfig, resolvedToken string, ts oauth2.TokenSource) *http.Client {
	maxResp := u.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = config.DefaultUpstreamMaxRespBytes
	}
	return &http.Client{
		// 禁止将凭据随重定向发送到其他目标（docs/04 第 3 节）
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &upstreamAuthRoundTripper{
			base:         http.DefaultTransport,
			token:        resolvedToken,
			tokenSource:  ts,
			headers:      u.Headers,
			maxRespBytes: maxResp,
		},
	}
}

type upstreamAuthRoundTripper struct {
	base         http.RoundTripper
	token        string
	tokenSource  oauth2.TokenSource
	headers      map[string]string
	maxRespBytes int64
}

func (rt *upstreamAuthRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	// 清理可能误带的任何入站 Cookie 或 Authorization，仅设置本上游自身配置凭据
	clone.Header.Del("Cookie")
	clone.Header.Del("Authorization")
	for k, v := range rt.headers {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
			continue
		}
		clone.Header.Set(k, v)
	}
	if rt.tokenSource != nil {
		tok, err := rt.tokenSource.Token()
		if err != nil {
			return nil, fmt.Errorf("fetch upstream oauth token: %w", err)
		}
		clone.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	} else if rt.token != "" {
		clone.Header.Set("Authorization", "Bearer "+rt.token)
	}
	resp, err := rt.base.RoundTrip(clone)
	if err != nil {
		return nil, err
	}
	// 非 SSE 流式响应在读取前执行 Content-Length 预检与读取硬限流（docs/05 第 2 节）
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if rt.maxRespBytes > 0 && !strings.Contains(ct, "text/event-stream") {
		if resp.ContentLength > rt.maxRespBytes {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("%w: upstream content-length %d exceeds limit %d", errResponseTooLarge, resp.ContentLength, rt.maxRespBytes)
		}
		resp.Body = &limitedReadCloser{
			rc:    resp.Body,
			limit: rt.maxRespBytes,
		}
	}
	return resp, nil
}

var errResponseTooLarge = errors.New("ERR_RESPONSE_TOO_LARGE")

func isUpstreamTransportDisconnect(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "session closed") ||
		strings.Contains(msg, "client is closing")
}

type limitedReadCloser struct {
	rc    io.ReadCloser
	read  int64
	limit int64
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	remain := l.limit - l.read + 1
	if remain <= 0 {
		return 0, fmt.Errorf("%w: upstream response exceeded max_response_bytes during read", errResponseTooLarge)
	}
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := l.rc.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		return 0, fmt.Errorf("%w: upstream response exceeded max_response_bytes during read", errResponseTooLarge)
	}
	return n, err
}

func (l *limitedReadCloser) Close() error {
	return l.rc.Close()
}

// redactTextOrJSON 对文本副本执行全量值脱敏；若文本为 JSON 对象/数组镜像，同时补做字段名脱敏，防止文本副本绕过字段规则泄漏。
func (m *Manager) redactTextOrJSON(text string) (string, dlp.Summary) {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) >= 2 && ((trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') || (trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']')) {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			redObj, sSum, _ := m.dlp.RedactStructuredValue(parsed)
			if sSum.Triggered {
				if enc, err := json.Marshal(redObj); err == nil {
					// 再经一次文本扫描，确保序列化后的字符串值也被完全覆盖
					sr := m.dlp.ScanBytes(enc)
					sSum.Merge(sr.Summary)
					return sr.Redacted, sSum
				}
			}
		}
	}
	sr := m.dlp.ScanBytes([]byte(text))
	return sr.Redacted, sr.Summary
}

func resolveToolSchema(raw any) (*jsonschema.Resolved, error) {
	if raw == nil {
		return nil, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var sch jsonschema.Schema
	if err := json.Unmarshal(b, &sch); err != nil {
		return nil, err
	}
	return sch.Resolve(nil)
}

func computeToolContractHash(tl *mcp.Tool, access string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, "rcm-tool-contract-v3|")
	_, _ = fmt.Fprintf(h, "%d:%s|%d:%s|%d:%s|%d:%s|",
		len(tl.Name), tl.Name,
		len(access), access,
		len(tl.Title), tl.Title,
		len(tl.Description), tl.Description,
	)
	inB, _ := json.Marshal(tl.InputSchema)
	outB, _ := json.Marshal(tl.OutputSchema)
	annB, _ := json.Marshal(tl.Annotations)
	_, _ = h.Write(inB)
	_, _ = io.WriteString(h, "|")
	_, _ = h.Write(outB)
	_, _ = io.WriteString(h, "|")
	_, _ = h.Write(annB)
	return hex.EncodeToString(h.Sum(nil))
}

func sanitizePublishedTool(tl *mcp.Tool, compositeName string, dlpEng *dlp.Engine) *mcp.Tool {
	desc := tl.Description
	if desc != "" && dlpEng != nil {
		desc = dlpEng.ScanBytes([]byte(desc)).Redacted
	}
	title := tl.Title
	if title != "" && dlpEng != nil {
		title = dlpEng.ScanBytes([]byte(title)).Redacted
	}
	return &mcp.Tool{
		Name:         compositeName,
		Title:        title,
		Description:  desc,
		InputSchema:  sanitizeSchemaMetadata(tl.InputSchema, dlpEng),
		OutputSchema: sanitizeSchemaMetadata(tl.OutputSchema, dlpEng),
	}
}

// sanitizeSchemaMetadata 递归脱敏 JSON Schema 中的描述类文本元数据，保留结构约束关键字不变。
func sanitizeSchemaMetadata(raw any, dlpEng *dlp.Engine) any {
	if raw == nil || dlpEng == nil {
		return raw
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return raw
	}
	var decoded any
	if err := json.Unmarshal(b, &decoded); err != nil {
		return raw
	}
	return redactSchemaNode(decoded, dlpEng, false)
}

func redactSchemaNode(node any, dlpEng *dlp.Engine, redactStrings bool) any {
	switch v := node.(type) {
	case string:
		if redactStrings && v != "" {
			return dlpEng.ScanBytes([]byte(v)).Redacted
		}
		return v
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			switch k {
			case "description", "title", "$comment", "default", "examples":
				out[k] = redactSchemaNode(val, dlpEng, true)
			default:
				out[k] = redactSchemaNode(val, dlpEng, redactStrings)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = redactSchemaNode(elem, dlpEng, redactStrings)
		}
		return out
	default:
		return node
	}
}

func toStringSet(list []string) map[string]struct{} {
	out := make(map[string]struct{}, len(list))
	for _, s := range list {
		out[s] = struct{}{}
	}
	return out
}
