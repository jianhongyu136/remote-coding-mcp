package gui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"
	"github.com/vivaui/viva/ui/desktop"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
)

// View 将 Controller 状态映射为 Viva 声明式桌面界面（含自定义标题栏、双主题、全功能覆盖与悬浮交互层）；
// 所有磁盘、网络与系统凭据访问均离开绘制回调在后台 goroutine 执行，通过 app.Delivery 回投只读快照刷新，
// 保证绘制回调完全无锁、无 IO、无数据竞争（docs/05 第 3 节）。
type View struct {
	ctrl        *Controller
	delivery    *app.Delivery
	invalidator *app.Invalidator
	onQuit      func()

	// 主题状态（仅在 UI 线程读写，themePtr 指向传给 ui.PageConfig.Theme 的同一份 gfx.Theme）
	darkMode bool
	palette  paletteTokens
	themePtr *gfx.Theme

	// 线程安全供后台轮询读取的审计条数上限
	auditLimitAtomic atomic.Int64

	// 以下字段严格仅在 UI 线程（初始化、Page 绘制回调与 app.Delivery.Post 回调）中读写
	snap              ViewSnapshot
	secretStatus      SecretStatus
	discoveredTools   map[string][]DiscoveredToolInfo
	activeTab         Tab
	dlpModeChoice     string
	toasts            []uiToast
	nextToastID       uint64
	toastSeenSeq      uint64
	approvalMinimized bool

	// 悬浮弹窗状态
	selectedAuditEvent *audit.Event
	secretManagerOpen  bool
	secretMgrKeyInput  string
	secretMgrValInput  string
	secretMgrShowVal   bool
	secretMgrStatus    SecretStatus

	// 工作区与命令执行表单状态
	newWSID         string
	newWSName       string
	newWSPath       string
	editingWSID     string
	editWSName      string
	editWSPath      string
	editWSBlacklist stringListField
	editWSExecMode  string
	editWSExecAllow stringListField
	editWSExecAsk   stringListField
	editWSExecDeny  stringListField
	globalExtraBL   stringListField
	execModeChoice  string
	execToolDirs    stringListField
	execAllow       stringListField
	execAsk         stringListField
	execDeny        stringListField
	testWSID        string
	testPathInput   string
	cmdTestWSID     string
	cmdTestInput    string
	cmdTestCWD      string

	// 鉴权与 OAuth2 / 协议表单状态
	listenInput              string
	transportChoice          string
	minProtoChoice           string
	statelessHTTP            bool
	jsonResponse             bool
	publicURLInput           string
	allowedHosts             stringListField
	allowedOrigins           stringListField
	tlsCertInput             string
	tlsKeyInput              string
	bearerRefInput           string
	customSecretInput        string
	showSecretInput          bool
	allowLocalNoAuth         bool
	clientJSONVariant        string
	oauthEnabled             bool
	oauthModeChoice          string
	oauthAllowDCR            bool
	oauthAllowCIMD           bool
	oauthAllowWrite          bool
	oauthAllowExec           bool
	oauthCustomScopes        stringListField
	oauthRequiredScopes      stringListField
	oauthResourceURLInput    string
	oauthIssuerInput         string
	oauthExpectedAudInput    string
	oauthAccessTTLInput      string
	oauthRefreshTTLInput     string
	oauthClockSkewInput      string
	oauthAuthServers         stringListField
	oauthJWKSInput           string
	oauthIntrospectURLInput  string
	oauthIntrospectClientID  string
	oauthIntrospectSecretRef string
	newClientID              string
	newClientName            string
	newClientSecretRef       string
	newClientRedirects       stringListField
	newClientGrants          stringListField
	newClientScopes          stringListField

	// 隐私与脱敏表单状态
	newFieldRuleName  string
	newFieldRuleRegex string
	newRuleName       string
	newRuleRegex      string
	previewInput      string

	// 外部 MCP 添加/编辑表单状态
	editingUpID             string
	newUpID                 string
	newUpWorkspaceMode      string          // "all" | "selected"
	newUpWorkspaces         map[string]bool // 选中的工作区 ID 集合（仅在 "selected" 模式下生效）
	upWorkspaceDropdownOpen bool
	newUpTransport          string
	newUpCommand            string
	newUpArgs               string
	newUpWorkingDir         string
	newUpEnvPassthrough     stringListField
	newUpEnvInput           string
	newUpURL                string
	newUpBearerRef          string
	newUpHeadersInput       string
	newUpTimeout            string
	newUpMaxConc            string
	newUpMaxRespBytes       string
	newUpAllowBinary        bool
	newUpDefaultAccess      string
	newUpWildcardAllow      bool
	newUpExistingAllow      []string
	newUpDenyTools          stringListField
	newUpOAuthTokenURL      string
	newUpOAuthClientID      string
	newUpOAuthSecretRef     string
	newUpOAuthScopes        stringListField
	newUpOAuthResource      string
	newUpEnabled          bool
	showUpAdvanced        bool
	upstreamFormModalOpen bool

	// 外部 MCP 工具管理弹窗状态（搜索、状态筛选、分页）
	toolManagerUpID string
	toolMgrSearch   string
	toolMgrFilter   string
	toolMgrPage     int
	toolMgrPageSize int
	toolMgrLoading  map[string]bool
	toolMgrReqSeq   map[string]uint64

	// 审计日志筛选、配置与刷新状态
	auditFilterTool      string
	auditFilterSrc       string
	auditFilterRule      string
	auditFilterQuery     string
	auditFilterDLPOnly   bool
	auditOutcomeStr      string
	auditAutoRefresh     bool
	auditLimitChoice     string
	auditFileInput       string
	auditStderrSwitch    bool
	auditQueryLimitInput string

	// 高级设置与资源预算表单状态
	budgetMaxFileBytes   string
	budgetImgMaxSource   string
	budgetImgMaxPixels   string
	budgetImgDefDim      string
	budgetImgMaxOut      string
	budgetExecDefTimeout string
	budgetExecMaxTimeout string
	budgetExecMaxConc    string
	budgetExecMaxPending string
	budgetExecApprovalTO string
	budgetExecMaxOut     string

	// Skills 配置表单与列表筛选分页状态
	skillsEnabled           bool
	skillsAllowWorkspace    bool
	skillsGlobalDirInput    string
	skillsMaxBytesInput     string
	skillsMaxDescBytesInput string
	skillsCfgExpanded       bool
	skillsCfgAutoExpanded   bool
	skillsSearch            string
	skillsFilter            string
	skillsPage              int
	skillsPageSize          int

	// 标题栏外部链接与更新检查状态（严格仅跳转到 GitHub Release，不做任何下载）
	updater          *updateChecker
	openURL          func(string) error
	updateChecking   bool
	updateSilentOnly bool
	updateAvailable  *UpdateCheckResult
}

// NewView 构造绑定到指定控制器的 Viva 视图。
func NewView(ctrl *Controller, delivery *app.Delivery, invalidator *app.Invalidator, onQuit func()) *View {
	snap := ctrl.BuildViewSnapshot(100)
	pal := buildPalette(false)
	themeCopy := pal.Theme

	v := &View{
		ctrl:              ctrl,
		delivery:          delivery,
		invalidator:       invalidator,
		onQuit:            onQuit,
		updater:           newDefaultUpdateChecker(),
		openURL:           app.OpenURL,
		darkMode:          false,
		palette:           pal,
		themePtr:          &themeCopy,
		snap:              snap,
		toastSeenSeq:      snap.NoticeSeq,
		discoveredTools:   make(map[string][]DiscoveredToolInfo),
		activeTab:         ctrl.ActiveTab,
		clientJSONVariant: "auto",
		newUpTransport:    config.TransportStdio,
		toolMgrFilter:     "all",
		toolMgrPageSize:   20,
		toolMgrLoading:    make(map[string]bool),
		toolMgrReqSeq:     make(map[string]uint64),
		skillsFilter:      "all",
		skillsPageSize:    20,
		auditOutcomeStr:   "all",
		auditAutoRefresh:  true,
		auditLimitChoice:  "100",
		cmdTestCWD:        ".",
	}
	v.auditLimitAtomic.Store(100)
	v.syncFormsFromSnapshot(snap)
	if v.activeTab == "" {
		v.activeTab = TabWorkspaces
	}
	return v
}

// PageConfig 返回启用了全局截断悬浮提示（EllipsisTooltips）与主题绑定的 Viva PageConfig。
func (v *View) PageConfig() ui.PageConfig {
	return ui.PageConfig{
		View:             v.Page,
		Theme:            v.Theme(),
		EllipsisTooltips: true,
	}
}

func (v *View) syncFormsFromSnapshot(snap ViewSnapshot) {
	firstWS := ""
	if len(snap.Workspaces) > 0 {
		firstWS = snap.Workspaces[0].ID
	}
	v.dlpModeChoice = snap.DLPMode
	if v.testWSID == "" || !v.hasWorkspaceID(snap, v.testWSID) {
		v.testWSID = firstWS
	}
	if v.cmdTestWSID == "" || !v.hasWorkspaceID(snap, v.cmdTestWSID) {
		v.cmdTestWSID = firstWS
	}
	if v.newUpWorkspaceMode == "" {
		v.newUpWorkspaceMode = "all"
	}
	for id := range v.newUpWorkspaces {
		if !v.hasWorkspaceID(snap, id) {
			delete(v.newUpWorkspaces, id)
		}
	}

	v.globalExtraBL.Set(snap.GlobalExtraBlacklist)
	exMode := snap.Exec.Mode
	if exMode == "" {
		exMode = config.ExecModeRestricted
	}
	v.execModeChoice = exMode
	v.execToolDirs.Set(snap.Exec.ToolDirs)
	v.execAllow.Set(snap.Exec.Allow)
	v.execAsk.Set(snap.Exec.Ask)
	v.execDeny.Set(snap.Exec.Deny)

	v.syncProtocolFromSnapshot(snap)
	v.tlsCertInput = snap.TLSCertFile
	v.tlsKeyInput = snap.TLSKeyFile
	v.bearerRefInput = snap.BearerTokenRef
	v.allowLocalNoAuth = snap.AllowLocalNoAuth
	v.syncOAuthFromSnapshot(snap)

	v.auditFileInput = snap.AuditCfg.File
	v.auditStderrSwitch = snap.AuditCfg.Stderr
	v.auditQueryLimitInput = strconv.Itoa(snap.AuditCfg.DefaultQueryLimit)

	v.syncBudgetsFromSnapshot(snap)
	v.syncSkillsFromSnapshot(snap)
}

func (v *View) hasWorkspaceID(snap ViewSnapshot, id string) bool {
	for _, w := range snap.Workspaces {
		if w.ID == id {
			return true
		}
	}
	return false
}

func (v *View) syncProtocolFromSnapshot(snap ViewSnapshot) {
	v.listenInput = snap.ListenAddr
	v.transportChoice = snap.Transport
	v.minProtoChoice = snap.MinProtocolVersion
	v.statelessHTTP = snap.StatelessHTTP
	v.jsonResponse = snap.JSONResponse
	v.publicURLInput = snap.PublicURL
	v.allowedHosts.Set(snap.AllowedHosts)
	v.allowedOrigins.Set(snap.AllowedOrigins)
}

func (v *View) syncOAuthFromSnapshot(snap ViewSnapshot) {
	oauthMode := snap.OAuth.Mode
	if oauthMode == "" {
		oauthMode = config.OAuthModeBuiltin
	}
	var extAuthSrvs []string
	if len(snap.OAuth.AuthorizationServers) > 0 {
		extAuthSrvs = snap.OAuth.AuthorizationServers
	} else if strings.TrimSpace(snap.OAuth.Issuer) != "" {
		extAuthSrvs = []string{strings.TrimSpace(snap.OAuth.Issuer)}
	}
	allowWrite, allowExec, customScopes := extractOAuthScopeFlags(snap.OAuth.ScopesSupported)
	reqScopes := snap.OAuth.RequiredScopes
	if len(reqScopes) == 0 {
		reqScopes = []string{"mcp:read"}
	}

	v.oauthEnabled = snap.OAuth.Enabled
	v.oauthModeChoice = oauthMode
	v.oauthAllowDCR = snap.OAuth.DynamicRegistrationEnabled()
	v.oauthAllowCIMD = snap.OAuth.ClientMetadataDocEnabled()
	v.oauthAllowWrite = allowWrite
	v.oauthAllowExec = allowExec
	v.oauthCustomScopes.Set(customScopes)
	v.oauthRequiredScopes.Set(reqScopes)
	v.oauthResourceURLInput = snap.OAuth.ResourceURL
	v.oauthIssuerInput = snap.OAuth.Issuer
	v.oauthExpectedAudInput = snap.OAuth.ExpectedAudience
	v.oauthAccessTTLInput = snap.OAuth.AccessTokenTTL
	v.oauthRefreshTTLInput = snap.OAuth.RefreshTokenTTL
	v.oauthClockSkewInput = snap.OAuth.ClockSkew
	v.oauthAuthServers.Set(extAuthSrvs)
	v.oauthJWKSInput = snap.OAuth.JWKSURL
	v.oauthIntrospectURLInput = snap.OAuth.IntrospectionEndpoint
	v.oauthIntrospectClientID = snap.OAuth.IntrospectionClientID
	v.oauthIntrospectSecretRef = snap.OAuth.IntrospectionClientSecretRef
}

func (v *View) syncBudgetsFromSnapshot(snap ViewSnapshot) {
	v.budgetMaxFileBytes = strconv.FormatInt(snap.SecurityMaxFileBytes, 10)
	v.budgetImgMaxSource = strconv.FormatInt(snap.Media.MaxSourceBytes, 10)
	v.budgetImgMaxPixels = strconv.FormatInt(snap.Media.MaxPixels, 10)
	v.budgetImgDefDim = strconv.Itoa(snap.Media.DefaultMaxDimension)
	v.budgetImgMaxOut = strconv.FormatInt(snap.Media.MaxOutputBytes, 10)
	v.budgetExecDefTimeout = strconv.Itoa(snap.Exec.DefaultTimeoutSec)
	v.budgetExecMaxTimeout = strconv.Itoa(snap.Exec.MaxTimeoutSec)
	v.budgetExecMaxConc = strconv.Itoa(snap.Exec.MaxConcurrent)
	v.budgetExecMaxPending = strconv.Itoa(snap.Exec.MaxPendingApprovals)
	v.budgetExecApprovalTO = strconv.Itoa(snap.Exec.ApprovalTimeoutSec)
	v.budgetExecMaxOut = strconv.Itoa(snap.Exec.MaxOutputBytes)
}

func (v *View) syncSkillsFromSnapshot(snap ViewSnapshot) {
	sk := snap.SkillsCfg
	v.skillsEnabled = sk.IsEnabled()
	v.skillsAllowWorkspace = sk.AllowWorkspace
	v.skillsGlobalDirInput = sk.GlobalDir
	maxBytes := sk.MaxSkillBytes
	if maxBytes <= 0 {
		maxBytes = config.DefaultMaxSkillBytes
	}
	maxDesc := sk.MaxDescriptionBytes
	if maxDesc <= 0 {
		maxDesc = config.DefaultSkillDescMaxBytes
	}
	v.skillsMaxBytesInput = strconv.FormatInt(maxBytes, 10)
	v.skillsMaxDescBytesInput = strconv.Itoa(maxDesc)
}

func (v *View) auditLimitValue() int {
	n, err := strconv.Atoi(strings.TrimSpace(v.auditLimitChoice))
	if err != nil || n <= 0 {
		return 100
	}
	v.auditLimitAtomic.Store(int64(n))
	return n
}

func (v *View) auditLimitSafe() int {
	if n := int(v.auditLimitAtomic.Load()); n > 0 {
		return n
	}
	return 100
}

// Theme 返回绑定到 Viva ui.PageConfig.Theme 的可变主题指针。
func (v *View) Theme() *gfx.Theme {
	return v.themePtr
}

// SetDarkMode 切换亮色/暗色主题并同步刷新 PageTheme 与自定义标题栏配色。
func (v *View) SetDarkMode(dark bool) {
	v.darkMode = dark
	v.palette = buildPalette(dark)
	if v.themePtr != nil {
		*v.themePtr = v.palette.Theme
	}
	if v.invalidator != nil {
		v.invalidator.Invalidate()
	}
}

// SetLanguage 原子切换界面语言、立即刷新窗口控件与界面文本，并在后台持久化 ui.language（不触发服务重启）。
func (v *View) SetLanguage(lang string) {
	i18n.SetLanguage(lang)
	v.palette = buildPalette(v.darkMode)
	if v.themePtr != nil {
		*v.themePtr = v.palette.Theme
	}
	if v.invalidator != nil {
		v.invalidator.Invalidate()
	}
	if v.ctrl != nil {
		v.runAsync(func() func() {
			_ = v.ctrl.SetUILanguage(lang)
			return nil
		})
	}
}

// SetActiveTab 切换当前显示页面（供测试或程序化导航使用）。
func (v *View) SetActiveTab(tab Tab) {
	v.activeTab = tab
	if v.invalidator != nil {
		v.invalidator.Invalidate()
	}
}

func (v *View) postUI(fn func()) {
	apply := func() {
		if fn != nil {
			fn()
		}
		if v.invalidator != nil {
			v.invalidator.Invalidate()
		}
	}
	if v.delivery != nil {
		v.delivery.Post(apply)
	} else {
		apply()
	}
}

// runAsync 在后台 goroutine 执行耗时/IO 操作，完成后在后台生成新的只读 ViewSnapshot，
// 再通过 app.Delivery 回投到 UI 线程更新视图缓存（绘制线程零锁、零阻塞）。
func (v *View) runAsync(work func() func()) {
	limit := v.auditLimitValue()
	go func() {
		var uiHook func()
		if work != nil {
			uiHook = work()
		}
		nextSnap := v.ctrl.BuildViewSnapshot(limit)
		v.postUI(func() {
			v.snap = nextSnap
			v.dlpModeChoice = nextSnap.DLPMode
			exMode := nextSnap.Exec.Mode
			if exMode == "" {
				exMode = config.ExecModeRestricted
			}
			v.execModeChoice = exMode
			if (v.testWSID == "" || !v.hasWorkspaceID(nextSnap, v.testWSID)) && len(nextSnap.Workspaces) > 0 {
				v.testWSID = nextSnap.Workspaces[0].ID
			}
			if (v.cmdTestWSID == "" || !v.hasWorkspaceID(nextSnap, v.cmdTestWSID)) && len(nextSnap.Workspaces) > 0 {
				v.cmdTestWSID = nextSnap.Workspaces[0].ID
			}
			for id := range v.newUpWorkspaces {
				if !v.hasWorkspaceID(nextSnap, id) {
					delete(v.newUpWorkspaces, id)
				}
			}
			if uiHook != nil {
				uiHook()
			}
		})
	}()
}

// Page 是传给 Viva ui.PageConfig{View: v.Page} 的主页面绘制函数。
func (v *View) Page() {
	p := v.palette
	ds := v.computeDirtyState()

	// 全局保存快捷键 Ctrl+S / Cmd+S：原子校验并提交全部页面修改
	if v.snap.ConfigPath != "" && ui.Shortcut(ui.Primary, "s") {
		v.commitAllAsync(true, false)
	}

	ui.Stack().Fill().Clip().Background(p.CanvasBg).Children(func() {
		ui.Column().Fill().Clip().Children(func() {
			// 1. 集成自定义标题栏
			v.renderCustomTitlebar(p, ds)
			ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)

			// 2. 主体双栏工作台：Basis(0)+Grow(1)+Clip 锁定视口高度，保证左侧控制坞始终固定
			ui.Row().FillWidth().Grow(1).Basis(0).Clip().Children(func() {
				v.renderSidebar(p, ds)
				ui.Column().Width(1).FillHeight().Background(p.Hairline).Shrink(0)
				v.renderMainCanvas(p, ds)
			})
		})

		// 3. 悬浮交互层：底部保存操作坞、运行中命令胶囊、右上角 Toast 栈、居中审批/详情/凭据弹窗
		v.renderFloatingLayers(p, ds)
	})
}

func (v *View) renderCustomTitlebar(p paletteTokens, ds dirtySummary) {
	leading, trailing := ui.TitlebarInsets()
	padL := leading
	if padL < 14 {
		padL = 14
	}
	padR := trailing + 10
	wideTitlebar := ui.PageBounds().Width >= 1120

	ui.Row().FillWidth().Height(titlebarHeight).
		Background(p.TitlebarBg).
		PadLeft(padL).PadRight(padR).
		Gap(10).Items(ui.Center).
		MovesWindow().
		Children(func() {
			ui.Image(appIconBitmap()).Size(24, 24).Shrink(0)
			ui.Text(tr("app.name")).FontSize(13).Weight(gfx.WeightSemibold).Shrink(0)

			if v.snap.Runtime.Stopping {
				statusPill(p, pillWarning, tr("titlebar.status.stopping"), true)
			} else if v.snap.Runtime.Running {
				statusPill(p, pillSuccess, tr("titlebar.status.running"), true)
				if wideTitlebar {
					ui.Text(v.snap.Runtime.ListenAddr).FontSize(11).Mono().Muted().Shrink(0)
				}
			} else {
				statusPill(p, pillNeutral, tr("titlebar.status.stopped"), true)
			}

			if v.snap.Runtime.EffectiveReadOnly {
				statusPill(p, pillWarning, tr("titlebar.status.readonly"), false)
			}

			ui.Spacer()

			// 配置同步状态与一键保存入口（未保存时高亮，干净时安静展示“已同步”，绝不产生假按钮困惑）
			if v.snap.ConfigPath != "" {
				if ds.HasUnsaved {
					tip := trf("titlebar.save_changes.tip", formatSectionList(ds.Sections))
					if ui.Button(trf("titlebar.save_changes", max(len(ds.Sections), 1))).Small().Tooltip(tip).Clicked() {
						v.commitAllAsync(true, false)
					}
				} else if ds.NeedsRestart {
					if ui.Button(tr("titlebar.restart_apply")).DangerOutline().Small().Tooltip(tr("titlebar.restart_apply.tip")).Clicked() {
						v.runAsync(func() func() {
							_ = v.ctrl.RestartInstance()
							return nil
						})
					}
				} else {
					statusPill(p, pillNeutral, tr("titlebar.config_synced"), false)
				}
			}

			// 检测到新版本时提供醒目的 GitHub Release 跳转入口（仅跳转浏览器，不做下载）
			if v.updateAvailable != nil {
				avail := *v.updateAvailable
				badgeText := trf("titlebar.update.available_btn", avail.LatestVersion)
				badgeTip := trf("titlebar.update.available_tip", avail.LatestVersion, avail.CurrentVersion)
				if avail.IsDevBuild {
					badgeText = trf("titlebar.update.dev_available_btn", avail.LatestVersion)
					badgeTip = trf("titlebar.update.dev_available_tip", avail.CurrentVersion, avail.LatestVersion)
				}
				updatePillBtn := ui.Row().Height(26).PadX(9).Gap(6).Radius(gfx.RadiusFull).Items(ui.Center).Shrink(0).
					Background(p.PrimarySoftBg).
					Border(1, p.Theme.Primary.WithAlpha(0.38)).
					Hit(ui.ID(), badgeTip).
					Tooltip(badgeTip).
					Transition().
					Hover(ui.Look{}.Background(p.Theme.Primary.WithAlpha(0.20))).
					Pressed(ui.Look{}.Background(p.Theme.Primary.WithAlpha(0.28))).
					Children(func() {
						ui.Row().Size(6, 6).Radius(3).Background(p.Theme.Primary).Shrink(0)
						ui.Text(badgeText).FontSize(11).Weight(gfx.WeightSemibold).Color(p.Theme.Primary)
					})
				if updatePillBtn.Clicked() {
					v.openExternalURL(avail.ReleaseURL, "", "")
				}
			}

			// 检查更新按钮（后台查询 GitHub Releases，发现新版本自动跳转到 Release 页面）
			updateTip := trf("titlebar.update.check_tip", v.currentVersionDisplay())
			updateIconColor := p.Theme.MutedForeground
			activeChecking := v.updateChecking && !v.updateSilentOnly
			if activeChecking {
				updateTip = tr("titlebar.update.checking_tip")
				updateIconColor = p.Theme.Primary
			}
			updateBtn := ui.Row().Size(28, 28).Radius(6).Center().Shrink(0).
				Hit(ui.ID(), updateTip).
				Tooltip(updateTip).
				Transition().
				Hover(ui.Look{}.Background(p.NavHoverBg)).
				Pressed(ui.Look{}.Background(p.Theme.Muted)).
				Children(func() {
					ui.Icon(iconCheckUpdate).Size(15, 15).Color(updateIconColor)
				})
			if updateBtn.Clicked() && !activeChecking {
				v.checkForUpdatesAsync(false)
			}

			// GitHub 项目主页链接按钮
			ghTip := tr("titlebar.github.tip")
			ghBtn := ui.Row().Size(28, 28).Radius(6).Center().Shrink(0).
				Hit(ui.ID(), ghTip).
				Tooltip(ghTip).
				Transition().
				Hover(ui.Look{}.Background(p.NavHoverBg)).
				Pressed(ui.Look{}.Background(p.Theme.Muted)).
				Children(func() {
					ui.Icon(iconGitHub).Size(15, 15).Color(p.Theme.MutedForeground)
				})
			if ghBtn.Clicked() {
				v.openExternalURL(githubRepoURL, "", "")
			}

			// 语言切换按钮（中 / EN 热切换，不触发服务重启）
			langText := "EN"
			langTip := tr("titlebar.switch_lang.to_en")
			nextLang := i18n.LangEN
			if i18n.CurrentLang() == i18n.LangEN {
				langText = "中"
				langTip = tr("titlebar.switch_lang.to_zh")
				nextLang = i18n.LangZH
			}
			langBtn := ui.Row().Height(28).PadX(8).Radius(6).Center().Shrink(0).
				Hit(ui.ID(), langTip).
				Tooltip(langTip).
				Transition().
				Hover(ui.Look{}.Background(p.NavHoverBg)).
				Pressed(ui.Look{}.Background(p.Theme.Muted)).
				Children(func() {
					ui.Text(langText).FontSize(12).Weight(gfx.WeightMedium).Color(p.Theme.MutedForeground)
				})
			if langBtn.Clicked() {
				v.SetLanguage(nextLang)
			}

			// 亮/暗主题切换按钮
			themeIcon := iconMoon
			themeLabel := tr("titlebar.theme.to_dark")
			if v.darkMode {
				themeIcon = iconSun
				themeLabel = tr("titlebar.theme.to_light")
			}
			themeBtn := ui.Row().Size(28, 28).Radius(6).Center().Shrink(0).
				Hit(ui.ID(), themeLabel).
				Tooltip(themeLabel).
				Transition().
				Hover(ui.Look{}.Background(p.NavHoverBg)).
				Pressed(ui.Look{}.Background(p.Theme.Muted)).
				Children(func() {
					ui.Icon(themeIcon).Size(15, 15).Color(p.Theme.MutedForeground)
				})
			if themeBtn.Clicked() {
				v.SetDarkMode(!v.darkMode)
			}

			if !v.snap.TrayAvailable && v.onQuit != nil {
				if ui.Button(tr("titlebar.quit")).Outline().Small().Clicked() {
					v.onQuit()
				}
			}
		})
}

func (v *View) renderSidebar(p paletteTokens, ds dirtySummary) {
	type navEntry struct {
		tab   Tab
		label string
		icon  gfx.Icon
		badge string
	}
	sessionsBadge := ""
	if n := len(v.snap.Sessions); n > 0 {
		sessionsBadge = fmt.Sprintf("%d", n)
	}
	wsBadge := ""
	if n := len(v.snap.Workspaces); n > 0 {
		wsBadge = fmt.Sprintf("%d", n)
	}
	extBadge := ""
	enabledUp := 0
	for _, u := range v.snap.UpstreamsCfg {
		if u.Enabled {
			enabledUp++
		}
	}
	if enabledUp > 0 {
		extBadge = fmt.Sprintf("%d", enabledUp)
	}
	auditBadge := ""
	if n := len(v.snap.AuditEvents); n > 0 {
		auditBadge = fmt.Sprintf("%d", n)
	}
	oauthBadge := ""
	if v.snap.OAuth.Enabled {
		oauthBadge = "2.1"
	}
	skillsBadge := ""
	activeSkills := 0
	for _, sr := range v.snap.SkillRecords {
		if sr.Status == skills.StatusActive {
			activeSkills++
		}
	}
	if activeSkills > 0 {
		skillsBadge = fmt.Sprintf("%d", activeSkills)
	}

	items := []navEntry{
		{tab: TabOverview, label: tabLabel(TabOverview), icon: iconOverview},
		{tab: TabSessions, label: tabLabel(TabSessions), icon: iconSessions, badge: sessionsBadge},
		{tab: TabWorkspaces, label: tabLabel(TabWorkspaces), icon: iconFolder, badge: wsBadge},
		{tab: TabAuth, label: tabLabel(TabAuth), icon: iconLock, badge: oauthBadge},
		{tab: TabPrivacy, label: tabLabel(TabPrivacy), icon: iconPrivacy},
		{tab: TabExternal, label: tabLabel(TabExternal), icon: iconGateway, badge: extBadge},
		{tab: TabSkills, label: tabLabel(TabSkills), icon: iconSkills, badge: skillsBadge},
		{tab: TabAudit, label: tabLabel(TabAudit), icon: iconAudit, badge: auditBadge},
		{tab: TabAdvanced, label: tabLabel(TabAdvanced), icon: iconSliders},
	}

	ui.Column().Width(sidebarWidth).FillHeight().Background(p.SidebarBg).Shrink(0).Children(func() {
		ui.Column().FillWidth().PadSides(14, 10, 10, 10).Gap(3).Children(func() {
			for _, it := range items {
				entry := it
				active := v.activeTab == entry.tab
				dirty := ds.DirtyTabs[entry.tab]
				row := ui.Row().FillWidth().Height(36).PadX(10).Gap(9).Items(ui.Center).
					Radius(6).Hit(ui.ID(), entry.label).Transition()
				if dirty {
					row.Tooltip(tr("sidebar.dirty_tip"))
				}
				if active {
					row.Background(p.NavActiveBg)
				} else {
					row.Hover(ui.Look{}.Background(p.NavHoverBg))
				}
				row.Children(func() {
					indicatorColor := gfx.Color{}
					if active {
						indicatorColor = p.Theme.Primary
					}
					ui.Row().Width(3).Height(16).Radius(2).Background(indicatorColor).Shrink(0)

					iconColor := p.Theme.MutedForeground
					textColor := p.Theme.Foreground
					weight := gfx.WeightRegular
					if active {
						iconColor = p.Theme.Primary
						textColor = p.Theme.Primary
						weight = gfx.WeightSemibold
					}
					ui.Icon(entry.icon).Size(15, 15).Color(iconColor).Shrink(0)
					ui.Text(entry.label).FontSize(13).Weight(weight).Color(textColor).Grow(1).Ellipsis()
					if dirty {
						// 醒目琥珀圆点：明确告知用户该分页内有未保存的配置修改
						ui.Row().Size(7, 7).Radius(4).Background(p.Theme.Warning).Shrink(0)
					}
					if entry.badge != "" {
						bg := p.Theme.Muted
						fg := p.Theme.MutedForeground
						if active {
							bg = p.PrimarySoftBg
							fg = p.Theme.Primary
						}
						ui.Text(entry.badge).FontSize(11).Weight(gfx.WeightMedium).Color(fg).
							Background(bg).PadX(6).PadY(1).Radius(gfx.RadiusFull).Shrink(0)
					}
				})
				if row.Clicked() {
					v.activeTab = entry.tab
				}
			}
		})

		ui.Spacer()

		// 底部固定服务控制坞（任一页面一键启停与紧急只读保护）
		ui.Row().FillWidth().Height(1).Background(p.Hairline)
		ui.Column().FillWidth().Pad(14).Gap(8).Children(func() {
			rt := v.snap.Runtime
			ui.Flow().FillWidth().Gap(6).LineGap(4).Items(ui.Center).Children(func() {
				statusPill(p, pillPrimary, "MCP >= "+v.snap.MinProtocolVersion, false)
				if v.snap.OAuth.Enabled {
					statusPill(p, pillSuccess, "OAuth2", false)
				}
			})

			if rt.Stopping {
				ui.Button(tr("titlebar.status.stopping")).Outline().FillWidth().Disabled(true)
			} else if !rt.Running {
				if ui.Button(tr("sidebar.start_server")).FillWidth().Tooltip(tr("sidebar.start_server.tip")).Clicked() {
					v.startInstanceAsync()
				}
			} else {
				if ui.Button(tr("sidebar.stop_server")).Danger().FillWidth().Tooltip(tr("sidebar.stop_server.tip")).Clicked() {
					v.runAsync(func() func() {
						_ = v.ctrl.StopInstance()
						return nil
					})
				}
				roLabel := tr("sidebar.enable_temp_ro")
				roTip := tr("sidebar.enable_temp_ro.tip")
				nextRO := true
				if rt.TempReadOnly {
					roLabel = tr("sidebar.disable_temp_ro")
					roTip = tr("sidebar.disable_temp_ro.tip")
					nextRO = false
				}
				if ui.Button(roLabel).Outline().FillWidth().Tooltip(roTip).Clicked() {
					v.runAsync(func() func() {
						v.ctrl.SetTempReadOnly(nextRO)
						return nil
					})
				}
			}

			if rt.Running && !rt.StartedAt.IsZero() {
				ui.Text(trf("sidebar.uptime", formatUptime(time.Since(rt.StartedAt)))).FontSize(11).Muted().Mono()
				if c := ui.Canvas(); c != nil {
					c.RequestFrameIn(time.Second)
				}
			}
			ui.Text(trf("sidebar.metrics", rt.InFlight, rt.CommittingWrites, rt.InFlightCommands)).FontSize(11).Muted().Mono()
			verFull := buildinfo.Format("remote-coding-mcp-gui")
			ui.Row().Hit(ui.ID(), verFull).Tooltip(verFull).Children(func() {
				ui.Text(buildinfo.Short()).FontSize(11).Muted().Mono()
			})
		})
	})
}

func (v *View) renderMainCanvas(p paletteTokens, ds dirtySummary) {
	padBottom := float32(30)
	if ds.HasUnsaved || ds.NeedsRestart {
		if ui.PageBounds().Width < 940 {
			padBottom = 144
		} else {
			padBottom = 98
		}
	}
	ui.Column().Grow(1).Basis(0).FillHeight().Children(func() {
		ui.Key("tab:" + string(v.activeTab))
		ui.Scroll().Grow(1).Basis(0).FillWidth().Scrollbars().Children(func() {
			// ui.Container 让内部所有 pageHeader / sectionHeaderRow / Grid 响应式查询精准测量主画布内容宽度
			ui.Container().FillWidth().PadSides(22, 24, padBottom, 24).Gap(16).Children(func() {
				v.renderOverridesBanner(p)

				switch v.activeTab {
				case TabOverview:
					v.renderOverview(p, ds)
				case TabSessions:
					v.renderSessions(p)
				case TabWorkspaces:
					v.renderWorkspaces(p, ds)
				case TabAuth:
					v.renderAuth(p, ds)
				case TabPrivacy:
					v.renderPrivacy(p, ds)
				case TabExternal:
					v.renderExternalMCP(p, ds)
				case TabSkills:
					v.renderSkills(p, ds)
				case TabAudit:
					v.renderAudit(p, ds)
				case TabAdvanced:
					v.renderAdvancedBudgets(p, ds)
				default:
					v.renderWorkspaces(p, ds)
				}
			})
		})
	})
}

func (v *View) renderOverridesBanner(p paletteTokens) {
	if len(v.snap.Overrides) == 0 {
		return
	}
	keys := make([]string, 0, len(v.snap.Overrides))
	for k := range v.snap.Overrides {
		keys = append(keys, fmt.Sprintf("%s (%s)", k, v.snap.Overrides[k]))
	}
	sort.Strings(keys)
	ui.Row().FillWidth().PadX(12).PadY(9).Gap(8).Items(ui.Start).
		Radius(7).Background(p.WarningSoftBg).Border(1, p.Theme.Warning.WithAlpha(0.32)).Children(func() {
		statusPill(p, pillWarning, tr("overrides.badge"), false)
		ui.Column().Grow(1).Basis(0).Gap(2).Children(func() {
			wrapBody(tr("overrides.desc")).FontSize(12).Weight(gfx.WeightMedium).Color(p.Theme.Warning)
			monoWrap(strings.Join(keys, ", ")).FontSize(12).Color(p.Theme.Foreground)
		})
	})
}

func (v *View) renderOverview(p paletteTokens, ds dirtySummary) {
	rt := v.snap.Runtime
	pageHeader(tr("overview.title"), tr("overview.desc"), func() {
		if ui.Button(tr("overview.go_auth")).Outline().Small().Clicked() {
			v.activeTab = TabAuth
		}
	})

	stateText := tr("overview.state_stopped")
	stateColor := p.Theme.MutedForeground
	if rt.Stopping {
		stateText = tr("titlebar.status.stopping")
		stateColor = p.Theme.Warning
	} else if rt.Running {
		stateText = tr("overview.state_running")
		stateColor = p.Theme.Success
	}
	roText := tr("overview.ro_rw")
	roColor := p.Theme.Foreground
	if rt.EffectiveReadOnly {
		roText = tr("overview.ro_protected")
		roColor = p.Theme.Warning
	}
	authText := tr("overview.auth_bearer")
	authSub := tr("overview.auth_bearer_sub")
	if v.snap.OAuth.Enabled {
		authText = "OAuth 2.1"
		if v.snap.OAuth.Mode == config.OAuthModeExternal {
			authSub = tr("overview.auth_ext_idp")
		} else {
			authSub = tr("overview.auth_builtin_pkce")
		}
		if v.snap.BearerTokenRef != "" {
			authSub += " + Bearer"
		}
	} else if v.snap.AllowLocalNoAuth && v.snap.BearerTokenRef == "" {
		authText = tr("overview.auth_no_auth")
		authSub = tr("overview.auth_no_auth_sub")
	}

	stateSub := rt.ListenAddr
	if rt.Running && !rt.StartedAt.IsZero() {
		stateSub = trf("overview.state_uptime_sub", rt.ListenAddr, formatUptime(time.Since(rt.StartedAt)))
	}

	// 响应式指标栅格：宽屏 1×4、窄屏对称 2×2，无孤立卡片与挤压
	fourMetricRow(12,
		func() { metricTile(p, tr("overview.metric_state"), stateText, stateSub, stateColor, false) },
		func() {
			metricTile(p, tr("overview.metric_proto"), ">= "+v.snap.MinProtocolVersion, transportDisplayName(rt.Transport), gfx.Color{}, true)
		},
		func() { metricTile(p, tr("overview.metric_auth"), authText, authSub, p.Theme.Primary, false) },
		func() {
			metricTile(p, tr("overview.metric_write_prot"), roText, trf("overview.metric_write_prot_sub", len(v.snap.Workspaces), v.snap.DLPMode), roColor, false)
		},
	)

	// 全局运行策略（配置级只读与 Hashline 编辑模式）
	dirtyPanel(p, ds.SectionDirty[SectionGlobalPolicy], func() {
		sectionHeadingDirty(p, tr("overview.global_policy_title"), tr("overview.global_policy_desc"), ds.SectionDirty[SectionGlobalPolicy])
		ui.Flow().FillWidth().Gap(20).LineGap(10).Children(func() {
			gro := v.snap.GlobalReadOnly
			if ui.Switch(&gro, tr("overview.global_ro_switch")).Clicked() || gro != v.snap.GlobalReadOnly {
				next := !v.snap.GlobalReadOnly
				v.runAsync(func() func() {
					_ = v.ctrl.SetGlobalReadOnly(next)
					return nil
				})
			}
			hl := v.snap.HashlineEnabled
			if ui.Switch(&hl, tr("overview.hashline_switch")).Clicked() || hl != v.snap.HashlineEnabled {
				next := !v.snap.HashlineEnabled
				v.runAsync(func() func() {
					_ = v.ctrl.SetHashlineEnabled(next)
					return nil
				})
			}
		})
	})

	// 第三方 MCP 客户端配置面板
	panel(p, func() {
		sectionHeading(tr("overview.client_json_title"), trf("overview.client_json_desc", v.snap.MinProtocolVersion))

		ui.Flow().FillWidth().Gap(8).LineGap(6).Items(ui.Center).Children(func() {
			ui.Choice(&v.clientJSONVariant, []string{"auto", "bearer", "oauth2"}, func(m string) string {
				switch m {
				case "bearer":
					return "Bearer"
				case "oauth2":
					return "OAuth2"
				default:
					return tr("overview.choice_auto")
				}
			})
			if ui.Button(tr("overview.copy_mcp_btn")).Small().Tooltip(tr("overview.copy_mcp_tip")).Clicked() {
				variant := v.clientJSONVariant
				go func() {
					jsonStr, err := v.ctrl.ClientMCPConfigJSON(true, variant)
					if err != nil {
						v.ctrl.setError(err.Error())
						nextSnap := v.ctrl.BuildViewSnapshot(v.auditLimitSafe())
						v.postUI(func() { v.snap = nextSnap })
						return
					}
					_ = app.SetClipboardText(jsonStr)
					v.postUI(func() {
						v.pushToast(toastSuccess, tr("overview.copied_title"), tr("overview.copied_mcp"), false)
					})
				}()
			}
			if ui.Button(tr("overview.copy_tpl_btn")).Outline().Small().Tooltip(tr("overview.copy_tpl_tip")).Clicked() {
				variant := v.clientJSONVariant
				go func() {
					jsonStr, err := v.ctrl.ClientMCPConfigJSON(false, variant)
					if err != nil {
						return
					}
					_ = app.SetClipboardText(jsonStr)
					v.postUI(func() { v.pushToast(toastSuccess, tr("overview.copied_title"), tr("overview.copied_tpl"), false) })
				}()
			}
			if ui.Button(tr("overview.copy_guide_btn")).Outline().Small().Tooltip(tr("overview.copy_guide_tip")).Clicked() {
				guide := v.snap.ConnectionGuide
				go func() {
					_ = app.SetClipboardText(guide)
					v.postUI(func() { v.pushToast(toastSuccess, tr("overview.copied_title"), tr("overview.copied_guide"), false) })
				}()
			}
		})

		previewJSON := v.snap.ClientConfigJSON
		switch v.clientJSONVariant {
		case "bearer":
			previewJSON = v.snap.ClientConfigBearerJSON
		case "oauth2":
			previewJSON = v.snap.ClientConfigOAuthJSON
		}

		ui.Column().FillWidth().Pad(14).Gap(2).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
			for _, line := range strings.Split(previewJSON, "\n") {
				monoWrap(line).FontSize(12)
			}
		})

		if v.snap.ConfigPath != "" {
			ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
				ui.Text(tr("overview.cur_cfg_label")).FontSize(11).Muted().Shrink(0)
				ui.Column().Grow(1).Basis(0).Children(func() {
					monoWrap(filepath.ToSlash(v.snap.ConfigPath)).FontSize(11).Muted()
				})
				if ui.Button(tr("overview.open_dir_btn")).Ghost().XSmall().Clicked() {
					dir := filepath.Dir(v.snap.ConfigPath)
					go func() { _ = app.OpenPath(dir) }()
				}
			})
		}

		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("overview.copy_secret_btn")).Outline().Small().Clicked() {
				v.copyBearerSecretAsync()
			}
			if ui.Button(tr("overview.check_secret_btn")).Outline().Small().Clicked() {
				v.runAsync(func() func() {
					st := v.ctrl.CheckBearerSecretStatus()
					return func() { v.secretStatus = st }
				})
			}
			if ui.Button(tr("overview.rotate_token_btn")).Outline().Small().Clicked() {
				v.runAsync(func() func() {
					if err := v.ctrl.RotateBearerToken(); err != nil {
						v.ctrl.setError(err.Error())
					}
					st := v.ctrl.CheckBearerSecretStatus()
					return func() { v.secretStatus = st }
				})
			}
			if v.snap.OAuth.Enabled && rt.Running {
				if ui.Button(tr("overview.revoke_oauth_btn")).DangerOutline().Small().Clicked() {
					v.runAsync(func() func() {
						v.ctrl.RevokeOAuthSessions()
						return nil
					})
				}
			}
		})

		v.renderSecretStatusBar(p)
	})

	// 外部 MCP 上游摘要
	panel(p, func() {
		sectionHeaderRow(tr("overview.upstreams_title"), tr("overview.upstreams_desc"), func() {
			if ui.Button(tr("overview.manage_upstreams_btn")).Ghost().Small().Clicked() {
				v.activeTab = TabExternal
			}
		})
		if len(rt.Upstreams) == 0 {
			wrapBody(tr("overview.upstreams_empty")).FontSize(12).Muted()
		} else {
			for _, u := range rt.Upstreams {
				ui.Flow().FillWidth().PadY(6).Gap(10).LineGap(4).Items(ui.Center).Children(func() {
					if u.Connected {
						statusPill(p, pillSuccess, tr("overview.connected"), true)
					} else {
						statusPill(p, pillDanger, tr("overview.disconnected"), true)
					}
					ui.Text(u.ID).FontSize(13).Weight(gfx.WeightMedium).Mono()
					_, wsLabel := formatUpstreamWorkspacePill(u.Workspaces)
					ui.Text(wsLabel).FontSize(12).Muted().Mono()
					ui.Text(trf("overview.upstream_stats", u.ApprovedTools, u.PausedTools, u.InFlight)).FontSize(12).Muted().Mono()
				})
			}
		}
	})
}

func (v *View) renderSessions(p paletteTokens) {
	rt := v.snap.Runtime
	sessions := v.snap.Sessions

	pageHeader(tr("sessions.title"), tr("sessions.desc"), func() {
		if ui.Button(tr("sessions.refresh_btn")).Outline().Small().Clicked() {
			v.runAsync(nil)
		}
		if rt.Running && len(sessions) > 0 {
			if ui.Button(tr("sessions.disconnect_all_btn")).DangerOutline().Small().Clicked() {
				v.runAsync(func() func() {
					v.ctrl.DisconnectAllSessions()
					return nil
				})
			}
		}
	})

	modeText := tr("sessions.mode_stateful")
	modeSub := tr("sessions.mode_stateful_sub")
	if v.snap.StatelessHTTP {
		modeText = tr("sessions.mode_stateless")
		modeSub = tr("sessions.mode_stateless_sub")
	}
	connColor := p.Theme.MutedForeground
	if len(sessions) > 0 {
		connColor = p.Theme.Success
	}
	threeColRow(12,
		func() { metricTile(p, tr("sessions.metric_online"), fmt.Sprintf("%d", len(sessions)), tr("sessions.metric_online_sub"), connColor, true) },
		func() {
			metricTile(p, tr("sessions.metric_inflight"), fmt.Sprintf("%d", rt.InFlight), trf("sessions.metric_inflight_sub", rt.InFlightCommands), p.Theme.Primary, true)
		},
		func() { metricTile(p, tr("sessions.metric_mode"), modeText, modeSub, gfx.Color{}, false) },
	)

	if len(v.snap.RunningCommands) > 0 {
		panel(p, func() {
			sectionHeaderRow(tr("sessions.running_title"), tr("sessions.running_desc"), func() {
				statusPill(p, pillPrimary, trf("sessions.running_count", len(v.snap.RunningCommands)), true)
			})
			for i, run := range v.snap.RunningCommands {
				r := run
				if i > 0 {
					ui.Row().FillWidth().Height(1).Background(p.Hairline)
				}
				elapsed := int(time.Since(r.StartedAt).Seconds())
				if elapsed < 0 {
					elapsed = 0
				}
				ui.Row().FillWidth().PadY(6).Gap(10).Items(ui.Center).Children(func() {
					ui.Column().Grow(1).Basis(0).Gap(2).Children(func() {
						monoWrap(fmt.Sprintf("%s  (%s:%s)", r.Command, r.WorkspaceID, r.CWD)).FontSize(13).Weight(gfx.WeightMedium)
						ui.Text(trf("sessions.running_elapsed", elapsed, r.StartedAt.Local().Format("15:04:05"))).FontSize(11).Muted().Mono()
					})
					if ui.Button(tr("sessions.stop_proc_btn")).DangerOutline().Small().Clicked() {
						runID := r.RunID
						v.runAsync(func() func() {
							v.ctrl.StopRunningCommand(runID)
							return nil
						})
					}
				})
			}
		})
	}

	panel(p, func() {
		sectionHeaderRow(tr("sessions.list_title"), tr("sessions.list_desc"), func() {
			statusPill(p, pillNeutral, trf("sessions.list_count", len(sessions)), false)
		})

		if !rt.Running {
			ui.Column().FillWidth().PadY(24).Gap(6).Items(ui.Center).Children(func() {
				ui.Text(tr("sessions.not_running_title")).FontSize(14).Weight(gfx.WeightMedium)
				wrapBody(tr("sessions.not_running_desc")).FontSize(12).Muted()
			})
			return
		}

		if len(sessions) == 0 {
			ui.Column().FillWidth().PadY(24).Gap(6).Items(ui.Center).Children(func() {
				ui.Text(tr("sessions.empty_title")).FontSize(14).Weight(gfx.WeightMedium)
				if v.snap.StatelessHTTP {
					wrapBody(tr("sessions.empty_stateless_desc")).FontSize(12).Muted()
				} else {
					wrapBody(tr("sessions.empty_stateful_desc")).FontSize(12).Muted()
				}
			})
			return
		}

		for i, sess := range sessions {
			s := sess
			if i > 0 {
				ui.Row().FillWidth().Height(1).Background(p.Hairline)
			}
			ui.Key("sess:" + s.SessionID)
			ui.Row().FillWidth().PadY(10).Gap(12).Items(ui.Start).Children(func() {
				ui.Column().Grow(1).Basis(0).Gap(4).Children(func() {
					ui.Flow().FillWidth().Gap(8).LineGap(4).Items(ui.Center).Children(func() {
						statusPill(p, pillSuccess, tr("sessions.online_tag"), true)
						monoWrap(s.SessionID).FontSize(13).Weight(gfx.WeightSemibold)
						if s.Transport != "" {
							statusPill(p, pillPrimary, transportDisplayName(s.Transport), false)
						}
					})
					principal := s.Principal
					if principal == "" {
						principal = tr("sessions.principal_waiting")
					}
					metaLine := trf("sessions.meta_line",
						principal, orDash(s.ClientAddr), s.RequestCount, orDash(s.LastTool))
					wrapBody(metaLine).FontSize(12).Muted()
					timeLine := trf("sessions.time_line",
						s.ConnectedAt.Local().Format("15:04:05"),
						s.LastActiveAt.Local().Format("15:04:05"))
					monoWrap(timeLine).FontSize(11).Muted()
				})

				if ui.Button(tr("sessions.disconnect_btn")).Outline().Small().Clicked() {
					sid := s.SessionID
					v.runAsync(func() func() {
						v.ctrl.DisconnectSession(sid)
						return nil
					})
				}
			})
		}
	})
}

func (v *View) renderWorkspaces(p paletteTokens, ds dirtySummary) {
	pageHeader(tr("ws.title"), tr("ws.desc"), nil)

	// 添加工作区面板
	panel(p, func() {
		sectionHeading(tr("ws.add_title"), tr("ws.add_desc"))
		threeColRow(10,
			func() {
				fieldGroup(tr("ws.id_label"), 0, func() {
					ui.TextField(&v.newWSID, tr("ws.id_label"), "app").FillWidth()
				})
			},
			func() {
				fieldGroup(tr("ws.name_opt_label"), 0, func() {
					ui.TextField(&v.newWSName, tr("ws.name_label"), "My App").FillWidth()
				})
			},
			func() {
				fieldGroup(tr("ws.path_label"), 0, func() {
					ui.TextField(&v.newWSPath, tr("ws.path_label"), "D:/project/my-app").FillWidth()
				})
			},
		)
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("ws.browse_dir_btn")).Outline().Small().Clicked() {
				go func() {
					dir, err := app.OpenDirectory(app.OpenDirectoryOptions{
						Title: tr("ws.browse_dir_dialog"),
					})
					if err != nil || strings.TrimSpace(dir) == "" {
						return
					}
					v.postUI(func() {
						v.newWSPath = filepath.ToSlash(dir)
						if strings.TrimSpace(v.newWSID) == "" {
							v.newWSID = strings.ToLower(filepath.Base(dir))
						}
						if strings.TrimSpace(v.newWSName) == "" {
							v.newWSName = filepath.Base(dir)
						}
					})
				}()
			}
			if ui.Button(tr("ws.add_btn")).Small().Clicked() {
				id := strings.TrimSpace(v.newWSID)
				name := strings.TrimSpace(v.newWSName)
				if name == "" {
					name = id
				}
				path := strings.TrimSpace(v.newWSPath)
				v.runAsync(func() func() {
					err := v.ctrl.AddWorkspace(config.WorkspaceConfig{ID: id, Name: name, Path: path})
					if err != nil {
						return nil
					}
					return func() {
						v.newWSID = ""
						v.newWSName = ""
						v.newWSPath = ""
					}
				})
			}
		})
	})

	// 已授权工作区列表
	dirtyPanel(p, ds.SectionDirty[SectionWorkspaces] || ds.WSEditDirty, func() {
		sectionHeaderRowDirty(p,
			tr("ws.list_title"),
			tr("ws.list_desc"),
			ds.SectionDirty[SectionWorkspaces] || ds.WSEditDirty,
			func() {
				statusPill(p, pillNeutral, trf("ws.list_count", len(v.snap.Workspaces)), false)
			},
		)

		if len(v.snap.Workspaces) == 0 {
			ui.Column().FillWidth().PadY(20).Gap(6).Items(ui.Center).Children(func() {
				ui.Text(tr("ws.empty_title")).FontSize(14).Weight(gfx.WeightMedium)
				wrapBody(tr("ws.empty_desc")).FontSize(12).Muted()
			})
		} else {
			for i, ws := range v.snap.Workspaces {
				w := ws
				if i > 0 {
					ui.Row().FillWidth().Height(1).Background(p.Hairline)
				}
				isEditing := v.editingWSID == w.ID
				ui.Key("ws:" + w.ID)
				ui.Column().FillWidth().PadY(8).Gap(8).Children(func() {
					ui.Row().FillWidth().Gap(10).Items(ui.Start).Children(func() {
						ui.Column().Grow(1).Basis(0).Gap(4).Children(func() {
							ui.Flow().FillWidth().Gap(8).LineGap(4).Items(ui.Center).Children(func() {
								title := w.ID
								if w.Name != "" && w.Name != w.ID {
									title = fmt.Sprintf("%s (%s)", w.Name, w.ID)
								}
								wrapBody(title).FontSize(14).Weight(gfx.WeightSemibold)
								if !w.IsEnabled() {
									statusPill(p, pillNeutral, tr("ws.tag_disabled"), true)
								}
								if w.ReadOnly {
									statusPill(p, pillWarning, tr("ws.tag_ro"), false)
								} else {
									statusPill(p, pillSuccess, tr("ws.tag_rw"), false)
								}
								if w.ExecEnabled && !w.ReadOnly {
									modeLabel := tr("ws.tag_exec")
									if w.ExecMode != "" {
										modeLabel = trf("ws.tag_exec_mode", w.ExecMode)
									}
									statusPill(p, pillPrimary, modeLabel, false)
								}
								if len(w.ExtraBlacklist) > 0 {
									statusPill(p, pillNeutral, trf("ws.tag_bl", len(w.ExtraBlacklist)), false)
								}
							})
							monoWrap(filepath.ToSlash(w.Path)).FontSize(12).Muted().Hit(ui.ID(), w.Path).Tooltip(w.Path)
						})
						ui.Flow().Gap(8).LineGap(4).Items(ui.Center).Shrink(0).Children(func() {
							wsEnabled := w.IsEnabled()
							if ui.Switch(&wsEnabled, tr("ws.sw_enabled")).Clicked() || wsEnabled != w.IsEnabled() {
								wid := w.ID
								next := !w.IsEnabled()
								v.runAsync(func() func() {
									_ = v.ctrl.SetWorkspaceEnabled(wid, next)
									return nil
								})
							}
							editBtnLabel := tr("ws.detail_btn")
							if isEditing {
								editBtnLabel = tr("ws.collapse_btn")
							}
							if ui.Button(editBtnLabel).Outline().Small().Clicked() {
								if isEditing {
									v.editingWSID = ""
								} else {
									v.editingWSID = w.ID
									v.editWSName = w.Name
									v.editWSPath = w.Path
									v.editWSBlacklist.Set(w.ExtraBlacklist)
									v.editWSExecMode = w.ExecMode
									v.editWSExecAllow.Set(w.ExecAllow)
									v.editWSExecAsk.Set(w.ExecAsk)
									v.editWSExecDeny.Set(w.ExecDeny)
								}
							}
							if ui.Button(tr("ws.remove_btn")).DangerOutline().Small().Clicked() {
								wid := w.ID
								v.runAsync(func() func() {
									_ = v.ctrl.RemoveWorkspace(wid)
									return func() {
										if v.editingWSID == wid {
											v.editingWSID = ""
										}
									}
								})
							}
						})
					})

					ui.Flow().FillWidth().Gap(16).LineGap(8).Children(func() {
						ro := w.ReadOnly
						if ui.Switch(&ro, tr("ws.sw_ro")).Clicked() || ro != w.ReadOnly {
							next := !w.ReadOnly
							v.runAsync(func() func() {
								_ = v.ctrl.UpdateWorkspacePermissions(w.ID, next, w.IsImageReadEnabled(), w.AllowDelete, w.ExtraBlacklist)
								return nil
							})
						}
						img := w.IsImageReadEnabled()
						if ui.Switch(&img, tr("ws.sw_img")).Clicked() || img != w.IsImageReadEnabled() {
							next := !w.IsImageReadEnabled()
							v.runAsync(func() func() {
								_ = v.ctrl.UpdateWorkspacePermissions(w.ID, w.ReadOnly, next, w.AllowDelete, w.ExtraBlacklist)
								return nil
							})
						}
						del := w.AllowDelete
						if ui.Switch(&del, tr("ws.sw_del")).Clicked() || del != w.AllowDelete {
							next := !w.AllowDelete
							v.runAsync(func() func() {
								_ = v.ctrl.UpdateWorkspacePermissions(w.ID, w.ReadOnly, w.IsImageReadEnabled(), next, w.ExtraBlacklist)
								return nil
							})
						}
						ex := w.ExecEnabled
						if ui.Switch(&ex, tr("ws.sw_exec")).Clicked() || ex != w.ExecEnabled {
							next := !w.ExecEnabled
							v.runAsync(func() func() {
								_ = v.ctrl.SetWorkspaceExecEnabled(w.ID, next)
								return nil
							})
						}
					})

					// 展开的工作区详细配置面板（编辑后可直接点底部“保存配置”一键落盘，也可先点“应用到草稿”）
					if isEditing {
						ui.Column().FillWidth().Pad(14).Gap(10).Radius(8).
							Background(p.CanvasBg).Border(1, p.Hairline).Children(func() {
							ui.Flow().FillWidth().Gap(8).LineGap(4).Items(ui.Center).Children(func() {
								ui.Text(tr("ws.edit_heading")).FontSize(13).Weight(gfx.WeightSemibold)
								if ds.WSEditDirty {
									statusPill(p, pillWarning, tr("ws.edit_dirty_pill"), true)
								}
							})
							ui.Grid(220).FillWidth().Gap(10).Children(func() {
								fieldGroup(tr("ws.name_label"), 0, func() {
									ui.TextField(&v.editWSName, tr("ws.name_label"), w.ID).FillWidth()
								})
								fieldGroup(tr("ws.path_label"), 0, func() {
									ui.Row().FillWidth().Gap(6).Items(ui.Center).Children(func() {
										ui.TextField(&v.editWSPath, tr("ws.path_label"), w.Path).Grow(1).Basis(0)
										if ui.Button(tr("common.browse")).Outline().Small().Clicked() {
											go func() {
												dir, err := app.OpenDirectory(app.OpenDirectoryOptions{Title: tr("ws.reselect_dir_dialog")})
												if err != nil || strings.TrimSpace(dir) == "" {
													return
												}
												v.postUI(func() { v.editWSPath = filepath.ToSlash(dir) })
											}()
										}
									})
								})
								fieldGroup(tr("ws.exec_mode_label"), 0, func() {
									ui.Select(&v.editWSExecMode, []string{
										"",
										config.ExecModeRestricted,
										config.ExecModeDevelopment,
										config.ExecModeTrusted,
									}, func(m string) string {
										switch m {
										case config.ExecModeRestricted:
											return tr("ws.exec_mode_restricted")
										case config.ExecModeDevelopment:
											return tr("ws.exec_mode_dev")
										case config.ExecModeTrusted:
											return tr("ws.exec_mode_trusted")
										default:
											return tr("ws.exec_mode_inherit")
										}
									}).FillWidth()
								})
							})
							fieldGroupTop(tr("ws.edit_bl_label"), func() {
								renderStringListEditor(p, &v.editWSBlacklist, listEditorSpec{
									ID:          "ws_bl:" + w.ID,
									InputLabel:  tr("ws.edit_bl_field"),
									Placeholder: "*.key / private/**",
									Tone:        pillWarning,
									Layout:      listLayoutTags,
									Mono:        true,
									SplitComma:  true,
								})
							})
							threeColRow(10,
								func() {
									fieldGroupTop(tr("ws.edit_allow_label"), func() {
										renderStringListEditor(p, &v.editWSExecAllow, listEditorSpec{
											ID:          "ws_exec_allow:" + w.ID,
											InputLabel:  "exec_allow",
											Placeholder: "git status / go test ./...",
											Tone:        pillSuccess,
											Layout:      listLayoutTags,
											Mono:        true,
											SplitComma:  true,
										})
									})
								},
								func() {
									fieldGroupTop(tr("ws.edit_ask_label"), func() {
										renderStringListEditor(p, &v.editWSExecAsk, listEditorSpec{
											ID:          "ws_exec_ask:" + w.ID,
											InputLabel:  "exec_ask",
											Placeholder: "git switch *",
											Tone:        pillWarning,
											Layout:      listLayoutTags,
											Mono:        true,
											SplitComma:  true,
										})
									})
								},
								func() {
									fieldGroupTop(tr("ws.edit_deny_label"), func() {
										renderStringListEditor(p, &v.editWSExecDeny, listEditorSpec{
											ID:          "ws_exec_deny:" + w.ID,
											InputLabel:  "exec_deny",
											Placeholder: "git push * / rm *",
											Tone:        pillDanger,
											Layout:      listLayoutTags,
											Mono:        true,
											SplitComma:  true,
										})
									})
								},
							)
							ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
								if ui.Button(tr("ws.apply_draft_btn")).Outline().Small().Clicked() {
									patch := v.captureFormPatch(dirtySummary{WSEditDirty: true})
									v.runAsync(func() func() {
										if err := v.ctrl.BatchApplyConfig(patch.applyTo, false, false); err != nil {
											return nil
										}
										return func() {
											v.syncEditingWorkspaceFromSnapshot(v.snap)
										}
									})
								}
								if ui.Button(tr("ws.collapse_btn")).Ghost().Small().Clicked() {
									v.editingWSID = ""
								}
							})
						})
					}
				})
			}
		}
	})

	// 受控命令执行（run_command）全局控制面板
	execDirty := ds.ExecRulesDirty || ds.SectionDirty[SectionExec]
	dirtyPanel(p, execDirty, func() {
		exCfg := v.snap.Exec
		mode := exCfg.Mode
		if mode == "" {
			mode = config.ExecModeRestricted
		}
		sectionHeaderRowDirty(p,
			tr("ws.exec_panel_title"),
			tr("ws.exec_panel_desc"),
			execDirty,
			func() {
				en := exCfg.Enabled
				if ui.Switch(&en, tr("ws.exec_enable_sw")).Clicked() || en != exCfg.Enabled {
					next := !exCfg.Enabled
					v.runAsync(func() func() {
						_ = v.ctrl.UpdateExecConfig(next, mode, exCfg.AllowStaticToken, exCfg.AllowStdio)
						return nil
					})
				}
			},
		)

		ui.Column().MaxWidth(480).FillWidth().Children(func() {
			fieldGroup(tr("ws.exec_global_mode_label"), 0, func() {
				prevExecMode := v.execModeChoice
				ui.Select(&v.execModeChoice, []string{
					config.ExecModeRestricted,
					config.ExecModeDevelopment,
					config.ExecModeTrusted,
				}, func(m string) string {
					switch m {
					case config.ExecModeDevelopment:
						return tr("ws.exec_global_mode_dev")
					case config.ExecModeTrusted:
						return tr("ws.exec_global_mode_trusted")
					default:
						return tr("ws.exec_global_mode_restricted")
					}
				}).FillWidth()
				if v.execModeChoice != prevExecMode && v.execModeChoice != "" {
					nextMode := v.execModeChoice
					v.runAsync(func() func() {
						_ = v.ctrl.UpdateExecConfig(exCfg.Enabled, nextMode, exCfg.AllowStaticToken, exCfg.AllowStdio)
						return nil
					})
				}
			})
		})

		ui.Column().FillWidth().Gap(6).Children(func() {
			allowTok := exCfg.AllowStaticToken
			if ui.Switch(&allowTok, tr("ws.exec_allow_tok_sw")).Clicked() || allowTok != exCfg.AllowStaticToken {
				next := !exCfg.AllowStaticToken
				v.runAsync(func() func() {
					_ = v.ctrl.UpdateExecConfig(exCfg.Enabled, mode, next, exCfg.AllowStdio)
					return nil
				})
			}
			allowStdio := exCfg.AllowStdio
			if ui.Switch(&allowStdio, tr("ws.exec_allow_stdio_sw")).Clicked() || allowStdio != exCfg.AllowStdio {
				next := !exCfg.AllowStdio
				v.runAsync(func() func() {
					_ = v.ctrl.UpdateExecConfig(exCfg.Enabled, mode, exCfg.AllowStaticToken, next)
					return nil
				})
			}
		})

		ui.Row().FillWidth().Height(1).Background(p.Hairline)
		sectionHeaderRow(tr("ws.exec_rules_title"), tr("ws.exec_rules_desc"), func() {
			if ds.ExecRulesDirty {
				if ui.Button(tr("ws.exec_undo_rules_btn")).Ghost().Small().Clicked() {
					v.execToolDirs.Set(v.snap.Exec.ToolDirs)
					v.execAllow.Set(v.snap.Exec.Allow)
					v.execAsk.Set(v.snap.Exec.Ask)
					v.execDeny.Set(v.snap.Exec.Deny)
				}
			}
		})
		ui.Row().FillWidth().Gap(10).Items(ui.Center).Children(func() {
			useDefaultDirs := exCfg.ShouldUseDefaultToolDirs()
			if ui.Switch(&useDefaultDirs, tr("ws.exec_use_default_tooldirs_sw")).Clicked() || useDefaultDirs != exCfg.ShouldUseDefaultToolDirs() {
				next := !exCfg.ShouldUseDefaultToolDirs()
				v.runAsync(func() func() {
					_ = v.ctrl.UpdateExecUseDefaultToolDirs(next)
					return nil
				})
			}
		})
		ui.Row().FillWidth().Gap(10).Items(ui.Center).Children(func() {
			allowWorkspaceBins := exCfg.ShouldAllowWorkspaceBins()
			if ui.Switch(&allowWorkspaceBins, tr("ws.exec_allow_workspace_bins_sw")).Clicked() || allowWorkspaceBins != exCfg.ShouldAllowWorkspaceBins() {
				next := !exCfg.ShouldAllowWorkspaceBins()
				v.runAsync(func() func() {
					_ = v.ctrl.UpdateExecAllowWorkspaceBins(next)
					return nil
				})
			}
		})
		fieldGroupTop(tr("ws.exec_tooldirs_label"), func() {
			renderStringListEditor(p, &v.execToolDirs, listEditorSpec{
				ID:          "exec_tooldirs",
				InputLabel:  "tool_dirs",
				Placeholder: "C:/Program Files/Go/bin",
				Tone:        pillPrimary,
				Layout:      listLayoutRows,
				Mono:        true,
				SplitComma:  false,
				ExtraAction: func() {
					if ui.Button(tr("ws.exec_browse_add_btn")).Outline().Small().Tooltip(tr("ws.exec_browse_add_tip")).Clicked() {
						go func() {
							dir, err := app.OpenDirectory(app.OpenDirectoryOptions{Title: tr("ws.exec_browse_add_dialog")})
							if err != nil || strings.TrimSpace(dir) == "" {
								return
							}
							v.postUI(func() {
								v.execToolDirs.AddOne(filepath.ToSlash(dir))
							})
						}()
					}
				},
			})
		})
		if len(v.snap.EffectiveToolDirs) > 0 {
			monoWrap(trf("ws.exec_effective_dirs", strings.Join(v.snap.EffectiveToolDirs, " | "))).FontSize(11).Muted()
		}
		threeColRow(10,
			func() {
				fieldGroupTop(tr("ws.exec_allow_label"), func() {
					renderStringListEditor(p, &v.execAllow, listEditorSpec{
						ID:          "exec_allow",
						InputLabel:  "exec.allow",
						Placeholder: "go test -v ./...",
						Tone:        pillSuccess,
						Layout:      listLayoutTags,
						Mono:        true,
						SplitComma:  true,
					})
				})
			},
			func() {
				fieldGroupTop(tr("ws.exec_ask_label"), func() {
					renderStringListEditor(p, &v.execAsk, listEditorSpec{
						ID:          "exec_ask",
						InputLabel:  "exec.ask",
						Placeholder: "git switch *",
						Tone:        pillWarning,
						Layout:      listLayoutTags,
						Mono:        true,
						SplitComma:  true,
					})
				})
			},
			func() {
				fieldGroupTop(tr("ws.exec_deny_label"), func() {
					renderStringListEditor(p, &v.execDeny, listEditorSpec{
						ID:          "exec_deny",
						InputLabel:  "exec.deny",
						Placeholder: "git push *",
						Tone:        pillDanger,
						Layout:      listLayoutTags,
						Mono:        true,
						SplitComma:  true,
					})
				})
			},
		)
		wrapBody(tr("ws.exec_oauth_hint")).FontSize(11).Muted()
	})

	// 命令策略 Dry-Run 试算面板
	v.renderCommandPolicyPreviewPanel(p)

	// 已记住的受控命令授权管理面板
	v.renderExecGrantsPanel(p)

	// 全局追加路径黑名单面板
	v.renderGlobalExtraBlacklistPanel(p, ds.GlobalBLDirty)

	// 底部响应式双栏（窄屏自动变单栏，永不挤压）：相对路径安全测试 + 内置强制黑名单
	twoColRow(14,
		func() {
			panel(p, func() {
				sectionHeading(tr("ws.pathtest_title"), tr("ws.pathtest_desc"))
				wsChoices := v.workspaceIDChoices()
				ui.Grid(160).FillWidth().Gap(8).Children(func() {
					fieldGroup(tr("ws.pathtest_ws_label"), 0, func() {
						if len(wsChoices) > 0 {
							ui.Select(&v.testWSID, wsChoices, v.workspaceDisplayLabel).FillWidth()
						} else {
							ui.TextField(&v.testWSID, tr("ws.id_label"), "app").FillWidth()
						}
					})
					fieldGroup(tr("ws.pathtest_path_label"), 0, func() {
						ui.TextField(&v.testPathInput, tr("ws.pathtest_path_label"), ".env.example").FillWidth()
					})
				})
				ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
					if ui.Button(tr("ws.pathtest_btn")).Small().Clicked() {
						wsID, path := v.testWSID, v.testPathInput
						v.runAsync(func() func() {
							_, _ = v.ctrl.TestWorkspacePath(wsID, path)
							return nil
						})
					}
				})
				if v.snap.TestPathResult != "" {
					allowed := strings.HasPrefix(v.snap.TestPathResult, "allowed")
					tone := pillDanger
					tag := tr("ws.pathtest_blocked")
					if allowed {
						tone = pillSuccess
						tag = tr("ws.pathtest_allowed")
					}
					ui.Row().FillWidth().Pad(10).Gap(8).Items(ui.Start).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
						statusPill(p, tone, tag, false)
						ui.Column().Grow(1).Basis(0).Children(func() {
							monoWrap(v.snap.TestPathResult).FontSize(12)
						})
					})
				}
			})
		},
		func() {
			panel(p, func() {
				sectionHeading(tr("ws.builtin_bl_title"), tr("ws.builtin_bl_desc"))
				ui.Flow().FillWidth().Gap(6).LineGap(6).Children(func() {
					for _, pat := range v.snap.BuiltinBLSample {
						ui.Text(pat).FontSize(11).Mono().Color(p.Theme.MutedForeground).
							Background(p.CodeBg).Border(1, p.Hairline).PadX(7).PadY(3).Radius(4)
					}
				})
			})
		},
	)
}

func (v *View) renderAuth(p paletteTokens, ds dirtySummary) {
	pageHeader(tr("auth.title"), tr("auth.desc"), func() {
		if ui.Button(tr("auth.manage_other_secrets")).Outline().Small().Tooltip(tr("auth.manage_other_secrets_tip")).Clicked() {
			v.secretMgrKeyInput = "secret://"
			v.secretMgrStatus = SecretStatus{}
			v.secretManagerOpen = true
		}
	})

	// 1. 协议版本与 HTTP 监听设置
	dirtyPanel(p, ds.ProtocolDirty, func() {
		sectionHeaderRowDirty(p,
			tr("auth.proto_title"),
			tr("auth.proto_desc"),
			ds.ProtocolDirty,
			func() {
				if ds.ProtocolDirty {
					if ui.Button(tr("common.revert_section")).Ghost().Small().Clicked() {
						v.syncProtocolFromSnapshot(v.snap)
					}
				}
			},
		)
		threeColRow(12,
			func() {
				fieldGroup(tr("auth.listen_label"), 0, func() {
					ui.TextField(&v.listenInput, tr("auth.listen_field"), "127.0.0.1:18080").FillWidth()
				})
			},
			func() {
				fieldGroup(tr("auth.transport_label"), 0, func() {
					ui.Select(&v.transportChoice, []string{
						config.TransportStreamableHTTP,
						config.TransportHTTPDual,
						config.TransportLegacySSE,
					}, transportDisplayName).FillWidth()
				})
			},
			func() {
				fieldGroup(tr("auth.min_proto_label"), 0, func() {
					ui.Select(&v.minProtoChoice, []string{
						"2025-11-25",
						"2026-07-28",
						"2025-06-18",
						"2025-03-26",
						"2024-11-05",
					}, nil).FillWidth()
				})
			},
		)
		ui.Switch(&v.statelessHTTP, tr("auth.stateless_sw"))
		ui.Switch(&v.jsonResponse, tr("auth.json_response_sw"))

		ui.Row().FillWidth().Height(1).Background(p.Hairline)
		sectionHeading(tr("auth.proxy_title"), tr("auth.proxy_desc"))
		fieldGroup(tr("auth.public_url_label"), 0, func() {
			ui.TextField(&v.publicURLInput, tr("auth.public_url_field"), "https://mcp.example.com").FillWidth()
		})
		twoColRow(12,
			func() {
				fieldGroupTop(tr("auth.allowed_hosts_label"), func() {
					renderStringListEditor(p, &v.allowedHosts, listEditorSpec{
						ID:          "auth_allowed_hosts",
						InputLabel:  tr("auth.allowed_hosts_field"),
						Placeholder: "mcp.example.com",
						Tone:        pillPrimary,
						Layout:      listLayoutTags,
						Mono:        true,
						SplitComma:  true,
					})
				})
			},
			func() {
				fieldGroupTop(tr("auth.allowed_origins_label"), func() {
					renderStringListEditor(p, &v.allowedOrigins, listEditorSpec{
						ID:          "auth_allowed_origins",
						InputLabel:  tr("auth.allowed_origins_field"),
						Placeholder: "https://gemini.google.com",
						Tone:        pillPrimary,
						Layout:      listLayoutRows,
						Mono:        true,
						SplitComma:  true,
					})
				})
			},
		)
	})

	// 1.5 HTTPS / TLS 证书配置
	v.renderTLSPanel(p, ds.TLSDirty)

	// 2. OAuth 2.0 / 2.1 授权配置（完整覆盖所有 OAuthConfig 字段）
	dirtyPanel(p, ds.OAuthDirty, func() {
		sectionHeaderRowDirty(p,
			tr("auth.oauth_title"),
			tr("auth.oauth_desc"),
			ds.OAuthDirty,
			func() {
				if ds.OAuthDirty {
					if ui.Button(tr("common.revert_section")).Ghost().Small().Clicked() {
						v.syncOAuthFromSnapshot(v.snap)
					}
				}
				ui.Switch(&v.oauthEnabled, tr("auth.oauth_enable_sw"))
			},
		)

		if v.oauthEnabled {
			ui.Flow().FillWidth().Gap(12).LineGap(8).Items(ui.Center).Children(func() {
				ui.Text(tr("auth.oauth_mode_label")).FontSize(12).Muted()
				ui.Choice(&v.oauthModeChoice, []string{config.OAuthModeBuiltin, config.OAuthModeExternal}, func(m string) string {
					if m == config.OAuthModeBuiltin {
						return tr("auth.oauth_mode_builtin")
					}
					return tr("auth.oauth_mode_external")
				})
			})

			ui.Column().FillWidth().Gap(6).Children(func() {
				ui.Switch(&v.oauthAllowWrite, tr("auth.oauth_allow_write_sw"))
				ui.Switch(&v.oauthAllowExec, tr("auth.oauth_allow_exec_sw"))
			})

			twoColRow(12,
				func() {
					fieldGroupTop(tr("auth.oauth_req_scopes_label"), func() {
						renderStringListEditor(p, &v.oauthRequiredScopes, listEditorSpec{
							ID:          "oauth_req_scopes",
							InputLabel:  tr("auth.oauth_req_scopes_field"),
							Placeholder: "mcp:read",
							Tone:        pillPrimary,
							Layout:      listLayoutTags,
							Mono:        true,
							SplitComma:  true,
							Suggestions: []string{"mcp:read", "mcp:write", "mcp:exec"},
						})
					})
				},
				func() {
					fieldGroupTop(tr("auth.oauth_custom_scopes_label"), func() {
						renderStringListEditor(p, &v.oauthCustomScopes, listEditorSpec{
							ID:          "oauth_custom_scopes",
							InputLabel:  tr("auth.oauth_custom_scopes_field"),
							Placeholder: "mcp:custom",
							Tone:        pillNeutral,
							Layout:      listLayoutTags,
							Mono:        true,
							SplitComma:  true,
						})
					})
				},
			)

			ui.Grid(240).FillWidth().Gap(10).Children(func() {
				fieldGroup(tr("auth.oauth_resource_label"), 0, func() {
					ui.TextField(&v.oauthResourceURLInput, "Resource URL", "https://mcp.example.com/mcp").FillWidth()
				})
				fieldGroup(tr("auth.oauth_issuer_label"), 0, func() {
					ui.TextField(&v.oauthIssuerInput, "Issuer", "https://mcp.example.com").FillWidth()
				})
				if v.oauthModeChoice == config.OAuthModeExternal {
					fieldGroup(tr("auth.oauth_aud_label"), 0, func() {
						ui.TextField(&v.oauthExpectedAudInput, "Expected Audience", "remote-coding-mcp").FillWidth()
					})
				}
			})

			threeColRow(10,
				func() {
					fieldGroup("Access Token TTL", 0, func() {
						ui.TextField(&v.oauthAccessTTLInput, "Access Token TTL", "1h").FillWidth()
					})
				},
				func() {
					fieldGroup("Refresh Token TTL", 0, func() {
						ui.TextField(&v.oauthRefreshTTLInput, "Refresh Token TTL", "24h").FillWidth()
					})
				},
				func() {
					fieldGroup(tr("auth.oauth_clock_skew_label"), 0, func() {
						ui.TextField(&v.oauthClockSkewInput, "clock_skew", "30s").FillWidth()
					})
				},
			)

			if v.oauthModeChoice == config.OAuthModeBuiltin {
				ui.Flow().FillWidth().Gap(16).LineGap(6).Children(func() {
					ui.Switch(&v.oauthAllowDCR, tr("auth.oauth_dcr_sw"))
					ui.Switch(&v.oauthAllowCIMD, tr("auth.oauth_cimd_sw"))
				})

				base := "http://" + v.snap.Runtime.ListenAddr
				if strings.TrimSpace(v.snap.TLSCertFile) != "" {
					base = "https://" + v.snap.Runtime.ListenAddr
				}
				if pub := strings.TrimRight(strings.TrimSpace(v.snap.PublicURL), "/"); pub != "" {
					base = strings.TrimSuffix(strings.TrimSuffix(pub, "/mcp"), "/sse")
				}
				ui.Column().FillWidth().Pad(12).Gap(4).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
					ui.Text(tr("auth.oauth_discovery_title")).FontSize(12).Weight(gfx.WeightMedium)
					monoWrap("Protected Resource:   " + base + "/.well-known/oauth-protected-resource/mcp").FontSize(11).Muted()
					monoWrap("Authorization Server: " + base + "/.well-known/oauth-authorization-server").FontSize(11).Muted()
					monoWrap("JWKS / Token / Reg:   " + base + "/.well-known/jwks.json  |  /oauth/token  |  /oauth/register").FontSize(11).Muted()
				})

				if v.snap.Runtime.Running && v.snap.OAuthConsentCode != "" {
					ui.Column().FillWidth().Pad(12).Gap(8).Radius(7).
						Background(p.PrimarySoftBg).Border(1, p.Theme.Primary.WithAlpha(0.30)).Children(func() {
						wrapBody(tr("auth.oauth_consent_code_desc")).FontSize(12).Color(p.Theme.Primary)
						ui.Flow().FillWidth().Gap(10).LineGap(6).Items(ui.Center).Children(func() {
							ui.Text(v.snap.OAuthConsentCode).FontSize(16).Weight(gfx.WeightSemibold).Mono()
							if ui.Button(tr("auth.oauth_copy_code_btn")).Outline().Small().Clicked() {
								code := v.snap.OAuthConsentCode
								go func() {
									_ = app.SetClipboardText(code)
									v.postUI(func() { v.pushToast(toastSuccess, tr("overview.copied_title"), tr("auth.oauth_copied_code"), false) })
								}()
							}
							if ui.Button(tr("auth.oauth_revoke_all_btn")).DangerOutline().Small().Clicked() {
								v.runAsync(func() func() {
									v.ctrl.RevokeOAuthSessions()
									return nil
								})
							}
						})
					})
				} else {
					wrapBody(tr("auth.oauth_start_for_code")).FontSize(12).Muted()
				}
			} else {
				// External IdP 配置字段
				fieldGroupTop(tr("auth.oauth_auth_srv_label"), func() {
					renderStringListEditor(p, &v.oauthAuthServers, listEditorSpec{
						ID:          "oauth_auth_servers",
						InputLabel:  "Authorization Server URL",
						Placeholder: "https://auth.example.com",
						Tone:        pillPrimary,
						Layout:      listLayoutRows,
						Mono:        true,
						SplitComma:  true,
					})
				})
				ui.Grid(240).FillWidth().Gap(10).Children(func() {
					fieldGroup(tr("auth.oauth_jwks_label"), 0, func() {
						ui.TextField(&v.oauthJWKSInput, "JWKS URL", "https://auth.example.com/.well-known/jwks.json").FillWidth()
					})
					fieldGroup(tr("auth.oauth_introspect_url_label"), 0, func() {
						ui.TextField(&v.oauthIntrospectURLInput, tr("auth.oauth_introspect_url_field"), "https://auth.example.com/oauth/introspect").FillWidth()
					})
					fieldGroup(tr("auth.oauth_introspect_cid_label"), 0, func() {
						ui.TextField(&v.oauthIntrospectClientID, tr("auth.oauth_introspect_cid_field"), "remote-coding-mcp").FillWidth()
					})
					fieldGroup(tr("auth.oauth_introspect_sec_label"), 0, func() {
						ui.TextField(&v.oauthIntrospectSecretRef, tr("auth.oauth_introspect_sec_field"), "env://RCM_OAUTH_SECRET").FillWidth()
					})
				})
			}
		}
	})

	// 2.5 预注册静态 OAuth 客户端 & 动态注册 OAuth 客户端 (DCR) 管理面板
	if v.oauthEnabled && v.oauthModeChoice == config.OAuthModeBuiltin {
		v.renderOAuthClientsPanel(p)
		v.renderDynamicOAuthClientsPanel(p)
	} else if len(v.snap.OAuth.Clients) > 0 {
		v.renderOAuthClientsPanel(p)
	}

	// 3. 静态 Bearer 密钥配置与系统凭据管理
	dirtyPanel(p, ds.BearerDirty, func() {
		sectionHeaderRowDirty(p,
			tr("auth.bearer_title"),
			tr("auth.bearer_desc"),
			ds.BearerDirty,
			func() {
				if ds.BearerDirty {
					if ui.Button(tr("common.revert_section")).Ghost().Small().Clicked() {
						v.bearerRefInput = v.snap.BearerTokenRef
						v.allowLocalNoAuth = v.snap.AllowLocalNoAuth
					}
				}
				if ui.Button(tr("overview.copy_secret_btn")).Outline().Small().Clicked() {
					v.copyBearerSecretAsync()
				}
				if ui.Button(tr("overview.copy_mcp_btn")).Small().Clicked() {
					go func() {
						jsonStr, err := v.ctrl.ClientMCPConfigJSON(true, "bearer")
						if err != nil {
							v.ctrl.setError(err.Error())
							nextSnap := v.ctrl.BuildViewSnapshot(v.auditLimitSafe())
							v.postUI(func() { v.snap = nextSnap })
							return
						}
						_ = app.SetClipboardText(jsonStr)
						v.postUI(func() { v.pushToast(toastSuccess, tr("overview.copied_title"), tr("auth.copied_bearer_json"), false) })
					}()
				}
			},
		)

		fieldGroup(tr("auth.bearer_ref_label"), 0, func() {
			ui.TextField(&v.bearerRefInput, tr("auth.bearer_ref_field"), "secret://auth/bearer_token").FillWidth()
		})
		bearerRefDirty := strings.TrimSpace(v.bearerRefInput) != strings.TrimSpace(v.snap.BearerTokenRef)
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("overview.check_secret_btn")).Outline().Small().Clicked() {
				ref := strings.TrimSpace(v.bearerRefInput)
				v.runAsync(func() func() {
					st := v.ctrl.CheckSecretStatus(ref)
					return func() { v.secretStatus = st }
				})
			}
			if ui.Button(tr("auth.create_random_token_btn")).Outline().Small().Clicked() {
				if bearerRefDirty {
					v.pushToast(toastWarning, tr("toast.error"), tr("auth.bearer_ref_unsaved"), false)
				} else {
					v.runAsync(func() func() {
						_, err := v.ctrl.CreateMissingBearerSecret()
						if err != nil {
							v.ctrl.setError(err.Error())
						}
						st := v.ctrl.CheckBearerSecretStatus()
						return func() { v.secretStatus = st }
					})
				}
			}
			if ui.Button(tr("overview.rotate_token_btn")).Outline().Small().Tooltip(tr("auth.rotate_token_tip")).Clicked() {
				if bearerRefDirty {
					v.pushToast(toastWarning, tr("toast.error"), tr("auth.bearer_ref_unsaved"), false)
				} else {
					v.runAsync(func() func() {
						if err := v.ctrl.RotateBearerToken(); err != nil {
							v.ctrl.setError(err.Error())
						}
						st := v.ctrl.CheckBearerSecretStatus()
						return func() { v.secretStatus = st }
					})
				}
			}
		})

		fieldGroup(tr("auth.custom_secret_label"), 0, func() {
			tf := ui.TextField(&v.customSecretInput, tr("auth.custom_secret_field"), tr("auth.custom_secret_placeholder")).FillWidth()
			if !v.showSecretInput {
				tf.Secure()
			}
		})
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			toggleLabel := tr("secret_mgr.show_input")
			if v.showSecretInput {
				toggleLabel = tr("secret_mgr.hide_input")
			}
			if ui.Button(toggleLabel).Outline().Small().Clicked() {
				v.showSecretInput = !v.showSecretInput
			}
			if ui.Button(tr("auth.write_secret_btn")).Small().Clicked() {
				if bearerRefDirty {
					v.pushToast(toastWarning, tr("toast.error"), tr("auth.bearer_ref_unsaved"), false)
				} else {
					tok := v.customSecretInput
					v.runAsync(func() func() {
						if err := v.ctrl.SetBearerSecret(tok); err != nil {
							return nil
						}
						st := v.ctrl.CheckBearerSecretStatus()
						return func() {
							v.customSecretInput = ""
							v.secretStatus = st
						}
					})
				}
			}
		})

		v.renderSecretStatusBar(p)

		ui.Switch(&v.allowLocalNoAuth, tr("auth.allow_local_no_auth_sw"))
	})
}

func (v *View) copyBearerSecretAsync() {
	go func() {
		tok, err := v.ctrl.ResolveBearerSecretForCopy()
		if err != nil {
			v.ctrl.setError(err.Error())
			nextSnap := v.ctrl.BuildViewSnapshot(v.auditLimitSafe())
			v.postUI(func() { v.snap = nextSnap })
			return
		}
		_ = app.SetClipboardText(tok)
		v.postUI(func() { v.pushToast(toastSuccess, tr("overview.copied_title"), tr("auth.copied_secret"), false) })
	}()
}

func (v *View) renderSecretStatusBar(p paletteTokens) {
	if v.secretStatus.Message == "" {
		return
	}
	tone := pillNeutral
	switch v.secretStatus.State {
	case "ok":
		tone = pillSuccess
	case "missing":
		tone = pillWarning
	case "locked", "unavailable", "error":
		tone = pillDanger
	}
	ui.Row().FillWidth().Pad(10).Gap(10).Items(ui.Start).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
		statusPill(p, tone, v.secretStatus.State, false)
		ui.Column().Grow(1).Basis(0).Gap(2).Children(func() {
			wrapBody(v.secretStatus.Message).FontSize(12)
			if v.secretStatus.CredentialHint != "" {
				monoWrap(v.secretStatus.CredentialHint).FontSize(11).Muted()
			}
		})
		if v.secretStatus.CanCreate {
			if ui.Button(tr("auth.gen_save_secret_btn")).Small().Clicked() {
				v.runAsync(func() func() {
					_, err := v.ctrl.CreateMissingBearerSecret()
					if err != nil {
						v.ctrl.setError(err.Error())
					}
					st := v.ctrl.CheckBearerSecretStatus()
					return func() { v.secretStatus = st }
				})
			}
		}
	})
}

func (v *View) renderPrivacy(p paletteTokens, ds dirtySummary) {
	pageHeader(tr("privacy.title"), tr("privacy.desc"), nil)

	dirtyPanel(p, ds.SectionDirty[SectionPrivacy], func() {
		sectionHeadingDirty(p, tr("privacy.mode_title"), tr("privacy.mode_desc"), ds.SectionDirty[SectionPrivacy])
		prevDLPMode := v.dlpModeChoice
		ui.Choice(&v.dlpModeChoice, []string{config.DLPModeStrict, config.DLPModeReversible}, func(m string) string {
			if m == config.DLPModeStrict {
				return tr("privacy.mode_strict")
			}
			return tr("privacy.mode_reversible")
		})
		if v.dlpModeChoice != prevDLPMode && v.dlpModeChoice != "" {
			mode := v.dlpModeChoice
			v.runAsync(func() func() {
				_ = v.ctrl.SetDLPMode(mode)
				return nil
			})
		}
	})

	// 内置强制规则总览
	v.renderBuiltinDLPRulesPanel(p)

	// 自定义内容值规则
	panel(p, func() {
		sectionHeaderRow(tr("privacy.val_rules_title"), tr("privacy.val_rules_desc"), func() {
			statusPill(p, pillNeutral, trf("dlp_custom_field.count", len(v.snap.CustomValRules)), false)
		})
		twoColRow(10,
			func() {
				fieldGroup(tr("privacy.val_rule_name_label"), 0, func() {
					ui.TextField(&v.newRuleName, tr("privacy.val_rule_name_label"), "internal_id").FillWidth()
				})
			},
			func() {
				fieldGroup(tr("privacy.val_rule_regex_label"), 0, func() {
					ui.TextField(&v.newRuleRegex, tr("privacy.val_rule_regex_label"), `CORP-([A-Z0-9]{16})`).FillWidth()
				})
			},
		)
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("privacy.val_rule_add_btn")).Small().Clicked() {
				name, rx := v.newRuleName, v.newRuleRegex
				v.runAsync(func() func() {
					if err := v.ctrl.AddCustomValueRule(name, rx); err != nil {
						return nil
					}
					return func() {
						v.newRuleName = ""
						v.newRuleRegex = ""
					}
				})
			}
		})

		if len(v.snap.CustomValRules) == 0 {
			wrapBody(tr("privacy.val_rules_empty")).FontSize(12).Muted()
		} else {
			for i, r := range v.snap.CustomValRules {
				rule := r
				if i > 0 {
					ui.Row().FillWidth().Height(1).Background(p.Hairline)
				}
				ui.Row().FillWidth().PadY(6).Gap(10).Items(ui.Start).Children(func() {
					statusPill(p, pillPrimary, rule.Name, false)
					ui.Column().Grow(1).Basis(0).Children(func() {
						monoWrap(rule.Regex).FontSize(12)
					})
					if ui.Button(tr("common.delete")).DangerOutline().XSmall().Clicked() {
						rn := rule.Name
						v.runAsync(func() func() {
							_ = v.ctrl.RemoveCustomValueRule(rn)
							return nil
						})
					}
				})
			}
		}
	})

	// 自定义字段名脱敏规则
	v.renderCustomFieldRulesPanel(p)

	// 内存脱敏实时预览（支持多行 PEM 与 JSON 结构化字段名试算）
	panel(p, func() {
		sectionHeading(tr("privacy.preview_title"), tr("privacy.preview_desc"))
		fieldGroup(tr("privacy.preview_sample_label"), 0, func() {
			ui.TextArea(&v.previewInput, tr("privacy.preview_sample_field"), "endpoint = postgres://u:pass@host/db\n或输入 JSON: {\"corp_secret\": \"abc123456\"}").
				FillWidth().Height(84)
		})
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("privacy.preview_btn")).Small().Clicked() {
				sample := v.previewInput
				v.runAsync(func() func() {
					_, _, _ = v.ctrl.PreviewDLPRedaction(sample)
					return nil
				})
			}
		})
		if v.snap.PreviewOutput != "" {
			ui.Column().FillWidth().Pad(12).Gap(8).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
				for _, line := range strings.Split(v.snap.PreviewOutput, "\n") {
					monoWrap(line).FontSize(12)
				}
				if len(v.snap.PreviewHitRules) > 0 {
					ui.Flow().FillWidth().Gap(6).LineGap(4).Items(ui.Center).Children(func() {
						ui.Text(tr("privacy.preview_hits_label")).FontSize(11).Muted()
						for _, rule := range v.snap.PreviewHitRules {
							statusPill(p, pillWarning, rule, false)
						}
					})
				} else {
					wrapBody(tr("privacy.preview_no_hits")).FontSize(11).Muted()
				}
			})
		}
	})
}

const (
	maxCardAllowPills = 8
	maxCardDenyPills  = 6
)

func paginateSlice[T any](items []T, page, pageSize int) ([]T, int, int, int) {
	total := len(items)
	if total == 0 {
		return nil, 0, 0, 1
	}
	if pageSize <= 0 {
		return items, total, 0, 1
	}
	totalPages := (total + pageSize - 1) / pageSize
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	start := page * pageSize
	end := start + pageSize
	if end > total {
		end = total
	}
	return items[start:end], total, page, totalPages
}

func (v *View) isUpstreamConnected(upID string) bool {
	for _, st := range v.snap.Runtime.Upstreams {
		if st.ID == upID {
			return st.Connected
		}
	}
	return false
}

func (v *View) openToolManager(upID string) {
	v.toolManagerUpID = upID
	v.toolMgrSearch = ""
	v.toolMgrFilter = "all"
	v.toolMgrPage = 0
	if v.toolMgrPageSize < 0 {
		v.toolMgrPageSize = 20
	}
	if _, ok := v.discoveredTools[upID]; !ok || !v.isUpstreamConnected(upID) {
		v.refreshDiscoveredToolsAsync(upID)
	}
}

func (v *View) refreshDiscoveredToolsAsync(upID string) {
	if v.toolMgrLoading == nil {
		v.toolMgrLoading = make(map[string]bool)
	}
	if v.toolMgrReqSeq == nil {
		v.toolMgrReqSeq = make(map[string]uint64)
	}
	v.toolMgrReqSeq[upID]++
	seq := v.toolMgrReqSeq[upID]
	v.toolMgrLoading[upID] = true
	v.runAsync(func() func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		list, err := v.ctrl.DiscoverUpstreamTools(ctx, upID)
		if err != nil {
			v.ctrl.setError(trf("ext.discover_failed", err))
			return func() {
				if v.toolMgrReqSeq[upID] == seq {
					delete(v.toolMgrLoading, upID)
				}
			}
		}
		return func() {
			if v.toolMgrReqSeq[upID] == seq {
				v.discoveredTools[upID] = list
				delete(v.toolMgrLoading, upID)
			}
		}
	})
}

func filterAndPaginateTools(tools []DiscoveredToolInfo, denyTools []string, query, filter string, page, pageSize int) ([]DiscoveredToolInfo, int, int, int) {
	denySet := make(map[string]struct{}, len(denyTools))
	for _, d := range denyTools {
		if t := strings.TrimSpace(d); t != "" {
			denySet[t] = struct{}{}
		}
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if filter == "" {
		filter = "all"
	}

	filtered := make([]DiscoveredToolInfo, 0, len(tools))
	for _, tl := range tools {
		_, isDenied := denySet[tl.Name]
		switch filter {
		case "paused":
			if !tl.Paused {
				continue
			}
		case "approved":
			if !tl.Approved || tl.Paused {
				continue
			}
		case "denied":
			if !isDenied {
				continue
			}
		case "unapproved":
			if tl.Approved || tl.Paused || isDenied {
				continue
			}
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(tl.Name), q) &&
				!strings.Contains(strings.ToLower(tl.Description), q) {
				continue
			}
		}
		filtered = append(filtered, tl)
	}

	rank := func(tl DiscoveredToolInfo) int {
		if tl.Paused {
			return 0
		}
		if _, denied := denySet[tl.Name]; denied {
			return 3
		}
		if !tl.Approved {
			return 1
		}
		return 2
	}
	sort.Slice(filtered, func(i, j int) bool {
		ri, rj := rank(filtered[i]), rank(filtered[j])
		if ri != rj {
			return ri < rj
		}
		return filtered[i].Name < filtered[j].Name
	})

	return paginateSlice(filtered, page, pageSize)
}

func (v *View) renderExternalMCP(p paletteTokens, ds dirtySummary) {
	hasPreviewConnected := false
	if !v.snap.Runtime.Running {
		for _, u := range v.snap.Runtime.Upstreams {
			if u.Connected {
				hasPreviewConnected = true
				break
			}
		}
	}

	pageHeader(tr("ext.title"), tr("ext.desc"), func() {
		if hasPreviewConnected {
			if ui.Button(tr("ext.disconnect_preview_btn")).Outline().Small().Tooltip(tr("ext.disconnect_preview_tip")).Clicked() {
				v.runAsync(func() func() {
					v.ctrl.ClosePreviewGateway()
					return func() {
						v.discoveredTools = make(map[string][]DiscoveredToolInfo)
						v.toolMgrLoading = make(map[string]bool)
					}
				})
			}
		}
		if ui.Button(tr("ext.add_upstream_btn")).Small().Clicked() {
			v.resetUpstreamForm()
			v.upstreamFormModalOpen = true
		}
	})

	// 安全边界提示条（自动换行，不截断）
	ui.Row().FillWidth().Pad(12).Gap(10).Items(ui.Start).Radius(8).
		Background(p.WarningSoftBg).Border(1, p.Theme.Warning.WithAlpha(0.32)).Children(func() {
		statusPill(p, pillWarning, tr("ext.boundary_tag"), false)
		ui.Column().Grow(1).Basis(0).Children(func() {
			wrapBody(tr("ext.boundary_desc")).
				FontSize(12).Color(p.Theme.Foreground)
		})
	})

	// 已配置外部 MCP 上游列表（紧凑卡片；添加/编辑与大列表工具审核分别在独立弹窗中完成）
	runtimeIdx := make(map[string]int, len(v.snap.Runtime.Upstreams))
	for i, u := range v.snap.Runtime.Upstreams {
		runtimeIdx[u.ID] = i
	}

	if len(v.snap.UpstreamsCfg) == 0 && len(v.snap.Runtime.Upstreams) == 0 {
		panel(p, func() {
			ui.Column().FillWidth().PadY(22).Gap(6).Items(ui.Center).Children(func() {
				ui.Text(tr("ext.empty_title")).FontSize(14).Weight(gfx.WeightMedium)
				wrapBody(tr("ext.empty_desc")).FontSize(12).Muted()
			})
		})
		return
	}

	for _, cfgUp := range v.snap.UpstreamsCfg {
		uCfg := cfgUp
		rtIdx, hasRT := runtimeIdx[uCfg.ID]
		isConnected := hasRT && v.snap.Runtime.Upstreams[rtIdx].Connected
		ui.Key("up:" + uCfg.ID)
		dirtyPanel(p, ds.SectionDirty[SectionExternal] && v.editingUpID == uCfg.ID, func() {
			// 第一行：身份 + 状态 + 策略标签 + 启用开关
			ui.Row().FillWidth().Gap(10).Items(ui.Center).Children(func() {
				ui.Flow().Grow(1).Basis(0).Gap(8).LineGap(4).Items(ui.Center).Children(func() {
					if !uCfg.Enabled {
						statusPill(p, pillNeutral, tr("ext.status_disabled"), true)
					} else if isConnected {
						if v.snap.Runtime.Running {
							statusPill(p, pillSuccess, tr("overview.connected"), true)
						} else {
							statusPill(p, pillSuccess, tr("ext.status_preconnected"), true)
						}
					} else if v.snap.Runtime.Running {
						statusPill(p, pillDanger, tr("overview.disconnected"), true)
					} else {
						statusPill(p, pillPrimary, tr("ext.status_pending_start"), true)
					}
					wrapBody(uCfg.ID).FontSize(15).Weight(gfx.WeightSemibold)
					wsTone, wsLabel := formatUpstreamWorkspacePill(uCfg.EffectiveWorkspaces())
					statusPill(p, wsTone, wsLabel, false)
					statusPill(p, pillNeutral, uCfg.Transport, false)
					if uCfg.DefaultToolAccess != "" {
						statusPill(p, pillPrimary, "default="+uCfg.DefaultToolAccess, false)
					}
					if uCfg.AllowsBinaryOutput() {
						statusPill(p, pillWarning, tr("ext.tag_binary"), false)
					}
				})
				enabled := uCfg.Enabled
				if ui.Switch(&enabled, tr("ext.enable_sw")).Clicked() || enabled != uCfg.Enabled {
					id := uCfg.ID
					next := !uCfg.Enabled
					v.runAsync(func() func() {
						_ = v.ctrl.SetUpstreamEnabled(id, next)
						return func() {
							delete(v.discoveredTools, id)
							delete(v.toolMgrLoading, id)
						}
					})
				}
			})

			// 第二行：统计 + 操作按钮（未启动主服务时也支持手动预连接与工具权限配置）
			ui.Flow().FillWidth().Gap(8).LineGap(6).Items(ui.Center).Children(func() {
				if hasRT {
					up := v.snap.Runtime.Upstreams[rtIdx]
					ui.Text(trf("overview.upstream_stats", up.ApprovedTools, up.PausedTools, up.InFlight)).FontSize(12).Muted().Mono()
				} else if n := len(uCfg.AllowTools); n > 0 {
					ui.Text(trf("ext.configured_tools_stat", n, len(uCfg.DenyTools))).FontSize(12).Muted().Mono()
				}
				if uCfg.Enabled || !v.snap.Runtime.Running {
					id := uCfg.ID
					manageLabel := tr("ext.manage_tools_btn")
					if cached := v.discoveredTools[id]; len(cached) > 0 {
						manageLabel = trf("ext.manage_tools_count_btn", len(cached))
					}
					if ui.Button(manageLabel).Outline().Small().Tooltip(tr("ext.manage_tools_tip")).Clicked() {
						v.openToolManager(id)
					}
					connLabel := tr("ext.reconnect_btn")
					isPreconnect := !v.snap.Runtime.Running && !isConnected
					if isPreconnect {
						connLabel = tr("ext.preconnect_btn")
					}
					connBtn := ui.Button(connLabel).Outline().Small()
					if isPreconnect {
						connBtn = connBtn.Tooltip(tr("ext.preconnect_tip"))
					}
					if connBtn.Clicked() {
						v.runAsync(func() func() {
							ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
							defer cancel()
							if err := v.ctrl.ReconnectUpstream(ctx, id); err != nil {
								v.ctrl.setError(trf("ext.reconnect_failed", err))
							} else {
								v.ctrl.setStatus(trf("ext.reconnected", id))
							}
							return nil
						})
					}
				}
				if ui.Button(tr("ext.edit_btn")).Outline().Small().Clicked() {
					v.loadUpstreamIntoForm(uCfg)
					v.upstreamFormModalOpen = true
				}
				if ui.Button(tr("common.delete")).DangerOutline().Small().Clicked() {
					id := uCfg.ID
					v.runAsync(func() func() {
						_ = v.ctrl.RemoveUpstream(id)
						return func() {
							delete(v.discoveredTools, id)
							if v.toolManagerUpID == id {
								v.toolManagerUpID = ""
							}
							if v.editingUpID == id {
								v.resetUpstreamForm()
								v.upstreamFormModalOpen = false
							}
						}
					})
				}
			})

			endpointSummary := uCfg.URL
			if uCfg.Transport == config.TransportStdio {
				endpointSummary = strings.TrimSpace(uCfg.Command + " " + formatCommandArgs(uCfg.Args))
			}
			if endpointSummary != "" {
				monoWrap(endpointSummary).FontSize(12).Muted()
			}

			// 静态配置摘要（超时/并发/出站鉴权）
			var cfgMeta []string
			if uCfg.Timeout != "" {
				cfgMeta = append(cfgMeta, "timeout="+uCfg.Timeout)
			}
			if uCfg.MaxConcurrency > 0 {
				cfgMeta = append(cfgMeta, fmt.Sprintf("concurrency=%d", uCfg.MaxConcurrency))
			}
			if uCfg.BearerTokenRef != "" {
				cfgMeta = append(cfgMeta, "bearer="+uCfg.BearerTokenRef)
			}
			if uCfg.OAuth != nil {
				cfgMeta = append(cfgMeta, "oauth="+uCfg.OAuth.ClientID)
			}
			if len(cfgMeta) > 0 {
				monoWrap(strings.Join(cfgMeta, "  |  ")).FontSize(11).Muted()
			}

			if hasRT && v.snap.Runtime.Upstreams[rtIdx].LastError != "" {
				wrapBody(trf("ext.last_err", v.snap.Runtime.Upstreams[rtIdx].LastError)).FontSize(12).Color(p.Theme.Danger)
			}

			// 紧凑截断预览已配置白名单/黑名单（超出上限折叠为 +N 按钮，避免卡片拉长）
			if len(uCfg.AllowTools) > 0 || len(uCfg.DenyTools) > 0 {
				ui.Flow().FillWidth().Gap(6).LineGap(6).Items(ui.Center).Children(func() {
					if len(uCfg.AllowTools) > 0 {
						ui.Text(tr("ext.allow_list_label")).FontSize(11).Muted()
						limit := min(len(uCfg.AllowTools), maxCardAllowPills)
						for _, tn := range uCfg.AllowTools[:limit] {
							toolName := tn
							if toolName == "*" {
								statusPill(p, pillWarning, tr("ext.wildcard_pill"), false)
								continue
							}
							acc := uCfg.ToolAccess[toolName]
							if acc == "" {
								if uCfg.DefaultToolAccess != "" {
									acc = uCfg.DefaultToolAccess
								} else {
									acc = "?"
								}
							}
							statusPill(p, pillSuccess, fmt.Sprintf("%s (%s)", toolName, acc), false)
						}
						if extra := len(uCfg.AllowTools) - limit; extra > 0 {
							if uCfg.Enabled {
								id := uCfg.ID
								if ui.Button(trf("ext.more_tools_pill", extra)).Ghost().XSmall().Clicked() {
									v.openToolManager(id)
								}
							} else {
								statusPill(p, pillNeutral, trf("ext.more_tools_pill", extra), false)
							}
						}
					}
					if len(uCfg.DenyTools) > 0 {
						ui.Text(tr("ext.deny_list_label")).FontSize(11).Muted()
						limit := min(len(uCfg.DenyTools), maxCardDenyPills)
						for _, dn := range uCfg.DenyTools[:limit] {
							statusPill(p, pillDanger, dn, false)
						}
						if extra := len(uCfg.DenyTools) - limit; extra > 0 {
							statusPill(p, pillNeutral, trf("ext.more_tools_pill", extra), false)
						}
					}
				})
			}
		})
	}
}

func (v *View) mutateAndRefreshUpstreamTools(upID string, mutate func() error) {
	v.runAsync(func() func() {
		if err := mutate(); err != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		list, err := v.ctrl.DiscoverUpstreamTools(ctx, upID)
		if err != nil {
			return nil
		}
		return func() { v.discoveredTools[upID] = list }
	})
}

func (v *View) approveAndRefreshTool(upID, toolName, access string) {
	v.mutateAndRefreshUpstreamTools(upID, func() error {
		return v.ctrl.ApproveUpstreamTool(upID, toolName, access)
	})
}

func (v *View) approveAllAndRefreshTools(upID string, tools []DiscoveredToolInfo, mode string) {
	v.mutateAndRefreshUpstreamTools(upID, func() error {
		_, err := v.ctrl.ApproveAllUpstreamTools(upID, tools, mode)
		return err
	})
}

func (v *View) revokeAndRefreshTool(upID, toolName string, addToDeny bool) {
	v.mutateAndRefreshUpstreamTools(upID, func() error {
		return v.ctrl.RevokeUpstreamTool(upID, toolName, addToDeny)
	})
}

func (v *View) revokeAllAndRefreshTools(upID string, tools []DiscoveredToolInfo) {
	v.mutateAndRefreshUpstreamTools(upID, func() error {
		_, err := v.ctrl.RevokeAllUpstreamTools(upID, tools)
		return err
	})
}

func (v *View) renderAudit(p paletteTokens, ds dirtySummary) {
	auditSub := tr("audit.desc_default")
	if fp := strings.TrimSpace(v.snap.AuditFilePath); fp != "" {
		auditSub = trf("audit.desc_file", filepath.ToSlash(fp))
	}
	pageHeader(tr("audit.title"), auditSub, func() {
		ui.Switch(&v.auditAutoRefresh, tr("audit.auto_refresh_sw"))
		if ui.Button(tr("audit.refresh_btn")).Outline().Small().Clicked() {
			v.runAsync(nil)
		}
	})

	// 1. 审计统计指标条
	stats := v.snap.AuditStats
	deniedColor := p.Theme.Foreground
	if stats.DeniedCount > 0 {
		deniedColor = p.Theme.Danger
	}
	dlpColor := p.Theme.Foreground
	if stats.DLPHits > 0 {
		dlpColor = p.Theme.Warning
	}
	threeColRow(12,
		func() {
			metricTile(p, tr("audit.metric_total"), fmt.Sprintf("%d", stats.TotalRequests), tr("audit.metric_total_sub"), p.Theme.Primary, true)
		},
		func() {
			metricTile(p, tr("audit.metric_denied"), fmt.Sprintf("%d", stats.DeniedCount), tr("audit.metric_denied_sub"), deniedColor, true)
		},
		func() {
			metricTile(p, tr("audit.metric_dlp"), fmt.Sprintf("%d", stats.DLPHits), tr("audit.metric_dlp_sub"), dlpColor, true)
		},
	)

	// 2. 审计输出配置面板 (audit.stderr / audit.file / default_query_limit)
	v.renderAuditConfigPanel(p, ds.AuditCfgDirty)

	// 3. 多维筛选与 JSONL 导出面板
	panel(p, func() {
		sectionHeaderRow(tr("audit.filter_title"), tr("audit.filter_desc"), func() {
			if ui.Button(tr("audit.export_btn")).Outline().Small().Tooltip(tr("audit.export_btn_tip")).Clicked() {
				v.exportAuditDialogAsync()
			}
		})
		ui.Grid(185).FillWidth().Gap(10).Children(func() {
			fieldGroup(tr("audit.filter_tool_label"), 0, func() {
				ui.TextField(&v.auditFilterTool, tr("audit.filter_tool_field"), "read_file").FillWidth()
			})
			fieldGroup(tr("audit.filter_src_label"), 0, func() {
				ui.TextField(&v.auditFilterSrc, tr("audit.filter_src_field"), "builtin / upstream:").FillWidth()
			})
			fieldGroup(tr("audit.filter_rule_label"), 0, func() {
				ui.TextField(&v.auditFilterRule, tr("audit.filter_rule_field"), "openai_key").FillWidth()
			})
			fieldGroup(tr("audit.filter_query_label"), 0, func() {
				ui.TextField(&v.auditFilterQuery, tr("audit.filter_query_field"), tr("audit.filter_query_placeholder")).FillWidth()
			})
		})

		ui.Flow().FillWidth().Gap(10).LineGap(8).Items(ui.Center).Children(func() {
			ui.Row().Gap(6).Items(ui.Center).Shrink(0).Children(func() {
				ui.Text(tr("audit.filter_outcome_label")).FontSize(12).Muted()
				ui.Select(&v.auditOutcomeStr, []string{
					"all",
					string(audit.OutcomeAllowed),
					string(audit.OutcomeDenied),
					string(audit.OutcomeError),
					string(audit.OutcomeCancelled),
				}, func(o string) string {
					switch o {
					case string(audit.OutcomeAllowed):
						return tr("audit.outcome_allowed")
					case string(audit.OutcomeDenied):
						return tr("audit.outcome_denied")
					case string(audit.OutcomeError):
						return tr("audit.outcome_error")
					case string(audit.OutcomeCancelled):
						return tr("audit.outcome_cancelled")
					default:
						return tr("audit.outcome_all")
					}
				}).Width(148)
			})

			ui.Row().Gap(6).Items(ui.Center).Shrink(0).Children(func() {
				ui.Text(tr("audit.filter_limit_label")).FontSize(12).Muted()
				prevLim := v.auditLimitChoice
				ui.Select(&v.auditLimitChoice, []string{"50", "100", "200", "500"}, func(s string) string {
					return trf("audit.filter_limit_opt", s)
				}).Width(124)
				if v.auditLimitChoice != prevLim {
					v.auditLimitValue()
					v.runAsync(nil)
				}
			})

			ui.Switch(&v.auditFilterDLPOnly, tr("audit.filter_dlp_only_sw"))

			if ui.Button(tr("audit.filter_apply_btn")).Small().Clicked() {
				v.applyAuditFilterAsync()
			}
			if ui.Button(tr("audit.filter_reset_btn")).Ghost().Small().Clicked() {
				v.auditFilterTool = ""
				v.auditFilterSrc = ""
				v.auditFilterRule = ""
				v.auditFilterQuery = ""
				v.auditFilterDLPOnly = false
				v.auditOutcomeStr = "all"
				v.applyAuditFilterAsync()
			}
			if v.auditAutoRefresh && v.snap.Runtime.Running {
				statusPill(p, pillSuccess, tr("audit.status_auto_refresh"), true)
			} else if !v.auditAutoRefresh {
				statusPill(p, pillNeutral, tr("audit.status_paused"), false)
			} else {
				statusPill(p, pillNeutral, tr("audit.status_stopped"), false)
			}
		})
	})

	// 4. 结构化审计事件表（全局 EllipsisTooltips 自动提供悬停完整文本 + 点击任意行打开悬浮详情检查器）
	panel(p, func() {
		sectionHeaderRow(tr("audit.table_title"), tr("audit.table_desc"), func() {
			statusPill(p, pillNeutral, trf("audit.table_count", len(v.snap.AuditEvents)), false)
		})

		if len(v.snap.AuditEvents) == 0 {
			ui.Column().FillWidth().PadY(22).Gap(6).Items(ui.Center).Children(func() {
				ui.Text(tr("audit.empty_title")).FontSize(14).Weight(gfx.WeightMedium)
				wrapBody(tr("audit.empty_desc")).FontSize(12).Muted()
			})
			return
		}

		// 表头
		ui.Row().FillWidth().PadX(6).PadY(4).Gap(10).Items(ui.Center).Children(func() {
			ui.Text(tr("audit.col_time")).FontSize(11).Weight(gfx.WeightMedium).Muted().Width(66).Shrink(0)
			ui.Text(tr("audit.col_outcome")).FontSize(11).Weight(gfx.WeightMedium).Muted().Width(74).Shrink(0)
			ui.Text(tr("audit.col_tool")).FontSize(11).Weight(gfx.WeightMedium).Muted().Width(170).Shrink(0)
			ui.Text(tr("audit.col_target")).FontSize(11).Weight(gfx.WeightMedium).Muted().Grow(1).Basis(0)
			ui.Text(tr("audit.col_detail")).FontSize(11).Weight(gfx.WeightMedium).Muted().Width(156).Shrink(0)
		})
		ui.Row().FillWidth().Height(1).Background(p.Hairline)

		for i, item := range v.snap.AuditEvents {
			ev := item
			if i > 0 {
				ui.Row().FillWidth().Height(1).Background(p.Hairline.WithAlpha(0.55))
			}
			tone := pillNeutral
			switch ev.Outcome {
			case audit.OutcomeAllowed:
				tone = pillSuccess
			case audit.OutcomeDenied:
				tone = pillDanger
			case audit.OutcomeError:
				tone = pillWarning
			}
			target := ev.TargetPath
			if ev.WorkspaceID != "" {
				if target != "" {
					target = ev.WorkspaceID + ":" + target
				} else {
					target = ev.WorkspaceID
				}
			}
			if ev.Command != "" {
				if target != "" {
					target = ev.Command + " @ " + target
				} else {
					target = ev.Command
				}
			}
			if target == "" {
				target = "-"
			}
			detail := ev.DenyReason
			if ev.Reason != "" {
				detail = ev.Reason
			}
			if ev.ExecutionResult == "nonzero_exit" && ev.ExitCode != nil {
				tone = pillWarning
				detail = trf("audit.exit_code", *ev.ExitCode)
			}
			if len(ev.DLPRules) > 0 {
				dlpTag := "dlp:" + strings.Join(ev.DLPRules, ",")
				if detail != "" {
					detail += " " + dlpTag
				} else {
					detail = dlpTag
				}
			}
			if detail == "" {
				detail = fmt.Sprintf("%dms", ev.DurationMS)
			}

			ui.KeyInt(i)
			row := ui.Row().FillWidth().PadX(6).PadY(6).Gap(10).Items(ui.Center).
				Radius(5).
				Hit(ui.ID(), trf("audit.row_hit", ev.Tool)).
				Hover(ui.Look{}.Background(p.RowHoverBg)).
				Children(func() {
					ui.Text(ev.Timestamp.Local().Format("15:04:05")).FontSize(11).Mono().Muted().Width(66).Shrink(0)
					ui.Row().Width(74).Shrink(0).Children(func() {
						statusPill(p, tone, string(ev.Outcome), false)
					})
					ui.Text(ev.Tool+" ("+ev.Source+")").FontSize(12).Mono().Width(170).Shrink(0).Ellipsis()
					ui.Text(target).FontSize(12).Mono().Muted().Grow(1).Basis(0).Ellipsis()
					ui.Text(detail).FontSize(11).Mono().Muted().Width(156).Shrink(0).Ellipsis()
				})
			if row.Clicked() {
				evCopy := ev
				v.selectedAuditEvent = &evCopy
			}
		}
	})
}

func (v *View) applyAuditFilterAsync() {
	tool := v.auditFilterTool
	src := v.auditFilterSrc
	rule := v.auditFilterRule
	outStr := v.auditOutcomeStr
	dlpOnly := v.auditFilterDLPOnly
	query := v.auditFilterQuery
	var outcome audit.Outcome
	if outStr != "all" {
		outcome = audit.Outcome(outStr)
	}
	v.runAsync(func() func() {
		v.ctrl.SetAuditFilter(tool, src, rule, outcome, dlpOnly, query)
		return nil
	})
}

func (v *View) exportAuditDialogAsync() {
	if !v.snap.Runtime.Running {
		v.runAsync(func() func() {
			_ = v.ctrl.ExportAuditJSONL("")
			return nil
		})
		return
	}
	tool := v.auditFilterTool
	src := v.auditFilterSrc
	rule := v.auditFilterRule
	outStr := v.auditOutcomeStr
	dlpOnly := v.auditFilterDLPOnly
	query := v.auditFilterQuery
	var outcome audit.Outcome
	if outStr != "all" {
		outcome = audit.Outcome(outStr)
	}
	dialogTitle := tr("audit.export_dialog")
	go func() {
		path, err := app.SaveFile(app.SaveFileOptions{
			Title:            dialogTitle,
			SuggestedName:    "audit-export.jsonl",
			DefaultExtension: "jsonl",
		})
		if err != nil || strings.TrimSpace(path) == "" {
			return
		}
		outPath := strings.TrimSpace(path)
		v.postUI(func() {
			v.runAsync(func() func() {
				v.ctrl.SetAuditFilter(tool, src, rule, outcome, dlpOnly, query)
				_ = v.ctrl.ExportAuditJSONL(outPath)
				return nil
			})
		})
	}()
}

func transportDisplayName(mode string) string {
	switch mode {
	case config.TransportStreamableHTTP:
		return "Streamable HTTP (/mcp)"
	case config.TransportHTTPDual:
		return tr("transport.http_dual")
	case config.TransportLegacySSE:
		return "Legacy SSE (/sse)"
	default:
		return mode
	}
}

// BuildWindowConfig 生成统一的自定义标题栏窗口配置（供桌面运行与无头截图验证共享）。
func BuildWindowConfig(view *View, invalidator *app.Invalidator, delivery *app.Delivery, onClose func(allow func())) app.Config {
	return app.Config{
		Title:          tr("app.name"),
		Icon:           app.WindowIcon{Size: 64, RGBA: makeAppIconRGBA(64)},
		Width:          windowDefaultWidth,
		Height:         windowDefaultHeight,
		MinWidth:       windowMinWidth,
		MinHeight:      windowMinHeight,
		WindowMode:     app.WindowCustomTitlebar,
		TitlebarHeight: titlebarHeight,
		ClearColor:     view.palette.ClearColor,
		WindowControls: func() app.WindowControlsStyle {
			return view.palette.WindowControls
		},
		WindowBorderColor: func() app.Color {
			return view.palette.WindowBorder
		},
		Invalidator:    invalidator,
		Delivery:       delivery,
		OnCloseRequest: onClose,
	}
}

// RunDesktop 启动完整的 Viva 桌面窗口（自定义标题栏）与托盘生命周期。
// 仅当成功创建托盘图标后，关闭窗口才隐藏继续服务；若返回 app.ErrNoStatusArea，则直接允许关闭退出。
func RunDesktop(ctrl *Controller) error {
	return app.RunApplication(func(application *app.Application) error {
		invalidator := new(app.Invalidator)
		winDelivery := new(app.Delivery)
		var win *app.Window
		stopPoll := make(chan struct{})
		var stopPollOnce sync.Once
		stopPolling := func() {
			stopPollOnce.Do(func() { close(stopPoll) })
		}

		view := NewView(ctrl, winDelivery, invalidator, func() {
			stopPolling()
			go func() {
				_ = ctrl.StopInstance()
				application.Quit()
			}()
		})

		icon := app.StatusIcon{Size: 32, RGBA: makeAppIconRGBA(32)}
		initSnap := ctrl.RuntimeSnapshot()
		initTip := buildTrayTooltip(initSnap, len(ctrl.ActiveSessions()))
		var statusItem *app.StatusItem
		var trayErr error
		var trayMenuWin *app.Window
		var trayHoverWin *app.Window

		refreshMainView := func() {
			nextSnap := ctrl.BuildViewSnapshot(view.auditLimitSafe())
			if statusItem != nil {
				statusItem.SetTooltip(buildTrayTooltip(nextSnap.Runtime, len(nextSnap.Sessions)))
			}
			winDelivery.Post(func() {
				view.snap = nextSnap
				invalidator.Invalidate()
			})
		}

		hoverPreviewBuilder := func() app.StatusPreview {
			// 右键菜单已打开时返回空配置，Viva 会跳过弹窗且不注销 hover 监听（避免回退到系统文本提示）。
			if trayMenuWin != nil {
				return app.StatusPreview{}
			}
			return buildTrayHoverPreview(
				ctrl,
				view.darkMode,
				func(w *app.Window) {
					trayHoverWin = w
				},
				func() {
					trayHoverWin = nil
				},
			)
		}

		statusItem, trayErr = application.AddStatusItem(app.StatusItemConfig{
			Tooltip: initTip,
			Icon:    icon,
			OnClick: func(click app.StatusClick) {
				if click.Button == gfx.PointerButtonSecondary {
					if trayHoverWin != nil {
						trayHoverWin.Close()
						trayHoverWin = nil
					}
					if click.PanelDismissed {
						return
					}
					if trayMenuWin != nil {
						trayMenuWin.Close()
						trayMenuWin = nil
						return
					}
					openedPanel, err := openTrayMenuPanel(
						application,
						click.Anchor,
						ctrl,
						view.darkMode,
						trayMenuActions{
							onShowWindow: func() {
								if win != nil {
									win.Show()
								}
							},
							onToggleService: func(currentlyRunning bool) {
								go func() {
									if currentlyRunning {
										_ = ctrl.StopInstance()
									} else {
										_ = ctrl.StartInstance()
									}
									refreshMainView()
								}()
							},
							onToggleTempRO: func(currentlyTempRO bool) {
								go func() {
									ctrl.SetTempReadOnly(!currentlyTempRO)
									refreshMainView()
								}()
							},
							onQuit: func() {
								stopPolling()
								go func() {
									_ = ctrl.StopInstance()
									application.Quit()
								}()
							},
						},
						func() {
							trayMenuWin = nil
						},
					)
					if err == nil {
						trayMenuWin = openedPanel
					}
					return
				}
				if trayHoverWin != nil {
					trayHoverWin.Close()
					trayHoverWin = nil
				}
				if win != nil {
					win.Show()
				}
			},
		})
		if trayErr == nil && statusItem != nil {
			statusItem.SetHoverPreview(hoverPreviewBuilder)
		}
		ctrl.mu.Lock()
		if trayErr == nil && statusItem != nil {
			ctrl.TrayAvailable = true
		} else if errors.Is(trayErr, app.ErrNoStatusArea) {
			ctrl.TrayAvailable = false
		}
		ctrl.mu.Unlock()
		view.snap = ctrl.BuildViewSnapshot(view.auditLimitSafe())

		cfg := BuildWindowConfig(view, invalidator, winDelivery, func(allow func()) {
			if ctrl.ShouldHideOnWindowClose() && win != nil {
				win.Hide()
				return
			}
			stopPolling()
			go func() {
				_ = ctrl.StopInstance()
				winDelivery.Post(func() {
					allow()
					application.Quit()
				})
			}()
		})

		opened, err := desktop.OpenWindow(application, cfg, view.PageConfig())
		if err != nil {
			stopPolling()
			if statusItem != nil {
				statusItem.Remove()
			}
			return err
		}
		win = opened
		ctrl.bindWindowActivate(func() {
			winDelivery.Post(func() {
				if trayHoverWin != nil {
					trayHoverWin.Close()
					trayHoverWin = nil
				}
				if trayMenuWin != nil {
					trayMenuWin.Close()
					trayMenuWin = nil
				}
				if win != nil {
					win.Show()
				}
				bringCurrentProcessWindowToFront()
				invalidator.Invalidate()
			})
		})
		// 启动后在后台静默检查一次更新（可通过 ui.check_updates: false 关闭）：发现新版本仅在标题栏显示胶囊，不主动弹出浏览器；最新或离线/异常完全静默
		if ctrl.CheckUpdatesEnabled() {
			winDelivery.Post(func() {
				view.checkForUpdatesAsync(true)
			})
		}
		ctrl.SetApprovalNotify(func(hasNew bool) {
			go func() {
				nextSnap := ctrl.BuildViewSnapshot(view.auditLimitSafe())
				winDelivery.Post(func() {
					if !view.auditAutoRefresh {
						nextSnap.AuditEvents = view.snap.AuditEvents
					}
					view.snap = nextSnap
					if hasNew {
						view.approvalMinimized = false
						if win != nil {
							win.Show()
						}
					}
					invalidator.Invalidate()
				})
			}()
		})
		ctrl.SetApprovalPromptHandler(func(ctx context.Context, prompt command.ApprovalPrompt) {
			notifyApprovalIfUnfocused(ctx, prompt, func(scope command.ApprovalScope) {
				ctrl.ResolveApproval(prompt.ID, scope)
			}, func() {
				winDelivery.Post(func() {
					view.approvalMinimized = false
					if win != nil {
						win.Show()
					}
					invalidator.Invalidate()
				})
			})
		})
		go func() {
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			lastTooltip := initTip
			for {
				select {
				case <-stopPoll:
					return
				case <-ticker.C:
					rtSnap := ctrl.RuntimeSnapshot()
					if !rtSnap.Running && !rtSnap.Stopping {
						if statusItem != nil {
							tip := buildTrayTooltip(rtSnap, 0)
							if tip != lastTooltip {
								statusItem.SetTooltip(tip)
								lastTooltip = tip
							}
						}
						continue
					}
					nextSnap := ctrl.BuildViewSnapshot(view.auditLimitSafe())
					if statusItem != nil {
						tip := buildTrayTooltip(nextSnap.Runtime, len(nextSnap.Sessions))
						if tip != lastTooltip {
							statusItem.SetTooltip(tip)
							lastTooltip = tip
						}
					}
					winDelivery.Post(func() {
						if !view.auditAutoRefresh {
							nextSnap.AuditEvents = view.snap.AuditEvents
						}
						view.snap = nextSnap
						invalidator.Invalidate()
					})
				}
			}
		}()
		return nil
	})
}

func uptimeSince(startedAt time.Time) time.Duration {
	if startedAt.IsZero() {
		return 0
	}
	if d := time.Since(startedAt); d > 0 {
		return d
	}
	return 0
}

func formatUptime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	totalSec := int64(d.Seconds())
	days := totalSec / 86400
	rem := totalSec % 86400
	hours := rem / 3600
	mins := (rem % 3600) / 60
	secs := rem % 60
	if days > 0 {
		return trf("common.uptime_days", days, hours, mins, secs)
	}
	return fmt.Sprintf("%02d:%02d:%02d", hours, mins, secs)
}

func buildTrayTooltip(snap runtime.StateSnapshot, sessionCount int) string {
	if !snap.Running {
		return tr("tray.tooltip.stopped")
	}
	key := "tray.tooltip.running"
	if snap.EffectiveReadOnly {
		key = "tray.tooltip.running_ro"
	}
	return trf(key, formatUptime(uptimeSince(snap.StartedAt)), sessionCount, snap.InFlight)
}
