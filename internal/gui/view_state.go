package gui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

type toastKind uint8

const (
	toastUnset toastKind = iota
	toastInfo
	toastSuccess
	toastWarning
	toastError
)

const toastAutoDismissAfter = 4500 * time.Millisecond

type uiToast struct {
	ID        uint64
	Kind      toastKind
	Title     string
	Message   string
	CreatedAt time.Time
	Sticky    bool
}

// pushToast 追加一条悬浮通知；连续重复消息仅刷新计时，错误类默认常驻直到手动关闭。
func (v *View) pushToast(kind toastKind, title, msg string, sticky bool) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	now := time.Now()
	for i := range v.toasts {
		if v.toasts[i].Kind == kind && v.toasts[i].Message == msg {
			v.toasts[i].Title = title
			v.toasts[i].CreatedAt = now
			v.toasts[i].Sticky = sticky
			return
		}
	}
	v.nextToastID++
	v.toasts = append(v.toasts, uiToast{
		ID:        v.nextToastID,
		Kind:      kind,
		Title:     title,
		Message:   msg,
		CreatedAt: now,
		Sticky:    sticky,
	})
	if len(v.toasts) > 6 {
		v.toasts = v.toasts[len(v.toasts)-6:]
	}
}

func (v *View) dismissToast(id uint64) {
	out := v.toasts[:0]
	for _, t := range v.toasts {
		if t.ID != id {
			out = append(out, t)
		}
	}
	v.toasts = out
}

// syncNoticeToasts 将控制器最新产生的一次状态或错误通知同步进入悬浮 Toast 队列。
func (v *View) syncNoticeToasts() {
	if v.snap.NoticeSeq == 0 || v.snap.NoticeSeq == v.toastSeenSeq {
		return
	}
	v.toastSeenSeq = v.snap.NoticeSeq
	if errMsg := strings.TrimSpace(v.snap.ErrorNotice); errMsg != "" {
		v.pushToast(toastError, tr("toast.error"), errMsg, true)
		return
	}
	if statusMsg := strings.TrimSpace(v.snap.StatusNotice); statusMsg != "" {
		kind := v.snap.NoticeKind
		if kind == 0 {
			kind = toastSuccess
		}
		titleKey := v.snap.NoticeTitleKey
		if titleKey == "" {
			titleKey = "toast.updated"
		}
		v.pushToast(kind, tr(titleKey), statusMsg, false)
	}
}

// pruneExpiredToasts 清理过期非错误 Toast，并返回距离下一条过期的剩余时间（0 表示无需定时重绘）。
func (v *View) pruneExpiredToasts() time.Duration {
	if len(v.toasts) == 0 {
		return 0
	}
	now := time.Now()
	var nextDue time.Duration
	kept := v.toasts[:0]
	for _, t := range v.toasts {
		if t.Sticky {
			kept = append(kept, t)
			continue
		}
		rem := toastAutoDismissAfter - now.Sub(t.CreatedAt)
		if rem <= 0 {
			continue
		}
		kept = append(kept, t)
		if nextDue == 0 || rem < nextDue {
			nextDue = rem
		}
	}
	v.toasts = kept
	return nextDue
}

// dirtySummary 统一汇总「草稿相对磁盘的差异」与「表单输入框相对草稿的未提交编辑」，
// 杜绝用户修改了输入框却仍显示“已保存”或点保存漏掉表单编辑的断层体验。
type dirtySummary struct {
	HasUnsaved      bool
	HasFormEdits    bool
	NeedsRestart    bool
	Sections        []string
	DirtyTabs       map[Tab]bool
	SectionDirty    map[string]bool
	ProtocolDirty   bool
	TLSDirty        bool
	OAuthDirty      bool
	BearerDirty     bool
	GlobalBLDirty   bool
	ExecRulesDirty  bool
	WSEditDirty     bool
	AuditCfgDirty   bool
	BudgetsDirty    bool
	SkillsDirty     bool
}

func (v *View) computeDirtyState() dirtySummary {
	ds := dirtySummary{
		DirtyTabs:    make(map[Tab]bool),
		SectionDirty: make(map[string]bool),
	}
	seenSec := make(map[string]struct{})
	addSec := func(sec string, tab Tab) {
		ds.SectionDirty[sec] = true
		ds.DirtyTabs[tab] = true
		if _, ok := seenSec[sec]; !ok {
			seenSec[sec] = struct{}{}
			ds.Sections = append(ds.Sections, sec)
		}
	}

	// 1. 纳入草稿相对已保存配置的差异（来自开关切换、列表增删等）
	for _, sec := range v.snap.ChangedSections {
		switch sec {
		case SectionWorkspaces:
			addSec(SectionWorkspaces, TabWorkspaces)
		case SectionExec:
			addSec(SectionExec, TabWorkspaces)
		case SectionGlobalPolicy:
			addSec(SectionGlobalPolicy, TabOverview)
		case SectionAuth:
			addSec(SectionAuth, TabAuth)
		case SectionPrivacy:
			addSec(SectionPrivacy, TabPrivacy)
		case SectionExternal:
			addSec(SectionExternal, TabExternal)
		case SectionSkills:
			addSec(SectionSkills, TabSkills)
		case SectionAudit:
			addSec(SectionAudit, TabAudit)
		case SectionBudgets:
			addSec(SectionBudgets, TabAdvanced)
		default:
			addSec(sec, TabOverview)
		}
	}

	// 2. 实时检查各个表单输入框相对快照的未提交编辑
	if strings.TrimSpace(v.listenInput) != strings.TrimSpace(v.snap.ListenAddr) ||
		strings.TrimSpace(v.transportChoice) != strings.TrimSpace(v.snap.Transport) ||
		strings.TrimSpace(v.minProtoChoice) != strings.TrimSpace(v.snap.MinProtocolVersion) ||
		v.statelessHTTP != v.snap.StatelessHTTP ||
		v.jsonResponse != v.snap.JSONResponse ||
		strings.TrimSpace(v.publicURLInput) != strings.TrimSpace(v.snap.PublicURL) ||
		!slices.Equal(v.allowedHosts.Effective(true), cleanStringSlice(v.snap.AllowedHosts)) ||
		!slices.Equal(v.allowedOrigins.Effective(true), cleanStringSlice(v.snap.AllowedOrigins)) {
		ds.ProtocolDirty = true
		ds.HasFormEdits = true
		addSec(SectionProtocol, TabAuth)
	}

	if strings.TrimSpace(v.tlsCertInput) != strings.TrimSpace(v.snap.TLSCertFile) ||
		strings.TrimSpace(v.tlsKeyInput) != strings.TrimSpace(v.snap.TLSKeyFile) {
		ds.TLSDirty = true
		ds.HasFormEdits = true
		addSec(SectionTLS, TabAuth)
	}

	if v.isOAuthFormDirty() {
		ds.OAuthDirty = true
		ds.HasFormEdits = true
		addSec(SectionOAuth, TabAuth)
	}

	if strings.TrimSpace(v.bearerRefInput) != strings.TrimSpace(v.snap.BearerTokenRef) ||
		v.allowLocalNoAuth != v.snap.AllowLocalNoAuth {
		ds.BearerDirty = true
		ds.HasFormEdits = true
		addSec(SectionBearer, TabAuth)
	}

	if !slices.Equal(v.globalExtraBL.Effective(true), cleanStringSlice(v.snap.GlobalExtraBlacklist)) {
		ds.GlobalBLDirty = true
		ds.HasFormEdits = true
		addSec(SectionGlobalBL, TabWorkspaces)
	}

	if !slices.Equal(v.execToolDirs.Effective(false), cleanStringSlice(v.snap.Exec.ToolDirs)) ||
		!slices.Equal(v.execAllow.Effective(true), cleanStringSlice(v.snap.Exec.Allow)) ||
		!slices.Equal(v.execAsk.Effective(true), cleanStringSlice(v.snap.Exec.Ask)) ||
		!slices.Equal(v.execDeny.Effective(true), cleanStringSlice(v.snap.Exec.Deny)) {
		ds.ExecRulesDirty = true
		ds.HasFormEdits = true
		addSec(SectionExec, TabWorkspaces)
	}

	if v.isEditingWorkspaceDirty() {
		ds.WSEditDirty = true
		ds.HasFormEdits = true
		addSec(SectionWorkspaces, TabWorkspaces)
	}

	if v.auditStderrSwitch != v.snap.AuditCfg.Stderr ||
		strings.TrimSpace(v.auditFileInput) != strings.TrimSpace(v.snap.AuditCfg.File) ||
		strings.TrimSpace(v.auditQueryLimitInput) != strconv.Itoa(v.snap.AuditCfg.DefaultQueryLimit) {
		ds.AuditCfgDirty = true
		ds.HasFormEdits = true
		addSec(SectionAudit, TabAudit)
	}

	if v.isBudgetsFormDirty() {
		ds.BudgetsDirty = true
		ds.HasFormEdits = true
		addSec(SectionBudgets, TabAdvanced)
	}

	if v.isSkillsFormDirty() {
		ds.SkillsDirty = true
		ds.HasFormEdits = true
		addSec(SectionSkills, TabSkills)
	}

	ds.HasUnsaved = v.snap.HasUnsavedChanges || ds.HasFormEdits
	ds.NeedsRestart = v.snap.Runtime.Running && (v.snap.PendingRestart || ds.HasFormEdits)
	return ds
}

func (v *View) isOAuthFormDirty() bool {
	snapOAuth := v.snap.OAuth
	snapMode := snapOAuth.Mode
	if snapMode == "" {
		snapMode = config.OAuthModeBuiltin
	}
	if v.oauthEnabled != snapOAuth.Enabled {
		return true
	}
	if strings.TrimSpace(v.oauthModeChoice) != snapMode {
		return true
	}
	if v.oauthAllowDCR != snapOAuth.DynamicRegistrationEnabled() ||
		v.oauthAllowCIMD != snapOAuth.ClientMetadataDocEnabled() {
		return true
	}
	snapAllowWrite, snapAllowExec, snapExtraScopes := extractOAuthScopeFlags(snapOAuth.ScopesSupported)
	if v.oauthAllowWrite != snapAllowWrite || v.oauthAllowExec != snapAllowExec {
		return true
	}
	if !slices.Equal(v.oauthCustomScopes.Effective(true), snapExtraScopes) {
		return true
	}
	snapReq := snapOAuth.RequiredScopes
	if len(snapReq) == 0 {
		snapReq = []string{"mcp:read"}
	}
	if !slices.Equal(v.oauthRequiredScopes.Effective(true), cleanStringSlice(snapReq)) {
		return true
	}
	if strings.TrimSpace(v.oauthResourceURLInput) != strings.TrimSpace(snapOAuth.ResourceURL) ||
		strings.TrimSpace(v.oauthIssuerInput) != strings.TrimSpace(snapOAuth.Issuer) ||
		strings.TrimSpace(v.oauthExpectedAudInput) != strings.TrimSpace(snapOAuth.ExpectedAudience) ||
		strings.TrimSpace(v.oauthAccessTTLInput) != strings.TrimSpace(snapOAuth.AccessTokenTTL) ||
		strings.TrimSpace(v.oauthRefreshTTLInput) != strings.TrimSpace(snapOAuth.RefreshTokenTTL) ||
		strings.TrimSpace(v.oauthClockSkewInput) != strings.TrimSpace(snapOAuth.ClockSkew) {
		return true
	}
	if v.oauthModeChoice == config.OAuthModeExternal {
		snapSrvs := cleanStringSlice(snapOAuth.AuthorizationServers)
		if len(snapSrvs) == 0 && strings.TrimSpace(snapOAuth.Issuer) != "" {
			snapSrvs = []string{strings.TrimSpace(snapOAuth.Issuer)}
		}
		if !slices.Equal(v.oauthAuthServers.Effective(true), snapSrvs) ||
			strings.TrimSpace(v.oauthJWKSInput) != strings.TrimSpace(snapOAuth.JWKSURL) ||
			strings.TrimSpace(v.oauthIntrospectURLInput) != strings.TrimSpace(snapOAuth.IntrospectionEndpoint) ||
			strings.TrimSpace(v.oauthIntrospectClientID) != strings.TrimSpace(snapOAuth.IntrospectionClientID) ||
			strings.TrimSpace(v.oauthIntrospectSecretRef) != strings.TrimSpace(snapOAuth.IntrospectionClientSecretRef) {
			return true
		}
	}
	return false
}

func (v *View) isEditingWorkspaceDirty() bool {
	if v.editingWSID == "" {
		return false
	}
	for _, w := range v.snap.Workspaces {
		if w.ID == v.editingWSID {
			if strings.TrimSpace(v.editWSName) != strings.TrimSpace(w.Name) ||
				strings.TrimSpace(v.editWSPath) != strings.TrimSpace(w.Path) ||
				strings.TrimSpace(v.editWSExecMode) != strings.TrimSpace(w.ExecMode) ||
				!slices.Equal(v.editWSBlacklist.Effective(true), cleanStringSlice(w.ExtraBlacklist)) ||
				!slices.Equal(v.editWSExecAllow.Effective(true), cleanStringSlice(w.ExecAllow)) ||
				!slices.Equal(v.editWSExecAsk.Effective(true), cleanStringSlice(w.ExecAsk)) ||
				!slices.Equal(v.editWSExecDeny.Effective(true), cleanStringSlice(w.ExecDeny)) {
				return true
			}
			return false
		}
	}
	return false
}

func (v *View) isBudgetsFormDirty() bool {
	return strings.TrimSpace(v.budgetMaxFileBytes) != strconv.FormatInt(v.snap.SecurityMaxFileBytes, 10) ||
		strings.TrimSpace(v.budgetImgMaxSource) != strconv.FormatInt(v.snap.Media.MaxSourceBytes, 10) ||
		strings.TrimSpace(v.budgetImgMaxPixels) != strconv.FormatInt(v.snap.Media.MaxPixels, 10) ||
		strings.TrimSpace(v.budgetImgDefDim) != strconv.Itoa(v.snap.Media.DefaultMaxDimension) ||
		strings.TrimSpace(v.budgetImgMaxOut) != strconv.FormatInt(v.snap.Media.MaxOutputBytes, 10) ||
		strings.TrimSpace(v.budgetExecDefTimeout) != strconv.Itoa(v.snap.Exec.DefaultTimeoutSec) ||
		strings.TrimSpace(v.budgetExecMaxTimeout) != strconv.Itoa(v.snap.Exec.MaxTimeoutSec) ||
		strings.TrimSpace(v.budgetExecMaxConc) != strconv.Itoa(v.snap.Exec.MaxConcurrent) ||
		strings.TrimSpace(v.budgetExecMaxPending) != strconv.Itoa(v.snap.Exec.MaxPendingApprovals) ||
		strings.TrimSpace(v.budgetExecApprovalTO) != strconv.Itoa(v.snap.Exec.ApprovalTimeoutSec) ||
		strings.TrimSpace(v.budgetExecMaxOut) != strconv.Itoa(v.snap.Exec.MaxOutputBytes)
}

func (v *View) isSkillsFormDirty() bool {
	sk := v.snap.SkillsCfg
	maxBytes := sk.MaxSkillBytes
	if maxBytes <= 0 {
		maxBytes = config.DefaultMaxSkillBytes
	}
	maxDesc := sk.MaxDescriptionBytes
	if maxDesc <= 0 {
		maxDesc = config.DefaultSkillDescMaxBytes
	}
	return v.skillsEnabled != sk.IsEnabled() ||
		v.skillsAllowWorkspace != sk.AllowWorkspace ||
		strings.TrimSpace(v.skillsGlobalDirInput) != strings.TrimSpace(sk.GlobalDir) ||
		strings.TrimSpace(v.skillsMaxBytesInput) != strconv.FormatInt(maxBytes, 10) ||
		strings.TrimSpace(v.skillsMaxDescBytesInput) != strconv.Itoa(maxDesc)
}

func extractOAuthScopeFlags(scopes []string) (allowWrite, allowExec bool, custom []string) {
	if len(scopes) == 0 {
		return true, false, nil
	}
	for _, sc := range scopes {
		s := strings.TrimSpace(sc)
		switch s {
		case "", "mcp:read":
		case "mcp:write":
			allowWrite = true
		case "mcp:exec":
			allowExec = true
		default:
			if !slices.Contains(custom, s) {
				custom = append(custom, s)
			}
		}
	}
	return allowWrite, allowExec, custom
}

// formPatch 在 UI 线程一次性捕获全部表单快照，交由后台 goroutine 原子校验、合并并保存。
type formPatch struct {
	protocolDirty  bool
	tlsDirty       bool
	oauthDirty     bool
	bearerDirty    bool
	globalBLDirty  bool
	execRulesDirty bool
	wsEditDirty    bool
	auditCfgDirty  bool
	budgetsDirty   bool
	skillsDirty    bool

	// Protocol / HTTP
	listen         string
	transport      string
	minProto       string
	statelessHTTP  bool
	jsonResponse   bool
	publicURL      string
	allowedHosts   []string
	allowedOrigins []string

	// TLS
	tlsCert string
	tlsKey  string

	// Bearer
	bearerRef        string
	allowLocalNoAuth bool

	// OAuth
	oauthEnabled             bool
	oauthMode                string
	oauthAllowDCR            bool
	oauthAllowCIMD           bool
	oauthAllowWrite          bool
	oauthAllowExec           bool
	oauthCustomScopes        []string
	oauthRequiredScopes      []string
	oauthResourceURL         string
	oauthIssuer              string
	oauthExpectedAud         string
	oauthAccessTTL           string
	oauthRefreshTTL          string
	oauthClockSkew           string
	oauthAuthServers         []string
	oauthJWKS                string
	oauthIntrospectURL       string
	oauthIntrospectClientID  string
	oauthIntrospectSecretRef string

	// Global blacklist & exec rules
	globalBL     []string
	execToolDirs []string
	execAllow    []string
	execAsk      []string
	execDeny     []string

	// Expanded workspace editor
	wsID        string
	wsName      string
	wsPath      string
	wsBlacklist []string
	wsExecMode  string
	wsExecAllow []string
	wsExecAsk   []string
	wsExecDeny  []string

	// Audit config
	auditStderr     bool
	auditFile       string
	auditQueryLimit string

	// Budgets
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

	// Skills
	skillsEnabled        bool
	skillsAllowWorkspace bool
	skillsGlobalDir      string
	skillsMaxBytes       string
	skillsMaxDescBytes   string
}

func (v *View) captureFormPatch(ds dirtySummary) formPatch {
	return formPatch{
		protocolDirty:  ds.ProtocolDirty,
		tlsDirty:       ds.TLSDirty,
		oauthDirty:     ds.OAuthDirty,
		bearerDirty:    ds.BearerDirty,
		globalBLDirty:  ds.GlobalBLDirty,
		execRulesDirty: ds.ExecRulesDirty,
		wsEditDirty:    ds.WSEditDirty,
		auditCfgDirty:  ds.AuditCfgDirty,
		budgetsDirty:   ds.BudgetsDirty,
		skillsDirty:    ds.SkillsDirty,

		listen:         strings.TrimSpace(v.listenInput),
		transport:      strings.TrimSpace(v.transportChoice),
		minProto:       strings.TrimSpace(v.minProtoChoice),
		statelessHTTP:  v.statelessHTTP,
		jsonResponse:   v.jsonResponse,
		publicURL:      strings.TrimSpace(v.publicURLInput),
		allowedHosts:   v.allowedHosts.Effective(true),
		allowedOrigins: v.allowedOrigins.Effective(true),

		tlsCert: strings.TrimSpace(v.tlsCertInput),
		tlsKey:  strings.TrimSpace(v.tlsKeyInput),

		bearerRef:        strings.TrimSpace(v.bearerRefInput),
		allowLocalNoAuth: v.allowLocalNoAuth,

		oauthEnabled:             v.oauthEnabled,
		oauthMode:                strings.TrimSpace(v.oauthModeChoice),
		oauthAllowDCR:            v.oauthAllowDCR,
		oauthAllowCIMD:           v.oauthAllowCIMD,
		oauthAllowWrite:          v.oauthAllowWrite,
		oauthAllowExec:           v.oauthAllowExec,
		oauthCustomScopes:        v.oauthCustomScopes.Effective(true),
		oauthRequiredScopes:      v.oauthRequiredScopes.Effective(true),
		oauthResourceURL:         strings.TrimSpace(v.oauthResourceURLInput),
		oauthIssuer:              strings.TrimSpace(v.oauthIssuerInput),
		oauthExpectedAud:         strings.TrimSpace(v.oauthExpectedAudInput),
		oauthAccessTTL:           strings.TrimSpace(v.oauthAccessTTLInput),
		oauthRefreshTTL:          strings.TrimSpace(v.oauthRefreshTTLInput),
		oauthClockSkew:           strings.TrimSpace(v.oauthClockSkewInput),
		oauthAuthServers:         v.oauthAuthServers.Effective(true),
		oauthJWKS:                strings.TrimSpace(v.oauthJWKSInput),
		oauthIntrospectURL:       strings.TrimSpace(v.oauthIntrospectURLInput),
		oauthIntrospectClientID:  strings.TrimSpace(v.oauthIntrospectClientID),
		oauthIntrospectSecretRef: strings.TrimSpace(v.oauthIntrospectSecretRef),

		globalBL:     v.globalExtraBL.Effective(true),
		execToolDirs: v.execToolDirs.Effective(false),
		execAllow:    v.execAllow.Effective(true),
		execAsk:      v.execAsk.Effective(true),
		execDeny:     v.execDeny.Effective(true),

		wsID:        v.editingWSID,
		wsName:      strings.TrimSpace(v.editWSName),
		wsPath:      strings.TrimSpace(v.editWSPath),
		wsBlacklist: v.editWSBlacklist.Effective(true),
		wsExecMode:  strings.TrimSpace(v.editWSExecMode),
		wsExecAllow: v.editWSExecAllow.Effective(true),
		wsExecAsk:   v.editWSExecAsk.Effective(true),
		wsExecDeny:  v.editWSExecDeny.Effective(true),

		auditStderr:     v.auditStderrSwitch,
		auditFile:       strings.TrimSpace(v.auditFileInput),
		auditQueryLimit: strings.TrimSpace(v.auditQueryLimitInput),

		budgetMaxFileBytes:   strings.TrimSpace(v.budgetMaxFileBytes),
		budgetImgMaxSource:   strings.TrimSpace(v.budgetImgMaxSource),
		budgetImgMaxPixels:   strings.TrimSpace(v.budgetImgMaxPixels),
		budgetImgDefDim:      strings.TrimSpace(v.budgetImgDefDim),
		budgetImgMaxOut:      strings.TrimSpace(v.budgetImgMaxOut),
		budgetExecDefTimeout: strings.TrimSpace(v.budgetExecDefTimeout),
		budgetExecMaxTimeout: strings.TrimSpace(v.budgetExecMaxTimeout),
		budgetExecMaxConc:    strings.TrimSpace(v.budgetExecMaxConc),
		budgetExecMaxPending: strings.TrimSpace(v.budgetExecMaxPending),
		budgetExecApprovalTO: strings.TrimSpace(v.budgetExecApprovalTO),
		budgetExecMaxOut:     strings.TrimSpace(v.budgetExecMaxOut),

		skillsEnabled:        v.skillsEnabled,
		skillsAllowWorkspace: v.skillsAllowWorkspace,
		skillsGlobalDir:      strings.TrimSpace(v.skillsGlobalDirInput),
		skillsMaxBytes:       strings.TrimSpace(v.skillsMaxBytesInput),
		skillsMaxDescBytes:   strings.TrimSpace(v.skillsMaxDescBytesInput),
	}
}

func (p formPatch) hasAny() bool {
	return p.protocolDirty || p.tlsDirty || p.oauthDirty || p.bearerDirty ||
		p.globalBLDirty || p.execRulesDirty || p.wsEditDirty || p.auditCfgDirty || p.budgetsDirty || p.skillsDirty
}

func (p formPatch) applyTo(cfg *config.Config) error {
	if p.protocolDirty {
		if p.listen == "" {
			return fmt.Errorf("%s", tr("err.listen_required"))
		}
		cfg.Server.Listen = p.listen
		if p.transport != "" {
			cfg.Server.Transport = p.transport
		}
		if p.minProto != "" {
			cfg.Server.MinProtocolVersion = p.minProto
		}
		cfg.Server.StatelessHTTP = p.statelessHTTP
		cfg.Server.JSONResponse = p.jsonResponse
		cfg.Server.HTTPSecurity.PublicURL = p.publicURL
		cfg.Server.HTTPSecurity.AllowedHosts = append([]string(nil), p.allowedHosts...)
		cfg.Server.HTTPSecurity.AllowedOrigins = append([]string(nil), p.allowedOrigins...)
	}

	if p.tlsDirty {
		cfg.Server.HTTPSecurity.TLSCertFile = p.tlsCert
		cfg.Server.HTTPSecurity.TLSKeyFile = p.tlsKey
	}

	if p.bearerDirty {
		cfg.Server.Auth.BearerTokenRef = p.bearerRef
		cfg.Server.Auth.AllowLocalNoAuth = p.allowLocalNoAuth
	}

	if p.oauthDirty {
		oc := cfg.Server.Auth.OAuth
		oc.Enabled = p.oauthEnabled
		if p.oauthMode != "" {
			oc.Mode = p.oauthMode
		} else {
			oc.Mode = config.OAuthModeBuiltin
		}
		dcr, cimd := p.oauthAllowDCR, p.oauthAllowCIMD
		oc.AllowDynamicRegistration = &dcr
		oc.AllowClientMetadataDoc = &cimd

		supported := []string{"mcp:read"}
		if p.oauthAllowWrite {
			supported = append(supported, "mcp:write")
		}
		if p.oauthAllowExec {
			supported = append(supported, "mcp:exec")
		}
		for _, sc := range p.oauthCustomScopes {
			if sc != "" && !slices.Contains(supported, sc) {
				supported = append(supported, sc)
			}
		}
		reqScopes := make([]string, 0, len(p.oauthRequiredScopes))
		for _, sc := range p.oauthRequiredScopes {
			if (!p.oauthAllowWrite && sc == "mcp:write") || (!p.oauthAllowExec && sc == "mcp:exec") {
				continue
			}
			if !slices.Contains(reqScopes, sc) {
				reqScopes = append(reqScopes, sc)
			}
		}
		if len(reqScopes) == 0 {
			reqScopes = []string{"mcp:read"}
		}
		for _, sc := range reqScopes {
			if !slices.Contains(supported, sc) {
				supported = append(supported, sc)
			}
		}
		oc.ScopesSupported = supported
		oc.RequiredScopes = reqScopes
		oc.ResourceURL = p.oauthResourceURL
		oc.Issuer = p.oauthIssuer
		oc.ExpectedAudience = p.oauthExpectedAud
		oc.AccessTokenTTL = p.oauthAccessTTL
		oc.RefreshTokenTTL = p.oauthRefreshTTL
		oc.ClockSkew = p.oauthClockSkew
		if oc.Mode == config.OAuthModeExternal {
			oc.AuthorizationServers = append([]string(nil), p.oauthAuthServers...)
			oc.JWKSURL = p.oauthJWKS
			oc.IntrospectionEndpoint = p.oauthIntrospectURL
			oc.IntrospectionClientID = p.oauthIntrospectClientID
			oc.IntrospectionClientSecretRef = p.oauthIntrospectSecretRef
		}
		cfg.Server.Auth.OAuth = oc
	}

	if p.globalBLDirty {
		cfg.Security.Blacklist.ExtraPatterns = cleanStringSlice(p.globalBL)
	}

	if p.execRulesDirty {
		cfg.Exec.ToolDirs = cleanStringSlice(p.execToolDirs)
		cfg.Exec.Allow = cleanStringSlice(p.execAllow)
		cfg.Exec.Ask = cleanStringSlice(p.execAsk)
		cfg.Exec.Deny = cleanStringSlice(p.execDeny)
	}

	if p.wsEditDirty && p.wsID != "" {
		for i := range cfg.Workspaces {
			if cfg.Workspaces[i].ID == p.wsID {
				if p.wsName != "" {
					cfg.Workspaces[i].Name = p.wsName
				} else {
					cfg.Workspaces[i].Name = p.wsID
				}
				if p.wsPath != "" {
					cfg.Workspaces[i].Path = p.wsPath
				}
				cfg.Workspaces[i].ExtraBlacklist = cleanStringSlice(p.wsBlacklist)
				cfg.Workspaces[i].ExecMode = p.wsExecMode
				cfg.Workspaces[i].ExecAllow = cleanStringSlice(p.wsExecAllow)
				cfg.Workspaces[i].ExecAsk = cleanStringSlice(p.wsExecAsk)
				cfg.Workspaces[i].ExecDeny = cleanStringSlice(p.wsExecDeny)
				break
			}
		}
	}

	if p.auditCfgDirty {
		queryLimit, err := parseIntField(tr("field.audit.query_limit"), p.auditQueryLimit)
		if err != nil {
			return err
		}
		cfg.Audit.Stderr = p.auditStderr
		cfg.Audit.File = p.auditFile
		cfg.Audit.DefaultQueryLimit = queryLimit
	}

	if p.budgetsDirty {
		maxFile, err := parseInt64Field(tr("field.budget.max_file_bytes"), p.budgetMaxFileBytes)
		if err != nil {
			return err
		}
		imgSrc, err := parseInt64Field(tr("field.budget.img_max_source"), p.budgetImgMaxSource)
		if err != nil {
			return err
		}
		imgPx, err := parseInt64Field(tr("field.budget.img_max_pixels"), p.budgetImgMaxPixels)
		if err != nil {
			return err
		}
		imgDim, err := parseIntField(tr("field.budget.img_def_dim"), p.budgetImgDefDim)
		if err != nil {
			return err
		}
		imgOut, err := parseInt64Field(tr("field.budget.img_max_out"), p.budgetImgMaxOut)
		if err != nil {
			return err
		}
		exDefTO, err := parseIntField(tr("field.budget.exec_def_timeout"), p.budgetExecDefTimeout)
		if err != nil {
			return err
		}
		exMaxTO, err := parseIntField(tr("field.budget.exec_max_timeout"), p.budgetExecMaxTimeout)
		if err != nil {
			return err
		}
		exConc, err := parseIntField(tr("field.budget.exec_max_conc"), p.budgetExecMaxConc)
		if err != nil {
			return err
		}
		exPending, err := parseIntField(tr("field.budget.exec_max_pending"), p.budgetExecMaxPending)
		if err != nil {
			return err
		}
		exAppTO, err := parseIntField(tr("field.budget.exec_approval_to"), p.budgetExecApprovalTO)
		if err != nil {
			return err
		}
		exOut, err := parseIntField(tr("field.budget.exec_max_out"), p.budgetExecMaxOut)
		if err != nil {
			return err
		}
		cfg.Security.MaxFileBytes = maxFile
		cfg.Media = config.MediaConfig{
			MaxSourceBytes:      imgSrc,
			MaxPixels:           imgPx,
			DefaultMaxDimension: imgDim,
			MaxOutputBytes:      imgOut,
		}
		cfg.Exec.DefaultTimeoutSec = exDefTO
		cfg.Exec.MaxTimeoutSec = exMaxTO
		cfg.Exec.MaxConcurrent = exConc
		cfg.Exec.MaxPendingApprovals = exPending
		cfg.Exec.ApprovalTimeoutSec = exAppTO
		cfg.Exec.MaxOutputBytes = exOut
	}

	if p.skillsDirty {
		maxBytes, err := parseInt64Field(tr("field.skills.max_bytes"), p.skillsMaxBytes)
		if err != nil {
			return err
		}
		maxDesc, err := parseIntField(tr("field.skills.max_desc_bytes"), p.skillsMaxDescBytes)
		if err != nil {
			return err
		}
		en := p.skillsEnabled
		cfg.Skills.Enabled = &en
		cfg.Skills.AllowWorkspace = p.skillsAllowWorkspace
		cfg.Skills.GlobalDir = p.skillsGlobalDir
		cfg.Skills.MaxSkillBytes = maxBytes
		cfg.Skills.MaxDescriptionBytes = maxDesc
	}

	return nil
}

// commitAllAsync 将所有页面的表单修改一次性校验、合并、落盘并按需重启运行中实例。
func (v *View) commitAllAsync(saveToDisk, restartIfRunning bool) {
	ds := v.computeDirtyState()
	patch := v.captureFormPatch(ds)
	v.runAsync(func() func() {
		var mutate func(*config.Config) error
		if patch.hasAny() {
			mutate = patch.applyTo
		}
		if err := v.ctrl.BatchApplyConfig(mutate, saveToDisk, restartIfRunning); err != nil {
			return nil
		}
		return func() {
			v.syncFormsFromSnapshot(v.snap)
			if v.editingWSID != "" {
				v.syncEditingWorkspaceFromSnapshot(v.snap)
			}
		}
	})
}

// startInstanceAsync 启动服务前自动校验并合并任何未提交的表单修改，避免以旧配置静默启动。
func (v *View) startInstanceAsync() {
	ds := v.computeDirtyState()
	patch := v.captureFormPatch(ds)
	v.runAsync(func() func() {
		if patch.hasAny() {
			if err := v.ctrl.BatchApplyConfig(patch.applyTo, false, false); err != nil {
				return nil
			}
		}
		if err := v.ctrl.StartInstance(); err != nil {
			return nil
		}
		return func() {
			if patch.hasAny() {
				v.syncFormsFromSnapshot(v.snap)
			}
		}
	})
}

func (v *View) syncEditingWorkspaceFromSnapshot(snap ViewSnapshot) {
	if v.editingWSID == "" {
		return
	}
	for _, w := range snap.Workspaces {
		if w.ID == v.editingWSID {
			v.editWSName = w.Name
			v.editWSPath = w.Path
			v.editWSBlacklist.Set(w.ExtraBlacklist)
			v.editWSExecMode = w.ExecMode
			v.editWSExecAllow.Set(w.ExecAllow)
			v.editWSExecAsk.Set(w.ExecAsk)
			v.editWSExecDeny.Set(w.ExecDeny)
			return
		}
	}
	v.editingWSID = ""
}
