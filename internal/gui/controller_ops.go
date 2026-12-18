package gui

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"

	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

// canonicalizeConfigForDiff 规范化缺省等价表示（如 Workspace/Skills/Exec/OAuth 的默认开启 *bool 在 nil 与 &true 间等价），
// 避免关闭后再重新启用触发虚假的“未保存/待重启”提示。
func canonicalizeConfigForDiff(cfg config.Config) config.Config {
	out := cloneConfig(cfg)
	if out.UI.CheckUpdatesEnabled() {
		out.UI.CheckUpdates = nil
	}
	if out.Server.Auth.OAuth.DynamicRegistrationEnabled() {
		out.Server.Auth.OAuth.AllowDynamicRegistration = nil
	}
	if out.Server.Auth.OAuth.ClientMetadataDocEnabled() {
		out.Server.Auth.OAuth.AllowClientMetadataDoc = nil
	}
	if out.Exec.ShouldUseDefaultToolDirs() {
		out.Exec.UseDefaultToolDirs = nil
	}
	if out.Exec.ShouldAllowWorkspaceBins() {
		out.Exec.AllowWorkspaceBins = nil
	}
	for i := range out.Workspaces {
		if out.Workspaces[i].IsEnabled() {
			out.Workspaces[i].Enabled = nil
		}
	}
	if out.Skills.IsEnabled() {
		out.Skills.Enabled = nil
	}
	for i := range out.Upstreams {
		config.NormalizeUpstreamWorkspaces(&out.Upstreams[i])
	}
	return out
}

// diffConfigSections 对比两份配置，返回发生变更的业务模块键值列表（用于“未保存修改”提示与精确重启判断）。
// 注意：ui.language 变更仅影响界面展示，不纳入服务配置差异，也不触发 PendingRestart。
func diffConfigSections(base, cur config.Config) []string {
	base = canonicalizeConfigForDiff(base)
	cur = canonicalizeConfigForDiff(cur)
	var sections []string
	if !deepEqualNormalized(base.Workspaces, cur.Workspaces) {
		sections = append(sections, SectionWorkspaces)
	}
	if base.Server.Listen != cur.Server.Listen ||
		base.Server.Transport != cur.Server.Transport ||
		base.Server.MinProtocolVersion != cur.Server.MinProtocolVersion ||
		base.Server.StatelessHTTP != cur.Server.StatelessHTTP ||
		base.Server.JSONResponse != cur.Server.JSONResponse ||
		!deepEqualNormalized(base.Server.Auth, cur.Server.Auth) ||
		!deepEqualNormalized(base.Server.HTTPSecurity, cur.Server.HTTPSecurity) {
		sections = append(sections, SectionAuth)
	}
	if base.Server.ReadOnly != cur.Server.ReadOnly || base.Editing.HashlineEnabled != cur.Editing.HashlineEnabled {
		sections = append(sections, SectionGlobalPolicy)
	}
	if !deepEqualNormalized(base.DLP, cur.DLP) || !deepEqualNormalized(base.Security.Blacklist, cur.Security.Blacklist) {
		sections = append(sections, SectionPrivacy)
	}
	if !deepEqualNormalized(base.Exec, cur.Exec) {
		sections = append(sections, SectionExec)
	}
	if !deepEqualNormalized(base.Upstreams, cur.Upstreams) {
		sections = append(sections, SectionExternal)
	}
	if !deepEqualNormalized(base.Audit, cur.Audit) {
		sections = append(sections, SectionAudit)
	}
	if base.Security.MaxFileBytes != cur.Security.MaxFileBytes || !deepEqualNormalized(base.Media, cur.Media) {
		sections = append(sections, SectionBudgets)
	}
	if !deepEqualNormalized(base.Skills, cur.Skills) {
		sections = append(sections, SectionSkills)
	}
	return sections
}

// deepEqualNormalized 递归比较两份配置值，将 nil 切片/Map 与长度为 0 的空切片/Map 视为等价，
// 避免 YAML/JSON 反序列化或表单编辑引发的虚假 PendingRestart 提示。
func deepEqualNormalized(a, b any) bool {
	return equalReflectNormalized(reflect.ValueOf(a), reflect.ValueOf(b))
}

func equalReflectNormalized(a, b reflect.Value) bool {
	if !a.IsValid() || !b.IsValid() {
		return a.IsValid() == b.IsValid()
	}
	if a.Type() != b.Type() {
		return false
	}
	switch a.Kind() {
	case reflect.Slice:
		if a.Len() == 0 && b.Len() == 0 {
			return true
		}
		if a.Len() != b.Len() {
			return false
		}
		for i := 0; i < a.Len(); i++ {
			if !equalReflectNormalized(a.Index(i), b.Index(i)) {
				return false
			}
		}
		return true
	case reflect.Map:
		if a.Len() == 0 && b.Len() == 0 {
			return true
		}
		if a.Len() != b.Len() {
			return false
		}
		iter := a.MapRange()
		for iter.Next() {
			bv := b.MapIndex(iter.Key())
			if !bv.IsValid() || !equalReflectNormalized(iter.Value(), bv) {
				return false
			}
		}
		return true
	case reflect.Struct:
		for i := 0; i < a.NumField(); i++ {
			if !equalReflectNormalized(a.Field(i), b.Field(i)) {
				return false
			}
		}
		return true
	case reflect.Pointer:
		if a.IsNil() || b.IsNil() {
			return a.IsNil() == b.IsNil()
		}
		return equalReflectNormalized(a.Elem(), b.Elem())
	default:
		return reflect.DeepEqual(a.Interface(), b.Interface())
	}
}

// DiscardUnsavedChanges 放弃当前草稿中的未保存修改，恢复到上次保存的配置状态。
func (c *Controller) DiscardUnsavedChanges() {
	c.mu.Lock()
	c.DraftCfg = cloneConfig(c.SavedCfg)
	rt := c.rt
	savedSkills := cloneConfig(c.SavedCfg).Skills
	if c.RunningCfg != nil {
		c.RunningCfg.Skills.ApprovedWorkspace = savedSkills.ApprovedWorkspace
		c.RunningCfg.Skills.DisabledSkills = savedSkills.DisabledSkills
	}
	if c.rt != nil && c.RunningCfg != nil {
		c.PendingRestart = len(diffConfigSections(*c.RunningCfg, c.DraftCfg)) > 0
	} else {
		c.PendingRestart = false
	}
	c.NoticeKind = toastInfo
	c.NoticeTitleKey = "toast.reverted"
	c.NoticeSeq++
	c.StatusNotice = tr("ctrl.config.discarded")
	c.ErrorNotice = ""
	c.mu.Unlock()
	c.ClosePreviewGateway()
	if rt != nil && rt.Skills() != nil {
		rt.Skills().SyncPolicy(savedSkills.ApprovedWorkspace, savedSkills.DisabledSkills)
		c.mu.Lock()
		c.cachedSkills = cloneSkillRecords(rt.Skills().ListAll())
		c.mu.Unlock()
	} else {
		c.refreshCachedSkills()
	}
}

// RestartInstance 停止并重新启动进程内实例，使最新草稿配置生效。
func (c *Controller) RestartInstance() error {
	if err := c.StopInstance(); err != nil {
		return err
	}
	if err := c.StartInstance(); err != nil {
		return err
	}
	c.setStatusTitled(toastSuccess, "toast.restarted", tr("ctrl.service.restarted"))
	return nil
}

// SaveAndRestart 保存配置到磁盘；若实例当前运行中则一并重启使其生效。
func (c *Controller) SaveAndRestart() error {
	if err := c.SaveConfig(); err != nil {
		return err
	}
	c.mu.Lock()
	running := c.rt != nil
	c.mu.Unlock()
	if !running {
		return nil
	}
	if err := c.RestartInstance(); err != nil {
		return err
	}
	c.setStatusTitled(toastSuccess, "toast.restarted", tr("ctrl.service.saved_restarted"))
	return nil
}

// SetGlobalReadOnly 切换配置文件中的全局静态只读开关（server.readonly）。
func (c *Controller) SetGlobalReadOnly(enabled bool) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.Server.ReadOnly = enabled
		return nil
	})
}

// SetHashlineEnabled 切换 Hashline 行锚点编辑模式（editing.hashline_enabled）。
func (c *Controller) SetHashlineEnabled(enabled bool) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.Editing.HashlineEnabled = enabled
		return nil
	})
}

// UpdateWorkspace 修改已有工作区的显示名称与本地路径。
func (c *Controller) UpdateWorkspace(id, name, path string) error {
	targetID := strings.TrimSpace(id)
	err := c.mutateDraft(func(cand *config.Config) error {
		for i := range cand.Workspaces {
			if cand.Workspaces[i].ID == targetID {
				if n := strings.TrimSpace(name); n != "" {
					cand.Workspaces[i].Name = n
				} else {
					cand.Workspaces[i].Name = targetID
				}
				if p := strings.TrimSpace(path); p != "" {
					cand.Workspaces[i].Path = p
				}
				return nil
			}
		}
		return errors.New(trf("ctrl.ws.not_found", targetID))
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// UpdateWorkspaceExec 更新单个工作区的命令执行开关、模式与细粒度 allow/ask/deny 规则。
func (c *Controller) UpdateWorkspaceExec(id string, enabled bool, mode string, allow, ask, deny []string) error {
	targetID := strings.TrimSpace(id)
	err := c.mutateDraft(func(cand *config.Config) error {
		for i := range cand.Workspaces {
			if cand.Workspaces[i].ID == targetID {
				cand.Workspaces[i].ExecEnabled = enabled
				cand.Workspaces[i].ExecMode = strings.TrimSpace(mode)
				cand.Workspaces[i].ExecAllow = cleanStringSlice(allow)
				cand.Workspaces[i].ExecAsk = cleanStringSlice(ask)
				cand.Workspaces[i].ExecDeny = cleanStringSlice(deny)
				return nil
			}
		}
		return errors.New(trf("ctrl.ws.not_found", targetID))
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// UpdateGlobalExtraBlacklist 更新全局追加路径黑名单（security.blacklist.extra_patterns）。
func (c *Controller) UpdateGlobalExtraBlacklist(patterns []string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.Security.Blacklist.ExtraPatterns = cleanStringSlice(patterns)
		return nil
	})
}

// UpdateExecUseDefaultToolDirs 切换是否启用系统默认受信工具目录（开启时 tool_dirs 为追加，关闭时仅使用 tool_dirs）。
func (c *Controller) UpdateExecUseDefaultToolDirs(useDefault bool) error {
	return c.mutateDraft(func(cand *config.Config) error {
		v := useDefault
		cand.Exec.UseDefaultToolDirs = &v
		return nil
	})
}

// UpdateExecAllowWorkspaceBins 切换是否允许解析工作区标准依赖工具目录（仅 development / trusted 模式生效）。
func (c *Controller) UpdateExecAllowWorkspaceBins(allow bool) error {
	return c.mutateDraft(func(cand *config.Config) error {
		v := allow
		cand.Exec.AllowWorkspaceBins = &v
		return nil
	})
}

// UpdateExecRulesAndToolDirs 更新全局命令执行工具来源目录与 allow/ask/deny 规则。
func (c *Controller) UpdateExecRulesAndToolDirs(toolDirs, allow, ask, deny []string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.Exec.ToolDirs = cleanStringSlice(toolDirs)
		cand.Exec.Allow = cleanStringSlice(allow)
		cand.Exec.Ask = cleanStringSlice(ask)
		cand.Exec.Deny = cleanStringSlice(deny)
		return nil
	})
}

// ListExecGrants 列出当前有效的会话授权与工作区长期授权（停机时经由 command 持久化存储接口读取）。
func (c *Controller) ListExecGrants(wsID string) (session []command.Grant, persistent []command.Grant) {
	c.mu.Lock()
	rt := c.rt
	cfgPath := c.ConfigPath
	c.mu.Unlock()

	if rt != nil && rt.Command() != nil && rt.Command().Policy() != nil {
		return rt.Command().Policy().ListGrants(wsID)
	}
	grants, err := command.ListStoredGrants(config.AuthsDirForConfig(cfgPath), wsID)
	if err != nil {
		return nil, nil
	}
	return nil, grants
}

// RevokeExecGrant 按 ID 撤销一条会话或工作区长期命令授权（运行中立即生效，停机时经由 command 持久化存储接口更新），
// 并在提示中说明该命令下次调用将适用的策略规则（docs/05）。
func (c *Controller) RevokeExecGrant(grantID string) error {
	id := strings.TrimSpace(grantID)
	if id == "" {
		return errors.New("grant ID is empty")
	}
	c.mu.Lock()
	rt := c.rt
	cfgPath := c.ConfigPath
	cfgCopy := cloneConfig(c.DraftCfg)
	c.mu.Unlock()

	if rt != nil && rt.Command() != nil && rt.Command().Policy() != nil {
		// 先查出目标授权，便于撤销后评估“下一次调用将适用的规则”
		var revokedGrant *command.Grant
		sGrants, pGrants := rt.Command().Policy().ListGrants("")
		for _, g := range append(sGrants, pGrants...) {
			if g.ID == id {
				gc := g
				revokedGrant = &gc
				break
			}
		}
		ok, err := rt.Command().Policy().RevokeGrant(id)
		if err != nil {
			c.setError(err.Error())
			return err
		}
		if !ok {
			err := errors.New(trf("ctrl.grant.not_found", id))
			c.setError(err.Error())
			return err
		}
		nextRuleHint := ""
		if revokedGrant != nil {
			if wsRoot, werr := rt.Workspace().SelectWorkspace(revokedGrant.WorkspaceID); werr == nil {
				pd := rt.Command().Policy().Evaluate(command.Caller{AuthKind: command.AuthOAuth, HasExecScope: true}, wsRoot, revokedGrant.CWD, revokedGrant.Executable, revokedGrant.Args)
				nextRuleHint = trf("ctrl.grant.next_rule_hint", decisionLabel(pd.Decision), decisionSourceLabel(pd.DecisionSource))
			}
		}
		c.setStatusTitled(toastSuccess, "toast.executed", trf("ctrl.grant.revoked", nextRuleHint))
		return nil
	}

	revokedGrant, found, err := command.RevokeStoredGrant(config.AuthsDirForConfig(cfgPath), id)
	if err != nil {
		c.setError(trf("ctrl.grant.read_failed", err))
		return err
	}
	if !found {
		err := errors.New(trf("ctrl.grant.not_found", id))
		c.setError(err.Error())
		return err
	}
	nextRuleHint := ""
	if pol, perr := command.NewPolicyEngine(cfgCopy, nil, ""); perr == nil {
		for _, ws := range cfgCopy.Workspaces {
			if ws.ID == revokedGrant.WorkspaceID {
				if root, rerr := sandbox.OpenWorkspace(ws, cfgCopy.Security.Blacklist.ExtraPatterns); rerr == nil {
					pd := pol.Evaluate(command.Caller{AuthKind: command.AuthOAuth, HasExecScope: true}, root, revokedGrant.CWD, revokedGrant.Executable, revokedGrant.Args)
					_ = root.Close()
					nextRuleHint = trf("ctrl.grant.next_rule_hint", decisionLabel(pd.Decision), decisionSourceLabel(pd.DecisionSource))
				}
				break
			}
		}
	}
	c.setStatusTitled(toastSuccess, "toast.executed", trf("ctrl.grant.revoked_file", nextRuleHint))
	return nil
}

// ClearSessionExecGrants 清空当前运行实例中的全部内存会话级命令授权。
func (c *Controller) ClearSessionExecGrants() {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()
	if rt != nil && rt.Command() != nil && rt.Command().Policy() != nil {
		rt.Command().Policy().ClearSessionGrants()
		c.setStatusTitled(toastSuccess, "toast.executed", tr("ctrl.grant.cleared_session"))
	}
}

// UpdateTLSConfig 更新 HTTPS 证书与私钥文件路径（server.http_security.tls_cert_file / tls_key_file）。
func (c *Controller) UpdateTLSConfig(certFile, keyFile string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.Server.HTTPSecurity.TLSCertFile = strings.TrimSpace(certFile)
		cand.Server.HTTPSecurity.TLSKeyFile = strings.TrimSpace(keyFile)
		return nil
	})
}

// AddOAuthClient 添加预注册静态 OAuth 2.0 客户端（凭据仅支持引用，严禁明文）。
func (c *Controller) AddOAuthClient(cl config.OAuthClientConfig) error {
	cl.ClientID = strings.TrimSpace(cl.ClientID)
	cl.ClientName = strings.TrimSpace(cl.ClientName)
	cl.ClientSecretRef = strings.TrimSpace(cl.ClientSecretRef)
	cl.RedirectURIs = cleanStringSlice(cl.RedirectURIs)
	cl.GrantTypes = cleanStringSlice(cl.GrantTypes)
	cl.Scopes = cleanStringSlice(cl.Scopes)
	if cl.ClientID == "" {
		err := errors.New(tr("ctrl.oauth.client_id_empty"))
		c.setError(err.Error())
		return err
	}

	return c.mutateDraft(func(cand *config.Config) error {
		for _, existing := range cand.Server.Auth.OAuth.Clients {
			if existing.ClientID == cl.ClientID {
				return errors.New(trf("ctrl.oauth.client_id_exists", cl.ClientID))
			}
		}
		cand.Server.Auth.OAuth.Clients = append(cand.Server.Auth.OAuth.Clients, cl)
		return nil
	})
}

// RemoveOAuthClient 移除指定的预注册静态 OAuth 客户端。
func (c *Controller) RemoveOAuthClient(clientID string) error {
	target := strings.TrimSpace(clientID)
	return c.mutateDraft(func(cand *config.Config) error {
		filtered := make([]config.OAuthClientConfig, 0, len(cand.Server.Auth.OAuth.Clients))
		for _, cl := range cand.Server.Auth.OAuth.Clients {
			if cl.ClientID != target {
				filtered = append(filtered, cl)
			}
		}
		cand.Server.Auth.OAuth.Clients = filtered
		return nil
	})
}

// ListDynamicOAuthClients 列出已动态注册（RFC 7591）的 OAuth 客户端（运行中读内存，停机时读 auths/oauth-clients.json）。
func (c *Controller) ListDynamicOAuthClients() []transport.DynamicClientInfo {
	c.mu.Lock()
	httpTr := c.httpTr
	cfgPath := c.ConfigPath
	c.mu.Unlock()

	if httpTr != nil && httpTr.OAuth() != nil {
		return httpTr.OAuth().ListDynamicClients()
	}
	return transport.ListStoredOAuthClients(config.AuthsDirForConfig(cfgPath))
}

// RemoveDynamicOAuthClient 移除指定的动态注册 OAuth 客户端（运行中立即生效并撤销该客户端令牌，停机时直接更新持久化文件）。
func (c *Controller) RemoveDynamicOAuthClient(clientID string) error {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		err := errors.New(tr("ctrl.oauth.dyn_id_empty"))
		c.setError(err.Error())
		return err
	}
	c.mu.Lock()
	httpTr := c.httpTr
	cfgPath := c.ConfigPath
	c.mu.Unlock()

	if httpTr != nil && httpTr.OAuth() != nil {
		if !httpTr.OAuth().RemoveDynamicClient(cid) {
			err := errors.New(trf("ctrl.oauth.dyn_not_found", cid))
			c.setError(err.Error())
			return err
		}
		c.setStatusTitled(toastSuccess, "toast.executed", trf("ctrl.oauth.dyn_removed_live", cid))
		return nil
	}

	if err := transport.RemoveStoredOAuthClient(config.AuthsDirForConfig(cfgPath), cid); err != nil {
		c.setError(err.Error())
		return err
	}
	c.setStatusTitled(toastSuccess, "toast.executed", trf("ctrl.oauth.dyn_removed_file", cid))
	return nil
}

// AddCustomFieldRule 添加自定义 DLP 字段名脱敏规则并校验正则。
func (c *Controller) AddCustomFieldRule(name, regexPattern string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.DLP.CustomFieldRules = append(cand.DLP.CustomFieldRules, config.CustomFieldRule{
			Name:  strings.TrimSpace(name),
			Regex: regexPattern,
		})
		return nil
	})
}

// RemoveCustomFieldRule 移除指定名称的自定义 DLP 字段名规则。
func (c *Controller) RemoveCustomFieldRule(name string) error {
	return c.mutateDraft(func(cand *config.Config) error {
		filtered := make([]config.CustomFieldRule, 0, len(cand.DLP.CustomFieldRules))
		for _, r := range cand.DLP.CustomFieldRules {
			if r.Name != name {
				filtered = append(filtered, r)
			}
		}
		cand.DLP.CustomFieldRules = filtered
		return nil
	})
}

// UpdateUpstream 编辑已有外部 MCP 上游的完整配置（保留原有已批准工具映射除非显式修改）。
func (c *Controller) UpdateUpstream(originalID string, up config.UpstreamConfig) error {
	orig := strings.TrimSpace(originalID)
	up.ID = strings.TrimSpace(up.ID)
	config.NormalizeUpstreamWorkspaces(&up)
	up.Transport = strings.TrimSpace(up.Transport)
	up.Command = strings.TrimSpace(up.Command)
	up.WorkingDir = strings.TrimSpace(up.WorkingDir)
	up.URL = strings.TrimSpace(up.URL)
	up.BearerTokenRef = strings.TrimSpace(up.BearerTokenRef)
	up.Timeout = strings.TrimSpace(up.Timeout)
	up.DefaultToolAccess = strings.TrimSpace(up.DefaultToolAccess)
	up.EnvPassthrough = cleanStringSlice(up.EnvPassthrough)
	up.DenyTools = cleanStringSlice(up.DenyTools)
	if up.AllowTools != nil {
		cleaned := cleanStringSlice(up.AllowTools)
		if cleaned == nil {
			cleaned = []string{}
		}
		up.AllowTools = cleaned
	}

	err := c.mutateDraft(func(cand *config.Config) error {
		idx := -1
		for i, existing := range cand.Upstreams {
			if existing.ID == orig {
				idx = i
			} else if existing.ID == up.ID {
				return errors.New(trf("ctrl.upstream.exists", up.ID))
			}
		}
		if idx < 0 {
			return errors.New(trf("ctrl.upstream.not_found", orig))
		}
		if up.AllowTools == nil {
			up.AllowTools = append([]string(nil), cand.Upstreams[idx].AllowTools...)
		}
		if up.ToolAccess == nil && cand.Upstreams[idx].ToolAccess != nil {
			up.ToolAccess = make(map[string]string, len(cand.Upstreams[idx].ToolAccess))
			for k, v := range cand.Upstreams[idx].ToolAccess {
				up.ToolAccess[k] = v
			}
		}
		if up.ApprovedToolSchemas == nil && cand.Upstreams[idx].ApprovedToolSchemas != nil {
			up.ApprovedToolSchemas = make(map[string]string, len(cand.Upstreams[idx].ApprovedToolSchemas))
			for k, v := range cand.Upstreams[idx].ApprovedToolSchemas {
				up.ApprovedToolSchemas[k] = v
			}
		}
		cand.Upstreams[idx] = up
		return nil
	})
	if err == nil {
		c.ClosePreviewGateway()
	}
	return err
}

// RevokeUpstreamTool 撤销外部 MCP 单个工具的批准状态并从运行中网关注销；addToDeny=true 时同时加入 deny_tools。
func (c *Controller) RevokeUpstreamTool(upstreamID, rawToolName string, addToDeny bool) error {
	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	gw := c.activeGatewayLocked()
	c.mu.Unlock()

	found := false
	for i := range cand.Upstreams {
		if cand.Upstreams[i].ID == upstreamID {
			found = true
			if cand.Upstreams[i].ToolAccess != nil {
				delete(cand.Upstreams[i].ToolAccess, rawToolName)
			}
			if cand.Upstreams[i].ApprovedToolSchemas != nil {
				delete(cand.Upstreams[i].ApprovedToolSchemas, rawToolName)
			}
			hasWildcard := false
			kept := make([]string, 0, len(cand.Upstreams[i].AllowTools))
			for _, a := range cand.Upstreams[i].AllowTools {
				if strings.TrimSpace(a) == "*" {
					hasWildcard = true
				}
				if a != rawToolName {
					kept = append(kept, a)
				}
			}
			cand.Upstreams[i].AllowTools = kept
			// 开启通配符 allow_tools: ["*"] 时，单工具撤销必须写入 deny_tools，防止刷新目录时自动重新批准
			if addToDeny || hasWildcard {
				exists := false
				for _, d := range cand.Upstreams[i].DenyTools {
					if d == rawToolName {
						exists = true
						break
					}
				}
				if !exists {
					cand.Upstreams[i].DenyTools = append(cand.Upstreams[i].DenyTools, rawToolName)
				}
			}
			break
		}
	}
	if !found {
		err := errors.New(trf("ctrl.upstream.not_found", upstreamID))
		c.setError(err.Error())
		return err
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
		if err := gw.RevokeTool(upstreamID, rawToolName, addToDeny); err != nil {
			c.setError(err.Error())
			return err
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
	if addToDeny {
		c.StatusNotice = trf("ctrl.upstream.revoked_denied", upstreamID, rawToolName)
	} else {
		c.StatusNotice = trf("ctrl.upstream.revoked", upstreamID, rawToolName)
	}
	c.ErrorNotice = ""
	c.mu.Unlock()
	return nil
}

// UpdateAuditConfig 更新审计日志输出目标（stderr、file 与内存保留条数）。
func (c *Controller) UpdateAuditConfig(stderr bool, file string, queryLimit int) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.Audit.Stderr = stderr
		cand.Audit.File = strings.TrimSpace(file)
		if queryLimit > 0 {
			cand.Audit.DefaultQueryLimit = queryLimit
		}
		return nil
	})
}

// ExecBudgetInput 汇总受控命令执行的资源与超时预算参数。
type ExecBudgetInput struct {
	DefaultTimeoutSec   int
	MaxTimeoutSec       int
	MaxConcurrent       int
	MaxPendingApprovals int
	ApprovalTimeoutSec  int
	MaxOutputBytes      int
}

// UpdateBudgets 更新文件、媒体图片与受控命令执行的资源预算。
func (c *Controller) UpdateBudgets(maxFileBytes int64, media config.MediaConfig, execBudget ExecBudgetInput) error {
	return c.mutateDraft(func(cand *config.Config) error {
		cand.Security.MaxFileBytes = maxFileBytes
		cand.Media = media
		cand.Exec.DefaultTimeoutSec = execBudget.DefaultTimeoutSec
		cand.Exec.MaxTimeoutSec = execBudget.MaxTimeoutSec
		cand.Exec.MaxConcurrent = execBudget.MaxConcurrent
		cand.Exec.MaxPendingApprovals = execBudget.MaxPendingApprovals
		cand.Exec.ApprovalTimeoutSec = execBudget.ApprovalTimeoutSec
		cand.Exec.MaxOutputBytes = execBudget.MaxOutputBytes
		return nil
	})
}

// ResetBudgetsToDefault 将文件、媒体与命令执行资源预算恢复为安全默认值。
func (c *Controller) ResetBudgetsToDefault() error {
	def := config.Default()
	return c.UpdateBudgets(def.Security.MaxFileBytes, def.Media, ExecBudgetInput{
		DefaultTimeoutSec:   def.Exec.DefaultTimeoutSec,
		MaxTimeoutSec:       def.Exec.MaxTimeoutSec,
		MaxConcurrent:       def.Exec.MaxConcurrent,
		MaxPendingApprovals: def.Exec.MaxPendingApprovals,
		ApprovalTimeoutSec:  def.Exec.ApprovalTimeoutSec,
		MaxOutputBytes:      def.Exec.MaxOutputBytes,
	})
}

func cleanStringSlice(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// BatchApplyConfig 原子应用所有表单修改、校验配置，并按需写入磁盘与重启运行中实例。
// 避免用户在多个表单页修改后漏点局部“应用”按钮导致保存丢失。
func (c *Controller) BatchApplyConfig(mutate func(*config.Config) error, saveToDisk, restartIfRunning bool) error {
	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	cfgPath := strings.TrimSpace(c.ConfigPath)
	running := c.rt != nil
	c.mu.Unlock()

	if mutate != nil {
		if err := mutate(&cand); err != nil {
			c.setError(err.Error())
			return err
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

	if saveToDisk {
		if cfgPath == "" {
			err := errors.New(tr("ctrl.config.no_path"))
			c.setError(err.Error())
			return err
		}
		if err := c.writeConfig(cfgPath, cand); err != nil {
			c.setError(trf("ctrl.config.save_failed", err))
			return err
		}
	}

	c.mu.Lock()
	c.DraftCfg = cand
	if saveToDisk {
		c.SavedCfg = cloneConfig(cand)
	}
	running = c.rt != nil
	if c.rt != nil && c.RunningCfg != nil {
		c.PendingRestart = len(diffConfigSections(*c.RunningCfg, cand)) > 0
	} else {
		c.PendingRestart = false
	}
	pendingRestart := c.PendingRestart
	if c.TestWSID == "" && len(cand.Workspaces) > 0 {
		c.TestWSID = cand.Workspaces[0].ID
	}
	c.mu.Unlock()

	if !running {
		c.ClosePreviewGateway()
		c.refreshCachedSkills()
	}

	if restartIfRunning && running {
		if err := c.RestartInstance(); err != nil {
			return err
		}
		if saveToDisk {
			c.setStatusTitled(toastSuccess, "toast.restarted", tr("ctrl.service.saved_restarted"))
		} else {
			c.setStatusTitled(toastSuccess, "toast.restarted", tr("ctrl.service.applied_restarted"))
		}
		return nil
	}

	if saveToDisk {
		if pendingRestart {
			c.setStatusTitled(toastSuccess, "toast.saved", tr("ctrl.config.saved_pending"))
		} else {
			c.setStatusTitled(toastSuccess, "toast.saved", tr("ctrl.config.saved_disk"))
		}
	} else {
		if pendingRestart {
			c.setStatusTitled(toastSuccess, "toast.updated", tr("ctrl.config.draft_validated_pending"))
		} else {
			c.setStatusTitled(toastSuccess, "toast.updated", tr("ctrl.config.draft_validated"))
		}
	}
	return nil
}

// ReloadConfigFromDisk 从磁盘配置文件重新加载配置并放弃未保存草稿。
func (c *Controller) ReloadConfigFromDisk() error {
	c.mu.Lock()
	cfgPath := strings.TrimSpace(c.ConfigPath)
	resolver := c.resolver
	c.mu.Unlock()

	if cfgPath == "" {
		err := errors.New(tr("ctrl.config.no_path_bound"))
		c.setError(err.Error())
		return err
	}
	if _, err := os.Stat(cfgPath); err != nil {
		e := errors.New(trf("ctrl.config.file_unreadable", err))
		c.setError(e.Error())
		return e
	}
	loaded, meta, err := config.Load(config.LoadOptions{
		CLI:             config.CLIOverrides{ConfigPath: cfgPath},
		Resolver:        resolver,
		AllowEmptyRoots: true,
		SkipAuthResolve: true,
		IsGUI:           true,
	})
	if err != nil {
		c.setError(trf("ctrl.config.reload_failed", err))
		return err
	}
	if strings.TrimSpace(loaded.UI.Language) == "" {
		loaded.UI.Language = i18n.LangAuto
	}
	i18n.SetLanguage(loaded.UI.Language)
	c.mu.Lock()
	rt := c.rt
	c.DraftCfg = cloneConfig(loaded)
	c.SavedCfg = cloneConfig(loaded)
	c.Overrides = meta.Overrides
	if c.rt != nil && c.RunningCfg != nil {
		if len(loaded.Skills.ApprovedWorkspace) > 0 {
			c.RunningCfg.Skills.ApprovedWorkspace = make(map[string]string, len(loaded.Skills.ApprovedWorkspace))
			for k, v := range loaded.Skills.ApprovedWorkspace {
				c.RunningCfg.Skills.ApprovedWorkspace[k] = v
			}
		} else {
			c.RunningCfg.Skills.ApprovedWorkspace = nil
		}
		c.RunningCfg.Skills.DisabledSkills = append([]string(nil), loaded.Skills.DisabledSkills...)
		c.PendingRestart = len(diffConfigSections(*c.RunningCfg, loaded)) > 0
	} else {
		c.PendingRestart = false
	}
	c.mu.Unlock()
	c.ClosePreviewGateway()
	if rt != nil && rt.Skills() != nil {
		rt.Skills().SyncPolicy(loaded.Skills.ApprovedWorkspace, loaded.Skills.DisabledSkills)
		c.mu.Lock()
		c.cachedSkills = cloneSkillRecords(rt.Skills().ListAll())
		c.mu.Unlock()
	} else {
		c.refreshCachedSkills()
	}
	c.setStatusTitled(toastInfo, "toast.reverted", tr("ctrl.config.reloaded"))
	return nil
}

// CheckSecretStatus 检查任意凭据引用（secret:// 或 env://）的可用状态，绝不回显明文。
func (c *Controller) CheckSecretStatus(ref string) SecretStatus {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return SecretStatus{
			State:   "error",
			Message: tr("ctrl.named_secret.empty_ref"),
		}
	}
	c.mu.Lock()
	resolver := c.resolver
	c.mu.Unlock()

	if err := secretstore.ValidateReferenceFormat(trimmed); err != nil {
		return SecretStatus{
			State:          "error",
			Message:        tr("ctrl.named_secret.invalid_format"),
			CredentialHint: trimmed,
		}
	}
	_, err := resolver.Resolve(trimmed)
	if err == nil {
		return SecretStatus{
			State:          "ok",
			Message:        tr("ctrl.named_secret.ok"),
			CredentialHint: trimmed,
		}
	}
	switch {
	case errors.Is(err, secretstore.ErrNotFound):
		return SecretStatus{
			State:          "missing",
			CanCreate:      strings.HasPrefix(trimmed, secretstore.PrefixSecret),
			CanRetry:       true,
			Message:        tr("ctrl.named_secret.missing"),
			CredentialHint: trimmed,
		}
	case errors.Is(err, secretstore.ErrLocked):
		return SecretStatus{
			State:          "locked",
			CanRetry:       true,
			Message:        tr("ctrl.named_secret.locked"),
			CredentialHint: trimmed,
		}
	case errors.Is(err, secretstore.ErrUnavailable):
		return SecretStatus{
			State:          "unavailable",
			CanRetry:       true,
			Message:        tr("ctrl.named_secret.unavailable"),
			CredentialHint: trimmed,
		}
	default:
		return SecretStatus{
			State:          "error",
			CanRetry:       true,
			Message:        trf("ctrl.named_secret.read_failed", err),
			CredentialHint: trimmed,
		}
	}
}

// SetNamedSecret 将指定 secret:// 键的明文安全写入系统凭据库（支持 Bearer、OAuth 客户端、IdP 自省及外部 MCP 上游凭据）。
func (c *Controller) SetNamedSecret(rawRefOrKey, value string) error {
	trimmed := strings.TrimSpace(rawRefOrKey)
	if strings.HasPrefix(trimmed, secretstore.PrefixEnv) {
		err := errors.New(tr("ctrl.named_secret.env_no_write"))
		c.setError(err.Error())
		return err
	}
	key := strings.TrimSpace(strings.TrimPrefix(trimmed, secretstore.PrefixSecret))
	if key == "" {
		err := errors.New(tr("ctrl.named_secret.key_empty"))
		c.setError(err.Error())
		return err
	}
	val := strings.TrimSpace(value)
	if val == "" {
		err := errors.New(tr("ctrl.named_secret.val_empty"))
		c.setError(err.Error())
		return err
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		err := errors.New(tr("ctrl.named_secret.val_invalid_chars"))
		c.setError(err.Error())
		return err
	}

	c.mu.Lock()
	store := c.store
	rt := c.rt
	bearerRef := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	c.mu.Unlock()

	if store == nil {
		c.setError(tr("ctrl.named_secret.store_unavailable_write"))
		return secretstore.ErrUnavailable
	}
	if err := store.Set(key, val); err != nil {
		c.setError(trf("ctrl.secret.write_failed", err))
		return err
	}
	fullRef := secretstore.PrefixSecret + key
	if rt != nil && bearerRef == fullRef {
		_ = rt.RotateBearerToken(val)
		c.setStatusTitled(toastSuccess, "toast.saved", trf("ctrl.named_secret.saved_live", fullRef))
		return nil
	}
	c.setStatusTitled(toastSuccess, "toast.saved", trf("ctrl.named_secret.saved", fullRef))
	return nil
}

// DeleteNamedSecret 从操作系统凭据库中删除指定的 secret:// 条目。
func (c *Controller) DeleteNamedSecret(rawRefOrKey string) error {
	trimmed := strings.TrimSpace(rawRefOrKey)
	if strings.HasPrefix(trimmed, secretstore.PrefixEnv) {
		err := errors.New(tr("ctrl.named_secret.env_no_write"))
		c.setError(err.Error())
		return err
	}
	key := strings.TrimSpace(strings.TrimPrefix(trimmed, secretstore.PrefixSecret))
	if key == "" {
		err := errors.New(tr("ctrl.named_secret.key_empty_short"))
		c.setError(err.Error())
		return err
	}
	c.mu.Lock()
	store := c.store
	c.mu.Unlock()
	if store == nil {
		c.setError(tr("ctrl.named_secret.store_unavailable"))
		return secretstore.ErrUnavailable
	}
	if err := store.Delete(key); err != nil {
		c.setError(trf("ctrl.named_secret.delete_failed", err))
		return err
	}
	c.setStatusTitled(toastSuccess, "toast.executed", trf("ctrl.named_secret.deleted", secretstore.PrefixSecret+key))
	return nil
}

// PreviewCommandPolicy 在不执行任何进程、不写审计日志的前提下，使用与核心完全一致的策略引擎试算命令命中规则（docs/05）。
func (c *Controller) PreviewCommandPolicy(wsID, rawCmd, cwd string) (command.PolicyDecision, string) {
	tokens := strings.Fields(strings.TrimSpace(rawCmd))
	if len(tokens) == 0 {
		msg := tr("ctrl.preview.empty_cmd")
		c.mu.Lock()
		c.CommandPreviewResult = msg
		c.mu.Unlock()
		return command.PolicyDecision{Decision: command.DecisionDeny, Reason: msg}, msg
	}
	cmdName := tokens[0]
	args := tokens[1:]
	cwdRel := strings.TrimSpace(cwd)
	if cwdRel == "" {
		cwdRel = "."
	}

	c.mu.Lock()
	cfg := cloneConfig(c.DraftCfg)
	rt := c.rt
	cfgPath := c.ConfigPath
	pendingRestart := c.PendingRestart
	c.mu.Unlock()

	var target *config.WorkspaceConfig
	for i := range cfg.Workspaces {
		if cfg.Workspaces[i].ID == wsID || (wsID == "" && len(cfg.Workspaces) == 1) {
			target = &cfg.Workspaces[i]
			break
		}
	}
	if target == nil {
		msg := tr("ctrl.preview.no_ws")
		c.mu.Lock()
		c.CommandPreviewResult = msg
		c.mu.Unlock()
		return command.PolicyDecision{Decision: command.DecisionDeny, Reason: msg}, msg
	}
	if !target.IsEnabled() {
		msg := "denied | workspace is disabled"
		c.mu.Lock()
		c.CommandPreviewResult = msg
		c.mu.Unlock()
		return command.PolicyDecision{Decision: command.DecisionDeny, Reason: msg}, msg
	}

	if _, err := command.ValidateCommandName(cmdName); err != nil {
		msg := "denied | " + err.Error()
		c.mu.Lock()
		c.CommandPreviewResult = msg
		c.mu.Unlock()
		return command.PolicyDecision{Decision: command.DecisionDeny, DecisionSource: "forbidden_command", Reason: err.Error()}, msg
	}

	dlpEng, _ := dlp.New(cfg.DLP)
	root, err := sandbox.OpenWorkspace(*target, cfg.Security.Blacklist.ExtraPatterns)
	if err != nil {
		msg := trf("ctrl.preview.open_ws_failed", err)
		c.mu.Lock()
		c.CommandPreviewResult = msg
		c.mu.Unlock()
		return command.PolicyDecision{Decision: command.DecisionDeny, Reason: msg}, msg
	}
	defer root.Close()

	grantsPath := command.GrantsFilePath(config.AuthsDirForConfig(cfgPath))
	pol, err := command.NewPolicyEngine(cfg, dlpEng, grantsPath)
	if err != nil {
		msg := trf("ctrl.preview.invalid_policy", err)
		c.mu.Lock()
		c.CommandPreviewResult = msg
		c.mu.Unlock()
		return command.PolicyDecision{Decision: command.DecisionDeny, Reason: msg}, msg
	}
	if err := pol.ValidateArgs(args, root, cwdRel); err != nil {
		msg := trf("ctrl.preview.invalid_args", err)
		c.mu.Lock()
		c.CommandPreviewResult = msg
		c.mu.Unlock()
		return command.PolicyDecision{Decision: command.DecisionDeny, DecisionSource: "invalid_args", Reason: err.Error()}, msg
	}
	execID, execErr := pol.ResolveExecutableForWorkspace(target.ID, cmdName)
	if execErr != nil {
		execID = command.ExecutableIdentity{Command: cmdName, RealPath: tr("ctrl.preview.exec_not_found_short")}
	}

	// 若运行中实例策略一致，优先检查含会话授权的实时引擎
	var pd command.PolicyDecision
	if rt != nil && rt.Command() != nil && rt.Command().Policy() != nil && !pendingRestart {
		pd = rt.Command().Policy().Evaluate(command.Caller{AuthKind: command.AuthOAuth, HasExecScope: true}, root, cwdRel, execID, args)
	} else {
		pd = pol.Evaluate(command.Caller{AuthKind: command.AuthOAuth, HasExecScope: true}, root, cwdRel, execID, args)
	}

	execHint := execID.RealPath
	if execErr != nil {
		execHint = trf("ctrl.preview.exec_not_found", execErr)
	}
	summary := trf("ctrl.preview.summary",
		string(pd.Decision), pd.EffectiveMode, decisionSourceLabel(pd.DecisionSource), pd.Reason, execHint)
	if !cfg.Exec.Enabled || !target.ExecEnabled || target.ReadOnly || cfg.Server.ReadOnly {
		summary += tr("ctrl.preview.not_published_hint")
	}
	c.mu.Lock()
	c.CommandPreviewResult = summary
	c.mu.Unlock()
	return pd, summary
}

// --- Skills 管理动作 ---

func cloneSkillRecords(in []skills.SkillRecord) []skills.SkillRecord {
	if len(in) == 0 {
		return nil
	}
	out := make([]skills.SkillRecord, len(in))
	for i, r := range in {
		r.Resources = append([]string(nil), r.Resources...)
		out[i] = r
	}
	return out
}

// refreshCachedSkills 使用当前草稿配置对全局与工作区 Skills 目录执行一次离线扫描并更新缓存，
// 使界面在应用加载后、服务尚未启动前即可展示并管理 Skills 列表。
func (c *Controller) refreshCachedSkills() []skills.SkillRecord {
	c.mu.Lock()
	cfg := cloneConfig(c.DraftCfg)
	cfgPath := strings.TrimSpace(c.ConfigPath)
	c.mu.Unlock()

	var wsRoots map[string]*sandbox.WorkspaceRoot
	var wsOrder []string
	if cfg.Skills.AllowWorkspace && len(cfg.Workspaces) > 0 {
		enabledWS := cfg.EnabledWorkspaces()
		wsRoots = make(map[string]*sandbox.WorkspaceRoot, len(enabledWS))
		for _, ws := range enabledWS {
			root, err := sandbox.OpenWorkspace(ws, cfg.Security.Blacklist.ExtraPatterns)
			if err != nil {
				continue
			}
			wsRoots[ws.ID] = root
			wsOrder = append(wsOrder, ws.ID)
		}
		defer func() {
			for _, r := range wsRoots {
				_ = r.Close()
			}
		}()
	}

	dlpEng, _ := dlp.New(cfg.DLP)
	mgr := skills.NewManager(cfg.Skills, config.SkillsDirForConfig(cfgPath), wsRoots, wsOrder, dlpEng, nil)
	records := mgr.ListAll()

	c.mu.Lock()
	c.cachedSkills = cloneSkillRecords(records)
	c.mu.Unlock()
	return records
}

// persistSkillsPolicy 将已批准工作区哈希与禁用列表立即同步到 SavedCfg 并落盘到 config.yaml（不干扰其他未保存草稿）。
func (c *Controller) persistSkillsPolicy(approved map[string]string, disabled []string) error {
	c.mu.Lock()
	cfgPath := strings.TrimSpace(c.ConfigPath)
	nextSaved := cloneConfig(c.SavedCfg)
	c.mu.Unlock()

	if cfgPath == "" {
		return errors.New(tr("ctrl.config.no_path"))
	}
	if approved != nil {
		nextSaved.Skills.ApprovedWorkspace = make(map[string]string, len(approved))
		for k, v := range approved {
			nextSaved.Skills.ApprovedWorkspace[k] = v
		}
	} else {
		nextSaved.Skills.ApprovedWorkspace = nil
	}
	nextSaved.Skills.DisabledSkills = append([]string(nil), disabled...)

	if err := c.writeConfig(cfgPath, nextSaved); err != nil {
		return err
	}
	c.mu.Lock()
	c.SavedCfg = nextSaved
	c.mu.Unlock()
	return nil
}

// ReloadSkills 重新扫描全局与工作区 Skills；运行中同时同步推送 MCP 目录变更，停止态则刷新离线缓存。
func (c *Controller) ReloadSkills() error {
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()

	var records []skills.SkillRecord
	if rt != nil && rt.Skills() != nil {
		rt.Skills().Reload()
		records = rt.Skills().ListAll()
		c.mu.Lock()
		c.cachedSkills = cloneSkillRecords(records)
		c.mu.Unlock()
	} else {
		records = c.refreshCachedSkills()
	}
	active := 0
	for _, r := range records {
		if r.Status == skills.StatusActive {
			active++
		}
	}
	c.setStatusTitled(toastSuccess, "toast.updated", trf("skills.reloaded", active, len(records)))
	return nil
}

// WorkspaceSkillTarget 描述批量审批工作区 Skill 的目标标识。
type WorkspaceSkillTarget struct {
	WorkspaceID string
	Name        string
}

// ApproveWorkspaceSkills 批量批准多个工作区 Skill：仅执行一次离线扫描、一次配置落盘与一次缓存刷新，并汇总失败项。
func (c *Controller) ApproveWorkspaceSkills(targets []WorkspaceSkillTarget) (int, error) {
	if len(targets) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()

	var records []skills.SkillRecord
	if rt != nil && rt.Skills() != nil {
		records = rt.Skills().ListAll()
	} else {
		records = c.refreshCachedSkills()
	}
	available := make(map[string]string, len(records))
	for _, r := range records {
		if r.WorkspaceID != "" {
			prefix := r.WorkspaceID + "/"
			available[prefix+strings.TrimPrefix(r.Name, prefix)] = r.ContentHash
		}
	}

	approvedHashes := make(map[string]string, len(targets))
	var errs []string
	for _, tgt := range targets {
		wsID := strings.TrimSpace(tgt.WorkspaceID)
		rawName := strings.TrimPrefix(strings.TrimSpace(tgt.Name), wsID+"/")
		if wsID == "" || rawName == "" {
			errs = append(errs, "workspace id and skill name are required")
			continue
		}
		key := wsID + "/" + rawName
		hash := available[key]
		if hash == "" {
			errs = append(errs, fmt.Sprintf("%s: %v", key, skills.ErrSkillNotFound))
			continue
		}
		approvedHashes[key] = hash
	}

	if len(approvedHashes) == 0 {
		err := errors.New(strings.Join(errs, "; "))
		c.setError(err.Error())
		return 0, err
	}

	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	if cand.Skills.ApprovedWorkspace == nil {
		cand.Skills.ApprovedWorkspace = make(map[string]string, len(approvedHashes))
	}
	for k, h := range approvedHashes {
		cand.Skills.ApprovedWorkspace[k] = h
	}
	if c.RunningCfg != nil {
		if c.RunningCfg.Skills.ApprovedWorkspace == nil {
			c.RunningCfg.Skills.ApprovedWorkspace = make(map[string]string, len(approvedHashes))
		}
		for k, h := range approvedHashes {
			c.RunningCfg.Skills.ApprovedWorkspace[k] = h
		}
	}
	approvedCopy := make(map[string]string, len(cand.Skills.ApprovedWorkspace))
	for k, v := range cand.Skills.ApprovedWorkspace {
		approvedCopy[k] = v
	}
	disabledCopy := append([]string(nil), cand.Skills.DisabledSkills...)
	c.mu.Unlock()

	c.applyDraftUpdate(cand)
	persistErr := c.persistSkillsPolicy(approvedCopy, disabledCopy)
	if rt != nil && rt.Skills() != nil {
		rt.Skills().SyncPolicy(approvedCopy, disabledCopy)
		c.mu.Lock()
		c.cachedSkills = cloneSkillRecords(rt.Skills().ListAll())
		c.mu.Unlock()
	} else {
		c.refreshCachedSkills()
	}
	if persistErr != nil {
		c.setError(trf("ctrl.config.save_failed", persistErr))
		return len(approvedHashes), persistErr
	}
	if len(errs) > 0 {
		err := fmt.Errorf("approved %d skill(s), %d failed: %s", len(approvedHashes), len(errs), strings.Join(errs, "; "))
		c.setError(err.Error())
		return len(approvedHashes), err
	}
	c.setStatusTitled(toastSuccess, "toast.updated", trf("skills.approved_notice", fmt.Sprintf("%d skills", len(approvedHashes))))
	return len(approvedHashes), nil
}

// ApproveWorkspaceSkill 批准指定工作区 Skill 的当前内容哈希，支持运行期热生效与停止态离线审批，并自动持久化到配置文件。
func (c *Controller) ApproveWorkspaceSkill(wsID, name string) error {
	wsID = strings.TrimSpace(wsID)
	name = strings.TrimPrefix(strings.TrimSpace(name), wsID+"/")
	if wsID == "" || name == "" {
		err := errors.New("workspace id and skill name are required")
		c.setError(err.Error())
		return err
	}
	c.mu.Lock()
	rt := c.rt
	c.mu.Unlock()

	var hash string
	var err error
	if rt != nil && rt.Skills() != nil {
		hash, err = rt.Skills().ApproveWorkspaceSkill(wsID, name)
		if err != nil {
			c.setError(err.Error())
			return err
		}
	} else {
		records := c.refreshCachedSkills()
		for _, r := range records {
			if r.WorkspaceID == wsID && (r.Name == name || r.Name == wsID+"/"+name) {
				hash = r.ContentHash
				break
			}
		}
		if hash == "" {
			err = skills.ErrSkillNotFound
			c.setError(err.Error())
			return err
		}
	}

	c.mu.Lock()
	cand := cloneConfig(c.DraftCfg)
	if cand.Skills.ApprovedWorkspace == nil {
		cand.Skills.ApprovedWorkspace = make(map[string]string)
	}
	cand.Skills.ApprovedWorkspace[wsID+"/"+name] = hash
	if c.RunningCfg != nil {
		if c.RunningCfg.Skills.ApprovedWorkspace == nil {
			c.RunningCfg.Skills.ApprovedWorkspace = make(map[string]string)
		}
		c.RunningCfg.Skills.ApprovedWorkspace[wsID+"/"+name] = hash
	}
	approvedCopy := make(map[string]string, len(cand.Skills.ApprovedWorkspace))
	for k, v := range cand.Skills.ApprovedWorkspace {
		approvedCopy[k] = v
	}
	disabledCopy := append([]string(nil), cand.Skills.DisabledSkills...)
	c.mu.Unlock()

	c.applyDraftUpdate(cand)
	persistErr := c.persistSkillsPolicy(approvedCopy, disabledCopy)
	if rt != nil && rt.Skills() != nil {
		c.mu.Lock()
		c.cachedSkills = cloneSkillRecords(rt.Skills().ListAll())
		c.mu.Unlock()
	} else {
		c.refreshCachedSkills()
	}
	if persistErr != nil {
		c.setError(trf("ctrl.config.save_failed", persistErr))
		return persistErr
	}
	c.setStatusTitled(toastSuccess, "toast.updated", trf("skills.approved_notice", wsID+"/"+name))
	return nil
}

// RevokeWorkspaceSkill 撤销工作区 Skill 的批准状态（运行期立即下线，同时自动持久化到配置文件）。
func (c *Controller) RevokeWorkspaceSkill(wsID, name string) error {
	wsID = strings.TrimSpace(wsID)
	name = strings.TrimPrefix(strings.TrimSpace(name), wsID+"/")
	c.mu.Lock()
	rt := c.rt
	cand := cloneConfig(c.DraftCfg)
	if cand.Skills.ApprovedWorkspace != nil {
		delete(cand.Skills.ApprovedWorkspace, wsID+"/"+name)
	}
	if c.RunningCfg != nil && c.RunningCfg.Skills.ApprovedWorkspace != nil {
		delete(c.RunningCfg.Skills.ApprovedWorkspace, wsID+"/"+name)
	}
	var approvedCopy map[string]string
	if len(cand.Skills.ApprovedWorkspace) > 0 {
		approvedCopy = make(map[string]string, len(cand.Skills.ApprovedWorkspace))
		for k, v := range cand.Skills.ApprovedWorkspace {
			approvedCopy[k] = v
		}
	}
	disabledCopy := append([]string(nil), cand.Skills.DisabledSkills...)
	c.mu.Unlock()

	if rt != nil && rt.Skills() != nil {
		_ = rt.Skills().RevokeWorkspaceSkill(wsID, name)
	}
	c.applyDraftUpdate(cand)
	persistErr := c.persistSkillsPolicy(approvedCopy, disabledCopy)
	if rt != nil && rt.Skills() != nil {
		c.mu.Lock()
		c.cachedSkills = cloneSkillRecords(rt.Skills().ListAll())
		c.mu.Unlock()
	} else {
		c.refreshCachedSkills()
	}
	if persistErr != nil {
		c.setError(trf("ctrl.config.save_failed", persistErr))
		return persistErr
	}
	c.setStatusTitled(toastInfo, "toast.updated", trf("skills.revoked_notice", wsID+"/"+name))
	return nil
}

// SetSkillDisabled 禁用或重新启用指定 Skill（运行期热生效，停止态离线生效，并自动持久化到配置文件）。
func (c *Controller) SetSkillDisabled(name string, disable bool) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil
	}
	key := strings.ToLower(trimmed)
	c.mu.Lock()
	rt := c.rt
	cand := cloneConfig(c.DraftCfg)
	filtered := make([]string, 0, len(cand.Skills.DisabledSkills)+1)
	found := false
	for _, s := range cand.Skills.DisabledSkills {
		if strings.ToLower(strings.TrimSpace(s)) == key {
			found = true
			if disable {
				filtered = append(filtered, s)
			}
			continue
		}
		if strings.TrimSpace(s) != "" {
			filtered = append(filtered, s)
		}
	}
	if disable && !found {
		filtered = append(filtered, trimmed)
	}
	cand.Skills.DisabledSkills = filtered
	if c.RunningCfg != nil {
		c.RunningCfg.Skills.DisabledSkills = append([]string(nil), filtered...)
	}
	var approvedCopy map[string]string
	if len(cand.Skills.ApprovedWorkspace) > 0 {
		approvedCopy = make(map[string]string, len(cand.Skills.ApprovedWorkspace))
		for k, v := range cand.Skills.ApprovedWorkspace {
			approvedCopy[k] = v
		}
	}
	disabledCopy := append([]string(nil), filtered...)
	c.mu.Unlock()

	if rt != nil && rt.Skills() != nil {
		rt.Skills().SetDisabled(trimmed, disable)
	}
	c.applyDraftUpdate(cand)
	persistErr := c.persistSkillsPolicy(approvedCopy, disabledCopy)
	if rt != nil && rt.Skills() != nil {
		c.mu.Lock()
		c.cachedSkills = cloneSkillRecords(rt.Skills().ListAll())
		c.mu.Unlock()
	} else {
		c.refreshCachedSkills()
	}
	if persistErr != nil {
		c.setError(trf("ctrl.config.save_failed", persistErr))
		return persistErr
	}
	if disable {
		c.setStatusTitled(toastInfo, "toast.updated", trf("skills.disabled_notice", trimmed))
	} else {
		c.setStatusTitled(toastSuccess, "toast.updated", trf("skills.enabled_notice", trimmed))
	}
	return nil
}
