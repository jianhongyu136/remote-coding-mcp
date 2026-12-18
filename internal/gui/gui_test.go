package gui

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/headless"
	"github.com/vivaui/viva/ui"
	"github.com/vivaui/viva/ui/desktop"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

func TestOAuthStorageUsesOnlyCurrentDirectoryAndVersion(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	ctrl := NewController(ControllerOptions{InitialCfg: config.Default(), ConfigPath: configPath})
	const client = `{"client_id":"sample","client_name":"Sample","redirect_uris":["https://client.example/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}`
	current := `{"version":1,"clients":[` + client + `]}`
	oldPath := filepath.Join(dir, ".oauth-clients.json")
	if err := os.WriteFile(oldPath, []byte(current), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(ctrl.ListDynamicOAuthClients()) != 0 || ctrl.RemoveDynamicOAuthClient("sample") == nil {
		t.Fatal("unexpected read or update outside auths directory")
	}
	if b, err := os.ReadFile(oldPath); err != nil || string(b) != current {
		t.Fatal("unrelated file was modified")
	}
	stateDir := config.AuthsDirForConfig(configPath)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stateDir, "oauth-clients.json")
	for _, data := range []string{
		`{"clients":[` + client + `]}`,
		`{"version":2,"clients":[` + client + `]}`,
		`{"version":1,"clients":[{"client_id":"sample","redirect_uris":["https://client.example/cb"]}]}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if len(ctrl.ListDynamicOAuthClients()) != 0 || ctrl.RemoveDynamicOAuthClient("sample") == nil {
			t.Fatal("invalid registration file accepted")
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != data {
			t.Fatal("invalid registration file was rewritten")
		}
	}
}

func TestWindowlessControllerLifecycleReadOnlySecretErrorsAndDLPPreview(t *testing.T) {
	wsDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsDir, ".env.example"), []byte("K=1"), 0o600)
	_ = os.WriteFile(filepath.Join(wsDir, "app.txt"), []byte("ok\n"), 0o600)

	memStore := secretstore.NewMemoryStore()
	var auditBuf bytes.Buffer
	cfgPath := filepath.Join(t.TempDir(), "gui-config.yaml")

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"

	ctrl := NewController(ControllerOptions{
		ConfigPath:  cfgPath,
		InitialCfg:  cfg,
		SecretStore: memStore,
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
		StartHTTP: false, // 无网络沙箱测试仅启动进程内共享 runtime + MCPServer
	})

	// 1. 首次启动默认打开工作区页且服务停止
	if ctrl.ActiveTab != TabWorkspaces {
		t.Fatalf("first launch must open Workspaces tab, got %q", ctrl.ActiveTab)
	}
	if ctrl.RuntimeSnapshot().Running {
		t.Fatalf("service must stay stopped until user starts it")
	}

	// 2. 凭据库三种失败状态区分：缺失 / 锁定 / 不可用
	stMissing := ctrl.CheckBearerSecretStatus()
	if stMissing.State != "missing" || !stMissing.CanCreate {
		t.Fatalf("expected missing+CanCreate, got %+v", stMissing)
	}

	memStore.SetError(secretstore.ErrLocked)
	stLocked := ctrl.CheckBearerSecretStatus()
	if stLocked.State != "locked" || stLocked.CanCreate || !stLocked.CanRetry {
		t.Fatalf("locked store must NOT offer create/rotation, got %+v", stLocked)
	}
	if _, err := ctrl.CreateMissingBearerSecret(); err == nil {
		t.Fatalf("CreateMissingBearerSecret must fail when store is locked")
	}

	memStore.SetError(secretstore.ErrUnavailable)
	stUnavail := ctrl.CheckBearerSecretStatus()
	if stUnavail.State != "unavailable" || stUnavail.CanCreate || !stUnavail.CanRetry {
		t.Fatalf("unavailable store must NOT fallback to plaintext or create, got %+v", stUnavail)
	}

	// 恢复正常：仅在明确缺失时创建随机令牌，配置保存只写引用不写明文
	memStore.SetError(nil)
	created, err := ctrl.CreateMissingBearerSecret()
	if err != nil || !created {
		t.Fatalf("CreateMissingBearerSecret failed: created=%v err=%v", created, err)
	}
	tokVal, _ := memStore.Get("auth/bearer_token")

	// 3. 添加工作区、路径测试与保存配置
	if err := ctrl.AddWorkspace(config.WorkspaceConfig{ID: "app", Path: wsDir}); err != nil {
		t.Fatalf("AddWorkspace failed: %v", err)
	}
	if allowed, _ := ctrl.TestWorkspacePath("app", ".env.example"); allowed {
		t.Fatalf("expected .env.example to be blocked in path tester")
	}
	if allowed, _ := ctrl.TestWorkspacePath("app", "app.txt"); !allowed {
		t.Fatalf("expected app.txt to be allowed in path tester")
	}
	if err := ctrl.SaveConfig(); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	savedBytes, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(savedBytes), tokVal) {
		t.Fatalf("saved config leaked plaintext bearer token!")
	}
	if !strings.Contains(string(savedBytes), secretstore.PrefixSecret+"auth/bearer_token") {
		t.Fatalf("saved config missing secret reference:\n%s", string(savedBytes))
	}

	// 4. 启动实例 -> 同时与独立 CLI 实例隔离测试临时只读
	if err := ctrl.StartInstance(); err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	defer ctrl.StopInstance()

	// 创建第二个独立 CLI-like Runtime 验证临时只读不会跨实例影响
	cliCfg := config.Default()
	cliCfg.Server.Transport = config.TransportStdio
	cliCfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsDir}}
	var cliAudit bytes.Buffer
	cliRT, err := runtime.New(cliCfg, runtime.Options{
		AuditOptions: &audit.Options{Stderr: true, StderrWriter: &cliAudit},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliRT.Shutdown()

	ctrl.SetTempReadOnly(true)
	if !ctrl.RuntimeSnapshot().EffectiveReadOnly {
		t.Fatalf("GUI instance expected effective read-only after toggle")
	}
	if cliRT.Snapshot().EffectiveReadOnly {
		t.Fatalf("separate CLI instance must NOT be affected by GUI temp read-only")
	}

	// 5. 内存脱敏预览不写入任何审计事件（docs/06 第 4 节）
	previewSecret := "postgres://u:PreviewOnlySecret999@db:5432/prod"
	redacted, rules, err := ctrl.PreviewDLPRedaction("url = " + previewSecret)
	if err != nil || strings.Contains(redacted, "PreviewOnlySecret999") || len(rules) == 0 {
		t.Fatalf("PreviewDLPRedaction failed: redacted=%q rules=%v err=%v", redacted, rules, err)
	}
	if strings.Contains(auditBuf.String(), "PreviewOnlySecret999") || len(ctrl.RecentAuditEvents(100)) != 0 {
		t.Fatalf("DLP preview must NOT enter audit log: %q", auditBuf.String())
	}

	// 6. 无托盘环境模拟：ShouldHideOnWindowClose 必须返回 false，保证窗口关闭可正常退出不失联
	ctrl.TrayAvailable = false
	if ctrl.ShouldHideOnWindowClose() {
		t.Fatalf("must NOT hide window when tray is unavailable")
	}
	ctrl.TrayAvailable = true
	if !ctrl.ShouldHideOnWindowClose() {
		t.Fatalf("should hide window when tray is available and instance running")
	}

	// 7. 配置变更在运行期标为 PendingRestart
	if err := ctrl.SetDLPMode(config.DLPModeStrict); err != nil {
		t.Fatal(err)
	}
	if !ctrl.PendingRestart {
		t.Fatalf("expected PendingRestart=true after modifying config while running")
	}

	// 8. 自定义密钥写入系统凭据库（运行中即时热生效）、复制密钥、以及生成第三方 MCP 客户端 JSON（脱敏预览 vs 含密钥直拷）
	customKey := "my-custom-mcp-secret-987654321"
	if err := ctrl.SetBearerSecret(customKey); err != nil {
		t.Fatalf("SetBearerSecret failed: %v", err)
	}
	gotCopy, err := ctrl.ResolveBearerSecretForCopy()
	if err != nil || gotCopy != customKey {
		t.Fatalf("ResolveBearerSecretForCopy got (%q, %v), want %q", gotCopy, err, customKey)
	}
	if curTok, _ := ctrl.Runtime().CurrentBearerToken(); curTok != customKey {
		t.Fatalf("expected running runtime token to update immediately, got %q", curTok)
	}

	// 脱敏预览隐藏密钥，复制配置保留认证头并允许客户端协商协议版本。
	maskedJSON, err := ctrl.ClientMCPConfigJSON(false, "bearer")
	if err != nil || strings.Contains(maskedJSON, customKey) {
		t.Fatalf("masked MCP JSON must not leak secret: err=%v json=%s", err, maskedJSON)
	}
	fullJSON, err := ctrl.ClientMCPConfigJSON(true, "bearer")
	if err != nil {
		t.Fatalf("ClientMCPConfigJSON(includeSecret=true) failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(fullJSON), &parsed); err != nil {
		t.Fatalf("invalid third-party MCP JSON: %v\n%s", err, fullJSON)
	}
	servers := parsed["mcpServers"].(map[string]any)
	entry := servers["remote-coding-mcp"].(map[string]any)
	hdrs := entry["headers"].(map[string]any)
	if hdrs["Authorization"] != "Bearer "+customKey {
		t.Fatalf("expected Authorization Bearer customKey, got %v", hdrs["Authorization"])
	}
	if _, fixed := hdrs["Mcp-Protocol-Version"]; fixed {
		t.Fatal("client config forces the server minimum version")
	}
	oauthJSON, err := ctrl.ClientMCPConfigJSON(false, "oauth2")
	if err != nil || strings.Contains(oauthJSON, "headers") {
		t.Fatalf("OAuth configuration must allow protocol and credential negotiation: %v", err)
	}

	// 再次保存配置：确认配置文件只含 secret:// 引用，绝不含自定义密钥明文
	if err := ctrl.SaveConfig(); err != nil {
		t.Fatalf("SaveConfig after SetBearerSecret failed: %v", err)
	}
	savedAgain, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(savedAgain), customKey) {
		t.Fatalf("saved config leaked custom secret!")
	}
}

func TestWindowlessVivaDriverInteraction(t *testing.T) {
	prevLang := i18n.CurrentLang()
	t.Cleanup(func() { i18n.SetLanguage(prevLang) })
	wsDir := t.TempDir()
	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/bearer_token", "driver-test-token-1234567890")
	var auditBuf bytes.Buffer

	cfg := config.Default()
	cfg.UI.Language = i18n.LangZH
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsDir}}

	ctrl := NewController(ControllerOptions{
		InitialCfg:  cfg,
		SecretStore: memStore,
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
		StartHTTP: false,
	})
	defer ctrl.StopInstance()

	// 切到总览页，用 Viva app.NewDriver 在无窗口环境中真实点击“启动服务”与“开启临时只读”
	ctrl.ActiveTab = TabOverview
	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	theme := gfx.LightTheme()
	page := ui.NewPage(ui.PageConfig{View: view.Page, Theme: &theme})

	var canvas gfx.Canvas
	driver, err := app.NewDriver(desktop.Configure(page, app.Config{
		Width:       860,
		Height:      620,
		Invalidator: invalidator,
		Delivery:    &delivery,
	}), &canvas)
	if err != nil {
		t.Fatalf("Viva NewDriver failed: %v", err)
	}
	defer driver.Close()

	clickByLabel := func(label string) {
		t.Helper()
		for _, hit := range driver.Snapshot().Hits {
			if hit.Label == label && !hit.IsLabel {
				b := hit.Bounds
				if err := driver.Click(b.X+b.Width/2, b.Y+b.Height/2); err != nil {
					t.Fatalf("Click(%q) failed: %v", label, err)
				}
				return
			}
		}
		t.Fatalf("control %q not found in Viva hit tree", label)
	}

	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for !cond() {
			select {
			case <-driver.Wakes():
				if err := driver.Pump(); err != nil {
					t.Fatal(err)
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %s", desc)
			}
		}
	}

	clickByLabel("启动服务")
	waitFor("StartInstance running", func() bool { return ctrl.RuntimeSnapshot().Running })

	clickByLabel("开启临时只读")
	waitFor("SetTempReadOnly effective read-only", func() bool { return ctrl.RuntimeSnapshot().EffectiveReadOnly })

	// 验证审计导出与 context 安全停止
	_ = context.Background()
	clickByLabel("停止服务")
	waitFor("StopInstance stopped", func() bool { return !ctrl.RuntimeSnapshot().Running })
}

func TestHeadlessCustomTitlebarOAuthTabAndVisualCapture(t *testing.T) {
	wsA := filepath.Join(t.TempDir(), "remote-coding-mcp")
	wsB := filepath.Join(t.TempDir(), "web-console")
	_ = os.MkdirAll(wsA, 0o750)
	_ = os.MkdirAll(wsB, 0o750)
	_ = os.WriteFile(filepath.Join(wsA, "README.md"), []byte("hello"), 0o600)

	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/bearer_token", "visual-preview-token-123456")
	var auditBuf bytes.Buffer

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18080"
	cfg.Server.MinProtocolVersion = "2025-11-25"
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	cfg.Server.Auth.OAuth.Enabled = true
	cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "backend", Name: "Backend", Path: wsA, ReadOnly: false, ImageReadEnabled: new(true)},
		{ID: "frontend", Name: "Frontend", Path: wsB, ReadOnly: true, AllowDelete: false},
	}
	cfg.DLP.CustomValueRules = []config.CustomValueRule{
		{Name: "corp_token", Regex: `CORP-[A-Z0-9]{12}`},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath:  filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg:  cfg,
		SecretStore: memStore,
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
		StartHTTP: false,
	})
	if err := ctrl.StartInstance(); err != nil {
		t.Fatal(err)
	}
	defer ctrl.StopInstance()

	// 填充演示态（审批码、路径测试、脱敏预览、示例审计事件）
	rt := ctrl.Runtime()
	_ = rt.EnsureOAuthConsentCode()
	_, _ = ctrl.TestWorkspacePath("backend", ".env.production")
	_, _, _ = ctrl.PreviewDLPRedaction("dsn = postgres://u:MySecret99@db:5432/prod")
	rt.Audit().Record(audit.Event{
		Timestamp:   time.Now(),
		Tool:        "read_file",
		Source:      "builtin",
		WorkspaceID: "backend",
		TargetPath:  "internal/transport/oauth.go",
		Outcome:     audit.OutcomeAllowed,
		DLPRules:    []string{"db_connection_uri"},
		DurationMS:  4,
	})
	rt.Audit().Record(audit.Event{
		Timestamp:   time.Now(),
		Tool:        "write_file",
		Source:      "builtin",
		WorkspaceID: "frontend",
		TargetPath:  ".env.local",
		Outcome:     audit.OutcomeDenied,
		DenyReason:  "ERR_PERMISSION_DENIED",
		DurationMS:  1,
	})
	rt.Audit().Record(audit.Event{
		Timestamp:  time.Now(),
		Tool:       "oauth_token",
		Source:     "oauth",
		Outcome:    audit.OutcomeAllowed,
		DurationMS: 2,
	})

	ctrl.ActiveTab = TabOverview
	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	page := ui.NewPage(view.PageConfig())
	winCfg := desktop.Configure(page, BuildWindowConfig(view, invalidator, &delivery, nil))

	sess, err := headless.Open(winCfg, nil, headless.Options{Scale: 1})
	if err != nil {
		t.Fatalf("headless.Open failed: %v", err)
	}
	defer sess.Close()

	// 验证默认渲染出自定义标题栏与 MCP >= 2025-11-25 标识
	if err := sess.Expect("text", i18n.T("app.name")); err != nil {
		t.Fatalf("missing app title: %v", err)
	}
	if err := sess.Expect("text", "MCP >= 2025-11-25"); err != nil {
		t.Fatalf("missing MCP >= 2025-11-25 indicator: %v", err)
	}

	shotsDir := strings.TrimSpace(os.Getenv("RCM_GUI_SHOTS_DIR"))
	if shotsDir == "" {
		return
	}
	if err := os.MkdirAll(shotsDir, 0o750); err != nil {
		t.Fatal(err)
	}

	capture := func(tab Tab, dark bool, filename string) {
		t.Helper()
		view.SetDarkMode(dark)
		view.SetActiveTab(tab)
		sess.Frame()
		if err := sess.Screenshot(filepath.Join(shotsDir, filename)); err != nil {
			t.Fatalf("Screenshot(%s) failed: %v", filename, err)
		}
	}

	capture(TabOverview, false, "01_overview_light.png")
	capture(TabSessions, false, "02_sessions_light.png")
	capture(TabWorkspaces, false, "03_workspaces_light.png")
	capture(TabAuth, false, "04_auth_oauth_light.png")
	capture(TabPrivacy, false, "05_privacy_light.png")
	capture(TabExternal, false, "06_external_light.png")
	capture(TabAudit, false, "07_audit_light.png")
	capture(TabAdvanced, false, "08_advanced_light.png")
	capture(TabOverview, true, "09_overview_dark.png")
	capture(TabAuth, true, "10_auth_oauth_dark.png")

	// 捕获带未保存更改悬浮操作坞 + 右上角悬浮 Toast 栈的效果
	view.SetDarkMode(false)
	view.SetActiveTab(TabAuth)
	view.listenInput = "127.0.0.1:19090"
	view.pushToast(toastSuccess, "配置已校验", "协议监听地址已进入未保存更改状态，可点击底部操作条一键保存并重启", false)
	view.pushToast(toastError, "示例错误提示", "这是一个较长的验证错误消息，用于确认悬浮提示自动换行且不遮挡页面底部", true)
	sess.Frame()
	if err := sess.Screenshot(filepath.Join(shotsDir, "11_dirty_dock_and_toasts_light.png")); err != nil {
		t.Fatalf("Screenshot(11_dirty_dock_and_toasts_light.png) failed: %v", err)
	}

	// 捕获悬浮「系统凭据库 (secret://) 管理器」弹窗
	view.toasts = nil
	view.secretMgrKeyInput = "secret://auth/bearer_token"
	view.secretMgrStatus = ctrl.CheckSecretStatus("secret://auth/bearer_token")
	view.secretManagerOpen = true
	sess.Frame()
	if err := sess.Screenshot(filepath.Join(shotsDir, "19_secret_manager_modal.png")); err != nil {
		t.Fatalf("Screenshot(19_secret_manager_modal.png) failed: %v", err)
	}
	view.secretManagerOpen = false

	// 捕获悬浮「审计事件详情检查器」弹窗
	view.SetActiveTab(TabAudit)
	sampleEv := audit.Event{
		Timestamp:     time.Now(),
		RequestID:     "req-visual-001",
		SessionID:     "sess-demo-8841",
		Transport:     "streamable_http",
		ClientAddr:    "127.0.0.1:53214",
		Tool:          "read_file",
		Source:        "builtin",
		WorkspaceID:   "backend",
		TargetPath:    "internal/transport/oauth.go",
		Outcome:       audit.OutcomeAllowed,
		DLPTriggered:  true,
		DLPRules:      []string{"db_connection_uri", "corp_token"},
		DLPMatchCount: 2,
		DurationMS:    4,
	}
	if len(view.snap.AuditEvents) > 0 {
		sampleEv = view.snap.AuditEvents[0]
	}
	view.selectedAuditEvent = &sampleEv
	sess.Frame()
	if err := sess.Screenshot(filepath.Join(shotsDir, "20_audit_detail_modal.png")); err != nil {
		t.Fatalf("Screenshot(20_audit_detail_modal.png) failed: %v", err)
	}
	view.selectedAuditEvent = nil

	// 捕获带已配置外部 MCP 上游与已发现工具目录的页面
	view.snap.UpstreamsCfg = []config.UpstreamConfig{
		{
			ID:             "github",
			Enabled:        true,
			Workspaces:     []string{"backend"},
			Transport:      config.TransportStdio,
			Command:        "npx",
			Args:           []string{"-y", "@modelcontextprotocol/server-github"},
			Timeout:        "30s",
			MaxConcurrency: 4,
			AllowTools:     []string{"list_issues"},
			ToolAccess:     map[string]string{"list_issues": config.ToolAccessRead},
			DenyTools:      []string{"delete_repository"},
		},
	}
	view.discoveredTools["github"] = []DiscoveredToolInfo{
		{
			Name:         "list_issues",
			Description:  "List GitHub repository issues with optional state, assignee, label, and milestone filters across pages.",
			Approved:     true,
			Access:       config.ToolAccessRead,
			ReadOnlyHint: true,
		},
		{
			Name:         "create_pull_request",
			Description:  "Create a new pull request against the target base branch. Requires explicit write approval before exposure.",
			Approved:     false,
			Paused:       true,
			PauseReason:  "上游工具输入 Schema 发生变更，请复核后重新批准",
		},
	}
	view.SetActiveTab(TabExternal)
	sess.Frame()
	if err := sess.Screenshot(filepath.Join(shotsDir, "22_external_with_upstream_and_tools.png")); err != nil {
		t.Fatalf("Screenshot(22_external_with_upstream_and_tools.png) failed: %v", err)
	}

	// 窄屏最小宽度 (1020x660) 全量视觉验证
	var narrowDelivery app.Delivery
	narrowInvalidator := new(app.Invalidator)
	narrowView := NewView(ctrl, &narrowDelivery, narrowInvalidator, nil)
	narrowView.listenInput = "127.0.0.1:19090"
	narrowCfg := BuildWindowConfig(narrowView, narrowInvalidator, &narrowDelivery, nil)
	narrowCfg.Width = windowMinWidth
	narrowCfg.Height = windowMinHeight
	narrowSess, err := headless.Open(desktop.Configure(ui.NewPage(narrowView.PageConfig()), narrowCfg), nil, headless.Options{Scale: 1})
	if err != nil {
		t.Fatalf("headless.Open(narrow) failed: %v", err)
	}
	defer narrowSess.Close()
	captureNarrow := func(tab Tab, filename string) {
		t.Helper()
		narrowView.SetActiveTab(tab)
		narrowSess.Frame()
		if err := narrowSess.Screenshot(filepath.Join(shotsDir, filename)); err != nil {
			t.Fatalf("Screenshot(%s) failed: %v", filename, err)
		}
	}
	captureNarrow(TabOverview, "12_narrow_overview.png")
	captureNarrow(TabWorkspaces, "13_narrow_workspaces.png")
	captureNarrow(TabAuth, "14_narrow_auth.png")
	captureNarrow(TabExternal, "15_narrow_external.png")
	captureNarrow(TabAudit, "16_narrow_audit.png")
	captureNarrow(TabAdvanced, "17_narrow_advanced.png")
}

func TestSessionManagementAndExternalMCPControls(t *testing.T) {
	prevLang := i18n.CurrentLang()
	t.Cleanup(func() { i18n.SetLanguage(prevLang) })
	wsDir := t.TempDir()
	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/bearer_token", "test-session-token-123456")

	cfg := config.Default()
	cfg.UI.Language = i18n.LangZH
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "App", Path: wsDir}}

	var auditBuf bytes.Buffer
	ctrl := NewController(ControllerOptions{
		ConfigPath:  filepath.Join(t.TempDir(), "gui-sessions-config.yaml"),
		InitialCfg:  cfg,
		SecretStore: memStore,
		AuditOptions: &audit.Options{
			Stderr:            true,
			StderrWriter:      &auditBuf,
			DefaultQueryLimit: 100,
		},
		StartHTTP: false,
	})
	if err := ctrl.StartInstance(); err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	defer ctrl.StopInstance()

	// 1. 建立进程内 MCP 会话，验证实时连接可见并记录调用元数据
	tClient, tServer := mcp.NewInMemoryTransports()
	srvCtx, cancelSrv := context.WithCancel(transport.WithCallMeta(context.Background(), "alice", "streamable_http", "127.0.0.1"))
	defer cancelSrv()
	go func() {
		_ = ctrl.mcpSrv.Server().Run(srvCtx, tServer)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "gui-test-client", Version: "1.0.0"}, nil)
	clientSess, err := client.Connect(context.Background(), tClient, nil)
	if err != nil {
		t.Fatalf("client.Connect failed: %v", err)
	}
	defer clientSess.Close()

	if _, err := clientSess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_workspaces"}); err != nil {
		t.Fatalf("CallTool(list_workspaces) failed: %v", err)
	}

	sessions := ctrl.ActiveSessions()
	if len(sessions) != 1 {
		t.Fatalf("expected 1 active session, got %d", len(sessions))
	}
	if sessions[0].Principal != "alice" || sessions[0].LastTool != "list_workspaces" || sessions[0].RequestCount < 1 {
		t.Fatalf("unexpected session metadata: %+v", sessions[0])
	}
	snap := ctrl.BuildViewSnapshot(50)
	if len(snap.Sessions) != 1 {
		t.Fatalf("expected BuildViewSnapshot to include 1 session, got %d", len(snap.Sessions))
	}

	// 断开单个会话后，活跃连接应清零
	if !ctrl.DisconnectSession(sessions[0].SessionID) {
		t.Fatalf("DisconnectSession(%q) returned false", sessions[0].SessionID)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(ctrl.ActiveSessions()) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(ctrl.ActiveSessions()); got != 0 {
		t.Fatalf("expected 0 active sessions after disconnect, got %d", got)
	}

	// 2. 外部 MCP 上游添加、启停切换与删除
	if err := ctrl.AddUpstream(config.UpstreamConfig{
		ID:         "git_ext",
		Workspaces: []string{"app"},
		Enabled:    false,
		Transport:  config.TransportStdio,
		Command:   "echo",
		Args:      []string{"ok"},
	}); err != nil {
		t.Fatalf("AddUpstream(stdio) failed: %v", err)
	}
	if err := ctrl.SetUpstreamEnabled("git_ext", true); err != nil {
		t.Fatalf("SetUpstreamEnabled(true) failed: %v", err)
	}
	snap = ctrl.BuildViewSnapshot(50)
	if len(snap.UpstreamsCfg) != 1 || !snap.UpstreamsCfg[0].Enabled {
		t.Fatalf("expected git_ext to be enabled in snapshot, got %+v", snap.UpstreamsCfg)
	}
	if err := ctrl.RemoveUpstream("git_ext"); err != nil {
		t.Fatalf("RemoveUpstream failed: %v", err)
	}
	if got := len(ctrl.BuildViewSnapshot(50).UpstreamsCfg); got != 0 {
		t.Fatalf("expected 0 upstreams after removal, got %d", got)
	}

	// 2.5 受控命令执行全局与工作区开关
	if err := ctrl.UpdateExecConfig(true, config.ExecModeDevelopment, true, false); err != nil {
		t.Fatalf("UpdateExecConfig failed: %v", err)
	}
	if err := ctrl.SetWorkspaceExecEnabled("app", true); err != nil {
		t.Fatalf("SetWorkspaceExecEnabled failed: %v", err)
	}
	snap = ctrl.BuildViewSnapshot(50)
	if !snap.Exec.Enabled || snap.Exec.Mode != config.ExecModeDevelopment || !snap.Exec.AllowStaticToken {
		t.Fatalf("unexpected Exec config in snapshot: %+v", snap.Exec)
	}
	if len(snap.Workspaces) != 1 || !snap.Workspaces[0].ExecEnabled {
		t.Fatalf("expected workspace app ExecEnabled=true, got %+v", snap.Workspaces)
	}

	// 3. 无头渲染验证：会话管理、工作区命令执行、外部 MCP 与审计日志自动刷新控件均可正常渲染
	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	page := ui.NewPage(view.PageConfig())
	winCfg := desktop.Configure(page, BuildWindowConfig(view, invalidator, &delivery, nil))
	sess, err := headless.Open(winCfg, nil, headless.Options{Scale: 1})
	if err != nil {
		t.Fatalf("headless.Open failed: %v", err)
	}
	defer sess.Close()

	view.SetActiveTab(TabSessions)
	sess.Frame()
	if err := sess.Expect("text", "会话管理"); err != nil {
		t.Fatalf("TabSessions render failed: %v", err)
	}

	view.SetActiveTab(TabWorkspaces)
	sess.Frame()
	if err := sess.Expect("text", "受控命令执行 (run_command)"); err != nil {
		t.Fatalf("TabWorkspaces exec panel missing: %v", err)
	}

	view.SetActiveTab(TabExternal)
	sess.Frame()
	if err := sess.Expect("text", "外部 MCP"); err != nil {
		t.Fatalf("TabExternal render failed: %v", err)
	}

	view.SetActiveTab(TabAudit)
	sess.Frame()
	if err := sess.Expect("text", "自动刷新"); err != nil {
		t.Fatalf("TabAudit auto-refresh toggle missing: %v", err)
	}
}

func TestCommandApprovalQueueAndBanner(t *testing.T) {
	prevLang := i18n.CurrentLang()
	t.Cleanup(func() { i18n.SetLanguage(prevLang) })
	wsDir := t.TempDir()
	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/bearer_token", "approval-test-token-123456")

	cfg := config.Default()
	cfg.UI.Language = i18n.LangZH
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "App", Path: wsDir, ExecEnabled: true}}
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment

	var auditBuf bytes.Buffer
	ctrl := NewController(ControllerOptions{
		ConfigPath:  filepath.Join(t.TempDir(), "gui-approval-config.yaml"),
		InitialCfg:  cfg,
		SecretStore: memStore,
		AuditOptions: &audit.Options{
			Stderr:            true,
			StderrWriter:      &auditBuf,
			DefaultQueryLimit: 100,
		},
		StartHTTP: false,
	})
	if err := ctrl.StartInstance(); err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	defer ctrl.StopInstance()

	notified := make(chan bool, 2)
	ctrl.SetApprovalNotify(func(hasNew bool) {
		select {
		case notified <- hasNew:
		default:
		}
	})

	respCh := make(chan command.ApprovalResponse, 1)
	errCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		resp, err := ctrl.approvalBroker.RequestApproval(ctx, command.ApprovalPrompt{
			ID:             "ap-1",
			WorkspaceID:    "app",
			CWD:            ".",
			Command:        "git",
			ExecutablePath: "C:/Program Files/Git/cmd/git.exe",
			Args:           []string{"commit", "-m", "test"},
			EffectiveMode:  config.ExecModeDevelopment,
			CanRemember:    true,
			AllowSession:   true,
			AllowWorkspace: true,
			ExpiresAt:      time.Now().Add(30 * time.Second),
			Caller: command.Caller{
				Principal: "oauth:alice",
				AuthKind:  command.AuthOAuth,
				Transport: config.TransportStreamableHTTP,
			},
		})
		respCh <- resp
		errCh <- err
	}()

	select {
	case hasNew := <-notified:
		if !hasNew {
			t.Fatalf("expected hasNew=true notification on new approval")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for approval notification")
	}

	pending := ctrl.PendingApprovals()
	if len(pending) != 1 || pending[0].ID != "ap-1" {
		t.Fatalf("unexpected pending approvals: %+v", pending)
	}

	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	page := ui.NewPage(view.PageConfig())
	winCfg := desktop.Configure(page, BuildWindowConfig(view, invalidator, &delivery, nil))
	sess, err := headless.Open(winCfg, nil, headless.Options{Scale: 1})
	if err != nil {
		t.Fatalf("headless.Open failed: %v", err)
	}
	defer sess.Close()
	sess.Frame()
	if err := sess.Expect("text", "待审批受控命令 (1)"); err != nil {
		t.Fatalf("approval banner title missing: %v", err)
	}
	if err := sess.Expect("text", "允许本次"); err != nil {
		t.Fatalf("approval allow-once button missing: %v", err)
	}

	if shotsDir := strings.TrimSpace(os.Getenv("RCM_GUI_SHOTS_DIR")); shotsDir != "" {
		_ = os.MkdirAll(shotsDir, 0o750)
		if err := sess.Screenshot(filepath.Join(shotsDir, "18_approval_modal.png")); err != nil {
			t.Fatalf("Screenshot(18_approval_modal.png) failed: %v", err)
		}
		view.SetDarkMode(true)
		sess.Frame()
		if err := sess.Screenshot(filepath.Join(shotsDir, "21_approval_modal_dark.png")); err != nil {
			t.Fatalf("Screenshot(21_approval_modal_dark.png) failed: %v", err)
		}
		view.SetDarkMode(false)
	}

	if !ctrl.ResolveApproval("ap-1", command.ApprovalOnce) {
		t.Fatalf("ResolveApproval(ap-1) returned false")
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RequestApproval returned error: %v", err)
		}
		resp := <-respCh
		if resp.ApprovalID != "ap-1" || resp.Scope != command.ApprovalOnce {
			t.Fatalf("unexpected approval response: %+v", resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for RequestApproval to unblock")
	}

	deadline := time.Now().Add(time.Second)
	for len(ctrl.PendingApprovals()) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(ctrl.PendingApprovals()); got != 0 {
		t.Fatalf("expected 0 pending approvals after resolve, got %d", got)
	}
}

func TestUnifiedDirtyTrackingFullFeatureCoverageAndWindowConfig(t *testing.T) {
	wsDir := t.TempDir()
	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/bearer_token", "unified-test-token-123456")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "App", Path: wsDir, ExecEnabled: true}}
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment

	var auditBuf bytes.Buffer
	ctrl := NewController(ControllerOptions{
		ConfigPath:  cfgPath,
		InitialCfg:  cfg,
		SecretStore: memStore,
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
		StartHTTP: false,
	})
	defer ctrl.StopInstance()

	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)

	// 1. 窗口最小宽度已调大，且全局 EllipsisTooltips 启用
	winCfg := BuildWindowConfig(view, invalidator, &delivery, nil)
	if winCfg.MinWidth < 1020 {
		t.Fatalf("expected MinWidth >= 1020, got %d", winCfg.MinWidth)
	}
	if !view.PageConfig().EllipsisTooltips {
		t.Fatalf("expected EllipsisTooltips=true in PageConfig")
	}

	// 2. 初始无未保存更改
	if ds := view.computeDirtyState(); ds.HasUnsaved || ds.HasFormEdits {
		t.Fatalf("expected clean initial dirty state, got %+v", ds)
	}

	// 3. 在多个页面修改表单输入（尚未点击保存）-> 立即精准标记对应 Tab 与 Section 为脏
	view.listenInput = "127.0.0.1:19876"
	view.oauthEnabled = true
	view.oauthResourceURLInput = "https://mcp.example.com/mcp"
	view.oauthIssuerInput = "https://mcp.example.com"
	view.oauthExpectedAudInput = "remote-coding-mcp"
	view.oauthAccessTTLInput = "2h"
	view.oauthRefreshTTLInput = "48h"
	view.oauthClockSkewInput = "45s"
	view.globalExtraBL.Set([]string{"*.secret", "secrets/**"})
	view.budgetMaxFileBytes = "4194304"

	ds := view.computeDirtyState()
	if !ds.HasUnsaved || !ds.HasFormEdits {
		t.Fatalf("expected HasUnsaved & HasFormEdits after form edits, got %+v", ds)
	}
	if !ds.DirtyTabs[TabAuth] || !ds.DirtyTabs[TabWorkspaces] || !ds.DirtyTabs[TabAdvanced] {
		t.Fatalf("expected Auth/Workspaces/Advanced tabs marked dirty, got %+v", ds.DirtyTabs)
	}

	// 4. 原子提交并落盘 -> 全部字段（含 OAuth ResourceURL/Issuer/TTL/ClockSkew）完整持久化
	patch := view.captureFormPatch(ds)
	if err := ctrl.BatchApplyConfig(patch.applyTo, true, false); err != nil {
		t.Fatalf("BatchApplyConfig failed: %v", err)
	}
	view.snap = ctrl.BuildViewSnapshot(100)
	view.syncFormsFromSnapshot(view.snap)
	if dsAfter := view.computeDirtyState(); dsAfter.HasUnsaved || dsAfter.HasFormEdits {
		t.Fatalf("expected clean state after save, got %+v", dsAfter)
	}

	// 从磁盘重载验证持久化完整无丢失
	if err := ctrl.ReloadConfigFromDisk(); err != nil {
		t.Fatalf("ReloadConfigFromDisk failed: %v", err)
	}
	reloaded := ctrl.BuildViewSnapshot(100)
	if reloaded.ListenAddr != "127.0.0.1:19876" ||
		reloaded.OAuth.ResourceURL != "https://mcp.example.com/mcp" ||
		reloaded.OAuth.Issuer != "https://mcp.example.com" ||
		reloaded.OAuth.ExpectedAudience != "remote-coding-mcp" ||
		reloaded.OAuth.AccessTokenTTL != "2h" ||
		reloaded.OAuth.RefreshTokenTTL != "48h" ||
		reloaded.OAuth.ClockSkew != "45s" ||
		reloaded.SecurityMaxFileBytes != 4194304 ||
		len(reloaded.GlobalExtraBlacklist) != 2 {
		t.Fatalf("reloaded config mismatch: listen=%q oauth=%+v maxFile=%d bl=%v",
			reloaded.ListenAddr, reloaded.OAuth, reloaded.SecurityMaxFileBytes, reloaded.GlobalExtraBlacklist)
	}

	// 5. 通用系统凭据管理（secret:// 写入、检查、删除）
	if err := ctrl.SetNamedSecret("secret://upstreams/github/token", "gh-secret-value-123"); err != nil {
		t.Fatalf("SetNamedSecret failed: %v", err)
	}
	if st := ctrl.CheckSecretStatus("secret://upstreams/github/token"); st.State != "ok" {
		t.Fatalf("expected ok status for named secret, got %+v", st)
	}
	if err := ctrl.DeleteNamedSecret("secret://upstreams/github/token"); err != nil {
		t.Fatalf("DeleteNamedSecret failed: %v", err)
	}
	if st := ctrl.CheckSecretStatus("secret://upstreams/github/token"); st.State != "missing" {
		t.Fatalf("expected missing status after delete, got %+v", st)
	}

	// 6. 自定义字段名脱敏规则 + JSON 预览测试
	if err := ctrl.AddCustomFieldRule("corp_key", `(?i)^corp_secret$`); err != nil {
		t.Fatalf("AddCustomFieldRule failed: %v", err)
	}
	redactedJSON, rules, err := ctrl.PreviewDLPRedaction(`{"corp_secret": "super-top-secret-999", "ok": "hello"}`)
	if err != nil || strings.Contains(redactedJSON, "super-top-secret-999") || len(rules) == 0 {
		t.Fatalf("JSON field-rule DLP preview failed: err=%v rules=%v out=%s", err, rules, redactedJSON)
	}

	// 7. 命令策略 Dry-Run 预检
	pd, summary := ctrl.PreviewCommandPolicy("app", "git status", ".")
	if pd.Decision != command.DecisionAllow || !strings.Contains(summary, "allow |") {
		t.Fatalf("expected git status allowed in development mode, got decision=%q summary=%q", pd.Decision, summary)
	}
	pdAsk, _ := ctrl.PreviewCommandPolicy("app", "git push origin main", ".")
	if pdAsk.Decision != command.DecisionAsk {
		t.Fatalf("expected git push to require approval, got %+v", pdAsk)
	}

	// 8. 预注册静态 OAuth 客户端增删
	if err := ctrl.AddOAuthClient(config.OAuthClientConfig{
		ClientID:     "cursor-local",
		ClientName:   "Cursor",
		RedirectURIs: []string{"http://127.0.0.1:8787/cb"},
	}); err != nil {
		t.Fatalf("AddOAuthClient failed: %v", err)
	}
	if len(ctrl.BuildViewSnapshot(50).OAuth.Clients) != 1 {
		t.Fatalf("expected 1 static OAuth client")
	}
	if err := ctrl.RemoveOAuthClient("cursor-local"); err != nil {
		t.Fatalf("RemoveOAuthClient failed: %v", err)
	}
}

func TestGUILanguageHotSwitchAndPersistence(t *testing.T) {
	prevLang := i18n.CurrentLang()
	t.Cleanup(func() { i18n.SetLanguage(prevLang) })

	wsDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "i18n-config.yaml")
	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/bearer_token", "i18n-gui-token-1234567890")

	cfg := config.Default()
	cfg.UI.Language = i18n.LangZH
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "App", Path: wsDir}}

	var auditBuf bytes.Buffer
	ctrl := NewController(ControllerOptions{
		ConfigPath:  cfgPath,
		InitialCfg:  cfg,
		SecretStore: memStore,
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
		StartHTTP: false,
	})
	if err := ctrl.SaveConfig(); err != nil {
		t.Fatalf("initial SaveConfig failed: %v", err)
	}
	if err := ctrl.StartInstance(); err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	defer ctrl.StopInstance()

	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	page := ui.NewPage(view.PageConfig())
	winCfg := desktop.Configure(page, BuildWindowConfig(view, invalidator, &delivery, nil))
	sess, err := headless.Open(winCfg, nil, headless.Options{Scale: 1})
	if err != nil {
		t.Fatalf("headless.Open failed: %v", err)
	}
	defer sess.Close()

	// 1. Starts in zh-CN
	view.SetActiveTab(TabOverview)
	sess.Frame()
	if err := sess.Expect("text", "服务总览"); err != nil {
		t.Fatalf("expected zh-CN overview title, got: %v", err)
	}

	// 2. Hot-switch to English via Controller + View (must NOT trigger PendingRestart or dirty state)
	if err := ctrl.SetUILanguage(i18n.LangEN); err != nil {
		t.Fatalf("SetUILanguage(en) failed: %v", err)
	}
	if ctrl.PendingRestart {
		t.Fatalf("changing ui.language must NOT trigger PendingRestart")
	}
	view.snap = ctrl.BuildViewSnapshot(100)
	if ds := view.computeDirtyState(); ds.HasUnsaved || ds.HasFormEdits {
		t.Fatalf("changing ui.language must NOT mark config dirty, got %+v", ds)
	}

	sess.Frame()
	if err := sess.Expect("text", "Service Overview"); err != nil {
		t.Fatalf("expected en overview title after hot switch, got: %v", err)
	}
	view.SetActiveTab(TabWorkspaces)
	sess.Frame()
	if err := sess.Expect("text", "Workspaces & Path Sandbox"); err != nil {
		t.Fatalf("expected en workspaces title after hot switch, got: %v", err)
	}
	view.SetActiveTab(TabAudit)
	sess.Frame()
	if err := sess.Expect("text", "Audit Logs"); err != nil {
		t.Fatalf("expected en audit title after hot switch, got: %v", err)
	}
	view.SetActiveTab(TabAdvanced)
	sess.Frame()
	if err := sess.Expect("text", buildinfo.Short()); err != nil {
		t.Fatalf("expected sidebar build version %q on screen, got: %v", buildinfo.Short(), err)
	}

	// 3. Reload from disk confirms ui.language=en was persisted and re-applies active i18n language
	i18n.SetLanguage(i18n.LangZH)
	if err := ctrl.ReloadConfigFromDisk(); err != nil {
		t.Fatalf("ReloadConfigFromDisk failed: %v", err)
	}
	if got := ctrl.BuildViewSnapshot(50).UILanguage; got != i18n.LangEN {
		t.Fatalf("expected persisted ui.language=%q, got %q", i18n.LangEN, got)
	}
	if got := i18n.CurrentLang(); got != i18n.LangEN {
		t.Fatalf("expected ReloadConfigFromDisk to sync active language to %q, got %q", i18n.LangEN, got)
	}

	// 4. Switch back to zh-CN
	if err := ctrl.SetUILanguage(i18n.LangZH); err != nil {
		t.Fatalf("SetUILanguage(zh-CN) failed: %v", err)
	}
	view.SetActiveTab(TabOverview)
	sess.Frame()
	if err := sess.Expect("text", "服务总览"); err != nil {
		t.Fatalf("expected zh-CN overview title after switching back, got: %v", err)
	}
}

func TestGUIRegressionFixes(t *testing.T) {
	wsDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	// 1. OAuth-only config must NOT be forced to secret://auth/bearer_token by NewController
	cfgOAuth := config.Default()
	cfgOAuth.Server.Auth.BearerTokenRef = ""
	cfgOAuth.Server.Auth.OAuth.Enabled = true
	cfgOAuth.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfgOAuth.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsDir}}

	ctrlOAuth := NewController(ControllerOptions{
		ConfigPath:  cfgPath,
		InitialCfg:  cfgOAuth,
		SecretStore: secretstore.NewMemoryStore(),
		StartHTTP:   false,
	})
	if ctrlOAuth.DraftCfg.Server.Auth.BearerTokenRef != "" {
		t.Fatalf("OAuth-only config must preserve empty BearerTokenRef, got %q", ctrlOAuth.DraftCfg.Server.Auth.BearerTokenRef)
	}

	// 2. ApproveUpstreamTool must remove the tool from DenyTools
	cfgUp := config.Default()
	cfgUp.Server.Auth.AllowLocalNoAuth = true
	cfgUp.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsDir}}
	cfgUp.Upstreams = []config.UpstreamConfig{
		{
			ID:         "up1",
			Enabled:    false,
			Workspaces: []string{"app"},
			Transport:  config.TransportStdio,
			Command:   "mock",
			DenyTools: []string{"status", "danger"},
		},
	}
	ctrl := NewController(ControllerOptions{
		ConfigPath:  cfgPath,
		InitialCfg:  cfgUp,
		SecretStore: secretstore.NewMemoryStore(),
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &bytes.Buffer{},
		},
		StartHTTP: false,
	})
	if err := ctrl.ApproveUpstreamTool("up1", "status", config.ToolAccessRead); err != nil {
		t.Fatalf("ApproveUpstreamTool failed: %v", err)
	}
	for _, d := range ctrl.DraftCfg.Upstreams[0].DenyTools {
		if d == "status" {
			t.Fatalf("ApproveUpstreamTool left %q in DenyTools: %v", "status", ctrl.DraftCfg.Upstreams[0].DenyTools)
		}
	}

	// 3. SetNamedSecret / DeleteNamedSecret reject env:// even with leading spaces
	if err := ctrl.SetNamedSecret("  env://MY_TOKEN", "val"); err == nil {
		t.Fatal("SetNamedSecret must reject leading-space env:// ref")
	}
	if err := ctrl.DeleteNamedSecret("  env://MY_TOKEN"); err == nil {
		t.Fatal("DeleteNamedSecret must reject leading-space env:// ref")
	}

	// 4. parseKeyValueLines / formatKeyValueLines preserve ';' and '=' in values
	inMap := map[string]string{
		"Accept":        "text/html; q=0.9",
		"Authorization": "Basic dXNlcjpwYXNz==",
		"PATH":          `C:\a;C:\b`,
	}
	formatted := formatKeyValueLines(inMap)
	parsed := parseKeyValueLines(formatted)
	for k, want := range inMap {
		if got := parsed[k]; got != want {
			t.Fatalf("round-trip key %q: got %q, want %q (formatted=%q)", k, got, want, formatted)
		}
	}
	colonParsed := parseKeyValueLines("Authorization: Basic dXNlcjpwYXNz==\nX-Param: a=b; c=d")
	if colonParsed["Authorization"] != "Basic dXNlcjpwYXNz==" || colonParsed["X-Param"] != "a=b; c=d" {
		t.Fatalf("colon header parse mismatch: %+v", colonParsed)
	}

	// 5. Streaming ExportAuditJSONL writes valid JSONL atomically without temp leftovers
	if err := ctrl.StartInstance(); err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	defer ctrl.StopInstance()
	exportDir := t.TempDir()
	exportPath := filepath.Join(exportDir, "export.jsonl")
	if err := ctrl.ExportAuditJSONL(exportPath); err != nil {
		t.Fatalf("ExportAuditJSONL failed: %v", err)
	}
	entries, err := os.ReadDir(exportDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "export.jsonl" {
		t.Fatalf("expected only export.jsonl after atomic streaming export, got %d entries", len(entries))
	}
}
