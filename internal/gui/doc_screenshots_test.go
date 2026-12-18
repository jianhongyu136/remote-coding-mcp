//go:build docshots

package gui

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/headless"
	"github.com/vivaui/viva/ui"
	"github.com/vivaui/viva/ui/desktop"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
)

func TestGenerateDocScreenshots(t *testing.T) {
	i18n.SetLanguage("zh-CN")

	wsA := filepath.Join(t.TempDir(), "my-app")
	wsB := filepath.Join(t.TempDir(), "docs-site")
	if err := os.MkdirAll(wsA, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(wsB, 0o750); err != nil {
		t.Fatal(err)
	}

	memStore := secretstore.NewMemoryStore()
	if err := memStore.Set("auth/bearer_token", "demo-bearer-token-value-for-screenshots-123456"); err != nil {
		t.Fatal(err)
	}
	var auditBuf bytes.Buffer

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18080"
	cfg.Server.MinProtocolVersion = "2025-11-25"
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/bearer_token"
	cfg.Server.Auth.OAuth.Enabled = true
	cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfg.Server.HTTPSecurity.PublicURL = "https://quiet-marble-otter.trycloudflare.com"
	cfg.Server.HTTPSecurity.AllowedOrigins = []string{"https://gemini.google.com"}
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "My App", Path: wsA, ReadOnly: false, ImageReadEnabled: new(true), AllowDelete: false},
		{ID: "docs", Name: "Docs Site", Path: wsB, ReadOnly: true, ImageReadEnabled: new(false), AllowDelete: false},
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

	rt := ctrl.Runtime()
	_ = rt.EnsureOAuthConsentCode()
	rt.Audit().Record(audit.Event{
		Timestamp:   time.Now().Add(-30 * time.Second),
		Tool:        "oauth_token",
		Source:      "oauth",
		Outcome:     audit.OutcomeAllowed,
		DurationMS:  3,
	})
	rt.Audit().Record(audit.Event{
		Timestamp:    time.Now().Add(-15 * time.Second),
		Tool:         "read_file",
		Source:       "builtin",
		WorkspaceID:  "app",
		TargetPath:   "internal/transport/oauth.go",
		Outcome:      audit.OutcomeAllowed,
		DLPTriggered: true,
		DLPRules:     []string{"secret_assignment"},
		DurationMS:   4,
	})
	rt.Audit().Record(audit.Event{
		Timestamp:   time.Now().Add(-5 * time.Second),
		Tool:        "read_file",
		Source:      "builtin",
		WorkspaceID: "docs",
		TargetPath:  ".env.local",
		Outcome:     audit.OutcomeDenied,
		DenyReason:  "ERR_PERMISSION_DENIED",
		DurationMS:  1,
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

	outDir := filepath.Join("..", "..", "docs", "images")
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		t.Fatal(err)
	}

	capture := func(tab Tab, filename string) {
		t.Helper()
		view.SetDarkMode(false)
		view.SetActiveTab(tab)
		view.snap = ctrl.BuildViewSnapshot(100)
		_ = sess.Frame()
		target := filepath.Join(outDir, filename)
		if err := sess.Screenshot(target); err != nil {
			t.Fatalf("Screenshot(%s) failed: %v", target, err)
		}
		t.Logf("saved %s", target)
	}

	capture(TabOverview, "gui-overview.png")
	capture(TabWorkspaces, "gui-workspaces.png")
	capture(TabAuth, "gui-auth-oauth.png")
	capture(TabAudit, "gui-audit.png")
}
