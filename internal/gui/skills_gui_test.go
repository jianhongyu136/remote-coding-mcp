package gui

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"
	"github.com/vivaui/viva/ui/desktop"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
)

func writeGUISkillFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}

func TestSkillsGUICycleAndRender(t *testing.T) {
	wsDir := t.TempDir()
	skillsDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	writeGUISkillFile(t, skillsDir, "go-style/SKILL.md", `---
name: go-style
description: Go formatting and review rules
---
Always run gofmt.
`)
	writeGUISkillFile(t, wsDir, ".agents/skills/repo-check/SKILL.md", `---
name: repo-check
description: Repo verification checklist
---
Run go test ./... before PR.
`)

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.AllowLocalNoAuth = true
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "App", Path: wsDir}}
	cfg.Skills.GlobalDir = skillsDir
	cfg.Skills.AllowWorkspace = true

	ctrl := NewController(ControllerOptions{
		ConfigPath:  cfgPath,
		InitialCfg:  cfg,
		SecretStore: secretstore.NewMemoryStore(),
		AuditOptions: &audit.Options{
			Stderr:            true,
			StderrWriter:      &bytes.Buffer{},
			DefaultQueryLimit: 200,
		},
		StartHTTP: false,
	})

	// 1. App load immediately scans skills while stopped & renders TabSkills.
	snap := ctrl.BuildViewSnapshot(50)
	if len(snap.SkillRecords) != 2 {
		t.Fatalf("expected 2 discovered skills on app load (while stopped), got %d: %+v", len(snap.SkillRecords), snap.SkillRecords)
	}

	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	view.SetActiveTab(TabSkills)

	page := ui.NewPage(view.PageConfig())
	var canvas gfx.Canvas
	driver, err := app.NewDriver(desktop.Configure(page, app.Config{
		Title:       "test-skills",
		Width:       1100,
		Height:      760,
		Invalidator: invalidator,
		Delivery:    &delivery,
	}), &canvas)
	if err != nil {
		t.Fatalf("app.NewDriver failed: %v", err)
	}
	defer driver.Close()
	if err := driver.Pump(); err != nil {
		t.Fatalf("driver.Step (stopped) failed: %v", err)
	}

	// 1b. Disable & re-enable while stopped persists directly to config.yaml.
	if err := ctrl.SetSkillDisabled("go-style", true); err != nil {
		t.Fatalf("SetSkillDisabled (stopped) failed: %v", err)
	}
	snap = ctrl.BuildViewSnapshot(50)
	if snap.HasUnsavedChanges {
		t.Fatalf("expected HasUnsavedChanges=false after auto-persisted SetSkillDisabled")
	}
	var stoppedDisabled bool
	for _, r := range snap.SkillRecords {
		if r.Name == "go-style" && r.Status == skills.StatusDisabled {
			stoppedDisabled = true
		}
	}
	if !stoppedDisabled {
		t.Fatalf("expected go-style disabled while stopped, got %+v", snap.SkillRecords)
	}
	// Reload config from disk in a fresh controller to verify persistence across restart.
	reloadedCfg, _, err := config.Load(config.LoadOptions{
		CLI:             config.CLIOverrides{ConfigPath: cfgPath},
		Resolver:        secretstore.NewResolver(secretstore.NewMemoryStore()),
		AllowEmptyRoots: true,
		SkipAuthResolve: true,
		IsGUI:           true,
	})
	if err != nil {
		t.Fatalf("config.Load after offline disable failed: %v", err)
	}
	ctrl2 := NewController(ControllerOptions{
		ConfigPath:  cfgPath,
		InitialCfg:  reloadedCfg,
		SecretStore: secretstore.NewMemoryStore(),
		StartHTTP:   false,
	})
	snap2 := ctrl2.BuildViewSnapshot(50)
	var persistedDisabled bool
	for _, r := range snap2.SkillRecords {
		if r.Name == "go-style" && r.Status == skills.StatusDisabled {
			persistedDisabled = true
		}
	}
	if !persistedDisabled {
		t.Fatalf("expected go-style to remain disabled after restart, got %+v", snap2.SkillRecords)
	}
	if err := ctrl.SetSkillDisabled("go-style", false); err != nil {
		t.Fatalf("SetSkillDisabled(false) while stopped failed: %v", err)
	}

	// 2. Start instance -> discovers global active + workspace pending_approval.
	if err := ctrl.StartInstance(); err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	defer func() { _ = ctrl.StopInstance() }()

	snap = ctrl.BuildViewSnapshot(50)
	if len(snap.SkillRecords) != 2 {
		t.Fatalf("expected 2 discovered skills, got %d: %+v", len(snap.SkillRecords), snap.SkillRecords)
	}
	view.snap = snap
	if err := driver.Pump(); err != nil {
		t.Fatalf("driver.Step (running) failed: %v", err)
	}

	// 3. Approve workspace skill -> active + auto-persisted without PendingRestart.
	if err := ctrl.ApproveWorkspaceSkill("app", "repo-check"); err != nil {
		t.Fatalf("ApproveWorkspaceSkill failed: %v", err)
	}
	snap = ctrl.BuildViewSnapshot(50)
	if snap.PendingRestart {
		t.Fatalf("expected PendingRestart=false after hot-applied workspace skill approval")
	}
	if snap.HasUnsavedChanges {
		t.Fatalf("expected HasUnsavedChanges=false after auto-persisted workspace skill approval")
	}
	var wsActive bool
	for _, r := range snap.SkillRecords {
		if r.Name == "repo-check" && r.Status == skills.StatusActive {
			wsActive = true
		}
	}
	if !wsActive {
		t.Fatalf("expected repo-check active after approval, got %+v", snap.SkillRecords)
	}
	if snap.SkillsCfg.ApprovedWorkspace["app/repo-check"] == "" {
		t.Fatalf("expected approved hash recorded in DraftCfg")
	}

	// 4. Disable global skill -> status disabled live & auto-persisted without PendingRestart.
	if err := ctrl.SetSkillDisabled("go-style", true); err != nil {
		t.Fatalf("SetSkillDisabled failed: %v", err)
	}
	snap = ctrl.BuildViewSnapshot(50)
	if snap.PendingRestart {
		t.Fatalf("expected PendingRestart=false after hot-applied SetSkillDisabled")
	}
	if snap.HasUnsavedChanges {
		t.Fatalf("expected HasUnsavedChanges=false after auto-persisted SetSkillDisabled")
	}
	var globalDisabled bool
	for _, r := range snap.SkillRecords {
		if r.Name == "go-style" && r.Status == skills.StatusDisabled {
			globalDisabled = true
		}
	}
	if !globalDisabled {
		t.Fatalf("expected go-style disabled, got %+v", snap.SkillRecords)
	}

	// 5. Revoke workspace skill & reload.
	if err := ctrl.RevokeWorkspaceSkill("app", "repo-check"); err != nil {
		t.Fatalf("RevokeWorkspaceSkill failed: %v", err)
	}
	if err := ctrl.ReloadSkills(); err != nil {
		t.Fatalf("ReloadSkills failed: %v", err)
	}
	snap = ctrl.BuildViewSnapshot(50)
	view.snap = snap
	if err := driver.Pump(); err != nil {
		t.Fatalf("driver.Step (after revoke) failed: %v", err)
	}

	// 6. Verify form dirty detection & patch apply for TabSkills.
	view.skillsAllowWorkspace = false
	ds := view.computeDirtyState()
	if !ds.SkillsDirty || !ds.DirtyTabs[TabSkills] {
		t.Fatalf("expected SkillsDirty and DirtyTabs[TabSkills]=true")
	}
	patch := view.captureFormPatch(ds)
	cand := cloneConfig(cfg)
	if err := patch.applyTo(&cand); err != nil {
		t.Fatalf("patch.applyTo failed: %v", err)
	}
	if cand.Skills.AllowWorkspace {
		t.Fatalf("expected patch.applyTo to set AllowWorkspace=false")
	}
}
