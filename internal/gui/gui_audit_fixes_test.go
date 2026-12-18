package gui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"
	"github.com/vivaui/viva/ui/desktop"

	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

func TestParseAndFormatCommandArgs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{name: "empty", raw: "   ", want: nil},
		{name: "simple", raw: "-y @mcp/server-memory", want: []string{"-y", "@mcp/server-memory"}},
		{
			name: "double quotes with spaces and windows path",
			raw:  `--config "C:\Program Files\my app\cfg.yaml" --flag`,
			want: []string{"--config", `C:\Program Files\my app\cfg.yaml`, "--flag"},
		},
		{
			name: "single quotes with spaces",
			raw:  `--label 'hello world' --dir '/tmp/a b'`,
			want: []string{"--label", "hello world", "--dir", "/tmp/a b"},
		},
		{
			name: "escaped quote inside double quotes",
			raw:  `--expr "a=\"b c\""`,
			want: []string{"--expr", `a="b c"`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCommandArgs(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseCommandArgs(%q) = %#v, want %#v", tc.raw, got, tc.want)
			}
			formatted := formatCommandArgs(got)
			roundTrip := parseCommandArgs(formatted)
			if !reflect.DeepEqual(roundTrip, tc.want) {
				t.Fatalf("round-trip formatCommandArgs(%#v) -> %q -> %#v, want %#v", got, formatted, roundTrip, tc.want)
			}
		})
	}
}

func TestUpstreamFormPreservesDefaultToolAccessAndWildcard(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: wsDir},
	}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:                "gh",
			Enabled:           true,
			Workspaces:        []string{"app"},
			Transport:         config.TransportStdio,
			Command:           "npx",
			Args:              []string{"-y", "/path with spaces/server.js"},
			AllowTools:        []string{"*"},
			DefaultToolAccess: config.ToolAccessAuto,
		},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})
	v := NewView(ctrl, nil, nil, nil)
	v.loadUpstreamIntoForm(cfg.Upstreams[0])

	if v.newUpDefaultAccess != config.ToolAccessAuto {
		t.Fatalf("expected newUpDefaultAccess=%q, got %q", config.ToolAccessAuto, v.newUpDefaultAccess)
	}
	if !v.newUpWildcardAllow {
		t.Fatalf("expected newUpWildcardAllow=true for allow_tools=['*']")
	}

	up, err := v.buildUpstreamFromForm()
	if err != nil {
		t.Fatalf("buildUpstreamFromForm failed: %v", err)
	}
	if up.DefaultToolAccess != config.ToolAccessAuto {
		t.Fatalf("expected DefaultToolAccess=%q, got %q", config.ToolAccessAuto, up.DefaultToolAccess)
	}
	if !reflect.DeepEqual(up.AllowTools, []string{"*"}) {
		t.Fatalf("expected AllowTools=['*'], got %#v", up.AllowTools)
	}
	if !reflect.DeepEqual(up.Args, []string{"-y", "/path with spaces/server.js"}) {
		t.Fatalf("expected quoted args preserved, got %#v", up.Args)
	}

	// Update via controller and verify persisted in DraftCfg
	if err := ctrl.UpdateUpstream("gh", up); err != nil {
		t.Fatalf("UpdateUpstream failed: %v", err)
	}
	got := ctrl.BuildViewSnapshot(10).UpstreamsCfg[0]
	if got.DefaultToolAccess != config.ToolAccessAuto {
		t.Fatalf("after UpdateUpstream, DefaultToolAccess=%q, want %q", got.DefaultToolAccess, config.ToolAccessAuto)
	}
	if !reflect.DeepEqual(got.AllowTools, []string{"*"}) {
		t.Fatalf("after UpdateUpstream, AllowTools=%#v, want ['*']", got.AllowTools)
	}

	// Turning off wildcard should clear "*" without wiping other explicitly allowed tools
	v.newUpWildcardAllow = false
	v.newUpDefaultAccess = config.ToolAccessRead
	up2, err := v.buildUpstreamFromForm()
	if err != nil {
		t.Fatalf("buildUpstreamFromForm (2) failed: %v", err)
	}
	if err := ctrl.UpdateUpstream("gh", up2); err != nil {
		t.Fatalf("UpdateUpstream (2) failed: %v", err)
	}
	got2 := ctrl.BuildViewSnapshot(10).UpstreamsCfg[0]
	if got2.DefaultToolAccess != config.ToolAccessRead {
		t.Fatalf("expected DefaultToolAccess=%q, got %q", config.ToolAccessRead, got2.DefaultToolAccess)
	}
	if len(got2.AllowTools) != 0 {
		t.Fatalf("expected wildcard removed from AllowTools, got %#v", got2.AllowTools)
	}
}

func TestSetUILanguageBackToAuto(t *testing.T) {
	cfg := config.Default()
	cfg.UI.Language = i18n.LangEN
	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})
	if err := ctrl.SetUILanguage(i18n.LangAuto); err != nil {
		t.Fatalf("SetUILanguage(auto) failed: %v", err)
	}
	if got := ctrl.BuildViewSnapshot(10).UILanguage; got != i18n.LangAuto {
		t.Fatalf("expected UILanguage=%q, got %q", i18n.LangAuto, got)
	}
}

func TestWorkspaceSkillDisableAndReenable(t *testing.T) {
	wsDir := t.TempDir()
	ws2Dir := t.TempDir()
	for _, dir := range []string{
		filepath.Join(wsDir, ".agents", "skills", "repo-lint"),
		filepath.Join(ws2Dir, ".agents", "skills", "repo-lint"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir skill dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: repo-lint\ndescription: Workspace lint skill\n---\n# Body\n"), 0o644); err != nil {
			t.Fatalf("write SKILL.md: %v", err)
		}
	}
	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: wsDir},
		{ID: "web", Name: "Web", Path: ws2Dir},
	}
	enabled := true
	cfg.Skills.Enabled = &enabled
	cfg.Skills.AllowWorkspace = true

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})
	// Batch approve both workspace skills in a single operation (M-6)
	approved, err := ctrl.ApproveWorkspaceSkills([]WorkspaceSkillTarget{
		{WorkspaceID: "app", Name: "repo-lint"},
		{WorkspaceID: "web", Name: "repo-lint"},
	})
	if err != nil || approved != 2 {
		t.Fatalf("ApproveWorkspaceSkills failed: approved=%d err=%v", approved, err)
	}
	// Disabling app/repo-lint must NOT disable web/repo-lint (M-1)
	if err := ctrl.SetSkillDisabled("app/repo-lint", true); err != nil {
		t.Fatalf("SetSkillDisabled(app/repo-lint, true) failed: %v", err)
	}
	snap := ctrl.BuildViewSnapshot(10)
	statusByWS := map[string]string{}
	for _, rec := range snap.SkillRecords {
		statusByWS[rec.WorkspaceID] = rec.Status
	}
	if statusByWS["app"] != skills.StatusDisabled || statusByWS["web"] != skills.StatusActive {
		t.Fatalf("expected app disabled and web still active, got %+v", statusByWS)
	}
	if err := ctrl.SetSkillDisabled("app/repo-lint", false); err != nil {
		t.Fatalf("SetSkillDisabled(app/repo-lint, false) failed: %v", err)
	}
	snap = ctrl.BuildViewSnapshot(10)
	for _, rec := range snap.SkillRecords {
		if rec.Status != skills.StatusActive {
			t.Fatalf("expected all workspace skills active after re-enable, got %+v", snap.SkillRecords)
		}
	}
}

func TestPreConnectExternalMCPWhileStoppedAndConfigureBeforeStart(t *testing.T) {
	wsDir := t.TempDir()
	upSrv := mcp.NewServer(&mcp.Implementation{Name: "mock-ext", Version: "1.0"}, nil)
	upSrv.AddTool(&mcp.Tool{
		Name:        "list_items",
		Description: "List items safely",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	upSrv.AddTool(&mcp.Tool{
		Name:        "delete_item",
		Description: "Delete an item",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "deleted"}}}, nil
	})

	factory := func(_ context.Context, _ config.UpstreamConfig, _ string) (mcp.Transport, error) {
		cTr, sTr := mcp.NewInMemoryTransports()
		go func() {
			_ = upSrv.Run(t.Context(), sTr)
		}()
		return cTr, nil
	}

	cfg := config.Default()
	cfg.Server.Auth.AllowLocalNoAuth = true
	cfg.Server.Auth.BearerTokenRef = ""
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: wsDir},
	}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:         "mock-ext",
			Enabled:    false,
			Workspaces: []string{"app"},
			Transport:  config.TransportStdio,
			Command:    "mock-bin",
		},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
		PreviewGatewayHook: func(rt *runtime.Runtime) GatewayManagerHook {
			return gateway.NewManager(rt, factory)
		},
		GatewayHook: func(rt *runtime.Runtime, _ *transport.MCPServer) GatewayManagerHook {
			gw := gateway.NewManager(rt, factory)
			gw.StartEnabled(rt.BaseContext())
			return gw
		},
	})
	defer func() {
		_ = ctrl.StopInstance()
		ctrl.ClosePreviewGateway()
	}()

	// 1. Server is stopped; manually pre-connect and discover tools
	if ctrl.RuntimeSnapshot().Running {
		t.Fatalf("expected server stopped initially")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tools, err := ctrl.DiscoverUpstreamTools(ctx, "mock-ext")
	if err != nil {
		t.Fatalf("DiscoverUpstreamTools while stopped failed: %v", err)
	}
	if len(tools) != 2 {
		t.Fatalf("expected 2 discovered tools while stopped, got %d: %+v", len(tools), tools)
	}
	snap := ctrl.RuntimeSnapshot()
	if len(snap.Upstreams) != 1 || !snap.Upstreams[0].Connected {
		t.Fatalf("expected preview upstream Connected=true while stopped, got %+v", snap.Upstreams)
	}

	// 2. Configure tool permissions BEFORE starting the main server
	if err := ctrl.ApproveUpstreamTool("mock-ext", "list_items", config.ToolAccessRead); err != nil {
		t.Fatalf("ApproveUpstreamTool while stopped failed: %v", err)
	}
	vs := ctrl.BuildViewSnapshot(10)
	if len(vs.UpstreamsCfg) != 1 {
		t.Fatalf("expected 1 upstream in draft")
	}
	if vs.UpstreamsCfg[0].ToolAccess["list_items"] != config.ToolAccessRead {
		t.Fatalf("expected list_items=read, got %+v", vs.UpstreamsCfg[0].ToolAccess)
	}
	if vs.UpstreamsCfg[0].ApprovedToolSchemas["list_items"] == "" {
		t.Fatalf("expected ApprovedToolSchemas hash recorded during offline pre-connect approval")
	}
	if vs.Runtime.Upstreams[0].ApprovedTools != 1 {
		t.Fatalf("expected preview gateway ApprovedTools=1, got %d", vs.Runtime.Upstreams[0].ApprovedTools)
	}

	if vs.UpstreamsCfg[0].Enabled || len(ctrl.previewGw.PublishedTools()) != 0 {
		t.Fatal("preview must not enable or publish the upstream")
	}
	if err := ctrl.SetUpstreamEnabled("mock-ext", true); err != nil {
		t.Fatal(err)
	}
	// 3. Start main server: preview gateway closes cleanly, real gateway publishes pre-approved tool
	if err := ctrl.StartInstance(); err != nil {
		t.Fatalf("StartInstance failed: %v", err)
	}
	runSnap := ctrl.RuntimeSnapshot()
	if !runSnap.Running {
		t.Fatalf("expected server running")
	}
	if len(runSnap.Upstreams) != 1 || !runSnap.Upstreams[0].Connected || runSnap.Upstreams[0].ApprovedTools != 1 {
		t.Fatalf("expected real gateway connected with 1 pre-approved tool, got %+v", runSnap.Upstreams)
	}
}

func TestFilterAndPaginateDiscoveredTools(t *testing.T) {
	tools := make([]DiscoveredToolInfo, 0, 65)
	for i := 0; i < 65; i++ {
		tl := DiscoveredToolInfo{
			Name:        fmt.Sprintf("tool_%02d", i),
			Description: fmt.Sprintf("Performs action %02d", i),
		}
		switch {
		case i == 0 || i == 1:
			tl.Paused = true
			tl.PauseReason = "schema changed"
		case i >= 2 && i < 22:
			tl.Approved = true
			tl.Access = config.ToolAccessRead
		case i >= 60:
			// denied via denyTools
		default:
			// unapproved
		}
		tools = append(tools, tl)
	}
	deny := []string{"tool_60", "tool_61", "tool_62", "tool_63", "tool_64"}

	// All: paused (2) -> unapproved (38) -> approved (20) -> denied (5)
	pageItems, total, clampedPage, totalPages := filterAndPaginateTools(tools, deny, "", "all", 0, 20)
	if total != 65 || clampedPage != 0 || totalPages != 4 || len(pageItems) != 20 {
		t.Fatalf("unexpected all pagination: total=%d page=%d pages=%d len=%d", total, clampedPage, totalPages, len(pageItems))
	}
	if !pageItems[0].Paused || !pageItems[1].Paused {
		t.Fatalf("expected paused tools sorted first, got %+v, %+v", pageItems[0], pageItems[1])
	}

	// Filter: paused
	pausedItems, total, _, _ := filterAndPaginateTools(tools, deny, "", "paused", 0, 20)
	if total != 2 || len(pausedItems) != 2 {
		t.Fatalf("expected 2 paused tools, got total=%d len=%d", total, len(pausedItems))
	}

	// Filter: denied
	deniedItems, total, _, _ := filterAndPaginateTools(tools, deny, "", "denied", 0, 20)
	if total != 5 || len(deniedItems) != 5 {
		t.Fatalf("expected 5 denied tools, got total=%d len=%d", total, len(deniedItems))
	}

	// Search by description + page clamping
	matched, total, clamped, _ := filterAndPaginateTools(tools, deny, "action 15", "all", 99, 20)
	if total != 1 || clamped != 0 || len(matched) != 1 || matched[0].Name != "tool_15" {
		t.Fatalf("expected tool_15 match, got total=%d page=%d items=%+v", total, clamped, matched)
	}

	// pageSize == 0 returns all
	allItems, total, _, totalPages := filterAndPaginateTools(tools, deny, "", "all", 0, 0)
	if total != 65 || len(allItems) != 65 || totalPages != 1 {
		t.Fatalf("expected all 65 items when pageSize=0, got total=%d len=%d pages=%d", total, len(allItems), totalPages)
	}
}

func TestExternalMCPViewRendersCompactAndModalsWithManyTools(t *testing.T) {
	wsDir := t.TempDir()
	allow := make([]string, 0, 40)
	access := make(map[string]string, 40)
	discovered := make([]DiscoveredToolInfo, 0, 60)
	for i := 0; i < 60; i++ {
		name := fmt.Sprintf("mcp_tool_%02d", i)
		if i < 40 {
			allow = append(allow, name)
			access[name] = config.ToolAccessRead
		}
		discovered = append(discovered, DiscoveredToolInfo{
			Name:        name,
			Description: fmt.Sprintf("Description for %s with extra details", name),
			Approved:    i < 40,
			Access:      access[name],
		})
	}

	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "App", Path: wsDir}}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:                "gh",
			Enabled:           true,
			Workspaces:        []string{"app"},
			Transport:         config.TransportStdio,
			Command:           "npx",
			Args:              []string{"-y", "@mcp/server"},
			AllowTools:        allow,
			ToolAccess:        access,
			DefaultToolAccess: config.ToolAccessAuto,
		},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})
	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	view.SetActiveTab(TabExternal)
	view.discoveredTools["gh"] = discovered

	page := ui.NewPage(view.PageConfig())
	var canvas gfx.Canvas
	drv, err := app.NewDriver(desktop.Configure(page, app.Config{
		Title:       "test-external",
		Width:       1200,
		Height:      800,
		Invalidator: invalidator,
		Delivery:    &delivery,
	}), &canvas)
	if err != nil {
		t.Fatalf("app.NewDriver failed: %v", err)
	}
	defer drv.Close()

	// 1. Default compact external MCP page (no giant inline form or 60-tool wall)
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (compact) failed: %v", err)
	}
	// 2. Open upstream add/edit form modal
	view.loadUpstreamIntoForm(cfg.Upstreams[0])
	view.upstreamFormModalOpen = true
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (upstream modal) failed: %v", err)
	}
	// 3. Open upstream tools manager modal
	view.upstreamFormModalOpen = false
	view.openToolManager("gh")
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (tool manager modal) failed: %v", err)
	}
}

func TestFilterAndPaginateSkills(t *testing.T) {
	records := make([]skills.SkillRecord, 0, 55)
	for i := 0; i < 55; i++ {
		rec := skills.SkillRecord{
			SkillSummary: skills.SkillSummary{
				Name:        fmt.Sprintf("skill-%02d", i),
				Description: fmt.Sprintf("Skill workflow %02d for testing", i),
				Source:      skills.SourceGlobal,
				ContentHash: fmt.Sprintf("hash%02d1234567890", i),
			},
			Status: skills.StatusActive,
		}
		switch {
		case i == 50:
			rec.Source = "workspace"
			rec.WorkspaceID = "app"
			rec.Status = skills.StatusPausedChanged
		case i >= 51 && i <= 52:
			rec.Source = "workspace"
			rec.WorkspaceID = "app"
			rec.Status = skills.StatusPendingApproval
		case i >= 53:
			rec.Status = skills.StatusDisabled
		}
		records = append(records, rec)
	}

	// Default "all": paused(1) -> pending(2) -> active(50) -> disabled(2), page size 20
	page0, total, clamped, totalPages := filterAndPaginateSkills(records, "", "all", 0, 20)
	if total != 55 || clamped != 0 || totalPages != 3 || len(page0) != 20 {
		t.Fatalf("unexpected skills pagination: total=%d page=%d pages=%d len=%d", total, clamped, totalPages, len(page0))
	}
	if page0[0].Status != skills.StatusPausedChanged || page0[1].Status != skills.StatusPendingApproval {
		t.Fatalf("expected paused & pending skills sorted first, got %s, %s", page0[0].Status, page0[1].Status)
	}

	// Filter "pending" returns paused + pending = 3
	pending, total, _, _ := filterAndPaginateSkills(records, "", "pending", 0, 20)
	if total != 3 || len(pending) != 3 {
		t.Fatalf("expected 3 pending/paused skills, got total=%d len=%d", total, len(pending))
	}

	// Filter "workspace"
	wsOnly, total, _, _ := filterAndPaginateSkills(records, "", "workspace", 0, 20)
	if total != 3 || len(wsOnly) != 3 {
		t.Fatalf("expected 3 workspace skills, got total=%d len=%d", total, len(wsOnly))
	}

	// Search by description
	searched, total, _, _ := filterAndPaginateSkills(records, "workflow 12", "all", 0, 20)
	if total != 1 || len(searched) != 1 || searched[0].Name != "skill-12" {
		t.Fatalf("expected skill-12, got total=%d items=%+v", total, searched)
	}
}

func TestSkillsViewRendersCompactWithManySkillsAndAdvancedLanguage(t *testing.T) {
	wsDir := t.TempDir()
	globalDir := t.TempDir()
	for i := 0; i < 30; i++ {
		name := fmt.Sprintf("global-skill-%02d", i)
		dir := filepath.Join(globalDir, name)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(fmt.Sprintf("---\nname: %s\ndescription: Reusable skill %02d\n---\nBody\n", name, i)), 0o644)
	}
	wsSkillDir := filepath.Join(wsDir, ".agents", "skills", "ws-skill")
	_ = os.MkdirAll(wsSkillDir, 0o755)
	_ = os.WriteFile(filepath.Join(wsSkillDir, "SKILL.md"), []byte("---\nname: ws-skill\ndescription: Workspace skill\n---\nBody\n"), 0o644)

	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "App", Path: wsDir}}
	en := true
	cfg.Skills.Enabled = &en
	cfg.Skills.AllowWorkspace = true
	cfg.Skills.GlobalDir = globalDir

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})
	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	view.SetActiveTab(TabSkills)

	page := ui.NewPage(view.PageConfig())
	var canvas gfx.Canvas
	drv, err := app.NewDriver(desktop.Configure(page, app.Config{
		Title:       "test-skills-many",
		Width:       1200,
		Height:      800,
		Invalidator: invalidator,
		Delivery:    &delivery,
	}), &canvas)
	if err != nil {
		t.Fatalf("app.NewDriver failed: %v", err)
	}
	defer drv.Close()

	// Collapsed config + paginated 31 skills
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (skills collapsed) failed: %v", err)
	}
	// Expanded config
	view.skillsCfgExpanded = true
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (skills expanded) failed: %v", err)
	}
	// Advanced tab with language selector
	view.SetActiveTab(TabAdvanced)
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (advanced tab) failed: %v", err)
	}
}

func TestUpstreamWorkspaceMultiSelectAndAllProjectsGUI(t *testing.T) {
	ws1 := t.TempDir()
	ws2 := t.TempDir()
	ws3 := t.TempDir()
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: ws1},
		{ID: "web", Name: "Web", Path: ws2},
		{ID: "api", Name: "API", Path: ws3},
	}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:         "up_all",
			Enabled:    true,
			Workspaces: []string{config.UpstreamWorkspaceAll},
			Transport:  config.TransportStdio,
			Command:    "echo",
		},
		{
			ID:         "up_multi",
			Enabled:    true,
			Workspaces: []string{"app", "web"},
			Transport:  config.TransportStdio,
			Command:    "echo",
		},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})
	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)

	// 1. New upstream defaults to all projects ("*")
	view.resetUpstreamForm()
	view.newUpID = "new_all"
	view.newUpCommand = "echo"
	upAll, err := view.buildUpstreamFromForm()
	if err != nil {
		t.Fatalf("buildUpstreamFromForm (all) failed: %v", err)
	}
	if !upAll.IsAllWorkspaces() || !reflect.DeepEqual(upAll.Workspaces, []string{config.UpstreamWorkspaceAll}) {
		t.Fatalf("expected all-projects upstream, got %+v", upAll)
	}
	if err := ctrl.AddUpstream(upAll); err != nil {
		t.Fatalf("AddUpstream (all) failed: %v", err)
	}

	// 2. Selected mode with 0 checkboxes must fail
	view.newUpWorkspaceMode = "selected"
	view.newUpWorkspaces = map[string]bool{}
	if _, err := view.buildUpstreamFromForm(); err == nil {
		t.Fatal("expected error when selected mode has 0 workspaces checked")
	}

	// 3. Selected mode with 2 checkboxes builds multi-workspace upstream in deterministic order
	view.newUpID = "new_multi"
	view.newUpWorkspaces = map[string]bool{"web": true, "app": true}
	upMulti, err := view.buildUpstreamFromForm()
	if err != nil {
		t.Fatalf("buildUpstreamFromForm (multi) failed: %v", err)
	}
	if !reflect.DeepEqual(upMulti.Workspaces, []string{"app", "web"}) {
		t.Fatalf("expected Workspaces=[app, web], got %+v", upMulti)
	}
	if err := ctrl.AddUpstream(upMulti); err != nil {
		t.Fatalf("AddUpstream (multi) failed: %v", err)
	}

	// 4. loadUpstreamIntoForm round-trips multi-select and all-projects
	view.loadUpstreamIntoForm(upMulti)
	if view.newUpWorkspaceMode != "selected" || !view.newUpWorkspaces["app"] || !view.newUpWorkspaces["web"] || view.newUpWorkspaces["api"] {
		t.Fatalf("loadUpstreamIntoForm multi mismatch: mode=%q map=%v", view.newUpWorkspaceMode, view.newUpWorkspaces)
	}
	view.loadUpstreamIntoForm(upAll)
	if view.newUpWorkspaceMode != "all" {
		t.Fatalf("loadUpstreamIntoForm all mismatch: mode=%q", view.newUpWorkspaceMode)
	}

	// 5. Headless render: External MCP cards, Overview, and Add/Edit modal in both modes
	view.snap = ctrl.BuildViewSnapshot(20)
	page := ui.NewPage(view.PageConfig())
	var canvas gfx.Canvas
	drv, err := app.NewDriver(desktop.Configure(page, app.Config{
		Title:       "test-upstream-ws-scope",
		Width:       1200,
		Height:      800,
		Invalidator: invalidator,
		Delivery:    &delivery,
	}), &canvas)
	if err != nil {
		t.Fatalf("app.NewDriver failed: %v", err)
	}
	defer drv.Close()

	view.SetActiveTab(TabExternal)
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (external tab) failed: %v", err)
	}
	view.upstreamFormModalOpen = true
	view.newUpWorkspaceMode = "selected"
	view.newUpWorkspaces = map[string]bool{"app": true, "api": true}
	view.upWorkspaceDropdownOpen = true
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (upstream modal with multi-select dropdown open) failed: %v", err)
	}
	view.upWorkspaceDropdownOpen = false
	view.upstreamFormModalOpen = false
	view.SetActiveTab(TabOverview)
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (overview tab) failed: %v", err)
	}
}

func TestWorkspaceEnableDisableToggleAndRuntimeIsolation(t *testing.T) {
	ws1 := t.TempDir()
	ws2 := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Server.Auth.BearerTokenRef = ""
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: ws1},
		{ID: "archive", Name: "Archive", Path: ws2},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath: cfgPath,
		InitialCfg: cfg,
		StartHTTP:  false,
	})

	// Default Enabled == nil => IsEnabled() == true
	if !ctrl.DraftCfg.Workspaces[0].IsEnabled() || !ctrl.DraftCfg.Workspaces[1].IsEnabled() {
		t.Fatal("expected workspaces to default to enabled")
	}

	// Disable "archive" workspace via controller
	if err := ctrl.SetWorkspaceEnabled("archive", false); err != nil {
		t.Fatalf("SetWorkspaceEnabled(false) failed: %v", err)
	}
	if ctrl.DraftCfg.Workspaces[1].IsEnabled() {
		t.Fatal("expected archive workspace to be disabled in draft")
	}
	if err := ctrl.SaveConfig(); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	// Verify runtime workspace service only exposes enabled workspaces
	rtCfg := cloneConfig(ctrl.DraftCfg)
	rtCfg.Server.Transport = config.TransportStdio
	rtCfg.Server.Auth.BearerTokenRef = ""
	rt, err := runtime.New(rtCfg, runtime.Options{})
	if err != nil {
		t.Fatalf("runtime.New failed: %v", err)
	}
	defer rt.Shutdown()
	listed := rt.Workspace().ListWorkspaces()
	if len(listed) != 1 || listed[0].ID != "app" {
		t.Fatalf("expected only enabled workspace 'app' to be listed, got %+v", listed)
	}
	if _, err := rt.Workspace().SelectWorkspace("archive"); err == nil {
		t.Fatal("expected SelectWorkspace('archive') to fail when workspace is disabled")
	}

	// Re-enable "archive": must NOT leave phantom unsaved diff against default-enabled SavedCfg (M-4)
	if err := ctrl.SetWorkspaceEnabled("archive", true); err != nil {
		t.Fatalf("SetWorkspaceEnabled(true) failed: %v", err)
	}
	if !ctrl.DraftCfg.Workspaces[1].IsEnabled() {
		t.Fatal("expected archive workspace to be re-enabled")
	}
	if err := ctrl.SaveConfig(); err != nil {
		t.Fatalf("SaveConfig after re-enable failed: %v", err)
	}
	// Toggle disable then re-enable without saving: SavedCfg vs DraftCfg must have 0 changed sections
	if err := ctrl.SetWorkspaceEnabled("archive", false); err != nil {
		t.Fatalf("SetWorkspaceEnabled(false) roundtrip failed: %v", err)
	}
	if err := ctrl.SetWorkspaceEnabled("archive", true); err != nil {
		t.Fatalf("SetWorkspaceEnabled(true) roundtrip failed: %v", err)
	}
	if snap := ctrl.BuildViewSnapshot(10); snap.HasUnsavedChanges {
		t.Fatalf("expected zero unsaved changes after disable->re-enable roundtrip, got changed sections %v", snap.ChangedSections)
	}

	// Headless render of Workspaces tab with one disabled workspace
	_ = ctrl.SetWorkspaceEnabled("archive", false)
	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	view.SetActiveTab(TabWorkspaces)
	page := ui.NewPage(view.PageConfig())
	var canvas gfx.Canvas
	drv, err := app.NewDriver(desktop.Configure(page, app.Config{
		Title:       "test-ws-enable-disable",
		Width:       1200,
		Height:      800,
		Invalidator: invalidator,
		Delivery:    &delivery,
	}), &canvas)
	if err != nil {
		t.Fatalf("app.NewDriver failed: %v", err)
	}
	defer drv.Close()
	if err := drv.Pump(); err != nil {
		t.Fatalf("drv.Pump (workspaces tab) failed: %v", err)
	}
}

func TestPreConnectAllWorkspacesUpstreamWithZeroWorkspacesAndDiscardCleanup(t *testing.T) {
	upSrv := mcp.NewServer(&mcp.Implementation{Name: "zero-ws-mock", Version: "1.0"}, nil)
	upSrv.AddTool(&mcp.Tool{
		Name:        "ping",
		Description: "Ping tool",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil
	})

	factory := func(_ context.Context, _ config.UpstreamConfig, _ string) (mcp.Transport, error) {
		cTr, sTr := mcp.NewInMemoryTransports()
		go func() {
			_ = upSrv.Run(t.Context(), sTr)
		}()
		return cTr, nil
	}

	// 0 workspaces configured + ["*"] upstream (H-3)
	cfg := config.Default()
	cfg.Workspaces = nil
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:         "global_up",
			Enabled:    true,
			Workspaces: []string{config.UpstreamWorkspaceAll},
			Transport:  config.TransportStdio,
			Command:    "mock",
		},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
		PreviewGatewayHook: func(rt *runtime.Runtime) GatewayManagerHook {
			return gateway.NewManager(rt, factory)
		},
	})
	defer ctrl.ClosePreviewGateway()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tools, err := ctrl.DiscoverUpstreamTools(ctx, "global_up")
	if err != nil {
		t.Fatalf("DiscoverUpstreamTools with 0 workspaces and ['*'] upstream failed: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "ping" {
		t.Fatalf("unexpected discovered tools: %+v", tools)
	}
	if snap := ctrl.RuntimeSnapshot(); len(snap.Upstreams) != 1 || !snap.Upstreams[0].Connected {
		t.Fatalf("expected preview upstream connected, got %+v", snap.Upstreams)
	}

	// DiscardUnsavedChanges must tear down preview gateway (M-5)
	ctrl.DiscardUnsavedChanges()
	if snap := ctrl.RuntimeSnapshot(); len(snap.Upstreams) != 0 {
		t.Fatalf("expected preview gateway closed after DiscardUnsavedChanges, got %+v", snap.Upstreams)
	}
}

func TestRemoveWorkspaceCleansUpstreamBindingsAndDisablesOrphans(t *testing.T) {
	ws1 := t.TempDir()
	ws2 := t.TempDir()
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "ws1", Name: "WS1", Path: ws1},
		{ID: "ws2", Name: "WS2", Path: ws2},
	}
	cfg.Skills.ApprovedWorkspace = map[string]string{
		"ws1/demo": strings.Repeat("a", 64),
		"ws2/keep": strings.Repeat("b", 64),
	}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:         "up_only",
			Enabled:    true,
			Workspaces: []string{"ws1"},
			Transport:  config.TransportStdio,
			Command:    "echo",
		},
		{
			ID:         "up_multi",
			Enabled:    true,
			Workspaces: []string{"ws1", "ws2"},
			Transport:  config.TransportStdio,
			Command:    "echo",
		},
		{
			ID:         "up_all",
			Enabled:    true,
			Workspaces: []string{config.UpstreamWorkspaceAll},
			Transport:  config.TransportStdio,
			Command:    "echo",
		},
	}

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})

	if err := ctrl.RemoveWorkspace("ws1"); err != nil {
		t.Fatalf("RemoveWorkspace(ws1) failed: %v", err)
	}

	snap := ctrl.BuildViewSnapshot(10)
	if len(snap.Workspaces) != 1 || snap.Workspaces[0].ID != "ws2" {
		t.Fatalf("expected only ws2 remaining, got %+v", snap.Workspaces)
	}
	if snap.NoticeKind != toastWarning || !strings.Contains(snap.StatusNotice, "up_only") {
		t.Fatalf("expected warning notice mentioning disabled upstream up_only, got kind=%v notice=%q", snap.NoticeKind, snap.StatusNotice)
	}

	byID := make(map[string]config.UpstreamConfig, len(ctrl.DraftCfg.Upstreams))
	for _, u := range ctrl.DraftCfg.Upstreams {
		byID[u.ID] = u
	}
	if upOnly := byID["up_only"]; upOnly.Enabled || len(upOnly.Workspaces) != 0 || upOnly.IsAllWorkspaces() {
		t.Fatalf("expected up_only disabled with empty workspaces (never '*'), got %+v", upOnly)
	}
	if upMulti := byID["up_multi"]; !upMulti.Enabled || !reflect.DeepEqual(upMulti.Workspaces, []string{"ws2"}) {
		t.Fatalf("expected up_multi enabled with [ws2], got %+v", upMulti)
	}
	if upAll := byID["up_all"]; !upAll.Enabled || !upAll.IsAllWorkspaces() {
		t.Fatalf("expected up_all unchanged, got %+v", upAll)
	}

	if _, ok := ctrl.DraftCfg.Skills.ApprovedWorkspace["ws1/demo"]; ok {
		t.Fatal("expected ws1/demo skill approval to be cleaned up")
	}
	if _, ok := ctrl.DraftCfg.Skills.ApprovedWorkspace["ws2/keep"]; !ok {
		t.Fatal("expected ws2/keep skill approval to be preserved")
	}

	if err := ctrl.SaveConfig(); err != nil {
		t.Fatalf("SaveConfig after RemoveWorkspace failed: %v", err)
	}
	if err := ctrl.SetUpstreamEnabled("up_only", true); err == nil {
		t.Fatal("expected re-enabling up_only with empty workspaces to fail validation")
	}
}

func TestCanonicalizeDiffExecBooleansAndApprovalArgEscaping(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Server.Auth.AllowLocalNoAuth = true
	cfg.Server.Auth.BearerTokenRef = ""
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsDir}}

	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})

	// Toggling default-true *bool exec flags off and back on must not leave phantom unsaved changes
	if err := ctrl.UpdateExecUseDefaultToolDirs(false); err != nil {
		t.Fatal(err)
	}
	if !ctrl.BuildViewSnapshot(10).HasUnsavedChanges {
		t.Fatal("expected unsaved changes after disabling use_default_tool_dirs")
	}
	if err := ctrl.UpdateExecUseDefaultToolDirs(true); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.UpdateExecAllowWorkspaceBins(false); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.UpdateExecAllowWorkspaceBins(true); err != nil {
		t.Fatal(err)
	}
	if snap := ctrl.BuildViewSnapshot(10); snap.HasUnsavedChanges {
		t.Fatalf("expected no phantom unsaved changes after restoring default-true exec switches, changed=%v", snap.ChangedSections)
	}

	// Approval argument escaping must unambiguously quote control chars, tabs, newlines, quotes, and spaces
	if got := escapeApprovalArg("plain"); got != "plain" {
		t.Fatalf("unexpected plain escape: %q", got)
	}
	if got := escapeApprovalArg("a\tb\nc\x1b[31m"); got != `"a\tb\nc\x1b[31m"` {
		t.Fatalf("expected unambiguous control-char quoting, got %q", got)
	}
	if got := escapeApprovalArg(""); got != `""` {
		t.Fatalf("expected empty arg quoted as \"\", got %q", got)
	}
	if got := formatApprovalCommandLine("git", []string{"commit", "-m", "hi there\nline2"}); got != `git commit -m "hi there\nline2"` {
		t.Fatalf("unexpected formatted approval command line: %q", got)
	}

	// Grant persist failure notification must surface ErrorNotice and never falsely claim remembered
	cfg2 := config.Default()
	cfg2.Server.Auth.AllowLocalNoAuth = true
	cfg2.Server.Auth.BearerTokenRef = ""
	cfg2.Exec.Enabled = true
	cfg2.Exec.Mode = config.ExecModeDevelopment
	cfg2.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsDir, ExecEnabled: true}}
	ctrl2 := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg2,
		StartHTTP:  false,
	})
	if err := ctrl2.StartInstance(); err != nil {
		t.Fatal(err)
	}
	defer ctrl2.StopInstance()

	// Trigger persist callback directly via Runtime's command executor behavior check:
	// ResolveApproval with live executor must NOT prematurely show ctrl.approval.workspace
	errCh := make(chan error, 1)
	go func() {
		_, err := ctrl2.approvalBroker.RequestApproval(context.Background(), command.ApprovalPrompt{
			ID:             "ap-persist-1",
			WorkspaceID:    "app",
			Command:        "git",
			Args:           []string{"commit", "-m", "x"},
			CanRemember:    true,
			AllowWorkspace: true,
		})
		errCh <- err
	}()
	deadline := time.Now().Add(time.Second)
	for len(ctrl2.PendingApprovals()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !ctrl2.ResolveApproval("ap-persist-1", command.ApprovalWorkspace) {
		t.Fatal("expected ResolveApproval to succeed")
	}
	<-errCh
	snapSubmitted := ctrl2.BuildViewSnapshot(10)
	if snapSubmitted.StatusNotice == tr("ctrl.approval.workspace") {
		t.Fatalf("ResolveApproval with live executor must not prematurely display remembered toast: %q", snapSubmitted.StatusNotice)
	}
}
