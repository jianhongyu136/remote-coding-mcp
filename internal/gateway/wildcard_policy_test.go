package gateway_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
)

func TestWildcardAllowToolsDefaultAccessAndRevokeAll(t *testing.T) {
	root := t.TempDir()
	upSrv := mcp.NewServer(&mcp.Implementation{Name: "bulk-up", Version: "1.0.0"}, nil)
	upSrv.AddTool(&mcp.Tool{
		Name:        "inspect",
		Description: "read-only tool",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	upSrv.AddTool(&mcp.Tool{
		Name:        "mutate",
		Description: "write tool",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "mutated"}}}, nil
	})
	upSrv.AddTool(&mcp.Tool{
		Name:        "danger",
		Description: "denied tool",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "nope"}}}, nil
	})

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws1", Name: "ws1", Path: root}}
	cfg.Upstreams = []config.UpstreamConfig{{
		ID:                "bulk",
		Enabled:           true,
		Workspaces:        []string{"ws1"},
		Transport:         config.TransportStdio,
		Command:           "mock",
		AllowTools:        []string{"*"},
		DenyTools:         []string{"danger"},
		DefaultToolAccess: config.ToolAccessAuto,
	}}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	factory := func(ctx context.Context, _ config.UpstreamConfig, _ string) (mcp.Transport, error) {
		clientTr, serverTr := mcp.NewInMemoryTransports()
		if _, err := upSrv.Connect(ctx, serverTr, nil); err != nil {
			return nil, err
		}
		return clientTr, nil
	}

	gw := gateway.NewManager(rt, factory)
	defer gw.Close()
	if err := gw.ReconnectUpstream(context.Background(), "bulk"); err != nil {
		t.Fatal(err)
	}

	pub := gw.PublishedTools()
	if len(pub) != 2 {
		t.Fatalf("expected 2 published tools (danger denied), got %d: %+v", len(pub), pub)
	}
	accessByName := map[string]string{}
	for _, spec := range pub {
		accessByName[spec.CompositeName] = spec.Access
	}
	if accessByName["bulk__inspect"] != config.ToolAccessRead {
		t.Fatalf("expected bulk__inspect=read via ReadOnlyHint, got %q", accessByName["bulk__inspect"])
	}
	if accessByName["bulk__mutate"] != config.ToolAccessWrite {
		t.Fatalf("expected bulk__mutate=write, got %q", accessByName["bulk__mutate"])
	}
	if _, exists := accessByName["bulk__danger"]; exists {
		t.Fatal("denied tool bulk__danger must not be published even with allow_tools=[\"*\"]")
	}

	// 单工具撤销（addToDeny=false）在通配符 allow_tools=["*"] 下刷新目录后不应被自动重新批准
	if err := gw.RevokeTool("bulk", "mutate", false); err != nil {
		t.Fatal(err)
	}
	if err := gw.RefreshCatalog(context.Background(), "bulk"); err != nil {
		t.Fatal(err)
	}
	pubAfterSingle := gw.PublishedTools()
	if len(pubAfterSingle) != 1 || pubAfterSingle[0].CompositeName != "bulk__inspect" {
		t.Fatalf("expected bulk__mutate to remain revoked after RefreshCatalog under wildcard allow_tools, got %+v", pubAfterSingle)
	}

	// RevokeAllTools 应清空全部已发布工具及通配策略
	if err := gw.RevokeAllTools("bulk"); err != nil {
		t.Fatal(err)
	}
	if got := gw.PublishedTools(); len(got) != 0 {
		t.Fatalf("expected 0 published tools after RevokeAllTools, got %d", len(got))
	}
	// 再次刷新目录后仍为 0（通配符与 default_tool_access 已清除）
	if err := gw.RefreshCatalog(context.Background(), "bulk"); err != nil {
		t.Fatal(err)
	}
	if got := gw.PublishedTools(); len(got) != 0 {
		t.Fatalf("expected 0 published tools after refresh following RevokeAllTools, got %d", len(got))
	}
}
