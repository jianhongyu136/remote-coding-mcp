package transport_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestUpstreamPaginationAndIntegerPrecision(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		cfg.Upstreams = []config.UpstreamConfig{{
			ID: "test", Enabled: true, Workspaces: []string{"app"},
			Transport: config.TransportStdio, Command: "mock",
			AllowTools: []string{"a", "b"}, ToolAccess: map[string]string{"a": "read", "b": "read"},
		}}
	})
	mock := mcp.NewServer(&mcp.Implementation{Name: "mock", Version: "1.0"}, &mcp.ServerOptions{PageSize: 1})
	for _, name := range []string{"a", "b"} {
		schema := map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "integer"}},
		}
		mock.AddTool(&mcp.Tool{Name: name, InputSchema: schema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(req.Params.Arguments)}}}, nil
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw := gateway.NewManager(h.rt, func(context.Context, config.UpstreamConfig, string) (mcp.Transport, error) {
		c, s := mcp.NewInMemoryTransports()
		go mock.Run(ctx, s)
		return c, nil
	})
	h.rt.SetGateway(gw)
	h.mcpSrv.SetExternalProvider(gw)
	gw.StartEnabled(ctx)
	tools, err := gw.DiscoverTools(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 {
		t.Fatalf("two tools registered on two pages, discovered %d", len(tools))
	}
	const id int64 = 9007199254740993
	args, _ := json.Marshal(map[string]int64{"id": id})
	r, err := h.session.CallTool(ctx, &mcp.CallToolParams{Name: "test__b", Arguments: json.RawMessage(args)})
	if err != nil {
		t.Fatal(err)
	}
	got := r.Content[0].(*mcp.TextContent).Text
	var echoed struct {
		ID int64 `json:"id"`
	}
	if r.IsError || json.Unmarshal([]byte(got), &echoed) != nil || echoed.ID != id {
		t.Errorf("sent=%s received at upstream=%s error=%v", args, got, r.IsError)
	}
}
