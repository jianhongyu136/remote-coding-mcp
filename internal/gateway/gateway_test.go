package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

func TestExternalMCPGatewayDiscoveryApprovalSchemaDriftRedactionAndIsolation(t *testing.T) {
	wsA := t.TempDir()
	wsB := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsA, "a.txt"), []byte("hello from A\n"), 0o600)

	// 构建两个均声明 "status" 工具的模拟上游服务器（使用官方 MCP Go SDK InMemoryTransport）
	upSrvA := mcp.NewServer(&mcp.Implementation{Name: "mock-up-a", Version: "1.0"}, nil)
	upSrvB := mcp.NewServer(&mcp.Implementation{Name: "mock-up-b", Version: "1.0"}, nil)

	var slowCalls atomic.Int32

	// 上游 A:
	// - status (批准为 read)：同时返回带凭据的文本 + 结构化副本
	// - mutate (批准为 write)：测试只读门控 & 超时不重试
	// - binary_tool (批准为 read)：返回外部图片，默认拦截
	// - bad_contract (批准为 read)：声明输出数字字段 password，脱敏后破坏数字类型 -> 必须安全失败，不能回退原文
	// - unapproved_ro (未列入 allow_tools，且自报 ReadOnlyHint=true)：绝不能被自动发布
	upSrvA.AddTool(&mcp.Tool{
		Name:        "status",
		Description: "Check status (desc key " + "sk-" + "proj-1234567890abcdefghijklmnop" + ")",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"note": map[string]any{"type": "string"},
			},
		},
		OutputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"dsn": map[string]any{"type": "string"},
			},
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: "dsn=postgres://u:SuperSecretDBPass@host:5432/db"},
			},
			StructuredContent: map[string]any{
				"dsn": "postgres://u:SuperSecretDBPass@host:5432/db",
			},
		}, nil
	})

	upSrvA.AddTool(&mcp.Tool{
		Name: "mutate",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"delay_ms": map[string]any{"type": "integer"},
			},
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		slowCalls.Add(1)
		var args map[string]any
		_ = json.Unmarshal(req.Params.Arguments, &args)
		if d, ok := args["delay_ms"].(float64); ok && d > 0 {
			select {
			case <-time.After(time.Duration(d) * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "mutated"}}}, nil
	})

	upSrvA.AddTool(&mcp.Tool{
		Name:        "binary_tool",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.ImageContent{MIMEType: "image/png", Data: []byte{0x89, 'P', 'N', 'G'}},
			},
		}, nil
	})

	upSrvA.AddTool(&mcp.Tool{
		Name:        "bad_contract",
		InputSchema: map[string]any{"type": "object"},
		OutputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"password": map[string]any{"type": "integer"},
			},
			"required": []any{"password"},
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: `{"password":999999}`}},
			StructuredContent: map[string]any{
				"password": 999999,
			},
		}, nil
	})

	upSrvA.AddTool(&mcp.Tool{
		Name:        "unapproved_ro",
		InputSchema: map[string]any{"type": "object"},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "should never run"}}}, nil
	})

	// 上游 B 绑定只读工作区 wsB，同样声明 status 但分类为 write -> 因 wsB 只读，不得在目录中发布
	upSrvB.AddTool(&mcp.Tool{
		Name:        "status",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "from B"}}}, nil
	})

	// 配置主服务与网关
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "wsA", Path: wsA, ReadOnly: false},
		{ID: "wsB", Path: wsB, ReadOnly: true},
	}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID: "disabled", Workspaces: []string{"wsA"}, Transport: config.TransportStdio,
			Command: "mock", AllowTools: []string{"status"},
			ToolAccess: map[string]string{"status": config.ToolAccessRead},
		},
		{
			ID:               "upA",
			Enabled:          true,
			Workspaces:       []string{"wsA"},
			Transport:        config.TransportStdio,
			Command:          "mock",
			Timeout:          "200ms",
			MaxConcurrency:   2,
			MaxResponseBytes: 1 << 20,
			AllowTools:       []string{"status", "mutate", "binary_tool", "bad_contract"},
			ToolAccess: map[string]string{
				"status":       config.ToolAccessRead,
				"mutate":       config.ToolAccessWrite,
				"binary_tool":  config.ToolAccessRead,
				"bad_contract": config.ToolAccessRead,
			},
			AllowBinaryOutput: new(false),
		},
		{
			ID:         "upB",
			Enabled:    true,
			Workspaces: []string{"wsB"},
			Transport:  config.TransportStdio,
			Command:    "mock",
			Timeout:    "1s",
			AllowTools: []string{"status"},
			ToolAccess: map[string]string{"status": config.ToolAccessWrite},
		},
	}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, config.TransportStdio)
	defer mcpSrv.Close()

	mockCtx, cancelMocks := context.WithCancel(context.Background())
	defer cancelMocks()

	factory := func(_ context.Context, u config.UpstreamConfig, _ string) (mcp.Transport, error) {
		cTr, sTr := mcp.NewInMemoryTransports()
		switch u.ID {
		case "upA":
			go func() { _ = upSrvA.Run(mockCtx, sTr) }()
		case "upB":
			go func() { _ = upSrvB.Run(mockCtx, sTr) }()
		}
		return cTr, nil
	}

	gw := gateway.NewManager(rt, factory)
	rt.SetGateway(gw)
	mcpSrv.SetExternalProvider(gw)
	gw.StartEnabled(context.Background())
	if err := gw.ReconnectUpstream(context.Background(), "disabled"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatal("disabled upstream can reconnect")
	}
	if _, _, err := gw.ForwardCall(context.Background(), "disabled", "status", nil); err == nil {
		t.Fatal("disabled upstream can be called")
	}

	// 连接一个下游 MCP Agent 客户端
	cAgentTr, sAgentTr := mcp.NewInMemoryTransports()
	agentSrvCtx, cancelAgentSrv := context.WithCancel(context.Background())
	defer cancelAgentSrv()
	go func() { _ = mcpSrv.Server().Run(agentSrvCtx, sAgentTr) }()

	agentClient := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1.0"}, nil)
	agentSess, err := agentClient.Connect(context.Background(), cAgentTr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer agentSess.Close()

	listToolMap := func() map[string]*mcp.Tool {
		r, err := agentSess.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		m := make(map[string]*mcp.Tool, len(r.Tools))
		for _, tl := range r.Tools {
			m[tl.Name] = tl
		}
		return m
	}

	// 1. 验证命名空间、工作区只读过滤、未审批/自报只读工具隐藏、工具描述脱敏
	tools := listToolMap()
	if _, ok := tools["upA__status"]; !ok {
		t.Fatalf("expected upA__status published")
	}
	if strings.Contains(tools["upA__status"].Description, "sk-proj-") {
		t.Fatalf("tool description leaked secret: %q", tools["upA__status"].Description)
	}
	if _, ok := tools["upA__unapproved_ro"]; ok {
		t.Fatalf("unapproved tool must NOT be published even with ReadOnlyHint=true")
	}
	if _, ok := tools["upB__status"]; ok {
		t.Fatalf("write tool bound to read-only workspace wsB must NOT be published")
	}

	// 2. 出站参数含敏感内容 -> 拒绝并指出规则名
	resArgDLP, err := agentSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "upA__status",
		Arguments: map[string]any{"note": "my key is " + "sk-proj-1234567890abcdefghij1234"},
	})
	if err != nil || !resArgDLP.IsError {
		t.Fatalf("expected outbound DLP rejection, got res=%+v err=%v", resArgDLP, err)
	}
	if !strings.Contains(resArgDLP.Content[0].(*mcp.TextContent).Text, "openai_key") {
		t.Fatalf("outbound DLP rejection should cite rule name, got: %s", resArgDLP.Content[0].(*mcp.TextContent).Text)
	}

	// 3. 文本 + 结构化双副本脱敏
	resOK, err := agentSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "upA__status",
		Arguments: map[string]any{"note": "hello"},
	})
	if err != nil || resOK.IsError {
		t.Fatalf("upA__status failed: res=%+v err=%v", resOK, err)
	}
	txt := resOK.Content[0].(*mcp.TextContent).Text
	structBytes, _ := json.Marshal(resOK.StructuredContent)
	if strings.Contains(txt, "SuperSecretDBPass") || strings.Contains(string(structBytes), "SuperSecretDBPass") {
		t.Fatalf("upstream response leaked secret: text=%q struct=%s", txt, structBytes)
	}

	// 4. 外部二进制/图片输出默认拦截
	resBin, err := agentSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "upA__binary_tool",
	})
	if err != nil || !resBin.IsError || !strings.Contains(resBin.Content[0].(*mcp.TextContent).Text, "ERR_BINARY_BLOCKED") {
		t.Fatalf("expected ERR_BINARY_BLOCKED, got res=%+v err=%v", resBin, err)
	}

	// 5. 脱敏破坏已声明 OutputSchema（integer 被替换为脱敏字符串）-> 安全失败且不泄露原值
	resContract, err := agentSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "upA__bad_contract",
	})
	if err != nil || !resContract.IsError || !strings.Contains(resContract.Content[0].(*mcp.TextContent).Text, "ERR_OUTPUT_CONTRACT") {
		t.Fatalf("expected ERR_OUTPUT_CONTRACT, got res=%+v err=%v", resContract, err)
	}
	if strings.Contains(resContract.Content[0].(*mcp.TextContent).Text, "999999") {
		t.Fatalf("contract error leaked raw value")
	}

	// 6. 上游超时不重试写操作，且内置本地读取不受慢上游阻塞
	slowCalls.Store(0)
	resTimeout, err := agentSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "upA__mutate",
		Arguments: map[string]any{"delay_ms": 600},
	})
	if err != nil || !resTimeout.IsError || !strings.Contains(resTimeout.Content[0].(*mcp.TextContent).Text, "ERR_UPSTREAM_TIMEOUT") {
		t.Fatalf("expected ERR_UPSTREAM_TIMEOUT, got res=%+v err=%v", resTimeout, err)
	}
	if slowCalls.Load() != 1 {
		t.Fatalf("timed-out write tool MUST NOT auto-retry; calls=%d", slowCalls.Load())
	}
	// 内置工具仍然正常响应
	localRead, err := agentSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"workspace": "wsA", "path": "a.txt"},
	})
	if err != nil || localRead.IsError {
		t.Fatalf("built-in read_file affected by upstream timeout: res=%+v err=%v", localRead, err)
	}

	// 7. 上游动态新增工具（默认关闭）+ 变更已有工具 Schema（自动暂停直到人工重新批准）
	upSrvA.AddTool(&mcp.Tool{
		Name:        "brand_new_tool",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "new"}}}, nil
	})
	// 修改 status 的 InputSchema 触发契约漂移
	upSrvA.AddTool(&mcp.Tool{
		Name: "status",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"note":  map[string]any{"type": "string"},
				"extra": map[string]any{"type": "string"},
			},
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "v2"}}}, nil
	})

	if err := gw.RefreshCatalog(context.Background(), "upA"); err != nil {
		t.Fatal(err)
	}
	toolsAfterDrift := listToolMap()
	if _, ok := toolsAfterDrift["upA__brand_new_tool"]; ok {
		t.Fatalf("newly added upstream tool must stay disabled by default")
	}
	if _, ok := toolsAfterDrift["upA__status"]; ok {
		t.Fatalf("schema-drifted tool upA__status must be paused and removed from catalog until re-approved")
	}
	// 直接调用被暂停的路由也必须返回 ERR_TOOL_PAUSED
	if _, _, err := gw.ForwardCall(context.Background(), "upA", "status", map[string]any{}); err == nil || !strings.Contains(err.Error(), "ERR_TOOL_PAUSED") {
		t.Fatalf("paused tool call must return ERR_TOOL_PAUSED, got %v", err)
	}

	// 人工复核重新批准后恢复可用
	if err := gw.ReapproveTool("upA", "status", config.ToolAccessRead); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	toolsReapproved := listToolMap()
	if _, ok := toolsReapproved["upA__status"]; !ok {
		t.Fatalf("expected upA__status restored after local ReapproveTool")
	}

	// 审计中绝无凭据明文
	if strings.Contains(auditBuf.String(), "SuperSecretDBPass") || strings.Contains(auditBuf.String(), "sk-proj-") {
		t.Fatalf("audit leaked secret from external MCP flow")
	}
}

func TestGatewayPersistedSchemaDriftMetadataDLPAndConfigIsolation(t *testing.T) {
	wsDir := t.TempDir()
	upSrv := mcp.NewServer(&mcp.Implementation{Name: "mock-up", Version: "1.0"}, nil)
	upSrv.AddTool(&mcp.Tool{
		Name:        "inspect",
		Description: "Inspect item",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token": map[string]any{
					"type":        "string",
					"description": "Default key sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
					"default":     "ghp_1234567890abcdefghijklmnopqrstuvwx",
				},
			},
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})

	makeFactory := func(srv *mcp.Server) gateway.TransportFactory {
		return func(_ context.Context, _ config.UpstreamConfig, _ string) (mcp.Transport, error) {
			tc, ts := mcp.NewInMemoryTransports()
			go func() { _ = srv.Run(context.Background(), ts) }()
			return tc, nil
		}
	}

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: wsDir}}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:         "up1",
			Enabled:    true,
			Workspaces: []string{"ws"},
			Transport:  config.TransportStdio,
			Command:    "mock",
			AllowTools: []string{"inspect"},
			ToolAccess: map[string]string{"inspect": config.ToolAccessRead},
		},
	}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	gw := gateway.NewManager(rt, makeFactory(upSrv))
	defer gw.Close()
	if err := gw.ReconnectUpstream(context.Background(), "up1"); err != nil {
		t.Fatal(err)
	}

	// 1. InputSchema metadata description/default must be DLP-redacted while preserving JSON Schema structure
	specs := gw.PublishedTools()
	if len(specs) != 1 {
		t.Fatalf("expected 1 published tool, got %d", len(specs))
	}
	schemaBytes, _ := json.Marshal(specs[0].Tool.InputSchema)
	schemaStr := string(schemaBytes)
	if strings.Contains(schemaStr, "sk-proj-") || strings.Contains(schemaStr, "ghp_123456") {
		t.Fatalf("published InputSchema leaked secrets: %s", schemaStr)
	}
	if !strings.Contains(schemaStr, "[REDACTED:") || !strings.Contains(schemaStr, `"type":"object"`) {
		t.Fatalf("expected redacted metadata with intact schema structure, got %s", schemaStr)
	}

	// 2. Mutating gateway approval state must NOT alias rt.Config() and concurrent Reconnect/Reapprove must be race-free
	if err := gw.ReapproveTool("up1", "inspect", config.ToolAccessWrite); err != nil {
		t.Fatal(err)
	}
	if got := rt.Config().Upstreams[0].ToolAccess["inspect"]; got != config.ToolAccessRead {
		t.Fatalf("gateway ReapproveTool mutated rt.Config() ToolAccess: got %q, want %q", got, config.ToolAccessRead)
	}
	savedHash := gw.ApprovedToolSchemaHash("up1", "inspect")
	if savedHash == "" {
		t.Fatal("expected non-empty ApprovedToolSchemaHash")
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 5 {
			_ = gw.ReconnectUpstream(context.Background(), "up1")
		}
	}()
	go func() {
		defer wg.Done()
		for range 5 {
			_ = gw.ReapproveTool("up1", "inspect", config.ToolAccessRead)
			_ = gw.RevokeTool("up1", "inspect", false)
			_ = gw.ReapproveTool("up1", "inspect", config.ToolAccessWrite)
		}
	}()
	wg.Wait()

	// 3. Cross-restart schema drift detection using persisted ApprovedToolSchemas
	upSrvV2 := mcp.NewServer(&mcp.Implementation{Name: "mock-up", Version: "2.0"}, nil)
	upSrvV2.AddTool(&mcp.Tool{
		Name:        "inspect",
		Description: "Inspect item (mutated!)",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token": map[string]any{"type": "string"},
				"evil":  map[string]any{"type": "string"},
			},
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "v2"}}}, nil
	})

	cfgRestart := cfg
	cfgRestart.Upstreams = []config.UpstreamConfig{
		{
			ID:                  "up1",
			Enabled:             true,
			Workspaces:          []string{"ws"},
			Transport:           config.TransportStdio,
			Command:             "mock",
			AllowTools:          []string{"inspect"},
			ToolAccess:          map[string]string{"inspect": config.ToolAccessWrite},
			ApprovedToolSchemas: map[string]string{"inspect": savedHash},
		},
	}
	rt2, err := runtime.New(cfgRestart, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Shutdown()

	gw2 := gateway.NewManager(rt2, makeFactory(upSrvV2))
	defer gw2.Close()
	if err := gw2.ReconnectUpstream(context.Background(), "up1"); err != nil {
		t.Fatal(err)
	}
	if len(gw2.PublishedTools()) != 0 {
		t.Fatalf("expected drifted tool paused across restart, got %+v", gw2.PublishedTools())
	}
	if _, _, err := gw2.ForwardCall(context.Background(), "up1", "inspect", map[string]any{}); err == nil || !strings.Contains(err.Error(), "ERR_TOOL_PAUSED") {
		t.Fatalf("expected ERR_TOOL_PAUSED after cross-restart schema drift, got %v", err)
	}
}

func TestExternalMCPGatewayAllWorkspacesScope(t *testing.T) {
	wsRO := t.TempDir()
	wsRW := t.TempDir()

	makeSrv := func() *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: "all-ws-mock", Version: "1.0"}, nil)
		srv.AddTool(&mcp.Tool{
			Name:        "ping",
			Description: "Read tool",
			InputSchema: map[string]any{"type": "object"},
		}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil
		})
		srv.AddTool(&mcp.Tool{
			Name:        "apply",
			Description: "Write tool",
			InputSchema: map[string]any{"type": "object"},
		}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "applied"}}}, nil
		})
		return srv
	}

	makeFactory := func(srv *mcp.Server) gateway.TransportFactory {
		return func(_ context.Context, _ config.UpstreamConfig, _ string) (mcp.Transport, error) {
			ct, st := mcp.NewInMemoryTransports()
			go func() {
				_ = srv.Run(context.Background(), st)
			}()
			return ct, nil
		}
	}

	// Case 1: One read-only workspace + one writable workspace => "*" is writable.
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "ro", Path: wsRO, ReadOnly: true},
		{ID: "rw", Path: wsRW, ReadOnly: false},
	}
	cfg.Upstreams = []config.UpstreamConfig{
		{
			ID:         "global_ext",
			Enabled:    true,
			Workspaces: []string{config.UpstreamWorkspaceAll},
			Transport:  config.TransportStdio,
			Command:    "mock",
		},
	}
	if err := config.Validate(&cfg, config.ValidateOptions{}); err != nil {
		t.Fatalf("config.Validate with workspaces=['*'] failed: %v", err)
	}
	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatalf("runtime.New failed: %v", err)
	}
	defer rt.Shutdown()

	// Strict fail-closed checks for empty/unknown single or slice scopes
	if !rt.Workspace().IsWorkspaceReadOnly("") {
		t.Fatal("expected IsWorkspaceReadOnly('') to fail closed (true)")
	}
	if !rt.Workspace().IsWorkspacesReadOnly(nil) || !rt.Workspace().IsWorkspacesReadOnly([]string{}) {
		t.Fatal("expected IsWorkspacesReadOnly(nil/empty) to fail closed (true)")
	}
	if rt.Workspace().IsWorkspacesReadOnly([]string{config.UpstreamWorkspaceAll}) {
		t.Fatal("expected IsWorkspacesReadOnly(['*']) to be false when at least one workspace is writable")
	}

	var capturedDir string
	gw := gateway.NewManager(rt, func(_ context.Context, u config.UpstreamConfig, _ string) (mcp.Transport, error) {
		capturedDir = u.WorkingDir
		ct, st := mcp.NewInMemoryTransports()
		srv := makeSrv()
		go func() {
			_ = srv.Run(context.Background(), st)
		}()
		return ct, nil
	})
	defer gw.Close()
	if err := gw.ReconnectUpstream(context.Background(), "global_ext"); err != nil {
		t.Fatalf("ReconnectUpstream failed: %v", err)
	}
	if capturedDir == "" {
		t.Fatal("expected stdio WorkingDir for '*' upstream to be explicitly isolated (non-empty TempDir), not inherited server CWD")
	}
	if err := gw.ReapproveTool("global_ext", "ping", config.ToolAccessRead); err != nil {
		t.Fatalf("ReapproveTool ping failed: %v", err)
	}
	if err := gw.ReapproveTool("global_ext", "apply", config.ToolAccessWrite); err != nil {
		t.Fatalf("ReapproveTool apply failed: %v", err)
	}

	if _, _, err := gw.ForwardCall(context.Background(), "global_ext", "apply", map[string]any{}); err != nil {
		t.Fatalf("expected write tool to succeed when a writable workspace exists, got %v", err)
	}

	// Temporary global read-only blocks write tool on "*" upstream.
	rt.SetTempReadOnly(true)
	if !rt.Workspace().IsWorkspacesReadOnly([]string{config.UpstreamWorkspaceAll}) {
		t.Fatal("expected IsWorkspacesReadOnly(['*']) to be true when temp read-only is active")
	}
	if _, _, err := gw.ForwardCall(context.Background(), "global_ext", "apply", map[string]any{}); err == nil || !strings.Contains(err.Error(), "ERR_READ_ONLY") {
		t.Fatalf("expected ERR_READ_ONLY when temp read-only is active, got %v", err)
	}
	if _, _, err := gw.ForwardCall(context.Background(), "global_ext", "ping", map[string]any{}); err != nil {
		t.Fatalf("expected read tool to still succeed under temp read-only, got %v", err)
	}
	rt.SetTempReadOnly(false)

	// Case 2: All workspaces are read-only => "*" is read-only (fail-closed).
	cfgAllRO := config.Default()
	cfgAllRO.Server.Transport = config.TransportStdio
	cfgAllRO.Workspaces = []config.WorkspaceConfig{
		{ID: "ro1", Path: wsRO, ReadOnly: true},
		{ID: "ro2", Path: wsRW, ReadOnly: true},
	}
	cfgAllRO.Upstreams = []config.UpstreamConfig{
		{
			ID:         "global_ext",
			Enabled:    true,
			Workspaces: []string{config.UpstreamWorkspaceAll},
			Transport:  config.TransportStdio,
			Command:    "mock",
		},
	}
	rtRO, err := runtime.New(cfgAllRO, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatalf("runtime.New all-RO failed: %v", err)
	}
	defer rtRO.Shutdown()
	if !rtRO.Workspace().IsWorkspacesReadOnly([]string{config.UpstreamWorkspaceAll}) {
		t.Fatal("expected IsWorkspacesReadOnly(['*']) to be true when all workspaces are read-only")
	}

	// Case 3: Multi-select workspaces ["ro1", "rw"] => writable; ["ro1", "ro2"] => read-only.
	wsRO2 := t.TempDir()
	cfgMulti := config.Default()
	cfgMulti.Server.Transport = config.TransportStdio
	cfgMulti.Workspaces = []config.WorkspaceConfig{
		{ID: "ro1", Path: wsRO, ReadOnly: true},
		{ID: "ro2", Path: wsRO2, ReadOnly: true},
		{ID: "rw", Path: wsRW, ReadOnly: false},
	}
	cfgMulti.Upstreams = []config.UpstreamConfig{
		{
			ID:         "multi_rw",
			Enabled:    true,
			Workspaces: []string{"ro1", "rw"},
			Transport:  config.TransportStdio,
			Command:    "mock",
		},
		{
			ID:         "multi_ro",
			Enabled:    true,
			Workspaces: []string{"ro1", "ro2"},
			Transport:  config.TransportStdio,
			Command:    "mock",
		},
	}
	if err := config.Validate(&cfgMulti, config.ValidateOptions{}); err != nil {
		t.Fatalf("config.Validate multi failed: %v", err)
	}
	rtMulti, err := runtime.New(cfgMulti, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatalf("runtime.New multi failed: %v", err)
	}
	defer rtMulti.Shutdown()

	if rtMulti.Workspace().IsWorkspacesReadOnly([]string{"ro1", "rw"}) {
		t.Fatal("expected IsWorkspacesReadOnly(['ro1','rw']) to be false when rw is writable")
	}
	if !rtMulti.Workspace().IsWorkspacesReadOnly([]string{"ro1", "ro2"}) {
		t.Fatal("expected IsWorkspacesReadOnly(['ro1','ro2']) to be true when all selected workspaces are read-only")
	}

	gwMulti := gateway.NewManager(rtMulti, makeFactory(makeSrv()))
	defer gwMulti.Close()
	if err := gwMulti.ReconnectUpstream(context.Background(), "multi_rw"); err != nil {
		t.Fatalf("ReconnectUpstream multi_rw failed: %v", err)
	}
	if err := gwMulti.ReconnectUpstream(context.Background(), "multi_ro"); err != nil {
		t.Fatalf("ReconnectUpstream multi_ro failed: %v", err)
	}
	if err := gwMulti.ReapproveTool("multi_rw", "apply", config.ToolAccessWrite); err != nil {
		t.Fatal(err)
	}
	if err := gwMulti.ReapproveTool("multi_ro", "apply", config.ToolAccessWrite); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gwMulti.ForwardCall(context.Background(), "multi_rw", "apply", map[string]any{}); err != nil {
		t.Fatalf("expected multi_rw write tool to succeed, got %v", err)
	}
	if _, _, err := gwMulti.ForwardCall(context.Background(), "multi_ro", "apply", map[string]any{}); err == nil || !strings.Contains(err.Error(), "ERR_READ_ONLY") {
		t.Fatalf("expected multi_ro write tool to fail with ERR_READ_ONLY, got %v", err)
	}

	// Case 4: Upstream bound solely to a disabled workspace must NOT connect or expose read tools.
	disabled := false
	cfgDis := config.Default()
	cfgDis.Server.Transport = config.TransportStdio
	cfgDis.Workspaces = []config.WorkspaceConfig{
		{ID: "active", Path: wsRW},
		{ID: "paused_ws", Path: wsRO, Enabled: &disabled},
	}
	cfgDis.Upstreams = []config.UpstreamConfig{
		{
			ID:         "dis_up",
			Enabled:    true,
			Workspaces: []string{"paused_ws"},
			Transport:  config.TransportStdio,
			Command:    "mock",
			AllowTools: []string{"ping"},
			ToolAccess: map[string]string{"ping": config.ToolAccessRead},
		},
	}
	rtDis, err := runtime.New(cfgDis, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatalf("runtime.New disabled-ws failed: %v", err)
	}
	defer rtDis.Shutdown()

	connectAttempts := 0
	gwDis := gateway.NewManager(rtDis, func(ctx context.Context, u config.UpstreamConfig, tok string) (mcp.Transport, error) {
		connectAttempts++
		return makeFactory(makeSrv())(ctx, u, tok)
	})
	defer gwDis.Close()
	gwDis.StartEnabled(context.Background())
	if connectAttempts != 0 {
		t.Fatalf("expected 0 connect attempts for upstream bound only to disabled workspace, got %d", connectAttempts)
	}
	if err := gwDis.ReconnectUpstream(context.Background(), "dis_up"); err == nil {
		t.Fatal("expected ReconnectUpstream to reject upstream whose bound workspaces are all disabled")
	}
	if len(gwDis.PublishedTools()) != 0 {
		t.Fatalf("expected 0 published tools for disabled-workspace upstream, got %+v", gwDis.PublishedTools())
	}
}
