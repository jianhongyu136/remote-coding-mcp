package transport_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

func setupExecMCPHarness(
	t *testing.T,
	progressHandler func(context.Context, *mcp.ProgressNotificationClientRequest),
) (*runtime.Runtime, *transport.MCPServer, *mcp.ClientSession) {
	t.Helper()
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary not found in PATH")
	}

	dir := t.TempDir()
	goMod := "module example.com/mcpasync\n\ngo 1.22\n"
	testSrc := `package mcpasync

import (
	"fmt"
	"testing"
	"time"
)

func TestPause(t *testing.T) {
	time.Sleep(260 * time.Millisecond)
	fmt.Println("pause complete")
}

func TestEmitSecret(t *testing.T) {
	fmt.Println("mcp async output CORP-MCPASYNC99 ok")
}

func TestLongSleep(t *testing.T) {
	fmt.Println("long sleep started")
	time.Sleep(15 * time.Second)
}

func TestFailExit(t *testing.T) {
	t.Fatal("intentional failure")
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo_test.go"), []byte(testSrc), 0o600); err != nil {
		t.Fatalf("write demo_test.go: %v", err)
	}

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Exec.Enabled = true
	cfg.Exec.AllowStdio = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Exec.ToolDirs = []string{filepath.Dir(goPath)}
	cfg.Exec.Allow = []string{"go test *"}
	cfg.DLP.CustomValueRules = []config.CustomValueRule{
		{Name: "corp_code", Regex: `CORP-([A-Z0-9]{10})`},
	}
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: dir, ExecEnabled: true},
	}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		AuditOptions: &audit.Options{
			Stderr:            true,
			StderrWriter:      &auditBuf,
			DefaultQueryLimit: 500,
		},
	})
	if err != nil {
		t.Fatalf("runtime.New failed: %v", err)
	}
	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)

	tClient, tServer := mcp.NewInMemoryTransports()
	srvCtx, cancelSrv := context.WithCancel(transport.WithCallMeta(context.Background(), "stdio-tester", config.TransportStdio, "stdio"))
	go func() {
		_ = mcpSrv.Server().Run(srvCtx, tServer)
	}()

	var opts *mcp.ClientOptions
	if progressHandler != nil {
		opts = &mcp.ClientOptions{
			ProgressNotificationHandler: progressHandler,
		}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.1.0"}, opts)
	session, err := client.Connect(context.Background(), tClient, nil)
	if err != nil {
		cancelSrv()
		mcpSrv.Close()
		_ = rt.Shutdown()
		t.Fatalf("client.Connect failed: %v", err)
	}

	t.Cleanup(func() {
		_ = session.Close()
		cancelSrv()
		mcpSrv.Close()
		_ = rt.Shutdown()
	})
	return rt, mcpSrv, session
}

func decodeToolJSON(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatalf("empty tool result: %+v", res)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", res.Content[0])
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(tc.Text), &out); err != nil {
		t.Fatalf("invalid JSON %q: %v", tc.Text, err)
	}
	return out
}

func TestRunCommandProgressNotificationHeartbeat(t *testing.T) {
	var mu sync.Mutex
	var events []*mcp.ProgressNotificationParams

	_, mcpSrv, session := setupExecMCPHarness(t, func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
		if req == nil || req.Params == nil {
			return
		}
		cp := *req.Params
		mu.Lock()
		events = append(events, &cp)
		mu.Unlock()
	})
	mcpSrv.SetProgressInterval(50 * time.Millisecond)

	// 1. 携带 progressToken 时应周期性收到递增的 notifications/progress
	params := &mcp.CallToolParams{
		Name: "run_command",
		Arguments: map[string]any{
			"workspace": "app",
			"command":   "go",
			"args":      []string{"test", "-v", "-run", "TestPause", "."},
		},
	}
	params.SetProgressToken("tok-heartbeat-1")
	res, err := session.CallTool(context.Background(), params)
	if err != nil {
		t.Fatalf("CallTool(run_command) transport error: %v", err)
	}
	if res.IsError {
		t.Fatalf("CallTool(run_command) returned error: %+v", decodeToolJSON(t, res))
	}
	out := decodeToolJSON(t, res)
	if code, _ := out["exit_code"].(float64); code != 0 {
		t.Fatalf("expected exit_code=0, got %+v", out)
	}

	mu.Lock()
	gotEvents := append([]*mcp.ProgressNotificationParams(nil), events...)
	events = nil
	mu.Unlock()

	if len(gotEvents) < 2 {
		t.Fatalf("expected at least 2 progress notifications, got %d", len(gotEvents))
	}
	var prev float64
	for i, ev := range gotEvents {
		if ev.ProgressToken != "tok-heartbeat-1" {
			t.Fatalf("event[%d] token = %v, want tok-heartbeat-1", i, ev.ProgressToken)
		}
		if ev.Progress <= prev {
			t.Fatalf("event[%d] progress not monotonic: prev=%v cur=%v", i, prev, ev.Progress)
		}
		prev = ev.Progress
		if !strings.Contains(ev.Message, "running go") {
			t.Fatalf("event[%d] unexpected message %q", i, ev.Message)
		}
	}

	// 2. 省略 progressToken 时不应发送任何进度通知
	resNoTok, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "run_command",
		Arguments: map[string]any{
			"workspace": "app",
			"command":   "go",
			"args":      []string{"test", "-v", "-run", "TestPause", "."},
		},
	})
	if err != nil {
		t.Fatalf("CallTool(run_command no token) transport error: %v", err)
	}
	if resNoTok.IsError {
		t.Fatalf("CallTool(run_command no token) returned error: %+v", decodeToolJSON(t, resNoTok))
	}

	mu.Lock()
	noTokCount := len(events)
	mu.Unlock()
	if noTokCount != 0 {
		t.Fatalf("expected 0 progress notifications when progressToken is omitted, got %d", noTokCount)
	}
}

func TestMCPAsyncCommandToolsEndToEnd(t *testing.T) {
	rt, _, session := setupExecMCPHarness(t, nil)

	// 1. 工具目录应同时暴露 run_command、command_status 与 cancel_command
	listRes, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools failed: %v", err)
	}
	toolNames := make(map[string]bool, len(listRes.Tools))
	for _, tl := range listRes.Tools {
		toolNames[tl.Name] = true
	}
	for _, want := range []string{"run_command", "command_status", "cancel_command"} {
		if !toolNames[want] {
			t.Fatalf("expected tool %q in tools/list, got %v", want, toolNames)
		}
	}

	// 2. background=true 启动任务 -> command_status 轮询完成并验证 DLP 脱敏
	startRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "run_command",
		Arguments: map[string]any{
			"workspace":  "app",
			"command":    "go",
			"args":       []string{"test", "-v", "-run", "TestEmitSecret", "."},
			"background": true,
		},
	})
	if err != nil {
		t.Fatalf("run_command(background) transport error: %v", err)
	}
	if startRes.IsError {
		t.Fatalf("run_command(background) failed: %+v", decodeToolJSON(t, startRes))
	}
	startJSON := decodeToolJSON(t, startRes)
	jobID, _ := startJSON["job_id"].(string)
	if jobID == "" || startJSON["status"] != "running" {
		t.Fatalf("expected job_id and status=running, got %+v", startJSON)
	}

	var statusJSON map[string]any
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		pollRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
			Name: "command_status",
			Arguments: map[string]any{
				"job_id":   jobID,
				"wait_sec": 5,
			},
		})
		if err != nil {
			t.Fatalf("command_status transport error: %v", err)
		}
		if pollRes.IsError {
			t.Fatalf("command_status returned error: %+v", decodeToolJSON(t, pollRes))
		}
		statusJSON = decodeToolJSON(t, pollRes)
		if statusJSON["status"] != "running" {
			break
		}
	}
	if statusJSON["status"] != "completed" {
		t.Fatalf("expected status=completed, got %+v", statusJSON)
	}
	stdout, _ := statusJSON["stdout"].(string)
	if strings.Contains(stdout, "CORP-MCPASYNC99") {
		t.Fatalf("expected DLP redaction in command_status stdout, got %q", stdout)
	}
	if !strings.Contains(stdout, "[REDACTED:") {
		t.Fatalf("expected redaction marker in command_status stdout, got %q", stdout)
	}

	// 2b. 后台命令非零退出时，command_status 应与 run_command 一致返回 IsError: true 与结构化 JSON
	failStartRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "run_command",
		Arguments: map[string]any{
			"workspace":  "app",
			"command":    "go",
			"args":       []string{"test", "-v", "-run", "TestFailExit", "."},
			"background": true,
		},
	})
	if err != nil || failStartRes.IsError {
		t.Fatalf("run_command(fail background) failed: err=%v res=%+v", err, failStartRes)
	}
	failJobID, _ := decodeToolJSON(t, failStartRes)["job_id"].(string)
	var failPollRes *mcp.CallToolResult
	var failStatus map[string]any
	failDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(failDeadline) {
		failPollRes, err = session.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "command_status",
			Arguments: map[string]any{"job_id": failJobID, "wait_sec": 5},
		})
		if err != nil {
			t.Fatalf("command_status(fail) transport error: %v", err)
		}
		failStatus = decodeToolJSON(t, failPollRes)
		if failStatus["status"] != "running" {
			break
		}
	}
	if !failPollRes.IsError {
		t.Fatalf("expected command_status IsError=true on non-zero exit, got IsError=false body=%+v", failStatus)
	}
	if code, _ := failStatus["exit_code"].(float64); code == 0 {
		t.Fatalf("expected non-zero exit_code in command_status body, got %+v", failStatus)
	}

	// 3. 启动长耗时后台命令并通过 cancel_command 终止
	longStartRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "run_command",
		Arguments: map[string]any{
			"workspace":  "app",
			"command":    "go",
			"args":       []string{"test", "-v", "-run", "TestLongSleep", "."},
			"background": true,
		},
	})
	if err != nil || longStartRes.IsError {
		t.Fatalf("run_command(long background) failed: err=%v res=%+v", err, longStartRes)
	}
	longJobID, _ := decodeToolJSON(t, longStartRes)["job_id"].(string)
	if longJobID == "" {
		t.Fatalf("expected non-empty long job_id")
	}

	cancelRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "cancel_command",
		Arguments: map[string]any{
			"job_id": longJobID,
		},
	})
	if err != nil {
		t.Fatalf("cancel_command transport error: %v", err)
	}
	if cancelRes.IsError {
		t.Fatalf("cancel_command returned error: %+v", decodeToolJSON(t, cancelRes))
	}
	cancelJSON := decodeToolJSON(t, cancelRes)
	if cancelled, _ := cancelJSON["cancelled"].(bool); !cancelled || cancelJSON["status"] != "cancelled" {
		t.Fatalf("expected cancelled=true status=cancelled, got %+v", cancelJSON)
	}

	// 4. 切换全局只读时，三个 exec 工具均从目录中隐藏且调用返回 ERR_READONLY_MODE
	rt.SetTempReadOnly(true)
	roList, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools in read-only failed: %v", err)
	}
	for _, tl := range roList.Tools {
		if tl.Name == "run_command" || tl.Name == "command_status" || tl.Name == "cancel_command" {
			t.Fatalf("expected %q to be hidden in read-only mode", tl.Name)
		}
	}
	roCall, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "command_status",
		Arguments: map[string]any{"job_id": jobID},
	})
	if err != nil {
		t.Fatalf("CallTool(command_status in read-only) transport error: %v", err)
	}
	if !roCall.IsError || decodeToolJSON(t, roCall)["error_code"] != "ERR_READONLY_MODE" {
		t.Fatalf("expected ERR_READONLY_MODE for hidden command_status, got isError=%v body=%+v", roCall.IsError, decodeToolJSON(t, roCall))
	}
}
