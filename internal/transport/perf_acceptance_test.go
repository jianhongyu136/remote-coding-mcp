package transport_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
)

func TestSearchLimitFollowsFileOrder(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		cfg.Editing.HashlineEnabled = true
		for i := range 8 {
			text := "hit\n"
			if i == 0 {
				text = "\ufeff" + strings.Repeat("长", 300) + "hit\r\n" + strings.Repeat("hit\n", 10000)
			}
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.txt", i)), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	})
	for range 5 {
		got, _, err := h.rt.Workspace().SearchContent(context.Background(), "app", ".", "", "hit", false, 1)
		if err != nil || !got.Truncated || len(got.Matches) != 1 {
			t.Fatalf("unexpected search result: %+v %v", got, err)
		}
		m := got.Matches[0]
		if m.Path != "0.txt" || m.Line != 1 || m.Anchor == "" || !strings.Contains(m.Text, "hit") {
			t.Fatalf("unstable or missing first match: %+v", m)
		}
	}
}

// TestPerformanceBudgetsDoc06Section5 验证 docs/06 第 5 节的 4 项资源预算与隔离通过条件：
// 1. 接近 2 MiB 的文本文件：单次 read_file 仅做 1 次完整脱敏扫描，不为分页重复扫描
// 2. 10,000 小文件目录搜索：达到上限立即停止调度，取消时快速释放任务
// 3. 大文件 100 处互不重叠 Hashline 批量修改：原版本和候选版本各扫描 1 次，整批仅提交 1 次
// 4. 慢上游 + 暂停刷新的 GUI 审计订阅者：上游并发受限、慢订阅绝不阻塞本地读取、主审计完整无丢失
func TestPerformanceBudgetsDoc06Section5(t *testing.T) {
	t.Run("near-2MiB file single DLP scan per read", func(t *testing.T) {
		dir := t.TempDir()
		var sb strings.Builder
		pemStart := "-----BEGIN RSA " + "PRIVATE KEY-----"
		pemEnd := "-----END RSA " + "PRIVATE KEY-----"
		sb.WriteString(pemStart + "\n")
		for i := 0; i < 40; i++ {
			sb.WriteString("MIIEpAIBAAKCAQEA0123456789abcdefghijklmnopqrstuvwxyz\n")
		}
		sb.WriteString(pemEnd + "\n")
		line := "item = value_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789\n"
		for sb.Len()+len(line) < 1_900_000 {
			sb.WriteString(line)
		}
		if err := os.WriteFile(filepath.Join(dir, "big.txt"), []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg := config.Default()
		cfg.Server.Transport = config.TransportStdio
		cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}
		var auditBuf bytes.Buffer
		rt, err := runtime.New(cfg, runtime.Options{
			AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Shutdown()

		beforeScans, _ := rt.Workspace().MetricsSnapshot()
		resFirst, _, err := rt.Workspace().ReadFile("app", "big.txt", "p", 1, 200)
		if err != nil {
			t.Fatal(err)
		}
		afterFirst, _ := rt.Workspace().MetricsSnapshot()
		if afterFirst-beforeScans != 1 {
			t.Fatalf("expected exactly 1 full DLP scan for first page, got %d", afterFirst-beforeScans)
		}
		if strings.Contains(resFirst.Content, "MIIEpAIBAAKCAQEA") {
			t.Fatalf("PEM leaked in first page")
		}

		// 读取尾页：同样只扫描 1 次
		resLast, _, err := rt.Workspace().ReadFile("app", "big.txt", "p", resFirst.TotalLines-50, 200)
		if err != nil {
			t.Fatal(err)
		}
		afterLast, _ := rt.Workspace().MetricsSnapshot()
		if afterLast-afterFirst != 1 {
			t.Fatalf("expected exactly 1 full DLP scan for tail page, got %d", afterLast-afterFirst)
		}
		if resLast.EndLine != resFirst.TotalLines {
			t.Fatalf("expected tail page to reach end line %d, got %d", resFirst.TotalLines, resLast.EndLine)
		}
	})

	t.Run("10000 small files search budget truncation and cancel cleanup", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "many")
		if err := os.MkdirAll(sub, 0o750); err != nil {
			t.Fatal(err)
		}
		// 创建 10,000 个小文件（分 100 个子目录减少 NTFS 单目录元数据抖动，同时总量严格为 10,000）
		for b := 0; b < 100; b++ {
			bdir := filepath.Join(sub, fmt.Sprintf("b%02d", b))
			_ = os.MkdirAll(bdir, 0o750)
			for i := 0; i < 100; i++ {
				p := filepath.Join(bdir, fmt.Sprintf("f%02d.txt", i))
				_ = os.WriteFile(p, []byte("needle_hit_token_here\n"), 0o600)
			}
		}

		cfg := config.Default()
		cfg.Server.Transport = config.TransportStdio
		cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}
		var auditBuf bytes.Buffer
		rt, err := runtime.New(cfg, runtime.Options{
			AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Shutdown()

		// 很快达到 100 条上限并停止调度新文件（远少于 10,000）
		res, _, err := rt.Workspace().SearchContent(context.Background(), "app", "many", "", "needle_hit_token_here", false, 100)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Truncated || len(res.Matches) != 100 {
			t.Fatalf("expected truncated=true with 100 matches, got truncated=%v len=%d", res.Truncated, len(res.Matches))
		}
		if res.FilesScanned > 500 {
			t.Fatalf("expected early stop well before scanning all 10000 files, scanned=%d", res.FilesScanned)
		}

		// 中途取消后立即退出释放任务
		cancelCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := rt.Workspace().SearchContent(cancelCtx, "app", "many", "", "no_such_text_anywhere", false, 100); err == nil {
			t.Fatalf("expected cancelled context error")
		}
	})

	t.Run("100 non-overlapping Hashline edits single candidate build and single commit", func(t *testing.T) {
		dir := t.TempDir()
		var sb strings.Builder
		for i := 1; i <= 500; i++ {
			fmt.Fprintf(&sb, "line_%04d = %d\n", i, i)
		}
		if err := os.WriteFile(filepath.Join(dir, "batch.txt"), []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg := config.Default()
		cfg.Server.Transport = config.TransportStdio
		cfg.Editing.HashlineEnabled = true
		cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}
		var auditBuf bytes.Buffer
		rt, err := runtime.New(cfg, runtime.Options{
			AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Shutdown()

		rd, _, err := rt.Workspace().ReadFile("app", "batch.txt", "p", 1, 500)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(rd.Content, "\n")
		ops := make([]editing.HashlineOp, 0, 100)
		for i := 0; i < 100; i++ {
			rowIdx := i * 4 // 100 处互不重叠修改
			anchor := strings.SplitN(lines[rowIdx], "|", 2)[0]
			ops = append(ops, editing.HashlineOp{
				Op:      "replace",
				Anchor:  anchor,
				Content: fmt.Sprintf("line_%04d = %d_updated", rowIdx+1, rowIdx+1),
			})
		}

		scansBefore, commitsBefore := rt.Workspace().MetricsSnapshot()
		editRes, _, err := rt.Workspace().EditFile(workspace.EditFileRequest{
			Workspace:    "app",
			Path:         "batch.txt",
			ExpectedETag: rd.FileETag,
			Edits:        ops,
		}, "p")
		if err != nil {
			t.Fatalf("100-op Hashline batch edit failed: %v", err)
		}
		scansAfter, commitsAfter := rt.Workspace().MetricsSnapshot()
		if scansAfter-scansBefore != 2 {
			t.Fatalf("expected exactly 2 full DLP scans (old + candidate), got %d", scansAfter-scansBefore)
		}
		if commitsAfter-commitsBefore != 1 {
			t.Fatalf("expected exactly 1 commit for 100-op batch, got %d", commitsAfter-commitsBefore)
		}
		if editRes.EditsApplied != 100 {
			t.Fatalf("expected 100 edits applied, got %d", editRes.EditsApplied)
		}
	})

	t.Run("slow upstream and stalled GUI subscriber do not block local reads or drop primary audit", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "fast.txt"), []byte("fast_local_content\n"), 0o600)

		slowSrv := mcp.NewServer(&mcp.Implementation{Name: "slow-up", Version: "1.0"}, nil)
		slowSrv.AddTool(&mcp.Tool{
			Name:        "slow",
			InputSchema: map[string]any{"type": "object"},
		}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			select {
			case <-time.After(300 * time.Millisecond):
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})

		cfg := config.Default()
		cfg.Server.Transport = config.TransportStdio
		cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}
		cfg.Upstreams = []config.UpstreamConfig{
			{
				ID:             "slowup",
				Enabled:        true,
				Workspaces:     []string{"app"},
				Transport:      config.TransportStdio,
				Command:        "mock",
				Timeout:        "2s",
				MaxConcurrency: 2,
				AllowTools:     []string{"slow"},
				ToolAccess:     map[string]string{"slow": config.ToolAccessRead},
			},
		}

		var auditBuf bytes.Buffer
		auditFile := filepath.Join(t.TempDir(), "audit.jsonl")
		rt, err := runtime.New(cfg, runtime.Options{
			AuditOptions: &audit.Options{
				Stderr:            true,
				StderrWriter:      &auditBuf,
				FilePath:          auditFile,
				DefaultQueryLimit: 20,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Shutdown()

		// 模拟 GUI 订阅者暂停消费（channel 缓冲 128 满后绝不阻塞请求或丢失主审计）
		_, unsub := rt.Audit().Subscribe()
		defer unsub()

		mcpSrv := transport.NewMCPServer(rt, config.TransportStdio)
		defer mcpSrv.Close()

		mockCtx, cancelMock := context.WithCancel(context.Background())
		defer cancelMock()
		gw := gateway.NewManager(rt, func(_ context.Context, _ config.UpstreamConfig, _ string) (mcp.Transport, error) {
			cTr, sTr := mcp.NewInMemoryTransports()
			go func() { _ = slowSrv.Run(mockCtx, sTr) }()
			return cTr, nil
		})
		rt.SetGateway(gw)
		mcpSrv.SetExternalProvider(gw)
		gw.StartEnabled(context.Background())

		// 并发触发 4 个慢上游调用（超过 MaxConcurrency=2 -> 立即拒绝超出容量，且阻塞期间本地读取保持低延迟）
		var wg sync.WaitGroup
		busyCount := 0
		var busyMu sync.Mutex
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _, err := gw.ForwardCall(context.Background(), "slowup", "slow", map[string]any{})
				if err != nil && strings.Contains(err.Error(), "ERR_UPSTREAM_BUSY") {
					busyMu.Lock()
					busyCount++
					busyMu.Unlock()
				}
			}()
		}

		// 在慢上游执行期间，连续执行 200 次本地读取并写入 200 条主审计事件
		startLocal := time.Now()
		for i := 0; i < 200; i++ {
			if _, _, err := rt.Workspace().ReadFile("app", "fast.txt", "p", 1, 10); err != nil {
				t.Fatalf("local read failed during slow upstream: %v", err)
			}
			rt.Audit().Record(audit.Event{
				Tool:    "read_file",
				Source:  "builtin",
				Outcome: audit.OutcomeAllowed,
			})
		}
		localElapsed := time.Since(startLocal)
		wg.Wait()

		if busyCount == 0 {
			t.Fatalf("expected excess slow upstream calls to hit concurrency cap")
		}
		if localElapsed > 2*time.Second {
			t.Fatalf("local reads took too long (%v); stalled subscriber or slow upstream blocked hot path", localElapsed)
		}
		// 单次查询默认只返回最近 20 条，文件保留全部记录。
		if got := len(rt.Audit().Recent(audit.Filter{})); got != 20 {
			t.Fatalf("expected query limit of 20, got %d", got)
		}
		// 主审计输出（auditBuf）必须完整记录全部 200 条事件无丢失
		primaryLines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
		if len(primaryLines) < 200 {
			t.Fatalf("primary audit lost events: got %d lines, want >= 200", len(primaryLines))
		}
	})
}
