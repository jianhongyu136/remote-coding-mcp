package command

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
)

func setupAsyncTestExecutor(t *testing.T) (*Executor, Caller, *bytes.Buffer) {
	t.Helper()
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary not found in PATH")
	}

	wsDir := t.TempDir()
	// 创建最小 Go 模块用于跨平台测试输出脱敏、等待与取消
	goMod := "module example.com/asyncdemo\n\ngo 1.22\n"
	testSrc := `package asyncdemo

import (
	"fmt"
	"testing"
	"time"
)

func TestEmitSecret(t *testing.T) {
	fmt.Println("hello async output CORP-ASYNC12345 done")
}

func TestLongSleep(t *testing.T) {
	fmt.Println("started long sleep")
	time.Sleep(15 * time.Second)
}
`
	if err := os.WriteFile(filepath.Join(wsDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "demo_test.go"), []byte(testSrc), 0o600); err != nil {
		t.Fatalf("write demo_test.go: %v", err)
	}

	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Exec.ToolDirs = []string{filepath.Dir(goPath)}
	cfg.Exec.Allow = []string{"go test *"}
	cfg.DLP.CustomValueRules = []config.CustomValueRule{
		{Name: "corp_code", Regex: `CORP-([A-Z0-9]{10})`},
	}
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: wsDir, ExecEnabled: true},
	}

	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatalf("dlp.New: %v", err)
	}
	var auditBuf bytes.Buffer
	auditLog, err := audit.New(audit.Options{
		Stderr:            true,
		StderrWriter:      &auditBuf,
		DefaultQueryLimit: 100,
	})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	editEng, err := editing.NewEngine()
	if err != nil {
		t.Fatalf("editing.NewEngine: %v", err)
	}
	checker := &stubStateChecker{}
	wsSvc, err := workspace.NewService(cfg, dlpEng, editEng, checker)
	if err != nil {
		t.Fatalf("workspace.NewService: %v", err)
	}
	t.Cleanup(func() { _ = wsSvc.Close() })

	execMgr, err := NewExecutor(cfg, wsSvc, dlpEng, auditLog, checker, "")
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	t.Cleanup(func() {
		execMgr.OnReadOnlyOrStop()
		execMgr.WaitInFlight()
	})

	caller := Caller{
		Principal:       "oauth:u1",
		AuthKind:        AuthOAuth,
		HasExecScope:    true,
		SessionID:       "sess-1",
		StatefulSession: true,
	}
	return execMgr, caller, &auditBuf
}

func TestAsyncJobLifecycleAndDLPRedaction(t *testing.T) {
	execMgr, caller, _ := setupAsyncTestExecutor(t)

	res, err := execMgr.Execute(context.Background(), caller, Request{
		Workspace:  "app",
		Command:    "go",
		Args:       []string{"test", "-v", "-run", "TestEmitSecret", "."},
		Background: true,
	})
	if err != nil {
		t.Fatalf("Execute(background) failed: %v", err)
	}
	if res.JobID == "" {
		t.Fatalf("expected non-empty job_id, got %+v", res)
	}
	if res.Status != JobStatusRunning {
		t.Fatalf("expected status=running, got %+v", res)
	}
	if res.Stdout != "" || res.Stderr != "" {
		t.Fatalf("expected empty stdout/stderr while running, got stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}

	// 另一主体无法访问该任务
	otherCaller := caller
	otherCaller.Principal = "oauth:u2"
	_, err = execMgr.GetJobStatus(context.Background(), otherCaller, JobStatusRequest{JobID: res.JobID})
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != CodeJobNotFound {
		t.Fatalf("expected ERR_JOB_NOT_FOUND for other principal, got %v", err)
	}

	// 轮询直到完成
	var st JobStatusResponse
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		st, err = execMgr.GetJobStatus(context.Background(), caller, JobStatusRequest{
			JobID:   res.JobID,
			WaitSec: 5,
		})
		if err != nil {
			t.Fatalf("GetJobStatus failed: %v", err)
		}
		if st.Status != JobStatusRunning {
			break
		}
		if st.Stdout != "" || st.Stderr != "" {
			t.Fatalf("expected no partial stdout/stderr while running, got stdout=%q stderr=%q", st.Stdout, st.Stderr)
		}
	}
	if st.Status != JobStatusCompleted {
		t.Fatalf("expected completed status, got %+v", st)
	}
	if st.ExitCode == nil || *st.ExitCode != 0 {
		t.Fatalf("expected exit code 0, got %+v", st)
	}
	if st.OutputOmitted {
		t.Fatalf("unexpected output omission: %+v", st)
	}
	if strings.Contains(st.Stdout, "CORP-ASYNC12345") {
		t.Fatalf("expected DLP secret to be redacted in async stdout, got %q", st.Stdout)
	}
	if !strings.Contains(st.Stdout, "[REDACTED:") {
		t.Fatalf("expected redaction marker in async stdout, got %q", st.Stdout)
	}
}

func TestAsyncJobWaitSecAndCancellation(t *testing.T) {
	execMgr, caller, _ := setupAsyncTestExecutor(t)

	res, err := execMgr.Execute(context.Background(), caller, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"test", "-v", "-run", "TestLongSleep", "."},
		WaitSec:   1,
	})
	if err != nil {
		t.Fatalf("Execute(wait_sec=1) failed: %v", err)
	}
	if res.JobID == "" || res.Status != JobStatusRunning {
		t.Fatalf("expected running job after wait_sec, got %+v", res)
	}
	if res.Stdout != "" || res.Stderr != "" {
		t.Fatalf("expected empty stdout/stderr while running after wait_sec, got stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}

	// 运行期立即轮询也不得返回输出片段
	runningSt, err := execMgr.GetJobStatus(context.Background(), caller, JobStatusRequest{JobID: res.JobID})
	if err != nil {
		t.Fatalf("GetJobStatus(running) failed: %v", err)
	}
	if runningSt.Status != JobStatusRunning || runningSt.Stdout != "" || runningSt.Stderr != "" {
		t.Fatalf("expected running status with empty output, got %+v", runningSt)
	}

	cancelRes, err := execMgr.CancelJob(context.Background(), caller, res.JobID)
	if err != nil {
		t.Fatalf("CancelJob failed: %v", err)
	}
	if !cancelRes.Cancelled || cancelRes.Status != JobStatusCancelled {
		t.Fatalf("expected cancelled=true status=cancelled, got %+v", cancelRes)
	}
	execMgr.WaitInFlight()
	if got := execMgr.InFlightCount(); got != 0 {
		t.Fatalf("expected 0 in-flight commands after cancel, got %d", got)
	}

	// 再次取消已终止任务应返回 cancelled=false
	cancelAgain, err := execMgr.CancelJob(context.Background(), caller, res.JobID)
	if err != nil {
		t.Fatalf("second CancelJob failed: %v", err)
	}
	if cancelAgain.Cancelled || cancelAgain.Status != JobStatusCancelled {
		t.Fatalf("expected cancelled=false for already cancelled job, got %+v", cancelAgain)
	}

	// wait_sec 等待期间客户端取消 ctx 时，必须联动终止后台进程，不留孤儿任务
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer waitCancel()
	_, err = execMgr.Execute(waitCtx, caller, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"test", "-v", "-run", "TestLongSleep", "."},
		WaitSec:   10,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled when caller cancels during wait_sec, got %v", err)
	}
	execMgr.WaitInFlight()
	if got := execMgr.InFlightCount(); got != 0 {
		t.Fatalf("expected background process to be cancelled with caller ctx, got %d in-flight", got)
	}
}

func TestAsyncJobBoundedRetentionAndShutdown(t *testing.T) {
	execMgr, caller, _ := setupAsyncTestExecutor(t)
	execMgr.mu.Lock()
	execMgr.maxCompletedJobs = 2
	execMgr.mu.Unlock()

	var ids []string
	for i := 0; i < 3; i++ {
		res, err := execMgr.Execute(context.Background(), caller, Request{
			Workspace:  "app",
			Command:    "go",
			Args:       []string{"version"},
			Background: true,
		})
		if err != nil {
			t.Fatalf("Execute #%d failed: %v", i, err)
		}
		ids = append(ids, res.JobID)
		st, err := execMgr.GetJobStatus(context.Background(), caller, JobStatusRequest{
			JobID:   res.JobID,
			WaitSec: 5,
		})
		if err != nil || st.Status != JobStatusCompleted {
			t.Fatalf("job #%d did not complete: st=%+v err=%v", i, st, err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 最早的任务应被淘汰，后两个仍在保留窗口内
	if _, err := execMgr.GetJobStatus(context.Background(), caller, JobStatusRequest{JobID: ids[0]}); err == nil {
		t.Fatalf("expected oldest completed job %s to be evicted", ids[0])
	}
	for _, id := range ids[1:] {
		if _, err := execMgr.GetJobStatus(context.Background(), caller, JobStatusRequest{JobID: id}); err != nil {
			t.Fatalf("expected recent completed job %s to remain, got %v", id, err)
		}
	}

	// 启动长耗时任务并通过 OnReadOnlyOrStop 停机回收
	longRes, err := execMgr.Execute(context.Background(), caller, Request{
		Workspace:  "app",
		Command:    "go",
		Args:       []string{"test", "-v", "-run", "TestLongSleep", "."},
		Background: true,
	})
	if err != nil {
		t.Fatalf("Execute long job failed: %v", err)
	}
	execMgr.OnReadOnlyOrStop()
	execMgr.WaitInFlight()

	st, err := execMgr.GetJobStatus(context.Background(), caller, JobStatusRequest{JobID: longRes.JobID})
	if err != nil {
		t.Fatalf("GetJobStatus after shutdown failed: %v", err)
	}
	if st.Status != JobStatusCancelled {
		t.Fatalf("expected cancelled status after OnReadOnlyOrStop, got %+v", st)
	}
}
