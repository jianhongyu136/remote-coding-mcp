package command

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
)

type stubStateChecker struct {
	readOnly bool
	stopping bool
	tokenGen uint64
}

func (s *stubStateChecker) IsGlobalOrTempReadOnly() bool { return s.readOnly }
func (s *stubStateChecker) IsStopping() bool             { return s.stopping }
func (s *stubStateChecker) TokenGeneration() uint64      { return s.tokenGen }
func (s *stubStateChecker) BeginCommit(string) (func(), error) {
	return func() {}, nil
}

type mockApprovalBroker struct {
	fn func(ctx context.Context, prompt ApprovalPrompt) (ApprovalResponse, error)
}

func (m *mockApprovalBroker) RequestApproval(ctx context.Context, prompt ApprovalPrompt) (ApprovalResponse, error) {
	return m.fn(ctx, prompt)
}

func TestValidateCommandName(t *testing.T) {
	allowed := []string{"go", "git", "cargo", "pytest", "dotnet", "swift", "flutter"}
	for _, cmd := range allowed {
		if _, err := ValidateCommandName(cmd); err != nil {
			t.Fatalf("expected %q to be valid, got %v", cmd, err)
		}
	}

	rejected := []string{
		"",
		" go",
		"go test",
		"/usr/bin/go",
		`C:\go\bin\go.exe`,
		"..",
		"sh",
		"bash",
		"cmd",
		"powershell",
		"pwsh",
		"python3",
		"node",
		"sudo",
		"npm.cmd",
		"gradle.bat",
	}
	for _, cmd := range rejected {
		if _, err := ValidateCommandName(cmd); err == nil {
			t.Fatalf("expected %q to be rejected", cmd)
		}
	}
}

func TestCallerAuthorization(t *testing.T) {
	cfg := config.Default()
	cfg.Exec.Enabled = true
	p, err := NewPolicyEngine(cfg, nil, "")
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	// OAuth without mcp:exec -> denied
	if err := p.CheckCallerAuthorization(Caller{AuthKind: AuthOAuth, HasExecScope: false}); err == nil {
		t.Fatal("expected OAuth without mcp:exec to fail")
	}
	// OAuth with mcp:exec -> allowed
	if err := p.CheckCallerAuthorization(Caller{AuthKind: AuthOAuth, HasExecScope: true}); err != nil {
		t.Fatalf("expected OAuth with mcp:exec to pass, got %v", err)
	}
	// Static token with allow_static_token=false -> denied
	if err := p.CheckCallerAuthorization(Caller{AuthKind: AuthStaticToken}); err == nil {
		t.Fatal("expected static token to fail when allow_static_token=false")
	}
	// Stdio with allow_stdio=false -> denied
	if err := p.CheckCallerAuthorization(Caller{AuthKind: AuthStdio}); err == nil {
		t.Fatal("expected stdio to fail when allow_stdio=false")
	}
	// Local no-auth -> always denied
	if err := p.CheckCallerAuthorization(Caller{AuthKind: AuthLocalNoAuth}); err == nil {
		t.Fatal("expected local_no_auth to always fail")
	}
}

func TestPolicyPriorityAndNineEcosystemPresets(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Exec.Allow = []string{"go test -v ./..."}
	cfg.Exec.Ask = []string{"git switch *"}
	cfg.Exec.Deny = []string{"git push *"}
	cfg.Workspaces = []config.WorkspaceConfig{
		{
			ID:          "dev",
			Path:        wsDir,
			ExecEnabled: true,
		},
		{
			ID:          "strict",
			Path:        t.TempDir(),
			ExecEnabled: true,
			ExecMode:    config.ExecModeRestricted,
			ExecAllow:   []string{"git status"},
		},
	}

	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatalf("dlp.New: %v", err)
	}
	p, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}

	devRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatalf("OpenWorkspace dev: %v", err)
	}
	defer devRoot.Close()

	strictRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[1], nil)
	if err != nil {
		t.Fatalf("OpenWorkspace strict: %v", err)
	}
	defer strictRoot.Close()

	caller := Caller{Principal: "oauth:u1", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}

	// 1. Auto-allow presets across 9 ecosystems
	autoCases := []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"status"}},
		{"git", []string{"status", "--short"}},
		{"go", []string{"test", "./..."}},
		{"go", []string{"vet", "./internal/..."}},
		{"npm", []string{"run", "typecheck"}},
		{"pnpm", []string{"test"}},
		{"tsc", []string{"--noEmit"}},
		{"pytest", []string{"tests/unit"}},
		{"ruff", []string{"format", "--check", "."}},
		{"cargo", []string{"clippy"}},
		{"mvn", []string{"verify"}},
		{"gradle", []string{"check"}},
		{"cmake", []string{"--build", "build"}},
		{"dotnet", []string{"format", "--verify-no-changes"}},
		{"swift", []string{"test"}},
		{"flutter", []string{"analyze"}},
		{"phpunit", nil},
		{"bundle", []string{"exec", "rspec"}},
	}
	for _, tc := range autoCases {
		pd := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAllow {
			t.Fatalf("expected auto allow for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 2a. L1 high-risk always-ask presets (CanRemember=false in both development and trusted)
	highRiskCases := []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"reset", "--hard", "HEAD~1"}},
		{"git", []string{"clean", "-fd"}},
		{"git", []string{"rebase", "main"}},
		{"npm", []string{"publish"}},
		{"cargo", []string{"publish"}},
		{"mvn", []string{"deploy"}},
		{"cmake", []string{"--install", "build"}},
		{"go", []string{"install", "example.com/tool@latest"}},
	}
	for _, tc := range highRiskCases {
		pd := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAsk || pd.CanRemember || pd.DecisionSource != "builtin_ask_preset" {
			t.Fatalf("expected non-rememberable L1 builtin_ask_preset for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 2b. L2 dev-ask presets: ask (non-rememberable) in development mode unless overridden by allow
	devAskCases := []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"pull", "origin", "main"}},
		{"go", []string{"get", "example.com/pkg"}},
		{"npm", []string{"install"}},
		{"pip", []string{"install", "requests"}},
		{"cargo", []string{"add", "serde"}},
		{"dotnet", []string{"restore"}},
		{"composer", []string{"install"}},
	}
	for _, tc := range devAskCases {
		pd := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAsk || pd.CanRemember || pd.DecisionSource != "builtin_dev_ask_preset" {
			t.Fatalf("expected L2 builtin_dev_ask_preset for %s %v in development mode, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 2c. L3 reversible local dev ops (git add/commit, go mod tidy):
	// rememberable ask in development mode, auto-allowed in trusted mode
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"add", "-A"}},
		{"git", []string{"commit", "-m", "msg"}},
		{"go", []string{"mod", "tidy"}},
	} {
		pd := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAsk || !pd.CanRemember || pd.DecisionSource != "development_mode_ask" {
			t.Fatalf("expected rememberable development_mode_ask for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 3. Suspicious flags override auto presets
	susp := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, []string{"-c", "core.pager=cat", "status"})
	if susp.Decision != DecisionAsk || susp.CanRemember || susp.DecisionSource != "suspicious_flags" {
		t.Fatalf("expected suspicious_flags ask, got %+v", susp)
	}

	// 4. Global deny beats everything
	denied := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, []string{"push", "origin", "main"})
	if denied.Decision != DecisionDeny {
		t.Fatalf("expected deny for git push, got %+v", denied)
	}

	// 5. Global allow works in development mode
	globAllowed := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "go", RealPath: "/usr/bin/go"}, []string{"test", "-v", "./..."})
	if globAllowed.Decision != DecisionAllow || globAllowed.DecisionSource != "global_allow" {
		t.Fatalf("expected global_allow for go test -v ./..., got %+v", globAllowed)
	}

	// 6. Restricted mode: exact workspace allow passes, global allow & presets denied
	if pd := p.Evaluate(caller, strictRoot, ".", ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, []string{"status"}); pd.Decision != DecisionAllow {
		t.Fatalf("expected restricted workspace allow for git status, got %+v", pd)
	}
	if pd := p.Evaluate(caller, strictRoot, ".", ExecutableIdentity{Command: "go", RealPath: "/usr/bin/go"}, []string{"test", "-v", "./..."}); pd.Decision != DecisionDeny {
		t.Fatalf("expected restricted mode to reject global allow, got %+v", pd)
	}
}

func TestTrustedModeAndAllowOverrideDevAsk(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Exec.Allow = []string{"npm install *"}
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "trusted-ws", Name: "Trusted", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeTrusted},
		{ID: "dev-ws", Name: "Dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	trustedRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer trustedRoot.Close()
	devRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer devRoot.Close()
	caller := Caller{Principal: "oauth:test", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}

	// 1. Trusted mode auto-allows local git add/commit, go mod tidy, and L2 dependency installs.
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"add", "-A"}},
		{"git", []string{"commit", "-m", "feat: test"}},
		{"git", []string{"switch", "-c", "feature"}},
		{"go", []string{"mod", "tidy"}},
		{"go", []string{"run", "."}},
		{"npm", []string{"install"}},
		{"git", []string{"pull", "origin", "main"}},
	} {
		pd := p.Evaluate(caller, trustedRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAllow {
			t.Fatalf("expected trusted mode allow for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 2. Trusted mode STILL requires per-call approval for L1 high-risk commands.
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"push", "origin", "main"}},
		{"git", []string{"reset", "--hard", "HEAD~1"}},
		{"git", []string{"clean", "-fd"}},
		{"npm", []string{"publish"}},
		{"go", []string{"install", "example.com/tool@latest"}},
	} {
		pd := p.Evaluate(caller, trustedRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAsk || pd.CanRemember || pd.DecisionSource != "builtin_ask_preset" {
			t.Fatalf("expected trusted mode L1 ask for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 3. Explicit allow rule overrides L2 dev-ask preset in development mode.
	pd := p.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "npm", RealPath: "/usr/bin/npm"}, []string{"install", "lodash"})
	if pd.Decision != DecisionAllow || pd.DecisionSource != "global_allow" {
		t.Fatalf("expected global_allow to override L2 dev-ask preset, got %+v", pd)
	}
}

func TestOutputCollectorBudgetAndDLP(t *testing.T) {
	dlpEng, err := dlp.New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatalf("dlp.New: %v", err)
	}

	// 1. Combined budget overflow omits both streams
	c := newOutputCollector(32)
	c.drain(strings.NewReader("01234567890123456789"), false)
	c.drain(strings.NewReader("01234567890123456789"), true)
	fin := c.finalize(false, dlpEng, nil)
	if !fin.omitted || fin.stdout != "" || fin.stderr != "" {
		t.Fatalf("expected omitted output on overflow, got %+v", fin)
	}

	// 2. Host path scrubbing + DLP redaction
	c2 := newOutputCollector(4096)
	c2.drain(strings.NewReader("path=/tmp/secret-ws/app.go token=ghp_1234567890abcdefghijklmno"), false)
	fin2 := c2.finalize(false, dlpEng, []string{"/tmp/secret-ws"})
	if fin2.omitted {
		t.Fatalf("unexpected omission: %+v", fin2)
	}
	if strings.Contains(fin2.stdout, "/tmp/secret-ws") || strings.Contains(fin2.stdout, "ghp_1234567890abcdefghijklmno") {
		t.Fatalf("expected host path and token to be scrubbed, got %q", fin2.stdout)
	}
	if !fin2.dlpSummary.Triggered {
		t.Fatalf("expected DLP summary triggered")
	}
}

func TestAuditCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"go", []string{"test", "-v", "./..."}, "go test -v ./..."},
		{"git", []string{"status", "--short"}, "git status --short"},
		{"git", []string{"commit", "-m", "private message"}, "git commit -m [redacted]"},
		{"go", []string{"test", "--password", "build", "-v"}, "go test [redacted]"},
		{"npm", []string{"run", "build", "--token=private"}, "npm run build [redacted]"},
		{"curl", []string{"-H", "Authorization: Bearer private", "https://example.org"}, "curl [redacted]"},
	} {
		got, redacted := auditCommand(tc.name, tc.args)
		if got != tc.want || redacted != strings.Contains(tc.want, "[redacted]") {
			t.Errorf("%s got %q, redacted %v", tc.name, got, redacted)
		}
	}
}

func TestExecutorEndToEndWithGoVersion(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary not found in PATH")
	}
	goDir := filepath.Dir(goBin)
	wsDir := t.TempDir()

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Exec.Enabled = true
	cfg.Exec.AllowStdio = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Exec.ToolDirs = []string{goDir}
	cfg.Workspaces = []config.WorkspaceConfig{
		{
			ID:          "app",
			Path:        wsDir,
			ExecEnabled: true,
		},
	}

	dlpEng, _ := dlp.New(cfg.DLP)
	editEng, _ := editing.NewEngine()
	var auditBuf bytes.Buffer
	auditLog, _ := audit.New(audit.Options{Stderr: true, StderrWriter: &auditBuf, DefaultQueryLimit: 100})
	defer auditLog.Close()

	checker := &stubStateChecker{tokenGen: 1}
	wsSvc, err := workspace.NewService(cfg, dlpEng, editEng, checker)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer wsSvc.Close()

	grantsPath := filepath.Join(t.TempDir(), "exec-grants.json")
	execMgr, err := NewExecutor(cfg, wsSvc, dlpEng, auditLog, checker, grantsPath)
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}

	caller := Caller{
		Principal:       "local",
		AuthKind:        AuthStdio,
		Transport:       config.TransportStdio,
		SessionID:       "stdio-1",
		StatefulSession: true,
		RequestID:       "req-1",
	}

	// 1. Auto-allowed preset: go version
	res, err := execMgr.Execute(context.Background(), caller, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"version"},
	})
	if err != nil {
		t.Fatalf("go version failed: %v", err)
	}
	if res.ExitCode == nil || *res.ExitCode != 0 || !strings.Contains(res.Stdout, "go version") {
		t.Fatalf("unexpected go version result: %+v", res)
	}

	// 2. Unrecognized command without approval broker -> ERR_APPROVAL_REQUIRED
	_, err = execMgr.Execute(context.Background(), caller, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"help", "build"},
	})
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != CodeApprovalRequired {
		t.Fatalf("expected ERR_APPROVAL_REQUIRED, got %v", err)
	}
	for _, want := range []string{`"command":"go version"`, `"execution_result":"success"`, `"execution_result":"not_started"`} {
		if !strings.Contains(auditBuf.String(), want) || strings.Contains(auditBuf.String(), caller.SessionID) {
			t.Fatalf("invalid execution audit for %s", want)
		}
	}

	// 3. Attach mock approval broker approving with workspace persistence; second call should not prompt again
	promptCount := 0
	execMgr.SetApprovalBroker(&mockApprovalBroker{
		fn: func(_ context.Context, prompt ApprovalPrompt) (ApprovalResponse, error) {
			promptCount++
			return ApprovalResponse{ApprovalID: prompt.ID, Scope: ApprovalWorkspace}, nil
		},
	})
	if _, err := execMgr.Execute(context.Background(), caller, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"help", "build"},
	}); err != nil {
		t.Fatalf("approved go help build failed: %v", err)
	}
	if _, err := execMgr.Execute(context.Background(), caller, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"help", "build"},
	}); err != nil {
		t.Fatalf("remembered go help build failed: %v", err)
	}
	if promptCount != 1 {
		t.Fatalf("expected approval prompt once (remembered on 2nd call), got %d", promptCount)
	}

	// 4. Read-only mode immediately blocks execution
	checker.readOnly = true
	_, err = execMgr.Execute(context.Background(), caller, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"version"},
	})
	if !errors.As(err, &ce) || ce.Code != CodeReadOnlyMode {
		t.Fatalf("expected ERR_READONLY_MODE, got %v", err)
	}
}

func TestVersionedInterpretersAndArgPathBypasses(t *testing.T) {
	for _, cmd := range []string{"python3.12", "python3.11", "ruby3.2", "php8.3", "perl5.34", "node20", "lua5.4"} {
		if _, err := ValidateCommandName(cmd); err == nil {
			t.Fatalf("expected versioned interpreter %q to be rejected", cmd)
		}
	}

	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Path: wsDir, ExecEnabled: true},
	}
	dlpEng, _ := dlp.New(cfg.DLP)
	p, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	wsRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatalf("OpenWorkspace: %v", err)
	}
	defer wsRoot.Close()

	badArgs := [][]string{
		{"-C/etc"},
		{"-f../../secret"},
		{"@/etc/passwd"},
		{"file:///etc/passwd"},
		{".env"},
	}
	for _, args := range badArgs {
		if err := p.ValidateArgs(args, wsRoot, "sub"); err == nil {
			t.Fatalf("expected args %v to be rejected", args)
		}
	}

	goodArgs := [][]string{
		{"https://example.com/pkg"},
		{"-v", "./..."},
	}
	for _, args := range goodArgs {
		if err := p.ValidateArgs(args, wsRoot, "."); err != nil {
			t.Fatalf("expected args %v to be allowed, got %v", args, err)
		}
	}

	if !hasSuspiciousFlags("go", []string{"test", "-exec=/tmp/evil", "./..."}) {
		t.Fatal("expected go test -exec to be flagged as suspicious")
	}
	if !hasSuspiciousFlags("go", []string{"build", "-toolexec", "evil", "./..."}) {
		t.Fatal("expected go build -toolexec to be flagged as suspicious")
	}
	if !hasSuspiciousFlags("git", []string{"-C/tmp", "status"}) {
		t.Fatal("expected git -C/tmp to be flagged as suspicious")
	}
	if !hasSuspiciousFlags("git", []string{"-ccore.pager=cat", "status"}) {
		t.Fatal("expected git -ccore.pager=cat to be flagged as suspicious")
	}
}

func TestGrantUpdateOnBinaryChangeAndAuthKindRevocation(t *testing.T) {
	wsDir := t.TempDir()
	grantsPath := filepath.Join(t.TempDir(), "exec-grants.json")
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Path: wsDir, ExecEnabled: true},
	}

	p, err := NewPolicyEngine(cfg, nil, grantsPath)
	if err != nil {
		t.Fatalf("NewPolicyEngine: %v", err)
	}
	wsRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatalf("OpenWorkspace: %v", err)
	}
	defer wsRoot.Close()

	oauthCaller := Caller{Principal: "oauth:u1", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}
	stdioCaller := Caller{Principal: "local", AuthKind: AuthStdio, SessionID: "stdio-1", StatefulSession: true}

	execV1 := ExecutableIdentity{Command: "go", RealPath: "/usr/bin/go", Size: 100, ModTimeUnix: 1000}
	execV2 := ExecutableIdentity{Command: "go", RealPath: "/usr/bin/go", Size: 200, ModTimeUnix: 2000}

	if _, err := p.SaveGrant(oauthCaller, ApprovalWorkspace, wsRoot, ".", config.ExecModeDevelopment, execV1, []string{"help", "build"}); err != nil {
		t.Fatalf("SaveGrant v1: %v", err)
	}
	// Binary upgraded: v2 should not match v1
	if pd := p.Evaluate(oauthCaller, wsRoot, ".", execV2, []string{"help", "build"}); pd.Decision != DecisionAsk {
		t.Fatalf("expected upgraded binary to require approval, got %+v", pd)
	}
	// Re-saving grant for v2 must replace stale v1 entry
	if _, err := p.SaveGrant(oauthCaller, ApprovalWorkspace, wsRoot, ".", config.ExecModeDevelopment, execV2, []string{"help", "build"}); err != nil {
		t.Fatalf("SaveGrant v2: %v", err)
	}
	if pd := p.Evaluate(oauthCaller, wsRoot, ".", execV2, []string{"help", "build"}); pd.Decision != DecisionAllow || pd.DecisionSource != "workspace_grant" {
		t.Fatalf("expected updated v2 grant to match, got %+v", pd)
	}

	// Save a stdio grant as well, then revoke only OAuth grants
	if _, err := p.SaveGrant(stdioCaller, ApprovalWorkspace, wsRoot, ".", config.ExecModeDevelopment, execV2, []string{"help", "test"}); err != nil {
		t.Fatalf("SaveGrant stdio: %v", err)
	}
	removed, err := p.RevokeGrantsByAuthKind(AuthOAuth)
	if err != nil || removed != 1 {
		t.Fatalf("expected 1 oauth grant revoked, got removed=%d err=%v", removed, err)
	}
	if pd := p.Evaluate(oauthCaller, wsRoot, ".", execV2, []string{"help", "build"}); pd.Decision != DecisionAsk {
		t.Fatalf("expected oauth grant to be revoked, got %+v", pd)
	}
	if pd := p.Evaluate(stdioCaller, wsRoot, ".", execV2, []string{"help", "test"}); pd.Decision != DecisionAllow {
		t.Fatalf("expected stdio grant to remain valid, got %+v", pd)
	}
}

func TestReplaceAllFoldUnicodeSafe(t *testing.T) {
	// 'İ' (U+0130) changes byte length when lowercased; must not panic or corrupt UTF-8
	in := "İ prefix C:\\Secret\\Path\\file.go suffix"
	got := replaceAllFold(in, `c:\secret\path`, "<host_path>")
	want := "İ prefix <host_path>\\file.go suffix"
	if got != want {
		t.Fatalf("replaceAllFold mismatch: got %q, want %q", got, want)
	}
}

func TestAuthCheckedBeforeCleanupLocked(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsDir, ExecEnabled: true}}
	dlpEng, _ := dlp.New(cfg.DLP)
	editEng, _ := editing.NewEngine()
	checker := &stubStateChecker{tokenGen: 1}
	wsSvc, err := workspace.NewService(cfg, dlpEng, editEng, checker)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer wsSvc.Close()

	execMgr, err := NewExecutor(cfg, wsSvc, dlpEng, nil, checker, "")
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}
	execMgr.mu.Lock()
	execMgr.cleanupLocked = true
	execMgr.mu.Unlock()

	_, err = execMgr.Execute(context.Background(), Caller{AuthKind: AuthLocalNoAuth}, Request{
		Workspace: "app",
		Command:   "go",
		Args:      []string{"version"},
	})
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != CodeInsufficientScope {
		t.Fatalf("expected ERR_INSUFFICIENT_SCOPE before ERR_EXEC_CLEANUP, got %v", err)
	}
}

func TestResolveGitAuthorEnvIsolationAndPrecedence(t *testing.T) {
	tmp := t.TempDir()
	globalCfg := filepath.Join(tmp, "global.gitconfig")
	globalContent := `
[credential]
	helper = store
[http]
	extraHeader = AUTHORIZATION: bearer super-secret-token
[user]
	name = "Global Dev" # inline comment
	email = global@example.com ; trailing comment
	signingkey = ABCDEF123456
`
	if err := os.WriteFile(globalCfg, []byte(globalContent), 0o600); err != nil {
		t.Fatal(err)
	}

	repoNoLocal := filepath.Join(tmp, "repo-no-local")
	if err := os.MkdirAll(filepath.Join(repoNoLocal, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoNoLocal, ".git", "config"), []byte("[core]\n\tbare = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. 非作者类 git 子命令（status）与非 git 命令不应注入任何作者环境变量
	if got := resolveGitAuthorEnvFrom(processSpec{ExecPath: "/usr/bin/git", Args: []string{"status"}, Dir: repoNoLocal}, []string{globalCfg}); len(got) != 0 {
		t.Fatalf("expected no env for git status, got %v", got)
	}
	if got := resolveGitAuthorEnvFrom(processSpec{ExecPath: "/usr/bin/go", Args: []string{"commit"}, Dir: repoNoLocal}, []string{globalCfg}); len(got) != 0 {
		t.Fatalf("expected no env for non-git command, got %v", got)
	}

	// 2. git commit（带前置 -C 参数）无本地作者配置时，仅注入 [user] 的 name 与 email
	got := resolveGitAuthorEnvFrom(processSpec{
		ExecPath: `C:\Program Files\Git\cmd\git.exe`,
		Args:     []string{"-C", ".", "commit", "-m", "test"},
		Dir:      repoNoLocal,
	}, []string{globalCfg})
	want := []string{
		"GIT_AUTHOR_NAME=Global Dev",
		"GIT_COMMITTER_NAME=Global Dev",
		"GIT_AUTHOR_EMAIL=global@example.com",
		"GIT_COMMITTER_EMAIL=global@example.com",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("unexpected git author env:\ngot:  %v\nwant: %v", got, want)
	}

	// 3. 本地 .git/config 已配置 user.name 时，仅兜底注入缺失的 email，绝不覆盖本地 name
	repoPartialLocal := filepath.Join(tmp, "repo-partial")
	if err := os.MkdirAll(filepath.Join(repoPartialLocal, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoPartialLocal, ".git", "config"), []byte("[user]\n\tname = Local Dev\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotPartial := resolveGitAuthorEnvFrom(processSpec{
		ExecPath: "git",
		Args:     []string{"commit", "-m", "test"},
		Dir:      repoPartialLocal,
	}, []string{globalCfg})
	wantPartial := []string{
		"GIT_AUTHOR_EMAIL=global@example.com",
		"GIT_COMMITTER_EMAIL=global@example.com",
	}
	if strings.Join(gotPartial, "|") != strings.Join(wantPartial, "|") {
		t.Fatalf("expected local name preserved and only global email injected, got %v", gotPartial)
	}

	// 4. 本地 .git/config 已完整配置 name 与 email 时，完全不注入环境变量
	repoFullLocal := filepath.Join(tmp, "repo-full")
	if err := os.MkdirAll(filepath.Join(repoFullLocal, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoFullLocal, ".git", "config"), []byte("[user]\n\tname = Local Dev\n\temail = local@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if gotFull := resolveGitAuthorEnvFrom(processSpec{ExecPath: "git", Args: []string{"commit", "-m", "test"}, Dir: repoFullLocal}, []string{globalCfg}); len(gotFull) != 0 {
		t.Fatalf("expected no env when local .git/config has full user identity, got %v", gotFull)
	}
}

func TestPolicyHardeningFlagAndPathBypasses(t *testing.T) {
	wsDir := t.TempDir()
	ws, err := sandbox.OpenWorkspace(config.WorkspaceConfig{ID: "ws1", Path: wsDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	cfg := config.Config{
		Exec: config.ExecConfig{
			Enabled: true,
			Mode:    config.ExecModeTrusted,
		},
		Workspaces: []config.WorkspaceConfig{{ID: "ws1", Path: wsDir, ExecEnabled: true}},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}

	caller := Caller{AuthKind: AuthOAuth, HasExecScope: true}
	// 1. git value-taking global flag before -c must still trigger suspicious_flags
	pd1 := pol.Evaluate(caller, ws, ".", ExecutableIdentity{Command: "git"}, []string{"--namespace", "foo", "-c", "core.sshCommand=evil", "status"})
	if pd1.Decision != DecisionAsk || pd1.DecisionSource != "suspicious_flags" {
		t.Fatalf("expected suspicious_flags for git --namespace foo -c ..., got %+v", pd1)
	}
	// 2. benign leading flag like --no-pager must NOT bypass L1 always-ask preset (git reset *)
	pd2 := pol.Evaluate(caller, ws, ".", ExecutableIdentity{Command: "git"}, []string{"--no-pager", "reset", "--hard"})
	if pd2.Decision != DecisionAsk || pd2.DecisionSource != "builtin_ask_preset" {
		t.Fatalf("expected builtin_ask_preset for git --no-pager reset --hard, got %+v", pd2)
	}
	// 3. go double-dash --toolexec= must trigger suspicious_flags
	pd3 := pol.Evaluate(caller, ws, ".", ExecutableIdentity{Command: "go"}, []string{"test", "--toolexec=evil", "./..."})
	if pd3.Decision != DecisionAsk || pd3.DecisionSource != "suspicious_flags" {
		t.Fatalf("expected suspicious_flags for go --toolexec, got %+v", pd3)
	}
	// 4. --flag=@/etc/passwd and .git/./config must be rejected by ValidateArgs
	if err := pol.ValidateArgs([]string{"--flag=@/etc/passwd"}, ws, "."); err == nil {
		t.Fatalf("expected --flag=@/etc/passwd to be rejected")
	}
	if err := pol.ValidateArgs([]string{".git/./config"}, ws, "."); err == nil {
		t.Fatalf("expected .git/./config to be rejected by blacklist")
	}
}

func TestStoredGrantsPersistenceAndRevocation(t *testing.T) {
	if got := GrantsFilePath("   "); got != "" {
		t.Fatalf("expected empty grants path for blank dir, got %q", got)
	}
	authsDir := t.TempDir()
	wantPath := filepath.Join(authsDir, "exec-grants.json")
	if got := GrantsFilePath(authsDir); got != wantPath {
		t.Fatalf("GrantsFilePath(%q) = %q, want %q", authsDir, got, wantPath)
	}

	// Missing file should return empty slice without error.
	initial, err := ListStoredGrants(authsDir, "")
	if err != nil {
		t.Fatalf("ListStoredGrants on missing file returned error: %v", err)
	}
	if len(initial) != 0 {
		t.Fatalf("expected 0 grants on missing file, got %d", len(initial))
	}

	wsDir1 := t.TempDir()
	wsDir2 := t.TempDir()
	ws1, err := sandbox.OpenWorkspace(config.WorkspaceConfig{ID: "ws1", Path: wsDir1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws1.Close()
	ws2, err := sandbox.OpenWorkspace(config.WorkspaceConfig{ID: "ws2", Path: wsDir2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.Close()

	cfg := config.Config{
		Exec: config.ExecConfig{Enabled: true, Mode: config.ExecModeDevelopment},
		Workspaces: []config.WorkspaceConfig{
			{ID: "ws1", Path: wsDir1, ExecEnabled: true},
			{ID: "ws2", Path: wsDir2, ExecEnabled: true},
		},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, GrantsFilePath(authsDir))
	if err != nil {
		t.Fatal(err)
	}

	caller := Caller{AuthKind: AuthOAuth, HasExecScope: true}
	g1, err := pol.SaveGrant(caller, ApprovalWorkspace, ws1, ".", config.ExecModeDevelopment, ExecutableIdentity{Command: "go", RealPath: "/usr/bin/go"}, []string{"test", "./..."})
	if err != nil {
		t.Fatalf("SaveGrant ws1: %v", err)
	}
	g2, err := pol.SaveGrant(caller, ApprovalWorkspace, ws2, ".", config.ExecModeDevelopment, ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, []string{"status"})
	if err != nil {
		t.Fatalf("SaveGrant ws2: %v", err)
	}

	all, err := ListStoredGrants(authsDir, "")
	if err != nil {
		t.Fatalf("ListStoredGrants all: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 stored grants, got %d", len(all))
	}
	onlyWS1, err := ListStoredGrants(authsDir, "ws1")
	if err != nil {
		t.Fatalf("ListStoredGrants ws1: %v", err)
	}
	if len(onlyWS1) != 1 || onlyWS1[0].ID != g1.ID {
		t.Fatalf("expected only ws1 grant %q, got %+v", g1.ID, onlyWS1)
	}

	// Revoking a non-existent ID should return (nil, false, nil).
	revoked, ok, err := RevokeStoredGrant(authsDir, "missing-id")
	if err != nil || ok || revoked != nil {
		t.Fatalf("expected (nil, false, nil) for missing grant, got (%+v, %v, %v)", revoked, ok, err)
	}

	// Revoking g1 should remove only g1 and persist atomically.
	revoked, ok, err = RevokeStoredGrant(authsDir, g1.ID)
	if err != nil || !ok || revoked == nil || revoked.ID != g1.ID {
		t.Fatalf("expected revoked grant %q, got (%+v, %v, %v)", g1.ID, revoked, ok, err)
	}
	remaining, err := ListStoredGrants(authsDir, "")
	if err != nil {
		t.Fatalf("ListStoredGrants after revoke: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != g2.ID {
		t.Fatalf("expected only g2 (%q) remaining, got %+v", g2.ID, remaining)
	}
}

func TestPolicyLeadingOptionBypassRestrictedAskAndHardening(t *testing.T) {
	wsDir := t.TempDir()
	ws, err := sandbox.OpenWorkspace(config.WorkspaceConfig{ID: "ws", Path: wsDir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	// 1. Forbidden executables include pythonw* and wsl
	for _, exe := range []string{"pythonw", "pythonw2", "pythonw3", "pythonw3.12", "wsl"} {
		if !isForbiddenExecutable(exe) {
			t.Fatalf("expected %q to be forbidden", exe)
		}
	}

	// 2. Windows single-backslash drive-root relative path is rejected
	for _, arg := range []string{`\Users\victim\.ssh\id_rsa`, `\Windows\win.ini`, `\\server\share\file`} {
		if err := validateArgPathSafety(arg, ws, "."); err == nil {
			t.Fatalf("expected drive-root / UNC arg %q to be rejected", arg)
		}
	}

	// 3. Leading options must NOT bypass deny or L1 always-ask presets even in trusted mode
	cfg := config.Config{
		Exec: config.ExecConfig{
			Enabled: true,
			Mode:    config.ExecModeTrusted,
			Deny:    []string{"git push *"},
			Allow:   []string{"cargo *", "npm *", "mvn *", "gradle *", "dotnet *", "cmake *"},
		},
		Workspaces: []config.WorkspaceConfig{
			{ID: "ws", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeTrusted},
		},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	caller := Caller{AuthKind: AuthOAuth, HasExecScope: true}

	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"-C", ".", "push", "origin", "main"}},
		{"git", []string{"-c", "user.name=x", "push", "origin", "main"}},
	} {
		pd := pol.Evaluate(caller, ws, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionDeny || pd.DecisionSource != "global_deny" {
			t.Fatalf("expected global_deny for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"cargo", []string{"-q", "publish"}},
		{"cargo", []string{"+stable", "publish"}},
		{"cargo", []string{"--locked", "install", "ripgrep"}},
		{"npm", []string{"--silent", "publish"}},
		{"mvn", []string{"-B", "deploy"}},
		{"gradle", []string{"-q", "publish"}},
		{"dotnet", []string{"--nologo", "nuget", "push", "pkg.nupkg"}},
		{"cmake", []string{"--log-level=ERROR", "--install", "build"}},
	} {
		pd := pol.Evaluate(caller, ws, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAsk || pd.CanRemember || pd.DecisionSource != "builtin_ask_preset" {
			t.Fatalf("expected non-rememberable builtin_ask_preset for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// Unrecognized leading option before benign subcommand triggers suspicious_flags
	pdSusp := pol.Evaluate(caller, ws, ".", ExecutableIdentity{Command: "cargo", RealPath: "/usr/bin/cargo"}, []string{"+nightly", "check"})
	if pdSusp.Decision != DecisionAsk || pdSusp.CanRemember || pdSusp.DecisionSource != "suspicious_flags" {
		t.Fatalf("expected suspicious_flags for cargo +nightly check, got %+v", pdSusp)
	}

	// 4. Restricted mode: wildcard exec_ask cannot widen deny -> ask, but can tighten exact exec_allow -> ask
	cfgRest := config.Config{
		Exec: config.ExecConfig{Enabled: true, Mode: config.ExecModeRestricted},
		Workspaces: []config.WorkspaceConfig{
			{
				ID:          "ws",
				Path:        wsDir,
				ExecEnabled: true,
				ExecMode:    config.ExecModeRestricted,
				ExecAllow:   []string{"git status"},
				ExecAsk:     []string{"git *"},
			},
		},
	}
	polRest, err := NewPolicyEngine(cfgRest, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	pdDeny := polRest.Evaluate(caller, ws, ".", ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, []string{"log"})
	if pdDeny.Decision != DecisionDeny || pdDeny.DecisionSource != "restricted_default_deny" {
		t.Fatalf("wildcard exec_ask must not widen restricted mode for git log, got %+v", pdDeny)
	}
	pdTighten := polRest.Evaluate(caller, ws, ".", ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, []string{"status"})
	if pdTighten.Decision != DecisionAsk || pdTighten.DecisionSource != "workspace_ask" {
		t.Fatalf("wildcard exec_ask should tighten exact exec_allow in restricted mode, got %+v", pdTighten)
	}
}

func TestEffectiveToolDirsAdditiveAndToggle(t *testing.T) {
	wsDir := t.TempDir()
	customDir := t.TempDir()
	var dlpEng *dlp.Engine

	// 1. 默认（UseDefaultToolDirs == nil -> true）：自定义目录置顶，并叠加系统默认目录
	cfgAdditive := config.Config{
		Exec: config.ExecConfig{
			Enabled:  true,
			Mode:     config.ExecModeDevelopment,
			ToolDirs: []string{customDir},
		},
		Workspaces: []config.WorkspaceConfig{{ID: "ws", Path: wsDir, ExecEnabled: true}},
	}
	polAdditive, err := NewPolicyEngine(cfgAdditive, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	effAdd := polAdditive.EffectiveToolDirsForWorkspace("ws")
	if len(effAdd) <= 1 {
		t.Fatalf("expected custom dir + OS default dirs, got %v", effAdd)
	}
	if !sameHostPath(effAdd[0], customDir) {
		t.Fatalf("expected custom dir first in effective list, got %v", effAdd)
	}

	// 2. 关闭系统默认目录（UseDefaultToolDirs == false）：仅保留自定义目录
	useDefaultFalse := false
	cfgOnlyCustom := config.Config{
		Exec: config.ExecConfig{
			Enabled:            true,
			Mode:               config.ExecModeDevelopment,
			UseDefaultToolDirs: &useDefaultFalse,
			ToolDirs:           []string{customDir},
		},
		Workspaces: []config.WorkspaceConfig{{ID: "ws", Path: wsDir, ExecEnabled: true}},
	}
	polOnlyCustom, err := NewPolicyEngine(cfgOnlyCustom, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	effOnly := polOnlyCustom.EffectiveToolDirsForWorkspace("ws")
	if len(effOnly) != 1 || !sameHostPath(effOnly[0], customDir) {
		t.Fatalf("expected only custom dir when use_default_tool_dirs=false, got %v", effOnly)
	}
}

func TestResolveWindowsNodeCLI(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific Node CLI bridge test")
	}
	wsDir := t.TempDir()
	nodeDir := t.TempDir()
	nodeExe := filepath.Join(nodeDir, "node.exe")
	npmCli := filepath.Join(nodeDir, "node_modules", "npm", "bin", "npm-cli.js")
	if err := os.MkdirAll(filepath.Dir(npmCli), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nodeExe, []byte("fake-node-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(npmCli, []byte("console.log('npm');"), 0o644); err != nil {
		t.Fatal(err)
	}

	useDefaultFalse := false
	var dlpEng *dlp.Engine
	cfg := config.Config{
		Exec: config.ExecConfig{
			Enabled:            true,
			Mode:               config.ExecModeDevelopment,
			UseDefaultToolDirs: &useDefaultFalse,
			ToolDirs:           []string{nodeDir},
		},
		Workspaces: []config.WorkspaceConfig{{ID: "ws", Path: wsDir, ExecEnabled: true}},
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}

	// npm 应安全解析为 node.exe + PrependArgs[npm-cli.js]
	id, err := pol.ResolveExecutableForWorkspace("ws", "npm")
	if err != nil {
		t.Fatalf("expected npm to resolve via safe Windows Node CLI bridge, got %v", err)
	}
	if !sameHostPath(id.RealPath, nodeExe) {
		t.Fatalf("expected RealPath=%q, got %q", nodeExe, id.RealPath)
	}
	if len(id.PrependArgs) != 1 || !sameHostPath(id.PrependArgs[0], npmCli) {
		t.Fatalf("expected PrependArgs=[%q], got %v", npmCli, id.PrependArgs)
	}
	if !sameHostPath(id.ScriptPath, npmCli) || id.ScriptSize == 0 {
		t.Fatalf("expected ScriptPath fingerprint populated, got %+v", id)
	}

	// npm.cmd 与 node 仍必须被直接禁止
	if _, err := pol.ResolveExecutableForWorkspace("ws", "npm.cmd"); err == nil {
		t.Fatal("expected npm.cmd to remain denied")
	}
	if _, err := pol.ResolveExecutableForWorkspace("ws", "node"); err == nil {
		t.Fatal("expected direct node execution to remain denied")
	}
}

func TestResolveWorkspaceLocalBins(t *testing.T) {
	wsDir := t.TempDir()
	trustedDir := t.TempDir()
	outsideDir := t.TempDir()

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}

	nodeBinDir := filepath.Join(wsDir, "node_modules", ".bin")
	venvScriptsDir := filepath.Join(wsDir, ".venv", "Scripts")
	if err := os.MkdirAll(nodeBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(venvScriptsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeFakeBin := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("fake-binary"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	wsVitest := filepath.Join(nodeBinDir, "vitest"+ext)
	wsPytest := filepath.Join(venvScriptsDir, "pytest"+ext)
	wsFakeGit := filepath.Join(nodeBinDir, "git"+ext)
	trustedGit := filepath.Join(trustedDir, "git"+ext)
	outsideEvil := filepath.Join(outsideDir, "eviltool"+ext)

	writeFakeBin(wsVitest)
	writeFakeBin(wsPytest)
	writeFakeBin(wsFakeGit)
	writeFakeBin(trustedGit)
	writeFakeBin(outsideEvil)

	useDefaultFalse := false
	allowWSBinsTrue := true
	allowWSBinsFalse := false

	// 1. development 模式启用 allow_workspace_bins：解析 node_modules/.bin 和 .venv/Scripts，且外部受信目录优先于工作区 bin
	cfgDev := config.Config{
		Exec: config.ExecConfig{
			Enabled:            true,
			Mode:               config.ExecModeDevelopment,
			UseDefaultToolDirs: &useDefaultFalse,
			AllowWorkspaceBins: &allowWSBinsTrue,
			ToolDirs:           []string{trustedDir},
		},
		Workspaces: []config.WorkspaceConfig{
			{ID: "dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
			{ID: "strict", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeRestricted},
		},
	}
	polDev, err := NewPolicyEngine(cfgDev, nil, "")
	if err != nil {
		t.Fatal(err)
	}

	idVitest, err := polDev.ResolveExecutableForWorkspace("dev", "vitest")
	if err != nil {
		t.Fatalf("expected vitest in node_modules/.bin to resolve, got %v", err)
	}
	if !sameHostPath(idVitest.RealPath, wsVitest) || idVitest.IsBatchWrapper {
		t.Fatalf("unexpected vitest identity: %+v", idVitest)
	}

	idPytest, err := polDev.ResolveExecutableForWorkspace("dev", "pytest")
	if err != nil {
		t.Fatalf("expected pytest in .venv/Scripts to resolve, got %v", err)
	}
	if !sameHostPath(idPytest.RealPath, wsPytest) || idPytest.IsBatchWrapper {
		t.Fatalf("unexpected pytest identity: %+v", idPytest)
	}

	// 防劫持：外部受信目录中的 git 必须优先于 node_modules/.bin/git
	idGit, err := polDev.ResolveExecutableForWorkspace("dev", "git")
	if err != nil {
		t.Fatalf("expected git to resolve, got %v", err)
	}
	if !sameHostPath(idGit.RealPath, trustedGit) {
		t.Fatalf("expected external trusted git %q to take precedence over workspace bin, got %q", trustedGit, idGit.RealPath)
	}

	// 2. restricted 模式绝不解析工作区本地 bin
	if _, err := polDev.ResolveExecutableForWorkspace("strict", "vitest"); err == nil {
		t.Fatal("expected restricted mode to reject workspace local bin")
	}

	// 3. 禁用 allow_workspace_bins 时拒绝解析工作区本地 bin
	cfgDisabled := cfgDev
	cfgDisabled.Exec.AllowWorkspaceBins = &allowWSBinsFalse
	polDisabled, err := NewPolicyEngine(cfgDisabled, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := polDisabled.ResolveExecutableForWorkspace("dev", "vitest"); err == nil {
		t.Fatal("expected allow_workspace_bins=false to reject workspace local bin")
	}

	// 4. 符号链接逃逸到工作区外且非受信目录时必须拒绝
	escapeLink := filepath.Join(nodeBinDir, "eviltool"+ext)
	if err := os.Symlink(outsideEvil, escapeLink); err == nil {
		if _, err := polDev.ResolveExecutableForWorkspace("dev", "eviltool"); err == nil {
			t.Fatal("expected symlink escaping workspace root to be rejected")
		}
	}
}

func TestValidateBatchWrapperArgsAndIdentityEqual(t *testing.T) {
	// 1. ExecutableIdentity.Equal 必须比较 IsBatchWrapper
	base := ExecutableIdentity{
		Command:        "vitest",
		RealPath:       filepath.Join(t.TempDir(), "vitest.cmd"),
		Size:           128,
		ModTimeUnix:    123456789,
		IsBatchWrapper: true,
	}
	same := base
	if !base.Equal(same) {
		t.Fatal("expected identical ExecutableIdentity with IsBatchWrapper=true to be equal")
	}
	diff := base
	diff.IsBatchWrapper = false
	if base.Equal(diff) {
		t.Fatal("expected ExecutableIdentity.Equal to return false when IsBatchWrapper differs")
	}

	// 2. 常见开发构建与测试参数全部放行
	safeArgs := []string{
		"run",
		"dev:check",
		"src/a.test.ts",
		"--config=vite.config.ts",
		"-k",
		"auth_login",
		"./...",
		"@scope/pkg",
		"--reporter=verbose",
	}
	if err := validateBatchWrapperArgs(safeArgs); err != nil {
		t.Fatalf("expected safe args to pass batch wrapper firewall, got %v", err)
	}

	// 3. 阻断全部 cmd.exe 元字符（含 EOF \x1a）
	badChars := []string{"&", "|", "<", ">", "^", "%", "!", `"`, "(", ")", ";", "`", "\r", "\n", "\x00", "\x1a"}
	for _, ch := range badChars {
		arg := "ok" + ch + "calc"
		err := validateBatchWrapperArgs([]string{"run", arg})
		if err == nil {
			t.Fatalf("expected metacharacter %q to be blocked by validateBatchWrapperArgs", ch)
		}
		var ce *Error
		if !errors.As(err, &ce) || ce.Code != CodeExecDenied {
			t.Fatalf("expected CodeExecDenied for metacharacter %q, got %v", ch, err)
		}
	}
}

func TestResolveWindowsBatchWrapperFallback(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific .cmd/.bat wrapper fallback test")
	}
	wsDir := t.TempDir()
	trustedDir := t.TempDir()
	nodeBinDir := filepath.Join(wsDir, "node_modules", ".bin")
	if err := os.MkdirAll(nodeBinDir, 0o755); err != nil {
		t.Fatal(err)
	}

	extCmd := filepath.Join(trustedDir, "mycli.cmd")
	wsCmd := filepath.Join(nodeBinDir, "vitest.cmd")
	wsBat := filepath.Join(nodeBinDir, "mybat.bat")
	if err := os.WriteFile(extCmd, []byte("@echo off\r\necho ok\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsCmd, []byte("@echo off\r\necho vitest\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsBat, []byte("@echo off\r\necho mybat\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	useDefaultFalse := false
	allowWSBinsTrue := true
	cfg := config.Config{
		Exec: config.ExecConfig{
			Enabled:            true,
			Mode:               config.ExecModeDevelopment,
			UseDefaultToolDirs: &useDefaultFalse,
			AllowWorkspaceBins: &allowWSBinsTrue,
			ToolDirs:           []string{trustedDir},
		},
		Workspaces: []config.WorkspaceConfig{
			{ID: "dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
			{ID: "strict", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeRestricted},
		},
	}
	pol, err := NewPolicyEngine(cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}

	// 外部受信目录 .cmd 兜底解析
	idExt, err := pol.ResolveExecutableForWorkspace("dev", "mycli")
	if err != nil {
		t.Fatalf("expected mycli.cmd to resolve in development mode, got %v", err)
	}
	if !idExt.IsBatchWrapper || !sameHostPath(idExt.RealPath, extCmd) {
		t.Fatalf("expected IsBatchWrapper=true and RealPath=%q, got %+v", extCmd, idExt)
	}

	// 工作区 node_modules/.bin 中的 .cmd / .bat 兜底解析
	idWS, err := pol.ResolveExecutableForWorkspace("dev", "vitest")
	if err != nil {
		t.Fatalf("expected workspace vitest.cmd to resolve, got %v", err)
	}
	if !idWS.IsBatchWrapper || !sameHostPath(idWS.RealPath, wsCmd) {
		t.Fatalf("expected IsBatchWrapper=true and RealPath=%q, got %+v", wsCmd, idWS)
	}

	idBat, err := pol.ResolveExecutableForWorkspace("dev", "mybat")
	if err != nil {
		t.Fatalf("expected workspace mybat.bat to resolve, got %v", err)
	}
	if !idBat.IsBatchWrapper || !sameHostPath(idBat.RealPath, wsBat) {
		t.Fatalf("expected IsBatchWrapper=true and RealPath=%q, got %+v", wsBat, idBat)
	}

	// restricted 模式拒绝 .cmd 兜底
	if _, err := pol.ResolveExecutableForWorkspace("strict", "mycli"); err == nil {
		t.Fatal("expected restricted mode to reject .cmd wrapper fallback")
	}
	if _, err := pol.ResolveExecutableForWorkspace("strict", "vitest"); err == nil {
		t.Fatal("expected restricted mode to reject workspace .cmd wrapper fallback")
	}

	// 显式传 .cmd 仍由 ValidateCommandName 拒绝
	if _, err := pol.ResolveExecutableForWorkspace("dev", "vitest.cmd"); err == nil {
		t.Fatal("expected explicit vitest.cmd command name to remain denied")
	}
}

func TestDevelopmentModeWildcardAutoAllowPresets(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "dev", Name: "Dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	devRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer devRoot.Close()
	caller := Caller{Principal: "oauth:u1", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}

	// 1. 常用开发命令带参数自动放行
	autoAllowCases := []struct {
		cmd  string
		args []string
	}{
		{"npm", []string{"run", "dev:check"}},
		{"npm", []string{"test", "--", "--watch=false"}},
		{"pnpm", []string{"run", "build:prod"}},
		{"yarn", []string{"build", "--mode", "production"}},
		{"bun", []string{"test", "src/foo.test.ts"}},
		{"vitest", []string{"run", "src/a.test.ts"}},
		{"jest", []string{"--runInBand", "src/a.test.ts"}},
		{"tsc", []string{"--noEmit", "-p", "tsconfig.json"}},
		{"eslint", []string{"--max-warnings=0", "src"}},
		{"prettier", []string{"--check", "src"}},
		{"biome", []string{"check", "--write", "src"}},
		{"pytest", []string{"-k", "auth"}},
		{"ruff", []string{"check", "--fix", "src"}},
		{"mypy", []string{"--strict", "src"}},
		{"uv", []string{"run", "pytest", "-q"}},
		{"poetry", []string{"run", "pytest", "-k", "api"}},
		{"go", []string{"test", "-v", "-race", "./..."}},
		{"go", []string{"build", "-o", "app.exe", "./cmd/app"}},
		{"golangci-lint", []string{"run", "./..."}},
		{"cargo", []string{"test", "--workspace"}},
		{"git", []string{"log", "-n", "5", "--oneline"}},
		{"git", []string{"diff", "--stat", "HEAD~1"}},
		{"git", []string{"status", "--porcelain"}},
		{"git", []string{"branch"}},
		{"git", []string{"branch", "--show-current"}},
	}
	for _, tc := range autoAllowCases {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAllow || pd.DecisionSource != "builtin_auto_preset" {
			t.Fatalf("expected builtin_auto_preset allow for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 2. git branch -D 绝不能被自动放行
	pdBranchDel := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, []string{"branch", "-D", "feature"})
	if pdBranchDel.Decision != DecisionAsk || pdBranchDel.DecisionSource != "development_mode_ask" {
		t.Fatalf("expected git branch -D to require approval, got %+v", pdBranchDel)
	}

	// 3. L1 高危预设仍为 builtin_ask_preset（不可记住）
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"git", []string{"push", "origin", "main"}},
		{"npm", []string{"publish", "--access", "public"}},
	} {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAsk || pd.CanRemember || pd.DecisionSource != "builtin_ask_preset" {
			t.Fatalf("expected builtin_ask_preset for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}

	// 4. L2 开发模式确认预设仍为 builtin_dev_ask_preset
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"npm", []string{"install", "lodash"}},
		{"git", []string{"pull", "origin", "main"}},
		{"go", []string{"run", "./cmd/app"}},
	} {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAsk || pd.CanRemember || pd.DecisionSource != "builtin_dev_ask_preset" {
			t.Fatalf("expected builtin_dev_ask_preset for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}
}

func TestVersionPresetsNotBlockedBySuspiciousFlags(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "dev", Name: "Dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	devRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer devRoot.Close()
	caller := Caller{Principal: "oauth:u1", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}

	versionCases := []struct {
		cmd  string
		args []string
	}{
		{"npm", []string{"--version"}},
		{"npm", []string{"-v"}},
		{"pnpm", []string{"--version"}},
		{"yarn", []string{"--version"}},
		{"bun", []string{"--version"}},
		{"cmake", []string{"--version"}},
		{"mvn", []string{"--version"}},
		{"gradle", []string{"--version"}},
		{"cargo", []string{"--version"}},
		{"dotnet", []string{"--version"}},
		{"go", []string{"version"}},
		{"deno", []string{"--version"}},
	}
	for _, tc := range versionCases {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: tc.cmd, RealPath: "/usr/bin/" + tc.cmd}, tc.args)
		if pd.Decision != DecisionAllow || pd.DecisionSource != "builtin_auto_preset" {
			t.Fatalf("expected builtin_auto_preset allow for %s %v, got %+v", tc.cmd, tc.args, pd)
		}
	}
}

func TestGitDangerousDiffFlagsRequireApproval(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "dev", Name: "Dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	devRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer devRoot.Close()
	caller := Caller{Principal: "oauth:u1", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}

	dangerousGitCases := [][]string{
		{"diff", "--output=pwn.txt"},
		{"diff", "--output", "pwn.txt"},
		{"diff", "--ext-diff"},
		{"show", "--textconv", "HEAD"},
	}
	for _, args := range dangerousGitCases {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "git", RealPath: "/usr/bin/git"}, args)
		if pd.Decision != DecisionAsk || pd.CanRemember || pd.DecisionSource != "suspicious_flags" {
			t.Fatalf("expected suspicious_flags ask for git %v, got %+v", args, pd)
		}
	}
}

func TestComputeGrantIDAndSaveGrantSeparateNodeCLIIdentities(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "dev", Name: "Dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	devRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer devRoot.Close()
	caller := Caller{Principal: "oauth:u1", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}

	idA := ExecutableIdentity{
		Command:     "mycli",
		RealPath:    "/usr/bin/node",
		ScriptPath:  "/ws/node_modules/pkg-a/bin.js",
		PrependArgs: []string{"/ws/node_modules/pkg-a/bin.js"},
	}
	idB := ExecutableIdentity{
		Command:     "mycli",
		RealPath:    "/usr/bin/node",
		ScriptPath:  "/ws/node_modules/pkg-b/bin.js",
		PrependArgs: []string{"/ws/node_modules/pkg-b/bin.js"},
	}
	args := []string{"run"}

	if computeGrantID(ApprovalSession, "oauth:u1", "dev", ".", idA, args) ==
		computeGrantID(ApprovalSession, "oauth:u1", "dev", ".", idB, args) {
		t.Fatal("expected distinct grant IDs for distinct ScriptPath/PrependArgs sharing node RealPath")
	}

	if _, err := pol.SaveGrant(caller, ApprovalSession, devRoot, ".", config.ExecModeDevelopment, idA, args); err != nil {
		t.Fatal(err)
	}
	pdA := pol.Evaluate(caller, devRoot, ".", idA, args)
	if pdA.Decision != DecisionAllow || pdA.DecisionSource != "session_grant" {
		t.Fatalf("expected saved grant to allow idA, got %+v", pdA)
	}
	pdB := pol.Evaluate(caller, devRoot, ".", idB, args)
	if pdB.Decision == DecisionAllow {
		t.Fatalf("expected saved grant for idA NOT to allow idB, got %+v", pdB)
	}
}

func TestRestrictedModeExcludesUserWritableDefaultToolDirs(t *testing.T) {
	fakeGoPath := t.TempDir()
	fakeGoBin := filepath.Join(fakeGoPath, "bin")
	if err := os.MkdirAll(fakeGoBin, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOPATH", fakeGoPath)

	devDirs := defaultTrustedToolDirsForMode(config.ExecModeDevelopment)
	restrictedDirs := defaultTrustedToolDirsForMode(config.ExecModeRestricted)

	containsDir := func(dirs []string, target string) bool {
		for _, d := range dirs {
			if sameHostPath(d, target) {
				return true
			}
		}
		return false
	}

	if !containsDir(devDirs, fakeGoBin) {
		t.Fatalf("expected development mode default tool dirs to include GOPATH/bin %q", fakeGoBin)
	}
	if containsDir(restrictedDirs, fakeGoBin) {
		t.Fatalf("expected restricted mode default tool dirs to exclude user-writable GOPATH/bin %q", fakeGoBin)
	}
}

func TestResolveUnixInstalledNpm(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix npm installation")
	}
	prefix := t.TempDir()
	bin := filepath.Join(prefix, "bin")
	entry := filepath.Join(prefix, "lib", "node_modules", "npm", "bin", "npm-cli.js")
	for _, dir := range []string{bin, filepath.Dir(entry)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(entry, []byte("#!/usr/bin/env node\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(entry, filepath.Join(bin, "npm")); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Exec.UseDefaultToolDirs = new(false)
	cfg.Exec.ToolDirs = []string{bin}
	pol, err := NewPolicyEngine(cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := pol.ResolveExecutable("npm")
	real, _ := filepath.EvalSymlinks(entry)
	if err != nil || id.RealPath != real {
		t.Fatalf("npm CLI entry = %q, want %q, err=%v", id.RealPath, real, err)
	}
}

func TestResolveUnixWorkspaceNodeBinSymlinkToJS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix-specific node_modules/.bin symlink to .js test")
	}
	wsDir := t.TempDir()
	targetDir := filepath.Join(wsDir, "node_modules", "mytool")
	binDir := filepath.Join(wsDir, "node_modules", ".bin")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(targetDir, "cli.js")
	if err := os.WriteFile(scriptPath, []byte("#!/usr/bin/env node\nconsole.log('ok')\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(binDir, "mytool")
	if err := os.Symlink(filepath.Join("..", "mytool", "cli.js"), linkPath); err != nil {
		t.Fatal(err)
	}

	useDefaultFalse := false
	allowWSBinsTrue := true
	cfg := config.Config{
		Exec: config.ExecConfig{
			Enabled:            true,
			Mode:               config.ExecModeDevelopment,
			UseDefaultToolDirs: &useDefaultFalse,
			AllowWorkspaceBins: &allowWSBinsTrue,
		},
		Workspaces: []config.WorkspaceConfig{
			{ID: "dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
		},
	}
	pol, err := NewPolicyEngine(cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := pol.ResolveExecutableForWorkspace("dev", "mytool")
	if err != nil {
		t.Fatalf("expected Unix node_modules/.bin symlink to cli.js to resolve, got %v", err)
	}
	realExpected, err := filepath.EvalSymlinks(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if !sameHostPath(id.RealPath, realExpected) {
		t.Fatalf("expected RealPath=%q, got %q", realExpected, id.RealPath)
	}
}

func TestResolveAmbiguousAcrossMultipleCustomToolDirs(t *testing.T) {
	wsDir := t.TempDir()
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	binName := "duptool"
	if runtime.GOOS == "windows" {
		binName = "duptool.exe"
	}
	for _, d := range []string{dir1, dir2} {
		p := filepath.Join(d, binName)
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	useDefaultTrue := true
	allowWSBinsFalse := false
	cfg := config.Config{
		Exec: config.ExecConfig{
			Enabled:            true,
			Mode:               config.ExecModeDevelopment,
			UseDefaultToolDirs: &useDefaultTrue,
			AllowWorkspaceBins: &allowWSBinsFalse,
			ToolDirs:           []string{dir1, dir2},
		},
		Workspaces: []config.WorkspaceConfig{
			{ID: "dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
		},
	}
	pol, err := NewPolicyEngine(cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pol.ResolveExecutableForWorkspace("dev", "duptool"); err == nil {
		t.Fatal("expected ambiguity error when multiple custom tool_dirs contain the same executable")
	}
}

func TestGitRevPathBlacklistAndGoVetToolAndDenoAndToolDirGuards(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeDevelopment
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "dev", Name: "Dev", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeDevelopment},
		{ID: "trust", Name: "Trust", Path: t.TempDir(), ExecEnabled: true, ExecMode: config.ExecModeTrusted},
	}
	dlpEng, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolicyEngine(cfg, dlpEng, "")
	if err != nil {
		t.Fatal(err)
	}
	devRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer devRoot.Close()
	trustRoot, err := sandbox.OpenWorkspace(cfg.Workspaces[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer trustRoot.Close()

	// 1. H-1: Git <rev>:<path> blacklist & traversal bypass must be rejected
	blockedGitArgs := [][]string{
		{"show", "HEAD:.env"},
		{"show", ":0:.env"},
		{"show", ":.ssh/id_rsa"},
		{"diff", "HEAD:.env", "HEAD~1:.env"},
		{"diff", "HEAD:.env..HEAD~1:README.md"},
		{"show", "HEAD:./secrets/prod.key"},
		{"show", "HEAD:../outside.txt"},
	}
	for _, args := range blockedGitArgs {
		if err := pol.ValidateArgs(args, devRoot, "."); err == nil {
			t.Fatalf("expected git rev:path args %v to be rejected by ValidateArgs", args)
		}
	}
	// Benign colon arguments must still be allowed
	allowedColonArgs := [][]string{
		{"tests/test_a.py::test_foo"},
		{"run", "build:prod"},
		{"log", "--format=%H:%s"},
		{"--url=https://example.com:8443/api"},
		{"diff", "main..HEAD"},
	}
	for _, args := range allowedColonArgs {
		if err := pol.ValidateArgs(args, devRoot, "."); err != nil {
			t.Fatalf("expected benign args %v to pass ValidateArgs, got %v", args, err)
		}
	}

	caller := Caller{Principal: "oauth:u1", AuthKind: AuthOAuth, HasExecScope: true, SessionID: "s1", StatefulSession: true}

	// 2. H-2: go vet -vettool / --vettool must require per-call approval
	for _, args := range [][]string{
		{"vet", "-vettool=./evil_tool", "./..."},
		{"vet", "--vettool=./evil_tool", "./..."},
		{"vet", "-vettool", "./evil_tool", "./..."},
	} {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "go", RealPath: "/usr/bin/go"}, args)
		if pd.Decision != DecisionAsk || pd.CanRemember {
			t.Fatalf("expected go %v to require non-rememberable approval, got %+v", args, pd)
		}
	}

	// 3. M-2: deno ValidateCommandName + controlled subcommands allowed, eval/repl/run denied even in trusted mode
	if _, err := ValidateCommandName("deno"); err != nil {
		t.Fatalf("expected ValidateCommandName(deno) to succeed, got %v", err)
	}
	for _, args := range [][]string{{"--version"}, {"test", "./..."}, {"check", "main.ts"}, {"lint"}, {"fmt", "--check"}} {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "deno", RealPath: "/usr/bin/deno"}, args)
		if pd.Decision != DecisionAllow || pd.DecisionSource != "builtin_auto_preset" {
			t.Fatalf("expected deno %v auto-allowed in development, got %+v", args, pd)
		}
	}
	for _, args := range [][]string{{"test", "-A"}, {"test", "--allow-run"}, {"test", "--config=evil.json"}} {
		pd := pol.Evaluate(caller, devRoot, ".", ExecutableIdentity{Command: "deno", RealPath: "/usr/bin/deno"}, args)
		if pd.Decision != DecisionAsk || pd.CanRemember {
			t.Fatalf("expected privileged deno %v to require approval, got %+v", args, pd)
		}
	}
	for _, args := range [][]string{nil, {"eval", "console.log(1)"}, {"repl"}, {"run", "evil.ts"}} {
		pd := pol.Evaluate(caller, trustRoot, ".", ExecutableIdentity{Command: "deno", RealPath: "/usr/bin/deno"}, args)
		if pd.Decision != DecisionDeny {
			t.Fatalf("expected arbitrary deno %v to be DENIED even in trusted mode, got %+v", args, pd)
		}
	}

	// 4. Spec a-1: EffectiveToolDirsForWorkspace must exclude process CWD and workspace dirs
	cwd, err := os.Getwd()
	if err == nil {
		t.Setenv("PATH", cwd+string(os.PathListSeparator)+wsDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		dirs := pol.EffectiveToolDirsForWorkspace("dev")
		for _, d := range dirs {
			if sameHostPath(d, cwd) {
				t.Fatalf("EffectiveToolDirsForWorkspace leaked process CWD %q", d)
			}
			if sameHostPath(d, wsDir) {
				t.Fatalf("EffectiveToolDirsForWorkspace leaked workspace dir %q", d)
			}
		}
	}
}

func TestRestrictedCustomToolDirOverridesDefaultWithoutAmbiguity(t *testing.T) {
	wsDir := t.TempDir()
	customDir := t.TempDir()

	// Find a binary that already exists in a default system dir (e.g. git or go) and place a stub in customDir
	basePol, err := NewPolicyEngine(config.Default(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var targetCmd string
	for _, cand := range []string{"go", "git"} {
		if _, err := basePol.ResolveExecutableForWorkspace("", cand); err == nil {
			targetCmd = cand
			break
		}
	}
	if targetCmd == "" {
		t.Skip("neither go nor git found in default tool dirs")
	}

	binName := targetCmd
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	customBin := filepath.Join(customDir, binName)
	if err := os.WriteFile(customBin, []byte("#!/bin/sh\necho custom\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	useDefaultTrue := true
	cfg := config.Default()
	cfg.Exec.Enabled = true
	cfg.Exec.Mode = config.ExecModeRestricted
	cfg.Exec.UseDefaultToolDirs = &useDefaultTrue
	cfg.Exec.ToolDirs = []string{customDir}
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "strict", Path: wsDir, ExecEnabled: true, ExecMode: config.ExecModeRestricted},
	}
	pol, err := NewPolicyEngine(cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := pol.ResolveExecutableForWorkspace("strict", targetCmd)
	if err != nil {
		t.Fatalf("expected custom tool_dirs entry to take precedence in restricted mode without ambiguity, got %v", err)
	}
	realCustom, _ := filepath.EvalSymlinks(customBin)
	if realCustom == "" {
		realCustom = customBin
	}
	if !sameHostPath(id.RealPath, realCustom) {
		t.Fatalf("expected custom binary %q, got %q", realCustom, id.RealPath)
	}
}
