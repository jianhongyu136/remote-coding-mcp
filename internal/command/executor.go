package command

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
)

// ApprovalPrompt 描述展示给本地审批界面（如 Viva GUI）的不可变审批请求。
type ApprovalPrompt struct {
	ID              string
	Caller          Caller
	WorkspaceID     string
	CWD             string
	Command         string
	ExecutablePath  string
	Args            []string
	EffectiveMode   string
	DecisionSource  string
	CanRemember     bool
	AllowSession    bool // 无状态 HTTP 时隐藏会话授权选项
	AllowWorkspace  bool // 共享静态令牌时界面需明确提示影响范围
	IsStaticToken   bool
	ExpiresAt       time.Time
}

// ApprovalResponse 表示本地操作员对一次性审批 ID 的答复。
type ApprovalResponse struct {
	ApprovalID string
	Scope      ApprovalScope // deny | once | session | workspace
}

// ApprovalBroker 抽象交互式审批端（GUI 实现；CLI 无界面时传 nil，直接返回 ERR_APPROVAL_REQUIRED）。
type ApprovalBroker interface {
	RequestApproval(ctx context.Context, prompt ApprovalPrompt) (ApprovalResponse, error)
}

// StateChecker 供 Executor 在启动前与执行期间复核实例只读/停止状态与凭据代次。
type StateChecker interface {
	IsGlobalOrTempReadOnly() bool
	IsStopping() bool
	TokenGeneration() uint64
}

type processSpec struct {
	ExecPath         string
	Args             []string
	IsBatchWrapper   bool
	Dir              string
	WorkspaceRoot    string
	ToolDirs         []string
	WorkspaceBinDirs []string
	SandboxTempDir   string
}

type processRunOutcome struct {
	ExitCode        *int
	TimedOut        bool
	Cancelled       bool
	CleanupFailed   bool
	StartErr        error
	PipeWaitTimeout bool
}

// RunningInfo 描述当前正在运行的受控命令（供 GUI 展示与停止）。
type RunningInfo struct {
	RunID       string
	WorkspaceID string
	Command     string
	CWD         string
	StartedAt   time.Time
}

type activeRun struct {
	info   RunningInfo
	cancel context.CancelFunc
}

// Executor 编排命令权限校验、审批队列、执行槽位、进程启动/回收、输出脱敏与终态审计。
// 不依赖 MCP SDK 或 Viva GUI。
type Executor struct {
	cfg     config.Config
	policy  *PolicyEngine
	ws      *workspace.Service
	dlp     *dlp.Engine
	audit   *audit.Logger
	checker StateChecker

	slotSem    chan struct{}
	pendingSem chan struct{}

	mu               sync.Mutex
	broker           ApprovalBroker
	onGrantPersist   func(scope ApprovalScope, err error)
	cleanupLocked    bool
	activeRuns       map[string]*activeRun
	pendingCancels   map[string]context.CancelFunc
	jobs             map[string]*commandJob
	maxCompletedJobs int
	completedJobTTL  time.Duration
	inFlightRunning  atomic.Int64
	runWG            sync.WaitGroup
}

// NewExecutor 初始化命令执行器。
func NewExecutor(cfg config.Config, ws *workspace.Service, dlpEng *dlp.Engine, auditLogger *audit.Logger, checker StateChecker, grantsPath string) (*Executor, error) {
	policy, err := NewPolicyEngine(cfg, dlpEng, grantsPath)
	if err != nil {
		return nil, err
	}
	policy.SetAuditLogger(auditLogger)
	maxConc := cfg.Exec.MaxConcurrent
	if maxConc <= 0 {
		maxConc = config.DefaultExecMaxConcurrent
	}
	maxPend := cfg.Exec.MaxPendingApprovals
	if maxPend <= 0 {
		maxPend = config.DefaultExecMaxPendingApprovals
	}
	return &Executor{
		cfg:              cfg,
		policy:           policy,
		ws:               ws,
		dlp:              dlpEng,
		audit:            auditLogger,
		checker:          checker,
		slotSem:          make(chan struct{}, maxConc),
		pendingSem:       make(chan struct{}, maxPend),
		activeRuns:       make(map[string]*activeRun),
		pendingCancels:   make(map[string]context.CancelFunc),
		jobs:             make(map[string]*commandJob),
		maxCompletedJobs: defaultMaxCompletedJobs,
		completedJobTTL:  defaultCompletedJobTTL,
	}, nil
}

// Policy 返回底层策略引擎（供 GUI 查看与撤销会话/工作区授权）。
func (e *Executor) Policy() *PolicyEngine { return e.policy }

// SetApprovalBroker 挂载或清除交互式审批端（如 Viva GUI）。
func (e *Executor) SetApprovalBroker(b ApprovalBroker) {
	e.mu.Lock()
	e.broker = b
	e.mu.Unlock()
}

// SetGrantPersistNotify 注册可复用授权保存结果回调（docs/07：保存失败时提示用户，禁止显示为已记住）。
func (e *Executor) SetGrantPersistNotify(fn func(scope ApprovalScope, err error)) {
	e.mu.Lock()
	e.onGrantPersist = fn
	e.mu.Unlock()
}

func (e *Executor) notifyGrantPersist(scope ApprovalScope, err error) {
	e.mu.Lock()
	fn := e.onGrantPersist
	e.mu.Unlock()
	if fn != nil {
		fn(scope, err)
	}
}

// InFlightCount 返回当前正在运行的命令进程数量。
func (e *Executor) InFlightCount() int64 {
	return e.inFlightRunning.Load()
}

// WaitInFlight 等待所有正在运行的命令完成进程回收（供切换只读或停机时同步等待）。
func (e *Executor) WaitInFlight() {
	e.runWG.Wait()
}

// CleanupLocked 返回是否因进程回收无法确认而暂停本实例新命令。
func (e *Executor) CleanupLocked() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cleanupLocked
}

// ListRunning 返回当前运行中的命令摘要列表（供 GUI 展示与手动停止）。
func (e *Executor) ListRunning() []RunningInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]RunningInfo, 0, len(e.activeRuns))
	for _, r := range e.activeRuns {
		out = append(out, r.info)
	}
	return out
}

// StopRun 取消指定运行中的命令。
func (e *Executor) StopRun(runID string) bool {
	e.mu.Lock()
	r, ok := e.activeRuns[runID]
	e.mu.Unlock()
	if !ok {
		return false
	}
	r.cancel()
	return true
}

// OnReadOnlyOrStop 切换只读或停止实例时调用：立即撤销所有待审批与会话授权，并取消所有运行中的命令。
func (e *Executor) OnReadOnlyOrStop() {
	e.policy.ClearSessionGrants()

	e.mu.Lock()
	pend := make([]context.CancelFunc, 0, len(e.pendingCancels))
	for _, c := range e.pendingCancels {
		pend = append(pend, c)
	}
	runs := make([]context.CancelFunc, 0, len(e.activeRuns))
	for _, r := range e.activeRuns {
		runs = append(runs, r.cancel)
	}
	e.mu.Unlock()

	for _, c := range pend {
		c()
	}
	for _, c := range runs {
		c()
	}
}

// OnCredentialsRotated 凭据轮换或撤销 OAuth 会话时调用：清空会话授权并撤销待审批请求。
func (e *Executor) OnCredentialsRotated() {
	e.policy.ClearSessionGrants()

	e.mu.Lock()
	pend := make([]context.CancelFunc, 0, len(e.pendingCancels))
	for _, c := range e.pendingCancels {
		pend = append(pend, c)
	}
	e.mu.Unlock()

	for _, c := range pend {
		c()
	}
}

// Execute 执行一次完整的受控命令调用：鉴权 -> 校验 -> 策略/审批 -> 占槽复核 -> 运行与回收 -> 脱敏输出 -> 单次终态审计。
func (e *Executor) Execute(ctx context.Context, caller Caller, req Request) (Result, error) {
	start := time.Now()
	auditEv := audit.Event{
		RequestID:       caller.RequestID,
		SessionID:       caller.SessionID,
		ClientRef:       caller.ClientRef,
		Transport:       caller.Transport,
		ClientAddr:      caller.ClientAddr,
		Tool:            "run_command",
		Source:          "builtin",
		WorkspaceID:     req.Workspace,
		ArgCount:        len(req.Args),
		ArgsRedacted:    len(req.Args) > 0,
		ExecutionResult: "not_started",
	}
	recordFinal := func(outcome audit.Outcome, denyReason string, dlpSum dlp.Summary, res Result, cleanupFailed bool) {
		auditEv.Outcome = outcome
		auditEv.DenyReason = denyReason
		auditEv.DLPTriggered = dlpSum.Triggered
		auditEv.DLPRules = dlpSum.Rules
		auditEv.DLPMatchCount = dlpSum.MatchCount
		auditEv.ExitCode = res.ExitCode
		auditEv.OutputOmitted = res.OutputOmitted
		auditEv.CleanupFailed = cleanupFailed
		auditEv.DurationMS = time.Since(start).Milliseconds()
		if e.audit != nil {
			e.audit.Record(auditEv)
		}
	}

	fail := func(outcome audit.Outcome, code, msg string, res Result, dlpSum dlp.Summary, cleanupFailed bool) (Result, error) {
		recordFinal(outcome, code, dlpSum, res, cleanupFailed)
		return res, &Error{Code: code, Message: msg}
	}

	// Step 1: 身份与独立执行权校验（先于实例内部状态检查，避免向未授权调用者泄露清理锁定状态）
	if err := e.policy.CheckCallerAuthorization(caller); err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return fail(audit.OutcomeDenied, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
		}
		return fail(audit.OutcomeDenied, CodeInsufficientScope, err.Error(), Result{}, dlp.Summary{}, false)
	}

	// 若之前发生进程回收无法确认，暂停本实例所有新命令
	if e.CleanupLocked() {
		return fail(audit.OutcomeError, CodeExecCleanup, "command execution is paused because a previous process cleanup could not be confirmed", Result{}, dlp.Summary{}, true)
	}

	// Step 2: 全局开关、只读状态、工作区解析与工作区开关检查
	if !e.cfg.Exec.Enabled {
		return fail(audit.OutcomeDenied, CodeFeatureDisabled, "command execution is globally disabled", Result{}, dlp.Summary{}, false)
	}
	if e.isGlobalReadOnlyOrStopping() {
		return fail(audit.OutcomeDenied, CodeReadOnlyMode, "command execution is disabled in read-only mode or while stopping", Result{}, dlp.Summary{}, false)
	}

	wsRoot, err := e.ws.SelectWorkspace(req.Workspace)
	if err != nil {
		code := workspace.ErrorCode(err)
		if code == workspace.CodePermissionDenied {
			code = CodeExecDenied
		}
		return fail(audit.OutcomeDenied, code, err.Error(), Result{}, dlp.Summary{}, false)
	}
	auditEv.WorkspaceID = wsRoot.ID
	auditEv.ExecMode = e.policy.WorkspaceMode(wsRoot.ID)

	if !e.policy.WorkspaceExecEnabled(wsRoot.ID) {
		return fail(audit.OutcomeDenied, CodeFeatureDisabled, "command execution is disabled for this workspace", Result{}, dlp.Summary{}, false)
	}
	if wsRoot.ReadOnly || e.ws.IsWorkspaceReadOnly(wsRoot.ID) {
		return fail(audit.OutcomeDenied, CodeReadOnlyMode, "command execution is disabled in read-only workspace", Result{}, dlp.Summary{}, false)
	}

	// Step 3: 目录、参数、超时与可执行文件来源校验
	cmdName, err := ValidateCommandName(req.Command)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return fail(audit.OutcomeDenied, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
		}
		return fail(audit.OutcomeDenied, CodeInvalidParams, err.Error(), Result{}, dlp.Summary{}, false)
	}
	auditEv.Command = cmdName

	cwdRel, hostCWD, err := wsRoot.ResolveDirHostPath(req.CWD)
	if err != nil {
		return fail(audit.OutcomeDenied, CodeInvalidParams, "invalid or inaccessible working directory", Result{}, dlp.Summary{}, false)
	}
	auditEv.TargetPath = cwdRel

	if err := e.policy.ValidateArgs(req.Args, wsRoot, cwdRel); err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return fail(audit.OutcomeDenied, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
		}
		return fail(audit.OutcomeDenied, CodeInvalidParams, err.Error(), Result{}, dlp.Summary{}, false)
	}

	auditEv.Command, auditEv.ArgsRedacted = auditCommand(cmdName, req.Args)
	if req.WaitSec < 0 {
		return fail(audit.OutcomeDenied, CodeInvalidParams, "wait_sec must be a non-negative integer", Result{}, dlp.Summary{}, false)
	}
	timeoutSec, err := e.resolveTimeoutSec(req.TimeoutSec)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return fail(audit.OutcomeDenied, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
		}
		return fail(audit.OutcomeDenied, CodeInvalidParams, err.Error(), Result{}, dlp.Summary{}, false)
	}

	checkBatchArgs := func(id ExecutableIdentity) *Error {
		if !id.IsBatchWrapper {
			return nil
		}
		if hasBatchWrapperPathUnsafeChars(id.RealPath) {
			return &Error{Code: CodeExecDenied, Message: "batch wrapper path contains forbidden cmd.exe metacharacter"}
		}
		if err := validateBatchWrapperArgs(req.Args); err != nil {
			var ce *Error
			if errors.As(err, &ce) {
				return ce
			}
			return &Error{Code: CodeExecDenied, Message: err.Error()}
		}
		return nil
	}

	execID, err := e.policy.ResolveExecutableForWorkspace(wsRoot.ID, cmdName)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return fail(audit.OutcomeDenied, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
		}
		return fail(audit.OutcomeDenied, CodeExecNotFound, err.Error(), Result{}, dlp.Summary{}, false)
	}
	if ce := checkBatchArgs(execID); ce != nil {
		return fail(audit.OutcomeDenied, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
	}

	// 记录进入审批前的令牌代次，用于启动复核
	initialTokenGen := uint64(0)
	if e.checker != nil {
		initialTokenGen = e.checker.TokenGeneration()
	}

	// Step 4: 策略决策（四级优先级）
	pd := e.policy.Evaluate(caller, wsRoot, cwdRel, execID, req.Args)
	setExecMode(&auditEv, pd.EffectiveMode)
	auditEv.DecisionSource = pd.DecisionSource

	var approvedScope ApprovalScope
	grantHandled := false
	defer func() {
		if (approvedScope == ApprovalSession || approvedScope == ApprovalWorkspace) && pd.CanRemember && !grantHandled {
			e.notifyGrantPersist(approvedScope, errors.New("pre-launch check failed before grant could be persisted"))
		}
	}()
	switch pd.Decision {
	case DecisionDeny:
		return fail(audit.OutcomeDenied, CodeExecDenied, pd.Reason, Result{}, dlp.Summary{}, false)
	case DecisionAsk:
		waitStart := time.Now()
		scope, aerr := e.requestApproval(ctx, caller, wsRoot, cwdRel, execID, req.Args, pd)
		auditEv.ApprovalWaitMS = time.Since(waitStart).Milliseconds()
		if aerr != nil {
			var ce *Error
			if errors.As(aerr, &ce) {
				outcome := audit.OutcomeDenied
				if ce.Code == CodeApprovalTimeout || ce.Code == CodeExecBusy {
					outcome = audit.OutcomeError
				}
				return fail(outcome, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
			}
			if errors.Is(aerr, context.Canceled) {
				return fail(audit.OutcomeCancelled, "ERR_CANCELLED", "request cancelled while awaiting approval", Result{}, dlp.Summary{}, false)
			}
			return fail(audit.OutcomeDenied, CodeExecDenied, aerr.Error(), Result{}, dlp.Summary{}, false)
		}
		approvedScope = scope
		auditEv.ApprovalScope = string(scope)
	case DecisionAllow:
		// 自动放行
	}

	// Step 5: 取得执行槽位（不排队重试，满则直接返回 ERR_EXEC_BUSY）
	slotHeld := false
	select {
	case e.slotSem <- struct{}{}:
		slotHeld = true
		defer func() {
			if slotHeld {
				<-e.slotSem
			}
		}()
	default:
		return fail(audit.OutcomeError, CodeExecBusy, "maximum concurrent command executions reached", Result{}, dlp.Summary{}, false)
	}

	// Step 6: 启动前复核（只读、停止、凭据代次、工作目录、程序身份）
	if ctx.Err() != nil {
		return fail(audit.OutcomeCancelled, "ERR_CANCELLED", "request cancelled before process launch", Result{}, dlp.Summary{}, false)
	}
	if e.isGlobalReadOnlyOrStopping() || wsRoot.ReadOnly || e.ws.IsWorkspaceReadOnly(wsRoot.ID) {
		return fail(audit.OutcomeDenied, CodeReadOnlyMode, "read-only mode enabled or server stopping before launch", Result{}, dlp.Summary{}, false)
	}
	if e.checker != nil && e.checker.TokenGeneration() != initialTokenGen {
		return fail(audit.OutcomeDenied, CodeInsufficientScope, "credentials rotated while awaiting execution", Result{}, dlp.Summary{}, false)
	}
	recheckRel, recheckHostCWD, err := wsRoot.ResolveDirHostPath(cwdRel)
	if err != nil || recheckRel != cwdRel || !sameHostPath(recheckHostCWD, hostCWD) {
		return fail(audit.OutcomeDenied, CodeInvalidParams, "working directory changed or became invalid before launch", Result{}, dlp.Summary{}, false)
	}
	recheckExec, err := e.policy.ResolveExecutableForWorkspace(wsRoot.ID, cmdName)
	if err != nil || !recheckExec.Equal(execID) {
		return fail(audit.OutcomeDenied, CodeExecNotFound, "executable changed or became unavailable before launch", Result{}, dlp.Summary{}, false)
	}
	if ce := checkBatchArgs(recheckExec); ce != nil {
		return fail(audit.OutcomeDenied, ce.Code, ce.Message, Result{}, dlp.Summary{}, false)
	}

	// Step 7: 准备隔离临时目录与运行上下文，登记在途进程
	sandboxTempDir, err := os.MkdirTemp("", "rcm-exec-*")
	if err != nil {
		return fail(audit.OutcomeError, CodeExecStart, "failed to prepare isolated temp directory", Result{}, dlp.Summary{}, false)
	}
	cleanupTempDir := true
	defer func() {
		if cleanupTempDir {
			_ = os.RemoveAll(sandboxTempDir)
		}
	}()

	spawnArgs := req.Args
	if len(execID.PrependArgs) > 0 {
		spawnArgs = make([]string, 0, len(execID.PrependArgs)+len(req.Args))
		spawnArgs = append(spawnArgs, execID.PrependArgs...)
		spawnArgs = append(spawnArgs, req.Args...)
	}
	collector := newOutputCollector(e.cfg.Exec.MaxOutputBytes)
	spec := processSpec{
		ExecPath:         execID.RealPath,
		Args:             spawnArgs,
		IsBatchWrapper:   execID.IsBatchWrapper,
		Dir:              hostCWD,
		WorkspaceRoot:    wsRoot.CanonHostPath(),
		ToolDirs:         e.policy.EffectiveToolDirsForWorkspace(wsRoot.ID),
		WorkspaceBinDirs: e.policy.WorkspaceLocalBinDirs(wsRoot.ID),
		SandboxTempDir:   sandboxTempDir,
	}
	hostPaths := buildHostPaths(wsRoot, execID.RealPath, execID.ScriptPath, sandboxTempDir, spec.ToolDirs)

	isAsync := req.Background || req.WaitSec > 0
	var runCtx context.Context
	var runCancel context.CancelFunc
	if isAsync {
		runCtx, runCancel = context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	} else {
		runCtx, runCancel = context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		defer runCancel()
	}

	runID := newOpaqueID()
	var job *commandJob
	e.mu.Lock()
	// 与只读/停止协调：登记前最后一次原子检查
	if e.cleanupLocked {
		e.mu.Unlock()
		if isAsync {
			runCancel()
		}
		return fail(audit.OutcomeDenied, CodeExecCleanup, "command execution is locked due to previous process cleanup failure", Result{}, dlp.Summary{}, true)
	}
	if e.isGlobalReadOnlyOrStopping() {
		e.mu.Unlock()
		if isAsync {
			runCancel()
		}
		return fail(audit.OutcomeDenied, CodeReadOnlyMode, "server entered read-only or stopping state", Result{}, dlp.Summary{}, false)
	}
	e.activeRuns[runID] = &activeRun{
		info: RunningInfo{
			RunID:       runID,
			WorkspaceID: wsRoot.ID,
			Command:     cmdName,
			CWD:         cwdRel,
			StartedAt:   time.Now().UTC(),
		},
		cancel: runCancel,
	}
	if isAsync {
		job = &commandJob{
			id:             runID,
			ownerPrincipal: caller.Principal,
			ownerClientRef: caller.ClientRef,
			workspaceID:    wsRoot.ID,
			command:        cmdName,
			cwd:            cwdRel,
			startedAt:      start,
			status:         JobStatusRunning,
			collector:      collector,
			cancel:         runCancel,
			doneCh:         make(chan struct{}),
		}
		e.jobs[runID] = job
		e.pruneCompletedJobsLocked(time.Now())
	}
	e.inFlightRunning.Add(1)
	e.runWG.Add(1)
	e.mu.Unlock()

	// 仅在原子登记在途执行、确认未进入只读/停止态后才保存可复用授权
	if (approvedScope == ApprovalSession || approvedScope == ApprovalWorkspace) && pd.CanRemember {
		grantHandled = true
		_, gerr := e.policy.SaveGrant(caller, approvedScope, wsRoot, cwdRel, pd.EffectiveMode, execID, req.Args)
		if gerr != nil {
			// 保存失败时不中断本次已批准执行，但降级为 once，不对外宣称已记住（docs/07）
			auditEv.ApprovalScope = string(ApprovalOnce)
		}
		e.notifyGrantPersist(approvedScope, gerr)
	}

	finalizeOutcome := func(outcome processRunOutcome, runMS, durationMS int64, jobID string) (Result, JobStatus, dlp.Summary, error) {
		auditEv.RunMS = runMS
		if outcome.StartErr != nil {
			res := Result{
				JobID:         jobID,
				Status:        JobStatusFailed,
				Workspace:     wsRoot.ID,
				Command:       cmdName,
				CWD:           cwdRel,
				DurationMS:    durationMS,
				OutputOmitted: true,
				ErrorCode:     CodeExecStart,
				ErrorMessage:  "failed to start executable",
			}
			recordFinal(audit.OutcomeError, CodeExecStart, dlp.Summary{}, res, false)
			if jobID == "" {
				res = Result{}
			}
			return res, JobStatusFailed, dlp.Summary{}, &Error{Code: CodeExecStart, Message: "failed to start executable"}
		}

		if outcome.CleanupFailed {
			auditEv.ExecutionResult = "cleanup_failed"
			e.mu.Lock()
			e.cleanupLocked = true
			e.mu.Unlock()
			msg := "process cleanup could not be confirmed; further command execution is paused"
			res := Result{
				JobID:         jobID,
				Workspace:     wsRoot.ID,
				Command:       cmdName,
				CWD:           cwdRel,
				DurationMS:    durationMS,
				OutputOmitted: true,
			}
			if jobID != "" {
				res.Status = JobStatusFailed
				res.ErrorCode = CodeExecCleanup
				res.ErrorMessage = msg
			}
			recordFinal(audit.OutcomeError, CodeExecCleanup, dlp.Summary{}, res, true)
			return res, JobStatusFailed, dlp.Summary{}, &Error{Code: CodeExecCleanup, Message: msg}
		}

		forceOmit := outcome.TimedOut || outcome.Cancelled || outcome.PipeWaitTimeout
		fin := collector.finalize(forceOmit, e.dlp, hostPaths)

		res := Result{
			JobID:         jobID,
			Workspace:     wsRoot.ID,
			Command:       cmdName,
			CWD:           cwdRel,
			ExitCode:      outcome.ExitCode,
			DurationMS:    durationMS,
			OutputOmitted: fin.omitted,
			Stdout:        fin.stdout,
			Stderr:        fin.stderr,
		}

		if outcome.TimedOut {
			auditEv.ExecutionResult = "timeout"
			msg := fmt.Sprintf("command exceeded timeout of %d seconds", timeoutSec)
			if jobID != "" {
				res.Status = JobStatusTimedOut
				res.ErrorCode = CodeTimeout
				res.ErrorMessage = msg
			}
			recordFinal(audit.OutcomeError, CodeTimeout, fin.dlpSummary, res, false)
			return res, JobStatusTimedOut, fin.dlpSummary, &Error{Code: CodeTimeout, Message: msg}
		}
		if outcome.Cancelled {
			auditEv.ExecutionResult = "cancelled"
			if jobID != "" {
				res.Status = JobStatusCancelled
				res.ErrorCode = "ERR_CANCELLED"
				res.ErrorMessage = "command execution cancelled"
			}
			recordFinal(audit.OutcomeCancelled, "ERR_CANCELLED", fin.dlpSummary, res, false)
			return res, JobStatusCancelled, fin.dlpSummary, context.Canceled
		}

		auditEv.ExecutionResult = "success"
		if res.ExitCode == nil {
			auditEv.ExecutionResult = "unknown_exit"
		} else if *res.ExitCode != 0 {
			auditEv.ExecutionResult = "nonzero_exit"
		}
		if jobID != "" {
			res.Status = JobStatusCompleted
		}
		recordFinal(audit.OutcomeAllowed, "", fin.dlpSummary, res, false)
		return res, JobStatusCompleted, fin.dlpSummary, nil
	}

	if !isAsync {
		defer func() {
			e.mu.Lock()
			delete(e.activeRuns, runID)
			e.mu.Unlock()
			e.inFlightRunning.Add(-1)
			e.runWG.Done()
		}()

		runStart := time.Now()
		outcome := runProcess(runCtx, spec, collector)
		res, _, _, err := finalizeOutcome(outcome, time.Since(runStart).Milliseconds(), time.Since(start).Milliseconds(), "")
		return res, err
	}

	// 异步模式：将槽位、临时目录与在途计数所有权移交后台 goroutine
	slotHeld = false
	cleanupTempDir = false
	go func() {
		defer func() {
			runCancel()
			_ = os.RemoveAll(sandboxTempDir)
			e.mu.Lock()
			delete(e.activeRuns, runID)
			e.mu.Unlock()
			<-e.slotSem
			e.inFlightRunning.Add(-1)
			e.runWG.Done()
		}()

		runStart := time.Now()
		outcome := runProcess(runCtx, spec, collector)
		res, status, dlpSum, finalErr := finalizeOutcome(outcome, time.Since(runStart).Milliseconds(), time.Since(start).Milliseconds(), runID)

		e.mu.Lock()
		job.status = status
		job.result = res
		job.finalErr = finalErr
		job.finalDLPSummary = dlpSum
		job.finishedAt = time.Now()
		e.pruneCompletedJobsLocked(job.finishedAt)
		close(job.doneCh)
		e.mu.Unlock()
	}()

	if req.WaitSec > 0 {
		waitSec := req.WaitSec
		if waitSec > maxStatusWaitSec {
			waitSec = maxStatusWaitSec
		}
		timer := time.NewTimer(time.Duration(waitSec) * time.Second)
		select {
		case <-job.doneCh:
			timer.Stop()
			e.mu.Lock()
			res := job.result
			finalErr := job.finalErr
			e.mu.Unlock()
			return res, finalErr
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			runCancel()
			return Result{}, context.Canceled
		}
		timer.Stop()
	}

	// 运行期遵循 docs/07 第 6 节：不暴露未闭合输出片段，仅返回状态与字节统计
	bytesRead, omitted := collector.stats()
	return Result{
		JobID:           runID,
		Status:          JobStatusRunning,
		Workspace:       wsRoot.ID,
		Command:         cmdName,
		CWD:             cwdRel,
		DurationMS:      time.Since(start).Milliseconds(),
		OutputOmitted:   omitted,
		OutputBytesRead: bytesRead,
	}, nil
}

func buildHostPaths(wsRoot *sandbox.WorkspaceRoot, execRealPath, scriptPath, sandboxTempDir string, toolDirs []string) []string {
	_, goHostPaths := resolveGoToolchainEnv(filepath.Join(sandboxTempDir, "cache"))
	hostPaths := append([]string{wsRoot.CanonHostPath(), execRealPath, sandboxTempDir}, toolDirs...)
	if scriptPath != "" && !sameHostPath(scriptPath, execRealPath) {
		hostPaths = append(hostPaths, filepath.Clean(scriptPath))
	}
	if realTempDir, err := filepath.EvalSymlinks(sandboxTempDir); err == nil && realTempDir != "" && !sameHostPath(realTempDir, sandboxTempDir) {
		hostPaths = append(hostPaths, filepath.Clean(realTempDir))
	}
	hostPaths = append(hostPaths, goHostPaths...)
	return hostPaths
}

// 只展示通过参数校验的常用开发命令。遇到未知选项后连同后续值一起省略，
// 防止将口令、提交信息、脚本或其他自由文本写入任一审计出口。
func auditCommand(name string, args []string) (string, bool) {
	if len(args) == 0 {
		return name, false
	}
	var b strings.Builder
	b.WriteString(name)
	key := normalizeCommandKey(name)
	for i, arg := range args {
		safe := false
		if i == 0 {
			switch key + " " + arg {
			case "go test", "go build", "go vet", "go list", "go version", "go fmt", "go help", "go mod",
				"git status", "git log", "git diff", "git show", "git branch", "git add", "git commit", "git ls-files",
				"cargo check", "cargo build", "cargo test", "cargo fmt", "cargo clippy",
				"npm test", "npm run", "pnpm test", "pnpm run", "yarn test", "yarn run",
				"dotnet build", "dotnet test", "dotnet restore":
				safe = true
			}
		} else {
			switch arg {
			case "-v", "-q", "-race", "-short", "-count=1", "-cover", "--verbose", "--quiet", "--short", "--stat",
				"--oneline", "--staged", "--cached", "--name-only", "--no-pager", "--all", ".", "./...":
				safe = true
			case "build", "test", "lint", "typecheck", "fmt", "check", "dev", "tidy":
				safe = i == 1 && (args[0] == "run" || args[0] == "mod" || args[0] == "help")
			case "-m", "--message":
				if key == "git" && args[0] == "commit" {
					return b.String() + " " + arg + " [redacted]", true
				}
			}
		}
		if !safe || b.Len()+len(arg) > 480 {
			return b.String() + " [redacted]", true
		}
		b.WriteByte(' ')
		b.WriteString(arg)
	}
	return b.String(), false
}

func (e *Executor) requestApproval(ctx context.Context, caller Caller, ws *sandbox.WorkspaceRoot, cwdRel string, execID ExecutableIdentity, args []string, pd PolicyDecision) (ApprovalScope, error) {
	e.mu.Lock()
	broker := e.broker
	e.mu.Unlock()
	if broker == nil {
		return ApprovalDeny, &Error{Code: CodeApprovalRequired, Message: "interactive approval is required but no approval UI is attached"}
	}

	select {
	case e.pendingSem <- struct{}{}:
		defer func() { <-e.pendingSem }()
	default:
		return ApprovalDeny, &Error{Code: CodeExecBusy, Message: "approval queue is full"}
	}

	timeoutSec := e.cfg.Exec.ApprovalTimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = config.DefaultExecApprovalTimeoutSec
	}
	approvalCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	approvalID := newOpaqueID()
	e.mu.Lock()
	if e.isGlobalReadOnlyOrStopping() {
		e.mu.Unlock()
		return ApprovalDeny, &Error{Code: CodeReadOnlyMode, Message: "server entered read-only or stopping state"}
	}
	e.pendingCancels[approvalID] = cancel
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.pendingCancels, approvalID)
		e.mu.Unlock()
	}()

	prompt := ApprovalPrompt{
		ID:             approvalID,
		Caller:         caller,
		WorkspaceID:    ws.ID,
		CWD:            cwdRel,
		Command:        execID.Command,
		ExecutablePath: execID.RealPath,
		Args:           append([]string(nil), args...),
		EffectiveMode:  pd.EffectiveMode,
		DecisionSource: pd.DecisionSource,
		CanRemember:    pd.CanRemember,
		AllowSession:   pd.CanRemember && caller.StatefulSession,
		AllowWorkspace: pd.CanRemember,
		IsStaticToken:  caller.AuthKind == AuthStaticToken,
		ExpiresAt:      time.Now().UTC().Add(time.Duration(timeoutSec) * time.Second),
	}

	resp, err := broker.RequestApproval(approvalCtx, prompt)
	if err != nil {
		if errors.Is(approvalCtx.Err(), context.DeadlineExceeded) {
			return ApprovalDeny, &Error{Code: CodeApprovalTimeout, Message: "approval request timed out"}
		}
		if ctx.Err() != nil {
			return ApprovalDeny, context.Canceled
		}
		return ApprovalDeny, &Error{Code: CodeExecDenied, Message: "approval cancelled or failed"}
	}
	if resp.ApprovalID != approvalID {
		return ApprovalDeny, &Error{Code: CodeExecDenied, Message: "approval ID mismatch"}
	}

	switch resp.Scope {
	case ApprovalOnce:
		return ApprovalOnce, nil
	case ApprovalSession:
		if !prompt.AllowSession {
			return ApprovalOnce, nil
		}
		return ApprovalSession, nil
	case ApprovalWorkspace:
		if !prompt.AllowWorkspace {
			return ApprovalOnce, nil
		}
		return ApprovalWorkspace, nil
	default:
		return ApprovalDeny, &Error{Code: CodeExecDenied, Message: "command execution denied by local user"}
	}
}

func (e *Executor) resolveTimeoutSec(requested int) (int, error) {
	maxSec := e.cfg.Exec.MaxTimeoutSec
	if maxSec <= 0 {
		maxSec = config.DefaultExecMaxTimeoutSec
	}
	defSec := e.cfg.Exec.DefaultTimeoutSec
	if defSec <= 0 {
		defSec = config.DefaultExecDefaultTimeoutSec
	}
	if requested == 0 {
		return defSec, nil
	}
	if requested < 0 {
		return 0, &Error{Code: CodeInvalidParams, Message: "timeout_sec must be a positive integer"}
	}
	if requested > maxSec {
		return 0, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("timeout_sec %d exceeds maximum allowed %d", requested, maxSec)}
	}
	return requested, nil
}

func (e *Executor) isGlobalReadOnlyOrStopping() bool {
	if e.cfg.Server.ReadOnly {
		return true
	}
	if e.checker != nil && (e.checker.IsGlobalOrTempReadOnly() || e.checker.IsStopping()) {
		return true
	}
	return false
}

func newOpaqueID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// EffectiveModeOrSet 辅助避免覆盖已填模式。
func setExecMode(ev *audit.Event, mode string) {
	if mode != "" {
		ev.ExecMode = mode
	}
}

// resolveGoToolchainEnv 在保持 HOME/USERPROFILE 与凭据目录严格隔离的前提下，
// 仅复用宿主机已存在的本地 Go 构建缓存（GOCACHE）、模块缓存（GOMODCACHE）与 GOROOT，
// 避免每次受控执行都重新联网下载依赖或冷编译标准库；同时返回需在输出中脱敏的宿主绝对路径。
func resolveGoToolchainEnv(fallbackCacheDir string) (envVars []string, hostPaths []string) {
	existingAbsDir := func(raw string) string {
		s := strings.TrimSpace(raw)
		if s == "" {
			return ""
		}
		clean := filepath.Clean(s)
		if !filepath.IsAbs(clean) {
			return ""
		}
		st, err := os.Stat(clean)
		if err != nil || !st.IsDir() {
			return ""
		}
		return clean
	}

	// 1. GOCACHE
	goCache := existingAbsDir(os.Getenv("GOCACHE"))
	if goCache == "" {
		switch runtime.GOOS {
		case "windows":
			if la := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); la != "" {
				goCache = existingAbsDir(filepath.Join(la, "go-build"))
			}
		case "darwin":
			if home, err := os.UserHomeDir(); err == nil && home != "" {
				goCache = existingAbsDir(filepath.Join(home, "Library", "Caches", "go-build"))
			}
		default:
			if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
				goCache = existingAbsDir(filepath.Join(xdg, "go-build"))
			}
			if goCache == "" {
				if home, err := os.UserHomeDir(); err == nil && home != "" {
					goCache = existingAbsDir(filepath.Join(home, ".cache", "go-build"))
				}
			}
		}
	}
	if goCache != "" {
		hostPaths = append(hostPaths, goCache)
	} else {
		goCache = filepath.Join(fallbackCacheDir, "go-build")
	}
	envVars = append(envVars, "GOCACHE="+goCache)

	// 2. GOMODCACHE（不透传 GOPATH 本身，仅复用已存在的 pkg/mod 只读/下载缓存目录）
	goModCache := existingAbsDir(os.Getenv("GOMODCACHE"))
	if goModCache == "" {
		for _, gp := range filepath.SplitList(os.Getenv("GOPATH")) {
			if cand := existingAbsDir(filepath.Join(gp, "pkg", "mod")); cand != "" {
				goModCache = cand
				break
			}
		}
	}
	if goModCache == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			goModCache = existingAbsDir(filepath.Join(home, "go", "pkg", "mod"))
		}
	}
	if goModCache != "" {
		envVars = append(envVars, "GOMODCACHE="+goModCache)
		hostPaths = append(hostPaths, goModCache)
	}

	// 3. GOROOT
	if goroot := existingAbsDir(os.Getenv("GOROOT")); goroot != "" {
		envVars = append(envVars, "GOROOT="+goroot)
		hostPaths = append(hostPaths, goroot)
	}

	envVars = append(envVars, "GOTOOLCHAIN=local")
	return envVars, hostPaths
}

// resolveGitAuthorEnv 在保持 HOME/USERPROFILE 与宿主机凭据目录严格隔离的前提下，
// 仅在执行需要提交者身份的 git 子命令（如 commit/tag/merge）时，
// 若仓库本地 .git/config 未配置 user.name / user.email，才从宿主机全局 gitconfig 的 [user] 段提取对应字段，
// 并以 GIT_AUTHOR_*/GIT_COMMITTER_* 环境变量注入（忽略 [credential]/[url]/[include] 等所有其他配置段）。
func resolveGitAuthorEnv(spec processSpec) []string {
	var globalPaths []string
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		globalPaths = append(globalPaths, filepath.Join(xdg, "git", "config"))
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		globalPaths = append(globalPaths, filepath.Join(home, ".config", "git", "config"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		globalPaths = append(globalPaths, filepath.Join(home, ".gitconfig"))
	}
	return resolveGitAuthorEnvFrom(spec, globalPaths)
}

func resolveGitAuthorEnvFrom(spec processSpec, globalConfigPaths []string) []string {
	if !isGitAuthorCommand(spec.ExecPath, spec.Args) {
		return nil
	}
	var localName, localEmail string
	if localCfg := findLocalGitConfig(spec.Dir, spec.WorkspaceRoot); localCfg != "" {
		localName, localEmail = parseGitUserSection(localCfg)
	}
	if localName != "" && localEmail != "" {
		return nil
	}

	var globalName, globalEmail string
	for _, p := range globalConfigPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		n, e := parseGitUserSection(p)
		if n != "" {
			globalName = n
		}
		if e != "" {
			globalEmail = e
		}
	}

	var env []string
	if localName == "" && globalName != "" {
		env = append(env, "GIT_AUTHOR_NAME="+globalName, "GIT_COMMITTER_NAME="+globalName)
	}
	if localEmail == "" && globalEmail != "" {
		env = append(env, "GIT_AUTHOR_EMAIL="+globalEmail, "GIT_COMMITTER_EMAIL="+globalEmail)
	}
	return env
}

func isGitAuthorCommand(execPath string, args []string) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(execPath), "\\", "/")
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(normalized)), ".exe")
	if base != "git" {
		return false
	}
	sub := ""
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			if gitGlobalFlagTakesValue(a) {
				i++ // 跳过该全局选项的参数值
			}
			continue
		}
		sub = strings.ToLower(a)
		break
	}
	switch sub {
	case "commit", "tag", "merge", "revert", "cherry-pick", "am", "rebase", "notes":
		return true
	default:
		return false
	}
}

func findLocalGitConfig(startDir, stopRoot string) string {
	dir := strings.TrimSpace(startDir)
	if dir == "" {
		return ""
	}
	dir = filepath.Clean(dir)
	if realDir, err := filepath.EvalSymlinks(dir); err == nil && realDir != "" {
		dir = filepath.Clean(realDir)
	}
	root := strings.TrimSpace(stopRoot)
	if root != "" {
		root = filepath.Clean(root)
		if realRoot, err := filepath.EvalSymlinks(root); err == nil && realRoot != "" {
			root = filepath.Clean(realRoot)
		}
	}
	for {
		cand := filepath.Join(dir, ".git", "config")
		if st, err := os.Stat(cand); err == nil && st.Mode().IsRegular() {
			return cand
		}
		if root != "" && sameHostPath(dir, root) {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// parseGitUserSection 仅解析 gitconfig 文件中的精确 [user] 段里的 name 与 email 键，
// 限制读取上限为 64 KiB，不解析任何其他段或 include 指令。
func parseGitUserSection(path string) (name, email string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil || len(raw) == 0 {
		return "", ""
	}

	inUser := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			end := strings.IndexByte(line, ']')
			if end > 1 {
				sec := strings.TrimSpace(line[1:end])
				inUser = strings.EqualFold(sec, "user")
			} else {
				inUser = false
			}
			continue
		}
		if !inUser {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := sanitizeGitConfigValue(line[eq+1:])
		if val == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "name":
			name = val
		case "email":
			email = val
		}
	}
	return name, email
}

func sanitizeGitConfigValue(raw string) string {
	// 去除双引号外部的行内注释（# 或 ;）
	inQuote := false
	escaped := false
	cut := len(raw)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (ch == '#' || ch == ';') {
			cut = i
			break
		}
	}
	s := strings.TrimSpace(raw[:cut])
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
		s = strings.ReplaceAll(s, `\"`, `"`)
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return ""
	}
	return s
}

