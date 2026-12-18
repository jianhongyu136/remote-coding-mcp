package command

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
)

const (
	defaultMaxCompletedJobs = 64
	defaultCompletedJobTTL  = 15 * time.Minute
	maxStatusWaitSec        = 30
	cancelWaitTimeout       = 6 * time.Second
)

// JobStatusRequest 描述轮询后台命令状态的请求参数。
type JobStatusRequest struct {
	JobID   string `json:"job_id"`
	WaitSec int    `json:"wait_sec,omitempty"`
}

// JobStatusResponse 描述后台命令的当前状态；运行中仅返回状态与字节统计，终态后一次性返回完整脱敏输出。
type JobStatusResponse struct {
	JobID           string    `json:"job_id"`
	Status          JobStatus `json:"status"`
	Workspace       string    `json:"workspace"`
	Command         string    `json:"command"`
	CWD             string    `json:"cwd"`
	ExitCode        *int      `json:"exit_code,omitempty"`
	DurationMS      int64     `json:"duration_ms"`
	OutputOmitted   bool      `json:"output_omitted"`
	OutputBytesRead int       `json:"output_bytes_read,omitempty"`
	Stdout          string    `json:"stdout,omitempty"`
	Stderr          string    `json:"stderr,omitempty"`
	ErrorCode       string    `json:"error_code,omitempty"`
	ErrorMessage    string    `json:"error_message,omitempty"`
}

// CancelJobResponse 描述取消后台命令的结果。
type CancelJobResponse struct {
	JobID      string    `json:"job_id"`
	Status     JobStatus `json:"status"`
	Cancelled  bool      `json:"cancelled"`
	Workspace  string    `json:"workspace"`
	Command    string    `json:"command"`
	DurationMS int64     `json:"duration_ms"`
}

type commandJob struct {
	id             string
	ownerPrincipal string
	ownerClientRef string
	workspaceID    string
	command        string
	cwd            string
	startedAt      time.Time
	finishedAt     time.Time

	status          JobStatus
	result          Result
	finalErr        error
	finalDLPSummary dlp.Summary

	collector *outputCollector
	cancel    context.CancelFunc
	doneCh    chan struct{}
}

func (j *commandJob) ownedBy(caller Caller) bool {
	if j == nil {
		return false
	}
	if caller.Principal != j.ownerPrincipal {
		return false
	}
	if j.ownerClientRef != "" && caller.ClientRef != j.ownerClientRef {
		return false
	}
	return true
}

func (e *Executor) authorizeJobRequest(caller Caller, rawJobID string) (string, *Error) {
	if err := e.policy.CheckCallerAuthorization(caller); err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return "", ce
		}
		return "", &Error{Code: CodeInsufficientScope, Message: err.Error()}
	}
	jobID := strings.TrimSpace(rawJobID)
	if jobID == "" {
		return "", &Error{Code: CodeInvalidParams, Message: "job_id is required"}
	}
	return jobID, nil
}

// pruneCompletedJobsLocked 按 TTL 与最大保留数清理已结束的后台任务（调用方须持有 e.mu）。
func (e *Executor) pruneCompletedJobsLocked(now time.Time) {
	if len(e.jobs) == 0 {
		return
	}
	ttl := e.completedJobTTL
	if ttl <= 0 {
		ttl = defaultCompletedJobTTL
	}
	maxKeep := e.maxCompletedJobs
	if maxKeep <= 0 {
		maxKeep = defaultMaxCompletedJobs
	}

	type finishedEntry struct {
		id         string
		finishedAt time.Time
	}
	var finished []finishedEntry
	for id, j := range e.jobs {
		if j.status == JobStatusRunning {
			continue
		}
		if !j.finishedAt.IsZero() && now.Sub(j.finishedAt) > ttl {
			delete(e.jobs, id)
			continue
		}
		finished = append(finished, finishedEntry{id: id, finishedAt: j.finishedAt})
	}
	if len(finished) <= maxKeep {
		return
	}
	sort.Slice(finished, func(i, j int) bool {
		return finished[i].finishedAt.Before(finished[j].finishedAt)
	})
	toDrop := len(finished) - maxKeep
	for i := 0; i < toDrop; i++ {
		delete(e.jobs, finished[i].id)
	}
}

// GetJobStatus 查询指定后台命令任务的当前状态；运行中仅返回状态与字节统计，终态后一次性返回完整脱敏输出。
func (e *Executor) GetJobStatus(ctx context.Context, caller Caller, req JobStatusRequest) (JobStatusResponse, error) {
	start := time.Now()
	auditEv := audit.Event{
		RequestID:  caller.RequestID,
		SessionID:  caller.SessionID,
		ClientRef:  caller.ClientRef,
		Transport:  caller.Transport,
		ClientAddr: caller.ClientAddr,
		Tool:       "command_status",
		Source:     "builtin",
	}
	record := func(outcome audit.Outcome, denyReason string, dlpSum dlp.Summary, omitted bool) {
		auditEv.Outcome = outcome
		auditEv.DenyReason = denyReason
		auditEv.DLPTriggered = dlpSum.Triggered
		auditEv.DLPRules = dlpSum.Rules
		auditEv.DLPMatchCount = dlpSum.MatchCount
		auditEv.OutputOmitted = omitted
		auditEv.DurationMS = time.Since(start).Milliseconds()
		if e.audit != nil {
			e.audit.Record(auditEv)
		}
	}

	jobID, authErr := e.authorizeJobRequest(caller, req.JobID)
	if authErr != nil {
		record(audit.OutcomeDenied, authErr.Code, dlp.Summary{}, false)
		return JobStatusResponse{}, authErr
	}
	if req.WaitSec < 0 {
		record(audit.OutcomeDenied, CodeInvalidParams, dlp.Summary{}, false)
		return JobStatusResponse{}, &Error{Code: CodeInvalidParams, Message: "wait_sec must be a non-negative integer"}
	}

	e.mu.Lock()
	e.pruneCompletedJobsLocked(time.Now())
	job, ok := e.jobs[jobID]
	if !ok || !job.ownedBy(caller) {
		e.mu.Unlock()
		record(audit.OutcomeError, CodeJobNotFound, dlp.Summary{}, false)
		return JobStatusResponse{}, &Error{Code: CodeJobNotFound, Message: "command job not found or expired"}
	}
	running := job.status == JobStatusRunning
	doneCh := job.doneCh
	auditEv.WorkspaceID = job.workspaceID
	auditEv.Command = job.command
	auditEv.TargetPath = job.cwd
	e.mu.Unlock()

	if running && req.WaitSec > 0 {
		waitSec := req.WaitSec
		if waitSec > maxStatusWaitSec {
			waitSec = maxStatusWaitSec
		}
		timer := time.NewTimer(time.Duration(waitSec) * time.Second)
		select {
		case <-doneCh:
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			record(audit.OutcomeCancelled, "ERR_CANCELLED", dlp.Summary{}, false)
			return JobStatusResponse{}, context.Canceled
		}
		timer.Stop()
	}

	e.mu.Lock()
	job, ok = e.jobs[jobID]
	if !ok || !job.ownedBy(caller) {
		e.mu.Unlock()
		record(audit.OutcomeError, CodeJobNotFound, dlp.Summary{}, false)
		return JobStatusResponse{}, &Error{Code: CodeJobNotFound, Message: "command job not found or expired"}
	}

	if job.status == JobStatusRunning {
		collector := job.collector
		resp := JobStatusResponse{
			JobID:      job.id,
			Status:     JobStatusRunning,
			Workspace:  job.workspaceID,
			Command:    job.command,
			CWD:        job.cwd,
			DurationMS: time.Since(job.startedAt).Milliseconds(),
		}
		e.mu.Unlock()

		// 运行期遵循 docs/07 第 6 节：不推送片段，仅回报状态与已读字节计数
		bytesRead, omitted := collector.stats()
		resp.OutputOmitted = omitted
		resp.OutputBytesRead = bytesRead
		record(audit.OutcomeAllowed, "", dlp.Summary{}, resp.OutputOmitted)
		return resp, nil
	}

	res := job.result
	status := job.status
	dlpSum := job.finalDLPSummary
	e.mu.Unlock()

	resp := JobStatusResponse{
		JobID:         jobID,
		Status:        status,
		Workspace:     res.Workspace,
		Command:       res.Command,
		CWD:           res.CWD,
		ExitCode:      res.ExitCode,
		DurationMS:    res.DurationMS,
		OutputOmitted: res.OutputOmitted,
		ErrorCode:     res.ErrorCode,
		ErrorMessage:  res.ErrorMessage,
	}
	if !res.OutputOmitted {
		resp.Stdout = res.Stdout
		resp.Stderr = res.Stderr
	}
	record(audit.OutcomeAllowed, "", dlpSum, resp.OutputOmitted)
	return resp, nil
}

// CancelJob 终止指定运行中的后台命令并回收其进程树。
func (e *Executor) CancelJob(ctx context.Context, caller Caller, jobID string) (CancelJobResponse, error) {
	start := time.Now()
	auditEv := audit.Event{
		RequestID:  caller.RequestID,
		SessionID:  caller.SessionID,
		ClientRef:  caller.ClientRef,
		Transport:  caller.Transport,
		ClientAddr: caller.ClientAddr,
		Tool:       "cancel_command",
		Source:     "builtin",
	}
	record := func(outcome audit.Outcome, denyReason string) {
		auditEv.Outcome = outcome
		auditEv.DenyReason = denyReason
		auditEv.DurationMS = time.Since(start).Milliseconds()
		if e.audit != nil {
			e.audit.Record(auditEv)
		}
	}

	jobID, authErr := e.authorizeJobRequest(caller, jobID)
	if authErr != nil {
		record(audit.OutcomeDenied, authErr.Code)
		return CancelJobResponse{}, authErr
	}

	e.mu.Lock()
	e.pruneCompletedJobsLocked(time.Now())
	job, ok := e.jobs[jobID]
	if !ok || !job.ownedBy(caller) {
		e.mu.Unlock()
		record(audit.OutcomeError, CodeJobNotFound)
		return CancelJobResponse{}, &Error{Code: CodeJobNotFound, Message: "command job not found or expired"}
	}
	auditEv.WorkspaceID = job.workspaceID
	auditEv.Command = job.command
	auditEv.TargetPath = job.cwd

	if job.status != JobStatusRunning {
		resp := CancelJobResponse{
			JobID:      job.id,
			Status:     job.status,
			Cancelled:  false,
			Workspace:  job.workspaceID,
			Command:    job.command,
			DurationMS: job.result.DurationMS,
		}
		e.mu.Unlock()
		record(audit.OutcomeAllowed, "")
		return resp, nil
	}

	cancelFn := job.cancel
	doneCh := job.doneCh
	e.mu.Unlock()

	cancelFn()

	cancelledWait := false
	timer := time.NewTimer(cancelWaitTimeout)
	select {
	case <-doneCh:
	case <-timer.C:
	case <-ctx.Done():
		cancelledWait = true
	}
	timer.Stop()
	if cancelledWait {
		record(audit.OutcomeCancelled, "ERR_CANCELLED")
		return CancelJobResponse{}, context.Canceled
	}

	e.mu.Lock()
	status := job.status
	durationMS := job.result.DurationMS
	if status == JobStatusRunning {
		durationMS = time.Since(job.startedAt).Milliseconds()
	}
	resp := CancelJobResponse{
		JobID:      job.id,
		Status:     status,
		Cancelled:  status == JobStatusCancelled,
		Workspace:  job.workspaceID,
		Command:    job.command,
		DurationMS: durationMS,
	}
	e.mu.Unlock()

	record(audit.OutcomeAllowed, "")
	return resp, nil
}
