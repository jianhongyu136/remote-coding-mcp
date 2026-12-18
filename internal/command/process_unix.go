//go:build !windows

package command

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	terminateGracePeriod = 2 * time.Second
	killConfirmTimeout   = 3 * time.Second
	pipeDrainTimeout     = 2 * time.Second
)

func buildCleanEnv(spec processSpec) []string {
	homeDir := filepath.Join(spec.SandboxTempDir, "home")
	tmpDir := filepath.Join(spec.SandboxTempDir, "tmp")
	cacheDir := filepath.Join(spec.SandboxTempDir, "cache")
	_ = os.MkdirAll(homeDir, 0o700)
	_ = os.MkdirAll(tmpDir, 0o700)
	_ = os.MkdirAll(cacheDir, 0o700)

	pathDirs := make([]string, 0, len(spec.ToolDirs)+len(spec.WorkspaceBinDirs))
	pathDirs = append(pathDirs, spec.ToolDirs...)
	pathDirs = append(pathDirs, spec.WorkspaceBinDirs...)

	env := []string{
		"PATH=" + strings.Join(pathDirs, string(os.PathListSeparator)),
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
		"XDG_CACHE_HOME=" + cacheDir,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"NO_COLOR=1",
	}
	goEnv, _ := resolveGoToolchainEnv(cacheDir)
	env = append(env, goEnv...)
	env = append(env, resolveGitAuthorEnv(spec)...)
	return env
}

func runProcess(ctx context.Context, spec processSpec, collector *outputCollector) processRunOutcome {
	cmd := exec.Command(spec.ExecPath, spec.Args...)
	cmd.Dir = spec.Dir
	cmd.Env = buildCleanEnv(spec)
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return processRunOutcome{StartErr: err}
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return processRunOutcome{StartErr: err}
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return processRunOutcome{StartErr: err}
	}

	// 父进程立即关闭写端，避免子进程退出后读端无法收到 EOF，同时规避 cmd.Wait 与 StdoutPipe 并发关闭竞态
	_ = stdoutW.Close()
	_ = stderrW.Close()
	defer stdoutR.Close()
	defer stderrR.Close()

	pgid := cmd.Process.Pid

	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() {
		defer pipeWG.Done()
		collector.drain(stdoutR, false)
	}()
	go func() {
		defer pipeWG.Done()
		collector.drain(stderrR, true)
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var outcome processRunOutcome
	var waitErr error
	var waited bool

	select {
	case waitErr = <-waitCh:
		waited = true
		// 正常退出后仍向进程组发 SIGKILL，回收可能滞留的同组后代进程
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			outcome.TimedOut = true
		} else {
			outcome.Cancelled = true
		}
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		select {
		case waitErr = <-waitCh:
			waited = true
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		case <-time.After(terminateGracePeriod):
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			select {
			case waitErr = <-waitCh:
				waited = true
			case <-time.After(killConfirmTimeout):
				outcome.CleanupFailed = true
			}
		}
	}

	// 有界等待输出管道关闭，防止脱离进程组的孙进程长期占用 fd 导致卡死
	pipeDone := make(chan struct{})
	go func() {
		pipeWG.Wait()
		close(pipeDone)
	}()
	select {
	case <-pipeDone:
	case <-time.After(pipeDrainTimeout):
		outcome.PipeWaitTimeout = true
	}

	if waited {
		if waitErr == nil {
			code := 0
			outcome.ExitCode = &code
		} else {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				code := ee.ExitCode()
				outcome.ExitCode = &code
			}
		}
	}

	return outcome
}
