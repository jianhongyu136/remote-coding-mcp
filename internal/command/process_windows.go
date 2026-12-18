//go:build windows

package command

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	killConfirmTimeout = 3 * time.Second
	pipeDrainTimeout   = 2 * time.Second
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
		"USERPROFILE=" + homeDir,
		"TEMP=" + tmpDir,
		"TMP=" + tmpDir,
		"LOCALAPPDATA=" + cacheDir,
		"APPDATA=" + cacheDir,
		"NO_COLOR=1",
	}
	goEnv, _ := resolveGoToolchainEnv(cacheDir)
	env = append(env, goEnv...)
	env = append(env, resolveGitAuthorEnv(spec)...)
	for _, key := range []string{"SystemRoot", "SystemDrive", "WINDIR"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

func buildUTF16EnvBlock(env []string) *uint16 {
	// Win32 CREATE_UNICODE_ENVIRONMENT 要求环境变量块按名称不区分大小写排序，后出现同名键覆盖前者
	type envEntry struct {
		upperKey string
		kv       string
	}
	dedup := make(map[string]int, len(env))
	entries := make([]envEntry, 0, len(env))
	for _, kv := range env {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		uk := strings.ToUpper(kv[:eq])
		if idx, exists := dedup[uk]; exists {
			entries[idx].kv = kv
		} else {
			dedup[uk] = len(entries)
			entries = append(entries, envEntry{upperKey: uk, kv: kv})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].upperKey < entries[j].upperKey
	})
	var buf []uint16
	for _, e := range entries {
		buf = append(buf, utf16.Encode([]rune(e.kv))...)
		buf = append(buf, 0)
	}
	buf = append(buf, 0)
	return &buf[0]
}

func buildWindowsCmdLine(execPath string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, syscall.EscapeArg(execPath))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func resolveSystemCmdExe() (string, error) {
	for _, envKey := range []string{"SystemRoot", "WINDIR"} {
		root := strings.TrimSpace(os.Getenv(envKey))
		if root == "" {
			continue
		}
		cand := filepath.Join(root, "System32", "cmd.exe")
		rp, err := filepath.EvalSymlinks(cand)
		if err != nil {
			continue
		}
		rp = filepath.Clean(rp)
		info, err := os.Stat(rp)
		if err == nil && !info.IsDir() && info.Mode().IsRegular() {
			return rp, nil
		}
	}
	return "", errors.New("system cmd.exe not found in SystemRoot/System32")
}

// buildWindowsBatchCmdLine 构造受控的 `cmd.exe /d /s /c ""batchPath" arg1 ..."` 命令行。
// 调用前已通过 hasBatchWrapperPathUnsafeChars 与 validateBatchWrapperArgs 彻底排除了 cmd.exe 元字符。
func buildWindowsBatchCmdLine(cmdExe, batchPath string, args []string) string {
	inner := make([]string, 0, len(args)+1)
	inner = append(inner, `"`+batchPath+`"`)
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t,=") {
			escaped := syscall.EscapeArg(a)
			if !strings.HasPrefix(escaped, `"`) {
				// syscall.EscapeArg 仅对含空白/引号参数加双引号；cmd.exe 还将未加引号的 ',' 和 '=' 当作分隔符，
				// 手动补全双引号并倍增末尾反斜杠，避免关闭引号被下游 CommandLineToArgvW 误解析为转义引号。
				trailingBS := 0
				for i := len(escaped) - 1; i >= 0 && escaped[i] == '\\'; i-- {
					trailingBS++
				}
				escaped = `"` + escaped + strings.Repeat(`\`, trailingBS) + `"`
			}
			inner = append(inner, escaped)
		} else {
			inner = append(inner, a)
		}
	}
	return syscall.EscapeArg(cmdExe) + ` /d /s /c "` + strings.Join(inner, " ") + `"`
}

func runProcess(ctx context.Context, spec processSpec, collector *outputCollector) processRunOutcome {
	// 1. 先创建独立 Job Object 并设置 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE；失败则禁止启动
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return processRunOutcome{StartErr: fmt.Errorf("create job object: %w", err)}
	}
	defer windows.CloseHandle(job)

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		return processRunOutcome{StartErr: fmt.Errorf("configure job object: %w", err)}
	}

	// 2. 创建可继承的 stdout/stderr 管道与 NUL stdin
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
	writeEndsOwned := true
	defer func() {
		if writeEndsOwned {
			_ = stdoutW.Close()
			_ = stderrW.Close()
		}
		_ = stdoutR.Close()
		_ = stderrR.Close()
	}()

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return processRunOutcome{StartErr: err}
	}
	defer devNull.Close()

	_ = windows.SetHandleInformation(windows.Handle(stdoutW.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	_ = windows.SetHandleInformation(windows.Handle(stderrW.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	_ = windows.SetHandleInformation(windows.Handle(devNull.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	_ = windows.SetHandleInformation(windows.Handle(stdoutR.Fd()), windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(windows.Handle(stderrR.Fd()), windows.HANDLE_FLAG_INHERIT, 0)

	launchApp := spec.ExecPath
	launchCmdLine := buildWindowsCmdLine(spec.ExecPath, spec.Args)
	if spec.IsBatchWrapper {
		if hasBatchWrapperPathUnsafeChars(spec.ExecPath) {
			return processRunOutcome{StartErr: errors.New("batch wrapper path contains forbidden cmd.exe metacharacter")}
		}
		if err := validateBatchWrapperArgs(spec.Args); err != nil {
			return processRunOutcome{StartErr: err}
		}
		cmdExe, err := resolveSystemCmdExe()
		if err != nil {
			return processRunOutcome{StartErr: err}
		}
		launchApp = cmdExe
		launchCmdLine = buildWindowsBatchCmdLine(cmdExe, spec.ExecPath, spec.Args)
	}

	appPtr, err := windows.UTF16PtrFromString(launchApp)
	if err != nil {
		return processRunOutcome{StartErr: err}
	}
	cmdLinePtr, err := windows.UTF16PtrFromString(launchCmdLine)
	if err != nil {
		return processRunOutcome{StartErr: err}
	}
	dirPtr, err := windows.UTF16PtrFromString(spec.Dir)
	if err != nil {
		return processRunOutcome{StartErr: err}
	}

	// 仅显式将这 3 个标准句柄传入 PROC_THREAD_ATTRIBUTE_HANDLE_LIST，防止并发执行时继承其他命令管道或服务句柄
	inheritList := []windows.Handle{
		windows.Handle(devNull.Fd()),
		windows.Handle(stdoutW.Fd()),
		windows.Handle(stderrW.Fd()),
	}
	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return processRunOutcome{StartErr: fmt.Errorf("create proc thread attribute list: %w", err)}
	}
	defer attrList.Delete()
	if err := attrList.Update(
		windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&inheritList[0]),
		uintptr(len(inheritList))*unsafe.Sizeof(inheritList[0]),
	); err != nil {
		return processRunOutcome{StartErr: fmt.Errorf("update handle list attribute: %w", err)}
	}

	var si windows.StartupInfoEx
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(si))
	si.StartupInfo.Flags = windows.STARTF_USESTDHANDLES
	si.StartupInfo.StdInput = inheritList[0]
	si.StartupInfo.StdOutput = inheritList[1]
	si.StartupInfo.StdErr = inheritList[2]
	si.ProcThreadAttributeList = attrList.List()

	var pi windows.ProcessInformation
	envBlock := buildUTF16EnvBlock(buildCleanEnv(spec))

	// 3. 以 CREATE_SUSPENDED + EXTENDED_STARTUPINFO_PRESENT 创建进程，确保在执行首条指令前绑定至 Job Object 且仅继承白名单句柄
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	createErr := windows.CreateProcess(appPtr, cmdLinePtr, nil, nil, true, flags, envBlock, dirPtr, &si.StartupInfo, &pi)
	runtime.KeepAlive(inheritList)
	runtime.KeepAlive(envBlock)
	if createErr != nil {
		return processRunOutcome{StartErr: createErr}
	}

	// 父进程立即关闭子进程写端
	writeEndsOwned = false
	_ = stdoutW.Close()
	_ = stderrW.Close()

	// 将 pi.Process 句柄生命周期绑定到等待协程退出后关闭，避免超时返回时提前 CloseHandle 引发句柄竞态
	var closeProcessOnce sync.Once
	closeProcessHandle := func() {
		closeProcessOnce.Do(func() {
			_ = windows.CloseHandle(pi.Process)
		})
	}
	defer closeProcessHandle()

	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		return processRunOutcome{StartErr: fmt.Errorf("assign process to job object: %w", err)}
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(pi.Thread)
		return processRunOutcome{StartErr: fmt.Errorf("resume process thread: %w", err)}
	}
	_ = windows.CloseHandle(pi.Thread)

	// 4. 并发排空两路输出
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

	abortEv, evErr := windows.CreateEvent(nil, 1, 0, nil)
	if evErr == nil {
		defer windows.CloseHandle(abortEv)
	}

	waitCh := make(chan error, 1)
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		if evErr == nil {
			handles := []windows.Handle{pi.Process, abortEv}
			event, werr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if werr != nil {
				waitCh <- werr
				return
			}
			if event == windows.WAIT_OBJECT_0 {
				waitCh <- nil
				return
			}
			waitCh <- errors.New("wait aborted")
			return
		}
		event, werr := windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		if werr != nil {
			waitCh <- werr
			return
		}
		if event != windows.WAIT_OBJECT_0 {
			waitCh <- fmt.Errorf("unexpected wait status %d", event)
			return
		}
		waitCh <- nil
	}()
	defer func() {
		if evErr == nil {
			_ = windows.SetEvent(abortEv)
			<-waitDone
		}
		closeProcessHandle()
	}()

	var outcome processRunOutcome
	var waited bool

	select {
	case werr := <-waitCh:
		waited = werr == nil
		if terr := windows.TerminateJobObject(job, 1); terr != nil {
			// 若 Job 已全部退出则忽略
			_ = terr
		}
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			outcome.TimedOut = true
		} else {
			outcome.Cancelled = true
		}
		_ = windows.TerminateJobObject(job, 1)
		select {
		case werr := <-waitCh:
			waited = werr == nil
			if !waited {
				outcome.CleanupFailed = true
			}
		case <-time.After(killConfirmTimeout):
			outcome.CleanupFailed = true
		}
	}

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
		var exitCode uint32
		if err := windows.GetExitCodeProcess(pi.Process, &exitCode); err == nil {
			c := int(exitCode)
			outcome.ExitCode = &c
		}
	}

	return outcome
}
