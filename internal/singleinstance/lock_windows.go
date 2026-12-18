//go:build windows

package singleinstance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeBufferSize          = 512
	pipeRejectRemoteClients = 0x00000008 // PIPE_REJECT_REMOTE_CLIENTS
	pipeIOTimeout           = 500 * time.Millisecond
	pipeDrainTimeout        = 100 * time.Millisecond
	asfwAny                 = ^uintptr(0) // ASFW_ANY (-1)
	activateRetryMax        = 10
	activateRetryWait       = 35 * time.Millisecond
)

var (
	errPipeTimeout = errors.New("named pipe I/O timeout")
	errPipeStopped = errors.New("named pipe stopped")

	modUser32                    = windows.NewLazySystemDLL("user32.dll")
	procAllowSetForegroundWindow = modUser32.NewProc("AllowSetForegroundWindow")

	modKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procWaitNamedPipe        = modKernel32.NewProc("WaitNamedPipeW")
	procProcessIdToSessionId = modKernel32.NewProc("ProcessIdToSessionId")
)

type platformLock struct {
	mutexHandle windows.Handle
	pipeName    string
	hasPipe     bool
	stopEvent   windows.Handle
	closed      atomic.Bool
	done        chan struct{}
}

func currentSessionID() uint32 {
	var sessionID uint32
	_, _, _ = procProcessIdToSessionId.Call(
		uintptr(windows.GetCurrentProcessId()),
		uintptr(unsafe.Pointer(&sessionID)),
	)
	return sessionID
}

func currentUserScopeHash() string {
	id := ""
	if token, err := windows.OpenCurrentProcessToken(); err == nil {
		if tu, err := token.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
			id = tu.User.Sid.String()
		}
		_ = token.Close()
	}
	if id == "" {
		id = strings.ToLower(strings.TrimSpace(os.Getenv("USERNAME")))
	}
	if id == "" {
		id = "default"
	}
	sum := sha256.Sum256([]byte("rcm-win-user:" + id))
	return hex.EncodeToString(sum[:6])
}

func windowsMutexName(scopeHash string) string {
	return "Local\\remote-coding-mcp-" + scopeHash
}

func windowsPipeName(scopeHash string) string {
	// 管道位于全局命名空间，纳入 Session ID 与 User SID 以与 Local\ 互斥量作用域保持对齐。
	return fmt.Sprintf(`\\.\pipe\remote-coding-mcp-s%d-%s-%s`, currentSessionID(), currentUserScopeHash(), scopeHash)
}

func createActivationPipe(pipeName string) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateNamedPipe(
		namePtr,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|pipeRejectRemoteClients,
		windows.PIPE_UNLIMITED_INSTANCES,
		pipeBufferSize,
		pipeBufferSize,
		0,
		nil,
	)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return h, nil
}

func platformAcquire(scopeHash string, enableActivation bool, onActivate func()) (*platformLock, error) {
	mutexName, err := windows.UTF16PtrFromString(windowsMutexName(scopeHash))
	if err != nil {
		return nil, err
	}
	hMutex, err := windows.CreateMutex(nil, false, mutexName)
	if err != nil {
		// 提权实例已创建同名 Local\ 互斥量时，普通权限进程会收到 ERROR_ACCESS_DENIED，
		// 同样视为已有实例运行，避免 fail-open 静默双开。
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if hMutex != 0 {
				_ = windows.CloseHandle(hMutex)
			}
			return nil, ErrAlreadyRunning
		}
		if hMutex != 0 {
			_ = windows.CloseHandle(hMutex)
		}
		return nil, fmt.Errorf("create mutex: %w", err)
	}

	pl := &platformLock{
		mutexHandle: hMutex,
		pipeName:    windowsPipeName(scopeHash),
	}

	if !enableActivation {
		return pl, nil
	}

	stopEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return pl, nil
	}

	firstPipe, err := createActivationPipe(pl.pipeName)
	if err != nil {
		_ = windows.CloseHandle(stopEvent)
		// 即使命名管道创建失败，也保留已获得的互斥锁并允许主实例正常运行。
		return pl, nil
	}
	pl.hasPipe = true
	pl.stopEvent = stopEvent
	pl.done = make(chan struct{})

	go pl.serveActivationPipe(firstPipe, stopEvent, onActivate)
	return pl, nil
}

func waitOverlapped(h windows.Handle, ov *windows.Overlapped, ioEvent windows.Handle, stopEvent windows.Handle, timeoutMs uint32) (uint32, error) {
	var waitRes uint32
	var waitErr error
	if stopEvent != 0 {
		waitRes, waitErr = windows.WaitForMultipleObjects([]windows.Handle{ioEvent, stopEvent}, false, timeoutMs)
	} else {
		waitRes, waitErr = windows.WaitForSingleObject(ioEvent, timeoutMs)
	}

	if waitErr == nil && waitRes == windows.WAIT_OBJECT_0 {
		var transferred uint32
		if err := windows.GetOverlappedResult(h, ov, &transferred, true); err != nil {
			return 0, err
		}
		return transferred, nil
	}

	// 取消未完成的异步 I/O 并等待内核完成释放，确保调用方栈上的 Overlapped 与缓冲区安全。
	_ = windows.CancelIoEx(h, ov)
	var drained uint32
	_ = windows.GetOverlappedResult(h, ov, &drained, true)

	if stopEvent != 0 && waitRes == windows.WAIT_OBJECT_0+1 {
		return 0, errPipeStopped
	}
	if waitRes == uint32(windows.WAIT_TIMEOUT) {
		return 0, errPipeTimeout
	}
	if waitErr != nil {
		return 0, waitErr
	}
	return 0, errPipeTimeout
}

func connectPipeOverlapped(hPipe windows.Handle, stopEvent windows.Handle) error {
	ioEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(ioEvent) }()

	ov := windows.Overlapped{HEvent: ioEvent}
	err = windows.ConnectNamedPipe(hPipe, &ov)
	if err == nil || errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	_, err = waitOverlapped(hPipe, &ov, ioEvent, stopEvent, windows.INFINITE)
	return err
}

func readFileOverlapped(h windows.Handle, buf []byte, timeout time.Duration, stopEvent windows.Handle) (uint32, error) {
	ioEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ioEvent) }()

	ov := windows.Overlapped{HEvent: ioEvent}
	var n uint32
	err = windows.ReadFile(h, buf, &n, &ov)
	if err == nil {
		return n, nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return waitOverlapped(h, &ov, ioEvent, stopEvent, uint32(timeout.Milliseconds()))
}

func writeFileOverlapped(h windows.Handle, data []byte, timeout time.Duration, stopEvent windows.Handle) (uint32, error) {
	ioEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ioEvent) }()

	ov := windows.Overlapped{HEvent: ioEvent}
	var n uint32
	err = windows.WriteFile(h, data, &n, &ov)
	if err == nil {
		return n, nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return waitOverlapped(h, &ov, ioEvent, stopEvent, uint32(timeout.Milliseconds()))
}

func (pl *platformLock) sleepOrStop(stopEvent windows.Handle, d time.Duration) bool {
	if pl.closed.Load() {
		return true
	}
	if stopEvent != 0 {
		res, err := windows.WaitForSingleObject(stopEvent, uint32(d.Milliseconds()))
		return err == nil && res == windows.WAIT_OBJECT_0
	}
	time.Sleep(d)
	return pl.closed.Load()
}

func (pl *platformLock) serveActivationPipe(hPipe windows.Handle, stopEvent windows.Handle, onActivate func()) {
	defer func() {
		// stopEvent 所有权归属于监听协程，确保即使 Close() 等待超时也不会发生句柄 Use-After-Close 或数据竞争
		if stopEvent != 0 {
			_ = windows.CloseHandle(stopEvent)
		}
		close(pl.done)
	}()

	for {
		err := connectPipeOverlapped(hPipe, stopEvent)
		if err != nil {
			_ = windows.CloseHandle(hPipe)
			if pl.closed.Load() || errors.Is(err, errPipeStopped) {
				return
			}
			if pl.sleepOrStop(stopEvent, 50*time.Millisecond) {
				return
			}
			nextPipe, createErr := createActivationPipe(pl.pipeName)
			if createErr != nil {
				return
			}
			hPipe = nextPipe
			continue
		}

		if pl.closed.Load() {
			_ = windows.DisconnectNamedPipe(hPipe)
			_ = windows.CloseHandle(hPipe)
			return
		}

		var buf [64]byte
		n, readErr := readFileOverlapped(hPipe, buf[:], pipeIOTimeout, stopEvent)
		if readErr == nil && n > 0 && bytes.HasPrefix(bytes.TrimSpace(buf[:n]), []byte("ACTIVATE")) {
			_, writeErr := writeFileOverlapped(hPipe, []byte(activateResponse), pipeIOTimeout, stopEvent)
			if writeErr == nil {
				// 等待客户端读取 OK 并关闭连接（受短超时保护，避免 FlushFileBuffers 永久阻塞）。
				var drain [1]byte
				_, _ = readFileOverlapped(hPipe, drain[:], pipeDrainTimeout, stopEvent)
			}
			_ = windows.DisconnectNamedPipe(hPipe)
			_ = windows.CloseHandle(hPipe)
			if onActivate != nil && !pl.closed.Load() {
				go onActivate()
			}
		} else {
			_ = windows.DisconnectNamedPipe(hPipe)
			_ = windows.CloseHandle(hPipe)
		}

		if pl.closed.Load() {
			return
		}
		nextPipe, createErr := createActivationPipe(pl.pipeName)
		if createErr != nil {
			return
		}
		hPipe = nextPipe
	}
}

func (pl *platformLock) Close() error {
	pl.closed.Store(true)

	if pl.stopEvent != 0 {
		_ = windows.SetEvent(pl.stopEvent)
	}

	if pl.hasPipe && pl.done != nil {
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-pl.done:
		case <-timer.C:
		}
		timer.Stop()
	} else if pl.stopEvent != 0 {
		h := pl.stopEvent
		pl.stopEvent = 0
		_ = windows.CloseHandle(h)
	}

	if pl.mutexHandle != 0 {
		h := pl.mutexHandle
		pl.mutexHandle = 0
		return windows.CloseHandle(h)
	}
	return nil
}

func waitNamedPipe(pipeName string, timeoutMs uint32) {
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return
	}
	_, _, _ = procWaitNamedPipe.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(timeoutMs))
}

func platformSignalActivate(scopeHash string) bool {
	// 允许目标已有实例接管前台焦点，避免 Windows 前台锁阻止 SetForegroundWindow。
	_, _, _ = procAllowSetForegroundWindow.Call(asfwAny)

	pipeName := windowsPipeName(scopeHash)
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return false
	}

	for attempt := 0; attempt < activateRetryMax; attempt++ {
		h, err := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED,
			0,
		)
		if err != nil {
			if errors.Is(err, windows.ERROR_PIPE_BUSY) {
				waitNamedPipe(pipeName, 100)
				continue
			}
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && attempt+1 < activateRetryMax {
				time.Sleep(activateRetryWait)
				continue
			}
			return false
		}

		_, writeErr := writeFileOverlapped(h, []byte(activateCommand), pipeIOTimeout, 0)
		var resp [32]byte
		var readN uint32
		var readErr error
		if writeErr == nil {
			readN, readErr = readFileOverlapped(h, resp[:], pipeIOTimeout, 0)
		}
		_ = windows.CloseHandle(h)
		if writeErr == nil && readErr == nil && bytes.HasPrefix(bytes.TrimSpace(resp[:readN]), []byte("OK")) {
			return true
		}
		return false
	}
	return false
}
