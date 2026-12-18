//go:build windows

package gui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
)

var (
	modUser32                    = windows.NewLazySystemDLL("user32.dll")
	modShell32                   = windows.NewLazySystemDLL("shell32.dll")
	procGetForegroundWindow      = modUser32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcessId = modUser32.NewProc("GetWindowThreadProcessId")
	procEnumWindows              = modUser32.NewProc("EnumWindows")
	procIsWindowVisible          = modUser32.NewProc("IsWindowVisible")
	procIsIconic                 = modUser32.NewProc("IsIconic")
	procGetWindow                = modUser32.NewProc("GetWindow")
	procGetWindowLongW           = modUser32.NewProc("GetWindowLongW")
	procShowWindow               = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow      = modUser32.NewProc("SetForegroundWindow")
	procMessageBoxW              = modUser32.NewProc("MessageBoxW")
	procFlashWindowEx            = modUser32.NewProc("FlashWindowEx")
	procLoadIconW                = modUser32.NewProc("LoadIconW")
	procShellNotifyIconW         = modShell32.NewProc("Shell_NotifyIconW")

	toastUIDSeq atomic.Uint32
)

const (
	flashwAll       = 0x00000003
	flashwTimerNoFG = 0x0000000C

	swRestore      = 9
	gwOwner        = 4
	gwlExStyle     = ^uintptr(19) // GWL_EXSTYLE (-20)
	wsExToolWindow = 0x00000080

	mbOK              = 0x00000000
	mbIconError       = 0x00000010
	mbIconInformation = 0x00000040
	mbSetForeground   = 0x00010000

	nimAdd    = 0x00000000
	nimDelete = 0x00000002

	nifIcon = 0x00000002
	nifTip  = 0x00000004
	nifInfo = 0x00000010

	niifInfo       = 0x00000001
	idiInformation = 32516
)

type flashWInfo struct {
	cbSize    uint32
	hwnd      uintptr
	dwFlags   uint32
	uCount    uint32
	dwTimeout uint32
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

func copyUTF16(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	encoded := utf16.Encode([]rune(s))
	maxLen := len(dst) - 1
	if len(encoded) > maxLen {
		encoded = encoded[:maxLen]
	}
	copy(dst, encoded)
	dst[len(encoded)] = 0
}

func isCurrentProcessForeground() bool {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return false
	}
	var pid uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	return pid == uint32(os.Getpid())
}

var (
	enumOwnWindowMu sync.Mutex
	enumOwnPID      uint32
	enumOwnFound    uintptr
	enumOwnFallback uintptr

	enumOwnTopWindowCB = syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid != enumOwnPID {
			return 1
		}
		if enumOwnFallback == 0 {
			enumOwnFallback = hwnd
		}
		// 优先匹配无 owner 且非 WS_EX_TOOLWINDOW 的主应用窗口，避免命中浮层或工具窗口。
		owner, _, _ := procGetWindow.Call(hwnd, gwOwner)
		if owner != 0 {
			return 1
		}
		exStyle, _, _ := procGetWindowLongW.Call(hwnd, gwlExStyle)
		if exStyle&wsExToolWindow != 0 {
			return 1
		}
		enumOwnFound = hwnd
		return 0
	})
)

func findOwnTopWindow() uintptr {
	enumOwnWindowMu.Lock()
	defer enumOwnWindowMu.Unlock()
	enumOwnPID = uint32(os.Getpid())
	enumOwnFound = 0
	enumOwnFallback = 0
	_, _, _ = procEnumWindows.Call(enumOwnTopWindowCB, 0)
	if enumOwnFound != 0 {
		return enumOwnFound
	}
	return enumOwnFallback
}

// notifyApprovalIfUnfocused 在窗口未处于前台激活状态时，通过纯 Win32 Shell_NotifyIconW (NIF_INFO)
// 弹出 Windows 原生右下角 Toast 文字通知，并调用 FlashWindowEx 闪烁任务栏图标。
// 全程纯原生 Win32 API，不启动 PowerShell 或任何外部子进程，避免触发安全软件误报。
func notifyApprovalIfUnfocused(
	ctx context.Context,
	prompt command.ApprovalPrompt,
	_ func(scope command.ApprovalScope),
	onOpen func(),
) {
	if isCurrentProcessForeground() {
		return
	}
	go func() {
		if onOpen != nil {
			onOpen()
		}
		hwnd := findOwnTopWindow()
		if hwnd == 0 {
			return
		}

		// 1. 闪烁任务栏图标提醒
		finfo := flashWInfo{
			cbSize:  uint32(unsafe.Sizeof(flashWInfo{})),
			hwnd:    hwnd,
			dwFlags: flashwAll | flashwTimerNoFG,
			uCount:  5,
		}
		_, _, _ = procFlashWindowEx.Call(uintptr(unsafe.Pointer(&finfo)))

		// 2. 通过 Win32 Shell_NotifyIconW (NIF_INFO) 弹出原生右下角 Toast 文字通知
		cmdLine := prompt.Command
		if len(prompt.Args) > 0 {
			cmdLine += " " + strings.Join(prompt.Args, " ")
		}
		cmdLine = strings.Join(strings.Fields(cmdLine), " ")
		if runes := []rune(cmdLine); len(runes) > 140 {
			cmdLine = string(runes[:137]) + "..."
		}
		caller := prompt.Caller.Principal
		if caller == "" {
			caller = string(prompt.Caller.AuthKind)
		}
		body := i18n.Tf("notify.approval.body", prompt.WorkspaceID, prompt.CWD, cmdLine, caller)

		hIcon, _, _ := procLoadIconW.Call(0, uintptr(idiInformation))
		uid := 0x52434D00 + toastUIDSeq.Add(1)
		nid := notifyIconDataW{
			cbSize:      uint32(unsafe.Sizeof(notifyIconDataW{})),
			hWnd:        hwnd,
			uID:         uid,
			uFlags:      nifIcon | nifTip | nifInfo,
			hIcon:       hIcon,
			dwInfoFlags: niifInfo,
		}
		copyUTF16(nid.szTip[:], i18n.T("app.name"))
		copyUTF16(nid.szInfoTitle[:], i18n.T("notify.approval.title"))
		copyUTF16(nid.szInfo[:], body)

		ret, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
		if ret == 0 {
			return
		}

		// 审批完成、超时或 15 秒后清理临时通知图标，避免残留
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		delNID := notifyIconDataW{
			cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
			hWnd:   hwnd,
			uID:    uid,
		}
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&delNID)))
	}()
}

// bringCurrentProcessWindowToFront 在单实例唤起时将已有主窗口从最小化状态恢复并置于前台。
func bringCurrentProcessWindowToFront() {
	hwnd := findOwnTopWindow()
	if hwnd == 0 {
		return
	}
	iconic, _, _ := procIsIconic.Call(hwnd)
	if iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	}
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

// NotifyAlreadyRunning 在无法唤起已有 GUI 窗口（例如同配置正由 CLI HTTP 实例占用）时弹出原生提示框。
func NotifyAlreadyRunning(configPath string) {
	title := i18n.T("singleinstance.already_running.title")
	body := i18n.Tf("singleinstance.already_running.body", configPath)
	fmt.Fprintf(os.Stderr, "%s\n", body)

	titlePtr, err1 := windows.UTF16PtrFromString(title)
	bodyPtr, err2 := windows.UTF16PtrFromString(body)
	if err1 == nil && err2 == nil {
		_, _, _ = procMessageBoxW.Call(
			0,
			uintptr(unsafe.Pointer(bodyPtr)),
			uintptr(unsafe.Pointer(titlePtr)),
			mbOK|mbIconInformation|mbSetForeground,
		)
	}
}

// NotifyStartupError 在 GUI 启动失败（如配置校验错误）时弹出原生错误提示框，避免 windowsgui 模式下静默闪退。
func NotifyStartupError(err error) {
	if err == nil {
		return
	}
	body := err.Error()
	fmt.Fprintf(os.Stderr, "remote-coding-mcp-gui: %s\n", body)

	title := i18n.T("app.name")
	if strings.TrimSpace(title) == "" || title == "app.name" {
		title = "Remote Coding MCP"
	}
	titlePtr, err1 := windows.UTF16PtrFromString(title)
	bodyPtr, err2 := windows.UTF16PtrFromString(body)
	if err1 == nil && err2 == nil {
		_, _, _ = procMessageBoxW.Call(
			0,
			uintptr(unsafe.Pointer(bodyPtr)),
			uintptr(unsafe.Pointer(titlePtr)),
			mbOK|mbIconError|mbSetForeground,
		)
	}
}
