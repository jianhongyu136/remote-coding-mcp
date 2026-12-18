//go:build !windows

package gui

import (
	"context"
	"fmt"
	"os"

	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
)

func notifyApprovalIfUnfocused(
	_ context.Context,
	_ command.ApprovalPrompt,
	_ func(scope command.ApprovalScope),
	_ func(),
) {
}

func bringCurrentProcessWindowToFront() {}

// NotifyAlreadyRunning 在无法唤起已有 GUI 窗口（例如同配置正由 CLI HTTP 实例占用）时提示用户。
func NotifyAlreadyRunning(configPath string) {
	fmt.Fprintf(os.Stderr, "%s\n", i18n.Tf("singleinstance.already_running.body", configPath))
}

// NotifyStartupError 在 GUI 启动失败时输出错误提示。
func NotifyStartupError(err error) {
	if err == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "remote-coding-mcp-gui: %v\n", err)
}
