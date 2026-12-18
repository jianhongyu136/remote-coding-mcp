package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
)

func openConsole() (io.WriteCloser, error) {
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONOUT$"
	}
	return os.OpenFile(name, os.O_WRONLY, 0)
}

// 审批码只写到本机控制终端，避免进入协议输出、重定向的日志或审计文件。
func showLocalConsent(logs io.Writer, code string, open func() (io.WriteCloser, error)) {
	if code == "" {
		return
	}
	terminal, err := open()
	if err == nil {
		defer terminal.Close()
		if _, err := fmt.Fprintf(terminal, "Local OAuth approval code: %s\n", code); err == nil {
			return
		}
	}
	fmt.Fprintln(logs, "Interactive OAuth approval requires a local console. Run in a terminal, use the GUI, or configure --bearer-token-ref.")
}
