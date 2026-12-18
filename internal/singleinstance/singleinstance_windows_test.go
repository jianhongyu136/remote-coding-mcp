//go:build windows

package singleinstance

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestWindowsStalledPipeClientDoesNotHangServerOrClose 验证恶意/卡死客户端连接命名管道后
// 不发送数据也不会永久阻塞激活服务端，后续正常唤起与 Close 均能在超时内恢复。
func TestWindowsStalledPipeClientDoesNotHangServerOrClose(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "stalled-client.yaml")
	g, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: true,
	})
	if err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}

	activated := make(chan struct{}, 2)
	g.SetActivateHandler(func() {
		activated <- struct{}{}
	})

	// 1. 打开管道但不发送任何数据，模拟卡死客户端。
	pipeName := windowsPipeName(g.ScopeHash())
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		_ = g.Close()
		t.Fatalf("UTF16PtrFromString failed: %v", err)
	}
	stalledClient, err := windows.CreateFile(
		namePtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		_ = g.Close()
		t.Fatalf("CreateFile stalled client failed: %v", err)
	}
	defer func() { _ = windows.CloseHandle(stalledClient) }()

	// 2. 等待服务端读取超时断开卡死连接后，后续合法 SignalActivate 应依然成功。
	time.Sleep(pipeIOTimeout + 150*time.Millisecond)
	if !SignalActivate(cfgPath) {
		_ = g.Close()
		t.Fatalf("expected SignalActivate to succeed after stalled client timed out")
	}

	select {
	case <-activated:
	case <-time.After(2 * time.Second):
		_ = g.Close()
		t.Fatalf("timed out waiting for activation callback after stalled client")
	}

	// 3. Close 应迅速完成（依赖 stopEvent 立即唤醒，而非等待 500ms 兜底超时）。
	start := time.Now()
	if err := g.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("expected Close to return promptly, took %v", elapsed)
	}
}
