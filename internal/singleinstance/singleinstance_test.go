package singleinstance

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCanonicalConfigPathAndScopeHash(t *testing.T) {
	dir := t.TempDir()
	cfgA := filepath.Join(dir, "config.yaml")
	cfgDirty := filepath.Join(dir, ".", "sub", "..", "config.yaml")
	cfgB := filepath.Join(dir, "other.yaml")

	if ScopeHash(cfgA) != ScopeHash(cfgDirty) {
		t.Fatalf("expected identical scope hash for equivalent paths: %q vs %q", ScopeHash(cfgA), ScopeHash(cfgDirty))
	}
	if ScopeHash(cfgA) == ScopeHash(cfgB) {
		t.Fatalf("expected distinct scope hash for different config files")
	}

	if runtime.GOOS == "windows" {
		upper := strings.ToUpper(cfgA)
		lower := strings.ToLower(cfgA)
		if ScopeHash(upper) != ScopeHash(lower) {
			t.Fatalf("expected case-insensitive scope hash on windows: %q vs %q", upper, lower)
		}
	}
}

func TestAcquireMutualExclusionAndRelease(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	g1, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: false,
	})
	if err != nil {
		t.Fatalf("first Acquire failed: %v", err)
	}

	g2, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: false,
	})
	if !errors.Is(err, ErrAlreadyRunning) {
		if g2 != nil {
			_ = g2.Close()
		}
		_ = g1.Close()
		t.Fatalf("expected ErrAlreadyRunning on second Acquire, got err=%v", err)
	}

	if err := g1.Close(); err != nil {
		t.Fatalf("Close first guard failed: %v", err)
	}

	g3, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: false,
	})
	if err != nil {
		t.Fatalf("third Acquire after Close failed: %v", err)
	}
	defer g3.Close()
}

func TestAcquireDifferentConfigsAllowed(t *testing.T) {
	dir := t.TempDir()
	g1, err := Acquire(Options{ConfigPath: filepath.Join(dir, "work.yaml")})
	if err != nil {
		t.Fatalf("Acquire work.yaml failed: %v", err)
	}
	defer g1.Close()

	g2, err := Acquire(Options{ConfigPath: filepath.Join(dir, "personal.yaml")})
	if err != nil {
		t.Fatalf("Acquire personal.yaml failed: %v", err)
	}
	defer g2.Close()
}

func TestSignalActivateAndPendingReplay(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "gui-config.yaml")

	g, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: true,
	})
	if err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}
	defer g.Close()

	// 1. 窗口尚未注册回调前收到激活信号，应缓存并在 SetActivateHandler 时补发一次。
	if !SignalActivate(cfgPath) {
		t.Fatalf("expected SignalActivate to succeed before handler registration")
	}

	var count atomic.Int32
	ch := make(chan struct{}, 4)
	g.SetActivateHandler(func() {
		count.Add(1)
		ch <- struct{}{}
	})

	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for pending activation replay")
	}

	// 2. 注册回调后再次发激活信号，应正常触发。
	if !SignalActivate(cfgPath) {
		t.Fatalf("expected second SignalActivate to succeed")
	}
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for second activation callback")
	}

	if got := count.Load(); got != 2 {
		t.Fatalf("expected 2 activation callbacks, got %d", got)
	}
}

func TestSignalActivateWhenActivationDisabled(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cli-config.yaml")

	g, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: false,
	})
	if err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}
	defer g.Close()

	if SignalActivate(cfgPath) {
		t.Fatalf("expected SignalActivate to return false when EnableActivation is false")
	}
}

func TestCanonicalConfigPathSymlinkAndMissingAncestors(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink not supported in this environment: %v", err)
	}

	realMissing := filepath.Join(realDir, "nested", "deeper", "config.yaml")
	linkMissing := filepath.Join(linkDir, "nested", "deeper", "config.yaml")
	if gotReal, gotLink := ScopeHash(realMissing), ScopeHash(linkMissing); gotReal != gotLink {
		t.Fatalf("expected identical scope hash across symlink with missing ancestors: %q vs %q", gotReal, gotLink)
	}
}

func TestConcurrentSignalActivateAndIdempotentClose(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "concurrent.yaml")
	g, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: true,
	})
	if err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}

	var count atomic.Int32
	g.SetActivateHandler(func() {
		count.Add(1)
	})

	const callers = 5
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if SignalActivate(cfgPath) {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := okCount.Load(); got != callers {
		_ = g.Close()
		t.Fatalf("expected %d successful concurrent SignalActivate calls, got %d", callers, got)
	}

	deadline := time.Now().Add(2 * time.Second)
	for count.Load() < callers && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := count.Load(); got != callers {
		_ = g.Close()
		t.Fatalf("expected %d activation callbacks, got %d", callers, got)
	}

	// Close 可并发且幂等重复调用。
	var closeWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			if err := g.Close(); err != nil {
				t.Errorf("concurrent Close failed: %v", err)
			}
		}()
	}
	closeWG.Wait()
}

func TestSingleInstanceHelperProcess(t *testing.T) {
	cfgPath := os.Getenv("RCM_TEST_SINGLEINSTANCE_CFG")
	if cfgPath == "" {
		return
	}
	g, err := Acquire(Options{
		ConfigPath:       cfgPath,
		EnableActivation: true,
	})
	if err != nil {
		t.Fatalf("helper Acquire failed: %v", err)
	}
	defer g.Close()

	activated := make(chan struct{}, 1)
	g.SetActivateHandler(func() {
		select {
		case activated <- struct{}{}:
		default:
		}
	})

	readyFile := os.Getenv("RCM_TEST_SINGLEINSTANCE_READY")
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte("ready"), 0o600)
	}

	select {
	case <-activated:
	case <-time.After(10 * time.Second):
		t.Fatalf("helper timed out waiting for activation")
	}
}

func TestCrossProcessMutualExclusionAndRecovery(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cross-proc.yaml")
	readyFile := filepath.Join(dir, "ready")

	cmd := exec.Command(os.Args[0], "-test.run=^TestSingleInstanceHelperProcess$")
	cmd.Env = append(os.Environ(),
		"RCM_TEST_SINGLEINSTANCE_CFG="+cfgPath,
		"RCM_TEST_SINGLEINSTANCE_READY="+readyFile,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(readyFile); err != nil {
		t.Fatalf("helper process did not become ready in time")
	}

	// 跨进程应互斥失败并返回 ErrAlreadyRunning。
	if g, err := Acquire(Options{ConfigPath: cfgPath}); !errors.Is(err, ErrAlreadyRunning) {
		if g != nil {
			_ = g.Close()
		}
		t.Fatalf("expected ErrAlreadyRunning while helper holds lock, got err=%v", err)
	}

	// 跨进程唤起应成功并触发 helper 正常退出。
	if !SignalActivate(cfgPath) {
		t.Fatalf("expected cross-process SignalActivate to succeed")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper process exited with error: %v", err)
	}

	// helper 退出后，锁应立即可重新申请。
	g, err := Acquire(Options{ConfigPath: cfgPath, EnableActivation: true})
	if err != nil {
		t.Fatalf("Acquire after helper exit failed: %v", err)
	}
	defer g.Close()
}
