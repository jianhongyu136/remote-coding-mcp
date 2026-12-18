//go:build !windows

package singleinstance

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	unixMaxSockPath   = 95
	activateRetryMax  = 10
	activateRetryWait = 35 * time.Millisecond
)

type platformLock struct {
	lockFile *os.File
	sockPath string
	ln       net.Listener
	closed   atomic.Bool
	done     chan struct{}
}

func runtimeDirFor(scopeHash string) string {
	uidDir := fmt.Sprintf("rcm-%d", os.Getuid())
	candidates := []string{}
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "rcm"))
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), uidDir))
	candidates = append(candidates, filepath.Join("/tmp", uidDir))

	sockName := "rcm-" + scopeHash + ".sock"
	for _, dir := range candidates {
		if len(filepath.Join(dir, sockName)) <= unixMaxSockPath {
			return dir
		}
	}
	return filepath.Join("/tmp", uidDir)
}

func unixLockAndSockPaths(scopeHash string) (lockPath, sockPath string) {
	dir := runtimeDirFor(scopeHash)
	return filepath.Join(dir, "rcm-"+scopeHash+".lock"), filepath.Join(dir, "rcm-"+scopeHash+".sock")
}

func ensureSecureLockDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create lock directory: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return fmt.Errorf("stat lock directory: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("lock directory %q is not a regular directory", dir)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("lock directory %q is not owned by current user", dir)
	}
	if st.Mode&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("tighten lock directory permissions: %w", err)
		}
		if err := unix.Lstat(dir, &st); err != nil {
			return fmt.Errorf("re-stat lock directory: %w", err)
		}
		if st.Mode&0o077 != 0 {
			return fmt.Errorf("lock directory %q has insecure permissions %#o", dir, st.Mode&0o777)
		}
	}
	return nil
}

func platformAcquire(scopeHash string, enableActivation bool, onActivate func()) (*platformLock, error) {
	lockPath, sockPath := unixLockAndSockPaths(scopeHash)
	if err := ensureSecureLockDir(filepath.Dir(lockPath)); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}

	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("flock lock file: %w", err)
	}

	pl := &platformLock{
		lockFile: f,
		sockPath: sockPath,
	}

	// 已持有排他 flock，任何遗留同名 socket 文件都属于已退出进程，可直接清理。
	_ = os.Remove(sockPath)
	if !enableActivation {
		return pl, nil
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return pl, nil
	}
	_ = os.Chmod(sockPath, 0o600)
	pl.ln = ln
	pl.done = make(chan struct{})

	go pl.serveActivationSocket(ln, onActivate)
	return pl, nil
}

func (pl *platformLock) serveActivationSocket(ln net.Listener, onActivate func()) {
	defer close(pl.done)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if pl.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		pl.handleConn(conn, onActivate)
	}
}

func (pl *platformLock) handleConn(conn net.Conn, onActivate func()) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))

	var buf [64]byte
	n, err := conn.Read(buf[:])
	if err != nil || n == 0 {
		return
	}
	if bytes.HasPrefix(bytes.TrimSpace(buf[:n]), []byte("ACTIVATE")) {
		_, _ = conn.Write([]byte(activateResponse))
		if onActivate != nil && !pl.closed.Load() {
			go onActivate()
		}
	}
}

func (pl *platformLock) Close() error {
	pl.closed.Store(true)
	if pl.ln != nil {
		_ = pl.ln.Close()
		if pl.done != nil {
			select {
			case <-pl.done:
			case <-time.After(500 * time.Millisecond):
			}
		}
		_ = os.Remove(pl.sockPath)
		pl.ln = nil
	}
	if pl.lockFile != nil {
		f := pl.lockFile
		pl.lockFile = nil
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		// 遵循 flock 最佳实践：不删除锁文件本身，避免并发竞态产生新 inode 绕过锁。
		return f.Close()
	}
	return nil
}

func platformSignalActivate(scopeHash string) bool {
	_, sockPath := unixLockAndSockPaths(scopeHash)

	for attempt := 0; attempt < activateRetryMax; attempt++ {
		conn, err := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if err != nil {
			if attempt+1 < activateRetryMax {
				time.Sleep(activateRetryWait)
				continue
			}
			return false
		}
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		_, writeErr := conn.Write([]byte(activateCommand))
		var resp [32]byte
		var readN int
		var readErr error
		if writeErr == nil {
			readN, readErr = conn.Read(resp[:])
		}
		_ = conn.Close()
		if writeErr == nil && readErr == nil && bytes.HasPrefix(bytes.TrimSpace(resp[:readN]), []byte("OK")) {
			return true
		}
		return false
	}
	return false
}
