package singleinstance

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// ErrAlreadyRunning 表示同一配置文件路径对应的实例已在运行。
var ErrAlreadyRunning = errors.New("another instance is already running for this configuration")

const (
	activateCommand  = "ACTIVATE\n"
	activateResponse = "OK\n"
)

// Options 控制单实例锁与跨进程激活监听行为。
type Options struct {
	// ConfigPath 作为锁粒度的配置文件路径（会先规范化再哈希）。
	ConfigPath string
	// EnableActivation 为 true 时启动本地 IPC 监听（GUI 启用，CLI 关闭）。
	EnableActivation bool
	// OnActivate 在已有实例收到次级实例的激活信号时触发（可在后台 goroutine 中调用）。
	OnActivate func()
}

// Guard 持有单实例内核锁及可选的本地激活 IPC 监听。
type Guard struct {
	scopeKey  string
	scopeHash string
	platform  *platformLock

	mu              sync.Mutex
	onActivate      func()
	pendingActivate bool
	closed          bool
}

// CanonicalConfigPath 将配置文件路径规范化为稳定的锁作用域键：
// 绝对路径 -> Clean -> 解析符号链接（若路径尚未创建则向上解析最近存在的祖先目录）-> Windows 下转小写。
func CanonicalConfigPath(configPath string) string {
	p := strings.TrimSpace(configPath)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	p = resolveExistingAncestorSymlinks(p)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

func resolveExistingAncestorSymlinks(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
	}
}

func scopeHashFromCanonical(canon string) string {
	if canon == "" {
		canon = "default"
	}
	sum := sha256.Sum256([]byte("remote-coding-mcp:singleinstance:v1:" + canon))
	return hex.EncodeToString(sum[:8])
}

// ScopeHash 返回 16 位十六进制（64-bit）配置作用域哈希，兼顾低碰撞率与 Unix Socket 路径长度限制。
func ScopeHash(configPath string) string {
	return scopeHashFromCanonical(CanonicalConfigPath(configPath))
}

// Acquire 为指定配置路径申请单实例互斥锁。
// 若同配置已有实例运行，返回 ErrAlreadyRunning。
func Acquire(opts Options) (*Guard, error) {
	scopeKey := CanonicalConfigPath(opts.ConfigPath)
	if scopeKey == "" {
		scopeKey = "default"
	}
	scopeHash := scopeHashFromCanonical(scopeKey)

	g := &Guard{
		scopeKey:   scopeKey,
		scopeHash:  scopeHash,
		onActivate: opts.OnActivate,
	}

	pl, err := platformAcquire(scopeHash, opts.EnableActivation, g.triggerActivate)
	if err != nil {
		return nil, err
	}
	g.platform = pl
	return g, nil
}

// SignalActivate 向同配置路径已运行的 GUI 实例发送激活信号（置顶/从托盘恢复）。
// 返回 true 表示对方已确认收到；返回 false 表示对方未开启激活监听（例如 CLI HTTP 实例）或不可达。
func SignalActivate(configPath string) bool {
	return platformSignalActivate(ScopeHash(configPath))
}

// ScopeKey 返回规范化后的锁作用域路径。
func (g *Guard) ScopeKey() string {
	if g == nil {
		return ""
	}
	return g.scopeKey
}

// ScopeHash 返回当前锁的作用域哈希。
func (g *Guard) ScopeHash() string {
	if g == nil {
		return ""
	}
	return g.scopeHash
}

// SetActivateHandler 注册（或替换）激活回调。
// 若在窗口就绪前已有次级实例发来激活信号，会立即补发一次回调。
func (g *Guard) SetActivateHandler(fn func()) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.onActivate = fn
	pending := g.pendingActivate && !g.closed
	if fn != nil {
		g.pendingActivate = false
	}
	g.mu.Unlock()

	if fn != nil && pending {
		go fn()
	}
}

func (g *Guard) triggerActivate() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	fn := g.onActivate
	if fn == nil {
		g.pendingActivate = true
		g.mu.Unlock()
		return
	}
	g.mu.Unlock()
	fn()
}

// Close 停止激活监听并释放单实例锁。可重复调用。
func (g *Guard) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.onActivate = nil
	g.pendingActivate = false
	pl := g.platform
	g.platform = nil
	g.mu.Unlock()

	if pl != nil {
		return pl.Close()
	}
	return nil
}
