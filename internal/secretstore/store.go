package secretstore

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

const (
	// PrefixSecret 表示从系统安全凭据库（Keychain / Windows Credential Manager / Secret Service）读取。
	PrefixSecret = "secret://"
	// PrefixEnv 表示从进程环境变量读取。
	PrefixEnv = "env://"
)

var (
	// ErrNotFound 表示凭据存储中明确不存在对应键。
	ErrNotFound = errors.New("secret not found")
	// ErrLocked 表示系统凭据存储已锁定或拒绝解锁，调用方应提示重试而不能静默新建或轮换。
	ErrLocked = errors.New("secret store locked")
	// ErrUnavailable 表示当前运行环境未配置或不支持系统凭据存储。
	ErrUnavailable = errors.New("secret store unavailable")
	// ErrPlaintextDisallowed 表示不允许将配置文件中的明文字面量作为正式凭据使用。
	ErrPlaintextDisallowed = errors.New("plaintext secret literal is not allowed")
)

// Store 定义凭据存储接缝（Seam），可由内存实现（测试/无头）或 OS 原生凭据库适配器（如 Viva）满足。
type Store interface {
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
}

// MemoryStore 是并发安全的纯内存凭据存储适配器，适用于单元测试。
type MemoryStore struct {
	mu    sync.RWMutex
	items map[string]string
	err   error // 可选故障注入（如 ErrLocked / ErrUnavailable）
}

// NewMemoryStore 创建空的内存凭据存储。
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: make(map[string]string)}
}

// SetError 注入读取/写入故障状态（测试 ErrLocked / ErrUnavailable 语义）。
func (m *MemoryStore) SetError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

// Get 读取指定键的凭据。
func (m *MemoryStore) Get(key string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.err != nil {
		return "", m.err
	}
	v, ok := m.items[key]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// Set 写入或更新指定键的凭据。
func (m *MemoryStore) Set(key, value string) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("secret key must not be empty")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.items[key] = strings.Clone(value)
	return nil
}

// Delete 删除指定键的凭据。
func (m *MemoryStore) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	delete(m.items, key)
	return nil
}

// Resolver 统一解析 secret:// 与 env:// 凭据引用。
type Resolver struct {
	store          Store
	lookupEnv      func(string) (string, bool)
	allowPlaintext bool
}

// NewResolver 构造凭据解析器（默认禁止配置明文字面量）；store 可为 nil（此时仅支持 env://）。
func NewResolver(store Store) *Resolver {
	return &Resolver{
		store:          store,
		lookupEnv:      os.LookupEnv,
		allowPlaintext: false,
	}
}

// SetLookupEnv 覆盖环境变量查询函数（供配置测试隔离进程环境）。
func (r *Resolver) SetLookupEnv(fn func(string) (string, bool)) {
	r.lookupEnv = fn
}

// ResolveResult 描述凭据解析结果与来源，绝不在错误消息中回显凭据明文。
type ResolveResult struct {
	Value     string
	Source    string // "secret" | "env" | "literal" | "empty"
	Plaintext bool
}

// IsReference 检查字符串是否为合法的引用格式（env:// 或 secret://）。
func IsReference(ref string) bool {
	trimmed := strings.TrimSpace(ref)
	return strings.HasPrefix(trimmed, PrefixEnv) || strings.HasPrefix(trimmed, PrefixSecret)
}

// ValidateReferenceFormat 仅检查非空引用格式是否合法，不触发实际读取。
func ValidateReferenceFormat(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, PrefixEnv) {
		if strings.TrimSpace(strings.TrimPrefix(trimmed, PrefixEnv)) == "" {
			return errors.New("env:// secret reference requires a variable name")
		}
		return nil
	}
	if strings.HasPrefix(trimmed, PrefixSecret) {
		if strings.TrimSpace(strings.TrimPrefix(trimmed, PrefixSecret)) == "" {
			return errors.New("secret:// reference requires a key")
		}
		return nil
	}
	return ErrPlaintextDisallowed
}

// Resolve 解析凭据引用字符串。空字符串返回 Source="empty" 且无错误。
// 错误返回值仅包含引用类型或错误类别，不回显任何凭据明文。
func (r *Resolver) Resolve(ref string) (ResolveResult, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return ResolveResult{Source: "empty"}, nil
	}
	if strings.HasPrefix(trimmed, PrefixEnv) {
		name := strings.TrimSpace(strings.TrimPrefix(trimmed, PrefixEnv))
		if name == "" {
			return ResolveResult{}, errors.New("env:// secret reference requires a variable name")
		}
		lookup := r.lookupEnv
		if lookup == nil {
			lookup = os.LookupEnv
		}
		val, ok := lookup(name)
		if !ok || strings.TrimSpace(val) == "" {
			return ResolveResult{}, fmt.Errorf("%w: env var %s is not set", ErrNotFound, name)
		}
		return ResolveResult{Value: strings.TrimSpace(val), Source: "env"}, nil
	}
	if strings.HasPrefix(trimmed, PrefixSecret) {
		key := strings.TrimSpace(strings.TrimPrefix(trimmed, PrefixSecret))
		if key == "" {
			return ResolveResult{}, errors.New("secret:// reference requires a key")
		}
		if r.store == nil {
			return ResolveResult{}, fmt.Errorf("%w: secret store not configured for key %s", ErrUnavailable, key)
		}
		val, err := r.store.Get(key)
		if err != nil {
			return ResolveResult{}, fmt.Errorf("resolve secret %s: %w", key, err)
		}
		if strings.TrimSpace(val) == "" {
			return ResolveResult{}, fmt.Errorf("%w: secret key %s is empty", ErrNotFound, key)
		}
		return ResolveResult{Value: strings.TrimSpace(val), Source: "secret"}, nil
	}
	if !r.allowPlaintext {
		return ResolveResult{}, fmt.Errorf("%w: use env:// or secret:// reference", ErrPlaintextDisallowed)
	}
	return ResolveResult{
		Value:     trimmed,
		Source:    "literal",
		Plaintext: true,
	}, nil
}

// CreateIfMissing 仅当明确返回 ErrNotFound 时生成随机令牌并写入系统凭据库。
// 若凭据已存在则直接返回原值；若凭据库锁定或不可用，原样返回错误，绝不静默轮换或降级明文。
func (r *Resolver) CreateIfMissing(key string) (token string, created bool, err error) {
	if r.store == nil {
		return "", false, ErrUnavailable
	}
	existing, err := r.store.Get(key)
	if err == nil && strings.TrimSpace(existing) != "" {
		return strings.TrimSpace(existing), false, nil
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", false, err
	}
	token, err = GenerateRandomToken(32)
	if err != nil {
		return "", false, err
	}
	if err := r.store.Set(key, token); err != nil {
		return "", false, err
	}
	return token, true, nil
}

// Rotate 显式轮换指定 key 的令牌，并返回新令牌。若存储不可用或锁定，返回原错误且不降级。
func (r *Resolver) Rotate(key string) (string, error) {
	if r.store == nil {
		return "", ErrUnavailable
	}
	token, err := GenerateRandomToken(32)
	if err != nil {
		return "", err
	}
	if err := r.store.Set(key, token); err != nil {
		return "", err
	}
	return token, nil
}

// GenerateRandomToken 使用操作系统 CSPRNG 生成 URL 安全的随机令牌（默认 >= 32 字节即 256-bit 熵）。
func GenerateRandomToken(numBytes int) (string, error) {
	if numBytes < 16 {
		numBytes = 32
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
