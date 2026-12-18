package gateway

import (
	"os"
	"strings"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

func TestBuildStdioEnvInheritsByDefault(t *testing.T) {
	t.Setenv("RCM_TEST_HOST_VAR", "host-val")

	// 未配置 env_passthrough 与 env 时返回 nil，直接继承宿主机完整环境
	env := buildStdioEnv(config.UpstreamConfig{})
	if env != nil {
		t.Fatalf("expected nil env when passthrough and extra env are empty, got %d entries", len(env))
	}

	// 未配置 env_passthrough 但配置了 env 时，保留宿主机环境并覆盖/追加自定义项
	envWithOverride := buildStdioEnv(config.UpstreamConfig{
		Env: map[string]string{
			"RCM_TEST_HOST_VAR":  "override-val",
			"RCM_TEST_EXTRA_VAR": "extra-val",
		},
	})
	if envWithOverride == nil {
		t.Fatal("expected non-nil env when extra env is provided")
	}
	foundHost := 0
	foundExtra := false
	for _, kv := range envWithOverride {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(k, "RCM_TEST_HOST_VAR") {
			foundHost++
			if v != "override-val" {
				t.Fatalf("expected overridden host var, got %q", v)
			}
		}
		if k == "RCM_TEST_EXTRA_VAR" && v == "extra-val" {
			foundExtra = true
		}
	}
	if foundHost != 1 {
		t.Fatalf("expected exactly 1 RCM_TEST_HOST_VAR entry, got %d", foundHost)
	}
	if !foundExtra {
		t.Fatal("expected RCM_TEST_EXTRA_VAR in env")
	}
}

func TestBuildStdioEnvExplicitPassthrough(t *testing.T) {
	t.Setenv("RCM_TEST_ALLOWED", "yes")
	t.Setenv("RCM_TEST_OMITTED", "no")

	env := buildStdioEnv(config.UpstreamConfig{
		EnvPassthrough: []string{"RCM_TEST_ALLOWED"},
		Env: map[string]string{
			"RCM_TEST_EXTRA": "1",
		},
	})
	m := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	if m["RCM_TEST_ALLOWED"] != "yes" {
		t.Fatalf("expected RCM_TEST_ALLOWED=yes, got %q", m["RCM_TEST_ALLOWED"])
	}
	if m["RCM_TEST_EXTRA"] != "1" {
		t.Fatalf("expected RCM_TEST_EXTRA=1, got %q", m["RCM_TEST_EXTRA"])
	}
	if _, exists := m["RCM_TEST_OMITTED"]; exists {
		t.Fatalf("did not expect RCM_TEST_OMITTED when explicit env_passthrough is set")
	}
	if len(env) >= len(os.Environ()) {
		t.Fatalf("expected restricted env when env_passthrough is explicitly configured")
	}
}

func TestCappedTailBuffer(t *testing.T) {
	buf := newCappedTailBuffer(8)
	_, _ = buf.Write([]byte("12345"))
	if got := buf.String(); got != "12345" {
		t.Fatalf("got %q, want 12345", got)
	}
	_, _ = buf.Write([]byte("67890"))
	if got := buf.String(); got != "34567890" {
		t.Fatalf("got %q, want 34567890", got)
	}
	_, _ = buf.Write([]byte("abcdefghijk"))
	if got := buf.String(); got != "defghijk" {
		t.Fatalf("got %q, want defghijk", got)
	}
}
