package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

func TestBlacklistMandatoryAndNestedRules(t *testing.T) {
	bl := NewBlacklist([]string{"*.secret.yaml"}, []string{"internal/private/**"})

	mustBlock := []string{
		".env",
		".env.example",
		"sub/dir/.ENV.local",
		"certs/server.pem",
		"keys/app.KEY",
		".ssh/id_rsa",
		"pkg/.SSH/config",
		"pkg/.aws/credentials",
		"a/b/.kube/config",
		".gnupg/secring.gpg",
		"pkg/.git/config",
		".git/FETCH_HEAD",
		".git/logs/HEAD",
		".git/hooks/pre-commit",
		".git/refs/heads/main",
		".git-credentials",
		"config/my_secret_file.txt",
		"bin/auths/oauth-signing-key.json",
		"bin/auths/oauth-sessions.json",
		"bin/auths/exec-grants.json",
		"Credentials.JSON",
		".docker/config.json",
		"a/b/foo.secret.yaml",
		"internal/private/keys.txt",
		"sub/internal/private/a/b.txt",
		".rcm-tmp-12345678",
	}
	for _, p := range mustBlock {
		if hit, _ := bl.Match(p); !hit {
			t.Errorf("expected path %q to be blacklisted", p)
		}
	}

	mustAllow := []string{
		"README.md",
		"src/main.go",
		"configs/app.yaml",
		".git/HEAD",
		".gitignore",
		"internal/public/doc.md",
		"internal/secretstore/resolver.go",
	}
	for _, p := range mustAllow {
		if hit, rule := bl.Match(p); hit {
			t.Errorf("expected path %q to be allowed, matched rule %q", p, rule)
		}
	}
}

func TestSandboxPathValidationAndListingPruning(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()

	// Create normal & blacklisted files
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "pkg", ".SSH"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("KEY=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg", ".SSH", "id_ed25519"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "outside.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := OpenWorkspace(config.WorkspaceConfig{ID: "app", Path: dir}, nil)
	if err != nil {
		t.Fatalf("OpenWorkspace failed: %v", err)
	}
	defer ws.Close()

	// Invalid & escaping paths
	badPaths := []string{
		"",
		"a\x00b",
		"/etc/passwd",
		`C:\Windows\System32`,
		`\\server\share\a`,
		"src/main.go:ads",
		"../outside.txt",
		"src/../../outside.txt",
		"CON",
		"src/NUL.txt",
	}
	for _, bp := range badPaths {
		if _, err := ws.ResolvePath(bp, ResolveOptions{}); err == nil {
			t.Errorf("expected path %q to be rejected", bp)
		}
	}

	// Direct blacklisted access -> ErrPermissionDenied
	for _, bp := range []string{".env.example", "pkg/.SSH/id_ed25519", ".git/config"} {
		if _, err := ws.Stat(bp, false); !errors.Is(err, ErrPermissionDenied) {
			t.Errorf("expected ErrPermissionDenied for %q, got %v", bp, err)
		}
	}

	// ListDir and WalkFiles omit blacklisted entries
	entries, _, err := ws.ListDir(".", 100, nil)
	if err != nil {
		t.Fatalf("ListDir failed: %v", err)
	}
	for _, e := range entries {
		if e.Name == ".env.example" {
			t.Fatalf("ListDir leaked blacklisted file %q", e.Name)
		}
	}

	var walked []string
	if err := ws.WalkFiles(".", nil, func(rel string, _ os.FileInfo) error {
		walked = append(walked, rel)
		return nil
	}); err != nil {
		t.Fatalf("WalkFiles failed: %v", err)
	}
	if len(walked) != 1 || walked[0] != "src/main.go" {
		t.Fatalf("expected only [src/main.go], got %v", walked)
	}

	// Symlink escape test (skip only if OS denies unprivileged symlink creation)
	linkPath := filepath.Join(dir, "escape.txt")
	if err := os.Symlink(filepath.Join(outside, "outside.txt"), linkPath); err == nil {
		if _, _, err := ws.ReadFileBytes("escape.txt", 1024); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected symlink escape to be denied, got %v", err)
		}
	}
	secretLink := filepath.Join(dir, "harmless.txt")
	if err := os.Symlink(filepath.Join(dir, ".env.example"), secretLink); err == nil {
		if _, _, err := ws.ReadFileBytes("harmless.txt", 1024); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected symlink to blacklisted file to be denied, got %v", err)
		}
	}
}
