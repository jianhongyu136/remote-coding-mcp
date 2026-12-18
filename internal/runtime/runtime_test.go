package runtime

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
)

func TestWithRuntimeProtectedBlacklistRotatedAuditAndCaseInsensitive(t *testing.T) {
	wsDir := t.TempDir()
	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: wsDir}}

	// 1. audit.file placed directly at workspace root must blacklist both literal and daily rotated audit-*.jsonl
	auditAtRoot := filepath.Join(wsDir, "audit.jsonl")
	authsDir := filepath.Join(wsDir, "auths")
	if runtime.GOOS == "windows" {
		// Exercise mixed-case non-existent subdir path on Windows
		authsDir = filepath.Join(strings.ToLower(wsDir), "Auths")
	}
	protected := withRuntimeProtectedBlacklist(cfg, authsDir, auditAtRoot)
	ws, err := sandbox.OpenWorkspace(protected.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	for _, p := range []string{"audit.jsonl", "audit-2026-12-19.jsonl", "auths/oauth-sessions.json"} {
		if hit, _ := ws.IsBlacklisted(p); !hit {
			t.Fatalf("expected runtime protected path %q to be blacklisted (patterns=%v)", p, protected.Workspaces[0].ExtraBlacklist)
		}
	}
	// Normal source files remain readable
	if hit, _ := ws.IsBlacklisted("main.go"); hit {
		t.Fatalf("expected main.go not to be blacklisted")
	}
}

func TestCanonicalDirPathResolvesSymlinkParentForNonExistentSubdir(t *testing.T) {
	base := t.TempDir()
	realWS := filepath.Join(base, "real-ws")
	if err := os.MkdirAll(realWS, 0o750); err != nil {
		t.Fatal(err)
	}
	linkWS := filepath.Join(base, "link-ws")
	if err := os.Symlink(realWS, linkWS); err != nil {
		t.Skipf("symlink creation unavailable on this host: %v", err)
	}

	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: linkWS}}
	// authsDir does not yet exist on disk, referenced through the symlinked workspace path
	missingAuths := filepath.Join(linkWS, "auths")
	protected := withRuntimeProtectedBlacklist(cfg, missingAuths, "")
	ws, err := sandbox.OpenWorkspace(protected.Workspaces[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	if hit, _ := ws.IsBlacklisted("auths/future-token.json"); !hit {
		t.Fatalf("expected non-existent auths subdir under symlinked workspace to be blacklisted, patterns=%v", protected.Workspaces[0].ExtraBlacklist)
	}
}
