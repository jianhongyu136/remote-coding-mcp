package buildinfo

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestResolveInjectedTakesPrecedence(t *testing.T) {
	bi := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.0.1-mod"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "11111112222222"},
			{Key: "vcs.time", Value: "2026-01-01T00:00:00Z"},
		},
	}
	info := resolve("v1.2.3", "abcdef0123456789", "2026-12-19T00:00:00Z", bi)
	if info.Version != "v1.2.3" {
		t.Fatalf("Version = %q, want v1.2.3", info.Version)
	}
	if info.Commit != "abcdef0" {
		t.Fatalf("Commit = %q, want abcdef0", info.Commit)
	}
	if info.BuildTime != "2026-12-19T00:00:00Z" {
		t.Fatalf("BuildTime = %q, want 2026-12-19T00:00:00Z", info.BuildTime)
	}
	if got := info.Short(); got != "v1.2.3" {
		t.Fatalf("Short() = %q, want v1.2.3", got)
	}
	if got := info.ProtocolVersion(); got != "1.2.3" {
		t.Fatalf("ProtocolVersion() = %q, want 1.2.3", got)
	}
	formatted := info.Format("remote-coding-mcp")
	if !strings.HasPrefix(formatted, "remote-coding-mcp v1.2.3 (commit abcdef0, built 2026-12-19T00:00:00Z, ") {
		t.Fatalf("unexpected Format(): %q", formatted)
	}
}

func TestResolveFallsBackToBuildInfo(t *testing.T) {
	bi := &debug.BuildInfo{
		Main: debug.Module{Version: "v0.0.0-20261218163521-43cc651f83f3+dirty"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "43cc651987654321"},
			{Key: "vcs.modified", Value: "true"},
			{Key: "vcs.time", Value: "2026-12-18T16:35:00Z"},
		},
	}
	info := resolve("dev", "", "", bi)
	if info.Version != "dev" {
		t.Fatalf("Version = %q, want dev", info.Version)
	}
	if info.Commit != "43cc651-dirty" {
		t.Fatalf("Commit = %q, want 43cc651-dirty", info.Commit)
	}
	if info.BuildTime != "2026-12-18T16:35:00Z" {
		t.Fatalf("BuildTime = %q, want 2026-12-18T16:35:00Z", info.BuildTime)
	}
	if got := info.Short(); got != "dev (43cc651-dirty)" {
		t.Fatalf("Short() = %q, want dev (43cc651-dirty)", got)
	}
	if got := info.ProtocolVersion(); got != "dev" {
		t.Fatalf("ProtocolVersion() = %q, want dev", got)
	}
}
