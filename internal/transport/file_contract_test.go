package transport_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/workspace"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type saveBeforeDelete struct {
	before func()
}

func (c *saveBeforeDelete) IsGlobalOrTempReadOnly() bool { return false }

func (c *saveBeforeDelete) BeginCommit(string) (func(), error) {
	if c.before != nil {
		c.before()
		c.before = nil
	}
	return func() {}, nil
}

func TestDeleteWithoutETagPreservesConcurrentSave(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir, AllowDelete: true}}
	file := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(file, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	checker := &saveBeforeDelete{before: func() {
		if err := os.WriteFile(file, []byte("new version"), 0o600); err != nil {
			t.Fatal(err)
		}
	}}
	d, err := dlp.New(cfg.DLP)
	if err != nil {
		t.Fatal(err)
	}
	e, err := editing.NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	ws, err := workspace.NewService(cfg, d, e, checker)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	res, _, err := ws.DeleteFile("app", "file.txt", "")
	b, serr := os.ReadFile(file)
	if workspace.ErrorCode(err) != editing.CodeETagMismatch || serr != nil || string(b) != "new version" {
		t.Fatalf("expected conflict, preserving new version. delete result=%+v, err=%v file gone=%v", res, err, os.IsNotExist(serr))
	}
	if res, _, err = ws.DeleteFile("app", "file.txt", ""); err != nil || !res.Deleted {
		t.Fatalf("deleting an unchanged file should not require an ETag: %v", err)
	}
}

func TestSearchStopsAtFirstAndOnlyMatch(t *testing.T) {
	h := newTestHarness(t, nil)
	for i := 0; i < 32; i++ {
		v := "no"
		if i == 0 {
			v = "hit"
		}
		if err := os.WriteFile(filepath.Join(h.dir, fmt.Sprintf("%02d.txt", i)), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := h.rt.Workspace().MetricsSnapshot()
	r, _, err := h.rt.Workspace().SearchContent(context.Background(), "app", ".", "", "hit", false, 1)
	after, _ := h.rt.Workspace().MetricsSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Matches) != 1 || !r.Truncated || after-before > 4 {
		t.Errorf("want one match and early stop. got matches=%d truncated=%t scans=%d", len(r.Matches), r.Truncated, after-before)
	}
}

func TestMissingETagIsAuditedOnce(t *testing.T) {
	h := newTestHarness(t, nil)
	if err := os.WriteFile(filepath.Join(h.dir, "a.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := h.auditBuf.Len()
	res, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "edit_file", Arguments: map[string]any{"path": "a.txt", "old_string": "x", "new_string": "y"}})
	if err != nil {
		t.Fatal(err)
	}
	if delta := strings.TrimSpace(h.auditBuf.String()[n:]); !strings.Contains(delta, "ERR_ETAG_REQUIRED") || strings.Count(delta, "\n") != 0 {
		t.Errorf("expected one audit record. got %q", delta)
	}
	msg := res.Content[0].(*mcp.TextContent).Text
	if !res.IsError || !strings.Contains(msg, "ERR_ETAG_REQUIRED") {
		t.Errorf("expected ERR_ETAG_REQUIRED. got %q", msg)
	}
	for _, args := range []map[string]any{{"path": 42}, {"path": "a.txt"}} {
		n := h.auditBuf.Len()
		_, err = h.session.CallTool(t.Context(), &mcp.CallToolParams{Name: "read_file", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if delta := strings.TrimSpace(h.auditBuf.String()[n:]); !strings.Contains(delta, "read_file") || strings.Count(delta, "\n") != 0 {
			t.Errorf("expected one audit record per read, got %q", delta)
		}
	}
}

func TestOverlappingMatchRequiresExplicitReplaceAll(t *testing.T) {
	h := newTestHarness(t, nil)
	p := filepath.Join(h.dir, "x.txt")
	if err := os.WriteFile(p, []byte("foo.foo.foo"), 0o600); err != nil {
		t.Fatal(err)
	}
	read, _ := h.callJSON("read_file", map[string]any{"path": "x.txt"})
	r, fail := h.callJSON("edit_file", map[string]any{"path": "x.txt", "expected_etag": read["file_etag"], "old_string": "foo.foo", "new_string": "new"})
	v, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !fail || r["error_code"] != "ERR_AMBIGUOUS_MATCH" || string(v) != "foo.foo.foo" {
		t.Errorf("expected ambiguous match and unchanged file. failed=%t result=%s", fail, string(v))
	}
	r, fail = h.callJSON("edit_file", map[string]any{"path": "x.txt", "expected_etag": read["file_etag"], "old_string": "foo.foo", "new_string": "new", "replace_all": true})
	if v, err := os.ReadFile(p); fail || err != nil || string(v) != "new.foo" {
		t.Fatalf("replace_all should replace non-overlapping matches: %v, %s, %v", r, v, err)
	}
}
