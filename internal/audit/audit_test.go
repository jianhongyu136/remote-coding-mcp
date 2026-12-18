package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditRequiresPrimarySink(t *testing.T) {
	if _, err := New(Options{Stderr: false, FilePath: ""}); !errors.Is(err, ErrNoPrimarySink) {
		t.Fatalf("expected ErrNoPrimarySink, got %v", err)
	}
}

func TestCommandAuditSearchAndExport(t *testing.T) {
	var stderr, exported bytes.Buffer
	log, err := New(Options{Stderr: true, StderrWriter: &stderr, FilePath: filepath.Join(t.TempDir(), "audit.jsonl")})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	ev := Event{Tool: "run_command", Command: "go test -v ./...", SessionID: "private-session", ExecutionResult: "success"}
	log.Record(ev)
	filter := Filter{Query: "test -v"}
	if got := log.Recent(filter); len(got) != 1 || got[0].Command != ev.Command {
		t.Fatal("command search failed")
	}
	if err := log.ExportFilteredJSONL(&exported, filter); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{stderr.String(), exported.String()} {
		if !strings.Contains(out, ev.Command) || strings.Contains(out, ev.SessionID) || !strings.Contains(out, Reference("session", ev.SessionID)) {
			t.Fatal("missing command or unsafe session ID")
		}
	}
}

func TestAuditRealtimeDailyRotationFilterSubscribeAndReload(t *testing.T) {
	var buf bytes.Buffer
	logsDir := filepath.Join(t.TempDir(), "logs")
	baseFile := filepath.Join(logsDir, "audit.jsonl")

	day1 := time.Date(2026, 12, 16, 23, 59, 0, 0, time.Local)
	day2 := time.Date(2026, 12, 17, 0, 1, 0, 0, time.Local)
	currentNow := day1

	l, err := New(Options{
		Stderr:            true,
		StderrWriter:      &buf,
		FilePath:          baseFile,
		DefaultQueryLimit: 3,
		Now:               func() time.Time { return currentNow },
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ch, cancel := l.Subscribe()
	defer cancel()

	// 前 2 条写入 day1 (2026-12-16)，后 3 条跨日滚动写入 day2 (2026-12-17)
	outcomes := []Outcome{OutcomeAllowed, OutcomeAllowed, OutcomeDenied, OutcomeCancelled, OutcomeError}
	for i, outcome := range outcomes {
		if i == 2 {
			currentNow = day2
		}
		dlp := i == 4
		var rules []string
		if dlp {
			rules = []string{"openai_key"}
		}
		l.Record(Event{
			RequestID:    "req-1",
			Tool:         "read_file",
			Source:       "builtin",
			WorkspaceID:  "app",
			TargetPath:   "src/main.go",
			Outcome:      outcome,
			DLPTriggered: dlp,
			DLPRules:     rules,
		})
	}

	select {
	case ev := <-ch:
		if ev.Tool != "read_file" {
			t.Fatalf("unexpected subscribed event: %+v", ev)
		}
	default:
		t.Fatalf("expected event on subscriber channel")
	}

	// 验证按日滚动生成两个文件，且实时可读
	fileDay1 := filepath.Join(logsDir, "audit-2026-12-16.jsonl")
	fileDay2 := filepath.Join(logsDir, "audit-2026-12-17.jsonl")
	if got := l.FilePath(); got != fileDay2 {
		t.Fatalf("expected active rolled file %q, got %q", fileDay2, got)
	}
	raw1, err := os.ReadFile(fileDay1)
	if err != nil {
		t.Fatalf("read day1 audit file failed: %v", err)
	}
	if n := len(strings.Split(strings.TrimSpace(string(raw1)), "\n")); n != 2 {
		t.Fatalf("expected 2 lines in day1 file, got %d", n)
	}
	raw2, err := os.ReadFile(fileDay2)
	if err != nil {
		t.Fatalf("read day2 audit file failed: %v", err)
	}
	if n := len(strings.Split(strings.TrimSpace(string(raw2)), "\n")); n != 3 {
		t.Fatalf("expected 3 lines in day2 file, got %d", n)
	}

	// Recent 默认按 DefaultQueryLimit=3 截断，且从新到旧返回
	recent := l.Recent(Filter{})
	if len(recent) != 3 {
		t.Fatalf("expected 3 recent events, got %d", len(recent))
	}
	if !recent[0].DLPTriggered || recent[1].Outcome != OutcomeCancelled || recent[2].Outcome != OutcomeDenied {
		t.Fatalf("unexpected recent order: %+v", recent)
	}

	// 显式指定 Limit=10 时跨日拼接读取全部 5 条（从新到旧）
	allRecent := l.Recent(Filter{Limit: 10})
	if len(allRecent) != 5 {
		t.Fatalf("expected all 5 events across rolled files, got %d", len(allRecent))
	}
	if allRecent[4].Outcome != OutcomeAllowed || !allRecent[0].DLPTriggered {
		t.Fatalf("unexpected cross-day recent order: %+v", allRecent)
	}

	st := l.Stats()
	if st.TotalRequests != 5 || st.DeniedCount != 1 || st.DLPHits != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	if got := l.Recent(Filter{DLPRule: "openai_key"}); len(got) != 1 {
		t.Fatalf("expected 1 openai_key event, got %d", len(got))
	}

	var exported bytes.Buffer
	if err := l.ExportJSONL(&exported); err != nil {
		t.Fatalf("ExportJSONL failed: %v", err)
	}
	exportedLines := strings.Split(strings.TrimSpace(exported.String()), "\n")
	if len(exportedLines) != 5 {
		t.Fatalf("expected 5 exported lines across rolled files, got %d", len(exportedLines))
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected all 5 audit events in stderr sink, got %d", len(lines))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &m); err != nil {
		t.Fatalf("invalid json slog line: %v", err)
	}

	if err := l.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// 重启重新打开同一审计目录，统计与跨日历史应自动从滚动文件恢复
	l2, err := New(Options{
		FilePath: baseFile,
		Now:      func() time.Time { return day2 },
	})
	if err != nil {
		t.Fatalf("reopen New failed: %v", err)
	}
	defer l2.Close()

	st2 := l2.Stats()
	if st2.TotalRequests != 5 || st2.DeniedCount != 1 || st2.DLPHits != 1 {
		t.Fatalf("expected reloaded stats (5/1/1), got %+v", st2)
	}
	if got := l2.Recent(Filter{Limit: 10}); len(got) != 5 {
		t.Fatalf("expected 5 persisted events after reopen, got %d", len(got))
	}
}

func TestAuditFilterQueryCaseInsensitiveAllFields(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(Options{
		Stderr:       true,
		StderrWriter: &buf,
		FilePath:     filepath.Join(t.TempDir(), "audit.jsonl"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	l.Record(Event{
		Tool:            "run_command",
		Source:          "builtin",
		Outcome:         OutcomeAllowed,
		ExecutionResult: "NonZero_Exit",
		ClientRef:       "Client-Alpha",
		SessionID:       "Sess-XYZ",
		GrantType:       "Workspace_Long",
		Reason:          "Matched_Custom_Rule",
	})

	sessRef := Reference("session", "Sess-XYZ")
	for _, q := range []string{"nonzero_exit", "client-alpha", strings.ToUpper(sessRef), "workspace_long", "matched_custom_rule"} {
		if got := l.Recent(Filter{Query: q}); len(got) != 1 {
			t.Fatalf("expected case-insensitive query %q to match 1 event, got %d", q, len(got))
		}
	}
	if !matchFilter(Event{SessionID: "SESSION:ABC123"}, Filter{}, "", "", "session:abc123") {
		t.Fatal("expected matchFilter to match SessionID case-insensitively")
	}
}

func TestAuditStderrOnlyRecentUsesBoundedMemoryRing(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(Options{
		Stderr:       true,
		StderrWriter: &buf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	l.Record(Event{Tool: "read_file", Source: "builtin", Outcome: OutcomeAllowed})
	l.Record(Event{Tool: "edit_file", Source: "builtin", Outcome: OutcomeDenied, DenyReason: "ERR_READONLY"})

	got := l.Recent(Filter{Limit: 10})
	if len(got) != 2 || got[0].Tool != "edit_file" || got[1].Tool != "read_file" {
		t.Fatalf("expected 2 newest-first events in stderr-only mode, got %+v", got)
	}
	denied := l.Recent(Filter{Outcome: OutcomeDenied})
	if len(denied) != 1 || denied[0].Tool != "edit_file" {
		t.Fatalf("expected filtered stderr-only event, got %+v", denied)
	}
}
