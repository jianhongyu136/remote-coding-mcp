package editing

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
)

func TestFileETagDeterministicAcrossEngines(t *testing.T) {
	eng1, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	eng2, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("hello\nworld\n")
	tag1 := eng1.FileETag("ws", "a/b.txt", raw)
	tag2 := eng2.FileETag("ws", "a/b.txt", raw)
	if len(tag1) != 40 {
		t.Fatalf("expected 40-hex (160-bit) etag, got %q (len=%d)", tag1, len(tag1))
	}
	if tag1 != tag2 {
		t.Fatalf("FileETag must remain stable across engine restarts: %q != %q", tag1, tag2)
	}
	if eng1.FileETag("ws", "a/c.txt", raw) == tag1 {
		t.Fatal("FileETag must differ for different paths")
	}
	if eng1.FileETag("ws2", "a/b.txt", raw) == tag1 {
		t.Fatal("FileETag must differ for different workspaces")
	}
}

func TestExactEditFormatPreservationAndStrictProtection(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	dlpEng, err := dlp.New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatal(err)
	}

	// UTF-8 BOM + mixed EOL (CRLF and LF) + secret + no trailing newline
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte("[client]\r\nendpoint = postgres://u:MySecPass@host:5432/db\ntimeout = 30\r\nretries = 3")...)
	scan := dlpEng.ScanBytes(raw)
	etag := eng.FileETag("app", "config.txt", raw)

	// Missing / wrong etag
	if _, err := eng.ApplyExactEdit(dlpEng, "app", "config.txt", "stdio", raw, scan, etag, "", ExactEditParams{OldString: "timeout = 30", NewString: "timeout = 60"}, 1<<20); !IsCode(err, CodeETagRequired) {
		t.Fatalf("expected ERR_ETAG_REQUIRED, got %v", err)
	}
	if _, err := eng.ApplyExactEdit(dlpEng, "app", "config.txt", "stdio", raw, scan, etag, "deadbeef", ExactEditParams{OldString: "timeout = 30", NewString: "timeout = 60"}, 1<<20); !IsCode(err, CodeETagMismatch) {
		t.Fatalf("expected ERR_ETAG_MISMATCH, got %v", err)
	}

	// Searching hidden value in old_string must fail with ERR_NOT_FOUND
	if _, err := eng.ApplyExactEdit(dlpEng, "app", "config.txt", "stdio", raw, scan, etag, etag, ExactEditParams{OldString: "MySecPass", NewString: "X"}, 1<<20); !IsCode(err, CodeNotFound) {
		t.Fatalf("hidden secret must not match old_string; got %v", err)
	}

	// Editing adjacent ordinary line preserves BOM, secret raw bytes, mixed EOL, and no trailing newline
	out, err := eng.ApplyExactEdit(dlpEng, "app", "config.txt", "stdio", raw, scan, etag, etag, ExactEditParams{
		OldString: "timeout = 30",
		NewString: "timeout = 60",
	}, 1<<20)
	if err != nil {
		t.Fatalf("ApplyExactEdit failed: %v", err)
	}
	expected := append([]byte{0xEF, 0xBB, 0xBF}, []byte("[client]\r\nendpoint = postgres://u:MySecPass@host:5432/db\ntimeout = 60\r\nretries = 3")...)
	if !bytes.Equal(out.Candidate, expected) {
		t.Fatalf("format/secret preservation failed:\ngot:  %q\nwant: %q", string(out.Candidate), string(expected))
	}
	if strings.Contains(out.Preview, "MySecPass") {
		t.Fatalf("preview leaked secret: %s", out.Preview)
	}

	// Strict mode forbids bringing back redacted line in multi-line replacement
	_, err = eng.ApplyExactEdit(dlpEng, "app", "config.txt", "stdio", raw, scan, etag, etag, ExactEditParams{
		OldString: "endpoint = [REDACTED:db_connection_uri]\ntimeout = 30",
		NewString: "endpoint = [REDACTED:db_connection_uri]\ntimeout = 90",
	}, 1<<20)
	if !IsCode(err, CodeProtectedContent) {
		t.Fatalf("strict mode must reject protected line in replace range, got %v", err)
	}
}

func TestExactEditLineBoundaries(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	d, err := dlp.New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, old, replacement, want string }{
		{"one\ntwo", "one\n", "", "two"},
		{"one\r\ntwo\r\n", "\n", "-", "one-two\r\n"},
		{"\ufeff甲\r\n乙\n丙", "甲\n", "丁\n", "\ufeff丁\r\n乙\n丙"},
		{"a\n\nb\nc", "\n", "/", "a//b/c"},
		{"aaa\na\na\nb", "a\n", "x", "aaxxxb"},
		{"aaaa\n\naa", "a", "bb", "bbbbbbbb\n\nbbbb"},
	} {
		raw := []byte(tc.input)
		etag := eng.FileETag("ws", "a.txt", raw)
		out, err := eng.ApplyExactEdit(d, "ws", "a.txt", "user", raw, d.ScanBytes(raw), etag, etag,
			ExactEditParams{OldString: tc.old, NewString: tc.replacement, ReplaceAll: true}, 1024)
		if err != nil {
			t.Fatal(err)
		}
		if string(out.Candidate) != tc.want {
			t.Errorf("%q: got %q want %q", tc.input, out.Candidate, tc.want)
		}
	}
}

func TestHashlineBatchAndConflicts(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	dlpEng, err := dlp.New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatal(err)
	}

	raw := []byte("line1\nline2\nline3\nline4\n")
	scan := dlpEng.ScanBytes(raw)
	etag := eng.FileETag("app", "a.txt", raw)
	lines := SplitRedactedLines(scan.Redacted)
	a1 := FormatAnchor(etag, 1, lines[0])
	a2 := FormatAnchor(etag, 2, lines[1])
	a3 := FormatAnchor(etag, 3, lines[2])
	a4 := FormatAnchor(etag, 4, lines[3])

	// Bad hash
	if _, err := eng.ApplyHashlineEdits(dlpEng, "app", "a.txt", "stdio", raw, scan, etag, etag, []HashlineOp{
		{Op: "replace", Anchor: "2:0000", Content: "x"},
	}, 1<<20); !IsCode(err, CodeHashMismatch) {
		t.Fatalf("expected ERR_HASH_MISMATCH, got %v", err)
	}

	// Accidental LINE:HASH| prefix rejected
	if _, err := eng.ApplyHashlineEdits(dlpEng, "app", "a.txt", "stdio", raw, scan, etag, etag, []HashlineOp{
		{Op: "replace", Anchor: a2, Content: a2 + "|line2_mod"},
	}, 1<<20); !IsCode(err, CodeInvalidParams) {
		t.Fatalf("expected ERR_INVALID_PARAMS for accidental prefix, got %v", err)
	}

	// Duplicate gap insert (insert_after 1 == insert_before 2) -> ERR_OVERLAPPING_EDITS
	if _, err := eng.ApplyHashlineEdits(dlpEng, "app", "a.txt", "stdio", raw, scan, etag, etag, []HashlineOp{
		{Op: "insert_after", Anchor: a1, Content: "x"},
		{Op: "insert_before", Anchor: a2, Content: "y"},
	}, 1<<20); !IsCode(err, CodeOverlappingEdits) {
		t.Fatalf("expected ERR_OVERLAPPING_EDITS for same gap, got %v", err)
	}

	// Valid multi-op batch: insert_before 1, replace 2..3, insert_after 4
	out, err := eng.ApplyHashlineEdits(dlpEng, "app", "a.txt", "stdio", raw, scan, etag, etag, []HashlineOp{
		{Op: "insert_before", Anchor: a1, Content: "header"},
		{Op: "replace", Anchor: a2, EndAnchor: a3, Content: "midA\nmidB"},
		{Op: "insert_after", Anchor: a4, Content: "footer"},
	}, 1<<20)
	if err != nil {
		t.Fatalf("batch edit failed: %v", err)
	}
	want := "header\nline1\nmidA\nmidB\nline4\nfooter\n"
	if string(out.Candidate) != want {
		t.Fatalf("got:\n%q\nwant:\n%q", string(out.Candidate), want)
	}

	// Deleting all lines produces empty body with no invented newline
	delOut, err := eng.ApplyHashlineEdits(dlpEng, "app", "a.txt", "stdio", raw, scan, etag, etag, []HashlineOp{
		{Op: "delete", Anchor: a1, EndAnchor: a4},
	}, 1<<20)
	if err != nil {
		t.Fatalf("delete all failed: %v", err)
	}
	if len(delOut.Candidate) != 0 {
		t.Fatalf("expected empty file after deleting all lines, got %q", string(delOut.Candidate))
	}
}

func TestReversibleInPlaceRetentionAndMisuseRejection(t *testing.T) {
	eng, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	dlpEng, err := dlp.New(config.DLPConfig{Mode: config.DLPModeReversible})
	if err != nil {
		t.Fatal(err)
	}

	raw := []byte("a = 1\ndb = postgres://u:TopSecret@host:5432/db\nb = 2\n")
	scan := dlpEng.ScanBytes(raw)
	etag := eng.FileETag("app", "cfg.toml", raw)

	readView := dlpEng.RenderReadView(scan, "userA", etag)
	visLines := SplitRedactedLines(readView)
	canonLines := SplitRedactedLines(scan.Redacted)

	// Anchor computed from canonical line (excluding reversible tag)
	a1 := FormatAnchor(etag, 1, canonLines[0])
	a3 := FormatAnchor(etag, 3, canonLines[2])

	// Valid in-place retention inside multi-line replace with natural shift from insert_before
	out, err := eng.ApplyHashlineEdits(dlpEng, "app", "cfg.toml", "userA", raw, scan, etag, etag, []HashlineOp{
		{Op: "insert_before", Anchor: a1, Content: "# comment"},
		{Op: "replace", Anchor: a1, EndAnchor: a3, Content: "a = 10\n" + visLines[1] + "\nb = 20"},
	}, 1<<20)
	if err != nil {
		t.Fatalf("expected valid reversible in-place retention to succeed, got %v", err)
	}
	if !out.SensitiveKept {
		t.Fatalf("expected SensitiveKept=true")
	}
	want := "# comment\na = 10\ndb = postgres://u:TopSecret@host:5432/db\nb = 20\n"
	if string(out.Candidate) != want {
		t.Fatalf("got:\n%q\nwant:\n%q", string(out.Candidate), want)
	}
	// Preview must NOT include reversible tag
	if strings.Contains(out.Preview, "[REDACTED:db_connection_uri:") {
		t.Fatalf("preview must use untagged marker, got:\n%s", out.Preview)
	}

	// Misuse 1: copying tag to another line -> rejected
	if _, err := eng.ApplyHashlineEdits(dlpEng, "app", "cfg.toml", "userA", raw, scan, etag, etag, []HashlineOp{
		{Op: "replace", Anchor: a1, EndAnchor: a3, Content: visLines[1] + "\n" + visLines[1] + "\nb = 20"},
	}, 1<<20); !IsCode(err, CodeProtectedContent) {
		t.Fatalf("copying reversible tag must be rejected, got %v", err)
	}

	// Misuse 2: different principal using userA's tag -> rejected
	if _, err := eng.ApplyHashlineEdits(dlpEng, "app", "cfg.toml", "userB", raw, scan, etag, etag, []HashlineOp{
		{Op: "replace", Anchor: a1, EndAnchor: a3, Content: "a = 10\n" + visLines[1] + "\nb = 20"},
	}, 1<<20); !IsCode(err, CodeProtectedContent) {
		t.Fatalf("cross-principal tag must be rejected, got %v", err)
	}

	// Safe in-line edit on protected line: changing non-sensitive text while keeping the reversible tag intact
	// and keeping the restored secret covered by DLP must succeed without interrupting the agent.
	outSafe, err := eng.ApplyHashlineEdits(dlpEng, "app", "cfg.toml", "userA", raw, scan, etag, etag, []HashlineOp{
		{Op: "replace", Anchor: a1, EndAnchor: a3, Content: "a = 10\nother_" + visLines[1] + "\nb = 20"},
	}, 1<<20)
	if err != nil {
		t.Fatalf("safe in-line edit on protected line should succeed in reversible mode, got %v", err)
	}
	if !outSafe.SensitiveKept {
		t.Fatalf("expected SensitiveKept=true on safe in-line edit")
	}
	wantSafe := strings.Replace(want, "# comment\na = 10\ndb = ", "a = 10\nother_db = ", 1)
	if string(outSafe.Candidate) != wantSafe {
		t.Fatalf("expected original secret restored alongside edited prefix, got:\n%q\nwant:\n%q", string(outSafe.Candidate), wantSafe)
	}

	// Replacing a protected line with clean non-sensitive text (omitting the marker) must succeed without leaking.
	outDrop, err := eng.ApplyHashlineEdits(dlpEng, "app", "cfg.toml", "userA", raw, scan, etag, etag, []HashlineOp{
		{Op: "replace", Anchor: a1, EndAnchor: a3, Content: "a = 10\ndb = getDBFromEnv()\nb = 20"},
	}, 1<<20)
	if err != nil {
		t.Fatalf("replacing protected line with non-sensitive text should succeed in reversible mode, got %v", err)
	}
	if got := string(outDrop.Candidate); got != "a = 10\ndb = getDBFromEnv()\nb = 20\n" {
		t.Fatalf("unexpected candidate after replacing protected line: %q", got)
	}

	// Misuse 3: mutating surrounding context such that restored secret is NO LONGER covered by DLP -> rejected!
	rawAssign := []byte("api_key = \"super-secret-value-12345\"\n")
	scanAssign := dlpEng.ScanBytes(rawAssign)
	etagAssign := eng.FileETag("app", "secret.toml", rawAssign)
	visAssign := SplitRedactedLines(dlpEng.RenderReadView(scanAssign, "userA", etagAssign))
	canonAssign := SplitRedactedLines(scanAssign.Redacted)
	aAssign := FormatAnchor(etagAssign, 1, canonAssign[0])
	// Renaming "api_key" to "note" removes the secret_assignment key prefix and would expose the restored value on next read.
	brokenLine := strings.Replace(visAssign[0], "api_key", "note", 1)
	if _, err := eng.ApplyHashlineEdits(dlpEng, "app", "secret.toml", "userA", rawAssign, scanAssign, etagAssign, etagAssign, []HashlineOp{
		{Op: "replace", Anchor: aAssign, Content: brokenLine},
	}, 1<<20); !IsCode(err, CodeProtectedContent) {
		t.Fatalf("context edit that exposes restored secret must be rejected, got %v", err)
	}
}
