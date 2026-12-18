package gui

import (
	"slices"
	"testing"
)

func TestStringListFieldOperations(t *testing.T) {
	var f stringListField

	// Set normalizes whitespace, drops empty entries, and clears Draft.
	f.Draft = "stale"
	f.Set([]string{" *.secret ", "secrets/**", "", "   "})
	if !slices.Equal(f.Items, []string{"*.secret", "secrets/**"}) {
		t.Fatalf("unexpected items after Set: %#v", f.Items)
	}
	if f.Draft != "" {
		t.Fatalf("expected empty draft after Set, got %q", f.Draft)
	}

	// AddOne trims, ignores empty/duplicate, appends new items.
	if f.AddOne("   ") {
		t.Fatalf("expected empty AddOne to return false")
	}
	if f.AddOne("*.secret") {
		t.Fatalf("expected duplicate AddOne to return false")
	}
	if !f.AddOne("  .env.local  ") {
		t.Fatalf("expected new AddOne to return true")
	}
	if !slices.Equal(f.Items, []string{"*.secret", "secrets/**", ".env.local"}) {
		t.Fatalf("unexpected items after AddOne: %#v", f.Items)
	}

	// RemoveAt removes by index and ignores out-of-range indices.
	f.RemoveAt(-1)
	f.RemoveAt(99)
	f.RemoveAt(1)
	if !slices.Equal(f.Items, []string{"*.secret", ".env.local"}) {
		t.Fatalf("unexpected items after RemoveAt: %#v", f.Items)
	}

	// Reset clears both items and draft.
	f.Draft = "pending"
	f.Reset()
	if len(f.Items) != 0 || f.Draft != "" {
		t.Fatalf("expected empty field after Reset, got items=%#v draft=%q", f.Items, f.Draft)
	}
}

func TestStringListFieldParsingAndPaste(t *testing.T) {
	// SplitComma=true splits on English/Chinese commas, semicolons, and newlines.
	var tags stringListField
	tags.AddRaw("mcp:read, mcp:write，mcp:exec; custom:a；custom:b\nmcp:read\r\n custom:c ", true)
	wantTags := []string{"mcp:read", "mcp:write", "mcp:exec", "custom:a", "custom:b", "custom:c"}
	if !slices.Equal(tags.Items, wantTags) {
		t.Fatalf("AddRaw(splitComma=true) got %#v, want %#v", tags.Items, wantTags)
	}

	// SplitComma=false preserves commas inside filesystem paths, splitting only on newlines.
	var dirs stringListField
	dirs.AddRaw("C:\\Tools,v2\\bin\nD:\\SDK\\bin\r\nC:\\Tools,v2\\bin", false)
	wantDirs := []string{"C:\\Tools,v2\\bin", "D:\\SDK\\bin"}
	if !slices.Equal(dirs.Items, wantDirs) {
		t.Fatalf("AddRaw(splitComma=false) got %#v, want %#v", dirs.Items, wantDirs)
	}

	// shouldSplitPaste matches split rules accurately.
	if !shouldSplitPaste("a,b", true) {
		t.Fatalf("expected comma paste to split when splitComma=true")
	}
	if shouldSplitPaste("C:\\Tools,v2\\bin", false) {
		t.Fatalf("expected comma paste NOT to split when splitComma=false")
	}
	if !shouldSplitPaste("C:\\Tools\\bin\nD:\\SDK\\bin", false) {
		t.Fatalf("expected multiline paste to split even when splitComma=false")
	}
	if shouldSplitPaste("single-token", true) {
		t.Fatalf("expected single token paste not to hijack paste")
	}
}

func TestStringListFieldEffectiveAndCommitDraft(t *testing.T) {
	var f stringListField
	f.Set([]string{"git status"})
	f.Draft = "go test ./..., git status, go vet ./..."

	// Effective merges Items + unsubmitted Draft without mutating Items or Draft.
	got := f.Effective(true)
	want := []string{"git status", "go test ./...", "go vet ./..."}
	if !slices.Equal(got, want) {
		t.Fatalf("Effective got %#v, want %#v", got, want)
	}
	if len(f.Items) != 1 || f.Draft == "" {
		t.Fatalf("Effective should not mutate field state: items=%#v draft=%q", f.Items, f.Draft)
	}

	// CommitDraft moves draft tokens into Items and clears Draft.
	if added := f.CommitDraft(true); added != 2 {
		t.Fatalf("expected CommitDraft to report 2 added items, got %d", added)
	}
	if !slices.Equal(f.Items, want) {
		t.Fatalf("CommitDraft items got %#v, want %#v", f.Items, want)
	}
	if f.Draft != "" {
		t.Fatalf("expected CommitDraft to clear Draft, got %q", f.Draft)
	}
}

func TestViewListFieldsDirtyAndPatchWithUnsubmittedDraft(t *testing.T) {
	snap := ViewSnapshot{
		ListenAddr:           "127.0.0.1:8080",
		Transport:            "http",
		MinProtocolVersion:   "2025-11-25",
		GlobalExtraBlacklist: []string{"*.secret"},
	}
	snap.Exec.ToolDirs = []string{"C:\\Tools,v1\\bin"}
	snap.OAuth.Enabled = true
	snap.OAuth.Mode = "builtin"
	snap.OAuth.RequiredScopes = []string{"mcp:read"}

	view := &View{snap: snap}
	view.syncFormsFromSnapshot(snap)

	if ds := view.computeDirtyState(); ds.HasUnsaved || ds.HasFormEdits {
		t.Fatalf("expected clean dirty state right after sync, got %+v", ds)
	}

	// Typing into Draft without pressing Enter should immediately mark dirty and be captured in patch.
	view.globalExtraBL.Draft = "secrets/**, private/*.key"
	view.execToolDirs.Draft = "D:\\My,Tools\\bin"
	view.oauthRequiredScopes.Draft = "mcp:write"

	ds := view.computeDirtyState()
	if !ds.GlobalBLDirty || !ds.ExecRulesDirty || !ds.OAuthDirty {
		t.Fatalf("expected GlobalBLDirty, ExecRulesDirty, and OAuthDirty, got %+v", ds)
	}

	patch := view.captureFormPatch(ds)
	if !slices.Equal(patch.globalBL, []string{"*.secret", "secrets/**", "private/*.key"}) {
		t.Fatalf("unexpected patched blacklist: %#v", patch.globalBL)
	}
	if !slices.Equal(patch.execToolDirs, []string{"C:\\Tools,v1\\bin", "D:\\My,Tools\\bin"}) {
		t.Fatalf("unexpected patched tool_dirs (comma in path must be preserved): %#v", patch.execToolDirs)
	}
	if !slices.Equal(patch.oauthRequiredScopes, []string{"mcp:read", "mcp:write"}) {
		t.Fatalf("unexpected patched required_scopes: %#v", patch.oauthRequiredScopes)
	}
}
