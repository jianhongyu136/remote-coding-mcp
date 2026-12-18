package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

func TestFinishCopiedMovePreservesInterveningSave(t *testing.T) {
	for _, change := range []string{"none", "replace", "append", "destination"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			ws, err := OpenWorkspace(config.WorkspaceConfig{ID: "app", Path: dir}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			src := filepath.Join(dir, "original")
			dst := filepath.Join(dir, "copy")
			write := func(name, body string) {
				t.Helper()
				if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(src, "old")
			write(dst, "old")
			before, err := os.Stat(src)
			if err != nil {
				t.Fatal(err)
			}
			copied, err := os.Stat(dst)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "replace":
				write(src+".tmp", "new")
				if err := os.Rename(src+".tmp", src); err != nil {
					t.Fatal(err)
				}
			case "append":
				write(src, "old edited")
			case "destination":
				write(dst, "changed copy")
			}
			err = ws.finishCopiedMove("original", "copy", before, copied)
			if change == "none" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(src); !os.IsNotExist(err) {
					t.Fatalf("source still present: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrCommitUncertain) {
				t.Fatalf("expected conflict, got %v", err)
			}
			want := map[string]string{"replace": "new", "append": "old edited", "destination": "old"}[change]
			if got, err := os.ReadFile(src); err != nil || string(got) != want {
				t.Fatalf("unexpected source %q, %v", got, err)
			}
		})
	}
}
