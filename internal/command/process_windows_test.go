//go:build windows

package command

import (
	"strings"
	"testing"
)

func TestBuildWindowsBatchCmdLineQuotesCommaAndEquals(t *testing.T) {
	cmdLine := buildWindowsBatchCmdLine(
		`C:\Windows\System32\cmd.exe`,
		`C:\tools\mvn.cmd`,
		[]string{"test", "-DskipTests=true", "--tags=a,b", "--dir=sub\\", "plain arg"},
	)
	for _, want := range []string{`"-DskipTests=true"`, `"--tags=a,b"`, `"--dir=sub\\"`, `"plain arg"`} {
		if !strings.Contains(cmdLine, want) {
			t.Fatalf("expected batch command line to quote %s, got: %s", want, cmdLine)
		}
	}
}
