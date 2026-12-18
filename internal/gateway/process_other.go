//go:build !windows

package gateway

import "os/exec"

func configureStdioCmd(_ *exec.Cmd) {}
