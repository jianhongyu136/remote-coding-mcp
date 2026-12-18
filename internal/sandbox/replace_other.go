//go:build !windows

package sandbox

import "os"

func replaceFileWindows(srcTmp, dst string) error {
	return os.Rename(srcTmp, dst)
}

func moveFileNoOverwriteWindows(src, dst string) error {
	return os.Rename(src, dst)
}
