//go:build windows

package sandbox

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func replaceFileWindows(srcTmp, dst string) error {
	fromPtr, err := windows.UTF16PtrFromString(srcTmp)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func moveFileNoOverwriteWindows(src, dst string) error {
	fromPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	// 不带 MOVEFILE_REPLACE_EXISTING，Windows 内核级拒绝覆盖已存在目标
	err = windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_WRITE_THROUGH)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return os.ErrExist
	}
	return err
}
