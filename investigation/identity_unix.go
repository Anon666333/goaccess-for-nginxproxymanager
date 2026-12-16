//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
)

const logOpenFlags = syscall.O_RDONLY | syscall.O_NONBLOCK

func fileID(_ *os.File, info os.FileInfo) (string, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("source has no inode identity")
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), nil
}
