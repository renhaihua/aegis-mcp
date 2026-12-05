//go:build !windows

package handler

import (
	"os"
	"syscall"
)

// fileInode returns the inode for rotation detection; 0 when unavailable.
func fileInode(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
