//go:build windows

package handler

import "os"

// fileInode is not available on Windows; rotation is then detected only by
// size shrinking, which the caller already handles.
func fileInode(_ os.FileInfo) uint64 { return 0 }
