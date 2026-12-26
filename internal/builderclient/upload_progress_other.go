//go:build !linux

package builderclient

import "syscall"

func ackedBytes(syscall.RawConn) (uint64, bool) { return 0, false }
