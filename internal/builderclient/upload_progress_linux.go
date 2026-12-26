package builderclient

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// ackedBytes is how many bytes the peer has acknowledged on conn so far.
func ackedBytes(conn syscall.RawConn) (uint64, bool) {
	var info *unix.TCPInfo
	var infoErr error
	if err := conn.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || infoErr != nil {
		return 0, false
	}
	return info.Bytes_acked, true
}
