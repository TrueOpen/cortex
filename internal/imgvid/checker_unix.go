//go:build unix

package imgvid

import (
	"os/exec"
	"syscall"
)

// killProcessGroup runs the checker in a process group of its own and makes a
// cancelled context kill the whole group, not only the program Cortex
// started. A checker entry is typically a wrapper script that waits for a
// host GPU lock and then runs the checker: killing only the script would
// leave the checker running and holding the lock, and Wait would block on its
// output pipes until it finished.
func killProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
