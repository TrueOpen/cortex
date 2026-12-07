//go:build !unix

package imgvid

import "os/exec"

// killProcessGroup leaves the default: a cancelled context kills the program
// Cortex started.
func killProcessGroup(*exec.Cmd) {}
