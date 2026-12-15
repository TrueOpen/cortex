//go:build !unix

package casclient

import (
	"os"
	"strconv"
	"strings"
)

func tryAcquireSpoolFlock(lockPath string) (unlock func(), acquired bool, err error) {
	if raw, rErr := os.ReadFile(lockPath); rErr == nil {
		if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 0 {
			if _, fErr := os.FindProcess(pid); fErr == nil && pid == os.Getpid() {
				return nil, false, nil
			}
		}
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, false, err
	}
	_, _ = f.WriteString(strconv.Itoa(os.Getpid()))
	return func() {
		_ = f.Close()
	}, true, nil
}
