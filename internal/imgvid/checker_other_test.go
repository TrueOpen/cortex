//go:build !unix

package imgvid

func processAlive(int) bool { return false }
