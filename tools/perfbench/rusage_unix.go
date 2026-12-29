//go:build unix

package main

import (
	"os"
	"runtime"
	"syscall"
)

func peakRSSBytes(ps *os.ProcessState) int64 {
	if ps == nil {
		return 0
	}
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil || ru.Maxrss <= 0 {
		return 0
	}
	// Darwin/iOS report child-local ru_maxrss in bytes. On Linux, wait4
	// ru_maxrss inherits the parent process hiwater_rss across fork/execve,
	// so do not misreport the parent Go process RSS as the child peak.
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		return int64(ru.Maxrss)
	}
	return 0
}
