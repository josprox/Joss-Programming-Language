//go:build !unix

package main

import "os"

func peakRSSBytes(_ *os.ProcessState) int64 {
	return 0
}
