//go:build !unix && !windows

package tester

import "os"

func privateCacheDir(string) bool    { return false }
func privateCacheFile(*os.File) bool { return false }
