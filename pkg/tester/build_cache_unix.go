//go:build unix

package tester

import (
	"os"
	"syscall"
)

func privateCacheDir(dir string) bool {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return false
	}
	st, err := os.Lstat(dir)
	return err == nil && st.IsDir() && privateCacheOwner(st)
}

func privateCacheOwner(st os.FileInfo) bool {
	owner, ok := st.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid()) && st.Mode().Perm()&0077 == 0
}

func privateCacheFile(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode().IsRegular() && privateCacheOwner(st)
}
