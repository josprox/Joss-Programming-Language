package tester

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestBuildCacheWindowsWorkingDirectoryAliases(t *testing.T) {
	isolatedTestCache(t)
	long, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const file = "sample_test.joss"
	if err := os.WriteFile(filepath.Join(long, file), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, alias string) {
		t.Helper()
		t.Chdir(alias)
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("logical %q, physical %q", cwd, long)
		c := newTestBuildCache()
		if c == nil {
			t.Fatal("private cache unavailable")
		}
		for _, path := range []string{file, filepath.Join(alias, file), filepath.Join(long, file)} {
			if c.entry(path, "", []byte("test")) == nil {
				t.Errorf("cache bypassed for %q", path)
			}
		}
	}
	t.Run("case", func(t *testing.T) {
		alias := strings.ToUpper(long)
		if _, err := os.Stat(alias); err != nil {
			t.Skip("case-sensitive volume")
		}
		check(t, alias)
	})
	t.Run("short", func(t *testing.T) {
		name, err := windows.UTF16PtrFromString(long)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]uint16, 32768)
		n, err := windows.GetShortPathName(name, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || n >= uint32(len(buf)) {
			t.Fatalf("GetShortPathName: %v, length %d", err, n)
		}
		alias := windows.UTF16ToString(buf[:n])
		if strings.EqualFold(alias, long) {
			t.Skip("volume has no short names")
		}
		check(t, alias)
	})
}
