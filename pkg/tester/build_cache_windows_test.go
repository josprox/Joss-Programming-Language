package tester

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// A private parent directory alone does not select the owner for an
// elevated token. Check the file itself after publication.
func TestWindowsCachePublishedFileSecurity(t *testing.T) {
	isolatedTestCache(t)
	c := newTestBuildCache()
	if c == nil {
		t.Fatal("private cache unavailable")
	}
	const source = "sample_test.joss"
	if err := os.WriteFile(source, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	entry := c.entry(source, "", []byte("test"))
	if entry == nil {
		t.Fatal("no cache entry")
	}
	bin := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(bin, []byte("image"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := entry.store(bin); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(entry.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("cache image DACL is not protected: control=%#x err=%v", control, err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		t.Fatalf("expected exactly one ACE: %v", err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	if ace.Header.AceFlags != 0 || !privateCacheFile(f) {
		t.Fatalf("expected explicit owner-only ACE, flags=%#x", ace.Header.AceFlags)
	}
}

func TestWindowsCacheRejectsInheritedFile(t *testing.T) {
	dir := isolatedTestCache(t)
	if !privateCacheDir(dir) {
		t.Fatal("private cache unavailable")
	}
	f, err := os.CreateTemp(dir, "inherited-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if privateCacheFile(f) {
		t.Fatal("inherited cache file admitted")
	}
}

func TestWindowsCachePublicationDuringRead(t *testing.T) {
	dir := isolatedTestCache(t)
	if !privateCacheDir(dir) {
		t.Fatal("private cache unavailable")
	}
	makeImage := func(text string) string {
		t.Helper()
		name, err := writeCacheTemp(dir, nil, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return name
	}
	dest := makeImage("old")
	from := makeImage("new")
	reader, err := os.Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	// The read handle denies FILE_SHARE_DELETE. First prove that a
	// single rename fails on this filesystem and leaves the old file intact.
	err = os.Rename(from, dest)
	if err == nil {
		t.Skip("filesystem permits replacement while open")
	}
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatal(err)
	}
	t.Logf("blocked rename: %v", err)
	if b, err := os.ReadFile(dest); err != nil || string(b) != "old" {
		t.Fatalf("old cache changed: %q %v", b, err)
	}
	done := make(chan error, 1)
	time.AfterFunc(time.Millisecond, func() { done <- reader.Close() })
	err = publishCacheFile(from, dest)
	if closeErr := <-done; closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dest); err != nil || string(b) != "new" {
		t.Fatalf("replacement failed: %q %v", b, err)
	}
}
