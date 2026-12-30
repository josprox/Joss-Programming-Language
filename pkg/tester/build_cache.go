package tester

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// Keep one non-executable entry per source path. Only a successfully
// verified and compiled image is eligible. Results never enter this cache.
type testBuildCache struct {
	dir      string
	compiler [sha256.Size]byte
}

type testBuildEntry struct {
	path string
	file string
	key  [sha256.Size]byte
}

// The analyzer and lowering can consult files outside the source unit.
// Reject nested projects and paths that escape the current working tree.
func cacheableDirectory(dir string) bool {
	for _, name := range []string{"plugins", "app/views", "assets", "public", "env.joss", ".env"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func cacheableSource(cwd, file string) bool {
	abs, err := filepath.Abs(file)
	if err != nil {
		return false
	}
	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(cwd, abs)
	if err != nil || !filepath.IsLocal(rel) {
		// Windows may return an 8.3 working directory while the caller
		// supplies its long form. Only substitute the directory prefix.
		rel, err = filepath.Rel(root, abs)
		if err != nil || !filepath.IsLocal(rel) {
			return false
		}
	}
	// Resolve the same working-directory prefix on both sides (for example
	// /var -> /private/var on macOS). Keep the original path components
	// until symlinks are resolved, including a possible link followed by "..".
	if !filepath.IsAbs(file) {
		if filepath.VolumeName(file) != "" {
			return false
		}
		file = cwd + string(filepath.Separator) + file
	}
	actual, err := filepath.EvalSymlinks(file)
	if err != nil || actual != filepath.Join(root, rel) {
		return false
	}
	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		if !cacheableDirectory(dir) {
			return false
		}
		if _, err := os.Lstat(filepath.Join(dir, "joss.yaml")); !os.IsNotExist(err) {
			return false
		}
	}
	return cacheableProject()
}

func cacheableProject() bool {
	for _, key := range []string{"JOSS_SUPPRESS_COMPLEXITY", "JOSS_VERIFY_IR_PASSES", "JOSS_HOT_RELOAD_URL", "JOSS_ENV_KEY", "JOSS_MASTER_KEY"} {
		if os.Getenv(key) != "" {
			return false
		}
	}
	return cacheableDirectory(".")
}

func newTestBuildCache() *testBuildCache {
	if !cacheableProject() {
		return nil
	}
	base, err := os.UserCacheDir()
	if err != nil || !filepath.IsAbs(base) {
		return nil
	}
	// Resolve both paths before accepting redirected cache locations.
	// A missing user cache directory is not a reason to create a project tree.
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return nil
	}
	dir := filepath.Join(base, "joss-test-v1")
	cwd, err := os.Getwd()
	if err != nil {
		return nil
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		return nil
	}
	if rel, e := filepath.Rel(cwd, dir); e == nil && filepath.IsLocal(rel) {
		return nil
	}
	if !privateCacheDir(dir) {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	f, err := os.Open(exe)
	if err != nil {
		return nil
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return nil
	}
	c := &testBuildCache{dir: dir}
	copy(c.compiler[:], h.Sum(nil))
	return c
}

func (c *testBuildCache) entry(file, prelude string, data []byte) *testBuildEntry {
	// Earlier suites can create files visible to the next compilation.
	if c == nil || !privateCacheDir(c.dir) {
		return nil
	}
	cwd, err := os.Getwd()
	if err != nil || !cacheableSource(cwd, file) {
		return nil
	}
	h := sha256.New()
	fmt.Fprintf(h, "test-v1\x00%s\x00%s\x00%s\x00%s\x00", runtime.GOOS, runtime.GOARCH, cwd, file)
	e := &testBuildEntry{file: file, path: filepath.Join(c.dir, hex.EncodeToString(h.Sum(nil))+".bin")}
	h.Write(c.compiler[:])
	fmt.Fprintf(h, "%d:", len(prelude))
	io.WriteString(h, prelude)
	h.Write(data)
	copy(e.key[:], h.Sum(nil))
	return e
}

const maxTestImage = 64 << 20

func (e *testBuildEntry) digest(image []byte) []byte {
	h := sha256.New()
	h.Write(e.key[:])
	h.Write(image)
	return h.Sum(nil)
}

func (e *testBuildEntry) load() []byte {
	if e == nil {
		return nil
	}
	info, err := os.Lstat(e.path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= sha256.Size || info.Size() > maxTestImage+sha256.Size {
		return nil
	}
	f, err := os.Open(e.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || info.Size() != opened.Size() || !privateCacheFile(f) {
		return nil
	}
	b := make([]byte, info.Size())
	_, err = io.ReadFull(f, b)
	if err != nil || !bytes.Equal(b[:sha256.Size], e.digest(b[sha256.Size:])) {
		return nil
	}
	return b[sha256.Size:]
}

func (e *testBuildEntry) store(bin string) {
	cwd, err := os.Getwd()
	if e == nil || err != nil || !cacheableSource(cwd, e.file) || !privateCacheDir(filepath.Dir(e.path)) {
		return
	}
	st, err := os.Stat(bin)
	if err != nil || st.Size() <= 0 || st.Size() > maxTestImage {
		return
	}
	image, err := os.ReadFile(bin)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(e.path), ".new-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	if !privateCacheFile(tmp) {
		tmp.Close()
		return
	}
	_, err = tmp.Write(e.digest(image))
	if err == nil {
		_, err = tmp.Write(image)
	}
	if closeErr := tmp.Close(); err == nil && closeErr == nil {
		_ = os.Rename(tmp.Name(), e.path)
	}
}
