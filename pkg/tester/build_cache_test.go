package tester

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func isolatedTestCache(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LOCALAPPDATA", home)
	case "darwin":
		t.Setenv("HOME", home)
		if err := os.MkdirAll(filepath.Join(home, "Library", "Caches"), 0700); err != nil {
			t.Fatal(err)
		}
	default:
		t.Setenv("XDG_CACHE_HOME", home)
	}
	for _, k := range []string{"JOSS_SUPPRESS_COMPLEXITY", "JOSS_VERIFY_IR_PASSES", "JOSS_HOT_RELOAD_URL", "JOSS_MASTER_KEY", "JOSS_ENV_KEY"} {
		t.Setenv(k, "")
	}
	t.Chdir(t.TempDir())
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(base, "joss-test-v1")
}

func TestTestBuildCacheInvalidation(t *testing.T) {
	dir := isolatedTestCache(t)
	c := newTestBuildCache()
	if c == nil {
		t.Fatal("private cache unavailable")
	}
	const file = "a_test.joss"
	pre := nativeTestPrelude("")
	data := []byte("test source")
	for _, path := range []string{file, "b_test.joss"} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := c.entry(file, pre, data)
	if e == nil {
		t.Fatal("missing entry")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "test_runner")
	image := []byte("image")
	if err := os.WriteFile(bin, image, 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.store(bin); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	if got := e.load(); !bytes.Equal(got, image) {
		t.Fatalf("unexpected image %q", got)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(e.path, 0666); err != nil {
			t.Fatal(err)
		}
		if e.load() != nil {
			t.Fatal("insecure file accepted")
		}
		if err := os.Chmod(e.path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("different directory", func(t *testing.T) {
		t.Chdir(t.TempDir())
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		if c.entry(file, pre, data).load() != nil {
			t.Fatal("stale image after cwd change")
		}
	})
	t.Run("cache inside project", func(t *testing.T) {
		t.Chdir(filepath.Dir(dir))
		if newTestBuildCache() != nil {
			t.Fatal("cache under project allowed")
		}
	})
	changed := *c
	changed.compiler[0] ^= 1
	for k, entry := range map[string]*testBuildEntry{
		"compiler": changed.entry(file, pre, data),
		"source":   c.entry(file, pre, []byte("test sourcE")),
		"filter":   c.entry(file, nativeTestPrelude("name"), data),
		"prelude":  c.entry(file, pre+" ", data),
		"path":     c.entry("b_test.joss", pre, data),
	} {
		if entry.load() != nil {
			t.Errorf("stale image after %s changed", k)
		}
	}
	for _, name := range []string{"plugins", "app/views", "assets", "public", "env.joss", ".env"} {
		t.Run(name, func(t *testing.T) {
			if err := os.MkdirAll(name, 0700); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(name)
			if c.entry(file, pre, data) != nil {
				t.Fatal("external project input allowed")
			}
		})
	}
	for _, key := range []string{"JOSS_VERIFY_IR_PASSES", "JOSS_HOT_RELOAD_URL", "JOSS_SUPPRESS_COMPLEXITY", "JOSS_ENV_KEY", "JOSS_MASTER_KEY"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "1")
			if c.entry(file, pre, data) != nil {
				t.Fatal("environment-sensitive build allowed")
			}
		})
	}
	if err := os.WriteFile(e.path, bytes.Repeat([]byte("x"), 60), 0600); err != nil {
		t.Fatal(err)
	}
	if e.load() != nil {
		t.Fatal("corrupt image accepted")
	}
	if err := os.Rename(dir, dir+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if c.entry(file, pre, data) != nil {
		t.Fatal("untrusted directory accepted")
	}
}

func TestTestBuildCacheExecutesEveryTime(t *testing.T) {
	dir := isolatedTestCache(t)
	const file = "a_test.joss"
	write := func(src string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`test("check",func(){
    assertEqual(env("VISIBLE_TEST_VALUE"), "one")
})
test("second",func(){assertTrue(true)})`)
	r := NewRunner()
	r.CacheBuilds = true
	run := func(label string, passed, failed int) *TestReport {
		t.Helper()
		start := time.Now()
		report, err := r.Run(file)
		t.Logf("%s %v", label, time.Since(start))
		if err != nil || report.TotalPassed != passed || report.TotalFailed != failed {
			t.Fatalf("%s: %+v err=%v", label, report, err)
		}
		return report
	}
	r.Env["VISIBLE_TEST_VALUE"] = "one"
	run("cold", 2, 0)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries %v %v", entries, err)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	r.Env["VISIBLE_TEST_VALUE"] = "two"
	run("warm", 1, 1)
	next, err := os.Stat(filepath.Join(dir, entries[0].Name()))
	if err != nil || !os.SameFile(info, next) {
		t.Fatal("unchanged entry rebuilt")
	}
	r.Filter = "SECOND"
	run("filter changed", 1, 0)
	r.Filter = ""
	write(`test("early",func(){assertTrue(true)})
throw "late failure"`)
	for _, label := range []string{"source changed", "warm crash"} {
		report := run(label, 1, 1)
		cases := report.Suites[0].Cases
		if len(cases) != 2 || cases[0].Name != "early" || !cases[0].Passed || !strings.Contains(cases[1].Error, "late failure") {
			t.Fatalf("%+v", cases)
		}
	}
	write("public func broken(")
	bad := run("syntax", 0, 1)
	if !strings.Contains(bad.Suites[0].Cases[0].Error, "syntax error in test file") {
		t.Fatalf("%+v", bad)
	}
	write("int $bad = \"wrong\"")
	bad = run("semantic", 0, 1)
	if !strings.Contains(bad.Suites[0].Cases[0].Error, "semantic error in test file") {
		t.Fatalf("%+v", bad)
	}
}

func TestBuildCacheProjectBoundaries(t *testing.T) {
	isolatedTestCache(t)
	c := newTestBuildCache()
	if c == nil {
		t.Fatal("private cache unavailable")
	}
	ext := filepath.Join(t.TempDir(), "outside_test.joss")
	inside := filepath.Join("inner", "tests", "inner_test.joss")
	if err := os.MkdirAll(filepath.Dir(inside), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ext, inside} {
		if err := os.WriteFile(name, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	eligible := func(path string) bool { return c.entry(path, "", []byte("test")) != nil }
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if !eligible(filepath.Join(cwd, inside)) || !eligible(inside) {
		t.Fatal("ordinary internal source bypassed")
	}
	rel, err := filepath.Rel(cwd, ext)
	if err != nil {
		t.Fatal(err)
	}
	if eligible(ext) || eligible(rel) {
		t.Fatal("external source admitted")
	}
	for _, name := range []string{"plugins", "app/views", "assets", "public", "env.joss", ".env", "joss.yaml"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("inner", name)
			if err := os.MkdirAll(path, 0700); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(path)
			if eligible(inside) {
				t.Fatal("nested project dependency admitted")
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		if err := os.Symlink(ext, "alias_test.joss"); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if eligible("alias_test.joss") {
			t.Fatal("external symlink admitted")
		}
	})
}

func TestBuildCacheLinkedWorkingDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a logical PWD on Unix")
	}
	isolatedTestCache(t)
	base := t.TempDir()
	physical := filepath.Join(base, "private", "var")
	if err := os.MkdirAll(physical, 0700); err != nil {
		t.Fatal(err)
	}
	logical := filepath.Join(base, "var")
	if err := os.Symlink(physical, logical); err != nil {
		t.Fatal(err)
	}
	t.Chdir(logical)
	t.Setenv("PWD", logical)
	cwd, err := os.Getwd()
	if err != nil || cwd != logical {
		t.Fatalf("logical cwd %q, want %q: %v", cwd, logical, err)
	}
	const file = "sample_test.joss"
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if !cacheableSource(cwd, file) || !cacheableSource(cwd, filepath.Join(cwd, file)) {
		t.Fatal("ordinary source bypassed inside linked working directory")
	}
	if err := os.Symlink(file, "alias_test.joss"); err != nil {
		t.Fatal(err)
	}
	if cacheableSource(cwd, "alias_test.joss") || cacheableSource(cwd, filepath.Join(cwd, "alias_test.joss")) {
		t.Fatal("source symlink admitted")
	}
}
