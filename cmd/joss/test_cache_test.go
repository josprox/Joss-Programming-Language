package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTestCommandAfterPassExit(t *testing.T) {
	if os.Getenv("JOSS_TEST_COMMAND_CHILD") == "1" {
		handleTestCommand([]string{"late_test.joss"})
		return
	}
	dir := t.TempDir()
	const src = `test("early",func(){assertTrue(true)})
throw "late failure"`
	if err := os.WriteFile(filepath.Join(dir, "late_test.joss"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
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
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []string{"1", "0", "0"} {
		cmd := exec.Command(exe, "-test.run=^TestTestCommandAfterPassExit$")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "JOSS_TEST_COMMAND_CHILD=1", "JOSS_NO_BUILD_CACHE="+off)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "early") || !strings.Contains(string(out), "late failure") || !strings.Contains(string(out), "1 passed, 1 failed") {
			t.Fatalf("cache disabled %s, err=%v output=%s", off, err, out)
		}
		files, err := os.ReadDir(filepath.Join(base, "joss-test-v1"))
		if off == "1" && !os.IsNotExist(err) || off == "0" && (err != nil || len(files) != 1) {
			t.Fatalf("disabled=%s entries=%v err=%v", off, files, err)
		}
	}
}
