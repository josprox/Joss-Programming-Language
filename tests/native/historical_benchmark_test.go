package native_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func buildPerfCLI(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "joss")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", path, "./cmd/joss")
	cmd.Dir = wbRepoRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	return path
}

// Keep historical inputs in their existing tests. Alternate the two compilers
// and time both the full build command and a fresh standalone process.
func compareHistorical(t *testing.T, source, want string) {
	t.Helper()
	if os.Getenv("JOSS_PERF_HISTORY") != "1" {
		return
	}
	ref := os.Getenv("JOSS_PERF_REFERENCE")
	if !filepath.IsAbs(ref) {
		t.Fatal("set JOSS_PERF_REFERENCE to an absolute CLI path")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	clis := []string{buildPerfCLI(t), ref}
	order := []int{0, 1}
	run := func(args ...string) ([]byte, time.Duration) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		start := time.Now()
		out, err := cmd.Output()
		elapsed := time.Since(start)
		if err != nil || stderr.Len() != 0 {
			t.Fatalf("%v: %v %s %s", args, err, stderr.String(), out)
		}
		return out, elapsed
	}
	var golden []byte
	for _, cli := range clis {
		out, _ := run(cli, "run", "main.joss")
		if strings.Join(strings.Fields(string(out)), " ") != want || golden != nil && !bytes.Equal(golden, out) {
			t.Fatalf("JIT %q want %q", out, want)
		}
		golden = out
	}
	for round := -2; round <= 10; round++ {
		slices.Reverse(order)
		for _, i := range order {
			path := filepath.Join(dir, fmt.Sprintf("case%d-%d", round, i))
			if runtime.GOOS == "windows" {
				path += ".exe"
			}
			_, compile := run(clis[i], "build", "main.joss", "-o", path)
			out, elapsed := run(path)
			if !bytes.Equal(golden, out) {
				t.Fatalf("AOT %q want %q", out, golden)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("history round=%d version=%d build_ns=%d process_ns=%d bytes=%d sha256=%x", round, i, compile, elapsed, len(data), sha256.Sum256(data))
		}
	}
}
