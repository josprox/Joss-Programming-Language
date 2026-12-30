package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	semanticanalyzer "github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/ir"
)

func TestLinkedJITWithoutCacheExecutesAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(key, dir)
	}
	t.Setenv("JOSS_NO_BUILD_CACHE", "1")
	program := ir.NewProgram("nocache")
	main := ir.NewFunction("main", ir.TypeI64)
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)
	handled, code, err := executeViaNativeLLVMJIT(program, nil, "main.joss", "", false)
	if err != nil || !handled || code != 0 {
		t.Fatalf("linked execution handled=%t exit=%d err=%v", handled, code, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected artifacts after uncached execution: %v, %v", entries, err)
	}
}

func TestServerJITCacheLookupDoesNotCreateDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, key := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(key, dir)
	}
	t.Setenv("JOSS_SERVER_MODE", "1")
	t.Setenv("JOSS_HOT_RELOAD_URL", "")
	t.Setenv("JOSS_NO_BUILD_CACHE", "")
	path, _, err := prepareNativeJITCache("main.joss", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != filepath.Join(dir, "joss-jit-cache") || nativeJITCacheHit(path) {
		t.Fatalf("expected a cache miss in the isolated temp directory, got %q", path)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("cache lookup must leave the directory absent, stat error: %v", err)
	}
}

func TestBuildCacheDisabled(t *testing.T) {
	t.Setenv("JOSS_NO_BUILD_CACHE", "")
	if buildCacheDisabled() {
		t.Fatal("expected build cache enabled when JOSS_NO_BUILD_CACHE is unset")
	}

	t.Setenv("JOSS_NO_BUILD_CACHE", "0")
	if buildCacheDisabled() {
		t.Fatal("expected build cache enabled when JOSS_NO_BUILD_CACHE=0")
	}

	t.Setenv("JOSS_NO_BUILD_CACHE", "1")
	if !buildCacheDisabled() {
		t.Fatal("expected build cache disabled when JOSS_NO_BUILD_CACHE=1")
	}
}

func TestComputeNativeJITCacheKeySensitiveToInputs(t *testing.T) {
	t.Setenv("JOSS_PROFILE", "")
	t.Setenv("JOSS_HOT_RELOAD_URL", "")
	t.Setenv("JOSS_NO_AUTODP", "")

	basePrepared := &semanticanalyzer.PreparedProgram{
		Units: []semanticanalyzer.SourceUnit{
			{Path: "main.joss", SourceHash: sha256.Sum256([]byte("print(1)\n"))},
		},
	}
	baseKey := computeNativeJITCacheKey("main.joss", basePrepared, false, nil)

	changedPrepared := &semanticanalyzer.PreparedProgram{
		Units: []semanticanalyzer.SourceUnit{
			{Path: "main.joss", SourceHash: sha256.Sum256([]byte("print(2)\n"))},
		},
	}
	if got := computeNativeJITCacheKey("main.joss", changedPrepared, false, nil); got == baseKey {
		t.Fatal("expected cache key to change when source hash changes")
	}

	if got := computeNativeJITCacheKey("main.joss", basePrepared, true, nil); got == baseKey {
		t.Fatal("expected cache key to change when enableGUI flag changes")
	}

	t.Setenv("JOSS_PROFILE", "1")
	if got := computeNativeJITCacheKey("main.joss", basePrepared, false, nil); got == baseKey {
		t.Fatal("expected cache key to change when JOSS_PROFILE env changes")
	}
}
