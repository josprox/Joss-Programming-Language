package main

import (
	"crypto/sha256"
	"testing"

	semanticanalyzer "github.com/jossecurity/joss/pkg/analyzer"
)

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
