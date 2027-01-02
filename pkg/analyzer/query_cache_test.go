package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestQueryCacheDigestAndInvalidation(t *testing.T) {
	base := QueryCacheKey{
		Domain:            "unit-analysis",
		UnitPath:          "app/controllers/home.joss",
		UnitContentHash:   HashQueryBytes([]byte("public func index(): void {}")),
		DepsInterfaceHash: HashQueryBytes([]byte("dep-v1")),
		TargetOS:          "windows",
		TargetArch:        "amd64",
		BuildFlags:        []string{"--release", "--trap=brief"},
	}

	reordered := base
	reordered.BuildFlags = []string{"--trap=brief", "--release"}
	if base.Digest() != reordered.Digest() {
		t.Fatalf("expected flag order independence in Digest()")
	}

	diffContent := base
	diffContent.UnitContentHash = HashQueryBytes([]byte("public func index(): int { return 1 }"))
	if base.Digest() == diffContent.Digest() {
		t.Fatalf("expected unit content change to invalidate key")
	}

	diffDep := base
	diffDep.DepsInterfaceHash = HashQueryBytes([]byte("dep-v2"))
	if base.Digest() == diffDep.Digest() {
		t.Fatalf("expected dependency interface change to invalidate key")
	}

	diffTarget := base
	diffTarget.TargetOS = "linux"
	if base.Digest() == diffTarget.Digest() {
		t.Fatalf("expected target change to invalidate key")
	}

	cache := &QueryCache{Dir: t.TempDir()}
	type payload struct {
		Count int `json:"count"`
	}
	if err := cache.Put(base, payload{Count: 42}); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	var got payload
	if !cache.Get(base, &got) || got.Count != 42 {
		t.Fatalf("expected cache hit with count=42, got %+v", got)
	}
	if cache.Get(diffDep, &got) {
		t.Fatalf("expected cache miss on changed dependency hash")
	}

	// Corrupt entry must be treated as miss.
	p := cache.entryPath(base)
	if err := os.WriteFile(filepath.Clean(p), []byte("{corrupt"), 0o644); err != nil {
		t.Fatalf("corrupt write failed: %v", err)
	}
	if cache.Get(base, &got) {
		t.Fatalf("expected corrupt entry to be treated as miss")
	}

	// JOSS_NO_BUILD_CACHE=1 must bypass both read and write.
	t.Setenv("JOSS_NO_BUILD_CACHE", "1")
	if err := cache.Put(base, payload{Count: 99}); err != nil {
		t.Fatalf("Put under JOSS_NO_BUILD_CACHE failed: %v", err)
	}
	if cache.Get(base, &got) {
		t.Fatalf("expected cache bypass under JOSS_NO_BUILD_CACHE=1")
	}
}

func TestLoadProjectIncrementalQueryCache(t *testing.T) {
	dir := t.TempDir()
	entry := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(entry, []byte("public func greet(): int { return 1 }\n"), 0o644); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	units1, issues1 := LoadProject(entry)
	if len(issues1) > 0 || len(units1) != 1 {
		t.Fatalf("first LoadProject failed: issues=%v units=%d", issues1, len(units1))
	}
	// Second load hits SHA-256 content-addressed cache.
	units2, issues2 := LoadProject(entry)
	if len(issues2) > 0 || len(units2) != 1 || units2[0].SourceHash != units1[0].SourceHash {
		t.Fatalf("second LoadProject mismatch: issues=%v units=%d", issues2, len(units2))
	}
	// Modifying content invalidates the SHA-256 key.
	if err := os.WriteFile(entry, []byte("public func greet(): int { return 2 }\n"), 0o644); err != nil {
		t.Fatalf("rewrite failed: %v", err)
	}
	units3, issues3 := LoadProject(entry)
	if len(issues3) > 0 || len(units3) != 1 || units3[0].SourceHash == units1[0].SourceHash {
		t.Fatalf("expected updated SourceHash after content edit")
	}
}
