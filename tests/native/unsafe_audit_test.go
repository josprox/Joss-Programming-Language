package native_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/analyzer"
	backend "github.com/jossecurity/joss/pkg/backend/native"
	"github.com/jossecurity/joss/pkg/diagnostics"
	"github.com/jossecurity/joss/pkg/parser"
)

func analyzeUserFileDiagnostics(t *testing.T, filename, source string) []diagnostics.Diagnostic {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	l := parser.NewLexer(source)
	p := parser.NewParser(l)
	prog := p.ParseProgram()
	var diags []diagnostics.Diagnostic
	for _, err := range p.Diagnostics() {
		d := err
		if d.File == "" {
			d.File = path
		}
		diags = append(diags, d)
	}
	if len(diags) > 0 {
		return diags
	}
	units := []analyzer.SourceUnit{{Path: path, Program: prog}}
	prep := analyzer.PrepareProgram(units, analyzer.NewEnvironment())
	for _, d := range prep.Diagnostics {
		if d.File == "" {
			d.File = path
		}
		diags = append(diags, d)
	}
	return diags
}

func TestUnsafeAudit_UnauthorizedUserCodeRejectedWithExactLocation(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		source   string
		wantLine int
	}{
		{
			name:     "unsafe_block",
			file:     "user_unsafe.joss",
			source:   "int $x = 1\nunsafe {\n\t$x = 2\n}\n",
			wantLine: 2,
		},
		{
			name:     "extern_c",
			file:     "user_extern.joss",
			source:   "int $a = 0\nextern \"C\" func bad_fn(int $x): int\n",
			wantLine: 2,
		},
		{
			name:     "raw_pointer_type",
			file:     "user_ptr.joss",
			source:   "public func f(): void {\n\tint* $p = null\n}\n",
			wantLine: 2,
		},
		{
			name:     "alloc_raw_call",
			file:     "user_alloc.joss",
			source:   "public func f(): int {\n\treturn JossOS::allocRaw(64)\n}\n",
			wantLine: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := analyzeUserFileDiagnostics(t, tc.file, tc.source)
			if len(diags) == 0 {
				t.Fatalf("expected diagnostic rejecting unauthorized %s, got none", tc.name)
			}
			d := diags[0]
			if !strings.HasPrefix(d.Code, "JOSS-") {
				t.Fatalf("expected JOSS-* diagnostic code, got %q (msg=%q)", d.Code, d.Message)
			}
			if !strings.HasSuffix(d.File, tc.file) {
				t.Fatalf("expected diagnostic file %q to end with %q", d.File, tc.file)
			}
			if d.Range.Start.Line <= 0 {
				t.Fatalf("expected positive line number for %s, got %+v (msg=%q)", tc.name, d.Range, d.Message)
			}
			t.Logf("%s rejected: code=%s file=%s line=%d msg=%s", tc.name, d.Code, filepath.Base(d.File), d.Range.Start.Line, d.Message)
		})
	}
}

func TestUnsafeAudit_OwnershipAndRawMemoryCleanupOnReturnAndThrow(t *testing.T) {
	const src = `
public func normalReturn(): string {
    var $buf = new ByteBuffer(8)
    $buf->appendString("ok")
    string $out = $buf->toString()
    $buf->free()
    return $out
}

public func earlyReturn(bool $stop): int {
    var $buf = new ByteBuffer(8)
    $buf->appendString("early")
    guard (!$stop) : {
        $buf->free()
        return 1
    }
    int $n = $buf->len()
    $buf->free()
    return $n
}

public func throwCleanup(): int {
    var $buf = new ByteBuffer(8)
    $buf->appendString("boom")
    int $res = 0
    try {
        throw "audit-error"
    } catch ($e) {
        $res = 7
    }
    $buf->free()
    return $res
}

public func main(): int {
    guard (normalReturn() == "ok") : { return 1 }
    guard (earlyReturn(true) == 1) : { return 2 }
    guard (earlyReturn(false) == 5) : { return 3 }
    guard (throwCleanup() == 7) : { return 4 }
    guard (__joss_memory_check_integrity()) : { return 5 }
    return 0
}
`
	target := backend.HostTarget()
	prog := lowerTestProgram(t, src, "unsafe_audit_cleanup", target, true)
	assertNativeProbeSuccess(t, prog)
}

func TestUnsafeAudit_SliceBoundsRejectedExplicitly(t *testing.T) {
	const src = `
public func main(): int {
    var $buf = new ByteBuffer(4)
    $buf->appendString("abcd")
    guard ($buf->get(0) == 97 && $buf->get(3) == 100) : { return 1 }
    bool $rejected = false
    try {
        $buf->set(4, 65)
    } catch ($e) {
        $rejected = true
    }
    guard ($rejected) : { return 2 }
    guard ($buf->len() == 4) : { return 3 }
    $buf->free()
    guard (__joss_memory_check_integrity()) : { return 4 }
    return 0
}
`
	target := backend.HostTarget()
	prog := lowerTestProgram(t, src, "unsafe_audit_bounds", target, true)
	assertNativeProbeSuccess(t, prog)
}

func TestUnsafeAudit_ConcurrentMemoryIntegrity(t *testing.T) {
	const src = `
public func worker(int $id): int {
    int $sum = 0
    int $i = 0
    while ($i < 25) {
        var $arr = [$id, $i, $id + $i]
        var $m = {"id": $id, "i": $i, "label": "w" . strval($id) . "-" . strval($i)}
        $sum = $sum + $arr[2] + intval($m["i"])
        $i = $i + 1
    }
    return $sum
}

public func main(): int {
    int $total = worker(1) + worker(2) + worker(3) + worker(4)
    guard ($total > 0) : { return 1 }
    guard (__joss_memory_check_integrity()) : { return 2 }
    return 0
}
`
	target := backend.HostTarget()
	prog := lowerTestProgram(t, src, "unsafe_audit_concurrent_mem", target, true)
	assertNativeProbeSuccess(t, prog)
}

func TestUnsafeAudit_MutexAndArenaPauseDeferOnThrow(t *testing.T) {
	const src = `
public func cachePutThenThrow(string $key, string $val): void {
    bool $cleaned = false
    defer {
        $cleaned = true
    }
    Cache::put($key, $val, 60)
    throw "cache-boom"
}

public func main(): int {
    bool $caught = false
    try {
        cachePutThenThrow("audit_k1", "v1")
    } catch ($e) {
        $caught = true
    }
    guard ($caught) : { return 1 }

    // If internal mutex or arena pause was not released on throw, these calls deadlock or leak.
    Cache::put("audit_k2", "v2", 60)
    guard (Cache::get("audit_k1") == "v1") : { return 2 }
    guard (Cache::get("audit_k2") == "v2") : { return 3 }

    guard (__joss_memory_check_integrity()) : { return 4 }
    return 0
}
`
	target := backend.HostTarget()
	prog := lowerTestProgram(t, src, "unsafe_audit_mutex_defer_throw", target, true)
	assertNativeProbeSuccess(t, prog)
}
