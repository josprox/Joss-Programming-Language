package analyzer

import (
	"testing"

	"github.com/jossecurity/joss/pkg/parser"
)

func parseUnitForEscape(t *testing.T, src string) SourceUnit {
	t.Helper()
	p := parser.NewParser(parser.NewLexer(src))
	prog := p.ParseProgram()
	if len(p.Errors()) > 0 {
		t.Fatalf("unexpected parse errors: %v", p.Errors())
	}
	return SourceUnit{Path: "escape_test.joss", Program: prog}
}

func TestEscapeDrop_LocalOwnNonEscaping(t *testing.T) {
	unit := parseUnitForEscape(t, `
public func f(): void {
	own<JossBuffer> $buf = new JossBuffer(64)
	print($buf)
}
`)
	cands := AnalyzeDropCandidates(unit)
	list := cands["f"]
	if len(list) != 1 {
		t.Fatalf("expected 1 drop candidate for f, got %+v", list)
	}
	if list[0].Name != "buf" || !list[0].IsOwn || !list[0].IsManual {
		t.Fatalf("unexpected candidate: %+v", list[0])
	}
}

func TestEscapeDrop_LocalOwnReturnedEscapes(t *testing.T) {
	unit := parseUnitForEscape(t, `
public func f(): own<JossBuffer> {
	own<JossBuffer> $buf = new JossBuffer(64)
	return $buf
}
`)
	cands := AnalyzeDropCandidates(unit)
	if len(cands["f"]) != 0 {
		t.Fatalf("expected no drop candidates when returned, got %+v", cands["f"])
	}
}

func TestEscapeDrop_LocalOwnCapturedByClosureEscapes(t *testing.T) {
	unit := parseUnitForEscape(t, `
public func f(): void {
	own<JossBuffer> $buf = new JossBuffer(64)
	var $cb = func(): void {
		print($buf)
	}
	print($cb)
}
`)
	cands := AnalyzeDropCandidates(unit)
	if len(cands["f"]) != 0 {
		t.Fatalf("expected no drop candidates when captured by closure, got %+v", cands["f"])
	}
}

func TestEscapeDrop_LocalOwnMovedNotCandidate(t *testing.T) {
	unit := parseUnitForEscape(t, `
public func f(): void {
	own<JossBuffer> $buf = new JossBuffer(64)
	var $other = move $buf
	print($other)
}
`)
	cands := AnalyzeDropCandidates(unit)
	if len(cands["f"]) != 0 {
		t.Fatalf("expected no drop candidates when moved, got %+v", cands["f"])
	}
}

func TestEscapeDrop_LocalOwnInLoop(t *testing.T) {
	unit := parseUnitForEscape(t, `
public func f(int $n, array $items): void {
	var $i = 0
	while ($i < $n) {
		own<JossBuffer> $wbuf = new JossBuffer(32)
		print($wbuf)
		$i = $i + 1
	}
	foreach ($items as $item) {
		own<JossBuffer> $fbuf = new JossBuffer(64)
		print($fbuf)
		print($item)
	}
}
`)
	cands := AnalyzeDropCandidates(unit)
	list := cands["f"]
	if len(list) != 2 {
		t.Fatalf("expected 2 drop candidates in loops, got %+v", list)
	}
	names := map[string]bool{}
	for _, c := range list {
		names[c.Name] = true
		if !c.IsOwn || !c.IsManual || c.ScopeDepth < 2 {
			t.Fatalf("unexpected loop drop candidate: %+v", c)
		}
	}
	if !names["wbuf"] || !names["fbuf"] {
		t.Fatalf("expected wbuf and fbuf, got %+v", list)
	}
}

func TestEscapeDrop_LocalOwnInAsync(t *testing.T) {
	unit := parseUnitForEscape(t, `
public func f(): void {
	var $task = async {
		own<JossBuffer> $abuf = new JossBuffer(48)
		print($abuf)
	}
	print($task)
}
`)
	cands := AnalyzeDropCandidates(unit)
	list := cands["f"]
	if len(list) != 1 {
		t.Fatalf("expected 1 drop candidate inside async body, got %+v", list)
	}
	if list[0].Name != "abuf" || !list[0].IsOwn || !list[0].IsManual || list[0].ScopeDepth < 1 {
		t.Fatalf("unexpected async drop candidate: %+v", list[0])
	}
}
