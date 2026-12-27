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
