package parser

import "testing"

func TestParseMatchWhenAndExtends(t *testing.T) {
	input := `
public func classify(mixed $x, int $flag): string {
	return match ($x) {
		1 when $flag > 0 => "one-pos",
		1 => "one",
		extends User when $flag == 2 => "user-special",
		extends User => "user",
		default => "other"
	}
}
public func keepGrandbWhen(mixed $q): mixed {
	return $q->when(true, func(): int { return 1 })
}
`
	l := NewLexer(input)
	p := NewParser(l)
	prog := p.ParseProgram()
	if errs := p.Errors(); len(errs) > 0 {
		t.Fatalf("unexpected parse errors: %v", errs)
	}
	if len(prog.Statements) < 2 {
		t.Fatalf("expected 2 statements, got %d", len(prog.Statements))
	}
}
