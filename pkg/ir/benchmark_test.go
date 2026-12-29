package ir_test

import (
	"testing"

	"github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/ir"
	"github.com/jossecurity/joss/pkg/parser"
)

func prepareBenchmark(b *testing.B, src string) *analyzer.PreparedProgram {
	b.Helper()
	p := parser.NewParser(parser.NewLexer(src))
	prog := p.ParseProgram()
	if len(p.Errors()) != 0 {
		b.Fatal(p.Errors())
	}
	units := []analyzer.SourceUnit{{Path: "bench.joss", Program: prog}}
	prep := analyzer.PrepareProgram(units, analyzer.NewEnvironment())
	if prep.HasErrors() {
		b.Fatal(prep.Diagnostics)
	}
	return prep
}

func BenchmarkIR_LoweringAndVerification(b *testing.B) {
	src := `
		public func fib(int $n): int {
			($n <= 1) ? {
				return $n;
			}
			return fib($n - 1) + fib($n - 2);
		}

		int $res = fib(10);
	`
	prep := prepareBenchmark(b, src)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		irProg, err := ir.LowerAndVerify(prep, "bench_module", nil)
		if err != nil {
			b.Fatalf("lowering failed: %v", err)
		}
		if !irProg.Verified || len(irProg.Functions) == 0 {
			b.Fatal("missing verified IR")
		}
	}
}

func BenchmarkIR_TextualDump(b *testing.B) {
	src := `
		public func compute(int $x, int $y): int {
			int $z = ($x * $y) + ($x - $y);
			while ($z > 0) {
				$z = $z - 1;
			}
			return $z;
		}

		int $ans = compute(50, 25);
	`
	prep := prepareBenchmark(b, src)
	irProg, err := ir.LowerAndVerify(prep, "bench_module", nil)
	if err != nil {
		b.Fatal(err)
	}
	if !irProg.Verified || irProg.Dump() == "" {
		b.Fatal("missing verified IR dump")
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = irProg.Dump()
	}
}
