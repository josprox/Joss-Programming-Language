package main

import (
	"testing"

	semanticanalyzer "github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/core"
	"github.com/jossecurity/joss/pkg/parser"
)

func TestLowerPreparedProjectWithReachabilityOptsDoesNotMutateCallerKeepSymbols(t *testing.T) {
	unit := semanticanalyzer.SourceUnit{
		Path:    "main.joss",
		Program: parser.NewParser(parser.NewLexer(`public func main(): int { return 0; }`)).ParseProgram(),
	}
	report := core.AnalyzeSourceUnits([]semanticanalyzer.SourceUnit{unit})
	if report.HasErrors() {
		t.Fatalf("unexpected analysis errors: %v", report.Diagnostics)
	}
	keep := make([]string, 1, 4)
	keep[0] = "main"
	opts := semanticanalyzer.ReachabilityOptions{
		Entrypoint:  "main.joss",
		KeepSymbols: keep,
	}
	envBytes := make([]byte, 48)
	_, _ = lowerPreparedProjectWithReachabilityOpts(report.Prepared, "main.joss", envBytes, opts, false, nil)
	if len(opts.KeepSymbols) != 1 || opts.KeepSymbols[0] != "main" {
		t.Fatalf("caller opts.KeepSymbols was mutated: %v", opts.KeepSymbols)
	}
}
