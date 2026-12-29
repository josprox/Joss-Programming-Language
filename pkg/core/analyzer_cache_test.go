package core

import (
	"testing"

	semanticanalyzer "github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/diagnostics"
	"github.com/jossecurity/joss/pkg/parser"
)

func parseCoreTestUnit(path, src string) semanticanalyzer.SourceUnit {
	return semanticanalyzer.SourceUnit{
		Path:    path,
		Program: parser.NewParser(parser.NewLexer(src)).ParseProgram(),
	}
}

func TestAnalyzeSourceUnitsStdlibCacheIsolationAndInvalidation(t *testing.T) {
	// 1. Valid user program warms cache; modifying user source invalidates user diagnostics cleanly.
	valid := parseCoreTestUnit("main.joss", `public func main(): int { return 42; }`)
	rep1 := AnalyzeSourceUnitsForTarget([]semanticanalyzer.SourceUnit{valid}, "linux", "amd64")
	if rep1.HasErrors() {
		t.Fatalf("expected valid program to pass, got: %v", rep1.Diagnostics)
	}
	if rep1.Prepared == nil || rep1.Prepared.Entrypoint() != valid.Program {
		t.Fatalf("expected entrypoint to remain user program")
	}
	if _, ok := rep1.Prepared.Functions()["__joss_builtin_json"]; !ok {
		t.Fatalf("expected stdlib functions to be present in merged PreparedProgram")
	}

	// Mutating returned Environment/Diagnostics must not poison subsequent cached analyses.
	rep1.Prepared.Environment.Functions["__poisoned__"] = semanticanalyzer.Callable{Name: "__poisoned__"}
	if len(rep1.Diagnostics) > 0 {
		rep1.Diagnostics[0].Message = "mutated"
	}

	invalid := parseCoreTestUnit("main.joss", `public func main(): int { return "not-an-int"; }`)
	rep2 := AnalyzeSourceUnitsForTarget([]semanticanalyzer.SourceUnit{invalid}, "linux", "amd64")
	if !rep2.HasErrors() {
		t.Fatalf("expected modified invalid user source to report type error")
	}
	if _, poisoned := rep2.Prepared.Functions()["__poisoned__"]; poisoned {
		t.Fatalf("cached environment was poisoned by caller mutation")
	}

	// Fixing user source again clears the error cleanly.
	fixed := parseCoreTestUnit("main.joss", `public func main(): int { return 7; }`)
	rep3 := AnalyzeSourceUnitsForTarget([]semanticanalyzer.SourceUnit{fixed}, "linux", "amd64")
	if rep3.HasErrors() {
		t.Fatalf("expected fixed program to pass, got: %v", rep3.Diagnostics)
	}

	// 2. Switching target OS/Arch isolates target-specific stdlib units.
	repWin := AnalyzeSourceUnitsForTarget([]semanticanalyzer.SourceUnit{fixed}, "windows", "amd64")
	if repWin.HasErrors() {
		t.Fatalf("expected windows/amd64 analysis to pass, got: %v", repWin.Diagnostics)
	}
	hasPath := func(p *semanticanalyzer.PreparedProgram, target string) bool {
		for _, u := range p.Units {
			if u.Path == target {
				return true
			}
		}
		return false
	}
	if !hasPath(rep3.Prepared, "<std/sys/file_open.posix.joss>") || hasPath(rep3.Prepared, "<std/sys/file_overlapped.windows.joss>") {
		t.Fatalf("linux/amd64 stdlib units were not properly isolated")
	}
	if !hasPath(repWin.Prepared, "<std/sys/file_overlapped.windows.joss>") || hasPath(repWin.Prepared, "<std/sys/file_open.posix.joss>") {
		t.Fatalf("windows/amd64 stdlib units were not properly isolated")
	}

	// 3. Switching migrationWarnings isolates migration diagnostics.
	omitReturn := parseCoreTestUnit("main.joss", `public func helper() { return 1; }`)
	repNoMig := AnalyzeSourceUnits([]semanticanalyzer.SourceUnit{omitReturn})
	repMig := AnalyzeSourceUnitsForMigration([]semanticanalyzer.SourceUnit{omitReturn})
	hasCode := func(diags []diagnostics.Diagnostic, code string) bool {
		for _, d := range diags {
			if d.Code == code {
				return true
			}
		}
		return false
	}
	if hasCode(repNoMig.Diagnostics, "JOSS-TYPE-014") {
		t.Fatalf("expected JOSS-TYPE-014 absent without migrationWarnings")
	}
	if !hasCode(repMig.Diagnostics, "JOSS-TYPE-014") {
		t.Fatalf("expected JOSS-TYPE-014 present with migrationWarnings")
	}

	// 4. Duplicate declaration against stdlib must still be reported.
	conflict := parseCoreTestUnit("main.joss", `public func __joss_builtin_json(mixed $v): string { return ""; }`)
	repConflict := AnalyzeSourceUnitsForTarget([]semanticanalyzer.SourceUnit{conflict}, "linux", "amd64")
	if !hasCode(repConflict.Diagnostics, "JOSS-DECL-001") {
		t.Fatalf("expected JOSS-DECL-001 for user-vs-stdlib conflict, got: %v", repConflict.Diagnostics)
	}
}
