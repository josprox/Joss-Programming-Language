package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyntaxAudit_ValidJossAndGo(t *testing.T) {
	dir := t.TempDir()

	jossFile := filepath.Join(dir, "ok.joss")
	jossSrc := `
public func runWork(int $limit): int {
    int $i = 0
    while ($i < $limit) {
        $i = $i + 1
    }
    ($i > 0) ? {
        return $i
    } : {
        return 0
    }
}
`
	if err := os.WriteFile(jossFile, []byte(jossSrc), 0600); err != nil {
		t.Fatal(err)
	}

	goFile := filepath.Join(dir, "ok.go")
	goSrc := "package main\n\nimport \"fmt\"\n\nfunc gen() string {\n\treturn fmt.Sprintf(`\npublic func demo(): int {\n    int $x = %d\n    return $x\n}\n`, 42)\n}\n"
	if err := os.WriteFile(goFile, []byte(goSrc), 0600); err != nil {
		t.Fatal(err)
	}

	findings, scanned, err := auditPaths([]string{dir}, true, false)
	if err != nil {
		t.Fatalf("auditPaths: %v", err)
	}
	if scanned != 2 {
		t.Fatalf("scanned = %d, want 2", scanned)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %+v", findings)
	}
}

func TestSyntaxAudit_DetectsInvalidJossConstructs(t *testing.T) {
	dir := t.TempDir()
	jossFile := filepath.Join(dir, "bad.joss")
	bad := `
public func bad(): void {
    for (int $i = 0; $i < 3; $i = $i + 1) {
        if ($i == 1) {
            print(string($i))
        }
    }
}
`
	if err := os.WriteFile(jossFile, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}

	findings, _, err := auditPaths([]string{jossFile}, true, false)
	if err != nil {
		t.Fatalf("auditPaths: %v", err)
	}
	if len(findings) < 2 {
		t.Fatalf("expected multiple findings for for/if/string(), got %+v", findings)
	}
	var sawBadCall bool
	for _, f := range findings {
		if f.Code == "JOSS-SYM-003" {
			sawBadCall = true
		}
	}
	if !sawBadCall {
		t.Fatalf("expected JOSS-SYM-003 for string(...), got %+v", findings)
	}
}

func TestSyntaxAudit_DetectsInvalidEmbeddedJossInGo(t *testing.T) {
	dir := t.TempDir()
	goFile := filepath.Join(dir, "memsoak_bad.go")
	goSrc := "package main\n\nfunc tpl() string {\n\treturn `\npublic func soak(): void {\n    int $w = 0\n    for ($w = 0; $w < 3; $w++) {\n        if ($w == 1) {\n            print(string($w))\n        }\n    }\n}\n`\n}\n"
	if err := os.WriteFile(goFile, []byte(goSrc), 0600); err != nil {
		t.Fatal(err)
	}

	findings, _, err := auditPaths([]string{goFile}, true, false)
	if err != nil {
		t.Fatalf("auditPaths: %v", err)
	}
	if len(findings) == 0 {
		t.Fatalf("expected embedded Joss findings, got 0")
	}
	var hasEmbeddedParse, hasBadCall bool
	for _, f := range findings {
		if f.Language != "joss-embedded" {
			t.Fatalf("unexpected language %q in %+v", f.Language, f)
		}
		if f.Code == "JOSS-PARSE-001" {
			hasEmbeddedParse = true
		}
		if f.Code == "JOSS-SYM-003" && strings.Contains(f.Message, "strval") {
			hasBadCall = true
		}
	}
	if !hasEmbeddedParse || !hasBadCall {
		t.Fatalf("expected both JOSS-PARSE-001 and JOSS-SYM-003, got %+v", findings)
	}
}

func TestSyntaxAudit_DetectsInvalidGoSyntax(t *testing.T) {
	dir := t.TempDir()
	goFile := filepath.Join(dir, "broken.go")
	if err := os.WriteFile(goFile, []byte("package main\nfunc broken( {\n"), 0600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := auditPaths([]string{goFile}, true, false)
	if err != nil {
		t.Fatalf("auditPaths: %v", err)
	}
	if len(findings) == 0 || findings[0].Language != "go" {
		t.Fatalf("expected go syntax finding, got %+v", findings)
	}
}

func TestSyntaxAudit_RespectsIgnoreDirective(t *testing.T) {
	dir := t.TempDir()
	goFile := filepath.Join(dir, "ignored.go")
	goSrc := "package main\n\nfunc neg() string {\n\t// joss-syntaxaudit:ignore\n\treturn `\npublic func neg(): void {\n    for (int $i = 0; $i < 1; $i++) {}\n}\n`\n}\n"
	if err := os.WriteFile(goFile, []byte(goSrc), 0600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := auditPaths([]string{goFile}, true, false)
	if err != nil {
		t.Fatalf("auditPaths: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with ignore directive, got %+v", findings)
	}
}
