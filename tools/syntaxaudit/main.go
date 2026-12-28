package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	goparser "go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/parser"
)

// Finding describes a single syntax or static compatibility error found in Go,
// Joss, or an embedded Joss template inside a Go raw string literal.
type Finding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Language string `json:"language"` // "go", "joss", "joss-embedded"
	Code     string `json:"code"`
	Message  string `json:"message"`
}

var (
	reFmtVerb = regexp.MustCompile(`%%|%[+\-#0 ]*(?:\d+)?(?:\.\d+)?[dqsvtxXf]`)
	reBadCall = regexp.MustCompile(`\bstring\s*\(`)
	reJossSig = regexp.MustCompile(`(\bpublic\s+func\b|\bprivate\s+func\b|\b__joss_[A-Za-z0-9_]+\s*\(|\bMemory::|\bGranDB::|\bRouter::|\bCache::|\bown<|\b(?:int|string|bool|float|map|array)\s+\$[A-Za-z_])`)
)

func shouldSkipDir(name string) bool {
	switch name {
	case ".git", "build", "node_modules", "vscode-joss":
		return true
	}
	return false
}

func lineHasIgnore(src string, line int) bool {
	lines := strings.Split(src, "\n")
	for _, idx := range []int{line - 1, line - 2} {
		if idx >= 0 && idx < len(lines) && strings.Contains(lines[idx], "joss-syntaxaudit:ignore") {
			return true
		}
	}
	return false
}

func sanitizeGoTemplate(raw string) string {
	return reFmtVerb.ReplaceAllStringFunc(raw, func(verb string) string {
		switch {
		case verb == "%%":
			return "%"
		case strings.HasSuffix(verb, "d"), strings.HasSuffix(verb, "x"), strings.HasSuffix(verb, "X"):
			return "1"
		case strings.HasSuffix(verb, "f"):
			return "1.0"
		case strings.HasSuffix(verb, "t"):
			return "true"
		case strings.HasSuffix(verb, "q"):
			return `"x"`
		default:
			return "x"
		}
	})
}

func looksLikeEmbeddedJoss(lit string) bool {
	if !strings.Contains(lit, "\n") {
		return false
	}
	return reJossSig.MatchString(lit)
}

func checkJossCode(filePath string, lineOffset int, lang string, src string, checkSemantics bool) []Finding {
	var findings []Finding
	l := parser.NewLexer(src)
	p := parser.NewParser(l)
	prog := p.ParseProgram()

	for _, errMsg := range p.Errors() {
		line := lineOffset
		col := 1
		if line <= 0 {
			line = 1
		}
		findings = append(findings, Finding{
			File:     filePath,
			Line:     line,
			Column:   col,
			Language: lang,
			Code:     "JOSS-PARSE-001",
			Message:  strings.TrimSpace(errMsg),
		})
	}

	// Flag common non-existent Joss calls (e.g. Go's string(...) instead of strval(...)).
	lines := strings.Split(src, "\n")
	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if loc := reBadCall.FindStringIndex(ln); loc != nil {
			// Skip type annotations/declarations where "string(" cannot appear legitimately.
			findings = append(findings, Finding{
				File:     filePath,
				Line:     lineOffset + i,
				Column:   loc[0] + 1,
				Language: lang,
				Code:     "JOSS-SYM-003",
				Message:  "La función `string(...)` no existe en Joss; usa `strval(...)`.",
			})
		}
	}

	if checkSemantics && prog != nil && len(p.Errors()) == 0 {
		diags := analyzer.Analyze([]analyzer.SourceUnit{{Path: filePath, Program: prog}}, analyzer.NewEnvironment())
		for _, d := range diags {
			if d.Severity != "error" {
				continue
			}
			line := d.Range.Start.Line
			if lineOffset > 1 {
				line = lineOffset + line - 1
			}
			findings = append(findings, Finding{
				File:     filePath,
				Line:     line,
				Column:   d.Range.Start.Column,
				Language: lang,
				Code:     d.Code,
				Message:  d.Message,
			})
		}
	}

	return findings
}

func auditJossFile(path string, checkSemantics bool) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	src := string(data)
	if strings.Contains(src, "joss-syntaxaudit:ignore-file") {
		return nil, nil
	}
	return checkJossCode(path, 1, "joss", src, checkSemantics), nil
}

func auditGoFile(path string, checkEmbedded bool, checkSemantics bool) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	src := string(data)
	fset := token.NewFileSet()
	file, parseErr := goparser.ParseFile(fset, path, data, goparser.ParseComments)
	var findings []Finding
	if parseErr != nil {
		if el, ok := parseErr.(scanner.ErrorList); ok {
			for _, e := range el {
				findings = append(findings, Finding{
					File:     path,
					Line:     e.Pos.Line,
					Column:   e.Pos.Column,
					Language: "go",
					Code:     "GO-PARSE-001",
					Message:  e.Msg,
				})
			}
		} else {
			findings = append(findings, Finding{
				File:     path,
				Line:     1,
				Column:   1,
				Language: "go",
				Code:     "GO-PARSE-001",
				Message:  parseErr.Error(),
			})
		}
		return findings, nil
	}

	if !checkEmbedded || file == nil {
		return findings, nil
	}

	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if !strings.HasPrefix(lit.Value, "`") {
			return true
		}
		pos := fset.Position(lit.Pos())
		if lineHasIgnore(src, pos.Line) {
			return true
		}
		unquoted, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		if !looksLikeEmbeddedJoss(unquoted) {
			return true
		}
		sanitized := sanitizeGoTemplate(unquoted)
		subFindings := checkJossCode(path, pos.Line, "joss-embedded", sanitized, checkSemantics)
		findings = append(findings, subFindings...)
		return true
	})

	return findings, nil
}

func auditPaths(paths []string, checkEmbedded bool, checkSemantics bool) ([]Finding, int, error) {
	var all []Finding
	filesScanned := 0
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			return nil, filesScanned, err
		}
		if !info.IsDir() {
			ff, err := auditSingleFile(root, checkEmbedded, checkSemantics)
			if err != nil {
				return nil, filesScanned, err
			}
			filesScanned++
			all = append(all, ff...)
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				if shouldSkipDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext != ".go" && ext != ".joss" {
				return nil
			}
			ff, err := auditSingleFile(p, checkEmbedded, checkSemantics)
			if err != nil {
				return err
			}
			filesScanned++
			all = append(all, ff...)
			return nil
		})
		if err != nil {
			return nil, filesScanned, err
		}
	}
	return all, filesScanned, nil
}

func auditSingleFile(path string, checkEmbedded bool, checkSemantics bool) ([]Finding, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return auditGoFile(path, checkEmbedded, checkSemantics)
	case ".joss":
		return auditJossFile(path, checkSemantics)
	default:
		return nil, nil
	}
}

func main() {
	pathsFlag := flag.String("paths", "", "Comma-separated list of files or directories to audit")
	embedded := flag.Bool("embedded", true, "Audit embedded Joss templates inside Go raw string literals")
	semantics := flag.Bool("semantics", false, "Run Joss semantic analyzer in addition to parser checks")
	jsonOut := flag.Bool("json", false, "Emit findings as JSON")
	flag.Parse()

	var paths []string
	if strings.TrimSpace(*pathsFlag) != "" {
		for _, p := range strings.Split(*pathsFlag, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				paths = append(paths, trimmed)
			}
		}
	} else if flag.NArg() > 0 {
		paths = flag.Args()
	} else {
		paths = []string{"."}
	}

	findings, scanned, err := auditPaths(paths, *embedded, *semantics)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syntaxaudit error: %v\n", err)
		os.Exit(2)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"files_scanned": scanned,
			"findings":      findings,
		})
	} else {
		for _, f := range findings {
			fmt.Printf("%s:%d:%d: [%s] %s: %s\n", f.File, f.Line, f.Column, f.Language, f.Code, f.Message)
		}
		fmt.Printf("syntaxaudit: scanned %d file(s), %d finding(s)\n", scanned, len(findings))
	}

	if len(findings) > 0 {
		os.Exit(1)
	}
}
