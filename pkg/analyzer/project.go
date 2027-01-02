package analyzer

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/jossecurity/joss/pkg/diagnostics"
	"github.com/jossecurity/joss/pkg/parser"
)

type parsedProjectFile struct {
	unit   SourceUnit
	issues []diagnostics.Diagnostic
}

var (
	parsedUnitCacheMu sync.RWMutex
	parsedUnitCache   = make(map[string]parsedProjectFile)
)

func parseProjectSourceFile(path string) parsedProjectFile {
	data, err := os.ReadFile(path)
	if err != nil {
		return parsedProjectFile{
			issues: []diagnostics.Diagnostic{{
				Code: "JOSS-IO-001", Severity: diagnostics.SeverityError,
				File: path, Message: fmt.Sprintf("Cannot read source file: %v", err),
			}},
		}
	}
	srcHash := sha256.Sum256(data)
	cacheKey := ""
	if !QueryCacheDisabled() {
		cacheKey = QueryCacheKey{
			Domain:          "parse-unit",
			UnitPath:        filepath.Clean(path),
			UnitContentHash: srcHash,
		}.Digest()
		parsedUnitCacheMu.RLock()
		cached, hit := parsedUnitCache[cacheKey]
		parsedUnitCacheMu.RUnlock()
		if hit {
			return cached
		}
	}
	p := parser.NewParser(parser.NewLexer(string(data)))
	program := p.ParseProgram()
	if parseIssues := p.Diagnostics(); len(parseIssues) > 0 {
		for i := range parseIssues {
			parseIssues[i].File = path
		}
		return parsedProjectFile{issues: parseIssues}
	}
	res := parsedProjectFile{
		unit: SourceUnit{Path: path, Program: program, SourceHash: srcHash},
	}
	if cacheKey != "" {
		parsedUnitCacheMu.Lock()
		parsedUnitCache[cacheKey] = res
		parsedUnitCacheMu.Unlock()
	}
	return res
}

// LoadProject parses an entrypoint and every .joss file below sourceDirs.
// Paths are retained per AST so later diagnostics never lose file identity.
func LoadProject(entrypoint string, sourceDirs ...string) ([]SourceUnit, []diagnostics.Diagnostic) {
	paths := []string{entrypoint}
	seen := map[string]bool{}
	if absolute, err := filepath.Abs(entrypoint); err == nil {
		seen[filepath.Clean(absolute)] = true
	}
	// A server entrypoint executes routes.joss from the same project root.
	// Include it in the analysis surface before execution discovers errors.
	if filepath.Base(entrypoint) == "main.joss" {
		routesPath := filepath.Join(filepath.Dir(entrypoint), "routes.joss")
		if info, err := os.Stat(routesPath); err == nil && !info.IsDir() {
			paths = append(paths, routesPath)
			if absolute, err := filepath.Abs(routesPath); err == nil {
				seen[filepath.Clean(absolute)] = true
			}
		}
		apiPath := filepath.Join(filepath.Dir(entrypoint), "api.joss")
		if info, err := os.Stat(apiPath); err == nil && !info.IsDir() {
			paths = append(paths, apiPath)
			if absolute, err := filepath.Abs(apiPath); err == nil {
				seen[filepath.Clean(absolute)] = true
			}
		}
	}

	for _, sourceDir := range sourceDirs {
		info, err := os.Stat(sourceDir)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.Walk(sourceDir, func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info == nil {
				return nil
			}
			if info.IsDir() {
				if parser.IsIgnoredDirectory(info.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if !parser.IsJossSourceFile(path) {
				return nil
			}
			absolute, err := filepath.Abs(path)
			if err == nil && seen[filepath.Clean(absolute)] {
				return nil
			}
			if err == nil {
				seen[filepath.Clean(absolute)] = true
			}
			paths = append(paths, path)
			return nil
		})
	}

	// Always discover stdlib/ if present in current directory
	if info, err := os.Stat("stdlib"); err == nil && info.IsDir() {
		_ = filepath.Walk("stdlib", func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info == nil {
				return nil
			}
			if info.IsDir() {
				if parser.IsIgnoredDirectory(info.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if !parser.IsJossSourceFile(path) {
				return nil
			}
			absolute, err := filepath.Abs(path)
			if err == nil && seen[filepath.Clean(absolute)] {
				return nil
			}
			if err == nil {
				seen[filepath.Clean(absolute)] = true
			}
			paths = append(paths, path)
			return nil
		})
	}

	if len(paths) > 1 {
		sort.Strings(paths[1:])
	}
	results := make([]parsedProjectFile, len(paths))
	if len(paths) == 1 {
		results[0] = parseProjectSourceFile(paths[0])
	} else if len(paths) > 1 {
		workers := min(runtime.GOMAXPROCS(0), len(paths))
		if workers < 1 {
			workers = 1
		}
		var nextIdx atomic.Int64
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for {
					idx := int(nextIdx.Add(1) - 1)
					if idx >= len(paths) {
						return
					}
					results[idx] = parseProjectSourceFile(paths[idx])
				}
			}()
		}
		wg.Wait()
	}

	units := make([]SourceUnit, 0, len(paths))
	issues := make([]diagnostics.Diagnostic, 0)
	for _, res := range results {
		if len(res.issues) > 0 {
			issues = append(issues, res.issues...)
			continue
		}
		units = append(units, res.unit)
	}
	return units, issues
}
