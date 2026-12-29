package architecture_test

import (
	"fmt"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/parser"
)

// parseNeedsRawMemoryAllowlist extracts the module paths authorized in
// std/authority.go's needsRawMemory switch statement.
func parseNeedsRawMemoryAllowlist(t *testing.T, repoRoot string) map[string]bool {
	t.Helper()
	authPath := filepath.Join(repoRoot, "std", "authority.go")
	fset := token.NewFileSet()
	file, err := goparser.ParseFile(fset, authPath, nil, 0)
	if err != nil {
		t.Fatalf("parse std/authority.go: %v", err)
	}

	allowed := make(map[string]bool)
	found := false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "needsRawMemory" || fn.Body == nil {
			continue
		}
		found = true
		for _, stmt := range fn.Body.List {
			sw, ok := stmt.(*ast.SwitchStmt)
			if !ok || sw.Body == nil {
				continue
			}
			for _, cc := range sw.Body.List {
				clause, ok := cc.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, expr := range clause.List {
					lit, ok := expr.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					val, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatalf("unquote case literal in std/authority.go: %v", err)
					}
					allowed[filepath.ToSlash(val)] = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("std/authority.go is missing func needsRawMemory")
	}
	return allowed
}

// stripJossCommentsAndStrings replaces line comments, block comments, and
// string literals with spaces while preserving newlines so line numbers remain exact.
func stripJossCommentsAndStrings(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		// Line comment //
		if c == '/' && i+1 < n && src[i+1] == '/' {
			b.WriteByte(' ')
			b.WriteByte(' ')
			i += 2
			for i < n && src[i] != '\n' {
				b.WriteByte(' ')
				i++
			}
			continue
		}
		// Block comment /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			b.WriteByte(' ')
			b.WriteByte(' ')
			i += 2
			for i < n {
				if src[i] == '*' && i+1 < n && src[i+1] == '/' {
					b.WriteByte(' ')
					b.WriteByte(' ')
					i += 2
					break
				}
				if src[i] == '\n' {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
				i++
			}
			continue
		}
		// Double-quoted or single-quoted string literal
		if c == '"' || c == '\'' {
			quote := c
			b.WriteByte(' ')
			i++
			for i < n {
				ch := src[i]
				if ch == '\\' && i+1 < n {
					b.WriteByte(' ')
					if src[i+1] == '\n' {
						b.WriteByte('\n')
					} else {
						b.WriteByte(' ')
					}
					i += 2
					continue
				}
				if ch == quote {
					b.WriteByte(' ')
					i++
					break
				}
				if ch == '\n' {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
				i++
			}
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// stripJossCommentsOnly replaces line and block comments with spaces while
// preserving string literals and newlines.
func stripJossCommentsOnly(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		if c == '"' || c == '\'' {
			quote := c
			b.WriteByte(c)
			i++
			for i < n {
				ch := src[i]
				b.WriteByte(ch)
				i++
				if ch == '\\' && i < n {
					b.WriteByte(src[i])
					i++
					continue
				}
				if ch == quote {
					break
				}
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			b.WriteByte(' ')
			b.WriteByte(' ')
			i += 2
			for i < n && src[i] != '\n' {
				b.WriteByte(' ')
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			b.WriteByte(' ')
			b.WriteByte(' ')
			i += 2
			for i < n {
				if src[i] == '*' && i+1 < n && src[i+1] == '/' {
					b.WriteByte(' ')
					b.WriteByte(' ')
					i += 2
					break
				}
				if src[i] == '\n' {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
				i++
			}
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func walkStdJossFiles(t *testing.T, repoRoot string) []string {
	t.Helper()
	stdDir := filepath.Join(repoRoot, "std")
	var files []string
	err := filepath.WalkDir(stdDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".joss") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk std/: %v", err)
	}
	sort.Strings(files)
	return files
}

func lineOfOffset(s string, offset int) int {
	if offset < 0 {
		offset = 0
	}
	if offset > len(s) {
		offset = len(s)
	}
	return 1 + strings.Count(s[:offset], "\n")
}

// TestArchitecture_FFIDynamicLibraryLifecycleAudit validates:
//   - No dynamic library loader or unloader symbols (dlopen, dlsym, dlclose,
//     LoadLibrary*, GetProcAddress, FreeLibrary) appear in std/**/*.joss
//     (excluding std/compiler/).
//   - extern "C"/"win64" library "<non-empty>" blocks only appear in files
//     authorized in std/authority.go.
//   - Paired resource cleanup contracts for getaddrinfo/freeaddrinfo.
func TestArchitecture_FFIDynamicLibraryLifecycleAudit(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	allowedRaw := parseNeedsRawMemoryAllowlist(t, repoRoot)
	files := walkStdJossFiles(t, repoRoot)

	approvedCloseFiles := map[string]bool{}

	reDynamicLoader := regexp.MustCompile(`\b(dlopen|dlsym|dlclose|LoadLibrary[A-Za-z0-9_]*|GetProcAddress|FreeLibrary)\b`)
	reExternLib := regexp.MustCompile(`\bextern\s+"(?:C|win64)"\s+library\s+"([^"]+)"`)

	var violations []string
	var loaderSites int
	var externLibSites int

	for _, fullPath := range files {
		relPath, err := filepath.Rel(repoRoot, fullPath)
		if err != nil {
			t.Fatalf("rel path for %s: %v", fullPath, err)
		}
		relSlash := filepath.ToSlash(relPath)
		stdRel := strings.TrimPrefix(relSlash, "std/")

		rawBytes, err := os.ReadFile(fullPath)
		if err != nil {
			t.Fatalf("read %s: %v", relSlash, err)
		}
		raw := string(rawBytes)
		codeOnly := stripJossCommentsAndStrings(raw)
		noComments := stripJossCommentsOnly(raw)

		if !strings.HasPrefix(relSlash, "std/compiler/") {
			for _, m := range reDynamicLoader.FindAllStringIndex(codeOnly, -1) {
				loaderSites++
				if !approvedCloseFiles[relSlash] {
					sym := codeOnly[m[0]:m[1]]
					line := lineOfOffset(codeOnly, m[0])
					violations = append(violations, fmt.Sprintf(
						"%s:%d: forbidden dynamic loader symbol %s; std/ must not load or unload dynamic libraries at runtime (only direct OS kernel externs are permitted).",
						relSlash, line, sym,
					))
				}
			}
		}

		for _, m := range reExternLib.FindAllStringSubmatchIndex(noComments, -1) {
			libName := strings.TrimSpace(noComments[m[2]:m[3]])
			if libName == "" {
				continue
			}
			externLibSites++
			if !allowedRaw[stdRel] {
				line := lineOfOffset(noComments, m[0])
				violations = append(violations, fmt.Sprintf(
					"%s:%d: extern library %q used in module %q which is not authorized in std/authority.go needsRawMemory(). Add %q to needsRawMemory in std/authority.go after security review, or move the FFI binding into an authorized module.",
					relSlash, line, libName, stdRel, stdRel,
				))
			}
		}
	}

	// Verify paired resource cleanup contracts.
	type pairContract struct {
		relPath string
		acquire string
		release string
	}
	contracts := []pairContract{
		{relPath: "std/net/dial.joss", acquire: "joss_dial_resolve", release: "joss_dial_free"},
	}
	for _, c := range contracts {
		fullPath := filepath.Join(repoRoot, filepath.FromSlash(c.relPath))
		rawBytes, err := os.ReadFile(fullPath)
		if err != nil {
			violations = append(violations, fmt.Sprintf(
				"%s:1: missing contract file for %s <-> %s pair (%v). Restore the file or update the lifecycle audit contract.",
				c.relPath, c.acquire, c.release, err,
			))
			continue
		}
		noComments := stripJossCommentsOnly(string(rawBytes))
		hasAcquire := strings.Contains(noComments, c.acquire)
		hasRelease := strings.Contains(noComments, c.release)
		if hasAcquire && !hasRelease {
			idx := strings.Index(noComments, c.acquire)
			line := lineOfOffset(noComments, idx)
			violations = append(violations, fmt.Sprintf(
				"%s:%d: %s is referenced without matching %s cleanup in the same file. Add %s on every exit/error path to prevent native resource leaks.",
				c.relPath, line, c.acquire, c.release, c.release,
			))
		}
		if !hasAcquire && !hasRelease {
			violations = append(violations, fmt.Sprintf(
				"%s:1: neither %s nor %s found; verify whether this paired cleanup contract moved.",
				c.relPath, c.acquire, c.release,
			))
		}
	}

	t.Logf("scanned %d std/**/*.joss files (excluding std/compiler/, dynamic-loader=%d, extern-library=%d, pairs=%d)",
		len(files), loaderSites, externLibSites, len(contracts))

	if len(violations) > 0 {
		t.Fatalf("FFI dynamic library lifecycle audit failed (%d violation(s)):\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

// TestArchitecture_UnsafeAuthorityParity ensures every std/**/*.joss file
// containing the `unsafe` keyword (outside comments and string literals) is
// explicitly authorized in std/authority.go's needsRawMemory allowlist.
func TestArchitecture_UnsafeAuthorityParity(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	allowedRaw := parseNeedsRawMemoryAllowlist(t, repoRoot)
	files := walkStdJossFiles(t, repoRoot)

	reUnsafe := regexp.MustCompile(`\bunsafe\b`)
	var violations []string
	unsafeFileCount := 0

	for _, fullPath := range files {
		relPath, err := filepath.Rel(repoRoot, fullPath)
		if err != nil {
			t.Fatalf("rel path for %s: %v", fullPath, err)
		}
		relSlash := filepath.ToSlash(relPath)
		stdRel := strings.TrimPrefix(relSlash, "std/")

		rawBytes, err := os.ReadFile(fullPath)
		if err != nil {
			t.Fatalf("read %s: %v", relSlash, err)
		}
		codeOnly := stripJossCommentsAndStrings(string(rawBytes))
		m := reUnsafe.FindStringIndex(codeOnly)
		if m == nil {
			continue
		}
		unsafeFileCount++
		if !allowedRaw[stdRel] {
			line := lineOfOffset(codeOnly, m[0])
			violations = append(violations, fmt.Sprintf(
				"%s:%d: uses `unsafe` but %q is not listed in std/authority.go needsRawMemory(). Add %q to needsRawMemory in std/authority.go after review, or remove `unsafe` usage.",
				relSlash, line, stdRel, stdRel,
			))
		}
	}

	t.Logf("scanned %d std/**/*.joss files (%d using unsafe, %d authorized in std/authority.go)",
		len(files), unsafeFileCount, len(allowedRaw))

	if len(violations) > 0 {
		t.Fatalf("unsafe authority parity check failed (%d violation(s)):\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

// TestArchitecture_UnsafeLocksAlwaysPaired verifies that in every std/**/*.joss
// file acquiring joss_sched_event_lock() or __joss_rt_spin_lock, each function
// body that acquires the lock also contains at least one matching unlock call.
func TestArchitecture_UnsafeLocksAlwaysPaired(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	files := walkStdJossFiles(t, repoRoot)

	type lockPair struct {
		name   string
		lock   *regexp.Regexp
		unlock *regexp.Regexp
	}
	pairs := []lockPair{
		{
			name:   "joss_sched_event_lock",
			lock:   regexp.MustCompile(`\bjoss_sched_event_lock\s*\(`),
			unlock: regexp.MustCompile(`\bjoss_sched_event_unlock\s*\(`),
		},
		{
			name:   "__joss_rt_spin_lock",
			lock:   regexp.MustCompile(`\b__joss_rt_spin_lock\b`),
			unlock: regexp.MustCompile(`\b__joss_rt_spin_unlock\b`),
		},
	}

	reFuncDecl := regexp.MustCompile(`\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	var violations []string
	checkedFunctions := 0

	for _, fullPath := range files {
		relPath, err := filepath.Rel(repoRoot, fullPath)
		if err != nil {
			t.Fatalf("rel path for %s: %v", fullPath, err)
		}
		relSlash := filepath.ToSlash(relPath)

		rawBytes, err := os.ReadFile(fullPath)
		if err != nil {
			t.Fatalf("read %s: %v", relSlash, err)
		}
		codeOnly := stripJossCommentsAndStrings(string(rawBytes))

		// Fast path: skip files that do not reference any tracked lock.
		hasAnyLock := false
		for _, p := range pairs {
			if p.lock.MatchString(codeOnly) {
				hasAnyLock = true
				break
			}
		}
		if !hasAnyLock {
			continue
		}

		// Extract each function body by matching braces starting after `func name(...)`.
		matches := reFuncDecl.FindAllStringSubmatchIndex(codeOnly, -1)
		for _, m := range matches {
			fnName := codeOnly[m[2]:m[3]]
			openBrace := strings.IndexByte(codeOnly[m[1]:], '{')
			if openBrace < 0 {
				continue
			}
			bodyStart := m[1] + openBrace
			// Guard against extern declarations whose `{` belongs to a later block.
			headerBetween := codeOnly[m[1]:bodyStart]
			if strings.Contains(headerBetween, ";") {
				continue
			}
			depth := 0
			bodyEnd := -1
			for i := bodyStart; i < len(codeOnly); i++ {
				if codeOnly[i] == '{' {
					depth++
				} else if codeOnly[i] == '}' {
					depth--
					if depth == 0 {
						bodyEnd = i + 1
						break
					}
				}
			}
			if bodyEnd < 0 {
				continue
			}
			body := codeOnly[bodyStart:bodyEnd]
			for _, p := range pairs {
				lm := p.lock.FindStringIndex(body)
				if lm == nil {
					continue
				}
				checkedFunctions++
				if !p.unlock.MatchString(body) {
					line := lineOfOffset(codeOnly, bodyStart+lm[0])
					unlockName := strings.Replace(p.name, "lock", "unlock", 1)
					violations = append(violations, fmt.Sprintf(
						"%s:%d: function %s acquires %s without a matching %s in the same function body. Add %s on every exit/error path to prevent deadlocks.",
						relSlash, line, fnName, p.name, unlockName, unlockName,
					))
				}
			}
		}
	}

	t.Logf("scanned %d std/**/*.joss files (%d lock-acquiring functions verified)", len(files), checkedFunctions)

	if len(violations) > 0 {
		t.Fatalf("unsafe lock pairing check failed (%d violation(s)):\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

func TestArchitecture_NoUnboundedRunArenaAllocInStdlib(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	stdDir := filepath.Join(repoRoot, "std")

	forbidden := []*regexp.Regexp{
		regexp.MustCompile(`\b__joss_os_alloc\s*\(`),
		regexp.MustCompile(`\bjoss_socket_storage\s*\(`),
	}
	externDecl := regexp.MustCompile(`(?m)^\s*(?:public|private)?\s*func\s+(?:__joss_os_alloc|joss_socket_storage)\s*\(`)

	var violations []string
	scanned := 0
	err := filepath.WalkDir(stdDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if filepath.ToSlash(strings.TrimPrefix(path, stdDir)) == "/compiler" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".joss") {
			return nil
		}
		scanned++
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		codeOnly := stripJossCommentsAndStrings(string(raw))
		codeOnly = externDecl.ReplaceAllStringFunc(codeOnly, func(s string) string {
			return strings.Repeat(" ", len(s))
		})
		rel, _ := filepath.Rel(repoRoot, path)
		relSlash := filepath.ToSlash(rel)
		for _, re := range forbidden {
			for _, idx := range re.FindAllStringIndex(codeOnly, -1) {
				line := lineOfOffset(codeOnly, idx[0])
				match := strings.TrimSpace(codeOnly[idx[0]:idx[1]])
				violations = append(violations, fmt.Sprintf(
					"%s:%d: forbidden call to %s — allocates into permanent thread __rt_run_arena when no request arena is active. Use __joss_alloc_leaf_text, joss_bytes_new, or joss_obj_new instead.",
					relSlash, line, match,
				))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk std/: %v", err)
	}
	t.Logf("scanned %d std/**/*.joss files (excluding std/compiler/) for unbounded __rt_run_arena allocations", scanned)
	if len(violations) > 0 {
		t.Fatalf("unbounded __rt_run_arena allocation check failed (%d violation(s)):\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

// TestArchitecture_MutexAndArenaPauseUseDefer verifies that in every
// std/**/*.joss file (excluding std/compiler/), each function body calling
// fn_Mutex_lock( or joss_req_arena_pause( releases it via a `defer` statement
// or multi-line `defer { ... }` block calling fn_Mutex_unlock( or
// joss_req_arena_resume( respectively.
func TestArchitecture_MutexAndArenaPauseUseDefer(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	stdDir := filepath.Join(repoRoot, "std")

	type deferPair struct {
		acquire   string
		release   string
		reAcquire *regexp.Regexp
		reRelease *regexp.Regexp
	}
	pairs := []deferPair{
		{
			acquire:   "fn_Mutex_lock(",
			release:   "fn_Mutex_unlock(",
			reAcquire: regexp.MustCompile(`\bfn_Mutex_lock\s*\(`),
			reRelease: regexp.MustCompile(`\bfn_Mutex_unlock\s*\(`),
		},
		{
			acquire:   "joss_req_arena_pause(",
			release:   "joss_req_arena_resume(",
			reAcquire: regexp.MustCompile(`\bjoss_req_arena_pause\s*\(`),
			reRelease: regexp.MustCompile(`\bjoss_req_arena_resume\s*\(`),
		},
	}

	reDefer := regexp.MustCompile(`\bdefer\b`)
	hasDeferredRelease := func(body string, reRelease *regexp.Regexp) bool {
		for _, loc := range reDefer.FindAllStringIndex(body, -1) {
			i := loc[1]
			for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
				i++
			}
			if i < len(body) && body[i] == '{' {
				depth := 0
				end := -1
				for j := i; j < len(body); j++ {
					if body[j] == '{' {
						depth++
					} else if body[j] == '}' {
						depth--
						if depth == 0 {
							end = j + 1
							break
						}
					}
				}
				if end > i && reRelease.MatchString(body[i:end]) {
					return true
				}
				continue
			}
			end := i
			for end < len(body) && body[end] != '\n' && body[end] != ';' {
				end++
			}
			if reRelease.MatchString(body[i:end]) {
				return true
			}
		}
		return false
	}

	reFuncDecl := regexp.MustCompile(`\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	var violations []string
	scanned := 0
	checkedFunctions := 0

	err := filepath.WalkDir(stdDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if filepath.ToSlash(strings.TrimPrefix(path, stdDir)) == "/compiler" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".joss") {
			return nil
		}
		scanned++

		relPath, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relPath)

		rawBytes, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		codeOnly := stripJossCommentsAndStrings(string(rawBytes))

		// Fast path: skip files that do not reference any tracked call.
		hasAny := false
		for _, p := range pairs {
			if p.reAcquire.MatchString(codeOnly) {
				hasAny = true
				break
			}
		}
		if !hasAny {
			return nil
		}

		// Extract each function body by matching braces starting after `func name(...)`.
		matches := reFuncDecl.FindAllStringSubmatchIndex(codeOnly, -1)
		for _, m := range matches {
			fnName := codeOnly[m[2]:m[3]]
			openBrace := strings.IndexByte(codeOnly[m[1]:], '{')
			if openBrace < 0 {
				continue
			}
			bodyStart := m[1] + openBrace
			// Guard against extern declarations whose `{` belongs to a later block.
			headerBetween := codeOnly[m[1]:bodyStart]
			if strings.Contains(headerBetween, ";") {
				continue
			}
			depth := 0
			bodyEnd := -1
			for i := bodyStart; i < len(codeOnly); i++ {
				if codeOnly[i] == '{' {
					depth++
				} else if codeOnly[i] == '}' {
					depth--
					if depth == 0 {
						bodyEnd = i + 1
						break
					}
				}
			}
			if bodyEnd < 0 {
				continue
			}
			body := codeOnly[bodyStart:bodyEnd]
			for _, p := range pairs {
				lm := p.reAcquire.FindStringIndex(body)
				if lm == nil {
					continue
				}
				checkedFunctions++
				if !hasDeferredRelease(body, p.reRelease) {
					line := lineOfOffset(codeOnly, bodyStart+lm[0])
					violations = append(violations, fmt.Sprintf(
						"%s:%d: function %s calls %s without a deferred %s in the same function body. Use `defer` to guarantee release on early return or exception.",
						relSlash, line, fnName, p.acquire, p.release,
					))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk std/: %v", err)
	}

	t.Logf("scanned %d std/**/*.joss files (excluding std/compiler/, %d mutex/arena-pause functions verified)", scanned, checkedFunctions)

	if len(violations) > 0 {
		t.Fatalf("mutex/arena-pause defer check failed (%d violation(s)):\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

// TestArchitecture_StdUnsafeAndStructBudget enforces the Phase 4A/4B/4D budget
// across std/**/*.joss (excluding std/compiler/):
//   - `unsafe {` blocks <= 425 (Phase 4A baseline).
//   - `explicit ` declarations <= 649 (Phase 4A baseline).
//   - native `struct ` declarations >= 6 (Phase 4B and 4D layouts).
func TestArchitecture_StdUnsafeAndStructBudget(t *testing.T) {
	const (
		maxUnsafeBlocks  = 316
		maxExplicitDecls = 618
		minNativeStructs = 11
	)

	repoRoot := filepath.Join("..", "..")
	stdDir := filepath.Join(repoRoot, "std")

	reUnsafeBlock := regexp.MustCompile(`\bunsafe\s*\{`)
	reExplicitDecl := regexp.MustCompile(`\bexplicit\s+`)
	reNativeStruct := regexp.MustCompile(`\bstruct\s+[A-Za-z_][A-Za-z0-9_]*\s*\{`)

	scanned := 0
	unsafeBlocks := 0
	explicitDecls := 0
	nativeStructs := 0

	err := filepath.WalkDir(stdDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if filepath.ToSlash(strings.TrimPrefix(path, stdDir)) == "/compiler" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".joss") {
			return nil
		}
		scanned++

		rawBytes, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		codeOnly := stripJossCommentsAndStrings(string(rawBytes))

		unsafeBlocks += len(reUnsafeBlock.FindAllStringIndex(codeOnly, -1))
		explicitDecls += len(reExplicitDecl.FindAllStringIndex(codeOnly, -1))
		nativeStructs += len(reNativeStruct.FindAllStringIndex(codeOnly, -1))
		return nil
	})
	if err != nil {
		t.Fatalf("walk std/: %v", err)
	}

	t.Logf("scanned %d std/**/*.joss files (excluding std/compiler/): unsafe_blocks=%d (max %d), explicit_decls=%d (max %d), native_structs=%d (min %d)",
		scanned, unsafeBlocks, maxUnsafeBlocks, explicitDecls, maxExplicitDecls, nativeStructs, minNativeStructs)

	if unsafeBlocks > maxUnsafeBlocks {
		t.Errorf("unsafe { block budget exceeded: got %d, want <= %d", unsafeBlocks, maxUnsafeBlocks)
	}
	if explicitDecls > maxExplicitDecls {
		t.Errorf("explicit declaration budget exceeded: got %d, want <= %d", explicitDecls, maxExplicitDecls)
	}
	if nativeStructs < minNativeStructs {
		t.Errorf("native struct declaration count too low: got %d, want >= %d", nativeStructs, minNativeStructs)
	}
}

// TestArchitecture_ZeroOpenSSLInStd verifies that no file in std/**/*.joss
// (excluding comments) references OpenSSL/crypt32 symbols,
// and that no file in std/auth/**/*.joss references dlopen or LoadLibrary.
func TestArchitecture_ZeroOpenSSLInStd(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	stdDir := filepath.Join(repoRoot, "std")

	reOpenSSL := regexp.MustCompile(`libssl|libcrypto|crypt32\.dll|SSL_CTX|SSL_new|SSL_connect|SSL_read|SSL_write|TLS_client_method`)
	reAuthLoader := regexp.MustCompile(`dlopen|LoadLibrary`)
	var violations []string
	scanned := 0
	authScanned := 0

	err := filepath.WalkDir(stdDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".joss") {
			return nil
		}
		scanned++

		relPath, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relPath)

		rawBytes, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		noComments := stripJossCommentsOnly(string(rawBytes))

		for _, m := range reOpenSSL.FindAllStringIndex(noComments, -1) {
			line := lineOfOffset(noComments, m[0])
			match := noComments[m[0]:m[1]]
			violations = append(violations, fmt.Sprintf(
				"%s:%d: forbidden OpenSSL/crypt32 reference %q in std/",
				relSlash, line, match,
			))
		}
		if strings.HasPrefix(relSlash, "std/auth/") {
			authScanned++
			for _, m := range reAuthLoader.FindAllStringIndex(noComments, -1) {
				line := lineOfOffset(noComments, m[0])
				match := noComments[m[0]:m[1]]
				violations = append(violations, fmt.Sprintf(
					"%s:%d: forbidden dynamic-loader reference %q in std/auth/",
					relSlash, line, match,
				))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk std/: %v", err)
	}

	t.Logf("scanned %d std/**/*.joss files (%d in std/auth/) for OpenSSL/crypt32 and std/auth dynamic-loader references", scanned, authScanned)

	if len(violations) > 0 {
		t.Fatalf("zero OpenSSL in std check failed (%d violation(s)):\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

// Use the language lexer so either quote style, escapes and comments follow
// the same rules as the compiler. Fail closed if the declaration changes.
func externLibraries(t *testing.T, path, source string) []parser.Token {
	t.Helper()
	lexer := parser.NewLexer(source)
	var libs []parser.Token
	for tok := lexer.NextToken(); tok.Type != parser.EOF; tok = lexer.NextToken() {
		if tok.Type != parser.EXTERN {
			continue
		}
		abi, keyword, lib := lexer.NextToken(), lexer.NextToken(), lexer.NextToken()
		if abi.Type != parser.STRING || keyword.Literal != "library" || lib.Type != parser.STRING {
			t.Fatalf("%s:%d: unrecognized extern declaration", path, tok.Line)
		}
		libs = append(libs, lib)
	}
	return libs
}

func TestExternLibrariesUsesJossQuotesAndComments(t *testing.T) {
	libs := externLibraries(t, "fixture", `// extern "C" library "ignored" {}
echo("extern 'C' library 'ignored' {}")
extern 'C' /* ABI */ library 'third.so' {}
extern "C" library "" {}`)
	if len(libs) != 2 || libs[0].Literal != "third.so" || libs[0].Line != 3 || libs[1].Literal != "" {
		t.Fatalf("unexpected extern libraries: %+v", libs)
	}
}

// Check extern declarations throughout std, including the pinned compiler.
//   - extern declarations may only target OS kernel/base libraries or runtime
//     intrinsics ("KERNEL32.dll", "ws2_32.dll", "bcrypt.dll", "USER32.dll",
//     "SHELL32.dll", "/usr/lib/libSystem.B.dylib", "c", and "").
//   - No dynamic loaders (dlopen, dlsym, dlclose, LoadLibrary*, GetProcAddress,
//     FreeLibrary) or third-party shared libraries (sqlite3, libsqlite3,
//     winsqlite3, libssl, libcrypto, crypt32.dll, or any other .so/.dll/.dylib)
//     are permitted.
func TestArchitecture_OnlyOSKernelExterns(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	stdDir := filepath.Join(repoRoot, "std")

	allowedLibs := map[string]bool{
		"KERNEL32.dll":               true,
		"ws2_32.dll":                 true,
		"bcrypt.dll":                 true,
		"USER32.dll":                 true,
		"SHELL32.dll":                true,
		"/usr/lib/libSystem.B.dylib": true,
		"c":                          true,
		"":                           true,
	}

	reBannedLoader := regexp.MustCompile(`\b(dlopen|dlsym|dlclose|LoadLibrary[A-Za-z0-9_]*|GetProcAddress|FreeLibrary)\b`)
	reBannedLibRef := regexp.MustCompile(`(?i)\b(libsqlite3|winsqlite3|libssl|libcrypto|crypt32\.dll|malloc_trim|__joss_(ssl|crypto|sqlite)_invoke|joss_tls_(try_read|try_write|try_connect|connect|error|shutdown|free|free_context)|joss_socket_tls_(read|send))\b`)
	reBannedSQLiteSym := regexp.MustCompile(`\bsqlite3_[A-Za-z0-9_]+\b`)
	reSharedLibExt := regexp.MustCompile(`(?i)\.(so|dll|dylib)(\.\d+)*$`)

	var violations []string
	scanned := 0
	externCount := 0

	err := filepath.WalkDir(stdDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".joss") {
			return nil
		}
		scanned++

		relPath, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relPath)

		rawBytes, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		raw := string(rawBytes)
		noComments := stripJossCommentsOnly(raw)
		codeOnly := stripJossCommentsAndStrings(raw)

		for _, tok := range externLibraries(t, relSlash, raw) {
			externCount++
			lib := tok.Literal
			if !allowedLibs[lib] {
				line := tok.Line
				reason := "not in the OS kernel extern allowlist"
				lower := strings.ToLower(lib)
				if lower == "sqlite3" || strings.Contains(lower, "sqlite3") || strings.Contains(lower, "libssl") || strings.Contains(lower, "libcrypto") || lower == "crypt32.dll" {
					reason = "explicitly banned third-party/non-kernel library"
				} else if reSharedLibExt.MatchString(lib) {
					reason = "disallowed shared library (.so/.dll/.dylib)"
				}
				violations = append(violations, fmt.Sprintf(
					"%s:%d: forbidden extern library %q (%s)",
					relSlash, line, lib, reason,
				))
			}
		}

		for _, m := range reBannedLoader.FindAllStringIndex(noComments, -1) {
			line := lineOfOffset(noComments, m[0])
			violations = append(violations, fmt.Sprintf(
				"%s:%d: forbidden dynamic loader symbol %q",
				relSlash, line, noComments[m[0]:m[1]],
			))
		}

		for _, m := range reBannedSQLiteSym.FindAllStringIndex(codeOnly, -1) {
			line := lineOfOffset(codeOnly, m[0])
			violations = append(violations, fmt.Sprintf(
				"%s:%d: forbidden SQLite C FFI symbol %q",
				relSlash, line, codeOnly[m[0]:m[1]],
			))
		}

		for _, m := range reBannedLibRef.FindAllStringIndex(noComments, -1) {
			line := lineOfOffset(noComments, m[0])
			violations = append(violations, fmt.Sprintf(
				"%s:%d: forbidden library reference %q",
				relSlash, line, noComments[m[0]:m[1]],
			))
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk std/: %v", err)
	}

	t.Logf("scanned %d std/**/*.joss files (%d extern library declarations checked)", scanned, externCount)

	if len(violations) > 0 {
		t.Fatalf("OS-kernel-only extern audit failed (%d violation(s)):\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}
