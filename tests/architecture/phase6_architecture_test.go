package architecture_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/analyzer"
	backend "github.com/jossecurity/joss/pkg/backend/native"
	"github.com/jossecurity/joss/pkg/core"
	"github.com/jossecurity/joss/std"
)

func phase6RepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate repository root (go.mod)")
		}
		dir = parent
	}
}

// 1. TestArchitecture_NoLegacyMachineCodeFiles
func TestArchitecture_NoLegacyMachineCodeFiles(t *testing.T) {
	root := phase6RepoRoot(t)

	forbiddenPaths := []string{
		"pkg/backend/native/x86_64_ops.go",
		"pkg/backend/native/aarch64_ops.go",
		"pkg/backend/native/pe_emitter.go",
		"pkg/backend/native/elf_emitter.go",
		"pkg/backend/native/macho_emitter.go",
		"pkg/backend/native/register_writer.go",
		"pkg/backend/native/leaf.go",
		"tools/leafseed",
		"std/compiler/native/seed_generated.go",
		"std/compiler/native/isa/forms.joss",
	}
	for _, rel := range forbiddenPaths {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Stat(full); err == nil {
			t.Errorf("forbidden legacy file/directory still exists: %s", rel)
		}
	}

	nativeDir := filepath.Join(root, "pkg", "backend", "native")
	entries, err := os.ReadDir(nativeDir)
	if err != nil {
		t.Fatalf("read pkg/backend/native: %v", err)
	}

	allowed := map[string]bool{
		"adapter_policy.go":       true,
		"capability_gaps.go":      true,
		"compare_branch.go":       true,
		"driver.go":               true,
		"host_contract.go":        true,
		"jit_imports.go":          true,
		"jit_imports_windows.go":  true,
		"jit_imports_unix.go":     true,
		"jit_process.go":          true,
		"joss_backend.go":         true,
		"joss_wire.go":            true,
		"link_libraries.go":       true,
		"seed_export.go":          true,
		"process_signal_linux.go": true,
		"process_signal_other.go": true,
		"standalone.go":           true,
		"target.go":               true,
		"value_instructions.go":   true,
	}

	var got []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if strings.HasPrefix(name, "machine_code_") {
			t.Errorf("forbidden machine_code_* file exists: pkg/backend/native/%s", name)
		}
		got = append(got, name)
		if !allowed[name] {
			t.Errorf("unexpected non-test Go file in pkg/backend/native/: %s", name)
		}
	}
	sort.Strings(got)
	for name := range allowed {
		found := false
		for _, g := range got {
			if g == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected allowlisted file missing from pkg/backend/native/: %s", name)
		}
	}
	if len(got) != len(allowed) {
		t.Errorf("pkg/backend/native/ non-test .go file count = %d, want %d (%v)", len(got), len(allowed), got)
	}
}

// 2. TestArchitecture_NoManualInstructionEmission
func TestArchitecture_NoManualInstructionEmission(t *testing.T) {
	root := phase6RepoRoot(t)

	forbiddenCalls := map[string]bool{
		"emitBytes":         true,
		"emitU32":           true,
		"emitU64":           true,
		"emitInst":          true,
		"emitX64Form":       true,
		"emitSeedLeaf":      true,
		"emitX64Choice":     true,
		"emitX64MoveInt":    true,
		"emitX64Memory":     true,
		"emitX64Register":   true,
		"emitWideConstant":  true,
		"emitPlannedBranch": true,
	}

	fset := token.NewFileSet()
	for _, tree := range []string{"pkg", "cmd"} {
		base := filepath.Join(root, tree)
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Errorf("parse %s: %v", path, err)
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var fnName string
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					fnName = fun.Name
				case *ast.SelectorExpr:
					fnName = fun.Sel.Name
				}
				if forbiddenCalls[fnName] {
					pos := fset.Position(call.Pos())
					t.Errorf("forbidden manual instruction emission call %q at %s:%d", fnName, filepath.ToSlash(rel), pos.Line)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", tree, err)
		}
	}
}

// 3. TestArchitecture_NoHandwrittenAssembly
func TestArchitecture_NoHandwrittenAssembly(t *testing.T) {
	root := phase6RepoRoot(t)
	trees := []string{"pkg", "cmd", "std", "internal", "runtime"}

	for _, tree := range trees {
		base := filepath.Join(root, tree)
		if _, err := os.Stat(base); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			ext := filepath.Ext(d.Name())
			if ext == ".s" || ext == ".S" || ext == ".asm" {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("forbidden handwritten assembly file found: %s", filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", tree, err)
		}
	}
}

// 4. TestArchitecture_NoLegacyBackendFallback
func TestArchitecture_NoLegacyBackendFallback(t *testing.T) {
	root := phase6RepoRoot(t)

	forbiddenSymbols := []string{
		"NewMachineCodeBuilder",
		"NewARM64Builder",
		"MachineCodeBuilder",
		"ARM64Builder",
		"NewPEEmitter",
		"NewELFEmitter",
		"NewMachOEmitter",
	}

	fset := token.NewFileSet()
	for _, tree := range []string{"pkg/backend/native", "cmd/joss"} {
		base := filepath.Join(root, filepath.FromSlash(tree))
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Errorf("parse %s: %v", path, err)
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			ast.Inspect(file, func(n ast.Node) bool {
				ident, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				for _, sym := range forbiddenSymbols {
					if ident.Name == sym {
						pos := fset.Position(ident.Pos())
						t.Errorf("forbidden legacy backend symbol %q at %s:%d", sym, filepath.ToSlash(rel), pos.Line)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", tree, err)
		}
	}
}

// 5. TestArchitecture_SingleNativeBackend
func TestArchitecture_SingleNativeBackend(t *testing.T) {
	supportedTargets := []struct {
		goos   string
		goarch string
	}{
		{"windows", "amd64"},
		{"windows", "arm64"},
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "amd64"},
		{"darwin", "arm64"},
		{"android", "arm64"},
	}

	for _, tc := range supportedTargets {
		target := backend.Target{OS: tc.goos, Arch: tc.goarch}
		emitter := backend.SelectCodeEmitter(target, false)
		if _, ok := emitter.(*backend.JossNativeBackend); !ok {
			t.Errorf("SelectCodeEmitter(%s/%s) returned %T, want *backend.JossNativeBackend", tc.goos, tc.goarch, emitter)
		}
	}

	unsupported := backend.Target{OS: "plan9", Arch: "riscv64"}
	emitter := backend.SelectCodeEmitter(unsupported, false)
	if _, ok := emitter.(*backend.JossNativeBackend); ok {
		t.Errorf("SelectCodeEmitter(plan9/riscv64) unexpectedly returned *backend.JossNativeBackend")
	}
	if _, _, err := emitter.Compile(nil); err == nil {
		t.Errorf("expected error from unsupported target emitter Compile, got nil")
	}
}

// 6. TestArchitecture_JossOwnsRuntimeAlgorithms
func TestArchitecture_JossOwnsRuntimeAlgorithms(t *testing.T) {
	root := phase6RepoRoot(t)

	requiredDirs := []string{
		"std/mem",
		"std/http",
		"std/websocket",
		"std/net",
		"std/database",
		"std/auth",
		"std/compiler/native",
	}

	for _, rel := range requiredDirs {
		dir := filepath.Join(root, filepath.FromSlash(rel))
		jossCount := 0
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".joss") {
				jossCount++
			}
			return nil
		})
		if err != nil {
			t.Errorf("required stdlib dir missing or unreadable: %s (%v)", rel, err)
			continue
		}
		if jossCount == 0 {
			t.Errorf("required stdlib dir %s contains 0 .joss files", rel)
		}
	}

	invPath := filepath.Join(root, "migration", "native-inventory.json")
	data, err := os.ReadFile(invPath)
	if err != nil {
		t.Fatalf("read migration/native-inventory.json: %v", err)
	}

	var inv struct {
		Sites []struct {
			Category string `json:"category"`
		} `json:"sites"`
		Summary struct {
			ByCategory map[string]int `json:"by_category"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatalf("parse migration/native-inventory.json: %v", err)
	}

	goSelCount := 0
	emissionCount := 0
	for _, s := range inv.Sites {
		switch s.Category {
		case "go_selection":
			goSelCount++
		case "emission":
			emissionCount++
		}
	}
	if goSelCount == 0 && inv.Summary.ByCategory != nil {
		goSelCount = inv.Summary.ByCategory["go_selection"]
	}
	if emissionCount == 0 && inv.Summary.ByCategory != nil {
		emissionCount = inv.Summary.ByCategory["emission"]
	}
	if goSelCount != 0 {
		t.Errorf("migration/native-inventory.json has %d go_selection sites, want 0", goSelCount)
	}
	if emissionCount != 0 {
		t.Errorf("migration/native-inventory.json has %d emission sites, want 0", emissionCount)
	}
}

// 7. TestArchitecture_JITAndAOTShareNativeImage
func TestArchitecture_JITAndAOTShareNativeImage(t *testing.T) {
	root := phase6RepoRoot(t)
	path := filepath.Join(root, "pkg", "backend", "native", "joss_backend.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse joss_backend.go: %v", err)
	}

	funcCalls := map[string]map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		calls := map[string]bool{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				calls[fun.Name] = true
			case *ast.SelectorExpr:
				calls[fun.Sel.Name] = true
			}
			return true
		})
		funcCalls[fn.Name.Name] = calls
	}

	for _, method := range []string{"Compile", "CompileInMemory"} {
		calls, ok := funcCalls[method]
		if !ok {
			t.Fatalf("missing method %s in joss_backend.go", method)
		}
		for _, required := range []string{"linkImageLibraries", "validateSharedBackendCapabilities", "compileViaWire"} {
			if !calls[required] {
				t.Errorf("%s in joss_backend.go must call %s", method, required)
			}
		}
	}
	if !funcCalls["CompileInMemory"]["publishJossImage"] {
		t.Errorf("CompileInMemory in joss_backend.go must call publishJossImage")
	}
}

// 8. TestArchitecture_NoExternalCompilerDependency
func TestArchitecture_NoExternalCompilerDependency(t *testing.T) {
	root := phase6RepoRoot(t)
	fset := token.NewFileSet()

	for _, dirRel := range []string{"pkg/backend/native", "pkg/jit"} {
		dir := filepath.Join(root, filepath.FromSlash(dirRel))
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				t.Errorf("parse imports %s: %v", path, err)
				return nil
			}
			for _, imp := range file.Imports {
				if strings.Trim(imp.Path.Value, `"`) == "os/exec" {
					rel, _ := filepath.Rel(root, path)
					t.Errorf("forbidden os/exec import in %s", filepath.ToSlash(rel))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dirRel, err)
		}
	}
}

// 9. TestArchitecture_VerifiedMemoryAccess
func TestArchitecture_VerifiedMemoryAccess(t *testing.T) {
	root := phase6RepoRoot(t)

	for _, tc := range []struct {
		file     string
		funcName string
		mustCall string
	}{
		{"pkg/backend/native/driver.go", "BuildProgram", "Verify"},
		{"pkg/backend/native/joss_backend.go", "compileViaWire", "Verify"},
		{"pkg/backend/native/joss_backend.go", "publishJossImage", "FinalizeImage"},
	} {
		path := filepath.Join(root, filepath.FromSlash(tc.file))
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", tc.file, err)
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, data, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.file, err)
		}
		foundFunc := false
		foundCall := false
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != tc.funcName || fn.Body == nil {
				continue
			}
			foundFunc = true
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					if fun.Name == tc.mustCall {
						foundCall = true
					}
				case *ast.SelectorExpr:
					if fun.Sel.Name == tc.mustCall {
						foundCall = true
					}
				}
				return true
			})
		}
		if !foundFunc {
			t.Errorf("%s missing function %s", tc.file, tc.funcName)
		} else if !foundCall {
			t.Errorf("%s function %s must call %s", tc.file, tc.funcName, tc.mustCall)
		}
	}
}

// 10. TestArchitecture_DeclarativeInstructionEncoding
func TestArchitecture_DeclarativeInstructionEncoding(t *testing.T) {
	root := phase6RepoRoot(t)
	isaDir := filepath.Join(root, "std", "compiler", "native", "isa")
	entries, err := os.ReadDir(isaDir)
	if err != nil {
		t.Fatalf("read std/compiler/native/isa: %v", err)
	}
	jossCount := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".joss") {
			jossCount++
		}
	}
	if jossCount == 0 {
		t.Errorf("std/compiler/native/isa/ contains 0 .joss files")
	}

	cmd := exec.Command("go", "run", "./tools/backendseed", "--check")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go run ./tools/backendseed --check failed: %v\noutput:\n%s", err, string(out))
	}
}

// 11. TestArchitecture_AllOSTaggedNativeTestsHaveNoLegacySymbols
func TestArchitecture_AllOSTaggedNativeTestsHaveNoLegacySymbols(t *testing.T) {
	root := phase6RepoRoot(t)
	nativeDir := filepath.Join(root, "pkg", "backend", "native")
	matches, err := filepath.Glob(filepath.Join(nativeDir, "*_test.go"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("glob pkg/backend/native/*_test.go: %v", err)
	}
	forbidden := map[string]bool{
		"NewARM64Builder":       true,
		"NewMachineCodeBuilder": true,
		"MachineCodeBuilder":    true,
		"ARM64Builder":          true,
		"NewPEEmitter":          true,
		"NewELFEmitter":         true,
		"NewMachOEmitter":       true,
	}
	fset := token.NewFileSet()
	for _, path := range matches {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && forbidden[id.Name] {
				t.Errorf("%s: references retired legacy symbol %q", fset.Position(id.Pos()), id.Name)
			}
			return true
		})
	}

	tmpDir := t.TempDir()
	for _, tc := range []struct {
		goos, goarch string
	}{
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "arm64"},
		{"windows", "amd64"},
	} {
		outBin := filepath.Join(tmpDir, "native_"+tc.goos+"_"+tc.goarch+".test")
		cmd := exec.Command("go", "test", "-c", "-o", outBin, "./pkg/backend/native")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS="+tc.goos, "GOARCH="+tc.goarch, "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("cross-compile ./pkg/backend/native tests for %s/%s failed: %v\n%s", tc.goos, tc.goarch, err, string(out))
		}
	}
}

// 12. TestArchitecture_AllTargetStdlibCleanAnalysis
func TestArchitecture_AllTargetStdlibCleanAnalysis(t *testing.T) {
	targets := []struct {
		osName, archName string
	}{
		{"windows", "amd64"},
		{"windows", "arm64"},
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "amd64"},
		{"darwin", "arm64"},
		{"android", "arm64"},
	}
	for _, tc := range targets {
		t.Run(tc.osName+"_"+tc.archName, func(t *testing.T) {
			units := std.GetStdlibUnitsForTarget(tc.osName, tc.archName)
			prepared := analyzer.PrepareProgram(units, core.BuildAnalysisEnvironment())
			if prepared.HasErrors() {
				t.Fatalf("stdlib semantic analysis errors for %s/%s: %v", tc.osName, tc.archName, prepared.Diagnostics)
			}
		})
	}
}
