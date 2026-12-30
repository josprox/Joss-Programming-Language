package core

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"

	semanticanalyzer "github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/diagnostics"
	"github.com/jossecurity/joss/pkg/i18n"
	"github.com/jossecurity/joss/pkg/parser"
	"github.com/jossecurity/joss/pkg/typesystem"
	"github.com/jossecurity/joss/std"
)

// AnalysisReport exposes the canonical structured diagnostics produced by the
// semantic analyzer. Consumers must not maintain parallel string lists.
type AnalysisReport struct {
	Diagnostics []diagnostics.Diagnostic
	Prepared    *semanticanalyzer.PreparedProgram
}

func (ar *AnalysisReport) HasIssues() bool { return len(ar.Diagnostics) > 0 }
func (ar *AnalysisReport) HasErrors() bool {
	return ar.Count(diagnostics.SeverityError) > 0
}

func (ar *AnalysisReport) Count(severity diagnostics.Severity) int {
	count := 0
	for _, item := range ar.Diagnostics {
		if item.Severity == severity {
			count++
		}
	}
	return count
}

func (ar *AnalysisReport) PrintReport() {
	ar.PrintReportTo(os.Stdout)
}

func (ar *AnalysisReport) PrintReportTo(w io.Writer) {
	if !ar.HasIssues() {
		fmt.Fprintln(w, i18n.Tr("analyzeSuccess"))
		return
	}
	fmt.Fprintln(w, "\nJoss static analysis")
	fmt.Fprintln(w, "------------------------------------------------------------")
	for _, item := range ar.Diagnostics {
		printAnalysisDiagnostic(w, item)
	}
	fmt.Fprintln(w, "------------------------------------------------------------")
	fmt.Fprintf(w, "%d error(s), %d warning(s)\n", ar.Count(diagnostics.SeverityError), ar.Count(diagnostics.SeverityWarning))
}

func (ar *AnalysisReport) PrintBuildWarnings(w io.Writer) {
	for _, item := range ar.Diagnostics {
		switch item.Code {
		case diagnostics.CodeNestedDecision, diagnostics.CodeRepeatedSearch, diagnostics.CodeRepeatedSubstring, diagnostics.CodeBusyLoop, diagnostics.CodeUncertainMemory:
			printAnalysisDiagnostic(w, item)
		}
	}
}

func printAnalysisDiagnostic(w io.Writer, item diagnostics.Diagnostic) {
	fmt.Fprintln(w, item.String())
	switch item.Code {
	case diagnostics.CodeRepeatedSubstring, diagnostics.CodeBusyLoop, diagnostics.CodeManualLeak, diagnostics.CodeReleasedMemory, diagnostics.CodeUncertainMemory, diagnostics.CodeInvalidPointer, diagnostics.CodeBinaryTerminator, diagnostics.CodeBinaryConversion:
		if item.Explanation != "" {
			fmt.Fprintln(w, " ", item.Explanation)
		}
	}
	if item.Suggestion != "" {
		fmt.Fprintf(w, "  suggestion: %s\n", item.Suggestion)
	}
}

// AnalyzeProgram analyzes an in-memory program. Project tooling should prefer
// AnalyzeSourceUnits so diagnostics retain their source file.
func AnalyzeProgram(program *parser.Program) *AnalysisReport {
	return AnalyzeSourceUnits([]semanticanalyzer.SourceUnit{{Path: "<memory>", Program: program}})
}

// AnalyzeSourceUnits performs project-aware, cross-file semantic analysis.
func AnalyzeSourceUnits(units []semanticanalyzer.SourceUnit) *AnalysisReport {
	return analyzeSourceUnits(units, false, nil)
}

// AnalyzeSourceUnitsForMigration includes finite deprecation diagnostics used
// by `joss check` and editor tooling while normal execution remains compatible.
func AnalyzeSourceUnitsForMigration(units []semanticanalyzer.SourceUnit) *AnalysisReport {
	return analyzeSourceUnits(units, true, nil)
}

// AnalyzeSourceUnits uses the bindings already loaded in this runtime.
func (r *Runtime) AnalyzeSourceUnits(units []semanticanalyzer.SourceUnit) *AnalysisReport {
	return analyzeSourceUnits(units, false, r)
}

// AnalyzeSourceUnitsForTarget selects standard library adapters for a native build.
func AnalyzeSourceUnitsForTarget(units []semanticanalyzer.SourceUnit, osName, arch string) *AnalysisReport {
	return analyzeTargetSourceUnits(units, false, nil, osName, arch)
}

func analyzeSourceUnits(units []semanticanalyzer.SourceUnit, migrationWarnings bool, rt *Runtime) *AnalysisReport {
	return analyzeTargetSourceUnits(units, migrationWarnings, rt, runtime.GOOS, runtime.GOARCH)
}

type stdlibAnalysisCacheKey struct {
	osName             string
	arch               string
	migrationWarnings  bool
	suppressComplexity string
}

type stdlibAnalysisCacheEntry struct {
	once          sync.Once
	stdUnits      []semanticanalyzer.SourceUnit
	declOnlyUnits []semanticanalyzer.SourceUnit
	prepared      *semanticanalyzer.PreparedProgram
}

var (
	analysisBaseEnvMu    sync.Mutex
	analysisBaseEnvCache = make(map[string]semanticanalyzer.Environment)
	stdlibAnalysisMu     sync.Mutex
	stdlibAnalysisCache  = make(map[stdlibAnalysisCacheKey]*stdlibAnalysisCacheEntry)
)

func hasProjectPluginsDir() bool {
	_, err := os.Stat("plugins")
	return !os.IsNotExist(err)
}

func cachedBaseAnalysisEnvironment(suppressComplexity string) semanticanalyzer.Environment {
	analysisBaseEnvMu.Lock()
	defer analysisBaseEnvMu.Unlock()
	if cached, ok := analysisBaseEnvCache[suppressComplexity]; ok {
		return cloneAnalysisEnvironment(cached)
	}
	rt := NewRuntimeWithoutPlugins()
	defer rt.Free()
	env := analysisEnvironmentFromRuntime(rt)
	analysisBaseEnvCache[suppressComplexity] = cloneAnalysisEnvironment(env)
	return env
}

func cloneAnalysisEnvironment(source semanticanalyzer.Environment) semanticanalyzer.Environment {
	clone := semanticanalyzer.NewEnvironment()
	clone.MigrationWarnings = source.MigrationWarnings
	clone.SuppressedComplexityWarnings = append([]string(nil), source.SuppressedComplexityWarnings...)
	for name, callable := range source.Builtins {
		clone.Builtins[name] = cloneAnalysisCallable(callable)
	}
	for name, callable := range source.Functions {
		clone.Functions[name] = cloneAnalysisCallable(callable)
	}
	for name, class := range source.Classes {
		class.Interfaces = append([]string(nil), class.Interfaces...)
		class.TypeParameters = append([]string(nil), class.TypeParameters...)
		class.Methods = make(map[string]semanticanalyzer.Callable, len(source.Classes[name].Methods))
		for mName, m := range source.Classes[name].Methods {
			class.Methods[mName] = cloneAnalysisCallable(m)
		}
		class.Fields = make(map[string]semanticanalyzer.Field, len(source.Classes[name].Fields))
		for fName, f := range source.Classes[name].Fields {
			class.Fields[fName] = f
		}
		clone.Classes[name] = class
	}
	for name, iface := range source.Interfaces {
		iface.Extends = append([]string(nil), iface.Extends...)
		iface.Methods = make(map[string]semanticanalyzer.Callable, len(source.Interfaces[name].Methods))
		for mName, m := range source.Interfaces[name].Methods {
			iface.Methods[mName] = cloneAnalysisCallable(m)
		}
		clone.Interfaces[name] = iface
	}
	for name, enum := range source.Enums {
		enum.Cases = make(map[string]typesystem.Type, len(source.Enums[name].Cases))
		for caseName, caseType := range source.Enums[name].Cases {
			enum.Cases[caseName] = caseType
		}
		clone.Enums[name] = enum
	}
	for name, valueType := range source.Globals {
		clone.Globals[name] = valueType
	}
	return clone
}

func cloneAnalysisCallable(callable semanticanalyzer.Callable) semanticanalyzer.Callable {
	callable.Parameters = append([]semanticanalyzer.Parameter(nil), callable.Parameters...)
	callable.Effects = append([]string(nil), callable.Effects...)
	callable.FailureModes = append([]string(nil), callable.FailureModes...)
	callable.Capabilities = append([]string(nil), callable.Capabilities...)
	return callable
}

func buildDeclOnlyStdlibUnits(stdUnits []semanticanalyzer.SourceUnit) []semanticanalyzer.SourceUnit {
	declOnly := make([]semanticanalyzer.SourceUnit, len(stdUnits))
	for i, su := range stdUnits {
		copyUnit := su
		if su.Program != nil {
			stmts := make([]parser.Statement, 0, len(su.Program.Statements))
			for _, stmt := range su.Program.Statements {
				switch node := stmt.(type) {
				case *parser.MethodStatement:
					if node == nil {
						continue
					}
					mc := *node
					mc.Body = nil
					stmts = append(stmts, &mc)
				case *parser.ClassStatement:
					if node == nil {
						continue
					}
					cc := *node
					if node.Body != nil {
						bc := *node.Body
						members := make([]parser.Statement, 0, len(node.Body.Statements))
						for _, m := range node.Body.Statements {
							switch member := m.(type) {
							case *parser.MethodStatement:
								if member == nil {
									continue
								}
								mc := *member
								mc.Body = nil
								members = append(members, &mc)
							case *parser.InitStatement:
								if member == nil {
									continue
								}
								ic := *member
								ic.Body = nil
								members = append(members, &ic)
							default:
								members = append(members, m)
							}
						}
						bc.Statements = members
						cc.Body = &bc
					}
					stmts = append(stmts, &cc)
				case *parser.ExternLibraryStatement, *parser.InterfaceStatement, *parser.EnumStatement:
					stmts = append(stmts, stmt)
				}
			}
			copyUnit.Program = &parser.Program{Statements: stmts}
		}
		declOnly[i] = copyUnit
	}
	return declOnly
}

func getCachedStdlibAnalysis(key stdlibAnalysisCacheKey) *stdlibAnalysisCacheEntry {
	stdlibAnalysisMu.Lock()
	entry, ok := stdlibAnalysisCache[key]
	if !ok {
		entry = &stdlibAnalysisCacheEntry{}
		stdlibAnalysisCache[key] = entry
	}
	stdlibAnalysisMu.Unlock()

	entry.once.Do(func() {
		stdUnits := std.GetStdlibUnitsForTarget(key.osName, key.arch)
		env := cachedBaseAnalysisEnvironment(key.suppressComplexity)
		env.MigrationWarnings = key.migrationWarnings
		entry.stdUnits = stdUnits
		entry.declOnlyUnits = buildDeclOnlyStdlibUnits(stdUnits)
		entry.prepared = semanticanalyzer.PrepareProgram(stdUnits, env)
	})
	return entry
}

func mergePreparedWithCachedStdlib(units []semanticanalyzer.SourceUnit, entry *stdlibAnalysisCacheEntry, userPrepared *semanticanalyzer.PreparedProgram) *semanticanalyzer.PreparedProgram {
	mergedUnits := make([]semanticanalyzer.SourceUnit, 0, len(units)+len(entry.stdUnits))
	mergedUnits = append(mergedUnits, units...)
	mergedUnits = append(mergedUnits, entry.stdUnits...)

	mergedDiags := make([]diagnostics.Diagnostic, 0, len(entry.prepared.Diagnostics)+len(userPrepared.Diagnostics))
	mergedDiags = append(mergedDiags, entry.prepared.Diagnostics...)
	for _, d := range userPrepared.Diagnostics {
		if !strings.HasPrefix(d.File, "<std/") || strings.HasPrefix(d.Code, "JOSS-DECL-") {
			mergedDiags = append(mergedDiags, d)
		}
	}
	sort.SliceStable(mergedDiags, func(i, j int) bool {
		if mergedDiags[i].File != mergedDiags[j].File {
			return mergedDiags[i].File < mergedDiags[j].File
		}
		if mergedDiags[i].Range.Start.Line != mergedDiags[j].Range.Start.Line {
			return mergedDiags[i].Range.Start.Line < mergedDiags[j].Range.Start.Line
		}
		if mergedDiags[i].Range.Start.Column != mergedDiags[j].Range.Start.Column {
			return mergedDiags[i].Range.Start.Column < mergedDiags[j].Range.Start.Column
		}
		return mergedDiags[i].Code < mergedDiags[j].Code
	})

	stdFacts := entry.prepared.Facts
	userFacts := userPrepared.Facts
	mergedFacts := semanticanalyzer.NewAnalysisFacts()
	if stdFacts != nil {
		mergedFacts.MemoryEvents = append(mergedFacts.MemoryEvents, stdFacts.MemoryEvents...)
		for k, v := range stdFacts.OwnerDestinations {
			mergedFacts.OwnerDestinations[k] = v
		}
		for k, v := range stdFacts.InferredTypes {
			mergedFacts.InferredTypes[k] = v
		}
		for k, v := range stdFacts.Symbols {
			mergedFacts.Symbols[k] = v
		}
		for k, v := range stdFacts.CallableTypes {
			mergedFacts.CallableTypes[k] = v
		}
		for k, v := range stdFacts.Effects {
			mergedFacts.Effects[k] = append([]string(nil), v...)
		}
		for k, v := range stdFacts.ResolvedCalls {
			mergedFacts.ResolvedCalls[k] = v
		}
	}
	if userFacts != nil {
		for _, ev := range userFacts.MemoryEvents {
			if !strings.HasPrefix(ev.File, "<std/") {
				mergedFacts.MemoryEvents = append(mergedFacts.MemoryEvents, ev)
			}
		}
		for k, v := range userFacts.OwnerDestinations {
			mergedFacts.OwnerDestinations[k] = v
		}
		for k, v := range userFacts.InferredTypes {
			mergedFacts.InferredTypes[k] = v
		}
		for k, v := range userFacts.Symbols {
			if !strings.HasPrefix(v.File, "<std/") {
				mergedFacts.Symbols[k] = v
			}
		}
		for k, v := range userFacts.CallableTypes {
			if existing, ok := mergedFacts.Symbols[k]; !ok || !strings.HasPrefix(existing.File, "<std/") {
				mergedFacts.CallableTypes[k] = v
			}
		}
		for k, v := range userFacts.Effects {
			if existing, ok := mergedFacts.Symbols[k]; !ok || !strings.HasPrefix(existing.File, "<std/") {
				mergedFacts.Effects[k] = append([]string(nil), v...)
			}
		}
		for k, v := range userFacts.ResolvedCalls {
			mergedFacts.ResolvedCalls[k] = v
		}
	}

	return &semanticanalyzer.PreparedProgram{
		Units:       mergedUnits,
		Environment: userPrepared.Environment,
		Diagnostics: mergedDiags,
		Facts:       mergedFacts,
	}
}

func analyzeTargetSourceUnits(units []semanticanalyzer.SourceUnit, migrationWarnings bool, rt *Runtime, osName, arch string) *AnalysisReport {
	included := make(map[string]bool)
	for _, u := range units {
		if u.Authority.Matches(u.Path, u.Program) {
			included[u.Path] = true
		}
	}

	if rt == nil && len(included) == 0 && !hasProjectPluginsDir() {
		suppress := os.Getenv("JOSS_SUPPRESS_COMPLEXITY")
		key := stdlibAnalysisCacheKey{
			osName:             osName,
			arch:               arch,
			migrationWarnings:  migrationWarnings,
			suppressComplexity: suppress,
		}
		entry := getCachedStdlibAnalysis(key)
		allUnits := make([]semanticanalyzer.SourceUnit, 0, len(units)+len(entry.declOnlyUnits))
		allUnits = append(allUnits, units...)
		allUnits = append(allUnits, entry.declOnlyUnits...)

		environment := cachedBaseAnalysisEnvironment(suppress)
		environment.MigrationWarnings = migrationWarnings
		userPrepared := semanticanalyzer.PrepareProgram(allUnits, environment)
		prepared := mergePreparedWithCachedStdlib(units, entry, userPrepared)
		return &AnalysisReport{Diagnostics: append([]diagnostics.Diagnostic(nil), prepared.Diagnostics...), Prepared: prepared}
	}

	stdUnits := std.GetStdlibUnitsForTarget(osName, arch)
	allUnits := make([]semanticanalyzer.SourceUnit, 0, len(units)+len(stdUnits))
	allUnits = append(allUnits, units...)
	for _, su := range stdUnits {
		if included[su.Path] {
			continue
		}
		allUnits = append(allUnits, su)
	}

	if rt == nil {
		rt = NewRuntime()
		defer rt.Free()
	}
	environment := analysisEnvironmentFromRuntime(rt)
	environment.MigrationWarnings = migrationWarnings
	prepared := semanticanalyzer.PrepareProgram(allUnits, environment)
	return &AnalysisReport{Diagnostics: append([]diagnostics.Diagnostic(nil), prepared.Diagnostics...), Prepared: prepared}
}

func AnalysisReportFromDiagnostics(items []diagnostics.Diagnostic) *AnalysisReport {
	return &AnalysisReport{Diagnostics: append([]diagnostics.Diagnostic(nil), items...)}
}

// BuildAnalysisEnvironment adapts the runtime's actual registries. It avoids a
// second hand-maintained class/function table: core natives and loaded plugin
// symbol indexes are the source of truth for the analyzer as well as execution.
func BuildAnalysisEnvironment() semanticanalyzer.Environment {
	return buildAnalysisEnvironment()
}

func buildAnalysisEnvironment() semanticanalyzer.Environment {
	rt := NewRuntime()
	defer rt.Free()
	return analysisEnvironmentFromRuntime(rt)
}

func analysisEnvironmentFromRuntime(runtime *Runtime) semanticanalyzer.Environment {
	environment := semanticanalyzer.NewEnvironment()
	if value := os.Getenv("JOSS_SUPPRESS_COMPLEXITY"); value != "" {
		for _, code := range strings.Split(value, ",") {
			environment.SuppressedComplexityWarnings = append(environment.SuppressedComplexityWarnings, strings.TrimSpace(code))
		}
	}
	for _, definition := range builtinDefinitions {
		callable := semanticanalyzer.Callable{
			Name: definition.name, ReturnType: definition.returnType, Variadic: true,
		}
		if definition.name == "len" || definition.name == "count" {
			callable.Variadic = false
			callable.Parameters = []semanticanalyzer.Parameter{{Name: "collection", Type: typesystem.Type{Kind: typesystem.Mixed}}}
		}
		if definition.name == "__joss_ult" {
			callable.Variadic = false
			callable.Parameters = []semanticanalyzer.Parameter{
				{Name: "left", Type: typesystem.Type{Kind: typesystem.Int}, ExactType: true},
				{Name: "right", Type: typesystem.Type{Kind: typesystem.Int}, ExactType: true},
			}
		}
		environment.Builtins[definition.name] = callable
	}

	classNames := make([]string, 0, len(runtime.Classes))
	for name := range runtime.Classes {
		classNames = append(classNames, name)
	}
	sort.Strings(classNames)
	for _, name := range classNames {
		classNode := runtime.Classes[name]
		class := semanticanalyzer.Class{Name: name, Methods: make(map[string]semanticanalyzer.Callable), Fields: make(map[string]semanticanalyzer.Field)}
		if classNode != nil && classNode.SuperClass != nil {
			class.SuperClass = classNode.SuperClass.Value
		}
		if classNode != nil && classNode.Body != nil {
			for _, statement := range classNode.Body.Statements {
				if statement == nil {
					continue
				}
				switch method := statement.(type) {
				case *parser.MethodStatement:
					if method != nil && method.Name != nil {
						class.Methods[method.Name.Value] = analysisCallable(method.Name.Value, method.Parameters, method.ReturnType, method.Body == nil)
					}
				case *parser.InitStatement:
					if method != nil && method.Name != nil {
						class.Methods[method.Name.Value] = analysisCallable(method.Name.Value, method.Parameters, parser.Token{Literal: "void"}, method.Body == nil)
					}
				case *parser.LetStatement:
					if method != nil && method.Name != nil {
						class.Fields[method.Name.Value] = semanticanalyzer.Field{Type: typesystem.Parse(method.Token.Literal), Constant: method.IsConst}
					}
				}
			}
		}
		if classNode != nil {
			for _, iface := range classNode.Interfaces {
				if iface != nil {
					class.Interfaces = append(class.Interfaces, iface.Value)
				}
			}
		}
		environment.Classes[name] = class
	}
	// Native runtime implementations expose semantic contracts through
	// NativeMethodDefinition. Legacy definitions deliberately remain variadic
	// until their arity is migrated and verified.
	for className, definitions := range GetNativeMethodDefinitions() {
		class := environment.Classes[className]
		if class.Methods == nil {
			class = semanticanalyzer.Class{Name: className, Methods: make(map[string]semanticanalyzer.Callable), Fields: make(map[string]semanticanalyzer.Field)}
		}
		for _, definition := range definitions {
			parameters := make([]semanticanalyzer.Parameter, 0, len(definition.Parameters))
			for _, parameter := range definition.Parameters {
				parameters = append(parameters, semanticanalyzer.Parameter{Name: parameter.Name, Type: parameter.Type, HasDefault: parameter.HasDefault, ByReference: parameter.ByReference})
			}
			class.Methods[definition.Name] = semanticanalyzer.Callable{Name: definition.Name, Parameters: parameters, ReturnType: definition.ReturnType, Effects: append([]string(nil), definition.Effects...), FailureModes: append([]string(nil), definition.FailureModes...), Capabilities: append([]string(nil), definition.Capabilities...), Async: definition.Async, Variadic: definition.Variadic || !definition.ArityKnown, Owner: className}
		}
		environment.Classes[className] = class
	}

	ifaceNames := make([]string, 0, len(runtime.Interfaces))
	for name := range runtime.Interfaces {
		ifaceNames = append(ifaceNames, name)
	}
	sort.Strings(ifaceNames)
	for _, name := range ifaceNames {
		ifaceNode := runtime.Interfaces[name]
		if ifaceNode == nil {
			continue
		}
		iface := semanticanalyzer.Interface{
			Name:       name,
			Methods:    make(map[string]semanticanalyzer.Callable),
			Extends:    make([]string, 0, len(ifaceNode.Extends)),
			Visibility: ifaceNode.Visibility,
		}
		for _, ext := range ifaceNode.Extends {
			if ext != nil {
				iface.Extends = append(iface.Extends, ext.Value)
			}
		}
		for _, method := range ifaceNode.Methods {
			if method != nil && method.Name != nil {
				iface.Methods[method.Name.Value] = analysisCallable(method.Name.Value, method.Parameters, method.ReturnType, false)
			}
		}
		environment.Interfaces[name] = iface
	}

	// Plugin symbol indexes carry signatures even for non-AST plugin formats.
	if runtime.PluginRegistry != nil {
		for _, plugin := range runtime.PluginRegistry.List() {
			for _, symbolClass := range plugin.Symbols.Classes {
				class := environment.Classes[symbolClass.Name]
				if class.Name == "" {
					class = semanticanalyzer.Class{Name: symbolClass.Name, Methods: make(map[string]semanticanalyzer.Callable), Fields: make(map[string]semanticanalyzer.Field)}
				}
				if class.Methods == nil {
					class.Methods = make(map[string]semanticanalyzer.Callable)
				}
				class.SuperClass = symbolClass.SuperClass
				for _, method := range symbolClass.Methods {
					parameters := make([]semanticanalyzer.Parameter, 0, len(method.Parameters))
					for _, parameter := range method.Parameters {
						parameterType := typesystem.Type{Kind: typesystem.Mixed}
						if parameter.Type != "" {
							parameterType = typesystem.Parse(parameter.Type)
						}
						parameters = append(parameters, semanticanalyzer.Parameter{Name: parameter.Name, Type: parameterType})
					}
					returnType := typesystem.Type{Kind: typesystem.Unknown}
					if method.ReturnType != "" {
						returnType = typesystem.Parse(method.ReturnType)
					}
					class.Methods[method.Name] = semanticanalyzer.Callable{Name: method.Name, Parameters: parameters, ReturnType: returnType}
				}
				environment.Classes[class.Name] = class
			}
			for _, function := range plugin.Symbols.Functions {
				returnType := typesystem.Type{Kind: typesystem.Unknown}
				if function.ReturnType != "" {
					returnType = typesystem.Parse(function.ReturnType)
				}
				environment.Builtins[function.Name] = semanticanalyzer.Callable{Name: function.Name, ReturnType: returnType, Variadic: true}
			}
		}
	}
	for name := range runtime.Variables {
		environment.Globals[name] = typesystem.Type{Kind: typesystem.Unknown}
	}
	return environment
}

func analysisCallable(name string, parameters []*parser.Parameter, returnToken parser.Token, signatureUnknown bool) semanticanalyzer.Callable {
	returnType := typesystem.Type{Kind: typesystem.Unknown}
	if returnToken.Literal != "" {
		returnType = typesystem.Parse(returnToken.Literal)
	}
	result := semanticanalyzer.Callable{Name: name, ReturnType: returnType, Variadic: signatureUnknown}
	for _, parameter := range parameters {
		if parameter == nil || parameter.Name == nil {
			continue
		}
		parameterType := typesystem.Type{Kind: typesystem.Mixed}
		if parameter.Type.Literal != "" && parameter.Type.Type != parser.VAR {
			parameterType = typesystem.Parse(parameter.Type.Literal)
		}
		result.Parameters = append(result.Parameters, semanticanalyzer.Parameter{Name: parameter.Name.Value, Type: parameterType, HasDefault: parameter.DefaultValue != nil, ByReference: parameter.ByReference})
	}
	return result
}
