package ir

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jossecurity/joss/pkg/parser"
)

const (
	// MaxProfilerSites caps the number of dense profiler site IDs emitted into a binary.
	MaxProfilerSites   = 4096
	profilerModulePath = "<std/system/profiler.joss>"
	maxProfStringBytes = 256
)

var profilerRuntimeSymbols = []string{
	"__joss_prof_init",
	"__joss_prof_register_site",
	"__joss_prof_enter",
	"__joss_prof_exit",
	"__joss_prof_flush",
}

type profilerSite struct {
	id       int64
	funcName string
	file     string
	line     int
	parentID int64
}

type inlineSiteKey struct {
	parentID int64
	funcName string
	file     string
	line     int
}

type profilerABISpec struct {
	name   string
	params []Type
}

var profilerRuntimeABI = []profilerABISpec{
	{name: "__joss_prof_init", params: []Type{TypeI64}},
	{name: "__joss_prof_register_site", params: []Type{TypeI64, TypeString, TypeString, TypeI64, TypeI64}},
	{name: "__joss_prof_enter", params: []Type{TypeI64}},
	{name: "__joss_prof_exit", params: []Type{TypeI64}},
	{name: "__joss_prof_flush", params: nil},
}

func (l *Lowerer) ensureProfilerRuntime() error {
	if l.prog == nil {
		return fmt.Errorf("profiler runtime: program is nil")
	}
	missing := make(map[string]bool)
	for _, spec := range profilerRuntimeABI {
		if l.prog.Functions[spec.name] == nil {
			missing[spec.name] = true
		}
	}
	if len(missing) > 0 {
		if l.prep == nil {
			return fmt.Errorf("profiler runtime: %s is missing from prepared program", profilerModulePath)
		}
		foundModule := false
		for _, unit := range l.prep.Units {
			if unit.Path != profilerModulePath || unit.Program == nil {
				continue
			}
			foundModule = true
			prevUnit := l.currentUnitPath
			l.currentUnitPath = unit.Path
			for _, stmt := range unit.Program.Statements {
				m, ok := stmt.(*parser.MethodStatement)
				if !ok || m.Name == nil || !missing[m.Name.Value] {
					continue
				}
				if err := l.lowerMethod(m); err != nil {
					l.currentUnitPath = prevUnit
					return fmt.Errorf("profiler runtime %s: %w", m.Name.Value, err)
				}
				delete(missing, m.Name.Value)
			}
			l.currentUnitPath = prevUnit
			break
		}
		if !foundModule {
			return fmt.Errorf("profiler runtime: %s not found in prepared program", profilerModulePath)
		}
		if len(missing) > 0 {
			names := make([]string, 0, len(missing))
			for name := range missing {
				names = append(names, name)
			}
			sort.Strings(names)
			return fmt.Errorf("profiler runtime: missing required hooks in %s: %s", profilerModulePath, strings.Join(names, ", "))
		}
	}
	for _, spec := range profilerRuntimeABI {
		fn := l.prog.Functions[spec.name]
		if fn == nil || fn.ReturnType.Kind != TypeKindVoid || len(fn.Params) != len(spec.params) {
			return fmt.Errorf("profiler runtime: invalid ABI for %s", spec.name)
		}
		for i, want := range spec.params {
			if !compatibleWord(want, fn.Params[i].Type()) {
				return fmt.Errorf("profiler runtime: invalid parameter %d type for %s (%s vs %s)", i, spec.name, fn.Params[i].Type().Kind, want.Kind)
			}
		}
	}
	l.runtimeRoots = append(l.runtimeRoots, profilerRuntimeSymbols...)
	return nil
}

func isProfilerRuntimeName(name string) bool {
	return strings.HasPrefix(name, "__joss_prof_") || strings.HasPrefix(name, "fn___joss_prof_")
}

func isClockHelperPath(path string) bool {
	return strings.HasPrefix(path, "<std/sys/") ||
		strings.HasPrefix(path, "<std/mem/") ||
		path == "<std/strings/utf8.joss>" ||
		path == "<std/date/posix_clock.joss>" ||
		path == "<std/date/windows_clock.joss>"
}

func isSyntheticRuntimeHelper(fn *Function) bool {
	name := fn.Name
	switch name {
	case "__joss_init",
		"__joss_init_static_globals",
		"__joss_runtime_shutdown",
		"__joss_environment_boot",
		"JossEnvironment_initialize",
		"__joss_plugin_dispatch",
		"__joss_channel_wait_event",
		"__joss_posix_clock",
		"__joss_posix_monotonic",
		"__joss_posix_time",
		"__joss_posix_microtime",
		"__joss_posix_instant",
		"__joss_posix_local_offset",
		"__joss_windows_clock_ticks",
		"__joss_windows_time",
		"__joss_windows_microtime",
		"__joss_windows_local_offset",
		"__joss_darwin_microtime":
		return true
	}
	if strings.HasPrefix(name, "__joss_gc_") ||
		strings.HasPrefix(name, "__joss_arena_") ||
		strings.HasPrefix(name, "__joss_owned_scope_") ||
		strings.HasPrefix(name, "__joss_memory_watchdog_") ||
		strings.HasPrefix(name, "__joss_managed_") ||
		strings.HasPrefix(name, "__joss_sched_") ||
		strings.HasPrefix(name, "__joss_worker_") ||
		strings.HasPrefix(name, "__joss_utf8_") ||
		strings.HasPrefix(name, "fn___joss_utf8_") ||
		strings.HasPrefix(name, "fn_Mutex_") {
		return true
	}
	// Skip Auto-DP runtime cache helpers while still profiling the transformed
	// source function body (which carries source_function metadata).
	if strings.HasPrefix(name, "__joss_autodp_") && (fn.Attributes == nil || fn.Attributes["source_function"] == "") {
		return true
	}
	return false
}

func shouldSkipProfilerFunc(fn *Function) bool {
	if fn == nil || len(fn.Blocks) == 0 || fn.EntryBlock == nil {
		return true
	}
	if isProfilerRuntimeName(fn.Name) {
		return true
	}
	if fn.SourceFile == profilerModulePath || isClockHelperPath(fn.SourceFile) {
		return true
	}
	return isSyntheticRuntimeHelper(fn)
}

func shouldSkipProfilerOrigin(o *SourceOrigin) bool {
	if o == nil || o.InlinedFrom == "" {
		return true
	}
	if isProfilerRuntimeName(o.FuncName) {
		return true
	}
	if o.File == profilerModulePath || isClockHelperPath(o.File) {
		return true
	}
	return false
}

func sameInlinedOrigin(a, b *SourceOrigin) bool {
	if a == nil || b == nil {
		return false
	}
	return a.FuncName == b.FuncName && a.File == b.File && a.Line == b.Line && a.InlinedFrom == b.InlinedFrom
}

func sanitizeProfilerString(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxProfStringBytes))
	for i := 0; i < len(s) && b.Len() < maxProfStringBytes; i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func programAlreadyInstrumented(prog *Program) bool {
	for _, fn := range prog.Functions {
		if fn == nil || fn.EntryBlock == nil {
			continue
		}
		for _, inst := range fn.EntryBlock.Instructions {
			if call, ok := inst.(*CallInst); ok && (call.Callee == "__joss_prof_init" || call.Callee == "__joss_prof_enter") {
				return true
			}
		}
	}
	return false
}

func leadingAllocaCount(blk *BasicBlock) int {
	if blk == nil {
		return 0
	}
	idx := 0
	for idx < len(blk.Instructions) {
		if _, ok := blk.Instructions[idx].(*AllocaInst); ok && blk.OriginOf(blk.Instructions[idx]) == nil {
			idx++
			continue
		}
		break
	}
	return idx
}

func profCall(callee string, args ...Value) *CallInst {
	return &CallInst{Callee: callee, Args: args}
}

func injectFlushBeforeReturns(fn *Function) {
	if fn == nil {
		return
	}
	var visit func([]*BasicBlock)
	visit = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			if blk == nil {
				continue
			}
			for _, inst := range blk.Instructions {
				if tc, ok := inst.(*TryCatchInst); ok {
					visit(tc.TryBlocks)
					visit(tc.CatchBlocks)
				}
			}
			if _, ok := blk.Terminator.(*ReturnTerminator); !ok {
				continue
			}
			if n := len(blk.Instructions); n > 0 {
				if call, ok := blk.Instructions[n-1].(*CallInst); ok && call.Callee == "__joss_prof_flush" {
					continue
				}
			}
			blk.AddInstruction(profCall("__joss_prof_flush"))
		}
	}
	visit(fn.Blocks)
}

func profilerRuntimeClosure(prog *Program) map[string]bool {
	skip := make(map[string]bool)
	if prog == nil {
		return skip
	}
	queue := make([]string, 0, len(profilerRuntimeSymbols))
	enqueue := func(name string) {
		if name == "" || skip[name] {
			return
		}
		skip[name] = true
		queue = append(queue, name)
	}
	for _, sym := range profilerRuntimeSymbols {
		enqueue(sym)
	}
	var walkBlocks func([]*BasicBlock)
	walkBlocks = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			if blk == nil {
				continue
			}
			for _, inst := range blk.Instructions {
				switch v := inst.(type) {
				case *CallInst:
					enqueue(v.Callee)
				case *TryCatchInst:
					walkBlocks(v.TryBlocks)
					walkBlocks(v.CatchBlocks)
				}
			}
		}
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		fn := prog.Functions[name]
		if fn == nil {
			continue
		}
		walkBlocks(fn.Blocks)
	}
	return skip
}

// InstrumentProfiler injects opt-in profiling hooks (__joss_prof_*) into verified,
// optimized IR using only compile-time literal site metadata. It skips profiler
// runtime functions, their transitive call closure, clock helpers, and synthetic
// runtime init helpers to avoid recursion and self-deadlock.
func InstrumentProfiler(prog *Program) error {
	if prog == nil || len(prog.Functions) == 0 {
		return nil
	}
	if programAlreadyInstrumented(prog) {
		return nil
	}

	runtimeSkip := profilerRuntimeClosure(prog)

	// Deterministic function ordering with main placed first (site 0) when present.
	names := make([]string, 0, len(prog.Functions))
	for name := range prog.Functions {
		names = append(names, name)
	}
	sort.Strings(names)
	ordered := make([]*Function, 0, len(names))
	if mainFn := prog.Functions["main"]; mainFn != nil && !runtimeSkip[mainFn.Name] && !shouldSkipProfilerFunc(mainFn) {
		ordered = append(ordered, mainFn)
	}
	for _, name := range names {
		if name == "main" {
			continue
		}
		fn := prog.Functions[name]
		if !runtimeSkip[name] && !shouldSkipProfilerFunc(fn) {
			ordered = append(ordered, fn)
		}
	}

	sites := make([]profilerSite, 0, len(ordered))
	funcSiteIDs := make(map[*Function]int64, len(ordered))
	inlineSites := make(map[inlineSiteKey]int64)

	addSite := func(funcName, file string, line int, parentID int64) int64 {
		if len(sites) >= MaxProfilerSites {
			return -1
		}
		if line < 0 {
			line = 0
		}
		id := int64(len(sites))
		sites = append(sites, profilerSite{
			id:       id,
			funcName: sanitizeProfilerString(funcName),
			file:     sanitizeProfilerString(file),
			line:     line,
			parentID: parentID,
		})
		return id
	}

	for _, fn := range ordered {
		orig := fn.Origin()
		id := addSite(orig.FuncName, orig.File, orig.Line, -1)
		if id < 0 {
			break
		}
		funcSiteIDs[fn] = id
	}

	// Rewrite each instrumented function body: wrap contiguous inlined spans and
	// balance every return / unwinding throw with __joss_prof_exit (plus flush in main).
	for _, fn := range ordered {
		fnSiteID, ok := funcSiteIDs[fn]
		if !ok {
			continue
		}
		isMain := fn.Name == "main"
		var rewriteBlocks func([]*BasicBlock, int)
		rewriteBlocks = func(blocks []*BasicBlock, inTryDepth int) {
			for _, blk := range blocks {
				if blk == nil {
					continue
				}
				out := make([]Instruction, 0, len(blk.Instructions)+4)
				var activeOrigin *SourceOrigin
				var activeSiteID int64 = -1

				closeSpan := func() {
					if activeSiteID >= 0 {
						out = append(out, profCall("__joss_prof_exit", NewConstInt(activeSiteID, TypeI64)))
						activeOrigin = nil
						activeSiteID = -1
					}
				}

				for _, inst := range blk.Instructions {
					if tc, ok := inst.(*TryCatchInst); ok {
						closeSpan()
						rewriteBlocks(tc.TryBlocks, inTryDepth+1)
						rewriteBlocks(tc.CatchBlocks, inTryDepth)
						out = append(out, tc)
						continue
					}

					orig := blk.OriginOf(inst)
					if orig != nil && orig.InlinedFrom != "" && !runtimeSkip[orig.FuncName] && !shouldSkipProfilerOrigin(orig) {
						if activeOrigin == nil || !sameInlinedOrigin(activeOrigin, orig) {
							closeSpan()
							key := inlineSiteKey{
								parentID: fnSiteID,
								funcName: sanitizeProfilerString(orig.FuncName),
								file:     sanitizeProfilerString(orig.File),
								line:     max(orig.Line, 0),
							}
							inlinedID, exists := inlineSites[key]
							if !exists {
								inlinedID = addSite(orig.FuncName, orig.File, orig.Line, fnSiteID)
								if inlinedID >= 0 {
									inlineSites[key] = inlinedID
								}
							}
							if inlinedID >= 0 {
								out = append(out, profCall("__joss_prof_enter", NewConstInt(inlinedID, TypeI64)))
								cp := *orig
								activeOrigin = &cp
								activeSiteID = inlinedID
							}
						}
					} else {
						closeSpan()
					}

					if _, isThrow := inst.(*ThrowInst); isThrow {
						closeSpan()
						if inTryDepth == 0 {
							out = append(out, profCall("__joss_prof_exit", NewConstInt(fnSiteID, TypeI64)))
							if isMain {
								out = append(out, profCall("__joss_prof_flush"))
							}
						}
						out = append(out, inst)
						continue
					}

					out = append(out, inst)
				}

				closeSpan()

				if _, isRet := blk.Terminator.(*ReturnTerminator); isRet {
					if isMain {
						exitCall := profCall("__joss_prof_exit", NewConstInt(fnSiteID, TypeI64))
						flushCall := profCall("__joss_prof_flush")
						if n := len(out); n > 0 {
							if lastCall, ok := out[n-1].(*CallInst); ok && lastCall.Callee == "__joss_runtime_shutdown" {
								shutdown := out[n-1]
								out = append(out[:n-1], exitCall, flushCall, shutdown)
							} else {
								out = append(out, exitCall, flushCall)
							}
						} else {
							out = append(out, exitCall, flushCall)
						}
					} else {
						out = append(out, profCall("__joss_prof_exit", NewConstInt(fnSiteID, TypeI64)))
					}
				}

				blk.Instructions = out
			}
		}
		rewriteBlocks(fn.Blocks, 0)
	}

	// Emit entry hooks after all inlined sites are registered so main emits the exact siteCount.
	for _, fn := range ordered {
		fnSiteID, ok := funcSiteIDs[fn]
		if !ok {
			continue
		}
		entry := fn.EntryBlock
		insertAt := leadingAllocaCount(entry)
		var prologue []Instruction
		if fn.Name == "main" {
			prologue = make([]Instruction, 0, len(sites)+2)
			prologue = append(prologue, profCall("__joss_prof_init", NewConstInt(int64(len(sites)), TypeI64)))
			for _, s := range sites {
				prologue = append(prologue, profCall(
					"__joss_prof_register_site",
					NewConstInt(s.id, TypeI64),
					NewConstString(s.funcName),
					NewConstString(s.file),
					NewConstInt(int64(s.line), TypeI64),
					NewConstInt(s.parentID, TypeI64),
				))
			}
		}
		prologue = append(prologue, profCall("__joss_prof_enter", NewConstInt(fnSiteID, TypeI64)))

		updated := make([]Instruction, 0, len(entry.Instructions)+len(prologue))
		updated = append(updated, entry.Instructions[:insertAt]...)
		updated = append(updated, prologue...)
		updated = append(updated, entry.Instructions[insertAt:]...)
		entry.Instructions = updated
	}

	if shutdown := prog.Functions["__joss_runtime_shutdown"]; shutdown != nil {
		injectFlushBeforeReturns(shutdown)
	}

	prog.Verified = false
	return nil
}
