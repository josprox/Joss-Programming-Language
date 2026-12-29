package ir

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/parser"
)

func addProfilerStubs(prog *Program) {
	specs := []struct {
		name   string
		params []Type
	}{
		{"__joss_prof_init", []Type{TypeI64}},
		{"__joss_prof_register_site", []Type{TypeI64, TypeString, TypeString, TypeI64, TypeI64}},
		{"__joss_prof_enter", []Type{TypeI64}},
		{"__joss_prof_exit", []Type{TypeI64}},
		{"__joss_prof_flush", nil},
	}
	for _, s := range specs {
		fn := NewFunction(s.name, TypeVoid)
		fn.SourceFile = profilerModulePath
		for i, pt := range s.params {
			fn.AddParam("p"+string(rune('0'+i)), pt)
		}
		fn.EntryBlock.SetTerminator(&ReturnTerminator{})
		prog.AddFunction(fn)
	}
}

func countCallee(fn *Function, callee string) int {
	n := 0
	var walk func([]*BasicBlock)
	walk = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *CallInst:
					if i.Callee == callee {
						n++
					}
				case *TryCatchInst:
					walk(i.TryBlocks)
					walk(i.CatchBlocks)
				}
			}
		}
	}
	walk(fn.Blocks)
	return n
}

func prepareTestSource(t *testing.T, units []struct{ path, src string }) *analyzer.PreparedProgram {
	t.Helper()
	sourceUnits := make([]analyzer.SourceUnit, 0, len(units))
	for _, u := range units {
		p := parser.NewParser(parser.NewLexer(u.src))
		ast := p.ParseProgram()
		if errs := p.Errors(); len(errs) > 0 {
			t.Fatalf("parse errors in %s: %v", u.path, errs)
		}
		sourceUnits = append(sourceUnits, analyzer.SourceUnit{Path: u.path, Program: ast})
	}
	return analyzer.PrepareProgram(sourceUnits, analyzer.NewEnvironment())
}

func TestProfilerDisabledEmitsZeroHooks(t *testing.T) {
	prep := prepareTestSource(t, []struct{ path, src string }{
		{"app.joss", `
			public func helper(int $x): int {
				return $x + 1;
			}
			var $v = helper(41);
			print($v);
		`},
	})
	progDefault, err := LowerAndVerify(prep, "prof_disabled_default", nil)
	if err != nil {
		t.Fatalf("LowerAndVerify default failed: %v", err)
	}
	progExplicit, err := LowerAndVerifyWithOptions(prep, "prof_disabled_default", nil, PipelineOptions{EnableProfile: false})
	if err != nil {
		t.Fatalf("LowerAndVerifyWithOptions false failed: %v", err)
	}
	dumpA := progDefault.Dump()
	dumpB := progExplicit.Dump()
	if strings.Contains(dumpA, "__joss_prof_") {
		t.Fatalf("disabled pipeline emitted profiler references:\n%s", dumpA)
	}
	if dumpA != dumpB {
		t.Fatalf("disabled pipeline IR differs:\n--- default ---\n%s\n--- explicit ---\n%s", dumpA, dumpB)
	}
}

func TestProfilerMissingRuntimeFailsExplicitly(t *testing.T) {
	prep := prepareTestSource(t, []struct{ path, src string }{
		{"app.joss", `var $x = 1; print($x);`},
	})
	_, err := LowerAndVerifyWithOptions(prep, "prof_missing", nil, PipelineOptions{EnableProfile: true})
	if err == nil {
		t.Fatal("expected explicit error when EnableProfile=true and <std/system/profiler.joss> is absent")
	}
	if !strings.Contains(err.Error(), profilerModulePath) {
		t.Fatalf("error should mention %s, got: %v", profilerModulePath, err)
	}
}

func TestProfilerEndToEndPipelineWithStubModule(t *testing.T) {
	prep := prepareTestSource(t, []struct{ path, src string }{
		{"app.joss", `
			public func compute(int $n): int {
				var $acc = 0;
				var $i = 0;
				while ($i < $n) {
					$acc = $acc + $i;
					$i = $i + 1;
				}
				return $acc;
			}
			var $r = compute(5);
			print($r);
		`},
		{profilerModulePath, `
			public func __joss_prof_init(int $siteCount): void {}
			public func __joss_prof_register_site(int $siteID, string $funcName, string $file, int $line, int $parentSiteID): void {}
			public func __joss_prof_enter(int $siteID): void {}
			public func __joss_prof_exit(int $siteID): void {}
			public func __joss_prof_flush(): void {}
		`},
	})

	cp := NewCompilerProfiler()
	prog, err := LowerAndVerifyWithOptions(prep, "prof_e2e", nil, PipelineOptions{
		EnableProfile:    true,
		CompilerProfiler: cp,
	})
	if err != nil {
		t.Fatalf("LowerAndVerifyWithOptions EnableProfile=true failed: %v", err)
	}
	if !prog.Verified {
		t.Fatal("expected program.Verified == true")
	}
	for _, sym := range profilerRuntimeSymbols {
		if prog.Functions[sym] == nil {
			t.Fatalf("profiler runtime function %s was pruned", sym)
		}
		if countCallee(prog.Functions[sym], "__joss_prof_enter") != 0 {
			t.Fatalf("profiler runtime function %s must not self-instrument", sym)
		}
	}
	mainFn := prog.Functions["main"]
	if mainFn == nil {
		t.Fatal("missing main")
	}
	if countCallee(mainFn, "__joss_prof_init") != 1 {
		t.Fatalf("expected 1 __joss_prof_init in main, got %d", countCallee(mainFn, "__joss_prof_init"))
	}
	if countCallee(mainFn, "__joss_prof_flush") != 1 {
		t.Fatalf("expected 1 __joss_prof_flush in main, got %d", countCallee(mainFn, "__joss_prof_flush"))
	}
	var initCount int64
	for _, inst := range mainFn.EntryBlock.Instructions {
		if call, ok := inst.(*CallInst); ok && call.Callee == "__joss_prof_init" {
			initCount = call.Args[0].(*ConstInt).Val
		}
	}
	regCount := int64(countCallee(mainFn, "__joss_prof_register_site"))
	if initCount == 0 || regCount != initCount {
		t.Fatalf("siteCount mismatch: init=%d register_site=%d", initCount, regCount)
	}
	var buf bytes.Buffer
	cp.WriteSummary(&buf)
	summary := buf.String()
	for _, stage := range []string{"lower", "opt", "verify", "total"} {
		if !strings.Contains(summary, stage) {
			t.Fatalf("compiler profile summary missing %q:\n%s", stage, summary)
		}
	}
}

func TestProfilerSkipsRuntimeHelpersAndPreservesAutoDPOrigin(t *testing.T) {
	prog := NewProgram("prof_skip_and_autodp")
	addProfilerStubs(prog)

	sysFn := NewFunction("clock_ns", TypeI64)
	sysFn.SourceFile = "<std/sys/clock.joss>"
	sysFn.SourceLine = 10
	sysFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
	prog.AddFunction(sysFn)

	initGlobals := NewFunction("__joss_init_static_globals", TypeVoid)
	initGlobals.EntryBlock.SetTerminator(&ReturnTerminator{})
	prog.AddFunction(initGlobals)

	shutdown := NewFunction("__joss_runtime_shutdown", TypeVoid)
	shutdown.EntryBlock.SetTerminator(&ReturnTerminator{})
	prog.AddFunction(shutdown)

	autoDPHelper := NewFunction("__joss_autodp_begin", TypeI64)
	autoDPHelper.SourceFile = "<std/compiler/autodp.joss>"
	autoDPHelper.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
	prog.AddFunction(autoDPHelper)

	autoDPBody := NewFunction("__joss_autodp_impl_fib", TypeI64)
	autoDPBody.SourceFile = "fib.joss"
	autoDPBody.SourceLine = 12
	autoDPBody.Attributes["source_function"] = "fib"
	autoDPBody.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(1, TypeI64)})
	prog.AddFunction(autoDPBody)

	mainFn := NewFunction("main", TypeI64)
	mainFn.SourceFile = "main.joss"
	mainFn.SourceLine = 1
	slot := mainFn.NewTemp(PtrType(TypeI64), "x")
	mainFn.EntryBlock.AddInstruction(&AllocaInst{Dest: slot, AllocType: TypeI64})
	mainFn.EntryBlock.AddInstruction(&StoreInst{Val: NewConstInt(7, TypeI64), Ptr: slot})
	r := mainFn.NewTemp(TypeI64, "r")
	mainFn.EntryBlock.AddInstruction(&CallInst{Dest: r, Callee: "__joss_autodp_impl_fib"})
	mainFn.EntryBlock.AddInstruction(&CallInst{Callee: "__joss_runtime_shutdown"})
	mainFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
	prog.AddFunction(mainFn)

	if err := InstrumentProfiler(prog); err != nil {
		t.Fatalf("InstrumentProfiler failed: %v", err)
	}
	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("Verify after InstrumentProfiler failed: %v\n%s", err, prog.Dump())
	}

	// Idempotent second invocation must not double-instrument.
	before := prog.Dump()
	if err := InstrumentProfiler(prog); err != nil {
		t.Fatalf("second InstrumentProfiler failed: %v", err)
	}
	if prog.Dump() != before {
		t.Fatal("InstrumentProfiler is not idempotent")
	}

	for _, skipped := range []string{"clock_ns", "__joss_init_static_globals", "__joss_runtime_shutdown", "__joss_autodp_begin"} {
		fn := prog.Functions[skipped]
		if countCallee(fn, "__joss_prof_enter") != 0 || countCallee(fn, "__joss_prof_exit") != 0 {
			t.Fatalf("function %s should be skipped by profiler", skipped)
		}
	}
	if countCallee(shutdown, "__joss_prof_flush") != 1 {
		t.Fatalf("expected __joss_prof_flush inside __joss_runtime_shutdown, got %d", countCallee(shutdown, "__joss_prof_flush"))
	}
	if countCallee(autoDPBody, "__joss_prof_enter") != 1 || countCallee(autoDPBody, "__joss_prof_exit") != 1 {
		t.Fatal("expected Auto-DP body with source_function metadata to be instrumented")
	}

	// Verify main keeps leading alloca before __joss_prof_init and registers logical name "fib".
	if _, ok := mainFn.EntryBlock.Instructions[0].(*AllocaInst); !ok {
		t.Fatalf("expected leading AllocaInst to remain at index 0, got %T", mainFn.EntryBlock.Instructions[0])
	}
	initCall, ok := mainFn.EntryBlock.Instructions[1].(*CallInst)
	if !ok || initCall.Callee != "__joss_prof_init" {
		t.Fatalf("expected __joss_prof_init after leading alloca, got %v", mainFn.EntryBlock.Instructions[1])
	}
	sawFib := false
	for _, inst := range mainFn.EntryBlock.Instructions {
		if call, ok := inst.(*CallInst); ok && call.Callee == "__joss_prof_register_site" {
			if name, ok := call.Args[1].(*ConstString); ok && name.Val == "fib" {
				sawFib = true
			}
		}
	}
	if !sawFib {
		t.Fatalf("expected site registration with logical Auto-DP name 'fib':\n%s", mainFn.Dump())
	}

	// Verify flush runs before __joss_runtime_shutdown in main.
	n := len(mainFn.EntryBlock.Instructions)
	if n < 3 {
		t.Fatalf("main unexpectedly short: %s", mainFn.Dump())
	}
	cExit, _ := mainFn.EntryBlock.Instructions[n-3].(*CallInst)
	cFlush, _ := mainFn.EntryBlock.Instructions[n-2].(*CallInst)
	cShut, _ := mainFn.EntryBlock.Instructions[n-1].(*CallInst)
	if cExit == nil || cExit.Callee != "__joss_prof_exit" ||
		cFlush == nil || cFlush.Callee != "__joss_prof_flush" ||
		cShut == nil || cShut.Callee != "__joss_runtime_shutdown" {
		t.Fatalf("unexpected main exit sequence:\n%s", mainFn.Dump())
	}
}

func TestProfilerInlinedLeafOriginAttribution(t *testing.T) {
	prog := NewProgram("prof_inline")
	addProfilerStubs(prog)

	leaf := NewFunction("add_one", TypeI64)
	leaf.SourceFile = "math.joss"
	leaf.SourceLine = 42
	x := leaf.AddParam("x", TypeI64)
	tmp := leaf.NewTemp(TypeI64, "sum")
	leaf.EntryBlock.AddInstruction(&BinaryInst{Dest: tmp, Op: OpAdd, Left: x, Right: NewConstInt(1, TypeI64)})
	leaf.EntryBlock.SetTerminator(&ReturnTerminator{Val: tmp})
	prog.AddFunction(leaf)

	mainFn := NewFunction("main", TypeI64)
	mainFn.SourceFile = "main.joss"
	mainFn.SourceLine = 1
	arg := mainFn.AddParam("n", TypeI64)
	p := mainFn.NewTemp(PtrType(TypeI64), "p")
	mainFn.EntryBlock.AddInstruction(&AllocaInst{Dest: p, AllocType: TypeI64})
	mainFn.EntryBlock.AddInstruction(&StoreInst{Val: arg, Ptr: p})
	res := mainFn.NewTemp(TypeI64, "res")
	mainFn.EntryBlock.AddInstruction(&CallInst{Dest: res, Callee: "add_one", Args: []Value{arg}})
	mainFn.EntryBlock.AddInstruction(&StoreInst{Val: res, Ptr: p})
	loaded := mainFn.NewTemp(TypeI64, "loaded")
	mainFn.EntryBlock.AddInstruction(&LoadInst{Dest: loaded, Ptr: p})
	mainFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: loaded})
	prog.AddFunction(mainFn)

	// Confirm inlining preserves SourceOrigin on cloned instructions and survives FoldConstants.
	InlineLeafFunctions(prog)
	foundOrigin := false
	for _, inst := range mainFn.EntryBlock.Instructions {
		if o := mainFn.EntryBlock.OriginOf(inst); o != nil {
			if o.FuncName != "add_one" || o.File != "math.joss" || o.Line != 42 || o.InlinedFrom != "main" {
				t.Fatalf("unexpected inlined origin: %+v", *o)
			}
			foundOrigin = true
		}
	}
	if !foundOrigin {
		t.Fatal("expected InlineLeafFunctions to attach SourceOrigin metadata")
	}

	if err := optimizeProgramWithOptions(prog, true, profilerRuntimeSymbols, false, false); err != nil {
		t.Fatalf("optimizeProgramWithOptions failed: %v", err)
	}
	if prog.Functions["add_one"] != nil {
		t.Fatal("expected fully inlined leaf function add_one to be eliminated")
	}
	if err := InstrumentProfiler(prog); err != nil {
		t.Fatalf("InstrumentProfiler failed: %v", err)
	}
	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("Verify after inlined profiling failed: %v\n%s", err, prog.Dump())
	}

	var mainID int64 = -1
	var inlinedID int64 = -1
	var inlinedParent int64 = -99
	for _, inst := range mainFn.EntryBlock.Instructions {
		if call, ok := inst.(*CallInst); ok && call.Callee == "__joss_prof_register_site" {
			id := call.Args[0].(*ConstInt).Val
			name := call.Args[1].(*ConstString).Val
			file := call.Args[2].(*ConstString).Val
			line := call.Args[3].(*ConstInt).Val
			parent := call.Args[4].(*ConstInt).Val
			if name == "main" {
				mainID = id
			}
			if name == "add_one" && file == "math.joss" && line == 42 {
				inlinedID = id
				inlinedParent = parent
			}
		}
	}
	if mainID < 0 || inlinedID < 0 || inlinedParent != mainID {
		t.Fatalf("expected inlined add_one site with parent=main (%d), got id=%d parent=%d\n%s", mainID, inlinedID, inlinedParent, mainFn.Dump())
	}
	// Verify main enters/exits both its own frame and the wrapped inlined span.
	if countCallee(mainFn, "__joss_prof_enter") != 2 || countCallee(mainFn, "__joss_prof_exit") != 2 {
		t.Fatalf("expected 2 enter and 2 exit calls in main (main + inlined add_one), got enter=%d exit=%d\n%s",
			countCallee(mainFn, "__joss_prof_enter"), countCallee(mainFn, "__joss_prof_exit"), mainFn.Dump())
	}
}

func TestProfilerNestedInlineUpdatesInlinedFrom(t *testing.T) {
	prog := NewProgram("prof_nested_inline")

	inner := NewFunction("inner", TypeI64)
	inner.SourceFile = "inner.joss"
	inner.SourceLine = 7
	ip := inner.AddParam("x", TypeI64)
	it := inner.NewTemp(TypeI64, "t")
	inner.EntryBlock.AddInstruction(&BinaryInst{Dest: it, Op: OpAdd, Left: ip, Right: NewConstInt(2, TypeI64)})
	inner.EntryBlock.SetTerminator(&ReturnTerminator{Val: it})
	prog.AddFunction(inner)

	mid := NewFunction("mid", TypeI64)
	mid.SourceFile = "mid.joss"
	mid.SourceLine = 15
	mp := mid.AddParam("y", TypeI64)
	mt := mid.NewTemp(TypeI64, "m")
	mid.EntryBlock.AddInstruction(&CallInst{Dest: mt, Callee: "inner", Args: []Value{mp}})
	mid.EntryBlock.SetTerminator(&ReturnTerminator{Val: mt})
	prog.AddFunction(mid)

	mainFn := NewFunction("main", TypeI64)
	mainFn.SourceFile = "main.joss"
	mainFn.SourceLine = 1
	res := mainFn.NewTemp(TypeI64, "r")
	mainFn.EntryBlock.AddInstruction(&CallInst{Dest: res, Callee: "mid", Args: []Value{NewConstInt(3, TypeI64)}})
	mainFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: res})
	prog.AddFunction(mainFn)

	// Inline inner->mid first, then mid->main.
	inlineInFunction(mid, map[string]*inlineCandidate{"inner": {fn: inner, bb: inner.EntryBlock, retVal: it}})
	inlineInFunction(mainFn, map[string]*inlineCandidate{"mid": {fn: mid, bb: mid.EntryBlock, retVal: mt}})

	sawInner := false
	for _, inst := range mainFn.EntryBlock.Instructions {
		if o := mainFn.EntryBlock.OriginOf(inst); o != nil && o.FuncName == "inner" {
			if o.File != "inner.joss" || o.Line != 7 || o.InlinedFrom != "main" {
				t.Fatalf("nested inline origin mismatch: %+v", *o)
			}
			sawInner = true
		}
	}
	if !sawInner {
		t.Fatal("expected nested inline to preserve inner's SourceOrigin with InlinedFrom=main")
	}
}

func TestProfilerBalancesReturnsAndThrows(t *testing.T) {
	prog := NewProgram("prof_unwind")
	addProfilerStubs(prog)

	fn := NewFunction("risky", TypeI64)
	fn.SourceFile = "risky.joss"
	fn.SourceLine = 5
	cond := fn.AddParam("flag", TypeBool)
	tBlk := fn.NewBlock("then")
	fBlk := fn.NewBlock("else")
	fn.EntryBlock.SetTerminator(&BranchTerminator{Cond: cond, TrueBlock: tBlk, FalseBlock: fBlk})

	tBlk.AddInstruction(&ThrowInst{Val: NewConstString("boom"), SourceLine: 7})
	tBlk.SetTerminator(&UnreachableTerminator{})

	tryBlk := NewBasicBlock(fn.NextBlockID, "try_body")
	fn.NextBlockID++
	tryBlk.AddInstruction(&ThrowInst{Val: NewConstString("caught"), SourceLine: 10})
	tryBlk.SetTerminator(&UnreachableTerminator{})

	catchBlk := NewBasicBlock(fn.NextBlockID, "catch_body")
	fn.NextBlockID++
	catchBlk.AddInstruction(&ThrowInst{Val: NewConstString("rethrow"), SourceLine: 12})
	catchBlk.SetTerminator(&UnreachableTerminator{})

	fBlk.AddInstruction(&TryCatchInst{
		ID:          0,
		TryBlocks:   []*BasicBlock{tryBlk},
		CatchVar:    "e",
		CatchBlocks: []*BasicBlock{catchBlk},
	})
	fBlk.SetTerminator(&ReturnTerminator{Val: NewConstInt(9, TypeI64)})
	prog.AddFunction(fn)

	mainFn := NewFunction("main", TypeI64)
	mainFn.SourceFile = "main.joss"
	mainFn.SourceLine = 1
	mainFn.EntryBlock.AddInstruction(&ThrowInst{Val: NewConstString("fatal"), SourceLine: 2})
	mainFn.EntryBlock.SetTerminator(&UnreachableTerminator{})
	prog.AddFunction(mainFn)

	if err := InstrumentProfiler(prog); err != nil {
		t.Fatalf("InstrumentProfiler failed: %v", err)
	}
	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("Verify failed: %v\n%s", err, prog.Dump())
	}

	// risky: 1 enter, exits on top-level throw (1), catch rethrow (1), return (1); NO exit inside tryBlk!
	if got := countCallee(fn, "__joss_prof_enter"); got != 1 {
		t.Fatalf("expected 1 enter in risky, got %d", got)
	}
	if got := countCallee(fn, "__joss_prof_exit"); got != 3 {
		t.Fatalf("expected 3 exits in risky (then-throw, catch-rethrow, return), got %d\n%s", got, fn.Dump())
	}
	for _, inst := range tryBlk.Instructions {
		if call, ok := inst.(*CallInst); ok && call.Callee == "__joss_prof_exit" {
			t.Fatalf("caught throw inside try block must not emit function exit:\n%s", fn.Dump())
		}
	}
	// main: init + register_site*N + enter + exit + flush + throw.
	if len(mainFn.EntryBlock.Instructions) != 5+countCallee(mainFn, "__joss_prof_register_site") {
		t.Fatalf("unexpected main instruction count: %s", mainFn.Dump())
	}
	if countCallee(mainFn, "__joss_prof_exit") != 1 || countCallee(mainFn, "__joss_prof_flush") != 1 {
		t.Fatalf("expected exit and flush before main throw:\n%s", mainFn.Dump())
	}
}

func TestProfilerSiteCapAndSanitization(t *testing.T) {
	if got := sanitizeProfilerString("a\nb\rc\x00d"); strings.ContainsAny(got, "\n\r\x00") {
		t.Fatalf("control characters leaked in sanitized string: %q", got)
	}
	if got := sanitizeProfilerString(strings.Repeat("x", 400)); len(got) != maxProfStringBytes {
		t.Fatalf("expected sanitized string capped at %d, got %d", maxProfStringBytes, len(got))
	}

	prog := NewProgram("prof_cap")
	addProfilerStubs(prog)
	mainFn := NewFunction("main", TypeI64)
	mainFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
	prog.AddFunction(mainFn)
	for i := 0; i < MaxProfilerSites+10; i++ {
		name := "f_" + strings.Repeat("0", 4) + string(rune('a'+(i%26))) + "_" + strings.Repeat("1", i/1000) + string(rune('0'+((i/100)%10))) + string(rune('0'+((i/10)%10))) + string(rune('0'+(i%10)))
		fn := NewFunction(name, TypeI64)
		fn.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(int64(i), TypeI64)})
		prog.AddFunction(fn)
	}
	if err := InstrumentProfiler(prog); err != nil {
		t.Fatalf("InstrumentProfiler failed on large program: %v", err)
	}
	if got := countCallee(mainFn, "__joss_prof_register_site"); got != MaxProfilerSites {
		t.Fatalf("expected site registration capped at %d, got %d", MaxProfilerSites, got)
	}
}

func TestCompilerProfilerNoOpWhenNil(t *testing.T) {
	var p *CompilerProfiler
	tok := p.Start("lower")
	tok.Stop(10, "insts")
	var buf bytes.Buffer
	p.WriteSummary(&buf)
	if buf.Len() != 0 {
		t.Fatalf("expected nil CompilerProfiler to emit nothing, got %q", buf.String())
	}
}
