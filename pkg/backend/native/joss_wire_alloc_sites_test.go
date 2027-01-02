package native

import (
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
)

func TestWireAllocSites_VerifierValidAndIdempotent(t *testing.T) {
	prog := ir.NewProgram("alloc_sites_verify")

	// Minimal callee matching __joss_mem_tag_site(int $ptr, int $siteId) : int
	tagFn := ir.NewFunction("__joss_mem_tag_site", ir.TypeI64)
	pPtr := tagFn.AddParam("ptr", ir.TypeI64)
	tagFn.AddParam("siteId", ir.TypeI64)
	tagFn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: pPtr})
	prog.AddFunction(tagFn)

	// Minimal sentinel so wireAllocSites activates
	wdFn := ir.NewFunction("__joss_memory_watchdog_tick", ir.TypeVoid)
	wdFn.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(wdFn)

	// Main allocates an array (non-i64 dest) and calls watchdog tick
	mainFn := ir.NewFunction("main", ir.TypeI64)
	mainFn.SourceFile = "test.joss"
	mainFn.SourceLine = 10
	arr := mainFn.NewTemp(ir.ArrayType(ir.TypeI64), "arr")
	arrInst := &ir.NewArrayInst{Dest: arr, ElemType: ir.TypeI64}
	mainFn.EntryBlock.AddInstruction(arrInst)
	mainFn.EntryBlock.SetOrigin(arrInst, ir.SourceOrigin{FuncName: "main", File: "test.joss", Line: 12})
	mainFn.EntryBlock.AddInstruction(&ir.CallInst{Callee: wdFn.Name})
	mainFn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	prog.AddFunction(mainFn)

	allFuncs := map[string]*ir.Function{
		tagFn.Name:  tagFn,
		wdFn.Name:   wdFn,
		mainFn.Name: mainFn,
	}

	wireAllocSites(prog, allFuncs)
	firstLen := len(mainFn.EntryBlock.Instructions)
	if err := ir.NewVerifier().Verify(prog); err != nil {
		t.Fatalf("IR invalid after first wireAllocSites pass: %v", err)
	}

	// Second pass must be idempotent and remain verifier-valid
	wireAllocSites(prog, allFuncs)
	if got := len(mainFn.EntryBlock.Instructions); got != firstLen {
		t.Fatalf("wireAllocSites not idempotent: instruction count %d -> %d", firstLen, got)
	}
	if err := ir.NewVerifier().Verify(prog); err != nil {
		t.Fatalf("IR invalid after second wireAllocSites pass: %v", err)
	}

	// Synthesized __joss_alloc_site_label must also verify cleanly
	labelFn := allFuncs["__joss_alloc_site_label"]
	if labelFn == nil {
		t.Fatal("expected __joss_alloc_site_label to be synthesized")
	}
	prog.AddFunction(labelFn)
	if err := ir.NewVerifier().Verify(prog); err != nil {
		t.Fatalf("IR invalid with __joss_alloc_site_label: %v", err)
	}
}
