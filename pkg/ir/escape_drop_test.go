package ir

import "testing"

func TestAnnotateNonEscapingDropCandidates(t *testing.T) {
	fnLocal := NewFunction("local_only", TypeI64)
	arrLocal := fnLocal.NewTemp(ArrayType(TypeI64), "arr")
	fnLocal.EntryBlock.AddInstruction(&NewArrayInst{Dest: arrLocal, ElemType: TypeI64})
	fnLocal.EntryBlock.SetTerminator(&ReturnTerminator{Val: &ConstInt{Val: 1}})

	fnEscRet := NewFunction("escape_ret", ArrayType(TypeI64))
	arrRet := fnEscRet.NewTemp(ArrayType(TypeI64), "arr")
	fnEscRet.EntryBlock.AddInstruction(&NewArrayInst{Dest: arrRet, ElemType: TypeI64})
	fnEscRet.EntryBlock.SetTerminator(&ReturnTerminator{Val: arrRet})

	fnEscGlobal := NewFunction("escape_global", TypeI64)
	arrGlob := fnEscGlobal.NewTemp(ArrayType(TypeI64), "arr")
	fnEscGlobal.EntryBlock.AddInstruction(&NewArrayInst{Dest: arrGlob, ElemType: TypeI64})
	fnEscGlobal.EntryBlock.AddInstruction(&GlobalStoreInst{GlobalName: "g", Val: arrGlob})
	fnEscGlobal.EntryBlock.SetTerminator(&ReturnTerminator{Val: &ConstInt{Val: 0}})

	prog := &Program{
		Name: "escape_drop_test",
		Functions: map[string]*Function{
			fnLocal.Name:     fnLocal,
			fnEscRet.Name:    fnEscRet,
			fnEscGlobal.Name: fnEscGlobal,
		},
	}

	got := AnnotateNonEscapingDropCandidates(prog)
	if got != 1 {
		t.Fatalf("expected exactly 1 drop candidate, got %d", got)
	}
	if fnLocal.Attributes["drop_candidates"] == "" {
		t.Fatalf("expected local_only to be annotated with drop_candidates")
	}
	if fnEscRet.Attributes["drop_candidates"] != "" {
		t.Fatalf("expected escape_ret not to be annotated")
	}
	if fnEscGlobal.Attributes["drop_candidates"] != "" {
		t.Fatalf("expected escape_global not to be annotated")
	}
	if n := VerifyDropCandidateAnnotations(prog); n != 1 {
		t.Fatalf("expected VerifyDropCandidateAnnotations == 1, got %d", n)
	}
}
