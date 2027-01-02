package ir

import "testing"

func TestEliminateDominatedComparisons(t *testing.T) {
	fn := NewFunction("dom_guard", TypeI64)
	x := fn.AddParam("x", TypeI64)

	entry := fn.EntryBlock
	thenBlk := fn.NewBlock("then")
	innerTrue := fn.NewBlock("inner_true")
	innerFalse := fn.NewBlock("inner_false")
	mergeBlk := fn.NewBlock("merge")

	c1 := &CompareInst{Op: OpCmpGt, Dest: fn.NewTemp(TypeBool, "c1"), Left: x, Right: &ConstInt{Val: 0}}
	entry.AddInstruction(c1)
	entry.SetTerminator(&BranchTerminator{Cond: c1.Dest, TrueBlock: thenBlk, FalseBlock: mergeBlk})

	c2 := &CompareInst{Op: OpCmpGt, Dest: fn.NewTemp(TypeBool, "c2"), Left: x, Right: &ConstInt{Val: 0}}
	thenBlk.AddInstruction(c2)
	thenBlk.SetTerminator(&BranchTerminator{Cond: c2.Dest, TrueBlock: innerTrue, FalseBlock: innerFalse})

	innerTrue.SetTerminator(&ReturnTerminator{Val: &ConstInt{Val: 1}})
	innerFalse.SetTerminator(&ReturnTerminator{Val: &ConstInt{Val: 2}})

	// In mergeBlk (multiple preds), comparison must NOT be folded.
	c3 := &CompareInst{Op: OpCmpGt, Dest: fn.NewTemp(TypeBool, "c3"), Left: x, Right: &ConstInt{Val: 0}}
	mergeBlk.AddInstruction(c3)
	mergeBlk.SetTerminator(&BranchTerminator{Cond: c3.Dest, TrueBlock: innerTrue, FalseBlock: innerFalse})

	if folded := EliminateDominatedComparisons(fn); folded != 2 {
		t.Fatalf("expected 2 folded dominated branches (thenBlk true, mergeBlk false), got %d", folded)
	}
	if jmp, ok := thenBlk.Terminator.(*JumpTerminator); !ok || jmp.Target != innerTrue {
		t.Fatalf("expected thenBlk to jump to innerTrue, got %T", thenBlk.Terminator)
	}
	if jmp, ok := mergeBlk.Terminator.(*JumpTerminator); !ok || jmp.Target != innerFalse {
		t.Fatalf("expected mergeBlk to jump to innerFalse, got %T", mergeBlk.Terminator)
	}
}
