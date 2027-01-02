package ir

import "testing"

func TestPruneTargetBlocksFoldsPlatformBranches(t *testing.T) {
	fn := NewFunction("private_platform_check", TypeI64)
	fn.Attributes["visibility"] = "private"

	entry := fn.EntryBlock
	winBlk := fn.NewBlock("win")
	linuxBlk := fn.NewBlock("linux")

	osVal := &CallInst{Dest: fn.NewTemp(TypeString, "os"), Callee: "__joss_target_os"}
	cmp := &CompareInst{
		Op:    OpCmpEq,
		Dest:  fn.NewTemp(TypeBool, "is_linux"),
		Left:  osVal.Dest,
		Right: &ConstString{Val: "linux"},
	}
	entry.AddInstruction(osVal)
	entry.AddInstruction(cmp)
	entry.SetTerminator(&BranchTerminator{
		Cond:       cmp.Dest,
		TrueBlock:  linuxBlk,
		FalseBlock: winBlk,
	})

	linuxBlk.SetTerminator(&ReturnTerminator{Val: &ConstInt{Val: 1}})
	winBlk.SetTerminator(&ReturnTerminator{Val: &ConstInt{Val: 2}})

	prog := &Program{
		Name:      "test_prune_target",
		Functions: map[string]*Function{fn.Name: fn},
	}

	folded := PruneTargetBlocks(prog, "windows", "amd64")
	if folded != 1 {
		t.Fatalf("expected 1 folded branch, got %d", folded)
	}
	jmp, ok := entry.Terminator.(*JumpTerminator)
	if !ok || jmp.Target != winBlk {
		t.Fatalf("expected jump to win block, got %T", entry.Terminator)
	}
	for _, b := range fn.Blocks {
		if b == linuxBlk {
			t.Fatalf("expected unreachable linux block to be pruned")
		}
	}
}
