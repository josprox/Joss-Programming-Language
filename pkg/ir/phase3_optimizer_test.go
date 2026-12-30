package ir

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/parser"
	"github.com/jossecurity/joss/pkg/typesystem"
	"github.com/jossecurity/joss/std"
)

func TestPhase3_NilIRTypeSwitch(t *testing.T) {
	if !nilIR(nil) {
		t.Fatal("expected nilIR(nil) == true")
	}
	for _, tc := range []struct {
		name string
		val  any
	}{
		{"TempValue", (*TempValue)(nil)},
		{"ParamValue", (*ParamValue)(nil)},
		{"ConstInt", (*ConstInt)(nil)},
		{"PhiInst", (*PhiInst)(nil)},
		{"LoadInst", (*LoadInst)(nil)},
		{"StoreInst", (*StoreInst)(nil)},
		{"ReturnTerminator", (*ReturnTerminator)(nil)},
		{"BranchTerminator", (*BranchTerminator)(nil)},
	} {
		if !nilIR(tc.val) {
			t.Fatalf("expected nilIR(typed nil %s) == true", tc.name)
		}
	}
	if nilIR(NewConstInt(0, TypeI64)) || nilIR(&PhiInst{}) || nilIR(&UnreachableTerminator{}) {
		t.Fatal("expected nilIR on non-nil IR nodes to return false")
	}
}

func TestPhase3_Mem2RegAndLowerPhisOutOfSSA(t *testing.T) {
	t.Run("DiamondAndLoopPromotion", func(t *testing.T) {
		fn := NewFunction("mem2reg_loop", TypeI64)
		cond := fn.AddParam("cond", TypeBool)
		n := fn.AddParam("n", TypeI64)

		xSlot := fn.NewTemp(PtrType(TypeI64), "x")
		invSlot := fn.NewTemp(PtrType(TypeI64), "inv")
		iSlot := fn.NewTemp(PtrType(TypeI64), "i")

		thenBlk := fn.NewBlock("then")
		elseBlk := fn.NewBlock("else")
		loopHdr := fn.NewBlock("loop_hdr")
		loopBody := fn.NewBlock("loop_body")
		exitBlk := fn.NewBlock("exit")

		fn.EntryBlock.AddInstruction(&AllocaInst{Dest: xSlot, AllocType: TypeI64})
		fn.EntryBlock.AddInstruction(&AllocaInst{Dest: invSlot, AllocType: TypeI64})
		fn.EntryBlock.AddInstruction(&AllocaInst{Dest: iSlot, AllocType: TypeI64})
		fn.EntryBlock.AddInstruction(&StoreInst{Val: NewConstInt(42, TypeI64), Ptr: invSlot})
		fn.EntryBlock.AddInstruction(&StoreInst{Val: NewConstInt(0, TypeI64), Ptr: iSlot})
		fn.EntryBlock.SetTerminator(&BranchTerminator{Cond: cond, TrueBlock: thenBlk, FalseBlock: elseBlk})

		thenBlk.AddInstruction(&StoreInst{Val: NewConstInt(1, TypeI64), Ptr: xSlot})
		thenBlk.SetTerminator(&JumpTerminator{Target: loopHdr})
		elseBlk.AddInstruction(&StoreInst{Val: NewConstInt(2, TypeI64), Ptr: xSlot})
		elseBlk.SetTerminator(&JumpTerminator{Target: loopHdr})

		iCur := fn.NewTemp(TypeI64, "i_cur")
		loopCond := fn.NewTemp(TypeBool, "loop_cond")
		loopHdr.AddInstruction(&LoadInst{Dest: iCur, Ptr: iSlot})
		loopHdr.AddInstruction(&CompareInst{Op: OpCmpLt, Dest: loopCond, Left: iCur, Right: n})
		loopHdr.SetTerminator(&BranchTerminator{Cond: loopCond, TrueBlock: loopBody, FalseBlock: exitBlk})

		xCur := fn.NewTemp(TypeI64, "x_cur")
		invCur := fn.NewTemp(TypeI64, "inv_cur")
		xNext := fn.NewTemp(TypeI64, "x_next")
		iNext := fn.NewTemp(TypeI64, "i_next")
		loopBody.AddInstruction(&LoadInst{Dest: xCur, Ptr: xSlot})
		loopBody.AddInstruction(&LoadInst{Dest: invCur, Ptr: invSlot})
		loopBody.AddInstruction(&BinaryInst{Op: OpAdd, Dest: xNext, Left: xCur, Right: invCur})
		loopBody.AddInstruction(&StoreInst{Val: xNext, Ptr: xSlot})
		loopBody.AddInstruction(&BinaryInst{Op: OpAdd, Dest: iNext, Left: iCur, Right: NewConstInt(1, TypeI64)})
		loopBody.AddInstruction(&StoreInst{Val: iNext, Ptr: iSlot})
		loopBody.SetTerminator(&JumpTerminator{Target: loopHdr})

		xOut := fn.NewTemp(TypeI64, "x_out")
		exitBlk.AddInstruction(&LoadInst{Dest: xOut, Ptr: xSlot})
		exitBlk.SetTerminator(&ReturnTerminator{Val: xOut})

		prog := verifyPhase4TestProgram(t, fn)
		if !Mem2Reg(fn) {
			t.Fatal("expected Mem2Reg to promote scalar local slots")
		}
		assertVerifiedAfter(t, prog)
		if !blocksContainPhi(fn.Blocks) {
			t.Fatal("expected PhiInsts in loop header after Mem2Reg")
		}
		// Loop-invariant invSlot must have zero allocas remaining.
		for _, inst := range fn.EntryBlock.Instructions {
			if al, ok := inst.(*AllocaInst); ok && (al.Dest == invSlot || al.Dest == xSlot || al.Dest == iSlot) {
				t.Fatalf("expected alloca %s to be promoted", al.Dest)
			}
		}

		// Lower out of SSA and verify zero phis remain.
		if err := LowerPhisOutOfSSA(prog); err != nil {
			t.Fatalf("LowerPhisOutOfSSA failed: %v", err)
		}
		if blocksContainPhi(fn.Blocks) {
			t.Fatalf("expected zero PhiInsts after LowerPhisOutOfSSA:\n%s", prog.Dump())
		}
		assertVerifiedAfter(t, prog)
	})

	t.Run("SwappedPhiCycleAndCriticalEdgeSplit", func(t *testing.T) {
		fn := NewFunction("phi_swap", TypeI64)
		a0 := fn.AddParam("a0", TypeI64)
		b0 := fn.AddParam("b0", TypeI64)
		flag := fn.AddParam("flag", TypeBool)

		hdr := fn.NewBlock("hdr")
		exit := fn.NewBlock("exit")
		fn.EntryBlock.SetTerminator(&JumpTerminator{Target: hdr})

		pa := fn.NewTemp(TypeI64, "pa")
		pb := fn.NewTemp(TypeI64, "pb")
		hdr.AddInstruction(&PhiInst{
			Dest:     pa,
			Incoming: []PhiIncoming{{Block: fn.EntryBlock, Val: a0}, {Block: hdr, Val: pb}},
		})
		hdr.AddInstruction(&PhiInst{
			Dest:     pb,
			Incoming: []PhiIncoming{{Block: fn.EntryBlock, Val: b0}, {Block: hdr, Val: pa}},
		})
		// Critical edge: hdr branches to itself (phi block) and exit.
		hdr.SetTerminator(&BranchTerminator{Cond: flag, TrueBlock: hdr, FalseBlock: exit})
		exit.SetTerminator(&ReturnTerminator{Val: pa})

		prog := verifyPhase4TestProgram(t, fn)
		if err := LowerPhisOutOfSSA(prog); err != nil {
			t.Fatalf("LowerPhisOutOfSSA failed: %v", err)
		}
		if blocksContainPhi(fn.Blocks) {
			t.Fatal("expected zero phis remaining after LowerPhisOutOfSSA")
		}
		assertVerifiedAfter(t, prog)
		// Verify critical edge was split via a phi_edge trampoline.
		foundTramp := false
		for _, b := range fn.Blocks {
			if strings.HasPrefix(b.Label, "phi_edge") {
				foundTramp = true
				break
			}
		}
		if !foundTramp {
			t.Fatalf("expected critical edge split trampoline block:\n%s", prog.Dump())
		}
	})

	t.Run("SkipsTryCatchAndUninitializedSlots", func(t *testing.T) {
		fn := NewFunction("mem2reg_guards", TypeI64)
		cond := fn.AddParam("cond", TypeBool)

		trySlot := fn.NewTemp(PtrType(TypeI64), "try_slot")
		uninitSlot := fn.NewTemp(PtrType(TypeI64), "uninit_slot")
		thenBlk := fn.NewBlock("then")
		elseBlk := fn.NewBlock("else")
		mergeBlk := fn.NewBlock("merge")

		fn.EntryBlock.AddInstruction(&AllocaInst{Dest: trySlot, AllocType: TypeI64})
		fn.EntryBlock.AddInstruction(&AllocaInst{Dest: uninitSlot, AllocType: TypeI64})
		fn.EntryBlock.AddInstruction(&StoreInst{Val: NewConstInt(5, TypeI64), Ptr: trySlot})

		tryBody := NewBasicBlock(90, "try_b")
		tryBody.AddInstruction(&StoreInst{Val: NewConstInt(9, TypeI64), Ptr: trySlot})
		tryBody.SetTerminator(&ReturnTerminator{Val: NewConstInt(9, TypeI64)})
		catchBody := NewBasicBlock(91, "catch_b")
		catchBody.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
		fn.EntryBlock.AddInstruction(&TryCatchInst{
			TryBlocks:   []*BasicBlock{tryBody},
			CatchBlocks: []*BasicBlock{catchBody},
			CatchVar:    "e",
		})
		fn.EntryBlock.SetTerminator(&BranchTerminator{Cond: cond, TrueBlock: thenBlk, FalseBlock: elseBlk})

		thenBlk.AddInstruction(&StoreInst{Val: NewConstInt(1, TypeI64), Ptr: uninitSlot})
		thenBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})
		// elseBlk intentionally does not store uninitSlot.
		elseBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})

		v1 := fn.NewTemp(TypeI64, "v1")
		v2 := fn.NewTemp(TypeI64, "v2")
		sum := fn.NewTemp(TypeI64, "sum")
		mergeBlk.AddInstruction(&LoadInst{Dest: v1, Ptr: trySlot})
		mergeBlk.AddInstruction(&LoadInst{Dest: v2, Ptr: uninitSlot})
		mergeBlk.AddInstruction(&BinaryInst{Op: OpAdd, Dest: sum, Left: v1, Right: v2})
		mergeBlk.SetTerminator(&ReturnTerminator{Val: sum})

		prog := verifyPhase4TestProgram(t, fn)
		if Mem2Reg(fn) {
			t.Fatal("expected Mem2Reg to skip try-touched and partially-initialized slots")
		}
		assertVerifiedAfter(t, prog)
	})

	t.Run("VerifierRejectsInvalidPhis", func(t *testing.T) {
		// Phi after non-phi instruction.
		fn1 := NewFunction("bad_phi_pos", TypeI64)
		x := fn1.AddParam("x", TypeI64)
		b1 := fn1.NewBlock("b1")
		fn1.EntryBlock.SetTerminator(&JumpTerminator{Target: b1})
		b1.AddInstruction(&MoveInst{Dest: fn1.NewTemp(TypeI64, "m"), Src: x})
		b1.AddInstruction(&PhiInst{Dest: fn1.NewTemp(TypeI64, "p"), Incoming: []PhiIncoming{{Block: fn1.EntryBlock, Val: x}}})
		b1.SetTerminator(&ReturnTerminator{Val: x})
		p1 := NewProgram("bad_phi_pos")
		p1.AddFunction(fn1)
		if err := NewVerifier().Verify(p1); err == nil {
			t.Fatal("expected verifier to reject phi after non-phi instruction")
		}

		// Phi missing predecessor edge.
		fn2 := NewFunction("bad_phi_pred", TypeI64)
		c := fn2.AddParam("c", TypeBool)
		tBlk := fn2.NewBlock("t")
		fBlk := fn2.NewBlock("f")
		mBlk := fn2.NewBlock("m")
		fn2.EntryBlock.SetTerminator(&BranchTerminator{Cond: c, TrueBlock: tBlk, FalseBlock: fBlk})
		tBlk.SetTerminator(&JumpTerminator{Target: mBlk})
		fBlk.SetTerminator(&JumpTerminator{Target: mBlk})
		res := fn2.NewTemp(TypeI64, "res")
		mBlk.AddInstruction(&PhiInst{Dest: res, Incoming: []PhiIncoming{{Block: tBlk, Val: NewConstInt(1, TypeI64)}}})
		mBlk.SetTerminator(&ReturnTerminator{Val: res})
		p2 := NewProgram("bad_phi_pred")
		p2.AddFunction(fn2)
		if err := NewVerifier().Verify(p2); err == nil {
			t.Fatal("expected verifier to reject phi missing predecessor")
		}
	})
}

func TestPhase3_MultiBlockLeafInlining(t *testing.T) {
	// Multi-block leaf callee with 4 blocks and 2 returns.
	callee := NewFunction("clamp_pos", TypeI64)
	callee.SourceFile = "math_helpers.joss"
	callee.SourceLine = 12
	v := callee.AddParam("v", TypeI64)
	lim := callee.AddParam("lim", TypeI64)
	bNonNeg := callee.NewBlock("nonneg")
	bRetZero := callee.NewBlock("ret_zero")
	bRetLim := callee.NewBlock("ret_lim")
	bRetVal := callee.NewBlock("ret_val")
	slot := callee.NewTemp(PtrType(TypeI64), "tmp")
	callee.EntryBlock.AddInstruction(&AllocaInst{Dest: slot, AllocType: TypeI64})
	callee.EntryBlock.AddInstruction(&StoreInst{Val: v, Ptr: slot})
	cNeg := callee.NewTemp(TypeBool, "is_neg")
	callee.EntryBlock.AddInstruction(&CompareInst{Op: OpCmpLt, Dest: cNeg, Left: v, Right: NewConstInt(0, TypeI64)})
	callee.EntryBlock.SetTerminator(&BranchTerminator{Cond: cNeg, TrueBlock: bRetZero, FalseBlock: bNonNeg})
	bRetZero.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
	loaded := callee.NewTemp(TypeI64, "lv")
	cHi := callee.NewTemp(TypeBool, "is_hi")
	bNonNeg.AddInstruction(&LoadInst{Dest: loaded, Ptr: slot})
	bNonNeg.AddInstruction(&CompareInst{Op: OpCmpGt, Dest: cHi, Left: loaded, Right: lim})
	bNonNeg.SetTerminator(&BranchTerminator{Cond: cHi, TrueBlock: bRetLim, FalseBlock: bRetVal})
	bRetLim.SetTerminator(&ReturnTerminator{Val: lim})
	bRetVal.SetTerminator(&ReturnTerminator{Val: loaded})

	// Disallowed callee: exceeds 6 blocks.
	tooManyBlocks := NewFunction("too_many_blocks", TypeI64)
	cur := tooManyBlocks.EntryBlock
	for i := 0; i < 6; i++ {
		next := tooManyBlocks.NewBlock(fmt.Sprintf("b%d", i))
		cur.SetTerminator(&JumpTerminator{Target: next})
		cur = next
	}
	cur.SetTerminator(&ReturnTerminator{Val: NewConstInt(1, TypeI64)})

	// Disallowed callee: calls another function (non-leaf).
	nonLeaf := NewFunction("non_leaf", TypeI64)
	nlRes := nonLeaf.NewTemp(TypeI64, "nl")
	nonLeaf.EntryBlock.AddInstruction(&CallInst{Dest: nlRes, Callee: "too_many_blocks"})
	nonLeaf.EntryBlock.SetTerminator(&ReturnTerminator{Val: nlRes})

	caller := NewFunction("main", TypeI64)
	caller.SourceFile = "app.joss"
	caller.SourceLine = 1
	a := caller.AddParam("a", TypeI64)
	r1 := caller.NewTemp(TypeI64, "r1")
	r2 := caller.NewTemp(TypeI64, "r2")
	r3 := caller.NewTemp(TypeI64, "r3")
	sum := caller.NewTemp(TypeI64, "sum")
	caller.EntryBlock.AddInstruction(&CallInst{Dest: r1, Callee: "clamp_pos", Args: []Value{a, NewConstInt(10, TypeI64)}})
	caller.EntryBlock.AddInstruction(&CallInst{Dest: r2, Callee: "too_many_blocks"})
	caller.EntryBlock.AddInstruction(&CallInst{Dest: r3, Callee: "non_leaf"})
	caller.EntryBlock.AddInstruction(&BinaryInst{Op: OpAdd, Dest: sum, Left: r1, Right: r2})
	caller.EntryBlock.SetTerminator(&ReturnTerminator{Val: sum})

	prog := NewProgram("multi_inline")
	prog.AddFunction(callee)
	prog.AddFunction(tooManyBlocks)
	prog.AddFunction(nonLeaf)
	prog.AddFunction(caller)
	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("pre-inline verify failed: %v", err)
	}
	InlineLeafFunctions(prog)
	assertVerifiedAfter(t, prog)

	var sawClamp, sawTooMany, sawNonLeaf, sawOrigin bool
	for _, b := range caller.Blocks {
		for _, inst := range b.Instructions {
			if c, ok := inst.(*CallInst); ok {
				switch c.Callee {
				case "clamp_pos":
					sawClamp = true
				case "too_many_blocks":
					sawTooMany = true
				case "non_leaf":
					sawNonLeaf = true
				}
			}
			if orig := b.OriginOf(inst); orig != nil && orig.FuncName == "clamp_pos" && orig.File == "math_helpers.joss" && orig.Line == 12 && orig.InlinedFrom == "main" {
				sawOrigin = true
			}
		}
	}
	if sawClamp {
		t.Fatal("expected multi-block leaf clamp_pos to be inlined")
	}
	if !sawTooMany || !sawNonLeaf {
		t.Fatal("expected >6-block and non-leaf callees to remain un-inlined")
	}
	if !sawOrigin {
		t.Fatal("expected inlined instructions to preserve SourceOrigin with InlinedFrom=main")
	}
}

func TestPhase3_IntegerRangeAndInductionBoundsElimination(t *testing.T) {
	t.Run("MaskAndNonNegModFold", func(t *testing.T) {
		fn := NewFunction("range_mask_mod", TypeBool)
		x := fn.AddParam("x", TypeI64)

		masked := fn.NewTemp(TypeI64, "masked")
		modPos := fn.NewTemp(TypeI64, "mod_pos")
		modSigned := fn.NewTemp(TypeI64, "mod_signed")

		cMaskGe := fn.NewTemp(TypeBool, "mask_ge0")
		cMaskLt := fn.NewTemp(TypeBool, "mask_lt256")
		cModPosLt := fn.NewTemp(TypeBool, "mod_pos_lt")
		cModPosGe := fn.NewTemp(TypeBool, "mod_pos_ge")
		cModSignedGe := fn.NewTemp(TypeBool, "mod_signed_ge")

		// masked = x & 255 -> [0, 255] even when x could be INT64_MIN
		fn.EntryBlock.AddInstruction(&BinaryInst{Op: OpAnd, Dest: masked, Left: x, Right: NewConstInt(255, TypeI64)})
		fn.EntryBlock.AddInstruction(&CompareInst{Op: OpCmpGe, Dest: cMaskGe, Left: masked, Right: NewConstInt(0, TypeI64)})
		fn.EntryBlock.AddInstruction(&CompareInst{Op: OpCmpLt, Dest: cMaskLt, Left: masked, Right: NewConstInt(256, TypeI64)})
		// modPos = masked % 16 -> [0, 15]
		fn.EntryBlock.AddInstruction(&BinaryInst{Op: OpMod, Dest: modPos, Left: masked, Right: NewConstInt(16, TypeI64)})
		fn.EntryBlock.AddInstruction(&CompareInst{Op: OpCmpGe, Dest: cModPosGe, Left: modPos, Right: NewConstInt(0, TypeI64)})
		fn.EntryBlock.AddInstruction(&CompareInst{Op: OpCmpLt, Dest: cModPosLt, Left: modPos, Right: NewConstInt(16, TypeI64)})
		// modSigned = x % 16 -> [-15, 15], MUST NOT fold >= 0!
		fn.EntryBlock.AddInstruction(&BinaryInst{Op: OpMod, Dest: modSigned, Left: x, Right: NewConstInt(16, TypeI64)})
		fn.EntryBlock.AddInstruction(&CompareInst{Op: OpCmpGe, Dest: cModSignedGe, Left: modSigned, Right: NewConstInt(0, TypeI64)})

		fn.EntryBlock.SetTerminator(&ReturnTerminator{Val: cModSignedGe})
		prog := verifyPhase4TestProgram(t, fn)
		EliminateRedundantBoundsChecks(fn)
		assertVerifiedAfter(t, prog)

		instByDest := map[int]Instruction{}
		for _, inst := range fn.EntryBlock.Instructions {
			if d := inst.Result(); d != nil {
				instByDest[d.ID] = inst
			}
		}
		for _, id := range []int{cMaskGe.ID, cMaskLt.ID, cModPosGe.ID, cModPosLt.ID} {
			mv, ok := instByDest[id].(*MoveInst)
			if !ok {
				t.Fatalf("expected temp %d folded to MoveInst(true), got %T", id, instByDest[id])
			}
			if cb, ok := mv.Src.(*ConstBool); !ok || !cb.Val {
				t.Fatalf("expected temp %d folded to true, got %v", id, mv.Src)
			}
		}
		if _, ok := instByDest[cModSignedGe.ID].(*CompareInst); !ok {
			t.Fatalf("expected signed %% 16 >= 0 NOT to fold (could be negative / INT64_MIN), got %T", instByDest[cModSignedGe.ID])
		}
	})

	t.Run("InductionVarStep1VsStep2Overflow", func(t *testing.T) {
		buildLoop := func(name string, step int64) (*Program, *Function, *TempValue) {
			fn := NewFunction(name, TypeBool)
			n := fn.AddParam("n", TypeI64)
			hdr := fn.NewBlock("hdr")
			body := fn.NewBlock("body")
			exit := fn.NewBlock("exit")
			fn.EntryBlock.SetTerminator(&JumpTerminator{Target: hdr})

			iv := fn.NewTemp(TypeI64, "i")
			iNext := fn.NewTemp(TypeI64, "i_next")
			cond := fn.NewTemp(TypeBool, "cond")
			chk := fn.NewTemp(TypeBool, "chk_ge0")

			hdr.AddInstruction(&PhiInst{Dest: iv, Incoming: []PhiIncoming{{Block: fn.EntryBlock, Val: NewConstInt(0, TypeI64)}, {Block: body, Val: iNext}}})
			hdr.AddInstruction(&CompareInst{Op: OpCmpLt, Dest: cond, Left: iv, Right: n})
			hdr.SetTerminator(&BranchTerminator{Cond: cond, TrueBlock: body, FalseBlock: exit})

			body.AddInstruction(&CompareInst{Op: OpCmpGe, Dest: chk, Left: iv, Right: NewConstInt(0, TypeI64)})
			body.AddInstruction(&BinaryInst{Op: OpAdd, Dest: iNext, Left: iv, Right: NewConstInt(step, TypeI64)})
			body.SetTerminator(&JumpTerminator{Target: hdr})

			exit.SetTerminator(&ReturnTerminator{Val: NewConstBool(true)})
			return verifyPhase4TestProgram(t, fn), fn, chk
		}

		// step=1 guarded by i < n (even for n=INT64_MAX) cannot overflow: MUST fold!
		p1, fn1, chk1 := buildLoop("ind_step1", 1)
		EliminateRedundantBoundsChecks(fn1)
		assertVerifiedAfter(t, p1)
		foundFold := false
		for _, b := range fn1.Blocks {
			for _, inst := range b.Instructions {
				if inst.Result() == chk1 {
					mv, ok := inst.(*MoveInst)
					foundFold = ok && mv.Src.(*ConstBool).Val
				}
			}
		}
		if !foundFold {
			t.Fatal("expected step=1 induction i >= 0 check to fold to true")
		}

		// step=2 guarded only by i < n can wrap past INT64_MAX: MUST NOT fold!
		p2, fn2, chk2 := buildLoop("ind_step2", 2)
		EliminateRedundantBoundsChecks(fn2)
		assertVerifiedAfter(t, p2)
		for _, b := range fn2.Blocks {
			for _, inst := range b.Instructions {
				if inst.Result() == chk2 {
					if _, ok := inst.(*CompareInst); !ok {
						t.Fatalf("expected step=2 unguarded-overflow induction check to stay CompareInst, got %T", inst)
					}
				}
			}
		}
	})
}

func TestPhase3_PureLICMAndArrayHeaderSafety(t *testing.T) {
	t.Run("HoistsPureExprAndSafeHeaderSkipsDivAndMutations", func(t *testing.T) {
		fn := NewFunction("licm_pure", TypeI64)
		a := fn.AddParam("a", TypeI64)
		b := fn.AddParam("b", TypeI64)
		n := fn.AddParam("n", TypeI64)
		rawArr := fn.AddParam("raw_arr", ArrayType(TypeI64))

		arr := fn.NewTemp(ArrayType(TypeI64), "arr")
		fn.EntryBlock.AddInstruction(&NewArrayInst{Dest: arr, ElemType: TypeI64})

		hdr := fn.NewBlock("hdr")
		body := fn.NewBlock("body")
		exit := fn.NewBlock("exit")
		fn.EntryBlock.SetTerminator(&JumpTerminator{Target: hdr})

		iv := fn.NewTemp(TypeI64, "i")
		iNext := fn.NewTemp(TypeI64, "i_next")
		cond := fn.NewTemp(TypeBool, "cond")
		hdr.AddInstruction(&PhiInst{Dest: iv, Incoming: []PhiIncoming{{Block: fn.EntryBlock, Val: NewConstInt(0, TypeI64)}, {Block: body, Val: iNext}}})
		hdr.AddInstruction(&CompareInst{Op: OpCmpLt, Dest: cond, Left: iv, Right: n})
		hdr.SetTerminator(&BranchTerminator{Cond: cond, TrueBlock: body, FalseBlock: exit})

		pureMul := fn.NewTemp(TypeI64, "pure_mul")
		trapDiv := fn.NewTemp(TypeI64, "trap_div")
		arrI64 := fn.NewTemp(TypeI64, "arr_i64")
		lenAddr := fn.NewTemp(TypeI64, "len_addr")
		lenPtr := fn.NewTemp(PtrType(TypeI64), "len_ptr")
		lenVal := fn.NewTemp(TypeI64, "len_val")
		rawI64 := fn.NewTemp(TypeI64, "raw_i64")
		rawPtr := fn.NewTemp(PtrType(TypeI64), "raw_ptr")
		rawTag := fn.NewTemp(TypeI64, "raw_tag")

		body.AddInstruction(&BinaryInst{Op: OpMul, Dest: pureMul, Left: a, Right: b})
		body.AddInstruction(&BinaryInst{Op: OpDiv, Dest: trapDiv, Left: a, Right: b})
		body.AddInstruction(&CastInst{Dest: arrI64, Val: arr, TargetType: TypeI64})
		body.AddInstruction(&BinaryInst{Op: OpAdd, Dest: lenAddr, Left: arrI64, Right: NewConstInt(8, TypeI64)})
		body.AddInstruction(&CastInst{Dest: lenPtr, Val: lenAddr, TargetType: PtrType(TypeI64)})
		body.AddInstruction(&LoadInst{Dest: lenVal, Ptr: lenPtr})
		// Unvalidated raw_arr parameter: MUST NOT hoist its LoadInst on zero-iteration loop!
		body.AddInstruction(&CastInst{Dest: rawI64, Val: rawArr, TargetType: TypeI64})
		body.AddInstruction(&CastInst{Dest: rawPtr, Val: rawI64, TargetType: PtrType(TypeI64)})
		body.AddInstruction(&LoadInst{Dest: rawTag, Ptr: rawPtr})
		body.AddInstruction(&BinaryInst{Op: OpAdd, Dest: iNext, Left: iv, Right: NewConstInt(1, TypeI64)})
		body.SetTerminator(&JumpTerminator{Target: hdr})

		exit.SetTerminator(&ReturnTerminator{Val: a})

		prog := verifyPhase4TestProgram(t, fn)
		HoistLoopInvariantLoads(fn)
		assertVerifiedAfter(t, prog)

		inEntry := map[int]bool{}
		for _, inst := range fn.EntryBlock.Instructions {
			if d := inst.Result(); d != nil {
				inEntry[d.ID] = true
			}
		}
		if !inEntry[pureMul.ID] {
			t.Fatal("expected pure invariant multiply to hoist to preheader")
		}
		if inEntry[trapDiv.ID] {
			t.Fatal("expected potentially trapping OpDiv NOT to hoist on zero-iteration loop")
		}
		if !inEntry[lenVal.ID] {
			t.Fatalf("expected NewArrayInst-backed header load in mutation-free loop to hoist:\n%s", prog.Dump())
		}
		if inEntry[rawTag.ID] {
			t.Fatal("expected unvalidated parameter array header load NOT to hoist on zero-iteration loop")
		}
	})

	t.Run("DoesNotHoistHeaderLoadWhenLoopMutates", func(t *testing.T) {
		fn := NewFunction("licm_mut", TypeI64)
		n := fn.AddParam("n", TypeI64)
		arr := fn.NewTemp(ArrayType(TypeI64), "arr")
		fn.EntryBlock.AddInstruction(&NewArrayInst{Dest: arr, ElemType: TypeI64})
		hdr := fn.NewBlock("hdr")
		body := fn.NewBlock("body")
		exit := fn.NewBlock("exit")
		fn.EntryBlock.SetTerminator(&JumpTerminator{Target: hdr})

		iv := fn.NewTemp(TypeI64, "i")
		iNext := fn.NewTemp(TypeI64, "i_next")
		cond := fn.NewTemp(TypeBool, "cond")
		hdr.AddInstruction(&PhiInst{Dest: iv, Incoming: []PhiIncoming{{Block: fn.EntryBlock, Val: NewConstInt(0, TypeI64)}, {Block: body, Val: iNext}}})
		hdr.AddInstruction(&CompareInst{Op: OpCmpLt, Dest: cond, Left: iv, Right: n})
		hdr.SetTerminator(&BranchTerminator{Cond: cond, TrueBlock: body, FalseBlock: exit})

		arrI64 := fn.NewTemp(TypeI64, "arr_i64")
		lenAddr := fn.NewTemp(TypeI64, "len_addr")
		lenPtr := fn.NewTemp(PtrType(TypeI64), "len_ptr")
		lenVal := fn.NewTemp(TypeI64, "len_val")
		body.AddInstruction(&ArraySetInst{Array: arr, Index: iv, Val: NewConstInt(7, TypeI64)})
		body.AddInstruction(&CastInst{Dest: arrI64, Val: arr, TargetType: TypeI64})
		body.AddInstruction(&BinaryInst{Op: OpAdd, Dest: lenAddr, Left: arrI64, Right: NewConstInt(8, TypeI64)})
		body.AddInstruction(&CastInst{Dest: lenPtr, Val: lenAddr, TargetType: PtrType(TypeI64)})
		body.AddInstruction(&LoadInst{Dest: lenVal, Ptr: lenPtr})
		body.AddInstruction(&BinaryInst{Op: OpAdd, Dest: iNext, Left: iv, Right: NewConstInt(1, TypeI64)})
		body.SetTerminator(&JumpTerminator{Target: hdr})
		exit.SetTerminator(&ReturnTerminator{Val: n})

		prog := verifyPhase4TestProgram(t, fn)
		HoistLoopInvariantLoads(fn)
		assertVerifiedAfter(t, prog)
		for _, inst := range fn.EntryBlock.Instructions {
			if inst.Result() == lenVal {
				t.Fatal("expected array header load NOT to hoist in loop with ArraySetInst mutation")
			}
		}
	})
}

func TestPhase3_RuntimeTemplateClonePreservesExceptionMetadata(t *testing.T) {
	fn := NewFunction("guard", TypeVoid)
	body := NewBasicBlock(1, "try")
	body.AddInstruction(&ThrowInst{Val: NewConstString("invalid"), SourceLine: 64})
	body.SetTerminator(&UnreachableTerminator{})
	fn.EntryBlock.AddInstruction(&TryCatchInst{ID: 7, TryBlocks: []*BasicBlock{body}})
	fn.EntryBlock.SetTerminator(&ReturnTerminator{})
	clone, err := cloneFunctionTemplate(fn)
	if err != nil {
		t.Fatal(err)
	}
	handler := clone.EntryBlock.Instructions[0].(*TryCatchInst)
	thrown := handler.TryBlocks[0].Instructions[0].(*ThrowInst)
	if handler.ID != 7 || thrown.SourceLine != 64 {
		t.Fatalf("runtime clone changed handler ID or throw line: got %d, %d; want 7, 64", handler.ID, thrown.SourceLine)
	}
}

func TestPhase3_RuntimeTemplateCacheClonesAreIsolated(t *testing.T) {
	prep, err := scalarLibrary()
	if err != nil {
		t.Fatalf("scalarLibrary failed: %v", err)
	}
	graph := analyzer.NewReachabilityGraph("")
	graph.LiveFiles[mathSource] = true
	graph.LiveFunctions["__joss_abs_int"] = true
	lib1, err := lowerCachedRuntimeTemplate(prep, "scalar_math_test_cache", graph)
	if err != nil {
		t.Fatalf("lowerCachedRuntimeTemplate first call failed: %v", err)
	}
	if len(lib1.Functions) == 0 {
		t.Fatal("expected non-empty functions in scalar math template")
	}
	var fnName string
	for name := range lib1.Functions {
		fnName = name
		break
	}
	origName := lib1.Functions[fnName].Name
	lib1.Functions[fnName].Name = "mutated_by_caller"
	lib2, err := lowerCachedRuntimeTemplate(prep, "scalar_math_test_cache", graph)
	if err != nil {
		t.Fatalf("lowerCachedRuntimeTemplate second call failed: %v", err)
	}
	if lib2.Functions[fnName] == nil || lib2.Functions[fnName].Name != origName {
		t.Fatalf("runtime template cache leaked mutation between clones: got %v", lib2.Functions[fnName])
	}
}

func TestPhase3_AutoDPKeyPackingAndChaCha20RotateInline(t *testing.T) {
	// Verify std/compiler/autodp.joss parses, analyzes, and lowers cleanly.
	autodpPath := filepath.Join("..", "..", "std", "compiler", "autodp.joss")
	rawAutoDP, err := os.ReadFile(autodpPath)
	if err != nil {
		t.Fatalf("read autodp.joss: %v", err)
	}
	p := parser.NewParser(parser.NewLexer(string(rawAutoDP)))
	ast := p.ParseProgram()
	if len(p.Errors()) > 0 {
		t.Fatalf("autodp.joss parse errors: %v", p.Errors())
	}
	env := analyzer.NewEnvironment()
	for name, kind := range map[string]typesystem.Kind{
		"joss_memory_gc_stat_raw": typesystem.Int,
		"strval":                  typesystem.String,
		"strlen":                  typesystem.Int,
		"sizeof":                  typesystem.Int,
		"array_key_exists":        typesystem.Bool,
		"__joss_bit_or":           typesystem.Int,
		"__joss_bit_and":          typesystem.Int,
	} {
		env.Builtins[name] = analyzer.Callable{Name: name, ReturnType: typesystem.Type{Kind: kind}, Variadic: true}
	}
	prep := analyzer.PrepareProgram([]analyzer.SourceUnit{{Path: "<std/compiler/autodp.joss>", Program: ast}}, env)
	if prep.HasErrors() {
		t.Fatalf("autodp.joss analysis errors: %v", prep.Diagnostics)
	}
	t.Setenv("JOSS_VERIFY_IR_PASSES", "1")
	dpGraph := analyzer.NewReachabilityGraph("<std/compiler/autodp.joss>")
	dpGraph.LiveFiles["<std/compiler/autodp.joss>"] = true
	for _, fnName := range []string{"__joss_autodp_begin", "__joss_autodp_key", "__joss_autodp_probe", "__joss_autodp_value", "__joss_autodp_store"} {
		dpGraph.LiveFunctions[fnName] = true
	}
	autoDPProg, err := LowerAndVerify(prep, "autodp_test", dpGraph)
	if err != nil {
		t.Fatalf("autodp.joss LowerAndVerify failed: %v", err)
	}
	probeFn := autoDPProg.Functions["__joss_autodp_probe"]
	if probeFn == nil || blocksContainPhi(probeFn.Blocks) {
		t.Fatalf("expected non-nil phi-free __joss_autodp_probe, got %v", probeFn)
	}

	// Exhaustively check packing bijectivity and collision-freedom across int32/int64 boundaries.
	packKey := func(first, second int64) string {
		if first >= -2147483648 && first <= 2147483647 && second >= -2147483648 && second <= 2147483647 {
			packed := (second << 32) | (first & 4294967295)
			return fmt.Sprintf("%d", packed)
		}
		return fmt.Sprintf("%d:%d", first, second)
	}
	edgeVals := []int64{math.MinInt64, math.MinInt64 + 1, -2147483649, -2147483648, -2147483647, -2, -1, 0, 1, 2, 42, 2147483647, 2147483648, math.MaxInt64 - 1, math.MaxInt64}
	seen := map[string][2]int64{
		"budget":   {},
		"bytes":    {},
		"hits":     {},
		"disabled": {},
		"last":     {},
	}
	for _, a := range edgeVals {
		for _, b := range edgeVals {
			k := packKey(a, b)
			if prev, dup := seen[k]; dup {
				t.Fatalf("autodp key collision %q between (%d,%d) and (%d,%d)", k, prev[0], prev[1], a, b)
			}
			seen[k] = [2]int64{a, b}
		}
	}

	// Verify JossChaCha20_rotate gets inlined cleanly into JossChaCha20_quarter.
	chachaPath := filepath.Join("..", "..", "std", "auth", "chacha20.joss")
	rawChaCha, err := os.ReadFile(chachaPath)
	if err != nil {
		t.Fatalf("read chacha20.joss: %v", err)
	}
	pc := parser.NewParser(parser.NewLexer(string(rawChaCha)))
	astC := pc.ParseProgram()
	if len(pc.Errors()) > 0 {
		t.Fatalf("chacha20.joss parse errors: %v", pc.Errors())
	}
	callerSrc := `public func main(): int { array<int> $k = []; array<int> $n = []; array<int> $in = []; var $out = JossChaCha20::apply($k, $n, 0, $in); return count($out); }`
	pCaller := parser.NewParser(parser.NewLexer(callerSrc))
	astCaller := pCaller.ParseProgram()
	if len(pCaller.Errors()) > 0 {
		t.Fatalf("chacha20 caller parse errors: %v", pCaller.Errors())
	}
	envC := analyzer.NewEnvironment()
	for name, kind := range map[string]typesystem.Kind{
		"__joss_bit_and":       typesystem.Int,
		"__joss_bit_xor":       typesystem.Int,
		"__joss_bit_or":        typesystem.Int,
		"__joss_binary_length": typesystem.Int,
		"__joss_string_size":   typesystem.Int,
		"__joss_view_load":     typesystem.Int,
		"__joss_view_copy":     typesystem.String,
		"strval":               typesystem.String,
		"count":                typesystem.Int,
	} {
		envC.Builtins[name] = analyzer.Callable{Name: name, ReturnType: typesystem.Type{Kind: kind}, Variadic: true}
	}
	// Analyze the actual packed byte path with its embedded memory modules.
	// Only the OS allocation boundary is external to this optimizer fixture.
	osMethods := map[string]analyzer.Callable{}
	for name, n := range map[string]int{"allocRaw": 1, "freeRaw": 1, "copyRaw": 3, "zeroRaw": 2} {
		result := typesystem.Void
		if name == "allocRaw" {
			result = typesystem.Int
		}
		method := analyzer.Callable{Name: name, Owner: "JossOS", Visibility: "public", IsStatic: true, ReturnType: typesystem.Type{Kind: result}}
		for i := 0; i < n; i++ {
			method.Parameters = append(method.Parameters, analyzer.Parameter{Name: fmt.Sprintf("$arg%d", i), Type: typesystem.Type{Kind: typesystem.Int}})
		}
		osMethods[name] = method
	}
	envC.Classes["JossOS"] = analyzer.Class{Name: "JossOS", Visibility: "public", Methods: osMethods}
	units := []analyzer.SourceUnit{
		{Path: "chacha_caller.joss", Program: astCaller},
		{Path: "<std/auth/chacha20.joss>", Program: astC},
	}
	for _, u := range std.GetStdlibUnits() {
		switch u.Path {
		case "<std/mem/buffer.joss>", "<std/mem/byte_view.joss>", "<std/mem/views.joss>":
			units = append(units, u)
		}
	}
	prepC := analyzer.PrepareProgram(units, envC)
	if prepC.HasErrors() {
		t.Fatalf("chacha20.joss analysis errors: %v", prepC.Diagnostics)
	}
	t.Setenv("JOSS_VERIFY_IR_PASSES", "1")
	chachaProg, err := LowerAndVerify(prepC, "chacha20_test", nil)
	if err != nil {
		t.Fatalf("chacha20.joss LowerAndVerify failed: %v", err)
	}
	blockFn := chachaProg.Functions["JossChaCha20_blockInto"]
	if blockFn == nil {
		var keys []string
		for k := range chachaProg.Functions {
			keys = append(keys, k)
		}
		t.Fatalf("missing JossChaCha20_blockInto (have: %v)", keys)
	}
	for _, b := range blockFn.Blocks {
		for _, inst := range b.Instructions {
			if c, ok := inst.(*CallInst); ok && c.Callee == "JossChaCha20_rotate" {
				t.Fatalf("expected JossChaCha20_rotate to be inlined into JossChaCha20_blockInto:\n%s", chachaProg.Dump())
			}
		}
	}
}

func TestPhase3_ComputeJossIRPassVerification(t *testing.T) {
	computePath := filepath.Join("..", "..", "tools", "perfbench", "testdata", "compute.joss")
	raw, err := os.ReadFile(computePath)
	if err != nil {
		t.Fatalf("read compute.joss: %v", err)
	}
	p := parser.NewParser(parser.NewLexer(string(raw)))
	ast := p.ParseProgram()
	if len(p.Errors()) > 0 {
		t.Fatalf("compute.joss parse errors: %v", p.Errors())
	}
	env := analyzer.NewEnvironment()
	for name, kind := range map[string]typesystem.Kind{
		"intval":    typesystem.Int,
		"env":       typesystem.String,
		"microtime": typesystem.Float,
		"strval":    typesystem.String,
		"print":     typesystem.Void,
	} {
		env.Builtins[name] = analyzer.Callable{Name: name, ReturnType: typesystem.Type{Kind: kind}, Variadic: true}
	}
	env.Classes["Memory"] = analyzer.Class{
		Name:       "Memory",
		Visibility: "public",
		Methods: map[string]analyzer.Callable{
			"rss": {Name: "rss", ReturnType: typesystem.Type{Kind: typesystem.Int}, Visibility: "public", IsStatic: true},
		},
	}
	prep := analyzer.PrepareProgram([]analyzer.SourceUnit{{Path: "compute.joss", Program: ast}}, env)
	if prep.HasErrors() {
		t.Fatalf("compute.joss analysis errors: %v", prep.Diagnostics)
	}
	t.Setenv("JOSS_VERIFY_IR_PASSES", "1")
	prog, err := LowerAndVerify(prep, "compute_test", nil)
	if err != nil {
		t.Fatalf("compute.joss LowerAndVerify with JOSS_VERIFY_IR_PASSES=1 failed: %v", err)
	}
	for _, fn := range prog.Functions {
		if blocksContainPhi(fn.Blocks) {
			t.Fatalf("found unlowered PhiInst in @%s after pipeline", fn.Name)
		}
	}
}

func TestPhase3_PluginDispatchStubNeverInlined(t *testing.T) {
	prog := NewProgram("plugin_stub_guard")

	makeStub := func(name string, addDead bool) *Function {
		fn := NewFunction(name, TypeMixed)
		fn.AddParam("plugin", TypeString)
		fn.AddParam("fn", TypeString)
		fn.AddParam("args", TypeMixed)
		fn.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstNull(TypeMixed)})
		if addDead {
			dead := fn.NewBlock("dead1")
			dead.SetTerminator(&ReturnTerminator{Val: NewConstNull(TypeMixed)})
		}
		return fn
	}

	stubs := []struct {
		name    string
		addDead bool
	}{
		{"__joss_host_Plugin_call", true},
		{"Plugin_call", false},
		{"__joss_host_Plugin_stream", true},
		{"__joss_host_Plugin_load", false},
	}
	for _, s := range stubs {
		prog.AddFunction(makeStub(s.name, s.addDead))
	}

	// Positive control: a non-stub leaf with an unreachable dead block is still inlined.
	helper := NewFunction("regular_tiny_leaf", TypeI64)
	hx := helper.AddParam("x", TypeI64)
	hsum := helper.NewTemp(TypeI64, "sum")
	helper.EntryBlock.AddInstruction(&BinaryInst{Op: OpAdd, Dest: hsum, Left: hx, Right: NewConstInt(1, TypeI64)})
	helper.EntryBlock.SetTerminator(&ReturnTerminator{Val: hsum})
	hdead := helper.NewBlock("dead1")
	hdead.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
	prog.AddFunction(helper)

	mainFn := NewFunction("main", TypeI64)
	for _, s := range stubs {
		dst := mainFn.NewTemp(TypeMixed, "res_"+s.name)
		mainFn.EntryBlock.AddInstruction(&CallInst{
			Dest:   dst,
			Callee: s.name,
			Args:   []Value{NewConstString("p"), NewConstString("f"), NewConstNull(TypeMixed)},
		})
	}
	hRes := mainFn.NewTemp(TypeI64, "hres")
	mainFn.EntryBlock.AddInstruction(&CallInst{
		Dest:   hRes,
		Callee: "regular_tiny_leaf",
		Args:   []Value{NewConstInt(41, TypeI64)},
	})
	mainFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: hRes})
	prog.AddFunction(mainFn)

	InlineLeafFunctions(prog)
	assertVerifiedAfter(t, prog)

	seenCalls := map[string]bool{}
	for _, b := range mainFn.Blocks {
		for _, inst := range b.Instructions {
			if c, ok := inst.(*CallInst); ok {
				seenCalls[c.Callee] = true
			}
		}
	}
	for _, s := range stubs {
		if !seenCalls[s.name] {
			t.Fatalf("expected backend-intercepted plugin stub %q call to remain un-inlined", s.name)
		}
	}
	if seenCalls["regular_tiny_leaf"] {
		t.Fatal("expected regular_tiny_leaf (with unreachable dead1 block) to be inlined")
	}
}

func TestPhase3_InlineLeafRejectsLoops(t *testing.T) {
	prog := NewProgram("inline_no_loops")

	// Multi-block leaf with a loop back-edge (hdr -> body -> hdr).
	loopFn := NewFunction("loop_leaf", TypeI64)
	n := loopFn.AddParam("n", TypeI64)
	slot := loopFn.NewTemp(PtrType(TypeI64), "i")
	hdr := loopFn.NewBlock("hdr")
	body := loopFn.NewBlock("body")
	exit := loopFn.NewBlock("exit")
	loopFn.EntryBlock.AddInstruction(&AllocaInst{Dest: slot, AllocType: TypeI64})
	loopFn.EntryBlock.AddInstruction(&StoreInst{Val: NewConstInt(0, TypeI64), Ptr: slot})
	loopFn.EntryBlock.SetTerminator(&JumpTerminator{Target: hdr})
	cur := loopFn.NewTemp(TypeI64, "cur")
	cond := loopFn.NewTemp(TypeBool, "cond")
	hdr.AddInstruction(&LoadInst{Dest: cur, Ptr: slot})
	hdr.AddInstruction(&CompareInst{Dest: cond, Op: OpCmpLt, Left: cur, Right: n})
	hdr.SetTerminator(&BranchTerminator{Cond: cond, TrueBlock: body, FalseBlock: exit})
	next := loopFn.NewTemp(TypeI64, "next")
	body.AddInstruction(&BinaryInst{Dest: next, Op: OpAdd, Left: cur, Right: NewConstInt(1, TypeI64)})
	body.AddInstruction(&StoreInst{Val: next, Ptr: slot})
	body.SetTerminator(&JumpTerminator{Target: hdr})
	exit.SetTerminator(&ReturnTerminator{Val: cur})
	prog.AddFunction(loopFn)

	// Multi-block leaf with a self-loop edge (spin -> spin).
	selfLoop := NewFunction("self_loop_leaf", TypeI64)
	flag := selfLoop.AddParam("flag", TypeBool)
	spin := selfLoop.NewBlock("spin")
	done := selfLoop.NewBlock("done")
	selfLoop.EntryBlock.SetTerminator(&BranchTerminator{Cond: flag, TrueBlock: spin, FalseBlock: done})
	spin.SetTerminator(&BranchTerminator{Cond: flag, TrueBlock: spin, FalseBlock: done})
	done.SetTerminator(&ReturnTerminator{Val: NewConstInt(1, TypeI64)})
	prog.AddFunction(selfLoop)

	mainFn := NewFunction("main", TypeI64)
	r1 := mainFn.NewTemp(TypeI64, "r1")
	r2 := mainFn.NewTemp(TypeI64, "r2")
	sum := mainFn.NewTemp(TypeI64, "sum")
	mainFn.EntryBlock.AddInstruction(&CallInst{Dest: r1, Callee: "loop_leaf", Args: []Value{NewConstInt(3, TypeI64)}})
	mainFn.EntryBlock.AddInstruction(&CallInst{Dest: r2, Callee: "self_loop_leaf", Args: []Value{NewConstBool(false)}})
	mainFn.EntryBlock.AddInstruction(&BinaryInst{Dest: sum, Op: OpAdd, Left: r1, Right: r2})
	mainFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: sum})
	prog.AddFunction(mainFn)

	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("pre-inline verify failed: %v", err)
	}
	InlineLeafFunctions(prog)
	assertVerifiedAfter(t, prog)

	seenCalls := map[string]bool{}
	for _, b := range mainFn.Blocks {
		for _, inst := range b.Instructions {
			if c, ok := inst.(*CallInst); ok {
				seenCalls[c.Callee] = true
			}
		}
	}
	if !seenCalls["loop_leaf"] {
		t.Fatal("expected loop-bearing multi-block leaf loop_leaf NOT to be inlined")
	}
	if !seenCalls["self_loop_leaf"] {
		t.Fatal("expected self-looping leaf self_loop_leaf NOT to be inlined")
	}
}
