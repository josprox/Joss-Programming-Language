package ir

import (
	"fmt"
	"slices"
	"sort"
)

// Mem2Reg promotes non-escaping scalar entry-block allocas into SSA values
// with PhiInst nodes inserted via iterated dominance frontiers.
func Mem2Reg(fn *Function) bool {
	if fn == nil {
		return false
	}
	return mem2regWithCache(fn, LocalOnlySlots(fn))
}

func mem2regWithCache(fn *Function, localOnly map[int]bool) bool {
	if fn == nil || fn.EntryBlock == nil || len(fn.Blocks) < 2 || len(localOnly) == 0 {
		return false
	}

	// Quick pre-check: skip CFG/dominator work if no entry-block scalar slot
	// is actually touched in a non-entry block (ForwardLocalLoads already handled
	// intra-block slots).
	candidateScalar := make(map[int]bool)
	for _, inst := range fn.EntryBlock.Instructions {
		if al, ok := inst.(*AllocaInst); ok && al.Dest != nil && localOnly[al.Dest.ID] && isPureScalarIRType(al.AllocType) {
			candidateScalar[al.Dest.ID] = true
		}
	}
	if len(candidateScalar) == 0 {
		return false
	}
	hasCrossBlock := false
	for _, b := range fn.Blocks {
		if b == nil || b == fn.EntryBlock {
			continue
		}
		for _, inst := range b.Instructions {
			switch i := inst.(type) {
			case *LoadInst:
				if pt, ok := i.Ptr.(*TempValue); ok && candidateScalar[pt.ID] {
					hasCrossBlock = true
				}
			case *StoreInst:
				if pt, ok := i.Ptr.(*TempValue); ok && candidateScalar[pt.ID] {
					hasCrossBlock = true
				}
			}
			if hasCrossBlock {
				break
			}
		}
		if hasCrossBlock {
			break
		}
	}
	if !hasCrossBlock {
		return false
	}

	topBlocks := make(map[*BasicBlock]bool, len(fn.Blocks))
	for _, b := range fn.Blocks {
		if b != nil {
			topBlocks[b] = true
		}
	}

	// Exclude slots touched inside any TryCatchInst region, and abort if a
	// nested try/catch block jumps directly into the enclosing CFG.
	tryTouched := make(map[int]bool)
	tryEscapesToTop := false
	var scanTry func([]*BasicBlock)
	scanTry = func(blocks []*BasicBlock) {
		for _, b := range blocks {
			if b == nil {
				continue
			}
			for _, inst := range b.Instructions {
				switch i := inst.(type) {
				case *TryCatchInst:
					if pt, ok := i.CatchVarPtr.(*TempValue); ok {
						tryTouched[pt.ID] = true
					}
					scanTry(i.TryBlocks)
					scanTry(i.CatchBlocks)
				default:
					for _, op := range inst.Operands() {
						if t, ok := op.(*TempValue); ok {
							tryTouched[t.ID] = true
						}
					}
				}
			}
			if b.Terminator != nil {
				for _, op := range b.Terminator.Operands() {
					if t, ok := op.(*TempValue); ok {
						tryTouched[t.ID] = true
					}
				}
				for _, succ := range b.Successors() {
					if topBlocks[succ] {
						tryEscapesToTop = true
					}
				}
			}
		}
	}
	for _, b := range fn.Blocks {
		if b == nil {
			continue
		}
		for _, inst := range b.Instructions {
			if tc, ok := inst.(*TryCatchInst); ok {
				if pt, ok := tc.CatchVarPtr.(*TempValue); ok {
					tryTouched[pt.ID] = true
				}
				scanTry(tc.TryBlocks)
				scanTry(tc.CatchBlocks)
			}
		}
	}
	if tryEscapesToTop {
		return false
	}

	dom := computeCFGDom(fn)
	if len(dom.rpo) == 0 || len(dom.preds[fn.EntryBlock]) > 0 {
		return false
	}

	type slotInfo struct {
		id        int
		allocType Type
		defBlocks map[*BasicBlock]bool
		hasLoad   bool
		ok        bool
	}
	slots := make(map[int]*slotInfo)
	allocaCount := make(map[int]int)
	for _, inst := range fn.EntryBlock.Instructions {
		al, ok := inst.(*AllocaInst)
		if !ok || al.Dest == nil {
			continue
		}
		id := al.Dest.ID
		allocaCount[id]++
		if !localOnly[id] || tryTouched[id] || !isPureScalarIRType(al.AllocType) {
			continue
		}
		slots[id] = &slotInfo{
			id:        id,
			allocType: al.AllocType,
			defBlocks: make(map[*BasicBlock]bool),
			ok:        true,
		}
	}
	for id, s := range slots {
		if allocaCount[id] != 1 {
			s.ok = false
		}
	}
	if len(slots) == 0 {
		return false
	}

	// Validate all uses across all blocks (including unreachable ones).
	for _, b := range fn.Blocks {
		if b == nil {
			continue
		}
		reachable := dom.rpoIndex[b] > 0
		for _, inst := range b.Instructions {
			switch i := inst.(type) {
			case *AllocaInst:
				if i.Dest != nil && b != fn.EntryBlock {
					if s, ok := slots[i.Dest.ID]; ok {
						s.ok = false
					}
				}
			case *StoreInst:
				if pt, ok := i.Ptr.(*TempValue); ok {
					if s, tracked := slots[pt.ID]; tracked {
						if !reachable || i.Val == nil || !i.Val.Type().Equal(s.allocType) {
							s.ok = false
						} else {
							s.defBlocks[b] = true
						}
					}
				}
			case *LoadInst:
				if pt, ok := i.Ptr.(*TempValue); ok {
					if s, tracked := slots[pt.ID]; tracked {
						if !reachable || i.Dest == nil || !i.Dest.Type().Equal(s.allocType) {
							s.ok = false
						} else {
							s.hasLoad = true
						}
					}
				}
			}
		}
	}

	var activeIDs []int
	for id, s := range slots {
		if s.ok && s.hasLoad && len(s.defBlocks) > 0 {
			activeIDs = append(activeIDs, id)
		} else {
			delete(slots, id)
		}
	}
	if len(activeIDs) == 0 {
		return false
	}
	sort.Ints(activeIDs)

	// Place PhiInst placeholders via iterated dominance frontiers.
	blockPhis := make(map[*BasicBlock][]*PhiInst)
	phiSlot := make(map[*PhiInst]int)
	for _, id := range activeIDs {
		s := slots[id]
		hasPhi := make(map[*BasicBlock]bool)
		var work []*BasicBlock
		for b := range s.defBlocks {
			work = append(work, b)
		}
		// Keep phi insertion order deterministic across runs.
		sort.Slice(work, func(i, j int) bool { return dom.rpoIndex[work[i]] < dom.rpoIndex[work[j]] })
		inWork := make(map[*BasicBlock]bool, len(work))
		for _, b := range work {
			inWork[b] = true
		}
		for len(work) > 0 {
			b := work[0]
			work = work[1:]
			for _, df := range dom.domFrontier[b] {
				if df == fn.EntryBlock || hasPhi[df] {
					continue
				}
				hasPhi[df] = true
				phi := &PhiInst{
					Dest:     fn.NewTemp(s.allocType, "phi"),
					Incoming: make([]PhiIncoming, 0, len(dom.preds[df])),
				}
				blockPhis[df] = append(blockPhis[df], phi)
				phiSlot[phi] = id
				if !inWork[df] {
					inWork[df] = true
					work = append(work, df)
				}
			}
		}
	}

	// Rename over the dominator tree in dry-run mode first so any slot with an
	// uninitialized reachable path is cleanly aborted without mutating the CFG.
	stacks := make(map[int][]Value, len(activeIDs))
	aborted := make(map[int]bool)
	loadRewrite := make(map[*LoadInst]Value)
	loadOrigin := make(map[*LoadInst]*SourceOrigin)
	phiInputs := make(map[*PhiInst]map[*BasicBlock]Value, len(phiSlot))
	for phi := range phiSlot {
		phiInputs[phi] = make(map[*BasicBlock]Value)
	}

	var rename func(*BasicBlock)
	rename = func(b *BasicBlock) {
		pushed := make(map[int]int)
		for _, phi := range blockPhis[b] {
			id := phiSlot[phi]
			stacks[id] = append(stacks[id], phi.Dest)
			pushed[id]++
		}
		for _, inst := range b.Instructions {
			switch i := inst.(type) {
			case *StoreInst:
				if pt, ok := i.Ptr.(*TempValue); ok {
					if _, tracked := slots[pt.ID]; tracked {
						stacks[pt.ID] = append(stacks[pt.ID], i.Val)
						pushed[pt.ID]++
					}
				}
			case *LoadInst:
				if pt, ok := i.Ptr.(*TempValue); ok {
					if _, tracked := slots[pt.ID]; tracked {
						st := stacks[pt.ID]
						if len(st) == 0 {
							aborted[pt.ID] = true
						} else {
							loadRewrite[i] = st[len(st)-1]
							loadOrigin[i] = b.OriginOf(i)
						}
					}
				}
			}
		}
		seenSucc := make(map[*BasicBlock]bool)
		for _, succ := range b.Successors() {
			if succ == nil || dom.rpoIndex[succ] == 0 || seenSucc[succ] {
				continue
			}
			seenSucc[succ] = true
			for _, phi := range blockPhis[succ] {
				id := phiSlot[phi]
				st := stacks[id]
				if len(st) == 0 {
					aborted[id] = true
				} else {
					phiInputs[phi][b] = st[len(st)-1]
				}
			}
		}
		for _, child := range dom.domChildren[b] {
			rename(child)
		}
		for id, count := range pushed {
			st := stacks[id]
			stacks[id] = st[:len(st)-count]
		}
	}
	rename(dom.entry)

	promoted := make(map[int]bool, len(activeIDs))
	for _, id := range activeIDs {
		if !aborted[id] {
			promoted[id] = true
		}
	}
	if len(promoted) == 0 {
		return false
	}

	// Materialize surviving PhiInsts at block entry in deterministic pred order.
	for _, b := range dom.rpo {
		phis := blockPhis[b]
		if len(phis) == 0 {
			continue
		}
		var keptPhis []Instruction
		for _, phi := range phis {
			if !promoted[phiSlot[phi]] {
				continue
			}
			inputs := phiInputs[phi]
			for _, p := range dom.preds[b] {
				phi.Incoming = append(phi.Incoming, PhiIncoming{Block: p, Val: inputs[p]})
			}
			keptPhis = append(keptPhis, phi)
		}
		if len(keptPhis) > 0 {
			b.Instructions = append(keptPhis, b.Instructions...)
		}
	}

	// Rewrite promoted allocas, stores, and loads.
	for _, b := range fn.Blocks {
		if b == nil || len(b.Instructions) == 0 {
			continue
		}
		newInsts := make([]Instruction, 0, len(b.Instructions))
		for _, inst := range b.Instructions {
			switch i := inst.(type) {
			case *AllocaInst:
				if i.Dest != nil && promoted[i.Dest.ID] {
					continue
				}
			case *StoreInst:
				if pt, ok := i.Ptr.(*TempValue); ok && promoted[pt.ID] {
					continue
				}
			case *LoadInst:
				if pt, ok := i.Ptr.(*TempValue); ok && promoted[pt.ID] {
					mv := &MoveInst{Dest: i.Dest, Src: loadRewrite[i]}
					if orig := loadOrigin[i]; orig != nil {
						b.SetOrigin(mv, *orig)
					}
					newInsts = append(newInsts, mv)
					continue
				}
			}
			newInsts = append(newInsts, inst)
		}
		b.Instructions = newInsts
	}

	for id := range promoted {
		delete(localOnly, id)
	}

	simplifyTrivialPhis(fn)
	return true
}

func samePhiValue(a, b Value) bool {
	if a == nil || b == nil {
		return false
	}
	if a == b {
		return true
	}
	switch va := a.(type) {
	case *TempValue:
		vb, ok := b.(*TempValue)
		return ok && va.ID == vb.ID
	case *ParamValue:
		vb, ok := b.(*ParamValue)
		return ok && va.Index == vb.Index
	case *ConstInt:
		vb, ok := b.(*ConstInt)
		return ok && va.Val == vb.Val && va.Type().Equal(vb.Type())
	case *ConstFloat:
		vb, ok := b.(*ConstFloat)
		return ok && va.Val == vb.Val && va.Type().Equal(vb.Type())
	case *ConstBool:
		vb, ok := b.(*ConstBool)
		return ok && va.Val == vb.Val
	default:
		return false
	}
}

// simplifyTrivialPhis folds any PhiInst whose non-self incoming values all
// agree on one value, iterating to a fixpoint without violating leading-phi placement.
func simplifyTrivialPhis(fn *Function) bool {
	if fn == nil {
		return false
	}
	anyChanged := false
	for {
		replacements := make(map[Value]Value)
		var pruneBlocks func([]*BasicBlock)
		pruneBlocks = func(blocks []*BasicBlock) {
			for _, b := range blocks {
				if b == nil || len(b.Instructions) == 0 {
					continue
				}
				phiEnd := 0
				for phiEnd < len(b.Instructions) {
					if _, ok := b.Instructions[phiEnd].(*PhiInst); !ok {
						break
					}
					phiEnd++
				}
				if phiEnd > 0 {
					kept := make([]Instruction, 0, phiEnd)
					removedAny := false
					for idx := 0; idx < phiEnd; idx++ {
						phi := b.Instructions[idx].(*PhiInst)
						var unique Value
						trivial := true
						for _, inc := range phi.Incoming {
							v := inc.Val
							if v == phi.Dest {
								continue
							}
							if unique == nil {
								unique = v
							} else if !samePhiValue(unique, v) {
								trivial = false
								break
							}
						}
						if trivial && unique != nil && phi.Dest.Type().Equal(unique.Type()) {
							replacements[phi.Dest] = unique
							removedAny = true
							continue
						}
						kept = append(kept, phi)
					}
					if removedAny {
						b.Instructions = append(kept, b.Instructions[phiEnd:]...)
					}
				}
				for _, inst := range b.Instructions {
					if tc, ok := inst.(*TryCatchInst); ok {
						pruneBlocks(tc.TryBlocks)
						pruneBlocks(tc.CatchBlocks)
					}
				}
			}
		}
		pruneBlocks(fn.Blocks)
		if len(replacements) == 0 {
			return anyChanged
		}
		anyChanged = true
		resolved := make(map[Value]Value, len(replacements))
		for k, v := range replacements {
			seen := map[Value]bool{k: true}
			cur := v
			for {
				next, exists := replacements[cur]
				if !exists || seen[next] {
					break
				}
				seen[next] = true
				cur = next
			}
			resolved[k] = cur
		}
		var remapBlocks func([]*BasicBlock)
		remapBlocks = func(blocks []*BasicBlock) {
			for _, b := range blocks {
				if b == nil {
					continue
				}
				for _, inst := range b.Instructions {
					if tc, ok := inst.(*TryCatchInst); ok {
						remapBlocks(tc.TryBlocks)
						remapBlocks(tc.CatchBlocks)
						continue
					}
					remapInstructionValues(inst, resolved)
				}
				if b.Terminator != nil {
					remapTerminatorValues(b.Terminator, resolved)
				}
			}
		}
		remapBlocks(fn.Blocks)
	}
}

func blocksContainPhi(blocks []*BasicBlock) bool {
	for _, b := range blocks {
		if b == nil {
			continue
		}
		for _, inst := range b.Instructions {
			if _, ok := inst.(*PhiInst); ok {
				return true
			}
			if tc, ok := inst.(*TryCatchInst); ok {
				if blocksContainPhi(tc.TryBlocks) || blocksContainPhi(tc.CatchBlocks) {
					return true
				}
			}
		}
	}
	return false
}

// LowerPhisOutOfSSA removes all PhiInst nodes from prog using parallel edge
// copies into entry-block slots with critical-edge splitting so downstream
// wire formats and backends see zero unlowered phis while preserving strict
// single-definition SSA dominance required by IRVerifier.
func LowerPhisOutOfSSA(prog *Program) error {
	if prog == nil || len(prog.Functions) == 0 {
		return nil
	}
	names := make([]string, 0, len(prog.Functions))
	for name := range prog.Functions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fn := prog.Functions[name]
		if fn == nil || !blocksContainPhi(fn.Blocks) {
			continue
		}
		if err := lowerFunctionPhis(fn); err != nil {
			return err
		}
	}
	return nil
}

func lowerFunctionPhis(fn *Function) error {
	simplifyTrivialPhis(fn)
	if !blocksContainPhi(fn.Blocks) {
		return nil
	}
	// If EntryBlock itself starts with a PhiInst, prepend a dedicated entry
	// trampoline so newly inserted alloca slots dominate every use.
	if fn.EntryBlock != nil && len(fn.EntryBlock.Instructions) > 0 {
		if _, hasPhi := fn.EntryBlock.Instructions[0].(*PhiInst); hasPhi {
			id := fn.NextBlockID
			fn.NextBlockID++
			pre := NewBasicBlock(id, fmt.Sprintf("phi_entry%d", id))
			pre.SetTerminator(&JumpTerminator{Target: fn.EntryBlock})
			fn.EntryBlock = pre
			fn.Blocks = append([]*BasicBlock{pre}, fn.Blocks...)
		}
	}

	var entryAllocas []Instruction
	updated, err := lowerRegionPhis(fn, fn.Blocks, &entryAllocas)
	if err != nil {
		return err
	}
	fn.Blocks = updated
	if len(entryAllocas) > 0 && fn.EntryBlock != nil {
		fn.EntryBlock.Instructions = append(entryAllocas, fn.EntryBlock.Instructions...)
	}
	return nil
}

type phiEdgeKey struct {
	pred   *BasicBlock
	target *BasicBlock
}

type phiEdgeCopy struct {
	slot *TempValue
	val  Value
}

func lowerRegionPhis(fn *Function, blocks []*BasicBlock, entryAllocas *[]Instruction) ([]*BasicBlock, error) {
	edgeCopies := make(map[phiEdgeKey][]phiEdgeCopy)
	var edges []phiEdgeKey
	seenEdge := make(map[phiEdgeKey]bool)

	for _, b := range blocks {
		if b == nil {
			continue
		}
		for _, inst := range b.Instructions {
			if tc, ok := inst.(*TryCatchInst); ok {
				tryOut, err := lowerRegionPhis(fn, tc.TryBlocks, entryAllocas)
				if err != nil {
					return nil, err
				}
				catchOut, err := lowerRegionPhis(fn, tc.CatchBlocks, entryAllocas)
				if err != nil {
					return nil, err
				}
				tc.TryBlocks = tryOut
				tc.CatchBlocks = catchOut
			}
		}
		phiEnd := 0
		for phiEnd < len(b.Instructions) {
			if _, ok := b.Instructions[phiEnd].(*PhiInst); !ok {
				break
			}
			phiEnd++
		}
		if phiEnd == 0 {
			continue
		}
		loads := make([]Instruction, 0, phiEnd)
		for idx := 0; idx < phiEnd; idx++ {
			phi := b.Instructions[idx].(*PhiInst)
			slot := fn.NewTemp(PtrType(phi.Dest.Type()), "phi_slot")
			*entryAllocas = append(*entryAllocas, &AllocaInst{Dest: slot, AllocType: phi.Dest.Type()})
			ld := &LoadInst{Dest: phi.Dest, Ptr: slot}
			b.CopyOrigin(phi, ld)
			loads = append(loads, ld)
			for _, inc := range phi.Incoming {
				key := phiEdgeKey{pred: inc.Block, target: b}
				if !seenEdge[key] {
					seenEdge[key] = true
					edges = append(edges, key)
				}
				edgeCopies[key] = append(edgeCopies[key], phiEdgeCopy{slot: slot, val: inc.Val})
			}
		}
		b.Instructions = append(loads, b.Instructions[phiEnd:]...)
	}

	if len(edges) == 0 {
		return blocks, nil
	}

	// Emit parallel edge copies (each phi owns a distinct fresh slot and each
	// source value is an SSA value already computed in pred, so stores on the
	// same edge never interfere). Split critical edges whenever pred branches.
	var newTrampolines []*BasicBlock
	afterBlock := make(map[*BasicBlock][]*BasicBlock)
	for _, edge := range edges {
		copies := edgeCopies[edge]
		switch term := edge.pred.Terminator.(type) {
		case *JumpTerminator:
			if term.Target != edge.target {
				return nil, fmt.Errorf("lowerPhisOutOfSSA: edge %s -> %s mismatches jump target in @%s", edge.pred.Label, edge.target.Label, fn.Name)
			}
			for _, cp := range copies {
				edge.pred.AddInstruction(&StoreInst{Val: cp.val, Ptr: cp.slot})
			}
		case *BranchTerminator:
			if term.TrueBlock == edge.target && term.FalseBlock == edge.target {
				for _, cp := range copies {
					edge.pred.AddInstruction(&StoreInst{Val: cp.val, Ptr: cp.slot})
				}
				continue
			}
			if term.TrueBlock != edge.target && term.FalseBlock != edge.target {
				return nil, fmt.Errorf("lowerPhisOutOfSSA: edge %s -> %s mismatches branch targets in @%s", edge.pred.Label, edge.target.Label, fn.Name)
			}
			trampID := fn.NextBlockID
			fn.NextBlockID++
			tramp := NewBasicBlock(trampID, fmt.Sprintf("phi_edge%d", trampID))
			for _, cp := range copies {
				tramp.AddInstruction(&StoreInst{Val: cp.val, Ptr: cp.slot})
			}
			tramp.SetTerminator(&JumpTerminator{Target: edge.target})
			if term.TrueBlock == edge.target {
				term.TrueBlock = tramp
			} else {
				term.FalseBlock = tramp
			}
			newTrampolines = append(newTrampolines, tramp)
			afterBlock[edge.pred] = append(afterBlock[edge.pred], tramp)
		default:
			return nil, fmt.Errorf("lowerPhisOutOfSSA: unsupported terminator %T on edge %s -> %s in @%s", edge.pred.Terminator, edge.pred.Label, edge.target.Label, fn.Name)
		}
	}

	if len(newTrampolines) == 0 {
		return blocks, nil
	}
	// Place trampoline blocks immediately after their predecessor block to keep
	// emission order friendly to the native register allocator.
	out := make([]*BasicBlock, 0, len(blocks)+len(newTrampolines))
	for _, b := range blocks {
		out = append(out, b)
		if extra := afterBlock[b]; len(extra) > 0 {
			out = append(out, extra...)
		}
	}
	return out, nil
}

// removePhiPredecessor strips dead incoming entries referencing removedPred from
// leading PhiInsts in target (or all blocks if target is nil).
func removePhiPredecessor(target *BasicBlock, removedPred *BasicBlock) {
	if target == nil || removedPred == nil {
		return
	}
	for _, inst := range target.Instructions {
		phi, ok := inst.(*PhiInst)
		if !ok {
			return
		}
		phi.Incoming = slices.DeleteFunc(phi.Incoming, func(inc PhiIncoming) bool {
			return inc.Block == removedPred
		})
	}
}

// targetStartsWithPhi reports whether block begins with a PhiInst.
func targetStartsWithPhi(block *BasicBlock) bool {
	if block == nil || len(block.Instructions) == 0 {
		return false
	}
	_, ok := block.Instructions[0].(*PhiInst)
	return ok
}
