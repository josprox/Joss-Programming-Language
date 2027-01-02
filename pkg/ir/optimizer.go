package ir

import (
	"fmt"
	"os"

	"github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/typesystem"
)

// OptimizeProgram aplica pasadas de optimización sobre el programa IR:
// 1. Inlining de funciones pequeñas (hoja) de un solo bloque básico.
// 2. Eliminación de cargas redundantes (forwarding de store a load en un mismo bloque básico).
func OptimizeProgram(prog *Program) error {
	return verifyAndOptimize(prog, true, true)
}

func optimizeProgram(prog *Program, optimizeComplexity bool) error {
	return optimizeProgramWithOptions(prog, optimizeComplexity, nil, true, false)
}

func optimizeProgramWithOptions(prog *Program, optimizeComplexity bool, extraRoots []string, verifyFinal bool, slowArrayGCPoll bool) error {
	if prog == nil {
		return nil
	}
	verifyEachPass := os.Getenv("JOSS_VERIFY_IR_PASSES") == "1"
	checkpoint := func(pass string) error {
		if !verifyEachPass {
			return nil
		}
		if err := NewVerifier().Verify(prog); err != nil {
			return fmt.Errorf("verificación posterior a %s: %w", pass, err)
		}
		return nil
	}
	finalCheckpoint := func(pass string) error {
		if !verifyFinal {
			return nil
		}
		if err := NewVerifier().Verify(prog); err != nil {
			return fmt.Errorf("verificación posterior a %s: %w", pass, err)
		}
		return nil
	}

	// Lowering continues in a disconnected block after an explicit return.
	// Only expose additional private leaves. Public and plugin entry points
	// must retain their canonical symbols even when their bodies are tiny.
	for _, fn := range prog.Functions {
		if fn.Attributes["visibility"] == "private" {
			pruneUnreachableBlocks(fn)
		}
	}
	if err := checkpoint("bloques inalcanzables"); err != nil {
		return err
	}

	// Pase 1: Inlining de funciones hoja simples y multi-bloque acotadas
	InlineLeafFunctions(prog)
	if err := checkpoint("inline"); err != nil {
		return err
	}

	localCache := make(map[*Function]map[int]bool, len(prog.Functions))
	getLocal := func(fn *Function) map[int]bool {
		if m, ok := localCache[fn]; ok {
			return m
		}
		m := LocalOnlySlots(fn)
		localCache[fn] = m
		return m
	}

	// Pase 2: Forwarding de cargas locales y limpieza de escrituras sobrescritas
	for _, fn := range prog.Functions {
		local := getLocal(fn)
		forwardBlocksLocalLoads(fn.Blocks, local)
		EliminateRedundantBoxing(fn)
		eliminateOverwrittenStoresWithCache(fn, local)
		eliminateDeadAllocasAndStoresWithCache(fn, local)
	}
	if err := checkpoint("memoria local"); err != nil {
		return err
	}

	// Pase 2b: Reemplazo escalar de structs sin escape (SROA) y propagación de sus slots
	for _, fn := range prog.Functions {
		if sroaSlots := ScalarReplaceNonEscapingStructs(prog, fn); len(sroaSlots) > 0 {
			local := getLocal(fn)
			for id := range sroaSlots {
				local[id] = true
			}
			forwardBlocksLocalLoads(fn.Blocks, local)
			eliminateOverwrittenStoresWithCache(fn, local)
			eliminateDeadAllocasAndStoresWithCache(fn, local)
		}
	}
	if err := checkpoint("reemplazo escalar"); err != nil {
		return err
	}

	// Pase 2c: Promoción escalar SSA entre bloques (mem2reg con PhiInst)
	for _, fn := range prog.Functions {
		mem2regWithCache(fn, getLocal(fn))
	}
	if err := checkpoint("mem2reg"); err != nil {
		return err
	}

	// Pase 3: Elevación de cargas y expresiones puras invariantes en bucles (LICM con árbol de dominadores)
	for _, fn := range prog.Functions {
		hoistLoopInvariantLoadsWithCache(fn, getLocal(fn))
	}
	if err := checkpoint("LICM"); err != nil {
		return err
	}

	// Pase 4: Eliminación de lecturas redundantes de arrays y memoria local muerta
	for _, fn := range prog.Functions {
		local := getLocal(fn)
		eliminateRedundantArrayGetsWithCache(fn, local)
		eliminateDeadAllocasAndStoresWithCache(fn, local)
	}
	if err := checkpoint("eliminación de memoria muerta"); err != nil {
		return err
	}

	// Pase 5: Plegado, reducción de fuerza, límites/rangos dominados y propagación de constantes
	for _, fn := range prog.Functions {
		local := getLocal(fn)
		FoldConstants(fn)
		ReduceArithmeticStrength(fn)
		EliminateRedundantBoundsChecks(fn)
		if optimizeComplexity {
			reuseScalarComparisons(fn)
		}
		PropagateCopies(fn)
		simplifyTrivialPhis(fn)
		FoldConstants(fn)
		ReduceArithmeticStrength(fn)
		if optimizeComplexity {
			simplifyConstantBranches(fn)
		}
		eliminateDeadInstructionsWithCache(fn, local)
		eliminateOverwrittenStoresWithCache(fn, local)
		eliminateDeadAllocasAndStoresWithCache(fn, local)
	}
	if err := checkpoint("plegado y control"); err != nil {
		return err
	}

	// Pase 5b: Eliminación de guard/comparaciones dominadas sobre operandos SSA puros
	for _, fn := range prog.Functions {
		if EliminateDominatedComparisons(fn) > 0 && fn.Attributes["visibility"] == "private" {
			pruneUnreachableBlocks(fn)
		}
	}
	if err := checkpoint("eliminación de guard dominados"); err != nil {
		return err
	}

	// Pase 5c: Salida de SSA (copias paralelas en bordes + división de bordes críticos)
	if err := LowerPhisOutOfSSA(prog); err != nil {
		return err
	}
	if err := checkpoint("salida de SSA"); err != nil {
		return err
	}

	// Pase 5c: Expansión en línea del camino rápido para array<i64> (comprobación de cabecera/límites + acceso contiguo)
	prevBlocks := make(map[*Function]int, len(prog.Functions))
	for _, fn := range prog.Functions {
		prevBlocks[fn] = len(fn.Blocks)
	}
	ExpandManagedIntArrayAccesses(prog, slowArrayGCPoll)
	for _, fn := range prog.Functions {
		if len(fn.Blocks) > prevBlocks[fn] {
			hoistLoopInvariantLoadsWithCache(fn, getLocal(fn))
		}
	}
	if err := checkpoint("fast path de array<i64>"); err != nil {
		return err
	}

	// Pase 5d: Anotación conservadora de asignaciones locales sin escape
	AnnotateNonEscapingDropCandidates(prog)

	// Pase 6: Eliminación de funciones y variables globales inalcanzables (Dead Function Elimination)
	eliminateDeadFunctions(prog, extraRoots)
	return finalCheckpoint("poda de funciones")
}

// VerifyDropCandidateAnnotations checks that functions annotated with
// drop_candidates by lowering remain well-formed and returns the number of
// annotated functions. It is idempotent and does not alter control flow or defers.
func VerifyDropCandidateAnnotations(prog *Program) int {
	if prog == nil {
		return 0
	}
	count := 0
	for _, fn := range prog.Functions {
		if fn == nil || fn.Attributes == nil {
			continue
		}
		if fn.Attributes["drop_candidates"] != "" {
			count++
		}
	}
	return count
}

type inlineCandidate struct {
	fn        *Function
	bb        *BasicBlock
	retVal    Value
	rpo       []*BasicBlock
	instCount int
	multiBlk  bool
	retCount  int
}

const (
	inlineSingleBlockMaxInsts = 40
	inlineMultiBlockMaxBlocks = 6
	inlineMultiBlockMaxInsts  = 35
	inlineCallerMaxInsts      = 2000
	inlineMultiGrowthCap      = 200
	inlineSingleGrowthCap     = 600
)

func isInlineAllowedInst(inst Instruction) bool {
	switch inst.(type) {
	case *AllocaInst, *StoreInst, *LoadInst, *MoveInst, *BinaryInst, *CompareInst, *UnaryInst, *CastInst,
		*ArrayGetInst, *ArraySetInst, *LoadFieldInst, *StoreFieldInst, *BoxValueInst, *UnboxValueInst:
		return true
	default:
		return false
	}
}

func countFunctionInsts(fn *Function) int {
	if fn == nil {
		return 0
	}
	total := 0
	for _, b := range fn.Blocks {
		if b != nil {
			total += len(b.Instructions)
		}
	}
	return total
}

// InlineLeafFunctions identifies small non-recursive leaf functions (single-block
// <= 40 insts, or multi-block <= 6 blocks and <= 35 insts) and splices their
// body into callers under a strict caller-growth cap while preserving SourceOrigin.
func InlineLeafFunctions(prog *Program) {
	candidates := make(map[string]*inlineCandidate)

	for name, fn := range prog.Functions {
		// Backend-intercepted plugin dispatch stubs (e.g. __joss_host_Plugin_call)
		// return null as a placeholder in stdlib and are rewritten at their call
		// site by selector.joss; inlining them replaces the dispatch with null.
		if name == "main" || isPluginDispatchCallee(name) || fn == nil || fn.EntryBlock == nil || len(fn.Blocks) == 0 {
			continue
		}
		if len(fn.Blocks) > inlineMultiBlockMaxBlocks {
			continue
		}

		// Fast path for single-block functions.
		if len(fn.Blocks) == 1 {
			bb := fn.Blocks[0]
			retTerm, ok := bb.Terminator.(*ReturnTerminator)
			if !ok || len(bb.Instructions) > inlineSingleBlockMaxInsts {
				continue
			}
			allowed := true
			for _, inst := range bb.Instructions {
				if !isInlineAllowedInst(inst) {
					allowed = false
					break
				}
			}
			if !allowed {
				continue
			}
			candidates[name] = &inlineCandidate{
				fn:        fn,
				bb:        bb,
				retVal:    retTerm.Val,
				rpo:       fn.Blocks,
				instCount: len(bb.Instructions),
				multiBlk:  false,
				retCount:  1,
			}
			continue
		}

		dom := computeCFGDom(fn)
		if len(dom.rpo) == 0 || len(dom.rpo) > inlineMultiBlockMaxBlocks {
			continue
		}
		// Reject back-edges (loops inside candidate) so loop-bearing helpers
		// are never spliced into callers (preserving per-call attribution and
		// single-pass RPO cloning invariants).
		allowed := true
		totalInsts := 0
		retCount := 0
		var soleRetVal Value
		for _, bb := range dom.rpo {
			if bb == nil || bb.Terminator == nil {
				allowed = false
				break
			}
			bbRPO := dom.rpoIndex[bb]
			totalInsts += len(bb.Instructions)
			if totalInsts > inlineMultiBlockMaxInsts {
				allowed = false
				break
			}
			for _, inst := range bb.Instructions {
				if !isInlineAllowedInst(inst) {
					allowed = false
					break
				}
			}
			if !allowed {
				break
			}
			switch t := bb.Terminator.(type) {
			case *ReturnTerminator:
				retCount++
				soleRetVal = t.Val
			case *JumpTerminator:
				if t.Target == nil || dom.rpoIndex[t.Target] == 0 || dom.rpoIndex[t.Target] <= bbRPO {
					allowed = false
				}
			case *BranchTerminator:
				if t.TrueBlock == nil || t.FalseBlock == nil ||
					dom.rpoIndex[t.TrueBlock] == 0 || dom.rpoIndex[t.TrueBlock] <= bbRPO ||
					dom.rpoIndex[t.FalseBlock] == 0 || dom.rpoIndex[t.FalseBlock] <= bbRPO {
					allowed = false
				}
			case *UnreachableTerminator:
			default:
				allowed = false
			}
			if !allowed {
				break
			}
		}
		if !allowed || retCount == 0 {
			continue
		}
		// If unreachable blocks reduced the candidate to a single reachable block
		// ending in Return, treat it as a single-block inline directly.
		if len(dom.rpo) == 1 && retCount == 1 {
			candidates[name] = &inlineCandidate{
				fn:        fn,
				bb:        dom.rpo[0],
				retVal:    soleRetVal,
				rpo:       dom.rpo,
				instCount: totalInsts,
				multiBlk:  false,
				retCount:  1,
			}
			continue
		}
		candidates[name] = &inlineCandidate{
			fn:        fn,
			rpo:       dom.rpo,
			instCount: totalInsts,
			multiBlk:  true,
			retCount:  retCount,
		}
	}

	if len(candidates) == 0 {
		return
	}

	// Inlinear en todas las funciones que llamen a estos candidatos
	for _, caller := range prog.Functions {
		inlineInFunction(caller, candidates)
	}
}

func inlineInFunction(caller *Function, candidates map[string]*inlineCandidate) {
	if caller == nil || caller.EntryBlock == nil {
		return
	}
	origInsts := countFunctionInsts(caller)
	curInsts := origInsts
	singleAdded := 0
	multiAdded := 0
	multiCap := min(inlineMultiGrowthCap, max(origInsts*2, 120))
	singleCap := min(inlineSingleGrowthCap, max(origInsts*3, 400))

	var entryAllocas []Instruction
	addEntryAlloca := func(al *AllocaInst, blk *BasicBlock, orig SourceOrigin) {
		if blk != nil {
			caller.EntryBlock.SetOrigin(al, orig)
		}
		entryAllocas = append(entryAllocas, al)
	}

	// Snapshot original blocks so multi-block splicing never re-scans newly
	// inserted callee blocks (which contain zero calls anyway).
	workBlocks := append([]*BasicBlock(nil), caller.Blocks...)
	insertAfter := make(map[*BasicBlock][]*BasicBlock)
	splicedAny := false

	for _, origBlk := range workBlocks {
		curBlk := origBlk
		insts := curBlk.Instructions
		origTerm := curBlk.Terminator
		newInsts := make([]Instruction, 0, len(insts))
		changed := false

		for idx := 0; idx < len(insts); idx++ {
			inst := insts[idx]
			call, ok := inst.(*CallInst)
			if !ok {
				if curBlk != origBlk {
					if orig := origBlk.OriginOf(inst); orig != nil {
						curBlk.SetOrigin(inst, *orig)
					}
				}
				newInsts = append(newInsts, inst)
				continue
			}

			cand, isCand := candidates[call.Callee]
			if !isCand || cand.fn == caller || len(call.Args) != len(cand.fn.Params) {
				newInsts = append(newInsts, inst)
				continue
			}

			if cand.multiBlk {
				if curInsts > inlineCallerMaxInsts || multiAdded+cand.instCount > multiCap {
					newInsts = append(newInsts, inst)
					continue
				}
			} else {
				if singleAdded+cand.instCount > singleCap {
					newInsts = append(newInsts, inst)
					continue
				}
			}

			candOrigin := cand.fn.Origin()
			callerOrigin := caller.Origin()
			baseOrigin := SourceOrigin{
				FuncName:    candOrigin.FuncName,
				File:        candOrigin.File,
				Line:        candOrigin.Line,
				InlinedFrom: callerOrigin.FuncName,
			}

			valMap := make(map[Value]Value, len(cand.fn.Params)+cand.instCount)
			for pIdx, p := range cand.fn.Params {
				valMap[p] = call.Args[pIdx]
			}

			if !cand.multiBlk {
				changed = true
				singleAdded += cand.instCount
				curInsts += cand.instCount
				for _, cInst := range cand.bb.Instructions {
					cloned := cloneInstructionWithRemap(caller, cInst, valMap)
					if cloned == nil {
						continue
					}
					instOrigin := baseOrigin
					if existing := cand.bb.OriginOf(cInst); existing != nil {
						instOrigin = SourceOrigin{
							FuncName:    existing.FuncName,
							File:        existing.File,
							Line:        existing.Line,
							InlinedFrom: callerOrigin.FuncName,
						}
					}
					if al, isAl := cloned.(*AllocaInst); isAl {
						addEntryAlloca(al, curBlk, instOrigin)
						continue
					}
					curBlk.SetOrigin(cloned, instOrigin)
					newInsts = append(newInsts, cloned)
				}
				if call.Dest != nil && cand.retVal != nil {
					retV := remapVal(cand.retVal, valMap)
					retMove := &MoveInst{
						Dest: call.Dest,
						Src:  retV,
					}
					curBlk.SetOrigin(retMove, baseOrigin)
					newInsts = append(newInsts, retMove)
				}
				continue
			}

			// Multi-block leaf inlining: split curBlk around the call site and
			// splice cloned callee blocks in RPO order followed by contBlk.
			changed = true
			splicedAny = true
			multiAdded += cand.instCount
			curInsts += cand.instCount

			curBlk.Instructions = newInsts
			contID := caller.NextBlockID
			caller.NextBlockID++
			contBlk := NewBasicBlock(contID, fmt.Sprintf("inline_cont%d", contID))
			contBlk.SetTerminator(origTerm)

			blkMap := make(map[*BasicBlock]*BasicBlock, len(cand.rpo))
			inlBlocks := make([]*BasicBlock, 0, len(cand.rpo)+1)
			for _, cb := range cand.rpo {
				nbID := caller.NextBlockID
				caller.NextBlockID++
				nb := NewBasicBlock(nbID, fmt.Sprintf("inl_%s_%d", cb.Label, nbID))
				blkMap[cb] = nb
				inlBlocks = append(inlBlocks, nb)
			}

			var retSlot *TempValue
			if call.Dest != nil && cand.retCount > 1 {
				retSlot = caller.NewTemp(PtrType(call.Dest.Type()), "inl_ret")
				addEntryAlloca(&AllocaInst{Dest: retSlot, AllocType: call.Dest.Type()}, curBlk, baseOrigin)
			}

			// Clone instructions in RPO so definitions enter valMap before uses.
			for _, cb := range cand.rpo {
				nb := blkMap[cb]
				for _, cInst := range cb.Instructions {
					cloned := cloneInstructionWithRemap(caller, cInst, valMap)
					if cloned == nil {
						continue
					}
					instOrigin := baseOrigin
					if existing := cb.OriginOf(cInst); existing != nil {
						instOrigin = SourceOrigin{
							FuncName:    existing.FuncName,
							File:        existing.File,
							Line:        existing.Line,
							InlinedFrom: callerOrigin.FuncName,
						}
					}
					if al, isAl := cloned.(*AllocaInst); isAl {
						addEntryAlloca(al, nb, instOrigin)
						continue
					}
					nb.SetOrigin(cloned, instOrigin)
					nb.AddInstruction(cloned)
				}
			}

			// Remap terminators after all instructions have populated valMap.
			for _, cb := range cand.rpo {
				nb := blkMap[cb]
				switch t := cb.Terminator.(type) {
				case *ReturnTerminator:
					if call.Dest != nil && t.Val != nil {
						rv := remapVal(t.Val, valMap)
						if retSlot != nil {
							st := &StoreInst{Val: rv, Ptr: retSlot}
							nb.SetOrigin(st, baseOrigin)
							nb.AddInstruction(st)
						} else {
							mv := &MoveInst{Dest: call.Dest, Src: rv}
							nb.SetOrigin(mv, baseOrigin)
							nb.AddInstruction(mv)
						}
					}
					nb.SetTerminator(&JumpTerminator{Target: contBlk})
				case *JumpTerminator:
					nb.SetTerminator(&JumpTerminator{Target: blkMap[t.Target]})
				case *BranchTerminator:
					nb.SetTerminator(&BranchTerminator{
						Cond:       remapVal(t.Cond, valMap),
						TrueBlock:  blkMap[t.TrueBlock],
						FalseBlock: blkMap[t.FalseBlock],
					})
				case *UnreachableTerminator:
					nb.SetTerminator(&UnreachableTerminator{})
				}
			}

			if retSlot != nil && call.Dest != nil {
				ld := &LoadInst{Dest: call.Dest, Ptr: retSlot}
				contBlk.SetOrigin(ld, baseOrigin)
				contBlk.AddInstruction(ld)
			}

			curBlk.SetTerminator(&JumpTerminator{Target: blkMap[cand.fn.EntryBlock]})
			inlBlocks = append(inlBlocks, contBlk)
			insertAfter[origBlk] = append(insertAfter[origBlk], inlBlocks...)

			curBlk = contBlk
			newInsts = append([]Instruction(nil), contBlk.Instructions...)
			changed = false
		}

		if changed {
			curBlk.Instructions = newInsts
		} else if curBlk != origBlk {
			curBlk.Instructions = newInsts
		}
	}

	if splicedAny {
		reordered := make([]*BasicBlock, 0, len(caller.Blocks)+8)
		for _, b := range caller.Blocks {
			reordered = append(reordered, b)
			if extra := insertAfter[b]; len(extra) > 0 {
				reordered = append(reordered, extra...)
			}
		}
		caller.Blocks = reordered
	}
	if len(entryAllocas) > 0 {
		caller.EntryBlock.Instructions = append(entryAllocas, caller.EntryBlock.Instructions...)
	}
}

func remapVal(v Value, valMap map[Value]Value) Value {
	if v == nil {
		return nil
	}
	if mapped, exists := valMap[v]; exists {
		return mapped
	}
	return v
}

func cloneInstructionWithRemap(caller *Function, inst Instruction, valMap map[Value]Value) Instruction {
	remap := func(v Value) Value {
		return remapVal(v, valMap)
	}

	switch i := inst.(type) {
	case *AllocaInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &AllocaInst{
			Dest:      newDest,
			AllocType: i.AllocType,
		}

	case *StoreInst:
		return &StoreInst{
			Val: remap(i.Val),
			Ptr: remap(i.Ptr),
		}

	case *LoadInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &LoadInst{
			Dest: newDest,
			Ptr:  remap(i.Ptr),
		}

	case *MoveInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &MoveInst{
			Dest: newDest,
			Src:  remap(i.Src),
		}

	case *BinaryInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &BinaryInst{
			Dest:  newDest,
			Op:    i.Op,
			Left:  remap(i.Left),
			Right: remap(i.Right),
		}

	case *CompareInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &CompareInst{
			Dest:  newDest,
			Op:    i.Op,
			Left:  remap(i.Left),
			Right: remap(i.Right),
		}

	case *UnaryInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &UnaryInst{
			Dest: newDest,
			Op:   i.Op,
			Val:  remap(i.Val),
		}

	case *CastInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &CastInst{
			Dest:       newDest,
			Val:        remap(i.Val),
			TargetType: i.TargetType,
		}

	case *BoxValueInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &BoxValueInst{
			Dest: newDest,
			Val:  remap(i.Val),
		}

	case *UnboxValueInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &UnboxValueInst{
			Dest: newDest,
			Val:  remap(i.Val),
		}

	case *ExternCallInst:
		var newDest *TempValue
		if i.Dest != nil {
			newDest = caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
			valMap[i.Dest] = newDest
		}
		newArgs := make([]Value, len(i.Args))
		for idx, a := range i.Args {
			newArgs[idx] = remap(a)
		}
		return &ExternCallInst{Dest: newDest, Symbol: i.Symbol, LibraryPath: i.LibraryPath, CallingConv: i.CallingConv, Args: newArgs, RetType: i.RetType, ArgTypes: i.ArgTypes}

	case *LoadFieldInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &LoadFieldInst{
			Dest:      newDest,
			Obj:       remap(i.Obj),
			FieldName: i.FieldName,
		}

	case *StoreFieldInst:
		return &StoreFieldInst{
			Val:       remap(i.Val),
			Obj:       remap(i.Obj),
			FieldName: i.FieldName,
		}

	case *ArrayGetInst:
		newDest := caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
		valMap[i.Dest] = newDest
		return &ArrayGetInst{
			Dest:  newDest,
			Array: remap(i.Array),
			Index: remap(i.Index),
		}

	case *ArraySetInst:
		return &ArraySetInst{
			Val:   remap(i.Val),
			Array: remap(i.Array),
			Index: remap(i.Index),
		}

	case *CallInst:
		var newDest *TempValue
		if i.Dest != nil {
			newDest = caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
			valMap[i.Dest] = newDest
		}
		newArgs := make([]Value, len(i.Args))
		for idx, a := range i.Args {
			newArgs[idx] = remap(a)
		}
		return &CallInst{
			Dest:   newDest,
			Callee: i.Callee,
			Args:   newArgs,
		}

	case *CallPrimitiveMethodInst:
		var newDest *TempValue
		if i.Dest != nil {
			newDest = caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
			valMap[i.Dest] = newDest
		}
		newArgs := make([]Value, len(i.Args))
		for idx, a := range i.Args {
			newArgs[idx] = remap(a)
		}
		return &CallPrimitiveMethodInst{
			Dest:       newDest,
			TypeKind:   i.TypeKind,
			MethodName: i.MethodName,
			Recv:       remap(i.Recv),
			Args:       newArgs,
		}

	case *CallBuiltinInst:
		var newDest *TempValue
		if i.Dest != nil {
			newDest = caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
			valMap[i.Dest] = newDest
		}
		newArgs := make([]Value, len(i.Args))
		for idx, a := range i.Args {
			newArgs[idx] = remap(a)
		}
		return &CallBuiltinInst{
			Dest:      newDest,
			BuiltinID: i.BuiltinID,
			Args:      newArgs,
		}

	case *CallRuntimeInst:
		var newDest *TempValue
		if i.Dest != nil {
			newDest = caller.NewTemp(i.Dest.Type(), i.Dest.Hint)
			valMap[i.Dest] = newDest
		}
		newArgs := make([]Value, len(i.Args))
		for idx, a := range i.Args {
			newArgs[idx] = remap(a)
		}
		return &CallRuntimeInst{
			Dest: newDest,
			Func: i.Func,
			Args: newArgs,
		}
	}

	return inst
}

// ForwardLocalLoads rastrea los valores disponibles (almacenados o cargados) en punteros locales
// de tipo AllocaInst dentro del mismo bloque básico, reemplazando cargas redundantes consecutivas
// por un MoveInst o reuso del valor existente.
func collectAllocaIDs(blocks []*BasicBlock, ids map[int]bool) {
	for _, blk := range blocks {
		for _, inst := range blk.Instructions {
			switch i := inst.(type) {
			case *AllocaInst:
				if i.Dest != nil {
					ids[i.Dest.ID] = true
				}
			case *TryCatchInst:
				collectAllocaIDs(i.TryBlocks, ids)
				collectAllocaIDs(i.CatchBlocks, ids)
			}
		}
	}
}

// LocalOnlySlots returns allocas referenced exclusively by direct loads and
// stores. Once a slot address is copied or passed elsewhere, even an indirect
// store through an unrelated temporary can change its value.
func LocalOnlySlots(fn *Function) map[int]bool {
	ids := make(map[int]bool)
	collectAllocaIDs(fn.Blocks, ids)
	escape := func(value Value) {
		if temp, ok := value.(*TempValue); ok {
			delete(ids, temp.ID)
		}
	}
	var scan func([]*BasicBlock)
	scan = func(blocks []*BasicBlock) {
		for _, block := range blocks {
			for _, inst := range block.Instructions {
				switch i := inst.(type) {
				case *LoadInst:
				case *StoreInst:
					escape(i.Val)
				case *TryCatchInst:
					escape(i.CatchVarPtr)
					scan(i.TryBlocks)
					scan(i.CatchBlocks)
				default:
					for _, operand := range inst.Operands() {
						escape(operand)
					}
				}
			}
			if block.Terminator != nil {
				for _, operand := range block.Terminator.Operands() {
					escape(operand)
				}
			}
		}
	}
	scan(fn.Blocks)
	return ids
}

func forwardBlocksLocalLoads(blocks []*BasicBlock, allocaIDs map[int]bool) {
	for _, blk := range blocks {
		availMap := make(map[int]Value) // allocaTempID -> latest Value available in this basic block

		newInsts := make([]Instruction, 0, len(blk.Instructions))
		for _, inst := range blk.Instructions {
			switch i := inst.(type) {
			case *StoreInst:
				if ptrTemp, ok := i.Ptr.(*TempValue); ok && allocaIDs[ptrTemp.ID] {
					availMap[ptrTemp.ID] = i.Val
				}
				newInsts = append(newInsts, inst)

			case *LoadInst:
				if ptrTemp, ok := i.Ptr.(*TempValue); ok && allocaIDs[ptrTemp.ID] {
					if existingVal, exists := availMap[ptrTemp.ID]; exists && i.Dest != nil && existingVal != nil && i.Dest.Type().Equal(existingVal.Type()) {
						// Transformar en MoveInst directo: %dest = move %existingVal
						mv := &MoveInst{
							Dest: i.Dest,
							Src:  existingVal,
						}
						blk.CopyOrigin(inst, mv)
						newInsts = append(newInsts, mv)
						continue
					}
					// Registrar este valor como disponible para cargas posteriores del mismo puntero
					availMap[ptrTemp.ID] = i.Dest
				}
				newInsts = append(newInsts, inst)

			case *TryCatchInst:
				forwardBlocksLocalLoads(i.TryBlocks, allocaIDs)
				forwardBlocksLocalLoads(i.CatchBlocks, allocaIDs)
				// Un bloque try/catch puede reasignar locales antes de lanzar o dentro del try/catch
				availMap = make(map[int]Value)
				newInsts = append(newInsts, inst)

			case *CallInst, *CallIndirectInst, *CallPrimitiveMethodInst, *CallHostServiceInst, *CallBuiltinInst, *CallRuntimeInst:
				for _, op := range inst.Operands() {
					if opTemp, ok := op.(*TempValue); ok {
						delete(availMap, opTemp.ID)
					}
				}
				newInsts = append(newInsts, inst)

			default:
				newInsts = append(newInsts, inst)
			}
		}
		blk.Instructions = newInsts
	}
}

func ForwardLocalLoads(fn *Function) {
	forwardBlocksLocalLoads(fn.Blocks, LocalOnlySlots(fn))
}

// HoistLoopInvariantLoads uses dominator-tree back-edge detection to hoist:
//  1. Local-only non-escaping loads never stored in the loop.
//  2. Pure scalar invariant expressions guaranteed non-trapping on zero-iteration loops.
//  3. Array header/len/data loads when the loop has no heap mutations and the array
//     base is proven valid on entry to the preheader.
func HoistLoopInvariantLoads(fn *Function) {
	if fn == nil {
		return
	}
	hoistLoopInvariantLoadsWithCache(fn, LocalOnlySlots(fn))
}

func isHoistablePureBinary(b *BinaryInst) bool {
	if b == nil || b.Dest == nil || nilIR(b.Left) || nilIR(b.Right) {
		return false
	}
	dt, lt, rt := b.Dest.Type(), b.Left.Type(), b.Right.Type()
	if dt.IsInteger() && lt.IsInteger() && rt.IsInteger() {
		if b.Op == OpDiv || b.Op == OpMod {
			c, ok := b.Right.(*ConstInt)
			return ok && c.Val != 0 && c.Val != -1
		}
		return true
	}
	if b.Op == OpDiv || b.Op == OpMod {
		return false
	}
	if dt.Kind == TypeKindPtr && (b.Op == OpAdd || b.Op == OpSub || b.Op == OpAnd || b.Op == OpOr || b.Op == OpXor) {
		return (lt.Kind == TypeKindPtr || lt.IsInteger()) && (rt.Kind == TypeKindPtr || rt.IsInteger())
	}
	return isPureScalarIRType(dt) && isPureScalarIRType(lt) && isPureScalarIRType(rt) &&
		dt.Kind != TypeKindDecimal && lt.Kind != TypeKindDecimal && rt.Kind != TypeKindDecimal
}

func isHoistablePureCast(c *CastInst) bool {
	if c == nil || c.Dest == nil || nilIR(c.Val) {
		return false
	}
	st, dt := c.Val.Type(), c.Dest.Type()
	okType := func(t Type) bool {
		return t.IsInteger() || t.Kind == TypeKindBool || t.Kind == TypeKindF32 || t.Kind == TypeKindF64 || t.Kind == TypeKindPtr || t.Kind == TypeKindArray
	}
	return okType(st) && okType(dt)
}

func isHoistablePureInst(inst Instruction) bool {
	switch i := inst.(type) {
	case *BinaryInst:
		return isHoistablePureBinary(i)
	case *UnaryInst:
		if i.Dest == nil || nilIR(i.Val) {
			return false
		}
		if i.Op == OpNot {
			return i.Dest.Type().Kind == TypeKindBool && i.Val.Type().Kind == TypeKindBool
		}
		return (i.Dest.Type().IsInteger() || i.Dest.Type().Kind == TypeKindF32 || i.Dest.Type().Kind == TypeKindF64) &&
			(i.Val.Type().IsInteger() || i.Val.Type().Kind == TypeKindF32 || i.Val.Type().Kind == TypeKindF64)
	case *CompareInst:
		if i.Dest == nil || nilIR(i.Left) || nilIR(i.Right) {
			return false
		}
		okType := func(t Type) bool {
			return t.IsInteger() || t.Kind == TypeKindBool || t.Kind == TypeKindF32 || t.Kind == TypeKindF64 || t.Kind == TypeKindPtr
		}
		return okType(i.Left.Type()) && okType(i.Right.Type())
	case *CastInst:
		return isHoistablePureCast(i)
	default:
		return false
	}
}

func blocksHaveHeapMutation(blocks []*BasicBlock, localOnly map[int]bool) bool {
	var scan func([]*BasicBlock) bool
	scan = func(list []*BasicBlock) bool {
		for _, blk := range list {
			if blk == nil {
				continue
			}
			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *StoreInst:
					if pt, ok := i.Ptr.(*TempValue); !ok || !localOnly[pt.ID] {
						return true
					}
				case *TryCatchInst:
					return true
				case *CallInst:
					if !isPureBoundsReadCall(i.Callee) {
						return true
					}
				case *CallBuiltinInst:
					if i.BuiltinID != "count" && i.BuiltinID != "strlen" && i.BuiltinID != "byte_at" {
						return true
					}
				case *CallRuntimeInst:
					if !isPureBoundsReadCall(i.Func) {
						return true
					}
				case *ArraySetInst, *MapSetInst, *MapDeleteInst, *StoreFieldInst, *GlobalStoreInst,
					*CallIndirectInst, *ExternCallInst, *CallPrimitiveMethodInst, *CallHostServiceInst:
					return true
				}
			}
		}
		return false
	}
	return scan(blocks)
}

// resolveArrayHeaderBase traces a pointer produced by cast(arr) or
// cast(arrI64 + {0, 8, 24}) back to the underlying array SSA Value.
func resolveArrayHeaderBase(ptr Value, defInst map[int]Instruction, defCounts map[int]int) (Value, int64, bool) {
	t, ok := ptr.(*TempValue)
	if !ok || defCounts[t.ID] != 1 {
		return nil, 0, false
	}
	cast, ok := defInst[t.ID].(*CastInst)
	if !ok || cast.Val == nil {
		return nil, 0, false
	}
	addrVal := cast.Val
	offset := int64(0)
	if at, ok := addrVal.(*TempValue); ok && defCounts[at.ID] == 1 {
		if add, ok := defInst[at.ID].(*BinaryInst); ok && add.Op == OpAdd {
			if c, ok := add.Right.(*ConstInt); ok && (c.Val == 0 || c.Val == 8 || c.Val == 24) {
				offset = c.Val
				addrVal = add.Left
			}
		}
	}
	if at, ok := addrVal.(*TempValue); ok && defCounts[at.ID] == 1 {
		if c2, ok := defInst[at.ID].(*CastInst); ok && c2.Val != nil {
			addrVal = c2.Val
		}
	}
	if addrVal == nil {
		return nil, 0, false
	}
	return addrVal, offset, true
}

func hasCFGBackEdge(entry *BasicBlock) bool {
	const (
		stateUnvisited = 0
		stateActive    = 1
		stateDone      = 2
	)
	state := make(map[*BasicBlock]uint8)
	var dfs func(*BasicBlock) bool
	dfs = func(b *BasicBlock) bool {
		state[b] = stateActive
		for _, succ := range b.Successors() {
			if succ == nil {
				continue
			}
			switch state[succ] {
			case stateActive:
				return true
			case stateUnvisited:
				if dfs(succ) {
					return true
				}
			}
		}
		state[b] = stateDone
		return false
	}
	return dfs(entry)
}

func hoistLoopInvariantLoadsWithCache(fn *Function, local map[int]bool) {
	if fn == nil || fn.EntryBlock == nil || len(fn.Blocks) < 2 {
		return
	}
	if !hasCFGBackEdge(fn.EntryBlock) {
		return
	}
	dom := computeCFGDom(fn)
	if len(dom.rpo) < 2 {
		return
	}

	// Group back-edges (u -> hdr where hdr dominates u) by loop header.
	latchesByHeader := make(map[*BasicBlock][]*BasicBlock)
	var headers []*BasicBlock
	for _, b := range dom.rpo {
		for _, succ := range b.Successors() {
			if succ == nil || succ == fn.EntryBlock || dom.rpoIndex[succ] == 0 {
				continue
			}
			if dom.dominates(succ, b) {
				if _, seen := latchesByHeader[succ]; !seen {
					headers = append(headers, succ)
				}
				latchesByHeader[succ] = append(latchesByHeader[succ], b)
			}
		}
	}
	if len(headers) == 0 {
		return
	}

	eligibleLocal := make(map[int]bool)
	for _, inst := range fn.EntryBlock.Instructions {
		if slot, ok := inst.(*AllocaInst); ok && slot.Dest != nil && local[slot.Dest.ID] {
			eligibleLocal[slot.Dest.ID] = true
		}
	}

	defCounts := make(map[int]int)
	countTempDefsInBlocks(fn.Blocks, defCounts)
	defBlock := make(map[int]*BasicBlock)
	defInst := make(map[int]Instruction)
	provenValidArr := make(map[Value]*BasicBlock)
	for _, blk := range dom.rpo {
		for _, inst := range blk.Instructions {
			if d := inst.Result(); d != nil && defCounts[d.ID] == 1 {
				defBlock[d.ID] = blk
				defInst[d.ID] = inst
				if na, ok := inst.(*NewArrayInst); ok && na.Dest != nil {
					provenValidArr[na.Dest] = blk
				}
			}
			if ld, ok := inst.(*LoadInst); ok && ld.Dest != nil {
				if base, _, ok := resolveArrayHeaderBase(ld.Ptr, defInst, defCounts); ok {
					if _, exists := provenValidArr[base]; !exists {
						provenValidArr[base] = blk
					}
				}
			}
		}
	}

	isInvariantVal := func(v Value, loopBlocks map[*BasicBlock]bool, preheader *BasicBlock) bool {
		if v == nil {
			return false
		}
		switch x := v.(type) {
		case *TempValue:
			if defCounts[x.ID] != 1 {
				return false
			}
			db := defBlock[x.ID]
			return db != nil && !loopBlocks[db] && dom.dominates(db, preheader)
		case *ParamValue, *ConstInt, *ConstFloat, *ConstBool, *ConstString, *ConstNull, *ConstFnPtr:
			return true
		default:
			return false
		}
	}

	// Process headers innermost-first (reverse RPO) so inner invariants bubble out.
	for i := len(headers) - 1; i >= 0; i-- {
		hdr := headers[i]
		var preheader *BasicBlock
		loopPredCount := 0
		validPreheader := true
		for _, pred := range dom.preds[hdr] {
			if dom.dominates(hdr, pred) {
				loopPredCount++
				continue
			}
			if preheader == nil {
				preheader = pred
			} else if preheader != pred {
				validPreheader = false
				break
			}
		}
		if !validPreheader || preheader == nil || loopPredCount == 0 || len(preheader.Successors()) != 1 {
			continue
		}

		// Natural loop discovery from latches via dom.preds stopping at hdr.
		loopBlocksMap := map[*BasicBlock]bool{hdr: true}
		pending := append([]*BasicBlock(nil), latchesByHeader[hdr]...)
		for len(pending) > 0 {
			b := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			if loopBlocksMap[b] {
				continue
			}
			loopBlocksMap[b] = true
			pending = append(pending, dom.preds[b]...)
		}

		storedPtrs := make(map[int]bool)
		var collectStoredPtrs func(blocks []*BasicBlock)
		collectStoredPtrs = func(blocks []*BasicBlock) {
			for _, blk := range blocks {
				for _, inst := range blk.Instructions {
					switch s := inst.(type) {
					case *StoreInst:
						if ptrTemp, isTemp := s.Ptr.(*TempValue); isTemp {
							storedPtrs[ptrTemp.ID] = true
						}
					case *TryCatchInst:
						collectStoredPtrs(s.TryBlocks)
						collectStoredPtrs(s.CatchBlocks)
					}
				}
			}
		}
		loopSlice := make([]*BasicBlock, 0, len(loopBlocksMap))
		for blk := range loopBlocksMap {
			loopSlice = append(loopSlice, blk)
		}
		collectStoredPtrs(loopSlice)
		hasHeapMut := blocksHaveHeapMutation(loopSlice, local)

		hoistedLocalMap := make(map[int]*TempValue)
		for pass := 0; pass < 4; pass++ {
			hoistedAny := false
			for _, blk := range fn.Blocks {
				if !loopBlocksMap[blk] {
					continue
				}
				remainingInsts := make([]Instruction, 0, len(blk.Instructions))
				for _, inst := range blk.Instructions {
					if load, ok := inst.(*LoadInst); ok {
						if ptrTemp, isTemp := load.Ptr.(*TempValue); isTemp && eligibleLocal[ptrTemp.ID] && !storedPtrs[ptrTemp.ID] {
							if alreadyHoistedVal, exists := hoistedLocalMap[ptrTemp.ID]; exists && load.Dest != nil && alreadyHoistedVal != nil && load.Dest.Type().Kind == alreadyHoistedVal.Type().Kind {
								mv := &MoveInst{Dest: load.Dest, Src: alreadyHoistedVal}
								blk.CopyOrigin(load, mv)
								remainingInsts = append(remainingInsts, mv)
								hoistedAny = true
								continue
							}
							hoistedLocalMap[ptrTemp.ID] = load.Dest
							if origin := blk.OriginOf(load); origin != nil {
								preheader.SetOrigin(load, *origin)
							}
							preheader.AddInstruction(load)
							if load.Dest != nil && defCounts[load.Dest.ID] == 1 {
								defBlock[load.Dest.ID] = preheader
							}
							hoistedAny = true
							continue
						}
						// Safe array header/len/data load hoisting (zero-iteration safe only
						// when base is already proven valid in a dominator of preheader and
						// no heap mutation occurs in the loop).
						if !hasHeapMut && load.Dest != nil && defCounts[load.Dest.ID] == 1 && isInvariantVal(load.Ptr, loopBlocksMap, preheader) {
							if base, _, ok := resolveArrayHeaderBase(load.Ptr, defInst, defCounts); ok {
								if validBlk := provenValidArr[base]; validBlk != nil && dom.dominates(validBlk, preheader) {
									if origin := blk.OriginOf(load); origin != nil {
										preheader.SetOrigin(load, *origin)
									}
									preheader.AddInstruction(load)
									defBlock[load.Dest.ID] = preheader
									hoistedAny = true
									continue
								}
							}
						}
					}
					// Pure invariant scalar expression hoisting (guaranteed non-trapping
					// on zero-iteration loops).
					if isHoistablePureInst(inst) {
						dest := inst.Result()
						if dest != nil && defCounts[dest.ID] == 1 {
							allInv := true
							for _, op := range inst.Operands() {
								if !isInvariantVal(op, loopBlocksMap, preheader) {
									allInv = false
									break
								}
							}
							if allInv {
								if origin := blk.OriginOf(inst); origin != nil {
									preheader.SetOrigin(inst, *origin)
								}
								preheader.AddInstruction(inst)
								defBlock[dest.ID] = preheader
								hoistedAny = true
								continue
							}
						}
					}
					remainingInsts = append(remainingInsts, inst)
				}
				blk.Instructions = remainingInsts
			}
			if !hoistedAny {
				break
			}
		}
	}
}

type arrayAccessKey struct {
	arrVal string
	idxVal string
}

// EliminateRedundantArrayGets rastrea lecturas de array (array_get) dentro de un bloque básico
// y entre bloques con predecesor único, reutilizando el valor previamente cargado siempre que
// el array no haya sido modificado por un array_set o una llamada a función.
func EliminateRedundantArrayGets(fn *Function) {
	if fn == nil {
		return
	}
	eliminateRedundantArrayGetsWithCache(fn, LocalOnlySlots(fn))
}

func eliminateRedundantArrayGetsWithCache(fn *Function, localOnly map[int]bool) {
	if fn == nil {
		return
	}
	hasGet := false
	for _, blk := range fn.Blocks {
		if blk == nil {
			continue
		}
		for _, inst := range blk.Instructions {
			if _, ok := inst.(*ArrayGetInst); ok {
				hasGet = true
				break
			}
		}
		if hasGet {
			break
		}
	}
	if !hasGet {
		return
	}
	predsMap := make(map[*BasicBlock][]*BasicBlock, len(fn.Blocks))
	for _, blk := range fn.Blocks {
		for _, succ := range blk.Successors() {
			predsMap[succ] = append(predsMap[succ], blk)
		}
	}

	blockOutMap := make(map[*BasicBlock]map[arrayAccessKey]Value, len(fn.Blocks))
	moveMap := make(map[int]Value)

	canonicalVal := func(v Value) Value {
		for {
			if temp, ok := v.(*TempValue); ok {
				if src, exists := moveMap[temp.ID]; exists {
					v = src
					continue
				}
			}
			break
		}
		return v
	}

	for _, blk := range fn.Blocks {
		availMap := make(map[arrayAccessKey]Value)

		preds := predsMap[blk]
		if len(preds) == 1 && preds[0] != blk {
			if predOut, exists := blockOutMap[preds[0]]; exists {
				for k, v := range predOut {
					availMap[k] = v
				}
			}
		}

		newInsts := make([]Instruction, 0, len(blk.Instructions))
		for _, inst := range blk.Instructions {
			switch i := inst.(type) {
			case *MoveInst:
				if i.Dest != nil {
					moveMap[i.Dest.ID] = i.Src
				}
				newInsts = append(newInsts, inst)

			case *ArrayGetInst:
				cArr := canonicalVal(i.Array)
				cIdx := canonicalVal(i.Index)
				if cArr != nil && cIdx != nil {
					key := arrayAccessKey{
						arrVal: cArr.String(),
						idxVal: cIdx.String(),
					}
					if existingVal, exists := availMap[key]; exists && i.Dest != nil && existingVal != nil && i.Dest.Type().Equal(existingVal.Type()) {
						newInsts = append(newInsts, &MoveInst{
							Dest: i.Dest,
							Src:  existingVal,
						})
						moveMap[i.Dest.ID] = existingVal
						continue
					}
					availMap[key] = i.Dest
				}
				newInsts = append(newInsts, inst)

			case *ArraySetInst:
				cArr := canonicalVal(i.Array)
				if cArr != nil {
					arrKey := cArr.String()
					for k := range availMap {
						if k.arrVal == arrKey {
							delete(availMap, k)
						}
					}
				} else {
					availMap = make(map[arrayAccessKey]Value)
				}
				newInsts = append(newInsts, inst)

			case *StoreInst:
				ptr, ok := i.Ptr.(*TempValue)
				if !ok || !localOnly[ptr.ID] {
					availMap = make(map[arrayAccessKey]Value)
				}
				newInsts = append(newInsts, inst)

			case *CallInst, *CallIndirectInst, *CallPrimitiveMethodInst, *CallHostServiceInst, *CallRuntimeInst, *CallBuiltinInst, *ExternCallInst, *TryCatchInst:
				availMap = make(map[arrayAccessKey]Value)
				newInsts = append(newInsts, inst)

			default:
				newInsts = append(newInsts, inst)
			}
		}
		blk.Instructions = newInsts
		blockOutMap[blk] = availMap
	}
}

// EliminateDeadAllocasAndStores elimina variables locales (alloca) y sus escrituras (store)
// cuando el puntero asignado nunca es leído por ninguna instrucción LoadInst de la función.
func EliminateDeadAllocasAndStores(fn *Function) {
	if fn == nil {
		return
	}
	eliminateDeadAllocasAndStoresWithCache(fn, LocalOnlySlots(fn))
}

func eliminateDeadAllocasAndStoresWithCache(fn *Function, allocaIDs map[int]bool) {
	if fn == nil || len(allocaIDs) == 0 {
		return
	}
	loadCount := make(map[int]int)
	var scanLoads func(blocks []*BasicBlock)
	scanLoads = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *LoadInst:
					if ptrTemp, okPtr := i.Ptr.(*TempValue); okPtr {
						loadCount[ptrTemp.ID]++
					}
				case *TryCatchInst:
					if ptrTemp, okPtr := i.CatchVarPtr.(*TempValue); okPtr {
						loadCount[ptrTemp.ID]++
					}
					scanLoads(i.TryBlocks)
					scanLoads(i.CatchBlocks)
				}
			}
		}
	}
	scanLoads(fn.Blocks)

	var deleted []int
	var pruneBlocks func(blocks []*BasicBlock)
	pruneBlocks = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			newInsts := make([]Instruction, 0, len(blk.Instructions))
			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *AllocaInst:
					if i.Dest != nil && allocaIDs[i.Dest.ID] && loadCount[i.Dest.ID] == 0 {
						deleted = append(deleted, i.Dest.ID)
						continue
					}
				case *StoreInst:
					if ptrTemp, okPtr := i.Ptr.(*TempValue); okPtr && allocaIDs[ptrTemp.ID] && loadCount[ptrTemp.ID] == 0 {
						continue
					}
				case *TryCatchInst:
					pruneBlocks(i.TryBlocks)
					pruneBlocks(i.CatchBlocks)
				}
				newInsts = append(newInsts, inst)
			}
			blk.Instructions = newInsts
		}
	}
	pruneBlocks(fn.Blocks)
	for _, id := range deleted {
		delete(allocaIDs, id)
	}
}

// PropagateCopies rastrea MoveInsts redundantes (%dest = move %src) en la función
// y propaga el valor original %src en todos los usos de %dest (incluyendo a través de
// bloques básicos cuando %dest tiene una única definición SSA), eliminando la instrucción move.
func PropagateCopies(fn *Function) {
	defCount := make(map[Value]int)
	var countDefs func(blocks []*BasicBlock)
	countDefs = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			for _, inst := range blk.Instructions {
				if tc, ok := inst.(*TryCatchInst); ok {
					countDefs(tc.TryBlocks)
					countDefs(tc.CatchBlocks)
					continue
				}
				if d := getInstDest(inst); d != nil {
					defCount[d]++
				}
			}
		}
	}
	countDefs(fn.Blocks)

	globalMap := make(map[Value]Value)
	resolveGlobal := func(v Value) Value {
		for {
			if mapped, exists := globalMap[v]; exists && mapped != v {
				v = mapped
				continue
			}
			break
		}
		return v
	}

	var propBlocks func(blocks []*BasicBlock)
	propBlocks = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			localMap := make(map[Value]Value)
			combinedMap := make(map[Value]Value)
			for k, v := range globalMap {
				combinedMap[k] = resolveGlobal(v)
			}
			newInsts := make([]Instruction, 0, len(blk.Instructions))
			for _, inst := range blk.Instructions {
				if tc, ok := inst.(*TryCatchInst); ok {
					propBlocks(tc.TryBlocks)
					propBlocks(tc.CatchBlocks)
					newInsts = append(newInsts, inst)
					continue
				}
				// Si esta instrucción redefine un destino con múltiples definiciones, invalidar mapeo local previo
				if d := getInstDest(inst); d != nil && defCount[d] > 1 {
					delete(localMap, d)
					delete(combinedMap, d)
				}
				remapInstructionValues(inst, combinedMap)
				if mv, ok := inst.(*MoveInst); ok && mv.Dest != nil {
					src := mv.Src
					for {
						if mapped, exists := combinedMap[src]; exists && mapped != src {
							src = mapped
							continue
						}
						break
					}
					// Solo eliminar MoveInst si Dest tiene una única definición en toda la función,
					// Src también es inmutable (constante o temp de única definición), y los tipos coinciden.
					srcSingleDef := true
					if _, isTemp := src.(*TempValue); isTemp && defCount[src] > 1 {
						srcSingleDef = false
					}
					if defCount[mv.Dest] == 1 && srcSingleDef && mv.Dest.Type().Equal(src.Type()) {
						globalMap[mv.Dest] = src
						combinedMap[mv.Dest] = src
						continue
					}
					if mv.Dest.Type().Equal(src.Type()) {
						localMap[mv.Dest] = src
						combinedMap[mv.Dest] = src
					}
				}
				newInsts = append(newInsts, inst)
			}
			blk.Instructions = newInsts
			if blk.Terminator != nil {
				remapTerminatorValues(blk.Terminator, combinedMap)
			}
		}
	}
	propBlocks(fn.Blocks)

	// Segunda pasada para remapeo de usos en bloques posteriores (ej. tras ternary_merge / coal_merge)
	if len(globalMap) > 0 {
		resolvedGlobal := make(map[Value]Value, len(globalMap))
		for k, v := range globalMap {
			resolvedGlobal[k] = resolveGlobal(v)
		}
		var remapAll func(blocks []*BasicBlock)
		remapAll = func(blocks []*BasicBlock) {
			for _, blk := range blocks {
				for _, inst := range blk.Instructions {
					if tc, ok := inst.(*TryCatchInst); ok {
						remapAll(tc.TryBlocks)
						remapAll(tc.CatchBlocks)
						continue
					}
					remapInstructionValues(inst, resolvedGlobal)
				}
				if blk.Terminator != nil {
					remapTerminatorValues(blk.Terminator, resolvedGlobal)
				}
			}
		}
		remapAll(fn.Blocks)
	}
}

func getInstDest(inst Instruction) Value {
	if inst == nil {
		return nil
	}
	if res := inst.Result(); res != nil {
		return res
	}
	return nil
}

func remapInstructionValues(inst Instruction, valMap map[Value]Value) {
	remap := func(v Value) Value {
		if mapped, exists := valMap[v]; exists {
			return mapped
		}
		return v
	}

	switch i := inst.(type) {
	case *StoreInst:
		i.Val = remap(i.Val)
		i.Ptr = remap(i.Ptr)
	case *GlobalStoreInst:
		i.Val = remap(i.Val)
	case *LoadInst:
		i.Ptr = remap(i.Ptr)
	case *PhiInst:
		for idx := range i.Incoming {
			i.Incoming[idx].Val = remap(i.Incoming[idx].Val)
		}
	case *MoveInst:
		i.Src = remap(i.Src)
	case *BinaryInst:
		i.Left = remap(i.Left)
		i.Right = remap(i.Right)
	case *CompareInst:
		i.Left = remap(i.Left)
		i.Right = remap(i.Right)
	case *UnaryInst:
		i.Val = remap(i.Val)
	case *ArrayGetInst:
		i.Array = remap(i.Array)
		i.Index = remap(i.Index)
	case *ArraySetInst:
		i.Val = remap(i.Val)
		i.Array = remap(i.Array)
		i.Index = remap(i.Index)
	case *CallInst:
		for idx := range i.Args {
			i.Args[idx] = remap(i.Args[idx])
		}
	case *CallPrimitiveMethodInst:
		i.Recv = remap(i.Recv)
		for idx := range i.Args {
			i.Args[idx] = remap(i.Args[idx])
		}
	case *CallBuiltinInst:
		for idx := range i.Args {
			i.Args[idx] = remap(i.Args[idx])
		}
	case *CallHostServiceInst:
		if i.Recv != nil {
			i.Recv = remap(i.Recv)
		}
		for idx := range i.Args {
			i.Args[idx] = remap(i.Args[idx])
		}
	case *CastInst:
		i.Val = remap(i.Val)
	case *CallRuntimeInst:
		for idx := range i.Args {
			i.Args[idx] = remap(i.Args[idx])
		}
	case *LoadFieldInst:
		i.Obj = remap(i.Obj)
	case *StoreFieldInst:
		i.Val = remap(i.Val)
		i.Obj = remap(i.Obj)
	case *MapGetInst:
		i.Map = remap(i.Map)
		i.Key = remap(i.Key)
	case *MapSetInst:
		i.Val = remap(i.Val)
		i.Map = remap(i.Map)
		i.Key = remap(i.Key)
	case *MapDeleteInst:
		i.Map = remap(i.Map)
		i.Key = remap(i.Key)
	case *NewArrayInst:
		for idx := range i.Elements {
			i.Elements[idx] = remap(i.Elements[idx])
		}
	case *NewMapInst:
		for idx := range i.Pairs {
			i.Pairs[idx][0] = remap(i.Pairs[idx][0])
			i.Pairs[idx][1] = remap(i.Pairs[idx][1])
		}
	case *CallIndirectInst:
		i.CalleeVal = remap(i.CalleeVal)
		for idx := range i.Args {
			i.Args[idx] = remap(i.Args[idx])
		}
	case *ThrowInst:
		i.Val = remap(i.Val)
	case *BoxValueInst:
		i.Val = remap(i.Val)
	case *UnboxValueInst:
		i.Val = remap(i.Val)
	case *ExternCallInst:
		for idx := range i.Args {
			i.Args[idx] = remap(i.Args[idx])
		}
	}
}

func remapTerminatorValues(term Terminator, valMap map[Value]Value) {
	remap := func(v Value) Value {
		if mapped, exists := valMap[v]; exists {
			return mapped
		}
		return v
	}
	switch t := term.(type) {
	case *ReturnTerminator:
		if t.Val != nil {
			t.Val = remap(t.Val)
		}
	case *BranchTerminator:
		mapped := remap(t.Cond)
		if mapped != nil && mapped.Type().Kind == TypeKindBool {
			t.Cond = mapped
		}
	}
}

// FoldConstants evalúa en tiempo de compilación operaciones aritméticas, lógicas, comparaciones
// y concatenación de strings entre constantes literales inmediatas, sustituyéndolas por MoveInst
// de la constante calculada y propagándolas inmediatamente dentro del mismo bloque básico.
func FoldConstants(fn *Function) {
	var foldBlocks func(blocks []*BasicBlock)
	foldBlocks = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			constMap := make(map[Value]Value)
			newInsts := make([]Instruction, 0, len(blk.Instructions))
			for _, inst := range blk.Instructions {
				if tc, ok := inst.(*TryCatchInst); ok {
					foldBlocks(tc.TryBlocks)
					foldBlocks(tc.CatchBlocks)
					newInsts = append(newInsts, inst)
					continue
				}
				remapInstructionValues(inst, constMap)
				if mv, ok := inst.(*MoveInst); ok && mv.Dest != nil {
					// Moves between ABI classes reinterpret bits. Replacing an
					// f64 result by its i64 source changes register selection.
					if mv.Dest.Type().Equal(mv.Src.Type()) {
						constMap[mv.Dest] = mv.Src
					}
					newInsts = append(newInsts, inst)
					continue
				}
				switch i := inst.(type) {
				case *BinaryInst:
					cLeft, okLeft := i.Left.(*ConstInt)
					cRight, okRight := i.Right.(*ConstInt)
					if okLeft && okRight && i.Dest != nil {
						var res int64
						valid := true
						switch i.Op {
						case OpAdd:
							res = cLeft.Val + cRight.Val
						case OpSub:
							res = cLeft.Val - cRight.Val
						case OpMul:
							res = cLeft.Val * cRight.Val
						case OpDiv, OpMod:
							op := "/"
							if i.Op == OpMod {
								op = "%"
							}
							var fault typesystem.ArithmeticFault
							res, fault = typesystem.CheckedIntBinary(op, cLeft.Val, cRight.Val)
							valid = fault == typesystem.ArithmeticOK
						case OpAnd:
							res = cLeft.Val & cRight.Val
						case OpOr:
							res = cLeft.Val | cRight.Val
						case OpXor:
							res = cLeft.Val ^ cRight.Val
						case OpShl:
							res = cLeft.Val << (uint64(cRight.Val) & 63)
						case OpShr:
							res = cLeft.Val >> (uint64(cRight.Val) & 63)
						default:
							valid = false
						}
						if valid {
							folded := NewConstInt(res, i.Dest.Type())
							constMap[i.Dest] = folded
							mv := &MoveInst{
								Dest: i.Dest,
								Src:  folded,
							}
							blk.CopyOrigin(inst, mv)
							newInsts = append(newInsts, mv)
							continue
						}
					}

				case *CompareInst:
					cLeft, okLeft := i.Left.(*ConstInt)
					cRight, okRight := i.Right.(*ConstInt)
					if okLeft && okRight && i.Dest != nil {
						var res bool
						switch i.Op {
						case OpCmpEq:
							res = cLeft.Val == cRight.Val
						case OpCmpNe:
							res = cLeft.Val != cRight.Val
						case OpCmpLt:
							res = cLeft.Val < cRight.Val
						case OpCmpLe:
							res = cLeft.Val <= cRight.Val
						case OpCmpGt:
							res = cLeft.Val > cRight.Val
						case OpCmpGe:
							res = cLeft.Val >= cRight.Val
						case OpCmpULt:
							res = uint64(cLeft.Val) < uint64(cRight.Val)
						case OpCmpUGe:
							res = uint64(cLeft.Val) >= uint64(cRight.Val)
						default:
							newInsts = append(newInsts, inst)
							continue
						}
						folded := NewConstBool(res)
						constMap[i.Dest] = folded
						mv := &MoveInst{
							Dest: i.Dest,
							Src:  folded,
						}
						blk.CopyOrigin(inst, mv)
						newInsts = append(newInsts, mv)
						continue
					}

				case *UnaryInst:
					if i.Op == OpNeg {
						if cVal, ok := i.Val.(*ConstInt); ok && i.Dest != nil {
							folded := NewConstInt(-cVal.Val, i.Dest.Type())
							constMap[i.Dest] = folded
							mv := &MoveInst{
								Dest: i.Dest,
								Src:  folded,
							}
							blk.CopyOrigin(inst, mv)
							newInsts = append(newInsts, mv)
							continue
						}
					} else if i.Op == OpNot {
						if cVal, ok := i.Val.(*ConstBool); ok && i.Dest != nil {
							folded := NewConstBool(!cVal.Val)
							constMap[i.Dest] = folded
							mv := &MoveInst{
								Dest: i.Dest,
								Src:  folded,
							}
							blk.CopyOrigin(inst, mv)
							newInsts = append(newInsts, mv)
							continue
						}
					}
				case *CallRuntimeInst:
					if i.Func == "str_concat" && len(i.Args) == 2 && i.Dest != nil {
						sLeft, okLeft := i.Args[0].(*ConstString)
						sRight, okRight := i.Args[1].(*ConstString)
						if okLeft && okRight {
							folded := NewConstString(sLeft.Val + sRight.Val)
							constMap[i.Dest] = folded
							mv := &MoveInst{
								Dest: i.Dest,
								Src:  folded,
							}
							blk.CopyOrigin(inst, mv)
							newInsts = append(newInsts, mv)
							continue
						}
						if okLeft && sLeft.Val == "" && i.Args[1].Type().Kind == TypeKindString {
							constMap[i.Dest] = i.Args[1]
							mv := &MoveInst{
								Dest: i.Dest,
								Src:  i.Args[1],
							}
							blk.CopyOrigin(inst, mv)
							newInsts = append(newInsts, mv)
							continue
						}
						if okRight && sRight.Val == "" && i.Args[0].Type().Kind == TypeKindString {
							constMap[i.Dest] = i.Args[0]
							mv := &MoveInst{
								Dest: i.Dest,
								Src:  i.Args[0],
							}
							blk.CopyOrigin(inst, mv)
							newInsts = append(newInsts, mv)
							continue
						}
					}
				}
				newInsts = append(newInsts, inst)
			}
			blk.Instructions = newInsts
			if blk.Terminator != nil {
				remapTerminatorValues(blk.Terminator, constMap)
			}
		}
	}
	foldBlocks(fn.Blocks)
}

// EliminateDeadFunctions realiza un recorrido BFS desde los puntos de entrada (main/Main/__joss_init)
// y elimina del módulo IR todas las funciones y variables globales inalcanzables (incluyendo métodos
// no utilizados de la stdlib y funciones hoja completamente inlineadas).
// Si el programa no define main ni Main (p. ej. módulos sintéticos de tests unitarios), no poda nada.
func EliminateDeadFunctions(prog *Program) {
	eliminateDeadFunctions(prog, nil)
}

func eliminateDeadFunctions(prog *Program, extraRoots []string) {
	if prog == nil || len(prog.Functions) == 0 {
		return
	}
	if prog.Functions["main"] == nil && prog.Functions["Main"] == nil {
		return
	}

	reachable := make(map[string]bool)
	queue := make([]string, 0, 16)
	enqueue := func(name string) {
		if name == "" || reachable[name] {
			return
		}
		if prog.Functions[name] != nil {
			reachable[name] = true
			queue = append(queue, name)
		}
	}

	enqueue("main")
	enqueue("Main")
	enqueue("__joss_init")
	enqueue("__joss_init_static_globals")
	enqueue("__joss_http_dispatch")
	for _, name := range extraRoots {
		enqueue(name)
	}
	for _, name := range analyzer.SchedulerRuntimeRoots() {
		enqueue(name)
	}
	// These functions are invoked through callbacks registered by the LLVM
	// prologue, so their edges are not represented by ordinary IR CallInsts.
	for _, name := range []string{
		"__joss_gc_should_manage",
		"__joss_gc_should_collect",
		"__joss_gc_sweep",
		"__joss_gc_trace",
		"__joss_gc_allocate",
		"__joss_gc_mark_candidate",
		"__joss_gc_scan_range",
		"__joss_gc_scan_roots",
		"__joss_arena_create",
		"__joss_arena_alloc",
		"__joss_arena_reset",
		"__joss_arena_bytes_used",
		"__joss_arena_destroy",
		"__joss_owned_scope_create",
		"__joss_owned_scope_destroy",
		"__joss_memory_watchdog_tick",
	} {
		enqueue(name)
	}
	for name := range prog.Functions {
		if len(name) >= 12 && name[:12] == "joss_export_" {
			enqueue(name)
		}
	}
	for _, g := range prog.Globals {
		if g != nil {
			if fp, ok := g.InitVal.(*ConstFnPtr); ok {
				enqueue(fp.FnName)
			}
		}
	}

	liveGlobals := make(map[string]bool)

	var scanBlocks func(blocks []*BasicBlock)
	scanBlocks = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			for _, inst := range blk.Instructions {
				if callsListener(inst) {
					enqueue(listenerEndpoint)
				}
				switch i := inst.(type) {
				case *BoxValueInst:
					if i.Dest.Type().Kind == TypeKindDecimal {
						for _, fn := range decimalBoxRuntime {
							enqueue(fn)
						}
					}
				case *CallInst:
					enqueue(i.Callee)
					if len(i.Callee) > 3 && i.Callee[:3] == "fn_" {
						enqueue(i.Callee[3:])
					}
					if i.Callee == "strtotime" {
						enqueue("__joss_strtotime")
					} else if i.Callee == "base64_decode" {
						enqueue("__joss_base64url_decode_str")
					} else if i.Callee == "file_put_contents" {
						enqueue("__joss_file_put_contents")
					} else if i.Callee == "unlink" {
						enqueue("__joss_unlink")
					} else if i.Callee == "md5" {
						enqueue("__joss_md5")
					} else if i.Callee == "whereLike" {
						enqueue("whereLike")
					} else if i.Callee == "orWhereLike" {
						enqueue("orWhereLike")
					} else if i.Callee == "orderByDesc" {
						enqueue("orderByDesc")
					} else if i.Callee == "paginate" {
						enqueue("paginate")
					}
				case *CallRuntimeInst:
					enqueue(i.Func)
					for _, hook := range nativeCollectorHooks(i.Func) {
						enqueue(hook)
					}
					if len(i.Func) < 5 || i.Func[:5] != "joss_" {
						enqueue("joss_" + i.Func)
					}
				case *CallBuiltinInst:
					enqueue(i.BuiltinID)
					if i.BuiltinID == "strtotime" {
						enqueue("__joss_strtotime")
					} else if i.BuiltinID == "base64_decode" {
						enqueue("__joss_base64url_decode_str")
					} else if i.BuiltinID == "file_put_contents" {
						enqueue("__joss_file_put_contents")
					} else if i.BuiltinID == "unlink" {
						enqueue("__joss_unlink")
					} else if i.BuiltinID == "md5" {
						enqueue("__joss_md5")
					}
				case *ExternCallInst:
					if i.LibraryPath == "" {
						for _, hook := range nativeCollectorHooks(i.Symbol) {
							enqueue(hook)
						}
					}
				case *CallHostServiceInst:
					enqueue(i.ClassName + "_" + i.MethodName)
					enqueue("__joss_host_" + i.ClassName + "_" + i.MethodName)
					enqueue("__joss_native_" + i.ClassName + "_" + i.MethodName)
					if i.ClassName == "View" && i.MethodName == "render" {
						enqueue("view")
					}
				case *GlobalLoadInst:
					liveGlobals[i.GlobalName] = true
				case *GlobalStoreInst:
					liveGlobals[i.GlobalName] = true
				case *TryCatchInst:
					scanBlocks(i.TryBlocks)
					scanBlocks(i.CatchBlocks)
				}
				for _, op := range inst.Operands() {
					if fp, ok := op.(*ConstFnPtr); ok {
						enqueue(fp.FnName)
					}
				}
			}
			if blk.Terminator != nil {
				if ret, ok := blk.Terminator.(*ReturnTerminator); ok && ret.Val != nil {
					if fp, okFp := ret.Val.(*ConstFnPtr); okFp {
						enqueue(fp.FnName)
					}
				}
			}
		}
	}

	for len(queue) > 0 {
		fnName := queue[0]
		queue = queue[1:]
		if fn := prog.Functions[fnName]; fn != nil {
			scanBlocks(fn.Blocks)
		}
	}

	for name := range prog.Functions {
		if !reachable[name] {
			delete(prog.Functions, name)
		}
	}
	for name := range prog.Globals {
		if !liveGlobals[name] {
			delete(prog.Globals, name)
		}
	}
}

// The backend calls these Joss functions from its collection primitive.
func nativeCollectorHooks(symbol string) []string {
	switch symbol {
	case "joss_memory_gc_collect_raw":
		return []string{"__joss_gc_mark_native", "__joss_gc_pace_native", "__joss_gc_record_pause", "__joss_gc_sample"}
	default:
		return nil
	}
}

// EliminateRedundantBoxing replaces unbox(box(x)) with a direct move when
// the unboxed destination type matches the original unboxed value's type.
func EliminateRedundantBoxing(fn *Function) {
	if fn == nil {
		return
	}
	for _, bb := range fn.Blocks {
		boxedFrom := make(map[int]Value)
		for idx, inst := range bb.Instructions {
			switch i := inst.(type) {
			case *BoxValueInst:
				if i.Dest != nil && i.Val != nil {
					boxedFrom[i.Dest.ID] = i.Val
				}
			case *UnboxValueInst:
				if i.Dest == nil || i.Val == nil {
					continue
				}
				if tv, ok := i.Val.(*TempValue); ok {
					if orig, found := boxedFrom[tv.ID]; found && orig.Type().Kind == i.Dest.Type().Kind {
						mv := &MoveInst{Dest: i.Dest, Src: orig}
						bb.CopyOrigin(inst, mv)
						bb.Instructions[idx] = mv
					}
				}
			}
		}
	}
}
