package ir

import (
	"maps"
	"math"
	"slices"
)

// BoundsProofKey identifies a proved 0 <= index < len(container) relation at a
// basic block entry or instruction site.
type BoundsProofKey struct {
	Container Value
	Index     Value
}

type boundsFact struct {
	HasLower bool
	HasUpper bool
}

// intRange represents a conservative closed signed int64 interval [min, max]
// when hasMin/hasMax are set.
type intRange struct {
	hasMin bool
	min    int64
	hasMax bool
	max    int64
}

func (r intRange) isEmpty() bool {
	return r.hasMin && r.hasMax && r.min > r.max
}

func (r intRange) nonNegative() bool {
	return r.hasMin && r.min >= 0
}

func intersectRange(a, b intRange) intRange {
	out := a
	if b.hasMin && (!out.hasMin || b.min > out.min) {
		out.hasMin = true
		out.min = b.min
	}
	if b.hasMax && (!out.hasMax || b.max < out.max) {
		out.hasMax = true
		out.max = b.max
	}
	return out
}

func joinRange(a, b intRange) (intRange, bool) {
	var out intRange
	if a.hasMin && b.hasMin {
		out.hasMin = true
		out.min = min(a.min, b.min)
	}
	if a.hasMax && b.hasMax {
		out.hasMax = true
		out.max = max(a.max, b.max)
	}
	return out, out.hasMin || out.hasMax
}

func addI64NoOverflow(a, b int64) (int64, bool) {
	res := a + b
	if (b > 0 && res < a) || (b < 0 && res > a) {
		return 0, false
	}
	return res, true
}

func subI64NoOverflow(a, b int64) (int64, bool) {
	res := a - b
	if (b > 0 && res > a) || (b < 0 && res < a) {
		return 0, false
	}
	return res, true
}

func mulI64NoOverflow(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if (a == -1 && b == math.MinInt64) || (b == -1 && a == math.MinInt64) {
		return 0, false
	}
	res := a * b
	if res/b != a {
		return 0, false
	}
	return res, true
}

func evalRangeCompare(op Opcode, a, b intRange, aKnown, bKnown bool) (bool, bool) {
	if !aKnown && !bKnown {
		return false, false
	}
	switch op {
	case OpCmpLt:
		if a.hasMax && b.hasMin && a.max < b.min {
			return true, true
		}
		if a.hasMin && b.hasMax && a.min >= b.max {
			return false, true
		}
	case OpCmpLe:
		if a.hasMax && b.hasMin && a.max <= b.min {
			return true, true
		}
		if a.hasMin && b.hasMax && a.min > b.max {
			return false, true
		}
	case OpCmpGt:
		if a.hasMin && b.hasMax && a.min > b.max {
			return true, true
		}
		if a.hasMax && b.hasMin && a.max <= b.min {
			return false, true
		}
	case OpCmpGe:
		if a.hasMin && b.hasMax && a.min >= b.max {
			return true, true
		}
		if a.hasMax && b.hasMin && a.max < b.min {
			return false, true
		}
	case OpCmpULt:
		if a.hasMin && a.hasMax && b.hasMin && b.hasMax && a.min == a.max && b.min == b.max {
			return uint64(a.min) < uint64(b.min), true
		}
		if a.nonNegative() && b.nonNegative() {
			if a.hasMax && b.hasMin && a.max < b.min {
				return true, true
			}
			if a.hasMin && b.hasMax && a.min >= b.max {
				return false, true
			}
		}
	case OpCmpUGe:
		if a.hasMin && a.hasMax && b.hasMin && b.hasMax && a.min == a.max && b.min == b.max {
			return uint64(a.min) >= uint64(b.min), true
		}
		if a.nonNegative() && b.nonNegative() {
			if a.hasMin && b.hasMax && a.min >= b.max {
				return true, true
			}
			if a.hasMax && b.hasMin && a.max < b.min {
				return false, true
			}
		}
	case OpCmpEq:
		if a.hasMin && a.hasMax && b.hasMin && b.hasMax && a.min == a.max && b.min == b.max && a.min == b.min {
			return true, true
		}
		if (a.hasMax && b.hasMin && a.max < b.min) || (b.hasMax && a.hasMin && b.max < a.min) {
			return false, true
		}
	case OpCmpNe:
		if (a.hasMax && b.hasMin && a.max < b.min) || (b.hasMax && a.hasMin && b.max < a.min) {
			return true, true
		}
		if a.hasMin && a.hasMax && b.hasMin && b.hasMax && a.min == a.max && b.min == b.max && a.min == b.min {
			return false, true
		}
	}
	return false, false
}

// BoundsProofTable records bounds predicates and signed int64 value ranges
// proved along dominating CFG edges, invalidating container/length proofs
// whenever container contents or capacity can mutate.
type BoundsProofTable struct {
	queries     map[int]Value
	lengths     map[*BasicBlock]map[int]Value
	defCounts   map[int]int
	blockProofs map[*BasicBlock]map[BoundsProofKey]boundsFact
	blockRanges map[*BasicBlock]map[Value]intRange
}

// HasProof returns true if both lower (0 <= index) and upper (index < len)
// bounds are guaranteed for (container, index) on entry to block without an
// intervening container mutation.
func (t *BoundsProofTable) HasProof(block *BasicBlock, container, index Value) bool {
	if t == nil || block == nil || nilIR(container) || nilIR(index) {
		return false
	}
	facts := t.blockProofs[block]
	if facts == nil {
		return false
	}
	fact, ok := facts[BoundsProofKey{Container: container, Index: index}]
	return ok && fact.HasLower && fact.HasUpper
}

// RangeOf returns the proven int64 range of v on entry to block, if any.
func (t *BoundsProofTable) RangeOf(block *BasicBlock, v Value) (intRange, bool) {
	if t == nil || block == nil || nilIR(v) {
		return intRange{}, false
	}
	if c, ok := v.(*ConstInt); ok && c.Type().Kind == TypeKindI64 {
		return intRange{hasMin: true, min: c.Val, hasMax: true, max: c.Val}, true
	}
	rm := t.blockRanges[block]
	if rm == nil {
		return intRange{}, false
	}
	r, ok := rm[v]
	return r, ok
}

// VerifyBoundsDominance validates whether (container, index) has a dominating,
// uninvalidated bounds check proof before target in fn.
func (v *IRVerifier) VerifyBoundsDominance(fn *Function, target *BasicBlock, container, index Value) bool {
	if fn == nil || target == nil {
		return false
	}
	return ComputeBoundsProofs(fn).HasProof(target, container, index)
}

type boundsBlock struct {
	block   *BasicBlock
	pred    []*boundsBlock
	succ    []*boundsBlock
	visited bool
}

// ComputeBoundsProofs computes conservative bounds predicates and signed int64
// value ranges across fn's CFG, enforcing dominating check placement and
// invalidating affected containers on mutating instructions or calls.
func ComputeBoundsProofs(fn *Function) *BoundsProofTable {
	table := &BoundsProofTable{
		blockProofs: make(map[*BasicBlock]map[BoundsProofKey]boundsFact),
		blockRanges: make(map[*BasicBlock]map[Value]intRange),
	}
	if fn == nil || fn.EntryBlock == nil || len(fn.Blocks) == 0 {
		return table
	}

	defCmp := make(map[int]*CompareInst)
	defInst := make(map[int]Instruction)
	table.queries = make(map[int]Value)
	measure := make(map[Value]string)
	table.defCounts = make(map[int]int)
	countTempDefsInBlocks(fn.Blocks, table.defCounts)
	hasI64Cmp := false
	hasPhi := false
	for _, blk := range fn.Blocks {
		if blk == nil {
			continue
		}
		if len(blk.Instructions) > 0 {
			if _, ok := blk.Instructions[0].(*PhiInst); ok {
				hasPhi = true
			}
		}
		for _, inst := range blk.Instructions {
			if d := inst.Result(); d != nil && singleDefTemp(d, table.defCounts) {
				defInst[d.ID] = inst
			}
			if i, ok := inst.(*CompareInst); ok && i.Dest != nil && singleDefTemp(i.Dest, table.defCounts) &&
				singleDefTemp(i.Left, table.defCounts) && singleDefTemp(i.Right, table.defCounts) {
				defCmp[i.Dest.ID] = i
				if i.Left != nil && i.Right != nil && i.Left.Type().Kind == TypeKindI64 && i.Right.Type().Kind == TypeKindI64 {
					hasI64Cmp = true
				}
			}
			if name, container, ok := table.lengthQuery(inst); ok {
				// A byte length, a character count and a binary header lookup
				// need not agree, even for the very same SSA value.
				if prev, seen := measure[container]; seen && prev != name {
					measure[container] = ""
				} else {
					measure[container] = name
				}
				table.queries[inst.Result().ID] = container
			}
		}
	}
	for id, container := range table.queries {
		if measure[container] == "" {
			delete(table.queries, id)
		}
	}
	if len(table.queries) == 0 && !hasI64Cmp && !hasPhi {
		return table
	}

	nodesByBlock := make(map[*BasicBlock]*boundsBlock, len(fn.Blocks))
	for _, blk := range fn.Blocks {
		if blk != nil {
			nodesByBlock[blk] = &boundsBlock{block: blk}
		}
	}
	for _, blk := range fn.Blocks {
		if blk == nil {
			continue
		}
		n := nodesByBlock[blk]
		for _, s := range blk.Successors() {
			if sn := nodesByBlock[s]; sn != nil {
				n.succ = append(n.succ, sn)
				sn.pred = append(sn.pred, n)
			}
		}
	}

	root := nodesByBlock[fn.EntryBlock]
	if root == nil {
		return table
	}
	var rpo []*boundsBlock
	var visit func(*boundsBlock)
	visit = func(n *boundsBlock) {
		if n.visited {
			return
		}
		n.visited = true
		for _, s := range n.succ {
			visit(s)
		}
		rpo = append(rpo, n)
	}
	visit(root)
	slices.Reverse(rpo)

	hasQueries := len(table.queries) > 0
	var outLengths map[*BasicBlock]map[int]Value
	var inFacts, outFacts map[*BasicBlock]map[BoundsProofKey]boundsFact
	if hasQueries {
		table.lengths = make(map[*BasicBlock]map[int]Value)
		outLengths = make(map[*BasicBlock]map[int]Value)
		inFacts = make(map[*BasicBlock]map[BoundsProofKey]boundsFact, len(rpo))
		outFacts = make(map[*BasicBlock]map[BoundsProofKey]boundsFact, len(rpo))
		for _, n := range rpo {
			inFacts[n.block] = make(map[BoundsProofKey]boundsFact)
			outFacts[n.block] = make(map[BoundsProofKey]boundsFact)
		}
	}
	inRanges := make(map[*BasicBlock]map[Value]intRange, len(rpo))
	outRanges := make(map[*BasicBlock]map[Value]intRange, len(rpo))
	for _, n := range rpo {
		inRanges[n.block] = make(map[Value]intRange)
		outRanges[n.block] = make(map[Value]intRange)
	}

	// Detect basic loop induction variables of the form:
	//   i = phi [initBlk: initVal, latchBlk: i + step]   (step > 0)
	// where initVal >= 0 and the latch edge is dominated by i < upper (for step==1)
	// or i <= upper with upper <= MaxInt64-step, proving i >= 0 without overflow.
	var nonNegInduction map[int]int64
	if hasPhi {
		dom := computeCFGDom(fn)
		nonNegInduction = detectNonNegInductionPhis(rpo, defInst, defCmp, dom, table.defCounts)
	}

	lookupRange := func(rm map[Value]intRange, v Value) (intRange, bool) {
		if v == nil {
			return intRange{}, false
		}
		if c, ok := v.(*ConstInt); ok && c.Type().Kind == TypeKindI64 {
			return intRange{hasMin: true, min: c.Val, hasMax: true, max: c.Val}, true
		}
		r, ok := rm[v]
		return r, ok
	}

	widenCount := make(map[Value]int)
	for iter := 0; iter < 16; iter++ {
		changed := false
		for _, n := range rpo {
			blk := n.block
			var merged map[BoundsProofKey]boundsFact
			var mergedRanges map[Value]intRange
			var lengths map[int]Value
			if hasQueries {
				lengths = make(map[int]Value)
			}
			if n == root || len(n.pred) == 0 {
				if hasQueries {
					merged = make(map[BoundsProofKey]boundsFact)
				}
				mergedRanges = make(map[Value]intRange)
			} else {
				firstRangeSet := false
				for idx, pred := range n.pred {
					pRanges := edgeOutRanges(pred.block, blk, outRanges[pred.block], defCmp, lookupRange)
					var pFacts map[BoundsProofKey]boundsFact
					if hasQueries {
						pFacts = edgeOutFacts(pred.block, blk, outFacts[pred.block], defCmp, table.queries, outLengths[pred.block], pRanges)
					}
					if idx == 0 {
						merged = pFacts
						if hasQueries {
							maps.Copy(lengths, outLengths[pred.block])
						}
						mergedRanges = pRanges
						firstRangeSet = true
						continue
					}
					if hasQueries {
						for id := range lengths {
							if outLengths[pred.block][id] == nil {
								delete(lengths, id)
							}
						}
						for key, mf := range merged {
							pf, ok := pFacts[key]
							if !ok {
								delete(merged, key)
								continue
							}
							combined := boundsFact{
								HasLower: mf.HasLower && pf.HasLower,
								HasUpper: mf.HasUpper && pf.HasUpper,
							}
							if !combined.HasLower && !combined.HasUpper {
								delete(merged, key)
							} else {
								merged[key] = combined
							}
						}
					}
					if firstRangeSet {
						for v, mr := range mergedRanges {
							pr, ok := pRanges[v]
							if !ok {
								delete(mergedRanges, v)
								continue
							}
							jr, valid := joinRange(mr, pr)
							if !valid {
								delete(mergedRanges, v)
							} else {
								mergedRanges[v] = jr
							}
						}
					}
				}
			}

			// Propagate non-negative range facts for proven induction phis.
			liveRanges := maps.Clone(mergedRanges)
			for _, inst := range blk.Instructions {
				if phi, ok := inst.(*PhiInst); ok && phi.Dest != nil && phi.Dest.Type().Kind == TypeKindI64 {
					if minVal, ok := nonNegInduction[phi.Dest.ID]; ok {
						r := liveRanges[phi.Dest]
						r = intersectRange(r, intRange{hasMin: true, min: minVal})
						liveRanges[phi.Dest] = r
						mergedRanges[phi.Dest] = r
					} else {
						var acc intRange
						allKnown := len(phi.Incoming) > 0
						for idx, inc := range phi.Incoming {
							var pr intRange
							var okR bool
							if inc.Block != nil {
								er := edgeOutRanges(inc.Block, blk, outRanges[inc.Block], defCmp, lookupRange)
								pr, okR = lookupRange(er, inc.Val)
							}
							if !okR {
								allKnown = false
								break
							}
							if idx == 0 {
								acc = pr
							} else {
								var valid bool
								acc, valid = joinRange(acc, pr)
								if !valid {
									allKnown = false
									break
								}
							}
						}
						if allKnown && (acc.hasMin || acc.hasMax) {
							if prev, had := liveRanges[phi.Dest]; had && prev != acc {
								widenCount[phi.Dest]++
								if widenCount[phi.Dest] > 2 {
									if acc.min < prev.min {
										acc.hasMin = false
									}
									if acc.max > prev.max {
										acc.hasMax = false
									}
								}
							}
							if acc.hasMin || acc.hasMax {
								liveRanges[phi.Dest] = acc
								mergedRanges[phi.Dest] = acc
							} else {
								delete(liveRanges, phi.Dest)
								delete(mergedRanges, phi.Dest)
							}
						}
					}
				}
			}

			var live map[int]Value
			var out map[BoundsProofKey]boundsFact
			if hasQueries {
				table.lengths[blk] = lengths
				live = maps.Clone(lengths)
				out = maps.Clone(merged)
			}
			for _, inst := range blk.Instructions {
				if hasQueries {
					if invalidatesBounds(inst) {
						clear(out)
						clear(live)
					} else {
						table.recordLength(inst, live)
					}
				}
				recordInstRange(inst, liveRanges, lookupRange, table.defCounts)
			}
			if hasQueries {
				// Any SSA value proven non-negative before/within the block also satisfies
				// lower-bound checks for known containers in out facts.
				if len(live) > 0 && len(out) > 0 {
					for k, f := range out {
						if !f.HasLower {
							if r, ok := liveRanges[k.Index]; ok && r.nonNegative() {
								f.HasLower = true
								out[k] = f
							}
						}
					}
				}
				if !maps.Equal(outLengths[blk], live) {
					outLengths[blk] = live
					changed = true
				}
				if !maps.Equal(inFacts[blk], merged) {
					inFacts[blk] = merged
					changed = true
				}
				if !maps.Equal(outFacts[blk], out) {
					outFacts[blk] = out
					changed = true
				}
			}
			if !maps.Equal(inRanges[blk], mergedRanges) {
				inRanges[blk] = mergedRanges
				changed = true
			}
			if !maps.Equal(outRanges[blk], liveRanges) {
				outRanges[blk] = liveRanges
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	table.blockProofs = inFacts
	table.blockRanges = inRanges
	return table
}

// detectNonNegInductionPhis identifies single-entry/single-latch signed i64
// loop phis of the form i = phi [preheader: c0, latch: i + step] with c0 >= 0
// and step > 0 where the latch edge is guarded against signed int64 overflow
// (either i < upper for step == 1, or i <= cmax with cmax <= MaxInt64 - step).
func detectNonNegInductionPhis(
	rpo []*boundsBlock,
	defInst map[int]Instruction,
	defCmp map[int]*CompareInst,
	dom *cfgDomInfo,
	defCounts map[int]int,
) map[int]int64 {
	res := make(map[int]int64)
	for _, n := range rpo {
		hdr := n.block
		for _, inst := range hdr.Instructions {
			phi, ok := inst.(*PhiInst)
			if !ok {
				break
			}
			if phi.Dest == nil || phi.Dest.Type().Kind != TypeKindI64 || !singleDefTemp(phi.Dest, defCounts) || len(phi.Incoming) != 2 {
				continue
			}
			var initInc, latchInc PhiIncoming
			var hasInit, hasLatch bool
			for _, inc := range phi.Incoming {
				if inc.Block == nil {
					continue
				}
				if dom.dominates(hdr, inc.Block) {
					latchInc = inc
					hasLatch = true
				} else {
					initInc = inc
					hasInit = true
				}
			}
			if !hasInit || !hasLatch {
				continue
			}
			initConst, ok := initInc.Val.(*ConstInt)
			if !ok || initConst.Type().Kind != TypeKindI64 || initConst.Val < 0 {
				continue
			}
			stepTemp, ok := latchInc.Val.(*TempValue)
			if !ok || !singleDefTemp(stepTemp, defCounts) {
				continue
			}
			add, ok := defInst[stepTemp.ID].(*BinaryInst)
			if !ok || add.Op != OpAdd {
				continue
			}
			var stepConst int64
			if add.Left == phi.Dest {
				c, ok := add.Right.(*ConstInt)
				if !ok || c.Type().Kind != TypeKindI64 || c.Val <= 0 {
					continue
				}
				stepConst = c.Val
			} else if add.Right == phi.Dest {
				c, ok := add.Left.(*ConstInt)
				if !ok || c.Type().Kind != TypeKindI64 || c.Val <= 0 {
					continue
				}
				stepConst = c.Val
			} else {
				continue
			}
			if guardedAgainstOverflow(hdr, latchInc.Block, phi.Dest, stepConst, defCmp, dom) {
				res[phi.Dest.ID] = initConst.Val
			}
		}
	}
	return res
}

// guardedAgainstOverflow checks whether the edge entering latch from hdr
// guarantees phiVar <= MaxInt64 - step.
func guardedAgainstOverflow(hdr, latch *BasicBlock, phiVar *TempValue, step int64, defCmp map[int]*CompareInst, dom *cfgDomInfo) bool {
	// Walk from latch up dominators to hdr looking for a dominating branch guard.
	cur := latch
	for cur != nil {
		parent := dom.idom[cur]
		if parent == nil || parent == cur {
			break
		}
		if br, ok := parent.Terminator.(*BranchTerminator); ok && br.TrueBlock != br.FalseBlock {
			if ct, ok := br.Cond.(*TempValue); ok {
				if cmp := defCmp[ct.ID]; cmp != nil {
					var takenTrue bool
					switch {
					case br.TrueBlock == cur || (br.TrueBlock != parent && dom.dominates(br.TrueBlock, cur)):
						takenTrue = true
					case br.FalseBlock == cur || (br.FalseBlock != parent && dom.dominates(br.FalseBlock, cur)):
						takenTrue = false
					default:
						cur = parent
						continue
					}
					op := effectiveOp(cmp.Op, takenTrue)
					if cmp.Left == phiVar {
						if step == 1 && op == OpCmpLt {
							return true
						}
						if c, ok := cmp.Right.(*ConstInt); ok && c.Type().Kind == TypeKindI64 {
							if op == OpCmpLt && c.Val <= math.MaxInt64-step+1 {
								return true
							}
							if op == OpCmpLe && c.Val <= math.MaxInt64-step {
								return true
							}
						}
					} else if cmp.Right == phiVar {
						if step == 1 && op == OpCmpGt {
							return true
						}
						if c, ok := cmp.Left.(*ConstInt); ok && c.Type().Kind == TypeKindI64 {
							if op == OpCmpGt && c.Val <= math.MaxInt64-step+1 {
								return true
							}
							if op == OpCmpGe && c.Val <= math.MaxInt64-step {
								return true
							}
						}
					}
				}
			}
		}
		if parent == hdr {
			break
		}
		cur = parent
	}
	return false
}

func recordInstRange(inst Instruction, ranges map[Value]intRange, lookup func(map[Value]intRange, Value) (intRange, bool), defCounts map[int]int) {
	dest := inst.Result()
	if dest == nil || dest.Type().Kind != TypeKindI64 || !singleDefTemp(dest, defCounts) {
		return
	}
	switch i := inst.(type) {
	case *MoveInst:
		if r, ok := lookup(ranges, i.Src); ok {
			ranges[dest] = r
		}
	case *BinaryInst:
		if i.Left == nil || i.Right == nil || i.Left.Type().Kind != TypeKindI64 || i.Right.Type().Kind != TypeKindI64 {
			return
		}
		lConst, lIsC := i.Left.(*ConstInt)
		rConst, rIsC := i.Right.(*ConstInt)
		lr, lOK := lookup(ranges, i.Left)
		rr, rOK := lookup(ranges, i.Right)
		switch i.Op {
		case OpAnd:
			if rIsC && rConst.Val >= 0 {
				ranges[dest] = intRange{hasMin: true, min: 0, hasMax: true, max: rConst.Val}
				return
			}
			if lIsC && lConst.Val >= 0 {
				ranges[dest] = intRange{hasMin: true, min: 0, hasMax: true, max: lConst.Val}
				return
			}
			if (lOK && lr.nonNegative()) || (rOK && rr.nonNegative()) {
				out := intRange{hasMin: true, min: 0}
				if lOK && lr.hasMax && lr.nonNegative() && rOK && rr.hasMax && rr.nonNegative() {
					out.hasMax = true
					out.max = min(lr.max, rr.max)
				}
				ranges[dest] = out
			}
		case OpMod:
			if rIsC && rConst.Val > 0 {
				if lOK && lr.nonNegative() {
					ranges[dest] = intRange{hasMin: true, min: 0, hasMax: true, max: rConst.Val - 1}
				} else {
					ranges[dest] = intRange{hasMin: true, min: -(rConst.Val - 1), hasMax: true, max: rConst.Val - 1}
				}
			}
		case OpShr:
			if rIsC && lOK && lr.nonNegative() {
				shift := uint64(rConst.Val) & 63
				maxV := int64(math.MaxInt64 >> shift)
				if lr.hasMax {
					maxV = lr.max >> shift
				}
				ranges[dest] = intRange{hasMin: true, min: lr.min >> shift, hasMax: true, max: maxV}
			}
		case OpAdd:
			if lOK && rOK {
				var out intRange
				if lr.hasMin && rr.hasMin {
					if v, ok := addI64NoOverflow(lr.min, rr.min); ok {
						out.hasMin = true
						out.min = v
					}
				}
				if lr.hasMax && rr.hasMax {
					if v, ok := addI64NoOverflow(lr.max, rr.max); ok {
						out.hasMax = true
						out.max = v
					}
				}
				if out.hasMin || out.hasMax {
					ranges[dest] = out
				}
			}
		case OpSub:
			if lOK && rOK {
				var out intRange
				if lr.hasMin && rr.hasMax {
					if v, ok := subI64NoOverflow(lr.min, rr.max); ok {
						out.hasMin = true
						out.min = v
					}
				}
				if lr.hasMax && rr.hasMin {
					if v, ok := subI64NoOverflow(lr.max, rr.min); ok {
						out.hasMax = true
						out.max = v
					}
				}
				if out.hasMin || out.hasMax {
					ranges[dest] = out
				}
			}
		case OpMul:
			if lOK && rOK && lr.hasMin && lr.hasMax && rr.hasMin && rr.hasMax {
				p1, ok1 := mulI64NoOverflow(lr.min, rr.min)
				p2, ok2 := mulI64NoOverflow(lr.min, rr.max)
				p3, ok3 := mulI64NoOverflow(lr.max, rr.min)
				p4, ok4 := mulI64NoOverflow(lr.max, rr.max)
				if ok1 && ok2 && ok3 && ok4 {
					ranges[dest] = intRange{
						hasMin: true,
						min:    min(min(p1, p2), min(p3, p4)),
						hasMax: true,
						max:    max(max(p1, p2), max(p3, p4)),
					}
				}
			}
		}
	}
}

func refineValueRange(ranges map[Value]intRange, v Value, constraint intRange) {
	if _, isConst := v.(*ConstInt); isConst || v == nil || v.Type().Kind != TypeKindI64 {
		return
	}
	cur := ranges[v]
	next := intersectRange(cur, constraint)
	if !next.isEmpty() && (next.hasMin || next.hasMax) {
		ranges[v] = next
	}
}

func edgeOutRanges(
	from, to *BasicBlock,
	base map[Value]intRange,
	defCmp map[int]*CompareInst,
	lookup func(map[Value]intRange, Value) (intRange, bool),
) map[Value]intRange {
	res := make(map[Value]intRange, len(base))
	maps.Copy(res, base)
	br, ok := from.Terminator.(*BranchTerminator)
	if !ok || br.TrueBlock == br.FalseBlock || (to != br.TrueBlock && to != br.FalseBlock) {
		return res
	}
	condTemp, ok := br.Cond.(*TempValue)
	if !ok {
		return res
	}
	cmp := defCmp[condTemp.ID]
	if cmp == nil || cmp.Left == nil || cmp.Right == nil || cmp.Left.Type().Kind != TypeKindI64 || cmp.Right.Type().Kind != TypeKindI64 {
		return res
	}
	op := effectiveOp(cmp.Op, to == br.TrueBlock)
	lr, lOK := lookup(res, cmp.Left)
	rr, rOK := lookup(res, cmp.Right)
	switch op {
	case OpCmpLt:
		if rOK && rr.hasMax && rr.max > math.MinInt64 {
			refineValueRange(res, cmp.Left, intRange{hasMax: true, max: rr.max - 1})
		}
		if lOK && lr.hasMin && lr.min < math.MaxInt64 {
			refineValueRange(res, cmp.Right, intRange{hasMin: true, min: lr.min + 1})
		}
	case OpCmpLe:
		if rOK && rr.hasMax {
			refineValueRange(res, cmp.Left, intRange{hasMax: true, max: rr.max})
		}
		if lOK && lr.hasMin {
			refineValueRange(res, cmp.Right, intRange{hasMin: true, min: lr.min})
		}
	case OpCmpGt:
		if rOK && rr.hasMin && rr.min < math.MaxInt64 {
			refineValueRange(res, cmp.Left, intRange{hasMin: true, min: rr.min + 1})
		}
		if lOK && lr.hasMax && lr.max > math.MinInt64 {
			refineValueRange(res, cmp.Right, intRange{hasMax: true, max: lr.max - 1})
		}
	case OpCmpGe:
		if rOK && rr.hasMin {
			refineValueRange(res, cmp.Left, intRange{hasMin: true, min: rr.min})
		}
		if lOK && lr.hasMax {
			refineValueRange(res, cmp.Right, intRange{hasMax: true, max: lr.max})
		}
	case OpCmpEq:
		if rOK {
			refineValueRange(res, cmp.Left, rr)
		}
		if lOK {
			refineValueRange(res, cmp.Right, lr)
		}
	case OpCmpNe:
		if c, ok := cmp.Right.(*ConstInt); ok && lOK {
			if lr.hasMin && lr.min == c.Val && c.Val < math.MaxInt64 {
				refineValueRange(res, cmp.Left, intRange{hasMin: true, min: c.Val + 1})
			}
			if lr.hasMax && lr.max == c.Val && c.Val > math.MinInt64 {
				refineValueRange(res, cmp.Left, intRange{hasMax: true, max: c.Val - 1})
			}
		}
		if c, ok := cmp.Left.(*ConstInt); ok && rOK {
			if rr.hasMin && rr.min == c.Val && c.Val < math.MaxInt64 {
				refineValueRange(res, cmp.Right, intRange{hasMin: true, min: c.Val + 1})
			}
			if rr.hasMax && rr.max == c.Val && c.Val > math.MinInt64 {
				refineValueRange(res, cmp.Right, intRange{hasMax: true, max: c.Val - 1})
			}
		}
	}
	return res
}

func edgeOutFacts(
	from, to *BasicBlock,
	base map[BoundsProofKey]boundsFact,
	defCmp map[int]*CompareInst,
	lenCallContainer, live map[int]Value,
	ranges map[Value]intRange,
) map[BoundsProofKey]boundsFact {
	res := make(map[BoundsProofKey]boundsFact)
	maps.Copy(res, base)
	br, ok := from.Terminator.(*BranchTerminator)
	if !ok || br.TrueBlock == br.FalseBlock || (to != br.TrueBlock && to != br.FalseBlock) {
		return res
	}
	condTemp, ok := br.Cond.(*TempValue)
	if !ok {
		return res
	}
	cmp := defCmp[condTemp.ID]
	if cmp == nil {
		return res
	}
	takenTrue := to == br.TrueBlock

	// Lower bound check against constant zero.
	if idx, kind, ok := matchZeroComparison(cmp, takenTrue); ok && kind == lowerNonNeg {
		for k, f := range res {
			if k.Index == idx {
				f.HasLower = true
				res[k] = f
			}
		}
		for _, c := range lenCallContainer {
			key := BoundsProofKey{Container: c, Index: idx}
			f := res[key]
			f.HasLower = true
			res[key] = f
		}
	}

	// Upper bound check against container length value.
	if container, idx, ok := matchUpperBoundComparison(cmp, takenTrue, live); ok {
		key := BoundsProofKey{Container: container, Index: idx}
		f := res[key]
		f.HasUpper = true
		if r, hasR := ranges[idx]; hasR && r.nonNegative() {
			f.HasLower = true
		}
		res[key] = f
	}
	return res
}

type boundCmpKind int

const (
	lowerNone boundCmpKind = iota
	lowerNonNeg
)

func matchZeroComparison(cmp *CompareInst, truth bool) (Value, boundCmpKind, bool) {
	if isZeroConst(cmp.Right) {
		switch effectiveOp(cmp.Op, truth) {
		case OpCmpGe:
			return cmp.Left, lowerNonNeg, true
		}
	}
	if isZeroConst(cmp.Left) {
		switch effectiveOp(cmp.Op, truth) {
		case OpCmpLe:
			return cmp.Right, lowerNonNeg, true
		}
	}
	return nil, lowerNone, false
}

func matchUpperBoundComparison(cmp *CompareInst, truth bool, lenCallContainer map[int]Value) (Value, Value, bool) {
	op := effectiveOp(cmp.Op, truth)
	if rt, ok := cmp.Right.(*TempValue); ok {
		if c := lenCallContainer[rt.ID]; c != nil && op == OpCmpLt {
			return c, cmp.Left, true
		}
	}
	if lt, ok := cmp.Left.(*TempValue); ok {
		if c := lenCallContainer[lt.ID]; c != nil && op == OpCmpGt {
			return c, cmp.Right, true
		}
	}
	return nil, nil, false
}

func effectiveOp(op Opcode, truth bool) Opcode {
	if truth {
		return op
	}
	switch op {
	case OpCmpLt:
		return OpCmpGe
	case OpCmpLe:
		return OpCmpGt
	case OpCmpGt:
		return OpCmpLe
	case OpCmpGe:
		return OpCmpLt
	case OpCmpULt:
		return OpCmpUGe
	case OpCmpUGe:
		return OpCmpULt
	case OpCmpEq:
		return OpCmpNe
	case OpCmpNe:
		return OpCmpEq
	default:
		return op
	}
}

func isZeroConst(v Value) bool {
	c, ok := v.(*ConstInt)
	if !ok {
		return false
	}
	return c.Val == 0 && (c.Type().IsInteger() || c.Type().Kind == TypeKindMixed || c.Type().Kind == TypeKindUnknown)
}

func isLengthQueryName(name string) bool {
	switch name {
	case "JossByteView_len", "JossIntView_len", "JossBuffer_len",
		"__joss_arr_len", "__joss_managed_string_length", "__joss_managed_string_binary_length",
		"count", "strlen":
		return true
	default:
		return false
	}
}

func isPureBoundsReadCall(name string) bool {
	if isLengthQueryName(name) {
		return true
	}
	switch name {
	case "JossByteView_get", "JossIntView_get", "JossBuffer_get", "__joss_arr_get_i64", "__joss_managed_array_read_int", "__joss_managed_string_byte":
		return true
	default:
		return false
	}
}

func (t *BoundsProofTable) recordLength(inst Instruction, lengths map[int]Value) {
	if d := inst.Result(); d != nil {
		if c, ok := t.queries[d.ID]; ok {
			lengths[d.ID] = c
		}
	}
}

func (t *BoundsProofTable) lengthQuery(inst Instruction) (string, Value, bool) {
	var name string
	var args []Value
	switch i := inst.(type) {
	case *CallInst:
		name, args = i.Callee, i.Args
	case *CallBuiltinInst:
		name, args = i.BuiltinID, i.Args
	case *CallRuntimeInst:
		name, args = i.Func, i.Args
	default:
		return "", nil, false
	}
	if d := inst.Result(); d != nil && len(args) == 1 && isLengthQueryName(name) &&
		!nilIR(args[0]) && singleDefTemp(d, t.defCounts) && singleDefTemp(args[0], t.defCounts) {
		return name, args[0], true
	}
	return "", nil, false
}

// Distinct SSA values can refer to the same storage. Until disjointness
// is proved, a write through any alias invalidates all length observations.
func invalidatesBounds(inst Instruction) bool {
	switch i := inst.(type) {
	case *CallInst:
		return !isPureBoundsReadCall(i.Callee)
	case *CallBuiltinInst:
		return i.BuiltinID != "count" && i.BuiltinID != "strlen" && i.BuiltinID != "byte_at"
	case *CallRuntimeInst:
		return !isPureBoundsReadCall(i.Func)
	case *ArraySetInst, *MapSetInst, *MapDeleteInst, *StoreInst, *StoreFieldInst, *GlobalStoreInst,
		*CallIndirectInst, *ExternCallInst, *TryCatchInst, *CallPrimitiveMethodInst, *CallHostServiceInst:
		return true
	}
	return false
}
