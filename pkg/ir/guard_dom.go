package ir

import "fmt"

// EliminateDominatedComparisons folds pure CompareInst predicates in blocks
// that are strictly dominated by a BranchTerminator testing an identical
// comparison (same opcode and immutable operands). It returns the number of
// branches folded.
func EliminateDominatedComparisons(fn *Function) int {
	if fn == nil || fn.EntryBlock == nil {
		return 0
	}
	preds := make(map[*BasicBlock][]*BasicBlock, len(fn.Blocks))
	for _, b := range fn.Blocks {
		if b == nil || b.Terminator == nil {
			continue
		}
		for _, succ := range b.Successors() {
			if succ != nil {
				preds[succ] = append(preds[succ], b)
			}
		}
	}

	type cmpFact struct {
		key  string
		val  bool
		cond bool
	}

	pureKey := func(c *CompareInst) (string, bool) {
		if c == nil {
			return "", false
		}
		switch c.Op {
		case OpCmpEq, OpCmpNe, OpCmpLt, OpCmpLe, OpCmpGt, OpCmpGe:
		default:
			return "", false
		}
		opKey := func(v Value) (string, bool) {
			switch x := v.(type) {
			case *TempValue:
				return fmt.Sprintf("t%d", x.ID), true
			case *ParamValue:
				return fmt.Sprintf("p%d", x.Index), true
			case *ConstInt:
				return fmt.Sprintf("i%d", x.Val), true
			case *ConstBool:
				return fmt.Sprintf("b%t", x.Val), true
			case *ConstString:
				return fmt.Sprintf("s%d:%s", len(x.Val), x.Val), true
			default:
				return "", false
			}
		}
		lk, lok := opKey(c.Left)
		rk, rok := opKey(c.Right)
		if !lok || !rok {
			return "", false
		}
		return fmt.Sprintf("%s:%s:%s", c.Op, lk, rk), true
	}

	// Map TempValue ID -> canonical pure comparison key.
	cmpKeys := make(map[int]string)
	for _, b := range fn.Blocks {
		if b == nil {
			continue
		}
		for _, inst := range b.Instructions {
			if c, ok := inst.(*CompareInst); ok && c.Dest != nil {
				if k, ok2 := pureKey(c); ok2 {
					cmpKeys[c.Dest.ID] = k
				}
			}
		}
	}

	// Only propagate along single-predecessor edges (strict immediate dominance).
	facts := make(map[*BasicBlock]map[string]bool)
	folded := 0
	for _, b := range fn.Blocks {
		if b == nil {
			continue
		}
		var inFacts map[string]bool
		if ps := preds[b]; len(ps) == 1 {
			p := ps[0]
			if br, ok := p.Terminator.(*BranchTerminator); ok {
				if tmp, ok := br.Cond.(*TempValue); ok {
					if key, ok := cmpKeys[tmp.ID]; ok {
						if br.TrueBlock == b && br.FalseBlock != b {
							inFacts = map[string]bool{key: true}
						} else if br.FalseBlock == b && br.TrueBlock != b {
							inFacts = map[string]bool{key: false}
						}
					}
				}
			}
			if parent := facts[p]; len(parent) > 0 {
				merged := make(map[string]bool, len(parent)+len(inFacts))
				for k, v := range parent {
					merged[k] = v
				}
				for k, v := range inFacts {
					merged[k] = v
				}
				inFacts = merged
			}
		}
		if len(inFacts) == 0 {
			continue
		}
		facts[b] = inFacts

		if br, ok := b.Terminator.(*BranchTerminator); ok {
			if tmp, ok := br.Cond.(*TempValue); ok {
				if key, ok := cmpKeys[tmp.ID]; ok {
					if known, hit := inFacts[key]; hit {
						target := br.FalseBlock
						if known {
							target = br.TrueBlock
						}
						if target != nil {
							b.SetTerminator(&JumpTerminator{Target: target})
							folded++
						}
					}
				}
			}
		}
	}
	return folded
}
