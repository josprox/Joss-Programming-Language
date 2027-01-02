package ir

import "strconv"

// AnnotateNonEscapingDropCandidates performs a conservative intraprocedural
// escape analysis over local allocations (NewArrayInst, NewMapInst, NewObjectInst).
// Any allocation whose result never escapes via return, global store, field/container
// store, call argument, closure/async, or TryCatch boundary is recorded in the
// function's "drop_candidates" attribute as a comma-separated list of TempValue IDs.
func AnnotateNonEscapingDropCandidates(prog *Program) int {
	if prog == nil {
		return 0
	}
	total := 0
	for _, fn := range prog.Functions {
		if fn == nil {
			continue
		}
		if hasTryCatch(fn.Blocks) {
			continue
		}
		allocs := make(map[int]bool)
		escaped := make(map[int]bool)

		markEscape := func(v Value) {
			if tmp, ok := v.(*TempValue); ok {
				escaped[tmp.ID] = true
			}
		}

		for _, blk := range fn.Blocks {
			if blk == nil {
				continue
			}
			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *NewArrayInst:
					if i.Dest != nil {
						allocs[i.Dest.ID] = true
					}
					for _, el := range i.Elements {
						markEscape(el)
					}
				case *NewMapInst:
					if i.Dest != nil {
						allocs[i.Dest.ID] = true
					}
					for _, pair := range i.Pairs {
						markEscape(pair[0])
						markEscape(pair[1])
					}
				case *NewObjectInst:
					if i.Dest != nil {
						allocs[i.Dest.ID] = true
					}
				case *GlobalStoreInst:
					markEscape(i.Val)
				case *StoreInst:
					markEscape(i.Val)
				case *ArraySetInst:
					markEscape(i.Val)
				case *MapSetInst:
					markEscape(i.Key)
					markEscape(i.Val)
				case *CallInst:
					for _, a := range i.Args {
						markEscape(a)
					}
				case *CallBuiltinInst:
					for _, a := range i.Args {
						markEscape(a)
					}
				case *CallRuntimeInst:
					for _, a := range i.Args {
						markEscape(a)
					}
				}
			}
			if ret, ok := blk.Terminator.(*ReturnTerminator); ok && ret.Val != nil {
				markEscape(ret.Val)
			}
		}

		var candidates string
		for _, blk := range fn.Blocks {
			if blk == nil {
				continue
			}
			for _, inst := range blk.Instructions {
				var dest *TempValue
				switch i := inst.(type) {
				case *NewArrayInst:
					dest = i.Dest
				case *NewMapInst:
					dest = i.Dest
				case *NewObjectInst:
					dest = i.Dest
				}
				if dest != nil && allocs[dest.ID] && !escaped[dest.ID] {
					if candidates != "" {
						candidates += ","
					}
					candidates += strconv.Itoa(dest.ID)
					total++
				}
			}
		}
		if candidates != "" {
			if fn.Attributes == nil {
				fn.Attributes = make(map[string]string)
			}
			fn.Attributes["drop_candidates"] = candidates
		}
	}
	return total
}

func hasTryCatch(blocks []*BasicBlock) bool {
	for _, blk := range blocks {
		if blk == nil {
			continue
		}
		for _, inst := range blk.Instructions {
			if _, ok := inst.(*TryCatchInst); ok {
				return true
			}
		}
	}
	return false
}
