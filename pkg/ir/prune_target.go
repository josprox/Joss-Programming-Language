package ir

import "strings"

// PruneTargetBlocks folds platform-constant comparisons against targetOS / targetArch
// (via __joss_target_os / __joss_target_arch / joss_target_os / joss_target_arch calls)
// and removes unreachable blocks in private functions. It returns the total number of
// folded branches.
func PruneTargetBlocks(prog *Program, targetOS, targetArch string) int {
	if prog == nil || (targetOS == "" && targetArch == "") {
		return 0
	}
	normOS := strings.ToLower(strings.TrimSpace(targetOS))
	normArch := strings.ToLower(strings.TrimSpace(targetArch))

	folded := 0
	for _, fn := range prog.Functions {
		if fn == nil {
			continue
		}
		fnFolded := pruneTargetBlocksInFunc(fn, normOS, normArch)
		if fnFolded > 0 {
			folded += fnFolded
			if fn.Attributes["visibility"] == "private" {
				pruneUnreachableBlocks(fn)
			}
		}
	}
	return folded
}

func pruneTargetBlocksInFunc(fn *Function, targetOS, targetArch string) int {
	platformVals := make(map[int]string)
	consts := make(map[int]bool)
	folded := 0

	resolveVal := func(val Value) (text string, isPlatform bool, ok bool) {
		switch v := val.(type) {
		case *ConstString:
			return strings.ToLower(v.Val), false, true
		case *TempValue:
			if s, found := platformVals[v.ID]; found {
				return s, true, true
			}
		}
		return "", false, false
	}

	var scan func(blocks []*BasicBlock)
	scan = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			if blk == nil {
				continue
			}
			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *TryCatchInst:
					scan(i.TryBlocks)
					scan(i.CatchBlocks)
				case *CallInst:
					if i.Dest == nil {
						continue
					}
					switch i.Callee {
					case "__joss_target_os", "joss_target_os":
						if targetOS != "" {
							platformVals[i.Dest.ID] = targetOS
						}
					case "__joss_target_arch", "joss_target_arch":
						if targetArch != "" {
							platformVals[i.Dest.ID] = targetArch
						}
					}
				case *CallBuiltinInst:
					if i.Dest == nil {
						continue
					}
					switch i.BuiltinID {
					case "__joss_target_os", "joss_target_os":
						if targetOS != "" {
							platformVals[i.Dest.ID] = targetOS
						}
					case "__joss_target_arch", "joss_target_arch":
						if targetArch != "" {
							platformVals[i.Dest.ID] = targetArch
						}
					}
				case *CompareInst:
					if i.Dest == nil {
						continue
					}
					ls, lPlat, lok := resolveVal(i.Left)
					rs, rPlat, rok := resolveVal(i.Right)
					if !lok || !rok || (!lPlat && !rPlat) {
						continue
					}
					switch i.Op {
					case OpCmpEq:
						consts[i.Dest.ID] = (ls == rs)
					case OpCmpNe:
						consts[i.Dest.ID] = (ls != rs)
					}
				}
			}
			if br, ok := blk.Terminator.(*BranchTerminator); ok {
				if tmp, ok := br.Cond.(*TempValue); ok {
					if res, known := consts[tmp.ID]; known {
						target := br.FalseBlock
						if res {
							target = br.TrueBlock
						}
						if target != nil {
							blk.SetTerminator(&JumpTerminator{Target: target})
							folded++
						}
					}
				}
			}
		}
	}

	scan(fn.Blocks)
	return folded
}
