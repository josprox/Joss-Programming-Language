package ir

import "slices"

// cfgDomInfo holds reachable reverse postorder, predecessors, immediate
// dominators, dominator-tree children, and dominance frontiers for a function.
type cfgDomInfo struct {
	entry       *BasicBlock
	rpo         []*BasicBlock
	rpoIndex    map[*BasicBlock]int
	preds       map[*BasicBlock][]*BasicBlock
	idom        map[*BasicBlock]*BasicBlock
	domChildren map[*BasicBlock][]*BasicBlock
	domFrontier map[*BasicBlock][]*BasicBlock
}

func computeCFGDom(fn *Function) *cfgDomInfo {
	info := &cfgDomInfo{
		rpoIndex:    make(map[*BasicBlock]int),
		preds:       make(map[*BasicBlock][]*BasicBlock),
		idom:        make(map[*BasicBlock]*BasicBlock),
		domChildren: make(map[*BasicBlock][]*BasicBlock),
		domFrontier: make(map[*BasicBlock][]*BasicBlock),
	}
	if fn == nil || fn.EntryBlock == nil || len(fn.Blocks) == 0 {
		return info
	}
	info.entry = fn.EntryBlock

	// Collect reachable blocks in reverse postorder and deduplicated predecessors.
	visited := make(map[*BasicBlock]bool, len(fn.Blocks))
	var dfs func(*BasicBlock)
	dfs = func(b *BasicBlock) {
		if b == nil || visited[b] {
			return
		}
		visited[b] = true
		for _, succ := range b.Successors() {
			if succ == nil {
				continue
			}
			dfs(succ)
		}
		info.rpo = append(info.rpo, b)
	}
	dfs(info.entry)
	slices.Reverse(info.rpo)
	for idx, b := range info.rpo {
		info.rpoIndex[b] = idx + 1
	}

	for _, b := range info.rpo {
		for _, succ := range b.Successors() {
			if succ == nil || info.rpoIndex[succ] == 0 {
				continue
			}
			ps := info.preds[succ]
			dup := false
			for _, p := range ps {
				if p == b {
					dup = true
					break
				}
			}
			if !dup {
				info.preds[succ] = append(ps, b)
			}
		}
	}

	// Cooper-Harvey-Kennedy iterative dominator algorithm.
	info.idom[info.entry] = info.entry
	intersect := func(a, b *BasicBlock) *BasicBlock {
		for a != b {
			for info.rpoIndex[a] > info.rpoIndex[b] {
				a = info.idom[a]
			}
			for info.rpoIndex[b] > info.rpoIndex[a] {
				b = info.idom[b]
			}
		}
		return a
	}

	for changed := true; changed; {
		changed = false
		for _, b := range info.rpo[1:] {
			var newIDom *BasicBlock
			for _, p := range info.preds[b] {
				if info.idom[p] == nil {
					continue
				}
				if newIDom == nil {
					newIDom = p
				} else {
					newIDom = intersect(newIDom, p)
				}
			}
			if newIDom != nil && info.idom[b] != newIDom {
				info.idom[b] = newIDom
				changed = true
			}
		}
	}

	for _, b := range info.rpo[1:] {
		if d := info.idom[b]; d != nil && d != b {
			info.domChildren[d] = append(info.domChildren[d], b)
		}
	}

	// Cytron dominance frontiers.
	for _, b := range info.rpo {
		ps := info.preds[b]
		if len(ps) < 2 {
			continue
		}
		stop := info.idom[b]
		for _, p := range ps {
			runner := p
			for runner != nil && runner != stop {
				df := info.domFrontier[runner]
				exists := false
				for _, x := range df {
					if x == b {
						exists = true
						break
					}
				}
				if !exists {
					info.domFrontier[runner] = append(df, b)
				}
				if info.idom[runner] == runner {
					break
				}
				runner = info.idom[runner]
			}
		}
	}

	return info
}

// dominates reports whether a dominates b in the reachable CFG.
func (d *cfgDomInfo) dominates(a, b *BasicBlock) bool {
	if d == nil || a == nil || b == nil {
		return false
	}
	aIdx := d.rpoIndex[a]
	bIdx := d.rpoIndex[b]
	if aIdx == 0 || bIdx == 0 {
		return false
	}
	for b != a {
		if d.rpoIndex[b] <= aIdx {
			return false
		}
		parent := d.idom[b]
		if parent == nil || parent == b {
			return false
		}
		b = parent
	}
	return true
}
